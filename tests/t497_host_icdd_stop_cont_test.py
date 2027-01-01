#!/usr/bin/env python3
"""T-497 host-only icdd SIGSTOP / ptpcamerad SIGKILL behavior test.

OFFLINE-ONLY host test.  The camera MUST be unplugged; before EVERY
terminal-signal batch the script asserts that `ioreg -p IOUSB -l -w 0`
is non-empty and contains no `04cb` (and no `fujifilm`) marker.  This
script NEVER imports usb/pyusb and NEVER executes the wrapper, driver,
smoke or either sidc tool; it only reads their pinned SHA-256 values.

Only exact Mac user daemon names are signalled with `/usr/bin/killall`:
  * `icdd`: -STOP, -CONT (and harmless -CONT baseline test)
  * `ptpcamerad`: -KILL, -CONT
plus ONE `/bin/launchctl kickstart -k gui/<uid>/com.apple.icdd` rescue
test.  Nothing else is ever signalled.

Restoration guarantees, in order:
  1. every STOP window has `killall -CONT icdd` in `finally`;
  2. an `atexit` handler also runs `/usr/bin/killall -CONT icdd`
     unconditionally (SIGCONT on an already-running icdd is verified
     harmless by Test A);
  3. the final check asserts icdd is running with STAT not containing
     `T` and that no icdd/ptpcamerad process is left in `T` state;
  4. cumulative icdd-stopped time is measured and must stay < 20 s.

Reproducible evidence script for research/validation/T-497-offline-suppression-rca.md.
Run:  /usr/local/bin/python3 -B tests/t497_host_icdd_stop_cont_test.py
Optional dry run (no daemon signals at all): add --dry-run
"""
import atexit
import hashlib
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path

sys.dont_write_bytecode = True

REPO = Path(__file__).resolve().parents[1]
KILLALL = "/usr/bin/killall"
PGREP = "/usr/bin/pgrep"
LAUNCHCTL = "/bin/launchctl"
PS = "/bin/ps"
IOREG = "/usr/sbin/ioreg"

ICDD = "icdd"
PTP = "ptpcamerad"
ALLOWED_SIGNAL_NAMES = (ICDD, PTP)
OTHER_DAEMONS = (
    "mscamerad-xpc",
    "photolibraryd",
    "photoanalysisd",
    "cloudphotod",
    "cameracaptured",
)

PINNED = {
    "scripts/patches/t489_usb_exclusivity_guard.py":
        "1376573ba814dd8c2d671447aeba2caa57f90011e153a4a1b3cddca8d35f0811",
    "scripts/patches/t489_ptp_smoke.py":
        "a4ff8fc0c15dfc2642a6d56db0eefed18a90d46b7b1ead65a21385bfe5a57ff3",
    "scripts/patches/t443_live_wrapper.py":
        "93afa3ba517624656469bdb627d633f6124e99e2e5d8f7b316d61197e2a0cc85",
    "scripts/patches/t443_session_driver.py":
        "b8075dd1b40c6b2c350d3c981dea3a7d7fda3810a370c054e59975ee010251f8",
    "tools/h12/sidc-payload.py":
        "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3",
    "tools/h12/sidc-write.py":
        "136fb9a98b2e10e7b46180f30d4cc833420340c62de2f62625fbdd7d5a6d2e0c",
    "build/images/t482-v1v3-proving-signed.dat":
        "579872bb751d41cce93f1fbad4713e1ac354bb3935a712b0c2ccc49e50a2a9a4",
    "firmware/original/2.00/FPUPDATE.DAT":
        "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68",
}

RESULTS = []
TRANSCRIPT = []
STOPPED_WINDOWS = []  # (label, seconds)
DRY_RUN = "--dry-run" in sys.argv[1:]
ONLY = None
for _arg in sys.argv[1:]:
    if _arg.startswith("--only="):
        ONLY = [x.strip() for x in _arg.split("=", 1)[1].split(",")
                if x.strip()]


def emit(line=""):
    text = str(line)
    sys.stdout.write(text + "\n")
    sys.stdout.flush()
    TRANSCRIPT.append(text)


def check(name, cond, detail=""):
    ok = bool(cond)
    RESULTS.append((name, ok, detail))
    emit(f"{'PASS' if ok else 'FAIL'}: {name}"
         + (f" [{detail}]" if detail and not ok else ""))
    return ok


def run(argv, timeout=10):
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Safety helpers
# ---------------------------------------------------------------------------
def _emergency_cont():
    try:
        subprocess.run([KILLALL, "-CONT", ICDD],
                       capture_output=True, timeout=5)
    except Exception:
        pass


atexit.register(_emergency_cont)


class AbortRun(RuntimeError):
    pass


def require_no_camera(tag):
    """Assert camera absent before a signal batch (fail-closed)."""
    cp = run([IOREG, "-p", "IOUSB", "-l", "-w", "0"], timeout=15)
    low = cp.stdout.lower()
    marks = [m for m in ("04cb", "fujifilm", "x-hf1") if m in low]
    ok = cp.returncode == 0 and len(cp.stdout) > 0 and not marks
    check(f"Camera absent via ioreg IOUSB ({len(cp.stdout)} B, no 04cb) "
          f"before {tag}", ok,
          f"rc={cp.returncode} marks={marks} stderr={cp.stderr[:120]!r}")
    if not ok:
        raise AbortRun(f"camera-absence assertion failed before {tag}: "
                       f"marks={marks} rc={cp.returncode}")
    assert "04cb" not in low


def signal_killall(sig, name):
    if name not in ALLOWED_SIGNAL_NAMES:
        raise AssertionError(f"refusing to signal {name!r}")
    cp = run([KILLALL, sig, name])
    return cp.returncode, cp.stdout, cp.stderr


def verify_pins(tag):
    bad = []
    for rel, want in PINNED.items():
        got = sha256_file(REPO / rel)
        if got != want:
            bad.append((rel, got))
    check(f"Pinned script/image SHA-256 unchanged ({tag})",
          not bad, f"mismatches={bad}")


# ---------------------------------------------------------------------------
# Read-only process / launchd inspection
# ---------------------------------------------------------------------------
def pgrep_pids(name):
    cp = run([PGREP, "-x", name])
    if cp.returncode != 0 or not cp.stdout.strip():
        return []
    return sorted(int(x) for x in cp.stdout.split())


def pid_info(pid):
    cp = run([PS, "-o", "pid=,stat=,comm=", "-p", str(pid)])
    line = cp.stdout.strip()
    if cp.returncode != 0 or not line:
        return None
    parts = line.split(None, 2)
    if len(parts) < 2:
        return None
    return {"pid": int(parts[0]), "stat": parts[1],
            "comm": parts[2] if len(parts) > 2 else ""}


def pid_lstart(pid):
    cp = run([PS, "-o", "lstart=", "-p", str(pid)])
    return cp.stdout.strip() if cp.returncode == 0 else ""


def camera_states():
    cp = run([PS, "-axo", "pid=,stat=,comm="])
    rows = []
    for line in cp.stdout.splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) < 3:
            continue
        try:
            pid = int(parts[0])
        except ValueError:
            continue
        stat = parts[1]
        comm = parts[2]
        if os.path.basename(comm) in (ICDD, PTP):
            rows.append((pid, stat, comm))
    return rows


def launchctl_list(label):
    cp = run([LAUNCHCTL, "list"])
    for line in cp.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[2] == label:
            return {"pid": parts[0], "last_exit": parts[1],
                    "label": parts[2], "raw": line}
    return None


PRINT_KEYS = ("state", "pid", "runs", "immediate reason", "active count",
              "last exit code", "last exit reason", "job state")


def launchctl_print(label):
    cp = run([LAUNCHCTL, "print", f"gui/{os.getuid()}/{label}"])
    out = {"_rc": cp.returncode, "_stderr": cp.stderr.strip()}
    if cp.returncode != 0:
        return out
    seen = set()
    for line in cp.stdout.splitlines():
        m = re.match(r"^\s*([a-z][a-z ]*?)\s*=\s*(.+?)\s*$", line)
        if not m:
            continue
        key = m.group(1)
        if key in PRINT_KEYS and key not in seen:
            out[key] = m.group(2)
            seen.add(key)
    return out


def runs_of(label):
    val = launchctl_print(label).get("runs")
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


def other_daemon_pids():
    return {n: pgrep_pids(n) for n in OTHER_DAEMONS}


def wait_until(pred, timeout=3.0, interval=0.02):
    t0 = time.monotonic()
    last = None
    while time.monotonic() - t0 < timeout:
        last = pred()
        if last:
            return True, time.monotonic() - t0
        time.sleep(interval)
    return False, time.monotonic() - t0


def icdd_is_T(pid):
    info = pid_info(pid)
    return bool(info and "T" in info["stat"])


def icdd_is_running(pid):
    info = pid_info(pid)
    return bool(info and "T" not in info["stat"]
                and pid in pgrep_pids(ICDD))


def single_icdd():
    pids = pgrep_pids(ICDD)
    if len(pids) != 1:
        raise AbortRun(f"expected exactly one icdd, saw {pids}")
    return pids[0]


# ---------------------------------------------------------------------------
# Sampling analysis
# ---------------------------------------------------------------------------
def analyze(samples, old_pids=()):
    """samples: list of (t, pids).  Returns table rows + summary."""
    rows = []
    distinct = sorted({p for _t, ps in samples for p in ps})
    for p in distinct:
        ts = [t for t, ps in samples if p in ps]
        rows.append({
            "pid": p,
            "role": "old" if p in old_pids else "new",
            "first": ts[0],
            "last": ts[-1],
            "span": ts[-1] - ts[0],
            "samples": len(ts),
        })
    max_span = max((r["span"] for r in rows), default=0.0)
    survivors = [r["pid"] for r in rows if r["span"] > 0.2]
    alive_samples = sum(1 for _t, ps in samples if ps)
    return {
        "rows": rows,
        "distinct": distinct,
        "max_span": max_span,
        "survivors_gt_0p2s": survivors,
        "samples": len(samples),
        "alive_samples": alive_samples,
    }


def print_sample_table(tag, summary):
    emit(f"TABLE {tag}: samples={summary['samples']} "
         f"alive_samples={summary['alive_samples']} "
         f"distinct_pids={summary['distinct']} "
         f"max_presence_span_s={summary['max_span']:.4f} "
         f"survivors_gt_0.2s={summary['survivors_gt_0p2s']}")
    if not summary["rows"]:
        emit(f"  {tag}: no PID observed in window")
    for r in summary["rows"]:
        emit(f"  pid={r['pid']} role={r['role']} "
             f"first={r['first']:.4f}s last={r['last']:.4f}s "
             f"span={r['span']:.4f}s samples={r['samples']}")


def sample_loop(duration, interval, names, ptp_old=()):
    """Sample pgrep(-x) for `names` on a fixed-ish 50/100 ms cadence."""
    t0 = time.monotonic()
    next_t = t0
    rows = {n: [] for n in names}
    icdd_extra = []
    i = 0
    while True:
        now = time.monotonic()
        t = now - t0
        if t >= duration:
            break
        for n in names:
            rows[n].append((t, pgrep_pids(n)))
        if i % 10 == 0 and ICDD in names:
            info = pid_info(rows[ICDD][-1][1][0]) if rows[ICDD][-1][1] else None
            icdd_extra.append((t, info["stat"] if info else None))
        i += 1
        next_t += interval
        dt = next_t - time.monotonic()
        if dt > 0:
            time.sleep(dt)
    return rows, icdd_extra, time.monotonic() - t0


# ---------------------------------------------------------------------------
# Baseline / kickstart help
# ---------------------------------------------------------------------------
def baseline():
    emit("=" * 78)
    emit("BASELINE (read-only)")
    require_no_camera("baseline")
    icdd = pgrep_pids(ICDD)
    ptp = pgrep_pids(PTP)
    for name, pids in ((ICDD, icdd), (PTP, ptp)):
        for p in pids:
            info = pid_info(p)
            emit(f"BASELINE {name}: pid={p} stat={info['stat'] if info else '?'} "
                 f"comm={info['comm'] if info else '?'} "
                 f"lstart={pid_lstart(p)!r}")
    emit(f"BASELINE launchctl list icdd: {launchctl_list('com.apple.icdd')}")
    emit(f"BASELINE launchctl list ptp: "
         f"{launchctl_list('com.apple.ptpcamerad')}")
    emit(f"BASELINE launchctl print icdd: "
         f"{launchctl_print('com.apple.icdd')}")
    emit(f"BASELINE launchctl print ptp: "
         f"{launchctl_print('com.apple.ptpcamerad')}")
    emit(f"BASELINE other daemons: {other_daemon_pids()}")
    emit(f"BASELINE all icdd/ptpcamerad ps rows: {camera_states()}")
    check("Baseline: exactly one icdd, running non-T", len(icdd) == 1
          and icdd_is_running(icdd[0]))


def kickstart_help():
    emit("=" * 78)
    emit("launchctl help kickstart (read-only)")
    cp = run([LAUNCHCTL, "help", "kickstart"])
    text = (cp.stdout + cp.stderr)
    emit(text.rstrip())
    check("launchctl help kickstart documents -k (Terminates the service if "
          "it is already running)", "-k" in text and "Terminates" in text)


# ---------------------------------------------------------------------------
# Test A: CONT on running icdd is harmless
# ---------------------------------------------------------------------------
def test_a():
    emit("=" * 78)
    emit("TEST A: killall -CONT icdd on running icdd")
    require_no_camera("Test A CONT on running icdd")
    pid = single_icdd()
    before = pid_info(pid)
    rc, _out, err = signal_killall("-CONT", ICDD)
    time.sleep(0.1)
    after = pid_info(pid)
    pids_after = pgrep_pids(ICDD)
    emit(f"TEST A: pid={pid} before_stat={before['stat'] if before else None} "
         f"rc={rc} after_stat={after['stat'] if after else None} "
         f"pids_after={pids_after} stderr={err!r}")
    check("Test A: -CONT on running icdd (rc=0) leaves the same PID "
          "running, STAT still non-T", rc == 0 and after is not None
          and "T" not in after["stat"] and pids_after == [pid])


# ---------------------------------------------------------------------------
# Test B: 3.0 s STOP hold, no further icdd signals
# ---------------------------------------------------------------------------
def test_b():
    emit("=" * 78)
    emit("TEST B: 3.0 s SIGSTOP hold (no further icdd signals)")
    require_no_camera("Test B STOP hold")
    pid = single_icdd()
    info0 = pid_info(pid)
    if not info0 or "T" in info0["stat"]:
        raise AbortRun(f"icdd {pid} not healthy pre-STOP: {info0}")
    runs_before = runs_of("com.apple.icdd")
    list_before = launchctl_list("com.apple.icdd")
    t_stop = None
    t_cont = None
    try:
        rc, _out, err = signal_killall("-STOP", ICDD)
        t_stop = time.monotonic()
        ok_t, dt_t = wait_until(lambda: icdd_is_T(pid), timeout=2.0)
        check("Test B: killall -STOP icdd rc=0 and icdd PID enters STAT T",
              rc == 0 and ok_t,
              f"rc={rc} ok_t={ok_t} stderr={err!r} info={pid_info(pid)}")
        if not (rc == 0 and ok_t):
            raise AbortRun("STOP did not put icdd in T state")
        rows = []
        t0 = time.monotonic()
        while True:
            t = time.monotonic() - t0
            if t >= 3.0:
                break
            pids = pgrep_pids(ICDD)
            info = pid_info(pid)
            rows.append((t, pids, info["stat"] if info else None))
            time.sleep(0.1)
        elapsed = time.monotonic() - t0
        all_same = all(pids == [pid] for _t, pids, _s in rows)
        all_T = all(st is not None and "T" in st for _t, _p, st in rows)
        runs_after = runs_of("com.apple.icdd")
        list_after = launchctl_list("com.apple.icdd")
        emit(f"TABLE Test B: samples={len(rows)} window={elapsed:.3f}s "
             f"all_pgrep_same_pid={all_same} all_stat_T={all_T} "
             f"launchd_runs_before={runs_before} "
             f"launchd_runs_after={runs_after}")
        emit(f"  Test B first_sample={rows[0] if rows else None} "
             f"last_sample={rows[-1] if rows else None}")
        emit(f"  Test B launchctl list before={list_before} "
             f"after={list_after}")
        check("Test B: icdd stays the exact same single PID in STAT T for "
              "the whole 3.0 s with no further signals",
              len(rows) >= 20 and all_same and all_T,
              f"samples={len(rows)} all_same={all_same} all_T={all_T}")
        check("Test B: launchd KeepAlive did NOT respawn icdd while STOPped "
              "(runs counter unchanged, launchctl list PID unchanged)",
              runs_before is not None and runs_after == runs_before
              and list_before and list_after
              and list_before.get("pid") == list_after.get("pid") == str(pid),
              f"runs {runs_before}->{runs_after} list "
              f"{list_before}->{list_after}")
    finally:
        rc_cont, _o, err_c = signal_killall("-CONT", ICDD)
        t_cont = time.monotonic()
        ok_resume, _ = wait_until(lambda: icdd_is_running(pid), timeout=3.0)
        if t_stop is not None:
            STOPPED_WINDOWS.append(("Test B", t_cont - t_stop))
    info1 = pid_info(pid)
    emit(f"TEST B resume: rc_cont={rc_cont} stat={info1['stat'] if info1 else None} "
         f"pids={pgrep_pids(ICDD)} stderr={err_c!r}")
    check("Test B: killall -CONT restores the SAME icdd PID to running "
          "non-T", rc_cont == 0 and ok_resume
          and pgrep_pids(ICDD) == [pid], f"pids={pgrep_pids(ICDD)}")


# ---------------------------------------------------------------------------
# Test C1: one-shot ptpcamerad KILL while icdd stopped
# ---------------------------------------------------------------------------
def observe_post_cont(tag, seconds=3.0):
    emit(f"OBS {tag}: watching ptpcamerad {seconds:.1f} s after icdd CONT "
         f"(read-only, no signals)")
    t0 = time.monotonic()
    first = None
    seen = []
    while time.monotonic() - t0 < seconds:
        t = time.monotonic() - t0
        pids = pgrep_pids(PTP)
        if pids:
            seen.append((t, pids))
            if first is None:
                p = pids[0]
                first = (t, pids, pid_info(p), pid_lstart(p))
        time.sleep(0.1)
    runs = runs_of("com.apple.ptpcamerad")
    pr = launchctl_print("com.apple.ptpcamerad")
    emits = (f"OBS {tag} post-CONT: ptp_seen_samples={len(seen)} "
             f"first={first} runs={runs} launchctl={pr}")
    emit(emits)
    if not seen:
        emit(f"OBS {tag}: no ptpcamerad respawn observed in {seconds:.1f} s "
             f"after CONT (camera absent; no demand observed)")
    return seen, first


def test_c1():
    emit("=" * 78)
    emit("TEST C1: STOP icdd + ONE killall -KILL ptpcamerad, no loop, 4 s")
    require_no_camera("Test C1 STOP/window")
    icdd_pid = single_icdd()
    ptp_before = pgrep_pids(PTP)
    ptp_info_before = {p: pid_info(p) for p in ptp_before}
    other_before = other_daemon_pids()
    ptp_runs_before = runs_of("com.apple.ptpcamerad")
    ptp_print_before = launchctl_print("com.apple.ptpcamerad")
    ptp_list_before = launchctl_list("com.apple.ptpcamerad")
    t_stop = None
    t_cont = None
    seen_new_meta = {}
    signals_sent = 0
    try:
        rc, _o, err = signal_killall("-STOP", ICDD)
        t_stop = time.monotonic()
        ok_t, _ = wait_until(lambda: icdd_is_T(icdd_pid), timeout=2.0)
        check("C1: icdd STOPped to STAT T (same PID)",
              rc == 0 and ok_t, f"rc={rc} info={pid_info(icdd_pid)}")
        if not (rc == 0 and ok_t):
            raise AbortRun("C1 icdd STOP failed")
        require_no_camera("Test C1 one-shot ptpcamerad KILL")
        rc_k, _o, err_k = signal_killall("-KILL", PTP)
        signals_sent += 1
        t_kill = time.monotonic() - t_stop
        # sample ptpcamerad (and icdd presence) every ~50 ms for 4.0 s
        t0 = time.monotonic()
        next_t = t0
        samples = []
        icdd_rows = []
        icdd_stat_rows = []
        i = 0
        while True:
            now = time.monotonic()
            t = now - t0
            if t >= 4.0:
                break
            tp = pgrep_pids(PTP)
            ip = pgrep_pids(ICDD)
            samples.append((t, tp))
            icdd_rows.append((t, ip))
            if i % 10 == 0:
                info = pid_info(icdd_pid)
                icdd_stat_rows.append((t, info["stat"] if info else None))
            for p in tp:
                if p not in ptp_before and p not in seen_new_meta:
                    seen_new_meta[p] = {
                        "t_rel": t, "info": pid_info(p), "lstart": pid_lstart(p)}
            i += 1
            next_t += 0.05
            dt = next_t - time.monotonic()
            if dt > 0:
                time.sleep(dt)
        elapsed = time.monotonic() - t0
        s = analyze(samples, old_pids=set(ptp_before))
        ptp_runs_after = runs_of("com.apple.ptpcamerad")
        ptp_print_after = launchctl_print("com.apple.ptpcamerad")
        ptp_list_after = launchctl_list("com.apple.ptpcamerad")
        other_after = other_daemon_pids()
        icdd_same = all(ip == [icdd_pid] for _t, ip in icdd_rows)
        icdd_T = all(st is not None and "T" in st
                     for _t, st in icdd_stat_rows)
        emit(f"TEST C1: kill_rc={rc_k} stderr={err_k!r} kill_t={t_kill:.3f}s "
             f"window={elapsed:.3f}s signals_sent={signals_sent}")
        emit(f"TEST C1: ptp_before={ptp_before} "
             f"ptp_before_info={ptp_info_before}")
        print_sample_table("Test C1", s)
        emit(f"TEST C1: new_pids_meta={seen_new_meta}")
        emit(f"TEST C1: ptp_runs {ptp_runs_before}->{ptp_runs_after} "
             f"immediate_reason={ptp_print_after.get('immediate reason')} "
             f"state={ptp_print_after.get('state')}")
        emit(f"TEST C1: launchctl list ptp before={ptp_list_before} "
             f"after={ptp_list_after}")
        emit(f"TEST C1: other daemons before={other_before} "
             f"after={other_after}")
        emit(f"TEST C1: other daemon pid changes="
             f"{ {k: (other_before.get(k), other_after.get(k)) for k in OTHER_DAEMONS if other_before.get(k) != other_after.get(k)} }")
        check("C1: exactly ONE -KILL ptpcamerad was sent and NO further "
              "ptpcamerad signals occurred in the 4 s window",
              signals_sent == 1)
        check("C1: icdd remained the same PID in STAT T for the whole 4 s "
              "window", icdd_same and icdd_T,
              f"same={icdd_same} T={icdd_T}")
        outcome = ("stayed_dead" if not s["rows"]
                   or all(r["role"] == "old" for r in s["rows"])
                   and s["max_span"] <= 0.2
                   else "respawned_or_persisted")
        emit(f"C1 OBSERVATION: ptpcamerad {outcome}; distinct={s['distinct']} "
             f"alive_samples={s['alive_samples']} "
             f"max_span={s['max_span']:.4f}s "
             f"runs_delta={(ptp_runs_after - ptp_runs_before) if (ptp_runs_after is not None and ptp_runs_before is not None) else None}")
    finally:
        rc_cont, _o, err_c = signal_killall("-CONT", ICDD)
        t_cont = time.monotonic()
        ok_resume, _ = wait_until(lambda: icdd_is_running(icdd_pid), timeout=3.0)
        if t_stop is not None:
            STOPPED_WINDOWS.append(("Test C1", t_cont - t_stop))
    info1 = pid_info(icdd_pid)
    emit(f"TEST C1 resume: rc_cont={rc_cont} "
         f"stat={info1['stat'] if info1 else None} "
         f"pids={pgrep_pids(ICDD)} stderr={err_c!r}")
    check("C1: killall -CONT restores the SAME icdd PID to running non-T",
          rc_cont == 0 and ok_resume and pgrep_pids(ICDD) == [icdd_pid])
    observe_post_cont("C1", seconds=3.0)


# ---------------------------------------------------------------------------
# Test C2: 0.2 s ptpcamerad-only KILL loop while icdd stopped
# ---------------------------------------------------------------------------
def test_c2():
    emit("=" * 78)
    emit("TEST C2: STOP icdd + ptpcamerad-only -KILL loop every 0.2 s, 4 s")
    require_no_camera("Test C2 STOP")
    icdd_pid = single_icdd()
    ptp_before = pgrep_pids(PTP)
    ptp_info_before = {p: pid_info(p) for p in ptp_before}
    other_before = other_daemon_pids()
    ptp_runs_before = runs_of("com.apple.ptpcamerad")
    ptp_print_before = launchctl_print("com.apple.ptpcamerad")
    ptp_list_before = launchctl_list("com.apple.ptpcamerad")
    t_stop = None
    t_cont = None
    seen_new_meta = {}
    calls = []
    t_loop_start = None
    try:
        rc, _o, err = signal_killall("-STOP", ICDD)
        t_stop = time.monotonic()
        ok_t, _ = wait_until(lambda: icdd_is_T(icdd_pid), timeout=2.0)
        check("C2: icdd STOPped to STAT T (same PID)",
              rc == 0 and ok_t, f"rc={rc} info={pid_info(icdd_pid)}")
        if not (rc == 0 and ok_t):
            raise AbortRun("C2 icdd STOP failed")
        require_no_camera("Test C2 ptpcamerad-only KILL loop")
        stop_evt = threading.Event()
        t_loop_start = time.monotonic()

        def killer():
            argv = [KILLALL, "-KILL", PTP]
            while not stop_evt.is_set():
                cp = run(argv)
                calls.append((time.monotonic() - t_loop_start,
                              list(argv), cp.returncode))
                stop_evt.wait(0.2)

        th = threading.Thread(target=killer, name="t497-ptp-kill-watch",
                              daemon=True)
        th.start()
        t0 = time.monotonic()
        next_t = t0
        samples = []
        icdd_rows = []
        icdd_stat_rows = []
        i = 0
        while True:
            now = time.monotonic()
            t = now - t0
            if t >= 4.0:
                break
            tp = pgrep_pids(PTP)
            ip = pgrep_pids(ICDD)
            samples.append((t, tp))
            icdd_rows.append((t, ip))
            if i % 10 == 0:
                info = pid_info(icdd_pid)
                icdd_stat_rows.append((t, info["stat"] if info else None))
            for p in tp:
                if p not in ptp_before and p not in seen_new_meta:
                    seen_new_meta[p] = {
                        "t_rel": t, "info": pid_info(p), "lstart": pid_lstart(p)}
            i += 1
            next_t += 0.05
            dt = next_t - time.monotonic()
            if dt > 0:
                time.sleep(dt)
        elapsed = time.monotonic() - t0
        stop_evt.set()
        th.join(timeout=3.0)
        thread_alive = th.is_alive()
        s = analyze(samples, old_pids=set(ptp_before))
        ptp_runs_after = runs_of("com.apple.ptpcamerad")
        ptp_print_after = launchctl_print("com.apple.ptpcamerad")
        ptp_list_after = launchctl_list("com.apple.ptpcamerad")
        other_after = other_daemon_pids()
        icdd_same = all(ip == [icdd_pid] for _t, ip in icdd_rows)
        icdd_T = all(st is not None and "T" in st
                     for _t, st in icdd_stat_rows)
        argv_set = {tuple(c[1]) for c in calls}
        rc_hist = {}
        for _t, _a, rc in calls:
            rc_hist[rc] = rc_hist.get(rc, 0) + 1
        emit(f"TEST C2: loop_calls={len(calls)} argv_set={sorted(argv_set)} "
             f"rc_hist={rc_hist} thread_alive_after_join={thread_alive} "
             f"window={elapsed:.3f}s")
        emit(f"TEST C2: ptp_before={ptp_before} "
             f"ptp_before_info={ptp_info_before}")
        print_sample_table("Test C2", s)
        emit(f"TEST C2: new_pids_meta={seen_new_meta}")
        emit(f"TEST C2: ptp_runs {ptp_runs_before}->{ptp_runs_after} "
             f"immediate_reason={ptp_print_after.get('immediate reason')} "
             f"state={ptp_print_after.get('state')}")
        emit(f"TEST C2: launchctl list ptp before={ptp_list_before} "
             f"after={ptp_list_after}")
        emit(f"TEST C2: other daemons before={other_before} "
             f"after={other_after}")
        emit(f"TEST C2: other daemon pid changes="
             f"{ {k: (other_before.get(k), other_after.get(k)) for k in OTHER_DAEMONS if other_before.get(k) != other_after.get(k)} }")
        check("C2: every signal in the loop was exactly "
              "['/usr/bin/killall','-KILL','ptpcamerad'] (never icdd, never "
              "any other process); thread stopped cleanly",
              argv_set <= {(KILLALL, "-KILL", PTP)} and calls
              and not thread_alive,
              f"argv_set={argv_set} thread_alive={thread_alive}")
        check("C2: icdd remained the same PID in STAT T for the whole 4 s "
              "window", icdd_same and icdd_T,
              f"same={icdd_same} T={icdd_T}")
        emit(f"C2 OBSERVATION: distinct={s['distinct']} "
             f"alive_samples={s['alive_samples']} "
             f"max_span={s['max_span']:.4f}s "
             f"survivors_gt_0.2s={s['survivors_gt_0p2s']} "
             f"runs_delta={(ptp_runs_after - ptp_runs_before) if (ptp_runs_after is not None and ptp_runs_before is not None) else None}")
    finally:
        rc_cont, _o, err_c = signal_killall("-CONT", ICDD)
        t_cont = time.monotonic()
        ok_resume, _ = wait_until(lambda: icdd_is_running(icdd_pid), timeout=3.0)
        if t_stop is not None:
            STOPPED_WINDOWS.append(("Test C2", t_cont - t_stop))
    info1 = pid_info(icdd_pid)
    emit(f"TEST C2 resume: rc_cont={rc_cont} "
         f"stat={info1['stat'] if info1 else None} "
         f"pids={pgrep_pids(ICDD)} stderr={err_c!r}")
    check("C2: killall -CONT restores the SAME icdd PID to running non-T",
          rc_cont == 0 and ok_resume and pgrep_pids(ICDD) == [icdd_pid])
    observe_post_cont("C2", seconds=3.0)


# ---------------------------------------------------------------------------
# Test D1/D2: rescue paths (CONT and launchctl kickstart -k)
# ---------------------------------------------------------------------------
def test_d1():
    emit("=" * 78)
    emit("TEST D1: STOP icdd then single CONT resume")
    require_no_camera("Test D1 STOP/CONT")
    pid = single_icdd()
    t_stop = None
    t_cont = None
    try:
        rc, _o, err = signal_killall("-STOP", ICDD)
        t_stop = time.monotonic()
        ok_t, dt_t = wait_until(lambda: icdd_is_T(pid), timeout=2.0)
        check("D1: icdd enters STAT T", rc == 0 and ok_t,
              f"rc={rc} info={pid_info(pid)}")
        if not (rc == 0 and ok_t):
            raise AbortRun("D1 STOP failed")
        rc_c, _o, err_c = signal_killall("-CONT", ICDD)
        t_cont = time.monotonic()
        ok_r, _ = wait_until(lambda: icdd_is_running(pid), timeout=2.0)
        info = pid_info(pid)
        emit(f"TEST D1: stop_dt={dt_t:.4f}s cont_rc={rc_c} "
             f"T_window={(t_cont - t_stop):.4f}s "
             f"stat={info['stat'] if info else None} pids={pgrep_pids(ICDD)}")
        check("D1: single CONT cleanly resumes the SAME icdd PID to non-T",
              rc_c == 0 and ok_r and pgrep_pids(ICDD) == [pid])
        t_cont = None  # already recorded CONT
    finally:
        if t_cont is not None or t_stop is not None:
            signal_killall("-CONT", ICDD)
            if t_cont is None:
                t_cont = time.monotonic()
        if t_stop is not None and t_cont is not None:
            STOPPED_WINDOWS.append(("Test D1", t_cont - t_stop))


def test_d2():
    emit("=" * 78)
    emit("TEST D2: STOP icdd then ONE launchctl kickstart -k rescue")
    require_no_camera("Test D2 STOP (before kickstart)")
    old_pid = single_icdd()
    old_info = pid_info(old_pid)
    runs_before = runs_of("com.apple.icdd")
    list_before = launchctl_list("com.apple.icdd")
    t_stop = None
    t_cont = None
    new_pid = None
    kick_rc = None
    kick_out = ""
    kick_err = ""
    try:
        rc, _o, err = signal_killall("-STOP", ICDD)
        t_stop = time.monotonic()
        ok_t, _ = wait_until(lambda: icdd_is_T(old_pid), timeout=2.0)
        check("D2: old icdd PID enters STAT T before kickstart",
              rc == 0 and ok_t, f"rc={rc} info={pid_info(old_pid)}")
        if not (rc == 0 and ok_t):
            raise AbortRun("D2 STOP failed")
        require_no_camera("Test D2 launchctl kickstart -k")
        cp = run([LAUNCHCTL, "kickstart", "-k",
                  f"gui/{os.getuid()}/com.apple.icdd"], timeout=15)
        kick_rc = cp.returncode
        kick_out = cp.stdout.strip()
        kick_err = cp.stderr.strip()

        def new_icdd_ready():
            nonlocal new_pid
            pids = pgrep_pids(ICDD)
            cands = [p for p in pids if p != old_pid]
            for p in cands:
                info = pid_info(p)
                if info and "T" not in info["stat"]:
                    new_pid = p
                    return True
            return False

        # If kickstart was refused (e.g. SIP), do NOT sit here waiting:
        # the caller's finally must resume the stopped icdd immediately.
        if kick_rc == 0:
            ok_new, dt_new = wait_until(new_icdd_ready, timeout=3.0,
                                        interval=0.05)
            old_gone, dt_gone = wait_until(
                lambda: old_pid not in pgrep_pids(ICDD), timeout=2.0,
                interval=0.05)
        else:
            ok_new, dt_new = False, 0.0
            old_gone, dt_gone = False, 0.0
        info_new = pid_info(new_pid) if new_pid else None
        lstart_new = pid_lstart(new_pid) if new_pid else ""
        runs_after = runs_of("com.apple.icdd")
        print_after = launchctl_print("com.apple.icdd")
        list_after = launchctl_list("com.apple.icdd")
        emit(f"TEST D2: old_pid={old_pid} old_stat="
             f"{old_info['stat'] if old_info else None} "
             f"kickstart_rc={kick_rc} stdout={kick_out!r} "
             f"stderr={kick_err!r} new_wait={dt_new:.4f}s old_gone={old_gone} "
             f"old_gone_wait={dt_gone:.4f}s")
        emit(f"TEST D2: new_pid={new_pid} new_info={info_new} "
             f"lstart={lstart_new!r}")
        emit(f"TEST D2: launchctl list icdd before={list_before} "
             f"after={list_after}")
        emit(f"TEST D2: launchd runs {runs_before}->{runs_after} "
             f"state={print_after.get('state')} pid={print_after.get('pid')} "
             f"immediate_reason={print_after.get('immediate reason')}")
        check("D2: launchctl kickstart -k exits 0 and launchd terminates "
              "the stopped old PID", kick_rc == 0 and old_gone,
              f"rc={kick_rc} stderr={kick_err!r} old_gone={old_gone}")
        check("D2: launchd started a FRESH icdd PID in running non-T state; "
              "launchctl list/print updated",
              ok_new and new_pid is not None and new_pid != old_pid
              and info_new is not None and "T" not in info_new["stat"]
              and list_after is not None
              and list_after.get("pid") == str(new_pid)
              and print_after.get("pid") == str(new_pid)
              and print_after.get("state") == "running",
              f"new_pid={new_pid} info={info_new} list={list_after} "
              f"print={print_after}")
    finally:
        rc_cont, _o, err_c = signal_killall("-CONT", ICDD)
        t_cont = time.monotonic()
        ok_r, _ = wait_until(lambda: bool(pgrep_pids(ICDD)), timeout=3.0)
        if t_stop is not None:
            STOPPED_WINDOWS.append(("Test D2", t_cont - t_stop))
    icdd_now = pgrep_pids(ICDD)
    emit(f"TEST D2 finally: cont_rc={rc_cont} pids={icdd_now} "
         f"stderr={err_c!r} post_cont_all_non_T="
         f"{all((pid_info(p) or {}).get('stat', 'T').find('T') < 0 for p in icdd_now)}")
    # After the rescue the daemon may legitimately be the fresh PID; it must
    # be healthy and non-T (never left stopped).
    check("D2: after finally CONT, icdd is present and healthy non-T "
          "(fresh PID if kickstart succeeded, else old PID resumed)",
          bool(icdd_now) and all(icdd_is_running(p) for p in icdd_now))


# ---------------------------------------------------------------------------
# Final state and transcript
# ---------------------------------------------------------------------------
def final_checks():
    emit("=" * 78)
    emit("FINAL STATE (read-only)")
    rows = camera_states()
    emit(f"FINAL ps icdd/ptpcamerad rows: {rows}")
    icdd_rows = [r for r in rows if os.path.basename(r[2]) == ICDD]
    ptp_rows = [r for r in rows if os.path.basename(r[2]) == PTP]
    t_rows = [r for r in rows if "T" in r[1]]
    emit(f"FINAL icdd_pids={[r[0] for r in icdd_rows]} "
         f"ptp_pids={[r[0] for r in ptp_rows]} T_rows={t_rows}")
    emit(f"FINAL launchctl list icdd={launchctl_list('com.apple.icdd')} "
         f"ptp={launchctl_list('com.apple.ptpcamerad')}")
    emit(f"FINAL launchctl print icdd={launchctl_print('com.apple.icdd')}")
    check("FINAL: icdd present and running with STAT not containing T",
          bool(icdd_rows) and all("T" not in r[1] for r in icdd_rows))
    check("FINAL: zero icdd/ptpcamerad processes left in STAT T",
          not t_rows, f"T_rows={t_rows}")
    total = sum(s for _l, s in STOPPED_WINDOWS)
    emit("FINAL stopped windows: "
         + ", ".join(f"{l}={s:.3f}s" for l, s in STOPPED_WINDOWS)
         + f"; TOTAL={total:.3f}s")
    check("FINAL: cumulative icdd-stopped time < 20 s", total < 20.0,
          f"total={total:.3f}s")
    check("FINAL: usb/pyusb module was never imported",
          not any(m == "usb" or m.startswith("usb.")
                  for m in sys.modules))
    verify_pins("post-run")


def write_transcript():
    try:
        fd, path = tempfile.mkstemp(prefix="t497-host-test-", suffix=".log")
        with os.fdopen(fd, "w") as f:
            f.write("\n".join(TRANSCRIPT) + "\n")
        outside = not str(Path(path).resolve()).startswith(str(REPO) + os.sep)
        emit(f"TRANSCRIPT_TMP={path} outside_repo={outside}")
    except Exception as exc:
        emit(f"TRANSCRIPT_TMP_ERROR={exc!r}")


def main():
    emit("T-497 host-only icdd SIGSTOP / ptpcamerad SIGKILL behavior test")
    emit(f"datetime_utc={time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} "
         f"dry_run={DRY_RUN} uid={os.getuid()} python={sys.version.split()[0]} "
         f"executable={sys.executable}")
    verify_pins("pre-run")
    if any(not ok for _n, ok, _d in RESULTS):
        emit("ABORT: pinned hashes mismatch before any signal")
        write_transcript()
        return 1
    baseline()
    kickstart_help()
    if DRY_RUN:
        emit("DRY RUN: skipping all signal tests (no STOP/KILL/kickstart)")
        final_checks()
        write_transcript()
        n_fail = sum(1 for _n, ok, _d in RESULTS if not ok)
        emit(f"T497 SUMMARY: {len(RESULTS) - n_fail} PASS, {n_fail} FAIL")
        return 1 if n_fail else 0
    aborted = False
    for name, fn in (("Test A", test_a), ("Test B", test_b),
                     ("Test C1", test_c1), ("Test C2", test_c2),
                     ("Test D1", test_d1), ("Test D2", test_d2)):
        if ONLY is not None and name not in ONLY \
                and name.replace("Test ", "") not in ONLY:
            continue
        if aborted:
            break
        try:
            fn()
        except AbortRun as exc:
            emit(f"ABORTED: {name}: {exc}")
            check(f"{name} completed without safety abort", False, str(exc))
            aborted = True
        except Exception as exc:
            emit(f"EXCEPTION: {name}: {exc!r}")
            emit(traceback.format_exc().rstrip())
            check(f"{name} completed without unexpected exception", False,
                  repr(exc))
            aborted = True
    final_checks()
    write_transcript()
    n_pass = sum(1 for _n, ok, _d in RESULTS if ok)
    n_fail = len(RESULTS) - n_pass
    emit(f"T497 SUMMARY: {n_pass} PASS, {n_fail} FAIL")
    return 1 if n_fail else 0


if __name__ == "__main__":
    sys.exit(main())
