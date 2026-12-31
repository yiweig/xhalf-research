#!/usr/bin/env python3
"""T-490 independent fresh-code validation of the T-489 host tooling.

Validates, with code written from scratch for T-490 (no import of
tests/t489-selftest.py or reuse of its harness):

  A. scripts/patches/t489_usb_exclusivity_guard.py
     - suppressor runs for the ENTIRE child lifetime (mutant: stop
       right after spawn must be caught),
     - exact daemon targets / SIGTERM / no sudo / no SIGKILL on
       daemons (mutant: drop ptpcamerad must be caught),
     - pre-clean pass before spawn,
     - teardown on rc 0/1/5/-15, timeout TERM->KILL, KeyboardInterrupt,
       child-wait exception, popen exception; spawn exactly once,
     - child argv/cwd/stdout/stderr/start_new_session exact; canonical
       log header preserved; WRAPPER_RC line,
     - all pre-spawn refusals: wrapper pin, log missing/empty/escape,
       console existing/escape, symlink escapes (path mutants),
     - positional CLI semantics.

  B. scripts/patches/t489_ptp_smoke.py
     - pin gates before any driver load / suppressor / USB (4 SHA
       mutants + driver AST mutants),
     - orchestration order, Link(retries=1) (mutant: retries=3),
       guard-True/False/raise, reconnect raise (Errno 13), closes,
       exact SMOKE PASS line, header preservation,
     - suppressor context covers the whole body,
     - _time_limit raises/catches/disarms; negative/NaN probe,
     - AST audit of the smoke source; independent AST parse of the
       PRIMARY tools/h12/sidc-payload.py and sidc-write.py PTP
       contracts (mutants: whitelist +0x1027, OP_OPEN -> 0x1027),
     - engineer self-test run once as secondary corroboration only,
     - all pinned artifacts re-hashed byte-identical.

SAFETY: no real /usr/bin/killall, no signal to any real process, no
USB import, no camera, no firmware writes.  Every orchestration test
uses fake Popen/killpg/suppressor/child/Link/driver and a temporary
staged repo root.  Run with `python3 -B` so no .pyc files appear.

Run: /usr/local/bin/python3 -B tests/t490_validate_guard_smoke.py
"""
import ast
import builtins
import contextlib
import hashlib
import importlib.util
import inspect
import io
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import types
from pathlib import Path

sys.dont_write_bytecode = True
REPO = Path(__file__).resolve().parents[1]
PATCHES = REPO / "scripts" / "patches"
sys.path.insert(0, str(PATCHES))

import t489_usb_exclusivity_guard as guard  # noqa: E402
import t489_ptp_smoke as smoke  # noqa: E402

WRAPPER_REL = "scripts/patches/t443_live_wrapper.py"
DRIVER_REL = "scripts/patches/t443_session_driver.py"
PAYLOAD_REL = "tools/h12/sidc-payload.py"
WRITE_REL = "tools/h12/sidc-write.py"
SIGNED_REL = "build/images/t482-v1v3-proving-signed.dat"
STOCK_REL = "firmware/original/2.00/FPUPDATE.DAT"

PINNED = {
    "scripts/patches/t489_usb_exclusivity_guard.py":
        "b220b460d1304ca6bc24349625546ce1e8095238459008aa046c2438e474b319",
    "scripts/patches/t489_ptp_smoke.py":
        "2f51dc6fa403473e82fa66e3a1e9a5ef1b2744b04142448471d1caec47615f98",
    "tests/t489-selftest.py":
        "92980bd50dafcda92ed16ff17af699214396bf06d0032878095a4f125a412335",
    WRAPPER_REL:
        "93afa3ba517624656469bdb627d633f6124e99e2e5d8f7b316d61197e2a0cc85",
    DRIVER_REL:
        "b8075dd1b40c6b2c350d3c981dea3a7d7fda3810a370c054e59975ee010251f8",
    PAYLOAD_REL:
        "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3",
    WRITE_REL:
        "136fb9a98b2e10e7b46180f30d4cc833420340c62de2f62625fbdd7d5a6d2e0c",
    SIGNED_REL:
        "579872bb751d41cce93f1fbad4713e1ac354bb3935a712b0c2ccc49e50a2a9a4",
    STOCK_REL:
        "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68",
}

HEADER = b"# T-490 staged canonical-log header\n# pins/go: NOT A LIVE SESSION\n"

RESULTS = []
NOTES = []
MUTANTS = []


def check(name, cond, detail=""):
    ok = bool(cond)
    RESULTS.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'}: {name}"
          + (f" [{detail}]" if detail and not ok else ""), flush=True)
    return ok


def note(name, detail=""):
    NOTES.append((name, detail))
    print(f"NOTE: {name}" + (f" [{detail}]" if detail else ""), flush=True)


def mutant(name, caught):
    MUTANTS.append((name, bool(caught)))
    print(f"MUTANT {'CAUGHT' if caught else 'MISSED'}: {name}", flush=True)
    return bool(caught)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def load_module_from_source(name, source_text):
    """Import an isolated module object from source text (no __main__)."""
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / f"{name}.py"
        path.write_text(source_text)
        spec = importlib.util.spec_from_file_location(name, path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod


# ---------------------------------------------------------------------------
# Shared fakes
# ---------------------------------------------------------------------------
class FakeChild:
    """Scripted child for run_guard: no real process is ever created."""

    def __init__(self, pid=424242, rc=0, behavior="rc", wait_fn=None):
        self.pid = pid
        self.rc = rc
        self.behavior = behavior
        self.wait_fn = wait_fn
        self.poll_calls = 0
        self.wait_calls = []
        self.stdout = None
        self._reaped = False
        self._wrote = False

    def poll(self):
        self.poll_calls += 1
        if self.behavior == "poll_exit":
            return 0
        if self.behavior == "poll_raise":
            raise RuntimeError("poll boom")
        if self._reaped:
            return self.rc
        return None

    def wait(self, timeout=None):
        self.wait_calls.append(timeout)
        if self.wait_fn is not None:
            return self.wait_fn(timeout, self)
        if self.stdout is not None and not self._wrote and self.behavior == "rc":
            self._wrote = True
            self.stdout.write("WRAPPER: fake child output line\n")
            self.stdout.flush()
        b = self.behavior
        n = len(self.wait_calls)
        if b == "rc":
            self._reaped = True
            return self.rc
        if b == "kbd":
            if n == 1:
                raise KeyboardInterrupt()
            self._reaped = True
            return -15
        if b == "exc":
            if n == 1:
                raise RuntimeError("boom")
            self._reaped = True
            return -15
        if b in ("timeout_term_ok", "timeout_term_kill",
                 "poll_exit", "poll_raise"):
            if n == 1:
                raise subprocess.TimeoutExpired(cmd="fake", timeout=timeout)
            if b == "timeout_term_kill" and n == 2:
                raise subprocess.TimeoutExpired(cmd="fake", timeout=timeout)
            self._reaped = True
            return -9 if b == "timeout_term_kill" else -15
        raise AssertionError(f"unknown fake-child behavior {b}")


class PopenSpy:
    def __init__(self, child=None, raise_exc=None):
        self.calls = []
        self.child = child if child is not None else FakeChild()
        self.raise_exc = raise_exc
        self.stdout_open_at_call = None

    @property
    def call_count(self):
        return len(self.calls)

    def __call__(self, argv, **kwargs):
        self.calls.append({"argv": list(argv), "kwargs": dict(kwargs)})
        if self.raise_exc is not None:
            raise self.raise_exc
        out = kwargs.get("stdout")
        self.stdout_open_at_call = out is not None and not out.closed
        self.child.stdout = out
        return self.child


class CountingKillall:
    def __init__(self):
        self._cv = threading.Condition()
        self.calls = []

    @property
    def count(self):
        with self._cv:
            return len(self.calls)

    def __call__(self, names, timeout_s):
        with self._cv:
            self.calls.append((tuple(names), timeout_s, time.monotonic()))
            self._cv.notify_all()

    def wait_ge(self, n, timeout_s):
        end = time.monotonic() + timeout_s
        with self._cv:
            while len(self.calls) < n:
                rem = end - time.monotonic()
                if rem <= 0:
                    return False
                self._cv.wait(rem)
            return True


def stage_guard_repo(root, wrapper_bytes=None):
    (root / "scripts" / "patches").mkdir(parents=True, exist_ok=True)
    dest = root / WRAPPER_REL
    if wrapper_bytes is None:
        shutil.copyfile(REPO / WRAPPER_REL, dest)
    else:
        dest.write_bytes(wrapper_bytes)
    logs = root / "research" / "sessions" / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    return logs


def guard_run(*, module=guard, child=None, wrapper_bytes=None, log_bytes=HEADER,
              console_exists=False, log_rel=None, console_rel=None,
              killall_fn=None, sleep_fn=None, settle_s=0.0, timeout_s=60.0,
              popen_raise=None, popen_override=None, open_track=False,
              prepare=None, post=None, sup_sink=None):
    """Run module.run_guard against a staged temp repo; return a snapshot.

    Never touches the real repo paths for the wrapper/log/console and
    never creates a process.  The real Suppressor class is used with a
    fake killall callable (no subprocess).
    """
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        logs = stage_guard_repo(root, wrapper_bytes)
        if log_bytes is not None:
            (logs / "guard.log").write_bytes(log_bytes)
        if console_exists:
            (logs / "guard-console.log").write_bytes(b"PRE-EXISTING CONSOLE\n")
        prep = prepare(root, logs) if prepare is not None else None
        if log_rel is None:
            log_rel = "research/sessions/logs/guard.log"
        if console_rel is None:
            console_rel = "research/sessions/logs/guard-console.log"
        child = child if child is not None else FakeChild()
        popen = popen_override if popen_override is not None else PopenSpy(
            child, raise_exc=popen_raise)
        killpg_calls = []

        def killpg(pid, sig):
            killpg_calls.append((pid, sig))

        killall = killall_fn if killall_fn is not None else CountingKillall()
        captured = sup_sink if sup_sink is not None else []

        def sfactory():
            s = module.Suppressor(
                killall_fn=killall, interval_s=0.01)
            captured.append(s)
            return s

        records = []
        orig_open = builtins.open

        def tracking_open(file, *a, **k):
            f = orig_open(file, *a, **k)
            records.append((str(file), f))
            return f

        if open_track:
            builtins.open = tracking_open
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                rc = module.run_guard(
                    log_rel, console_rel, timeout_s=timeout_s,
                    repo_root=root, popen_factory=popen, killpg_fn=killpg,
                    sleep_fn=sleep_fn, clock_fn=lambda: 1234.0,
                    suppressor_factory=sfactory, settle_s=settle_s)
        finally:
            if open_track:
                builtins.open = orig_open
        log_file = logs / "guard.log"
        console_file = logs / "guard-console.log"
        post_info = post(root, logs, prep) if post is not None else None
        return types.SimpleNamespace(
            rc=rc, stdout=out.getvalue(), popen=popen, child=child,
            killpg=killpg_calls, killall=killall, sup=captured,
            records=records, console_path=str(console_file.resolve()),
            root=str(root),
            log_bytes=log_file.read_bytes() if log_file.exists() else None,
            console_bytes=(console_file.read_bytes()
                           if console_file.exists() else None),
            prepare_info=prep, post_info=post_info,
        )


def log_text(res):
    return (res.log_bytes or b"").decode("utf-8", "replace")


def console_text(res):
    return (res.console_bytes or b"").decode("utf-8", "replace")


def console_handles_closed(res):
    handles = [f for (p, f) in res.records if p == res.console_path]
    return bool(handles) and all(f.closed for f in handles)


def suppressor_dead(res):
    return len(res.sup) == 1 and not res.sup[0].is_alive() \
        and res.sup[0]._stop_event.is_set()


def assert_refusal(res, message, expect_console=False, log_unchanged=False):
    ok = (res.rc == 2
          and res.popen.call_count == 0
          and len(res.sup) == 0
          and res.killall.count == 0
          and message in res.stdout
          and (res.console_bytes is not None) == expect_console)
    if log_unchanged and res.log_bytes is not None:
        ok = ok and res.log_bytes == HEADER
    return ok


# ---------------------------------------------------------------------------
# Z: import side effects + constants/defaults from the lead context
# ---------------------------------------------------------------------------
def test_imports_defaults():
    check("Z0 importing guard+smoke had no USB / real-driver import side "
          "effect",
          not any(m == "usb" or m.startswith("usb.") for m in sys.modules)
          and "t443_session_driver" not in sys.modules,
          f"usb_mods={[m for m in sys.modules if m.startswith('usb')]}")
    check("Z0 guard constants match the pinned contract",
          guard.WRAPPER_ARGV0 == "/usr/local/bin/python3"
          and guard.WRAPPER_REL == WRAPPER_REL
          and guard.WRAPPER_SHA256 == PINNED[WRAPPER_REL]
          and guard.SUPPRESSED_NAMES == ("icdd", "ptpcamerad")
          and guard.LOGS_SUBDIR == Path("research/sessions/logs"))
    check("Z0 smoke constants match the pinned contract",
          smoke.PINNED_SHA256 == {
              WRAPPER_REL: PINNED[WRAPPER_REL],
              DRIVER_REL: PINNED[DRIVER_REL],
              PAYLOAD_REL: PINNED[PAYLOAD_REL],
              WRITE_REL: PINNED[WRITE_REL],
          }
          and smoke.DRIVER_REL == DRIVER_REL
          and smoke.DRIVER_GO_REQUIRED == "OWNER-GO-T443-DRYRUN"
          and smoke.DEFAULT_TIMEOUT_S == 120
          and smoke.SMOKE_PASS_LINE == SMOKE_PASS)
    ps = inspect.signature(guard.run_guard).parameters
    check("Z0 run_guard defaults: timeout_s=3600, interval_s=0.1, "
          "settle_s=0.3, grace_s=3.0, join_timeout_s=5.0",
          ps["timeout_s"].default == 3600
          and ps["interval_s"].default == 0.1
          and ps["settle_s"].default == 0.3
          and ps["grace_s"].default == 3.0
          and ps["join_timeout_s"].default == 5.0)
    sp = inspect.signature(guard.Suppressor).parameters
    check("Z0 Suppressor defaults: interval_s=0.1, "
          "names=('icdd','ptpcamerad'), killall_timeout_s=2.0",
          sp["interval_s"].default == 0.1
          and sp["names"].default == ("icdd", "ptpcamerad")
          and sp["killall_timeout_s"].default == 2.0)
    mp = inspect.signature(smoke.run_smoke).parameters
    check("Z0 run_smoke default timeout_s=120",
          mp["timeout_s"].default == 120)


# ---------------------------------------------------------------------------
# A1: suppressor for the entire child lifetime (+ mutant stop-after-spawn)
# ---------------------------------------------------------------------------
def lifetime_scenario(module):
    kill = CountingKillall()
    st = {"count_at_spawn": None, "late_target": None,
          "count_at_return": None, "sup_alive_during_wait": None,
          "pre_ok": False, "wait_calls": 0, "spawns": 0,
          "spawn_argv": None, "spawn_time": None}
    sup_holder = []
    child = FakeChild(pid=7777)

    def wait_fn(timeout, self):
        st["wait_calls"] += 1
        if st["wait_calls"] == 1:
            st["sup_alive_during_wait"] = (
                sup_holder[-1].is_alive() if sup_holder else False)
            if not kill.wait_ge(st["late_target"], 0.8):
                self._reaped = True
                raise RuntimeError(
                    "suppressor went silent during the child lifetime")
            st["count_at_return"] = kill.count
            self._reaped = True
            return 0
        self._reaped = True
        return -15

    child.wait_fn = wait_fn

    def popen(argv, **kwargs):
        st["spawns"] += 1
        st["spawn_argv"] = list(argv)
        st["spawn_time"] = time.monotonic()
        st["count_at_spawn"] = kill.count
        st["late_target"] = kill.count + 6
        child.stdout = kwargs.get("stdout")
        return child

    def sleep_fn(sec):
        st["pre_ok"] = kill.wait_ge(1, 0.8)
        if not st["pre_ok"]:
            raise RuntimeError("no pre-spawn suppression pass")

    res = guard_run(module=module, child=child, killall_fn=kill,
                    sleep_fn=sleep_fn, settle_s=0.02,
                    popen_override=popen, sup_sink=sup_holder)
    ok = (res.rc == 0
          and st["spawns"] == 1
          and st["pre_ok"]
          and st["count_at_spawn"] is not None
          and st["count_at_spawn"] >= 1
          and st["late_target"] is not None
          and st["count_at_return"] is not None
          and st["count_at_return"] - st["count_at_spawn"] >= 6
          and st["sup_alive_during_wait"] is True
          and len(sup_holder) == 1
          and not sup_holder[0].is_alive()
          and res.child._reaped)
    return ok, st, res


def test_a1_lifetime():
    orig_ok, orig_st, orig_res = lifetime_scenario(guard)
    check("A1 suppressor keeps firing for the whole child lifetime "
          "(>=6 killall passes after spawn while child.wait blocks)",
          orig_ok, f"st={orig_st} rc={orig_res.rc} "
                   f"reaped={orig_res.child._reaped} "
                   f"sup_alive_after="
                   f"{[s.is_alive() for s in orig_res.sup]} "
                   f"sup_len={len(orig_res.sup)}")
    check("A1 pre-spawn suppression pass happened before Popen "
          "(count_at_spawn>=1)", orig_st["count_at_spawn"] >= 1,
          f"count_at_spawn={orig_st['count_at_spawn']}")
    check("A1 suppressor thread is alive during the child wait",
          orig_st["sup_alive_during_wait"] is True)

    src = (PATCHES / "t489_usb_exclusivity_guard.py").read_text()
    needle = "rc = child.wait(timeout=timeout_s)"
    if src.count(needle) != 1:
        check("A1 mutant construction precondition", False,
              f"needle count={src.count(needle)}")
        return
    mutant_src = src.replace(
        needle,
        "suppressor.stop()\n            rc = child.wait(timeout=timeout_s)",
        1)
    mut = load_module_from_source("t490_guard_mut_stop_after_spawn",
                                  mutant_src)
    mut_ok, mut_st, mut_res = lifetime_scenario(mut)
    mutant("A1 guard mutant: suppressor stopped immediately after spawn",
           orig_ok and not mut_ok)
    check("A1 late-lifetime assertion fails on the stop-after-spawn mutant",
          not mut_ok, f"mut_st={mut_st} rc={mut_res.rc}")


# ---------------------------------------------------------------------------
# A2: daemon names + signal discipline (+ mutant drop ptpcamerad)
# ---------------------------------------------------------------------------
def killall_scenario(module):
    recorded = []

    def fake_run(cmd, **kwargs):
        recorded.append({"argv": list(cmd), "kwargs": dict(kwargs)})
        return types.SimpleNamespace(returncode=0)

    real_run = module.subprocess.run
    module.subprocess.run = fake_run
    try:
        module.default_killall_fn(module.SUPPRESSED_NAMES)
        direct = list(recorded)
        sup = module.Suppressor(interval_s=0.01)
        sup.start()
        deadline = time.monotonic() + 1.0
        while len(recorded) < len(direct) + 4 and time.monotonic() < deadline:
            time.sleep(0.002)
        sup.stop()
    finally:
        module.subprocess.run = real_run
    restored = module.subprocess.run is real_run

    names = {c["argv"][2] for c in recorded}
    ok = (len(direct) == 2
          and direct[0]["argv"] == ["/usr/bin/killall", "-TERM", "icdd"]
          and direct[0]["kwargs"] == {
              "stdout": subprocess.DEVNULL,
              "stderr": subprocess.DEVNULL,
              "timeout": 2.0,
              "check": False}
          and direct[1]["argv"] == [
              "/usr/bin/killall", "-TERM", "ptpcamerad"]
          and direct[1]["kwargs"] == direct[0]["kwargs"]
          and len(recorded) >= 6
          and names == {"icdd", "ptpcamerad"}
          and all(c["argv"][0] == "/usr/bin/killall"
                  and c["argv"][1] == "-TERM"
                  and c["argv"][2] in ("icdd", "ptpcamerad")
                  for c in recorded)
          and all("sudo" not in " ".join(c["argv"]) for c in recorded)
          and all(s not in ("-KILL", "-9") for c in recorded
                  for s in c["argv"])
          and restored)
    return ok, {"direct": direct, "all": recorded, "restored": restored}


def test_a2_killall():
    ok, detail = killall_scenario(guard)
    check("A2 default killall: exact argv /usr/bin/killall -TERM "
          "{icdd,ptpcamerad}, DEVNULL, timeout 2.0, check=False; no sudo, "
          "no SIGKILL", ok, f"detail={detail}")
    check("A2 subprocess.run restored after the monkeypatch",
          detail["restored"])

    src = (PATCHES / "t489_usb_exclusivity_guard.py").read_text()
    needle = 'SUPPRESSED_NAMES = ("icdd", "ptpcamerad")'
    if src.count(needle) != 1:
        check("A2 mutant construction precondition", False,
              f"needle count={src.count(needle)}")
        return
    mut_src = src.replace(needle, 'SUPPRESSED_NAMES = ("icdd",)', 1)
    mut = load_module_from_source("t490_guard_mut_drop_ptpcamerad", mut_src)
    mut_ok, mut_detail = killall_scenario(mut)
    mutant("A2 guard mutant: ptpcamerad dropped from SUPPRESSED_NAMES",
           ok and not mut_ok)
    check("A2 ptpcamerad-target assertion fails on the mutant",
          not mut_ok, f"mut_detail={mut_detail}")


# ---------------------------------------------------------------------------
# A3: pre-clean with the real default settle_s=0.3
# ---------------------------------------------------------------------------
def test_a3_preclean_default_settle():
    kill = CountingKillall()
    st = {"count_at_spawn": None, "spawn_time": None, "spawns": 0}
    child = FakeChild(rc=0)

    def popen(argv, **kwargs):
        st["spawns"] += 1
        st["count_at_spawn"] = kill.count
        st["spawn_time"] = time.monotonic()
        child.stdout = kwargs.get("stdout")
        return child

    res = guard_run(child=child, killall_fn=kill, popen_override=popen,
                    settle_s=0.3)
    ok = (res.rc == 0 and st["spawns"] == 1
          and st["count_at_spawn"] is not None
          and st["count_at_spawn"] >= 1
          and kill.calls[0][2] < st["spawn_time"])
    check("A3 with settle_s=0.3 (real sleep) at least one killall pass "
          "completed before Popen", ok, f"st={st} calls={kill.calls}")


# ---------------------------------------------------------------------------
# A4: rc passthrough + teardown on every exit branch
# ---------------------------------------------------------------------------
def test_a4_rc_passthrough():
    for rc in (0, 1, 5, -15):
        res = guard_run(child=FakeChild(rc=rc), open_track=True)
        text = log_text(res)
        ok = (res.rc == rc
              and type(res.rc) is int
              and res.popen.call_count == 1
              and res.killpg == []
              and suppressor_dead(res)
              and res.child.wait_calls == [60.0]
              and res.child._reaped
              and res.log_bytes is not None
              and res.log_bytes.startswith(HEADER)
              and f"WRAPPER_RC={rc} in" in text
              and "GUARD: suppressor started" in text
              and console_handles_closed(res)
              and "WRAPPER: fake child output line" in console_text(res))
        check(f"A4 rc={rc}: returned verbatim, child reaped once, no group "
              f"signal, suppressor dead, console closed, header preserved",
              ok, f"rc={res.rc} wait={res.child.wait_calls} "
                  f"killpg={res.killpg} log={text!r}")
    # Py3 sys.exit(-15) -> POSIX shell status 241; non-zero, so the plan's
    # "any rc != 0 -> STOP" still catches it.
    child = subprocess.run(
        [sys.executable, "-B", "-c", "import sys; sys.exit(-15)"],
        capture_output=True)
    check("A4 documented: sys.exit(-15) becomes shell status 241 (still "
          "nonzero for the plan's any-rc!=0 STOP)", child.returncode == 241,
          f"returncode={child.returncode}")
    check("A4 documented: guard returns -15 (not remapped)", -15 != 0)


def test_a4_timeout_and_errors():
    res = guard_run(child=FakeChild(behavior="timeout_term_ok"),
                    timeout_s=0.01, open_track=True)
    ok = (res.rc == 99
          and res.killpg == [(res.child.pid, signal.SIGTERM)]
          and res.child.wait_calls == [0.01, 3.0]
          and res.child.poll_calls >= 1
          and res.child._reaped
          and suppressor_dead(res)
          and console_handles_closed(res)
          and "GUARD TIMEOUT" in log_text(res)
          and "WRAPPER_RC=" not in log_text(res))
    check("A4 timeout (child exits during grace): SIGTERM group only, no "
          "SIGKILL, rc=99, reaped, suppressor dead", ok,
          f"rc={res.rc} killpg={res.killpg} wait={res.child.wait_calls}")

    res = guard_run(child=FakeChild(behavior="timeout_term_kill"),
                    timeout_s=0.01, open_track=True)
    ok = (res.rc == 99
          and res.killpg == [(res.child.pid, signal.SIGTERM),
                             (res.child.pid, signal.SIGKILL)]
          and res.child.wait_calls == [0.01, 3.0, None]
          and res.child._reaped
          and suppressor_dead(res)
          and "SIGKILL" in log_text(res))
    check("A4 timeout (still alive after grace): TERM then KILL to the "
          "child group, rc=99, reaped", ok,
          f"rc={res.rc} killpg={res.killpg} wait={res.child.wait_calls}")

    res = guard_run(child=FakeChild(behavior="poll_exit"),
                    timeout_s=0.01, open_track=True)
    ok = (res.rc == 99 and res.killpg == []
          and res.child.poll_calls == 1
          and res.child.wait_calls == [0.01])
    check("A4 address/process mutant gate: poll() reports already-exited -> "
          "NO group signal (never killpg a reaped child)", ok,
          f"killpg={res.killpg} wait={res.child.wait_calls}")

    res = guard_run(child=FakeChild(behavior="poll_raise"),
                    timeout_s=0.01, open_track=True)
    ok = (res.rc == 99
          and res.killpg == [(res.child.pid, signal.SIGTERM)]
          and res.child.wait_calls == [0.01, 3.0]
          and res.child._reaped)
    check("A4 poll() raising still falls through to TERM and reaps "
          "(observed, BaseException-tolerant cleanup)", ok,
          f"killpg={res.killpg} wait={res.child.wait_calls}")

    res = guard_run(child=FakeChild(behavior="kbd"), open_track=True)
    ok = (res.rc == 130
          and res.killpg == [(res.child.pid, signal.SIGTERM)]
          and res.child.wait_calls == [60.0, 3.0]
          and res.child._reaped
          and suppressor_dead(res)
          and console_handles_closed(res)
          and "KeyboardInterrupt" in log_text(res)
          and "Traceback (most recent call last)" not in log_text(res))
    check("A4 KeyboardInterrupt in child.wait: rc=130, group TERM, child "
          "reaped, suppressor dead", ok,
          f"rc={res.rc} killpg={res.killpg} wait={res.child.wait_calls}")

    res = guard_run(child=FakeChild(behavior="exc"), open_track=True)
    text = log_text(res)
    ok = (res.rc == 98
          and res.killpg == [(res.child.pid, signal.SIGTERM)]
          and res.child.wait_calls == [60.0, 3.0]
          and res.child._reaped
          and suppressor_dead(res)
          and console_handles_closed(res)
          and "GUARD EXCEPTION RuntimeError: boom" in text
          and "Traceback (most recent call last)" in text
          and "GUARD EXCEPTION RuntimeError: boom" in console_text(res))
    check("A4 unexpected exception in child.wait: rc=98, traceback to "
          "log+console, group TERM, child reaped", ok,
          f"rc={res.rc} killpg={res.killpg} log={text!r}")

    res = guard_run(popen_raise=OSError("spawn failed"), open_track=True)
    text = log_text(res)
    ok = (res.rc == 98
          and res.popen.call_count == 1
          and res.killpg == []
          and res.child.wait_calls == []
          and suppressor_dead(res)
          and console_handles_closed(res)
          and "GUARD EXCEPTION OSError: spawn failed" in text
          and "Traceback (most recent call last)" in text)
    check("A4 popen_factory raising: rc=98, one spawn attempt, no killpg, "
          "suppressor dead, console closed, traceback", ok,
          f"rc={res.rc} popen={res.popen.call_count} log={text!r}")

    def settle_boom(sec):
        raise RuntimeError("settle boom")

    res = guard_run(sleep_fn=settle_boom, settle_s=0.02, open_track=True)
    text = log_text(res)
    ok = (res.rc == 98
          and res.popen.call_count == 0
          and res.killpg == []
          and suppressor_dead(res)
          and console_handles_closed(res)
          and "GUARD EXCEPTION RuntimeError: settle boom" in text
          and "Traceback (most recent call last)" in text)
    check("A4 exception before spawn (settle sleep raises): rc=98, zero "
          "spawns, suppressor dead, console closed", ok,
          f"rc={res.rc} popen={res.popen.call_count} log={text!r}")


# ---------------------------------------------------------------------------
# A5/A6: spawn exactly once + exact child invocation contract
# ---------------------------------------------------------------------------
def test_a5_a6_child_contract():
    res = guard_run(child=FakeChild(rc=0), open_track=True)
    call = res.popen.calls[0]
    argv = call["argv"]
    kw = call["kwargs"]
    stdout = kw.get("stdout")
    ok = (res.popen.call_count == 1
          and argv == [
              "/usr/local/bin/python3", "-B",
              "scripts/patches/t443_live_wrapper.py",
              "research/sessions/logs/guard.log"]
          and kw.get("stderr") is subprocess.STDOUT
          and kw.get("start_new_session") is True
          and kw.get("cwd") == res.root
          and stdout is not None
          and res.popen.stdout_open_at_call is True
          and stdout.closed  # guard closed the console handle in finally
          and getattr(stdout, "name", None) == res.console_path)
    check("A6 child argv exact (python3 -B wrapper log_rel verbatim), "
          "cwd set, stderr=STDOUT, start_new_session=True, stdout=fresh "
          "console handle", ok,
          f"argv={argv} kw_keys={sorted(kw)} stdout={stdout}")
    check("A6 guard emitted its own lines into the canonical log (append; "
          "header byte-prefix intact) and console",
          res.log_bytes is not None
          and res.log_bytes.startswith(HEADER)
          and "GUARD: suppressor started" in log_text(res)
          and "WRAPPER_RC=0 in" in log_text(res)
          and "WRAPPER_RC=0 in" in console_text(res)
          and "GUARD: suppressor started" in console_text(res))
    check("A5 spawn exactly once on the clean path",
          res.popen.call_count == 1)


# ---------------------------------------------------------------------------
# A7: pre-spawn refusals (path/address mutants)
# ---------------------------------------------------------------------------
def test_a7_refusals():
    # (a) wrapper SHA tampered
    res = guard_run(wrapper_bytes=b"not the pinned wrapper\n")
    check("A7 wrapper SHA tampered -> exit 2, no spawn/suppressor/killall, "
          "log untouched",
          assert_refusal(res, "GUARD REFUSAL: wrapper SHA-256",
                         log_unchanged=True),
          f"rc={res.rc} stdout={res.stdout!r}")

    def remove_wrapper(root, logs):
        (root / WRAPPER_REL).unlink()

    res = guard_run(prepare=remove_wrapper)
    check("A7 wrapper missing -> exit 2, no spawn/suppressor/killall, log "
          "untouched",
          assert_refusal(res, "GUARD REFUSAL: cannot hash wrapper",
                         log_unchanged=True),
          f"rc={res.rc} stdout={res.stdout!r}")

    # (b) canonical log missing / empty
    res = guard_run(log_bytes=None)
    check("A7 canonical log missing -> exit 2, no spawn/suppressor/killall",
          assert_refusal(res, "must already exist and be non-empty"),
          f"rc={res.rc} stdout={res.stdout!r}")
    res = guard_run(log_bytes=b"")
    check("A7 canonical log 0-byte -> exit 2, no spawn/suppressor/killall",
          assert_refusal(res, "must already exist and be non-empty"),
          f"rc={res.rc} stdout={res.stdout!r}")

    # (c) log path traversal / absolute / outside
    for rel, msg in (
        ("../x.log", "must not contain '..'"),
        ("/tmp/t490-guard-outside.log", "must be relative to the repo root"),
        ("research/sessions/logs/../outside.log", "must not contain '..'"),
        ("research/sessions/outside.log",
         "must resolve inside research/sessions/logs/"),
    ):
        res = guard_run(log_rel=rel)
        check(f"A7 log path mutant {rel!r} -> exit 2, nothing spawned",
              assert_refusal(res, msg), f"rc={res.rc} stdout={res.stdout!r}")

    # (d) console already exists
    res = guard_run(console_exists=True)
    check("A7 console path already exists -> exit 2, nothing spawned, "
          "pre-existing console untouched; refusal appended to canonical log",
          assert_refusal(res, "GUARD REFUSAL: console log",
                         expect_console=True)
          and res.console_bytes == b"PRE-EXISTING CONSOLE\n"
          and res.log_bytes.startswith(HEADER)
          and len(res.log_bytes) > len(HEADER),
          f"rc={res.rc} console={res.console_bytes!r}")

    # (e) console path traversal / absolute / outside / directory itself
    for rel, msg in (
        ("../con.log", "must not contain '..'"),
        ("/tmp/t490-guard-console.log", "must be relative to the repo root"),
        ("research/sessions/con.log",
         "must resolve inside research/sessions/logs/"),
        ("research/sessions/logs",
         "must resolve inside research/sessions/logs/"),
    ):
        res = guard_run(console_rel=rel)
        check(f"A7 console path mutant {rel!r} -> exit 2, nothing spawned",
              assert_refusal(res, msg), f"rc={res.rc} stdout={res.stdout!r}")

    # (f) symlink escapes.  resolve() is expected to block these.
    def symlink_log(root, logs):
        outside = root / "outside"
        outside.mkdir()
        target = outside / "target.log"
        target.write_bytes(b"OUTSIDE SECRET\n")
        (logs / "escape.log").symlink_to(target)
        return {"target": target}

    def post_log(root, logs, prep):
        target = prep["target"]
        return {"exists": target.exists(),
                "bytes": target.read_bytes() if target.exists() else None}

    res = guard_run(log_rel="research/sessions/logs/escape.log",
                    prepare=symlink_log, post=post_log)
    ok = (assert_refusal(res, "must resolve inside research/sessions/logs/")
          and res.post_info["exists"]
          and res.post_info["bytes"] == b"OUTSIDE SECRET\n")
    check("A7 symlink escape: log symlink inside logs/ pointing OUTSIDE is "
          "refused (resolve()-based), outside file unchanged", ok,
          f"rc={res.rc} stdout={res.stdout!r} post={res.post_info}")

    def symlink_console(root, logs):
        outside = root / "outside"
        outside.mkdir()
        target = outside / "new-console.log"
        (logs / "con-escape.log").symlink_to(target)
        return {"target": target}

    def post_console(root, logs, prep):
        return {"exists": prep["target"].exists()}

    res = guard_run(console_rel="research/sessions/logs/con-escape.log",
                    prepare=symlink_console, post=post_console)
    ok = (assert_refusal(res, "must resolve inside research/sessions/logs/")
          and not res.post_info["exists"])
    check("A7 symlink escape: console symlink pointing OUTSIDE is refused; "
          "outside target not created", ok,
          f"rc={res.rc} stdout={res.stdout!r} post={res.post_info}")

    # control: a symlink INSIDE logs/ to another file inside logs/ is
    # accepted by _resolve_inside_logs (not an escape).
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        logs = stage_guard_repo(root)
        (logs / "real.log").write_bytes(HEADER)
        (logs / "inside-link.log").symlink_to(logs / "real.log")
        cand, err = guard._resolve_inside_logs(
            root, "research/sessions/logs/inside-link.log")
        check("A7 control: intra-logs symlink is accepted by "
              "_resolve_inside_logs (resolve keeps it inside)",
              err is None and cand is not None
              and cand == (root / "research/sessions/logs/real.log").resolve(),
              f"err={err} cand={cand}")

    # case-folding probe (APFS): on this host resolve() preserves the
    # spelled case, so a case-variant path is REFUSED (fail-closed).
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        logs = stage_guard_repo(root)
        (logs / "CaseTest.log").write_bytes(HEADER)
        cand, err = guard._resolve_inside_logs(
            root, "Research/Sessions/Logs/CaseTest.log")
        safe = (err is not None) or (
            cand is not None
            and (root / "research" / "sessions" / "logs") in cand.parents)
        note("A7 APFS case-variant resolve probe",
             f"refused={err is not None} err={err!r} cand={cand} "
             f"(safe={safe})")
        check("A7 case-variant path is safe (refused or resolves inside "
              "logs/)", safe)


# ---------------------------------------------------------------------------
# A8: guard CLI positional semantics
# ---------------------------------------------------------------------------
def test_a8_cli():
    calls = []

    def stub(*args, **kwargs):
        calls.append((args, kwargs))
        return 77

    real = guard.run_guard
    guard.run_guard = stub
    try:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = guard.main(["logrel", "conrel"])
        ok = (rc == 77 and len(calls) == 1
              and calls[-1][0] == ("logrel", "conrel")
              and calls[-1][1] == {"timeout_s": 3600}
              and type(calls[-1][1]["timeout_s"]) is int)
        check("A8 main([log,con]) -> run_guard(log,con,timeout_s=3600) "
              "default, rc passthrough", ok,
              f"rc={rc} calls={calls}")

        before = len(calls)
        for argv, msg in (
            (["logrel"], "usage: t489_usb_exclusivity_guard.py"),
            ([], "usage: t489_usb_exclusivity_guard.py"),
            (["a", "b", "c", "d"], "usage: t489_usb_exclusivity_guard.py"),
            (["a", "b", "bad"], "bad timeout_s"),
        ):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                r = guard.main(argv)
            check(f"A8 main({argv!r}) -> 2 without run_guard",
                  r == 2 and len(calls) == before and msg in out.getvalue(),
                  f"rc={r} stdout={out.getvalue()!r}")

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            r = guard.main(["a", "b", "90"])
        ok = (r == 77 and calls[-1][1]["timeout_s"] == 90
              and type(calls[-1][1]["timeout_s"]) is int)
        check("A8 main([a,b,90]) -> timeout_s=90 (int)", ok,
              f"rc={r} calls={calls[-1]}")

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            r = guard.main(["a", "b", "90.5"])
        ok = (r == 77 and calls[-1][1]["timeout_s"] == 90.5
              and type(calls[-1][1]["timeout_s"]) is float)
        check("A8 main([a,b,90.5]) -> timeout_s=90.5 (float)", ok,
              f"rc={r} calls={calls[-1]}")

        # edge probes (recorded, not required by the plan CLI)
        before = len(calls)
        try:
            guard.main(["a", "b", "inf"])
            inf_result = "returned"
        except OverflowError as exc:
            inf_result = f"OverflowError: {exc}"
        note("A8 guard --timeout inf behavior", inf_result)
        check("A8 inf timeout never calls run_guard",
              len(calls) == before, f"calls={calls[before:]}")

        before = len(calls)
        r = guard.main(["a", "b", "nan"])
        note("A8 guard --timeout nan behavior", f"returned {r}")
        check("A8 nan timeout returns 2 without run_guard",
              r == 2 and len(calls) == before)
    finally:
        guard.run_guard = real


# ---------------------------------------------------------------------------
# Smoke fakes / harness
# ---------------------------------------------------------------------------
def build_stack(*, guard_return=True, guard_exc=None, guard_sleep=0.0,
                reconnect_exc=None, close_session_exc=None, close_exc=None,
                close_session_sleep=0.0, close_sleep=0.0):
    events = []
    counts = {"load_driver": 0, "suppressor_enter": 0, "suppressor_exit": 0}
    inners = []
    kill = []

    class FakeIO:
        def __init__(self, link):
            self._link = link

        def generation(self):
            return getattr(self._link, "generation", 0)

    class FakeLink:
        def __init__(self, **kwargs):
            events.append(("Link", kwargs))
            self.kwargs = kwargs
            self.generation = 0

        def reconnect(self, reason):
            events.append(("reconnect", reason,
                           inners[-1].is_alive() if inners else None))
            if reconnect_exc is not None:
                raise reconnect_exc

        def close_session(self):
            events.append(("close_session",))
            if close_session_sleep:
                time.sleep(close_session_sleep)
            if close_session_exc is not None:
                raise close_session_exc

        def close(self):
            events.append(("close",))
            if close_sleep:
                time.sleep(close_sleep)
            if close_exc is not None:
                raise close_exc

        def __getattr__(self, name):
            if name.startswith("__"):
                raise AttributeError(name)
            events.append(("UNEXPECTED_LINK_OP", name))
            raise AssertionError(f"unexpected Link operation {name}")

    writer = types.SimpleNamespace(PtpUsb=object())
    io_holder = {}

    def make_io(link):
        io = FakeIO(link)
        io_holder["io"] = io
        events.append(("ZpLinkIO", link, io))
        return io

    def load_writer():
        events.append(("load_writer",))
        return writer

    mod = types.SimpleNamespace(
        _load_writer=load_writer,
        Link=FakeLink,
        _ZpLinkIO=make_io,
        _usb_port_reset=object(),
    )

    def load_module():
        events.append(("load_module",))
        return mod

    def guard_fn(mod_arg, io_arg, print_fn=None):
        events.append(("guard", mod_arg, io_arg, print_fn))
        if guard_sleep:
            time.sleep(guard_sleep)
        if guard_exc is not None:
            raise guard_exc
        return guard_return

    driver = types.SimpleNamespace(_load_module=load_module, guard=guard_fn)

    def load_driver_fn():
        counts["load_driver"] += 1
        events.append(("load_driver",))
        return driver

    class TracedSup:
        def __init__(self, inner):
            self.inner = inner

        def __enter__(self):
            counts["suppressor_enter"] += 1
            events.append(("suppressor_enter",))
            self.inner.__enter__()
            return self

        def __exit__(self, *a):
            r = self.inner.__exit__(*a)
            counts["suppressor_exit"] += 1
            events.append(("suppressor_exit",))
            return r

        def is_alive(self):
            return self.inner.is_alive()

    def suppressor_factory():
        inner = smoke.Suppressor(
            killall_fn=lambda n, t: kill.append((tuple(n), t)),
            interval_s=0.01)
        inners.append(inner)
        return TracedSup(inner)

    return {
        "events": events, "counts": counts, "inners": inners, "kill": kill,
        "load_driver_fn": load_driver_fn,
        "suppressor_factory": suppressor_factory,
        "mod": mod, "writer": writer, "io_holder": io_holder,
        "driver": driver,
    }


def stage_smoke_repo(root, driver_text=None):
    for rel in (WRAPPER_REL, DRIVER_REL, PAYLOAD_REL, WRITE_REL):
        dst = root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO / rel, dst)
    if driver_text is not None:
        (root / DRIVER_REL).write_text(driver_text)
    logs = root / "research" / "sessions" / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    return logs


def smoke_case(*, module=smoke, driver_text=None, auto_driver_hash=False,
               hash_map=None, log_bytes=HEADER, log_rel=None,
               timeout_s=120.0, stack_kwargs=None, load_driver_fn=None,
               suppressor_factory=None):
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        logs = stage_smoke_repo(root, driver_text=driver_text)
        if log_bytes is not None:
            (logs / "smoke.log").write_bytes(log_bytes)
        if log_rel is None:
            log_rel = "research/sessions/logs/smoke.log"
        effective_hash_map = dict(hash_map or {})
        if auto_driver_hash:
            effective_hash_map[DRIVER_REL] = sha256_file(root / DRIVER_REL)
        stack = None
        if stack_kwargs is not None:
            stack = build_stack(**stack_kwargs)
            if load_driver_fn is None:
                load_driver_fn = stack["load_driver_fn"]
            if suppressor_factory is None:
                suppressor_factory = stack["suppressor_factory"]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = module.run_smoke(
                log_rel, repo_root=root, timeout_s=timeout_s,
                load_driver_fn=load_driver_fn,
                suppressor_factory=suppressor_factory,
                hash_map=effective_hash_map)
        log_path = logs / "smoke.log"
        return types.SimpleNamespace(
            rc=rc, stdout=out.getvalue(), stack=stack,
            log_bytes=log_path.read_bytes() if log_path.exists() else None)


def smoke_log(res):
    return (res.log_bytes or b"").decode("utf-8", "replace")


SMOKE_PASS = ("SMOKE PASS: OpenSession + BRN GUARD PASS + "
              "CloseSession/USB close clean")


def stack_names(stack):
    return [e[0] for e in stack["events"]]


# ---------------------------------------------------------------------------
# B1: pin gates before USB/suppressor/driver load (+ SHA/AST mutants)
# ---------------------------------------------------------------------------
def test_b1_pins():
    check("B1 real repo check_pins(REPO) == [] (read-only, all four SHA + "
          "driver AST pass)", smoke.check_pins(REPO) == [],
          f"failures={smoke.check_pins(REPO)}")

    for rel in (WRAPPER_REL, DRIVER_REL, PAYLOAD_REL, WRITE_REL):
        res = smoke_case(hash_map={rel: "0" * 64}, stack_kwargs={})
        st = res.stack
        ok = (res.rc == 2
              and st["counts"]["load_driver"] == 0
              and st["counts"]["suppressor_enter"] == 0
              and st["events"] == []
              and "SMOKE PIN FAIL" in smoke_log(res)
              and rel in smoke_log(res)
              and res.log_bytes.startswith(HEADER))
        check(f"B1 SHA mutant gate: {rel} tampered -> exit 2 before "
              f"load_driver/suppressor/Link", ok,
              f"rc={res.rc} counts={st['counts']} "
              f"events={st['events']} log={smoke_log(res)!r}")

    real_driver = (REPO / DRIVER_REL).read_text()
    ast_cases = {
        "SESSION_APPROVED = True":
            (real_driver.replace("SESSION_APPROVED = False",
                                 "SESSION_APPROVED = True", 1),
             "expected exactly [False]"),
        "duplicate False then True":
            (real_driver + "\nSESSION_APPROVED = True\n",
             "expected exactly [False]"),
        "duplicate True then False":
            ("SESSION_APPROVED = True\n" + real_driver,
             "expected exactly [False]"),
        "GO_REQUIRED changed":
            (real_driver.replace(
                'GO_REQUIRED = "OWNER-GO-T443-DRYRUN"',
                'GO_REQUIRED = "OTHER-GO"', 1),
             "expected exactly ['OWNER-GO-T443-DRYRUN']"),
        "GO_REQUIRED non-constant":
            (real_driver.replace(
                'GO_REQUIRED = "OWNER-GO-T443-DRYRUN"',
                'GO_REQUIRED = "OWNER-" + "GO-T443-DRYRUN"', 1),
             "<non-constant>"),
        "SESSION_APPROVED non-constant":
            (real_driver.replace("SESSION_APPROVED = False",
                                 "SESSION_APPROVED = bool(0)", 1),
             "<non-constant>"),
    }
    for name, (text, msg) in ast_cases.items():
        changed = text != real_driver
        res = smoke_case(driver_text=text, auto_driver_hash=True,
                         stack_kwargs={})
        st = res.stack
        ok = (changed and res.rc == 2
              and st["counts"]["load_driver"] == 0
              and st["counts"]["suppressor_enter"] == 0
              and st["events"] == []
              and "driver AST" in smoke_log(res)
              and msg in smoke_log(res))
        check(f"B1 driver-AST mutant ({name}) -> exit 2 before "
              f"load_driver/suppressor/Link", ok,
              f"changed={changed} rc={res.rc} log={smoke_log(res)!r}")


def driver_ast_result(text):
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / DRIVER_REL).parent.mkdir(parents=True)
        (root / DRIVER_REL).write_text(text)
        return smoke.check_driver_ast(root)


def test_b1_ast_semantics():
    real = (REPO / DRIVER_REL).read_text()
    check("B1 AST semantics: real driver -> exactly one constant "
          "SESSION_APPROVED=False and GO_REQUIRED literal",
          smoke.check_driver_ast(REPO) is None)

    # Required mutants already covered above; now document exact
    # semantics/loopholes (SHA pin is the primary gate in live runs).
    probes = {
        "SESSION_APPROVED = 0 (0 == False in list equality)":
            real.replace("SESSION_APPROVED = False",
                         "SESSION_APPROVED = 0", 1),
        "AnnAssign SESSION_APPROVED: bool = True appended":
            real + "\nSESSION_APPROVED: bool = True\n",
        "AugAssign SESSION_APPROVED += True appended":
            real + "\nSESSION_APPROVED += True\n",
        "subscript globals()['SESSION_APPROVED'] = True appended":
            real + "\nglobals()['SESSION_APPROVED'] = True\n",
    }
    for name, text in probes.items():
        changed = text != real
        result = driver_ast_result(text)
        note(f"B1 AST loophole probe: {name}",
             f"changed={changed} check_driver_ast={result!r} "
             f"(None means the AST gate ACCEPTS it)")
        if name.startswith("SESSION_APPROVED = 0"):
            check("B1 AST loophole confirmed: SESSION_APPROVED = 0 passes "
                  "the AST gate (0 == False)", result is None)

    # Show the runtime identity semantics the AST check does not model.
    ns = {}
    exec("SESSION_APPROVED = 0", ns)
    check("B1 loophole consequence: 0 is not False (driver uses "
          "'is False')", ns["SESSION_APPROVED"] is not False)
    ns = {}
    exec("SESSION_APPROVED = False\nSESSION_APPROVED: bool = True", ns)
    check("B1 loophole consequence: AnnAssign leaves runtime True",
          ns["SESSION_APPROVED"] is True)
    ns = {}
    exec("SESSION_APPROVED = False\nSESSION_APPROVED += True", ns)
    check("B1 loophole consequence: AugAssign leaves runtime truthy",
          bool(ns["SESSION_APPROVED"]))
    ns = {}
    exec("SESSION_APPROVED = False\n"
         "globals()['SESSION_APPROVED'] = True", ns)
    check("B1 loophole consequence: subscript globals() write leaves "
          "runtime True", ns["SESSION_APPROVED"] is True)


# ---------------------------------------------------------------------------
# B2: smoke orchestration, order, retries, closes, pass/fail lines
# ---------------------------------------------------------------------------
def expected_clean_events():
    return ["suppressor_enter", "load_driver", "load_module", "load_writer",
            "Link", "ZpLinkIO", "reconnect", "guard", "close_session",
            "close", "suppressor_exit"]


def test_b2_clean():
    res = smoke_case(stack_kwargs={})
    st = res.stack
    names = stack_names(st)
    link_event = [e for e in st["events"] if e[0] == "Link"][0]
    kw = link_event[1]
    io_event = [e for e in st["events"] if e[0] == "ZpLinkIO"][0]
    guard_event = [e for e in st["events"] if e[0] == "guard"][0]
    recon_event = [e for e in st["events"] if e[0] == "reconnect"][0]
    text = smoke_log(res)
    ok = (res.rc == 0
          and names == expected_clean_events()
          and set(kw) == {"factory", "port_reset", "log_fn", "retries"}
          and kw["retries"] == 1
          and kw["factory"] is st["writer"].PtpUsb
          and kw["port_reset"] is st["mod"]._usb_port_reset
          and callable(kw["log_fn"])
          and recon_event[1] == "pre-A0 read-only smoke test"
          and recon_event[2] is True  # suppressor alive during reconnect
          and guard_event[1] is st["mod"]
          and guard_event[2] is io_event[2]
          and callable(guard_event[3])
          and st["counts"]["load_driver"] == 1
          and st["counts"]["suppressor_enter"] == 1
          and st["counts"]["suppressor_exit"] == 1
          and len(st["inners"]) == 1
          and not st["inners"][0].is_alive()
          and res.log_bytes.startswith(HEADER)
          and SMOKE_PASS in text.splitlines()
          and "SMOKE PINS PASS" in text
          and text.index(SMOKE_PASS) > len(HEADER))
    check("B2 clean smoke: exact order suppressor->load->Link(retries=1)->"
          "reconnect->guard->close_session->close->suppressor exit; PASS "
          "line; header preserved", ok,
          f"rc={res.rc} names={names} kw={ {k: kw[k] for k in kw if k != 'log_fn'} } "
          f"counts={st['counts']} log={text!r}")

    check("B2 no camera operation beyond guard/reconnect/close_session/"
          "close (fake Link trap not hit)",
          "UNEXPECTED_LINK_OP" not in names)

    # retries mutant
    src = (PATCHES / "t489_ptp_smoke.py").read_text()
    needle = "retries=1,"
    if src.count(needle) != 1:
        check("B2 retries mutant construction precondition", False,
              f"needle count={src.count(needle)}")
        return
    mut = load_module_from_source(
        "t490_smoke_mut_retries3",
        src.replace(needle, "retries=3,", 1))
    mut_res = smoke_case(module=mut, stack_kwargs={})
    mut_kw = [e for e in mut_res.stack["events"] if e[0] == "Link"][0][1]
    orig_ok = kw["retries"] == 1
    mut_ok = mut_kw["retries"] == 1
    mutant("B2 smoke mutant: Link(retries=3)", orig_ok and not mut_ok)
    check("B2 retries==1 assertion fails on the retries=3 mutant",
          not mut_ok, f"mutant_retries={mut_kw['retries']}")


def test_b2_failure_paths():
    res = smoke_case(stack_kwargs={"guard_return": False})
    st = res.stack
    text = smoke_log(res)
    ok = (res.rc == 1
          and stack_names(st) == expected_clean_events()
          and "SMOKE FAIL: RuntimeError: brn_guard returned False" in text
          and SMOKE_PASS not in text.splitlines()
          and not st["inners"][0].is_alive())
    check("B2 driver.guard False -> rc=1, SMOKE FAIL, PASS absent, both "
          "closes still called, suppressor stopped", ok,
          f"rc={res.rc} names={stack_names(st)} log={text!r}")

    for label, exc, msg in (
        ("RuntimeError LinkLost",
         RuntimeError("no session after 1 attempts: [Errno 13] "
                      "Access denied"), "SMOKE FAIL: RuntimeError:"),
        # OSError(13, ...) instantiates as PermissionError on CPython;
        # accept either spelling of the same errno-13 failure.
        ("OSError/PermissionError Errno 13", OSError(13, "Access denied"),
         "SMOKE FAIL: PermissionError:"),
    ):
        res = smoke_case(stack_kwargs={"reconnect_exc": exc})
        st = res.stack
        text = smoke_log(res)
        names = stack_names(st)
        ok = (res.rc == 1
              and "guard" not in names
              and names[-3:] == ["close_session", "close",
                                 "suppressor_exit"]
              and msg in text
              and "[Errno 13] Access denied" in text
              and SMOKE_PASS not in text.splitlines())
        check(f"B2 reconnect raises {label} -> rc=1, guard NOT called, "
              f"both closes still called", ok,
              f"rc={res.rc} names={names} log={text!r}")

    res = smoke_case(stack_kwargs={"guard_exc": ValueError("guard boom")})
    st = res.stack
    text = smoke_log(res)
    ok = (res.rc == 1
          and stack_names(st)[-3:] == ["close_session", "close",
                                       "suppressor_exit"]
          and "SMOKE FAIL: ValueError: guard boom" in text
          and SMOKE_PASS not in text.splitlines())
    check("B2 driver.guard raises -> rc=1, both closes called, PASS absent",
          ok, f"rc={res.rc} log={text!r}")

    res = smoke_case(stack_kwargs={
        "close_session_exc": RuntimeError("close_session boom")})
    text = smoke_log(res)
    ok = (res.rc == 0
          and "SMOKE NOTE: close_session raised RuntimeError: "
              "close_session boom" in text
          and SMOKE_PASS in text.splitlines()
          and stack_names(res.stack).count("close") == 1)
    check("B2 close_session exception is logged (SMOKE NOTE) and does not "
          "mask an otherwise-clean pass", ok,
          f"rc={res.rc} log={text!r}")

    res = smoke_case(stack_kwargs={"close_exc": RuntimeError("close boom")})
    text = smoke_log(res)
    ok = (res.rc == 0
          and "SMOKE NOTE: close raised RuntimeError: close boom" in text
          and SMOKE_PASS in text.splitlines())
    check("B2 close exception is logged and does not mask the pass", ok,
          f"rc={res.rc} log={text!r}")


def test_b2_log_path_gates():
    for kwargs, msg, label in (
        ({"log_bytes": None}, "must already exist and be non-empty",
         "missing"),
        ({"log_bytes": b""}, "must already exist and be non-empty",
         "0-byte"),
        ({"log_rel": "../outside.log"}, "must not contain '..'", "traversal"),
    ):
        res = smoke_case(stack_kwargs={}, **kwargs)
        st = res.stack
        ok = (res.rc == 2
              and st["counts"]["load_driver"] == 0
              and st["counts"]["suppressor_enter"] == 0
              and st["events"] == []
              and "SMOKE PIN FAIL" in res.stdout
              and msg in res.stdout)
        check(f"B2 smoke log gate ({label}) -> exit 2 before any driver/"
              f"suppressor/Link", ok,
              f"rc={res.rc} stdout={res.stdout!r}")


# ---------------------------------------------------------------------------
# B3: timeout semantics
# ---------------------------------------------------------------------------
def test_b3_timeout():
    old = signal.getsignal(signal.SIGALRM)
    try:
        try:
            with smoke._time_limit(0.05):
                time.sleep(0.3)
            raised = False
        except TimeoutError as exc:
            raised = True
            exc_text = str(exc)
        check("B3 _time_limit raises TimeoutError when the body overruns "
              "its budget", raised and "smoke exceeded 0.05s budget"
              in exc_text, f"raised={raised}")
        check("B3 _time_limit disarms the real itimer on unwind",
              signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0),
              f"itimer={signal.getitimer(signal.ITIMER_REAL)}")
        check("B3 _time_limit restores the previous SIGALRM handler",
              signal.getsignal(signal.SIGALRM) is old)
    finally:
        signal.signal(signal.SIGALRM, old)
        signal.setitimer(signal.ITIMER_REAL, 0)

    # Recording fake signal module: last setitimer call must be 0.
    class FakeSignal:
        SIGALRM = signal.SIGALRM
        ITIMER_REAL = signal.ITIMER_REAL

        def __init__(self):
            self.calls = []

        def getsignal(self, s):
            return signal.getsignal(s)

        def signal(self, s, h):
            return signal.signal(s, h)

        def setitimer(self, which, val):
            self.calls.append((which, val))
            return (0.0, 0.0)

    fake = FakeSignal()
    real_signal = smoke.signal
    smoke.signal = fake
    try:
        with smoke._time_limit(0.05):
            pass
    finally:
        smoke.signal = real_signal
    check("B3 _time_limit disarms (setitimer 0) via the recording fake; "
          "first call arms 0.05",
          fake.calls[0] == (signal.ITIMER_REAL, 0.05)
          and fake.calls[-1] == (signal.ITIMER_REAL, 0.0),
          f"calls={fake.calls}")

    # Negative timeout probe: current code catches ItimerError/ValueError
    # from setitimer and leaves the raised handler installed (installed
    # stays False).  Recorded as a Low finding, not a plan blocker.
    old = signal.getsignal(signal.SIGALRM)
    try:
        with smoke._time_limit(-5):
            pass
        after = signal.getsignal(signal.SIGALRM)
        note("B3 _time_limit(-5) probe",
             f"handler_restored={after is old} "
             f"itimer={signal.getitimer(signal.ITIMER_REAL)} "
             f"(negative timeout silently disables the budget)")
    finally:
        signal.signal(signal.SIGALRM, old)
        signal.setitimer(signal.ITIMER_REAL, 0)
    old = signal.getsignal(signal.SIGALRM)
    try:
        with smoke._time_limit(float("nan")):
            pass
        after = signal.getsignal(signal.SIGALRM)
        note("B3 _time_limit(nan) probe",
             f"handler_restored={after is old} "
             f"itimer={signal.getitimer(signal.ITIMER_REAL)}")
    finally:
        signal.signal(signal.SIGALRM, old)
        signal.setitimer(signal.ITIMER_REAL, 0)

    # End-to-end: timeout while driver.guard sleeps -> rc 1, closes, stop.
    t0 = time.monotonic()
    res = smoke_case(stack_kwargs={"guard_sleep": 0.3}, timeout_s=0.05)
    elapsed = time.monotonic() - t0
    st = res.stack
    text = smoke_log(res)
    ok = (res.rc == 1
          and "SMOKE FAIL: TimeoutError: smoke exceeded 0.05s budget"
              in text
          and stack_names(st)[-3:] == ["close_session", "close",
                                       "suppressor_exit"]
          and not st["inners"][0].is_alive()
          and SMOKE_PASS not in text.splitlines()
          and elapsed < 1.5)
    check("B3 run_smoke timeout: catches TimeoutError, closes session+link, "
          "rc=1, suppressor stopped", ok,
          f"rc={res.rc} elapsed={elapsed:.3f} names={stack_names(st)} "
          f"log={text!r}")

    # FINDING probe: the inner finally catches Exception around the two
    # closes; a SIGALRM TimeoutError delivered during close_session is
    # swallowed as a SMOKE NOTE while `passed` stays True -> rc 0 + PASS.
    res = smoke_case(stack_kwargs={"close_session_sleep": 0.3},
                     timeout_s=0.05)
    text = smoke_log(res)
    observed = (res.rc == 0
                and "SMOKE NOTE: close_session raised TimeoutError" in text
                and SMOKE_PASS in text.splitlines())
    check("B3 FINDING (Low): a TimeoutError firing inside close_session is "
          "swallowed by the best-effort close handler; run_smoke still "
          "returns 0 and prints SMOKE PASS (teardown-window overrun not "
          "fatal)", observed,
          f"rc={res.rc} names={stack_names(res.stack)} log={text!r}")


# ---------------------------------------------------------------------------
# B4: smoke AST audit + primary-source PTP contract (+ mutants)
# ---------------------------------------------------------------------------
FORBIDDEN_CALLS = {"write16", "read16", "trigger", "arm", "run_round",
                   "real_run", "cmd", "write"}


def audit_smoke_ast(text):
    tree = ast.parse(text)
    bad = []
    base_attrs = {"link": set(), "driver": set(), "mod": set(),
                  "writer": set()}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        if isinstance(f, ast.Name):
            if f.id in FORBIDDEN_CALLS:
                bad.append(("name", f.id, node.lineno))
        elif isinstance(f, ast.Attribute):
            if f.attr in FORBIDDEN_CALLS:
                bad.append(("attr", f.attr, node.lineno))
            if isinstance(f.value, ast.Name) and f.value.id in base_attrs:
                base_attrs[f.value.id].add(f.attr)
    ints = [n.value for n in ast.walk(tree)
            if isinstance(n, ast.Constant)
            and isinstance(n.value, int) and not isinstance(n.value, bool)]
    op_literals = sorted({v for v in ints if 0x1021 <= v <= 0x1027})
    return {"bad": bad, "base_attrs": base_attrs,
            "op_literals": op_literals}


def parse_primary_payload(text):
    tree = ast.parse(text)
    out = {}
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name) and t.id == "OP_OPEN":
                    out["op_open"] = (node.value.value
                                      if isinstance(node.value, ast.Constant)
                                      else None)
    link = next(n for n in tree.body
                if isinstance(n, ast.ClassDef) and n.name == "Link")
    open_fn = next(n for n in link.body
                   if isinstance(n, ast.FunctionDef) and n.name == "_open")
    open_calls = [n for n in ast.walk(open_fn)
                  if isinstance(n, ast.Call)
                  and isinstance(n.func, ast.Attribute)
                  and n.func.attr == "cmd"]
    out["link_open_calls"] = len(open_calls)
    out["link_open_op_args"] = [
        ast.unparse(c.args[0]) if c.args else None for c in open_calls]
    out["link_open_read_reply"] = any(
        isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
        and n.func.attr == "read_reply" for n in ast.walk(open_fn))
    recon = next(n for n in link.body
                 if isinstance(n, ast.FunctionDef) and n.name == "reconnect")
    out["reconnect_open_calls"] = sum(
        1 for n in ast.walk(recon)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
        and n.func.attr == "_open")

    z = next(n for n in tree.body
             if isinstance(n, ast.ClassDef) and n.name == "_ZpLinkIO")
    cmd_data = next(n for n in z.body
                    if isinstance(n, ast.FunctionDef)
                    and n.name == "cmd_data")
    whitelist = None
    for n in ast.walk(cmd_data):
        if (isinstance(n, ast.If) and isinstance(n.test, ast.Compare)
                and len(n.test.ops) == 1
                and isinstance(n.test.ops[0], ast.NotIn)
                and isinstance(n.test.left, ast.Name)
                and n.test.left.id == "op"):
            comp = n.test.comparators[0]
            if isinstance(comp, ast.Tuple):
                whitelist = tuple(e.value for e in comp.elts
                                  if isinstance(e, ast.Constant))
    out["cmd_data_whitelist"] = whitelist
    out["cmd_data_raises"] = any(
        isinstance(n, ast.Raise) for n in ast.walk(cmd_data))

    bg = next(n for n in tree.body
              if isinstance(n, ast.FunctionDef) and n.name == "brn_guard")
    io_ops = []
    io_methods = set()
    for n in ast.walk(bg):
        if (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                and isinstance(n.func.value, ast.Name)
                and n.func.value.id == "io"):
            io_methods.add(n.func.attr)
            if n.func.attr == "cmd_data" and n.args \
                    and isinstance(n.args[0], ast.Constant):
                io_ops.append(n.args[0].value)
    out["brn_guard_ops"] = io_ops
    out["brn_guard_io_methods"] = io_methods
    return out


def parse_primary_write(text):
    tree = ast.parse(text)
    ptp = next(n for n in tree.body
               if isinstance(n, ast.ClassDef) and n.name == "PtpUsb")
    cs = next(n for n in ptp.body
              if isinstance(n, ast.FunctionDef) and n.name == "close_session")
    close_ops = [
        n.args[0].value for n in ast.walk(cs)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
        and n.func.attr == "cmd" and n.args
        and isinstance(n.args[0], ast.Constant)]
    close = next(n for n in ptp.body
                 if isinstance(n, ast.FunctionDef) and n.name == "close")
    dispose = any(
        isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
        and n.func.attr == "dispose_resources" for n in ast.walk(close))
    return {"close_session_ops": close_ops, "close_dispose": dispose}


def test_b4_static_and_primary():
    smoke_src = (PATCHES / "t489_ptp_smoke.py").read_text()
    audit = audit_smoke_ast(smoke_src)
    check("B4 smoke AST: no forbidden call name/attribute "
          "{write16,read16,trigger,arm,run_round,real_run,cmd,write}",
          audit["bad"] == [], f"bad={audit['bad']}")
    check("B4 smoke AST: no integer literal in 0x1021..0x1027",
          audit["op_literals"] == [], f"ops={audit['op_literals']}")
    check("B4 smoke AST: link calls exactly "
          "{reconnect,close_session,close}",
          audit["base_attrs"]["link"] ==
          {"reconnect", "close_session", "close"},
          f"link={audit['base_attrs']['link']}")
    check("B4 smoke AST: driver calls exactly {guard,_load_module}",
          audit["base_attrs"]["driver"] == {"guard", "_load_module"},
          f"driver={audit['base_attrs']['driver']}")
    check("B4 smoke AST: mod calls exactly "
          "{_load_writer,Link,_ZpLinkIO}",
          audit["base_attrs"]["mod"] ==
          {"_load_writer", "Link", "_ZpLinkIO"},
          f"mod={audit['base_attrs']['mod']}")
    check("B4 smoke AST: writer makes no calls", not audit["base_attrs"]["writer"],
          f"writer={audit['base_attrs']['writer']}")

    injected = smoke_src + (
        "\ndef _t490_injected(io):\n"
        "    io.write16(0x1027, [0, 0, 0, 0])\n"
        "    read16(0x1021)\n")
    inj_audit = audit_smoke_ast(injected)
    check("B4 negative control: AST auditor detects injected write16/read16 "
          "and 0x1021/0x1027 literals",
          any(x[1] == "write16" for x in inj_audit["bad"])
          and any(x[1] == "read16" for x in inj_audit["bad"])
          and inj_audit["op_literals"] == [0x1021, 0x1027],
          f"injected={inj_audit}")

    # Primary source contract (hash-pinned files read-only).
    payload_text = (REPO / PAYLOAD_REL).read_text()
    write_text = (REPO / WRITE_REL).read_text()
    info = parse_primary_payload(payload_text)
    winfo = parse_primary_write(write_text)
    check("B4 PRIMARY sidc-payload: OP_OPEN == 0x1002",
          info.get("op_open") == 0x1002, f"op_open={info.get('op_open')}")
    check("B4 PRIMARY Link._open: one p.cmd(OP_OPEN,[1]) + read_reply",
          info["link_open_calls"] == 1
          and info["link_open_op_args"] == ["OP_OPEN"]
          and info["link_open_read_reply"],
          f"calls={info['link_open_calls']} args={info['link_open_op_args']}")
    check("B4 PRIMARY Link.reconnect: exactly one self._open() in the "
          "budget loop (retries=1 -> at most one OpenSession attempt)",
          info["reconnect_open_calls"] == 1,
          f"open_calls={info['reconnect_open_calls']}")
    check("B4 PRIMARY _ZpLinkIO.cmd_data whitelist == (0x1007,0x1008) and "
          "out-of-whitelist raises",
          info["cmd_data_whitelist"] == (0x1007, 0x1008)
          and info["cmd_data_raises"],
          f"whitelist={info['cmd_data_whitelist']}")
    check("B4 PRIMARY brn_guard: cmd_data ops exactly 0x1007/0x1008; the "
          "only io method used is cmd_data",
          sorted(info["brn_guard_ops"]) == [0x1007, 0x1008]
          and info["brn_guard_io_methods"] == {"cmd_data"},
          f"ops={info['brn_guard_ops']} methods={info['brn_guard_io_methods']}")
    check("B4 PRIMARY sidc-write PtpUsb.close_session sends 0x1014; close() "
          "calls dispose_resources",
          winfo["close_session_ops"] == [0x1014]
          and winfo["close_dispose"],
          f"write={winfo}")

    # Link driver.guard -> mod.brn_guard; and the AST-gate claim boundary:
    # real_run does not read SESSION_APPROVED/GO_REQUIRED and the pinned
    # wrapper calls D.real_run directly (never --run).
    drv_text = (REPO / DRIVER_REL).read_text()
    drv_tree = ast.parse(drv_text)
    guard_fn = next(n for n in drv_tree.body
                    if isinstance(n, ast.FunctionDef) and n.name == "guard")
    delegate_ok = (
        len(guard_fn.body) == 1
        and isinstance(guard_fn.body[0], ast.Return)
        and isinstance(guard_fn.body[0].value, ast.Call)
        and isinstance(guard_fn.body[0].value.func, ast.Attribute)
        and guard_fn.body[0].value.func.attr == "brn_guard"
        and ast.unparse(guard_fn.body[0].value) ==
        "mod.brn_guard(io, print_fn)")
    check("B4 PRIMARY t443 driver.guard delegates to mod.brn_guard(io, "
          "print_fn)", delegate_ok,
          f"body={ast.unparse(guard_fn.body[0]) if guard_fn.body else None}")
    real_run = next(n for n in drv_tree.body
                    if isinstance(n, ast.FunctionDef) and n.name == "real_run")
    rr_names = {n.id for n in ast.walk(real_run)
                if isinstance(n, ast.Name)}
    check("B4 PRIMARY t443 real_run never reads SESSION_APPROVED/"
          "GO_REQUIRED (AST gate is a provenance indicator, not an "
          "execution gate on the wrapper->real_run path)",
          not ({"SESSION_APPROVED", "GO_REQUIRED"} & rr_names),
          f"names={sorted({'SESSION_APPROVED', 'GO_REQUIRED'} & rr_names)}")
    wrapper_text = (REPO / WRAPPER_REL).read_text()
    check("B4 PRIMARY wrapper calls D.real_run(...) directly and never "
          "reads SESSION_APPROVED/GO_REQUIRED or invokes --run",
          "D.real_run(" in wrapper_text
          and "SESSION_APPROVED" not in wrapper_text
          and "GO_REQUIRED" not in wrapper_text)
    note("B4 PRIMARY t443 main --run fail-closed check shape",
         "line 624 uses `if SESSION_APPROVED is False:` (identity check); "
         "wrapper does not use main --run")

    # Mutants prove the primary-source checks are not vacuous.
    mut_needle = "if op not in (0x1007, 0x1008):"
    if payload_text.count(mut_needle) == 1:
        mut = payload_text.replace(
            mut_needle, "if op not in (0x1007, 0x1008, 0x1027):", 1)
        minfo = parse_primary_payload(mut)
        mutant("B4 PRIMARY whitelist mutant: +0x1027",
               info["cmd_data_whitelist"] == (0x1007, 0x1008)
               and minfo["cmd_data_whitelist"] != (0x1007, 0x1008)
               and 0x1027 in minfo["cmd_data_whitelist"])
        check("B4 whitelist assertion rejects the +0x1027 mutant",
              not (minfo["cmd_data_whitelist"] == (0x1007, 0x1008)),
              f"mutant_whitelist={minfo['cmd_data_whitelist']}")
    else:
        check("B4 whitelist mutant construction precondition", False,
              f"needle count={payload_text.count(mut_needle)}")

    op_needle = "OP_OPEN = 0x1002"
    if payload_text.count(op_needle) == 1:
        mut = payload_text.replace(op_needle, "OP_OPEN = 0x1027", 1)
        minfo = parse_primary_payload(mut)
        mutant("B4 PRIMARY OP_OPEN mutant: 0x1002 -> 0x1027",
               info["op_open"] == 0x1002 and minfo["op_open"] != 0x1002)
    else:
        check("B4 OP_OPEN mutant construction precondition", False,
              f"needle count={payload_text.count(op_needle)}")

    close_needle = "self.cmd(0x1014, [])"
    if write_text.count(close_needle) >= 1:
        # Replace every 0x1014 send (open_session's stale-session close and
        # close_session's): the parser under test must see the close_session
        # one change.
        mut = write_text.replace(close_needle, "self.cmd(0x1027, [])")
        mwinfo = parse_primary_write(mut)
        mutant("B4 PRIMARY close_session mutant: 0x1014 -> 0x1027",
               winfo["close_session_ops"] == [0x1014]
               and 0x1027 in mwinfo["close_session_ops"])
    else:
        check("B4 close_session mutant construction precondition", False,
              f"needle count={write_text.count(close_needle)}")


# ---------------------------------------------------------------------------
# Smoke CLI
# ---------------------------------------------------------------------------
def test_smoke_cli():
    calls = []

    def stub(*args, **kwargs):
        calls.append((args, kwargs))
        return 55

    real = smoke.run_smoke
    smoke.run_smoke = stub
    try:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = smoke.main(["--log", "research/sessions/logs/x.log"])
        ok = (rc == 55 and len(calls) == 1
              and calls[-1][0] == ("research/sessions/logs/x.log",)
              and calls[-1][1] == {"timeout_s": 120}
              and type(calls[-1][1]["timeout_s"]) is int)
        check("B4 smoke CLI: --log sets log, default timeout_s=120",
              ok, f"rc={rc} calls={calls}")

        for argv in ([], ["--log"], ["--bogus", "x"]):
            before = len(calls)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                r = smoke.main(argv)
            check(f"B4 smoke CLI {argv!r} -> 2 without run_smoke",
                  r == 2 and len(calls) == before
                  and "usage: t489_ptp_smoke.py" in out.getvalue(),
                  f"rc={r} stdout={out.getvalue()!r}")

        before = len(calls)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            r = smoke.main(["--log", "x", "--timeout", "bad"])
        check("B4 smoke CLI bad --timeout -> 2 without run_smoke",
              r == 2 and len(calls) == before
              and "bad --timeout" in out.getvalue())

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            smoke.main(["--log", "x", "--timeout", "30.5"])
        check("B4 smoke CLI --timeout 30.5 passed through",
              calls[-1][1] == {"timeout_s": 30.5})
    finally:
        smoke.run_smoke = real


# ---------------------------------------------------------------------------
# Secondary corroboration: engineer self-test + final re-hash
# ---------------------------------------------------------------------------
def test_selftest_and_hashes():
    cp = subprocess.run(
        ["/usr/local/bin/python3", "-B", "tests/t489-selftest.py"],
        cwd=str(REPO), capture_output=True, text=True, timeout=180)
    tail = [ln for ln in cp.stdout.splitlines() if ln.strip()][-1:] or [""]
    check("B5 engineer t489-selftest.py exit 0 (secondary corroboration "
          "only)", cp.returncode == 0,
          f"returncode={cp.returncode} stderr={cp.stderr[-400:]!r}")
    check("B5 engineer self-test summary is exactly 52 PASS, 0 FAIL",
          "SUMMARY: 52 PASS, 0 FAIL" in cp.stdout,
          f"tail={tail!r}")
    note("B5 engineer self-test tail", tail[0])

    for rel, want in PINNED.items():
        got = sha256_file(REPO / rel)
        check(f"FINAL hash unchanged: {rel}", got == want,
              f"got={got} want={want}")
    check("FINAL smoke.check_pins(REPO) still empty after all tests",
          smoke.check_pins(REPO) == [])


# ---------------------------------------------------------------------------
def main():
    test_imports_defaults()
    test_a1_lifetime()
    test_a2_killall()
    test_a3_preclean_default_settle()
    test_a4_rc_passthrough()
    test_a4_timeout_and_errors()
    test_a5_a6_child_contract()
    test_a7_refusals()
    test_a8_cli()

    test_b1_pins()
    test_b1_ast_semantics()
    test_b2_clean()
    test_b2_failure_paths()
    test_b2_log_path_gates()
    test_b3_timeout()
    test_b4_static_and_primary()
    test_smoke_cli()
    test_selftest_and_hashes()

    n_pass = sum(1 for _n, ok, _d in RESULTS if ok)
    n_fail = len(RESULTS) - n_pass
    n_mut = len(MUTANTS)
    n_caught = sum(1 for _n, ok in MUTANTS if ok)
    print(f"T490 SUMMARY: {n_pass} PASS, {n_fail} FAIL", flush=True)
    print(f"T490 MUTANTS: {n_caught}/{n_mut} caught", flush=True)
    return 1 if n_fail else 0


if __name__ == "__main__":
    sys.exit(main())
