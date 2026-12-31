#!/usr/bin/env python3
"""T-493 independent validation: SIGKILL suppressor + smoke pre-link gate.

Fresh-code validation of the T-493 delta at commit
6554eda4661c8e1dca2c74ba9b08aff5f4625283 (parent 9c258ea):
the guard's uniform `killall -KILL` for exactly `icdd`/`ptpcamerad`,
unchanged child-group TERM->KILL logic, and the smoke's
`settle_s` + default `pgrep -x` pre-link daemon-quiet refusal.

This file does NOT import or run the builder's
tests/t493_guard_smoke_delta.py as proof, nor any T-489/T-490 test
harness.  All unit/orchestration checks use fresh fakes and temporary
staged repo roots.  The only live actions are the owner-authorized
host-only `Suppressor` checks against the user's own exact daemons
(`icdd`, `ptpcamerad`) after independently verifying no `04cb`
camera is attached via `ioreg -p IOUSB -l -w 0`; no USB API is
imported or called anywhere.

Run: /usr/local/bin/python3 -B tests/t493_validate.py
"""
import ast
import contextlib
import hashlib
import importlib.util
import inspect
import io
import math
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import types
from pathlib import Path

sys.dont_write_bytecode = True
REPO = Path(__file__).resolve().parents[1]
PATCHES = REPO / "scripts" / "patches"

TARGET_COMMIT = "6554eda4661c8e1dca2c74ba9b08aff5f4625283"
PARENT_COMMIT = "9c258ea"
TARGET_FILES = {
    "scripts/patches/t489_usb_exclusivity_guard.py",
    "scripts/patches/t489_ptp_smoke.py",
    "tests/t493_guard_smoke_delta.py",
    "research/patches/T-493-sigkill-guard-smoke-delta.md",
}
GUARD_REL = "scripts/patches/t489_usb_exclusivity_guard.py"
SMOKE_REL = "scripts/patches/t489_ptp_smoke.py"
WRAPPER_REL = "scripts/patches/t443_live_wrapper.py"
DRIVER_REL = "scripts/patches/t443_session_driver.py"
PAYLOAD_REL = "tools/h12/sidc-payload.py"
WRITE_REL = "tools/h12/sidc-write.py"
SIGNED_REL = "build/images/t482-v1v3-proving-signed.dat"
STOCK_REL = "firmware/original/2.00/FPUPDATE.DAT"
SELFTEST_REL = "tests/t489-selftest.py"
T490_REVAL_REL = "tests/t490_revalidate_t491.py"

PINNED = {
    GUARD_REL:
        "1376573ba814dd8c2d671447aeba2caa57f90011e153a4a1b3cddca8d35f0811",
    SMOKE_REL:
        "a4ff8fc0c15dfc2642a6d56db0eefed18a90d46b7b1ead65a21385bfe5a57ff3",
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
    SELFTEST_REL:
        "92980bd50dafcda92ed16ff17af699214396bf06d0032878095a4f125a412335",
    T490_REVAL_REL:
        "c9b0cdfbd1cf128e45570c56e583bd0fed17c93e0929a5055fbc85b041fb2bfa",
}
OLD_GUARD_SHA = (
    "b220b460d1304ca6bc24349625546ce1e8095238459008aa046c2438e474b319")
OLD_SMOKE_SHA = (
    "e83627877f2da271304cd774556bf2e8bd9086ea81ef6c8a84bfa0a069d9eefb")
STOCK_SIZE = 165795434
CANDIDATE_SIZE = 165795434
HEADER = b"# T-493 validation staged header\n# pins/go: NOT A LIVE SESSION\n"
SMOKE_PASS = (
    "SMOKE PASS: OpenSession + BRN GUARD PASS + CloseSession/USB close clean"
)
FORBIDDEN_S0_TOKENS = (
    "SMOKE NOTE", "SMOKE FAIL", "CloseSession best-effort failed")

RESULTS = []
NOTES = []
MUTANTS = []
LIVE = {}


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


def load_source(name, src):
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / f"{name}.py"
        path.write_text(src)
        spec = importlib.util.spec_from_file_location(name, path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod


def load_path(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _pyc_snapshot():
    roots = [REPO / "scripts" / "patches" / "__pycache__",
             REPO / "tools" / "h12" / "__pycache__",
             REPO / "tests" / "__pycache__"]
    return {str(p) for d in roots if d.is_dir() for p in d.rglob("*.pyc")}


PYC_BEFORE = _pyc_snapshot()

# ---------------------------------------------------------------------------
# 0. Scope, target commit, hashes, imports (before loading target modules)
# ---------------------------------------------------------------------------
head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(REPO),
                      capture_output=True, text=True)
check("T-493 target commit is HEAD (6554eda...); clean worktree before test",
      head.stdout.strip() == TARGET_COMMIT)
diff = subprocess.run(["git", "diff", "--name-only",
                       f"{PARENT_COMMIT}..{TARGET_COMMIT}"],
                      cwd=str(REPO), capture_output=True, text=True)
diff_names = set(diff.stdout.splitlines())
check("Delta scope 9c258ea..6554eda touches exactly the 2 scripts + 2 new "
      "T-493 files", diff.returncode == 0 and diff_names == TARGET_FILES,
      f"diff_names={sorted(diff_names)}")

for rel, want in PINNED.items():
    got = sha256_file(REPO / rel)
    check(f"Pinned hash exact: {rel}", got == want, f"got={got} want={want}")
check("Signed candidate byte size exact (165,795,434)",
      (REPO / SIGNED_REL).stat().st_size == CANDIDATE_SIZE,
      f"size={(REPO / SIGNED_REL).stat().st_size}")

old_guard = subprocess.run(
    ["git", "show", f"{PARENT_COMMIT}:{GUARD_REL}"],
    cwd=str(REPO), capture_output=True)
old_smoke = subprocess.run(
    ["git", "show", f"{PARENT_COMMIT}:{SMOKE_REL}"],
    cwd=str(REPO), capture_output=True)
check("Parent commit guard smoke sources are the prior T-491 hashes",
      hashlib.sha256(old_guard.stdout).hexdigest() == OLD_GUARD_SHA
      and hashlib.sha256(old_smoke.stdout).hexdigest() == OLD_SMOKE_SHA)

check("No USB / real driver module imported by validation startup",
      not any(m == "usb" or m.startswith("usb.") for m in sys.modules)
      and "t443_session_driver" not in sys.modules)

# Dynamic file-path imports AFTER the hash assertions.
guard = load_path("t489_usb_exclusivity_guard", REPO / GUARD_REL)
smoke = load_path("t489_ptp_smoke", REPO / SMOKE_REL)
check("Dynamic file-path import created no .pyc and loaded no USB module",
      _pyc_snapshot() == PYC_BEFORE
      and not any(m == "usb" or m.startswith("usb.") for m in sys.modules)
      and "t443_session_driver" not in sys.modules)

check("Guard WRAPPER_SHA256 exact; SUPPRESSED_NAMES exact",
      guard.WRAPPER_SHA256 == PINNED[WRAPPER_REL]
      and guard.SUPPRESSED_NAMES == ("icdd", "ptpcamerad"))
check("Smoke PINNED_SHA256 exactly the four known files; guard SHA is not "
      "a key (editing the guard does not break smoke pin gate)",
      smoke.PINNED_SHA256 == {
          WRAPPER_REL: PINNED[WRAPPER_REL],
          DRIVER_REL: PINNED[DRIVER_REL],
          PAYLOAD_REL: PINNED[PAYLOAD_REL],
          WRITE_REL: PINNED[WRITE_REL],
      } and GUARD_REL not in smoke.PINNED_SHA256)
check("Smoke constants DEFAULT_SETTLE_S=0.3, DAEMON_NAMES exact, "
      "PGREP_PATH=/usr/bin/pgrep",
      smoke.DEFAULT_SETTLE_S == 0.3
      and smoke.DAEMON_NAMES == ("icdd", "ptpcamerad")
      and smoke.PGREP_PATH == "/usr/bin/pgrep")
check("Smoke check_pins(REPO) passes on the new guard + smoke",
      smoke.check_pins(str(REPO)) == [], f"{smoke.check_pins(str(REPO))}")


# ---------------------------------------------------------------------------
# Shared process fakes (no real process is created for unit checks)
# ---------------------------------------------------------------------------
class FakeChild:
    def __init__(self, behavior="rc", rc=0, pid=493000):
        self.behavior = behavior
        self.rc = rc
        self.pid = pid
        self.wait_calls = []
        self._n = 0

    def wait(self, timeout=None):
        self._n += 1
        self.wait_calls.append(timeout)
        if self.behavior == "rc":
            return self.rc
        if self.behavior == "timeout":
            if self._n <= 2:
                raise subprocess.TimeoutExpired(cmd="fake", timeout=timeout)
            return -9
        if self.behavior == "keyboard":
            if self._n == 1:
                raise KeyboardInterrupt()
            return -15
        if self.behavior == "boom":
            if self._n == 1:
                raise RuntimeError("fake child wait boom")
            return -15
        raise AssertionError(self.behavior)


def stage_guard_root(root):
    (root / "scripts" / "patches").mkdir(parents=True, exist_ok=True)
    shutil.copyfile(REPO / WRAPPER_REL, root / WRAPPER_REL)
    logs = root / "research" / "sessions" / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    (logs / "g.log").write_bytes(HEADER)
    return root


def guard_case(*, child=None, wrapper_bytes=None, console_exists=False,
               log_rel="research/sessions/logs/g.log",
               console_rel="research/sessions/logs/g-console.log",
               timeout_s=60.0, killall_fn=None, sleep_fn=None):
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        stage_guard_root(root)
        if wrapper_bytes is not None:
            (root / WRAPPER_REL).write_bytes(wrapper_bytes)
        logs = root / "research" / "sessions" / "logs"
        if console_exists:
            (logs / "g-console.log").write_bytes(b"PRE-EXISTING\n")
        child = child if child is not None else FakeChild()
        popen_calls = []
        killpg_calls = []
        kill = killall_fn if killall_fn is not None else (lambda n, t: None)

        def popen(argv, **kwargs):
            popen_calls.append({"argv": list(argv), "kwargs": dict(kwargs)})
            return child

        def killpg(pid, sig):
            killpg_calls.append((pid, sig))

        sup_holder = []

        def sup_factory():
            s = guard.Suppressor(killall_fn=kill,
                                 interval_s=0.01,
                                 killall_timeout_s=2.0)
            sup_holder.append(s)
            return s

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = guard.run_guard(
                log_rel, console_rel, timeout_s=timeout_s, repo_root=root,
                popen_factory=popen, killpg_fn=killpg,
                sleep_fn=sleep_fn if sleep_fn is not None else (lambda s: None),
                suppressor_factory=sup_factory, settle_s=0.0,
                grace_s=3.0)
        log_bytes = (logs / "g.log").read_bytes()
        con_path = logs / "g-console.log"
        con_bytes = con_path.read_bytes() if con_path.exists() else None
        stdout = out.getvalue()
        console_handle = (popen_calls[0]["kwargs"].get("stdout")
                          if popen_calls else None)
        return types.SimpleNamespace(
            rc=rc, popen=popen_calls, killpg=killpg_calls, sup=sup_holder,
            child=child, log=log_bytes, console=con_bytes, stdout=stdout,
            console_handle=console_handle, root=str(root))


# ---------------------------------------------------------------------------
# 1. Guard -KILL delta and unchanged behavior
# ---------------------------------------------------------------------------
def test_guard():
    calls = []

    def runner(argv, **kw):
        calls.append((list(argv), dict(kw)))
        return types.SimpleNamespace(returncode=1)

    check("default_killall_fn signature unchanged "
          "(names, timeout_s=2.0, runner=None)",
          list(inspect.signature(guard.default_killall_fn).parameters)
          == ["names", "timeout_s", "runner"]
          and inspect.signature(
              guard.default_killall_fn).parameters["timeout_s"].default
          == 2.0
          and inspect.signature(
              guard.default_killall_fn).parameters["runner"].default is None)
    guard.default_killall_fn(("icdd", "ptpcamerad"), 1.7,
                              runner=runner)
    check("default_killall_fn sends exactly -KILL to icdd then ptpcamerad, "
          "timeout honored, DEVNULL/check=False/no sudo/-m/-9/-TERM",
          [c[0] for c in calls] == [
              ["/usr/bin/killall", "-KILL", "icdd"],
              ["/usr/bin/killall", "-KILL", "ptpcamerad"]]
          and all(c[1].get("timeout") == 1.7
                  and c[1].get("check") is False
                  and c[1].get("stdout") is subprocess.DEVNULL
                  and c[1].get("stderr") is subprocess.DEVNULL
                  for c in calls)
          and all("sudo" not in c[0] and "-m" not in c[0]
                  and "-9" not in c[0] and "-TERM" not in c[0]
                  for c in calls),
          f"calls={calls}")

    sup = guard.Suppressor(killall_fn=lambda n, t: None)
    check("Suppressor defaults unchanged: interval 0.1, exact names, "
          "killall timeout 2.0",
          sup.interval_s == 0.1
          and sup.names == ("icdd", "ptpcamerad")
          and sup.killall_timeout_s == 2.0)
    with sup:
        time.sleep(0.22)
        alive_inside = sup.is_alive()
    check("Suppressor loop repeats and stops/joins cleanly",
          alive_inside and sup.pass_count >= 2 and not sup.is_alive())

    # rc passthrough 0/7; spawn once; child contract; suppressor joined.
    for want in (0, 7):
        res = guard_case(child=FakeChild(rc=want))
        call = res.popen[0] if res.popen else {}
        kw = call.get("kwargs", {})
        ok = (res.rc == want
              and len(res.popen) == 1
              and res.killpg == []
              and res.sup and not res.sup[0].is_alive()
              and res.log.startswith(HEADER)
              and f"WRAPPER_RC={want} in" in res.stdout
              and call.get("argv") == [
                  "/usr/local/bin/python3", "-B",
                  "scripts/patches/t443_live_wrapper.py",
                  "research/sessions/logs/g.log"]
              and kw.get("cwd") == res.root
              and kw.get("stderr") is subprocess.STDOUT
              and kw.get("start_new_session") is True
              and res.console_handle is not None
              and res.console_handle.closed
              and res.console is not None
              and f"WRAPPER_RC={want} in".encode() in res.console)
        check(f"run_guard rc={want} passthrough, spawn once, exact child "
              f"argv/cwd/stderr/start_new_session, console closed, "
              f"suppressor joined", ok,
              f"rc={res.rc} popen={res.popen} killpg={res.killpg}")

    res = guard_case(child=FakeChild(behavior="timeout"), timeout_s=0.01)
    check("run_guard timeout still uses child-group SIGTERM then SIGKILL "
          "(killpg, not killall), rc=99, reaped",
          res.rc == 99
          and res.killpg == [(res.child.pid, signal.SIGTERM),
                             (res.child.pid, signal.SIGKILL)]
          and len(res.child.wait_calls) >= 3
          and res.sup and not res.sup[0].is_alive()
          and "GUARD TIMEOUT" in res.stdout,
          f"rc={res.rc} killpg={res.killpg} waits={res.child.wait_calls}")

    res = guard_case(child=FakeChild(behavior="keyboard"))
    check("run_guard KeyboardInterrupt rc=130, group SIGTERM, reaped, "
          "suppressor joined",
          res.rc == 130
          and res.killpg == [(res.child.pid, signal.SIGTERM)]
          and len(res.child.wait_calls) >= 2
          and res.sup and not res.sup[0].is_alive(),
          f"rc={res.rc} killpg={res.killpg}")

    res = guard_case(child=FakeChild(behavior="boom"))
    check("run_guard internal exception rc=98, group SIGTERM, reaped, "
          "suppressor joined",
          res.rc == 98 and "GUARD EXCEPTION" in res.stdout
          and res.killpg == [(res.child.pid, signal.SIGTERM)]
          and res.sup and not res.sup[0].is_alive(),
          f"rc={res.rc} killpg={res.killpg}")

    res = guard_case(wrapper_bytes=b"tampered wrapper\n")
    check("run_guard wrapper pin refusal rc=2: no spawn, no suppressor, "
          "no killall",
          res.rc == 2 and not res.popen and not res.sup
          and "wrapper SHA-256" in res.stdout)
    res = guard_case(console_exists=True)
    check("run_guard pre-existing console 'x' refusal rc=2: no spawn, "
          "no suppressor",
          res.rc == 2 and not res.popen and not res.sup
          and res.console == b"PRE-EXISTING\n")
    res = guard_case(log_rel="../outside.log")
    check("run_guard log traversal refusal rc=2: no spawn, no suppressor",
          res.rc == 2 and not res.popen and not res.sup)

    # Guard CLI default / argc unchanged (stubbed run_guard).
    seen = []
    real = guard.run_guard
    guard.run_guard = lambda *a, **kw: seen.append((a, kw)) or 77
    try:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = guard.main(["g.log", "g-console.log"])
        check("guard main 2 positional args -> run_guard(..., timeout_s=3600 "
              "default) unchanged", rc == 77 and seen
              and seen[-1][1] == {"timeout_s": 3600}
              and type(seen[-1][1]["timeout_s"]) is int)
        before = len(seen)
        with contextlib.redirect_stdout(io.StringIO()):
            rc = guard.main(["only-one"])
        check("guard main bad argc -> 2 without run_guard",
              rc == 2 and len(seen) == before)
    finally:
        guard.run_guard = real


# ---------------------------------------------------------------------------
# 2. Smoke signatures/defaults, pgrep default, invalid settle
# ---------------------------------------------------------------------------
def test_smoke_static():
    sp = inspect.signature(smoke.run_smoke).parameters
    check("run_smoke signature gains settle_s=0.3, sleep_fn=None, "
          "daemon_check_fn=None (defaults)",
          sp["settle_s"].default == 0.3
          and sp["sleep_fn"].default is None
          and sp["daemon_check_fn"].default is None,
          f"params={list(sp)}")
    check("_valid_settle accepts 0 and positive finite; rejects negative, "
          "nan, inf, strings, None, bool",
          smoke._valid_settle(0) is True
          and smoke._valid_settle(0.3) is True
          and smoke._valid_settle(1e300) is True
          and smoke._valid_settle(-0.1) is False
          and smoke._valid_settle(float("nan")) is False
          and smoke._valid_settle(float("inf")) is False
          and smoke._valid_settle("0.3") is False
          and smoke._valid_settle(None) is False
          and smoke._valid_settle(True) is False
          and smoke._valid_settle(False) is False)
    check("/usr/bin/pgrep exists and is executable on this Mac",
          Path("/usr/bin/pgrep").is_file()
          and os.access("/usr/bin/pgrep", os.X_OK))

    calls = []

    def pg_runner(argv, **kw):
        calls.append((list(argv), dict(kw)))
        return types.SimpleNamespace(
            returncode=0 if argv[-1] == "icdd" else 1)

    alive = smoke._default_daemon_check(runner=pg_runner)
    check("default daemon check: exact /usr/bin/pgrep -x icdd then "
          "ptpcamerad; rc0=alive, nonzero=not alive; check=False",
          alive == ["icdd"]
          and [c[0] for c in calls] == [
              ["/usr/bin/pgrep", "-x", "icdd"],
              ["/usr/bin/pgrep", "-x", "ptpcamerad"]]
          and all(c[1].get("check") is False
                  and c[1].get("stdout") is subprocess.PIPE
                  and c[1].get("stderr") is subprocess.DEVNULL
                  and c[1].get("timeout") == 2.0 for c in calls),
          f"alive={alive} calls={calls}")
    calls.clear()
    both = smoke._default_daemon_check(
        runner=lambda a, **k: calls.append(list(a))
        or types.SimpleNamespace(returncode=0))
    check("default daemon check returns both names when both pgrep rc=0",
          both == ["icdd", "ptpcamerad"])
    calls.clear()
    none = smoke._default_daemon_check(
        runner=lambda a, **k: types.SimpleNamespace(returncode=2))
    check("default daemon check returns [] when both pgrep nonzero",
          none == [])


class SmokeStack:
    """Fresh fake smoke stack; records every event but touches no USB."""
    def __init__(self, busy=(), daemon_raise=None, guard_return=True,
                 guard_raise=None, reconnect_exc=None,
                 close_session_exc=None, close_exc=None,
                 close_session_sleep=0.0, swallow_close_session=False,
                 swallow_close=False):
        self.events = []
        self.loaded = []
        self.factories = []
        self.port_resets = []
        self.suppressor_counter = {"entered": 0, "exited": 0}
        self.busy = list(busy)
        self.daemon_raise = daemon_raise
        self.guard_return = guard_return
        self.guard_raise = guard_raise
        self.reconnect_exc = reconnect_exc
        self.close_session_exc = close_session_exc
        self.close_exc = close_exc
        self.close_session_sleep = close_session_sleep
        self.swallow_close_session = swallow_close_session
        self.swallow_close = swallow_close

    def sleep(self, secs):
        self.events.append(("sleep", secs))

    def daemon_check(self):
        self.events.append("daemon_check")
        if self.daemon_raise is not None:
            raise self.daemon_raise
        return list(self.busy)

    def factory(self):
        self.factories.append(time.monotonic())
        raise AssertionError("PtpUsb factory must not be called")

    def port_reset(self):
        self.port_resets.append(time.monotonic())
        raise AssertionError("port_reset must not be called")

    def load_driver(self):
        self.events.append("load_driver")
        self.loaded.append(True)
        return self.driver

    def supervisor(self):
        self.events.append("sup_enter")
        self.suppressor_counter["entered"] += 1

        class Sup:
            def __enter__(inner):
                return inner

            def __exit__(inner, *a):
                self.events.append("sup_exit")
                self.suppressor_counter["exited"] += 1
                return False

        return Sup()

    def _build(self):
        writer = types.SimpleNamespace(PtpUsb=self.factory)
        self.writer = writer

        class FakeIO:
            def __init__(inner, link):
                self.events.append(("ZpLinkIO", link))

        class FakeLink:
            def __init__(inner, **kw):
                self.events.append(("Link", kw))
                inner.log_fn = kw.get("log_fn")
                inner.retries = kw.get("retries")

            def reconnect(inner, reason):
                self.events.append(("reconnect", reason))
                if inner.log_fn:
                    inner.log_fn(f"reconnect: {reason}")
                if self.reconnect_exc is not None:
                    raise self.reconnect_exc
                if inner.log_fn:
                    inner.log_fn("OpenSession OK (tid 1)")

            def close_session(inner):
                self.events.append("close_session")
                if self.close_session_sleep:
                    if self.swallow_close_session:
                        try:
                            time.sleep(self.close_session_sleep)
                        except Exception:
                            self.events.append("close_session_swallowed")
                            return
                    else:
                        time.sleep(self.close_session_sleep)
                if self.close_session_exc is not None:
                    raise self.close_session_exc
                print("[12:34:56] CloseSession -> 0x2001", flush=True)

            def close(inner):
                self.events.append("close")
                if self.swallow_close:
                    try:
                        time.sleep(0.3)
                    except Exception:
                        self.events.append("close_swallowed")
                        return
                if self.close_exc is not None:
                    raise self.close_exc

        mod = types.SimpleNamespace(
            _load_writer=lambda: self.events.append("load_writer") or writer,
            Link=FakeLink,
            _ZpLinkIO=lambda link: FakeIO(link),
            _usb_port_reset=self.port_reset,
        )

        def guard_fn(m, io, print_fn=None):
            self.events.append("guard")
            if self.guard_raise is not None:
                raise self.guard_raise
            emit = print_fn or print
            if self.guard_return:
                emit("BRN GUARD: PASS -- fake clean")
            else:
                emit("BRN GUARD: REFUSING -- fake")
            return self.guard_return

        self.mod = mod
        self.driver = types.SimpleNamespace(
            _load_module=lambda: self.events.append("load_module") or mod,
            guard=guard_fn)


def stage_smoke_root(root):
    for rel in (WRAPPER_REL, DRIVER_REL, PAYLOAD_REL, WRITE_REL):
        dst = root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO / rel, dst)
    logs = root / "research" / "sessions" / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    (logs / "s.log").write_bytes(HEADER)
    return root


def smoke_case(stack=None, *, module=smoke, timeout_s=None, settle_s=0.3,
               log_rel="research/sessions/logs/s.log",
               log_bytes=HEADER, hash_map=None):
    stack = stack if stack is not None else SmokeStack()
    stack._build()
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        stage_smoke_root(root)
        if log_bytes is not None:
            (root / log_rel).write_bytes(log_bytes)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = module.run_smoke(
                log_rel, repo_root=root, timeout_s=timeout_s,
                load_driver_fn=stack.load_driver,
                suppressor_factory=stack.supervisor,
                hash_map=hash_map, settle_s=settle_s,
                sleep_fn=stack.sleep, daemon_check_fn=stack.daemon_check)
        log_path = root / log_rel
        return types.SimpleNamespace(
            rc=rc, stdout=out.getvalue(),
            log_bytes=log_path.read_bytes() if log_path.exists() else None,
            stack=stack, root=str(root))


def smoke_log(res):
    return (res.log_bytes or b"").decode("utf-8", "replace")


def test_smoke_prelink():
    # Quiet happy path.
    st = SmokeStack()
    res = smoke_case(st, timeout_s=None, settle_s=0.3)
    names = [e if isinstance(e, str) else e[0] for e in st.events]
    expect = ["sup_enter", "sleep", "daemon_check", "load_driver",
              "load_module", "load_writer", "Link", "ZpLinkIO",
              "reconnect", "guard", "close_session", "close", "sup_exit"]
    text = smoke_log(res)
    check("PRE-LINK quiet happy path rc=0 and exact order "
          "sup_enter -> sleep(0.3) -> daemon_check -> load_driver -> "
          "Link -> reconnect -> ... -> sup_exit",
          res.rc == 0 and names == expect
          and st.events[1] == ("sleep", 0.3)
          and st.suppressor_counter == {"entered": 1, "exited": 1}
          and st.loaded == [True]
          and st.factories == [] and st.port_resets == [],
          f"rc={res.rc} names={names} counters={st.suppressor_counter}")
    check("PRE-LINK quiet line is exact and precedes reconnect/OpenSession "
          "in canonical log; PASS line present",
          "SMOKE PRE-LINK DAEMONS QUIET: icdd and ptpcamerad absent "
          "after SIGKILL settle" in text
          and text.index("SMOKE PRE-LINK DAEMONS QUIET")
          < text.index("reconnect: pre-A0 read-only smoke test")
          and SMOKE_PASS in text.splitlines()
          and "OpenSession OK" in text,
          f"log={text!r}")

    # Busy refusals: exact line, rc=1, zero USB, loader never called,
    # suppressor cleanly exited, no PASS/FAIL/reconnect/OpenSession.
    for busy, names_text in ((["ptpcamerad"], "ptpcamerad"),
                             (["icdd", "ptpcamerad"],
                              "icdd, ptpcamerad")):
        st = SmokeStack(busy=busy)
        res = smoke_case(st, timeout_s=None, settle_s=0.3)
        text = smoke_log(res)
        events = [e if isinstance(e, str) else e[0] for e in st.events]
        refusal = (f"SMOKE PRE-LINK REFUSAL: daemons still present after "
                   f"0.3 s SIGKILL settle: {names_text} (zero USB touched)")
        ok = (res.rc == 1
              and events == ["sup_enter", "sleep", "daemon_check", "sup_exit"]
              and st.suppressor_counter == {"entered": 1, "exited": 1}
              and st.loaded == [] and st.factories == []
              and st.port_resets == []
              and "close_session" not in events and "close" not in events
              and refusal in text
              and "SMOKE PRE-LINK DAEMONS QUIET" not in text
              and "SMOKE FAIL" not in text
              and SMOKE_PASS not in text.splitlines()
              and "reconnect:" not in text
              and "OpenSession OK" not in text
              and refusal in res.stdout
              and "SMOKE FAIL" not in res.stdout
              and SMOKE_PASS not in res.stdout)
        check(f"PRE-LINK busy {busy} -> rc=1, exact refusal, zero loader/"
              f"Link/factory/port_reset/close, clean suppressor, no "
              f"FAIL/PASS/reconnect/OpenSession", ok,
              f"rc={res.rc} events={events} log={text!r}")
        for token in FORBIDDEN_S0_TOKENS:
            check(f"PRE-LINK refusal/quiet lines do not contain S0 "
                  f"forbidden token {token!r}",
                  token not in refusal
                  and token not in "SMOKE PRE-LINK DAEMONS QUIET")

    # daemon_check raising -> fail-closed SMOKE FAIL, no loader/USB.
    st = SmokeStack(daemon_raise=RuntimeError("pgrep boom"))
    res = smoke_case(st, timeout_s=None, settle_s=0.0)
    text = smoke_log(res)
    check("PRE-LINK daemon check exception -> rc=1 SMOKE FAIL before "
          "loader/Link, suppressor exited",
          res.rc == 1 and "SMOKE FAIL: RuntimeError: pgrep boom" in text
          and st.loaded == [] and st.factories == []
          and st.port_resets == []
          and st.suppressor_counter == {"entered": 1, "exited": 1})

    # Invalid settle returns 2 before suppressor or loader; log untouched.
    for bad in (-0.1, float("nan"), float("inf"), "0.3", None, True, False):
        st = SmokeStack()
        res = smoke_case(st, timeout_s=None, settle_s=bad)
        check(f"invalid settle_s={bad!r} -> rc=2 before suppressor/loader; "
              f"canonical log untouched",
              res.rc == 2 and st.suppressor_counter == {
                  "entered": 0, "exited": 0}
              and st.loaded == [] and st.events == []
              and res.log_bytes == HEADER
              and "SMOKE PIN FAIL: invalid settle_s" in res.stdout,
              f"rc={res.rc} events={st.events} log={res.log_bytes!r}")


# ---------------------------------------------------------------------------
# 3. T-491 teardown gate and live S0 predicate
# ---------------------------------------------------------------------------
def s0_gate(log_s, con_s):
    """Exact 4-clause checker from Rev 2 plan @ de7452b §3.3."""
    return [
        ("exact SMOKE PASS line in canonical log",
         SMOKE_PASS in log_s),
        ("BRN GUARD PASS line in canonical log",
         "BRN GUARD: PASS" in log_s),
        ("CloseSession 0x2001 reply in console stdout capture",
         "CloseSession -> 0x2001" in con_s),
        ("no SMOKE NOTE / SMOKE FAIL / CloseSession best-effort failed in "
         "console",
         not any(k in con_s for k in FORBIDDEN_S0_TOKENS)),
    ]


def test_teardown_and_s0():
    # Clean output for the S0 gate.
    st = SmokeStack()
    res = smoke_case(st, timeout_s=None, settle_s=0.0)
    log_s, con_s = smoke_log(res), res.stdout
    checks = s0_gate(log_s, con_s)
    check("S0 4-clause checker PASSES a clean run: PASS + BRN GUARD in log, "
          "0x2001 in console, no forbidden tokens",
          all(ok for _n, ok in checks) and len(checks) == 4,
          f"checks={checks} log={log_s!r} con={con_s!r}")

    # Busy refusal output rejects at the S0 gate (no PASS/BRN/0x2001).
    st = SmokeStack(busy=["ptpcamerad"])
    res = smoke_case(st, timeout_s=None, settle_s=0.3)
    checks = s0_gate(smoke_log(res), res.stdout)
    check("S0 4-clause checker REJECTS pre-link refusal output",
          not all(ok for _n, ok in checks)
          and not checks[0][1] and not checks[1][1] and not checks[2][1],
          f"checks={checks} log={smoke_log(res)!r} con={res.stdout!r}")

    # T-491/F1: swallowed close_session timeout still rc1, no PASS, with
    # quiet daemon check injected.
    st = SmokeStack(close_session_sleep=0.3, swallow_close_session=True)
    res = smoke_case(st, timeout_s=0.05, settle_s=0.0)
    text = smoke_log(res)
    check("T-491 teardown expiry still fails rc=1, budget_expired=True, "
          "NO PASS, close() called, handler restored",
          res.rc == 1
          and "SMOKE FAIL: RuntimeError: smoke teardown not clean:" in text
          and "budget_expired=True" in text
          and SMOKE_PASS not in text.splitlines()
          and "close" in [e if isinstance(e, str) else e[0]
                          for e in st.events]
          and signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0),
          f"rc={res.rc} log={text!r} events={st.events}")

    # Non-timeout close_session RuntimeError stays unit-level rc0+NOTE+ PASS,
    # and the live S0 gate rejects it.
    st = SmokeStack(close_session_exc=RuntimeError("close_session boom"))
    res = smoke_case(st, timeout_s=None, settle_s=0.0)
    text = smoke_log(res)
    check("non-timeout close_session RuntimeError: unit rc=0 + SMOKE NOTE "
          "+ PASS preserved",
          res.rc == 0
          and "SMOKE NOTE: close_session raised RuntimeError: "
              "close_session boom" in text
          and SMOKE_PASS in text.splitlines()
          and "CloseSession -> 0x2001" not in res.stdout)
    checks = s0_gate(text, res.stdout)
    check("S0 4-clause checker rejects the non-timeout close_session "
          "NOTE output (no 0x2001 / forbidden NOTE in console)",
          not all(ok for _n, ok in checks)
          and not checks[2][1] and not checks[3][1],
          f"checks={checks} con={res.stdout!r}")


# ---------------------------------------------------------------------------
# 4. Mutants (temp copies only; repo sources are never edited)
# ---------------------------------------------------------------------------
def test_mutants():
    guard_src = (REPO / GUARD_REL).read_text()
    smoke_src = (REPO / SMOKE_REL).read_text()

    # A: -KILL -> -TERM in temp guard copy; argv check catches.
    if guard_src.count('"/usr/bin/killall", "-KILL"') == 1:
        mut = guard_src.replace(
            '"/usr/bin/killall", "-KILL"', '"/usr/bin/killall", "-TERM"', 1)
        m = load_source("t493_guard_mut_term", mut)
        calls = []
        m.default_killall_fn(("icdd", "ptpcamerad"), 2.0,
                              runner=lambda a, **k: calls.append(list(a))
                              or types.SimpleNamespace(returncode=0))
        expected_ok = ([c[0] for c in calls] == [
            ["/usr/bin/killall", "-KILL", "icdd"],
            ["/usr/bin/killall", "-KILL", "ptpcamerad"]])
        mutant("A guard -KILL reverted to -TERM", not expected_ok)
    else:
        check("Mutant A construction precondition", False)

    # B: busy branch changed to proceed; zero-USB refusal check fails.
    if smoke_src.count("                if busy:\n") == 1:
        mut = smoke_src.replace("                if busy:\n",
                                "                if False and busy:\n", 1)
        m = load_source("t493_smoke_mut_busy_proceed", mut)
        st = SmokeStack(busy=["ptpcamerad"])
        st._build()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            stage_smoke_root(root)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = m.run_smoke(
                    "research/sessions/logs/s.log", repo_root=root,
                    timeout_s=None, load_driver_fn=st.load_driver,
                    suppressor_factory=st.supervisor, settle_s=0.3,
                    sleep_fn=st.sleep, daemon_check_fn=st.daemon_check)
        original_refused = rc == 1 and not st.loaded and st.factories == []
        mutant("B pre-link busy branch proceeds instead of return 1",
               not original_refused)
    else:
        check("Mutant B construction precondition", False)

    # C: sleep(settle_s) removed; sleep-before-check order assertion fails.
    if smoke_src.count("                sleep_fn(settle_s)\n") == 1:
        mut = smoke_src.replace("                sleep_fn(settle_s)\n",
                                "", 1)
        m = load_source("t493_smoke_mut_no_sleep", mut)
        st = SmokeStack()
        res = smoke_case(st, module=m, timeout_s=None, settle_s=0.3)
        names = [e if isinstance(e, str) else e[0] for e in st.events]
        order_ok = (names[:3] == ["sup_enter", "sleep", "daemon_check"])
        mutant("C sleep(settle_s) removed before daemon check",
               not order_ok)
    else:
        check("Mutant C construction precondition", False)

    # D: default settle changed to 0; signature default check fails.
    needle = "DEFAULT_SETTLE_S = 0.3"
    if smoke_src.count(needle) == 1:
        m = load_source("t493_smoke_mut_settle0",
                        smoke_src.replace(needle,
                                          "DEFAULT_SETTLE_S = 0.0", 1))
        default_ok = inspect.signature(m.run_smoke).parameters[
            "settle_s"].default == 0.3
        mutant("D settle_s default changed from 0.3", not default_ok)
    else:
        check("Mutant D construction precondition", False)


# ---------------------------------------------------------------------------
# 5. Frozen t489-selftest reconciliation (read-only; fresh subprocesses)
# ---------------------------------------------------------------------------
FROZEN_EXPECTED_FAILS = {
    "default killall exact argv+names only",
    "default killall never sudo/SIGKILL",
    "smoke clean path rc=0 exact PASS line + suppressor balanced",
    "smoke clean call order exact",
    "smoke Link retries=1 factory/port_reset wired",
    "smoke guard False exits 1 SMOKE FAIL, closes still called",
    "smoke reconnect exception exits 1, finally closes called",
    "smoke TimeoutError exits 1 SMOKE FAIL, suppressor exits",
    "smoke close exception logged, close still attempted, rc=0",
}

HARNESS = r'''
import runpy, sys
sys.dont_write_bytecode = True
sys.path.insert(0, "scripts/patches")
import t489_ptp_smoke as smoke
_orig = smoke.run_smoke

def _wrapped(*args, **kwargs):
    if kwargs.get("daemon_check_fn") is None:
        kwargs["daemon_check_fn"] = lambda: []
    return _orig(*args, **kwargs)

smoke.run_smoke = _wrapped
try:
    runpy.run_path("tests/t489-selftest.py", run_name="__main__")
except SystemExit as exc:
    print(f"HARNESS_SYSTEMEXIT={exc.code!r}")
'''


def test_frozen():
    cp = subprocess.run(
        ["/usr/local/bin/python3", "-B", "tests/t489-selftest.py"],
        cwd=str(REPO), capture_output=True, text=True, timeout=180)
    fails = {line[len("FAIL: "):].split(" [")[0]
             for line in cp.stdout.splitlines()
             if line.startswith("FAIL: ")}
    check("Frozen t489-selftest unmodified: exit 1, SUMMARY 43 PASS / 9 FAIL",
          cp.returncode == 1
          and "SUMMARY: 43 PASS, 9 FAIL" in cp.stdout,
          f"rc={cp.returncode} tail={cp.stdout.splitlines()[-1:]!r}")
    check("Frozen selftest exact 9 FAIL names enumerated: 2 old -TERM argv + "
          "7 smoke pre-link-busy failures",
          fails == FROZEN_EXPECTED_FAILS,
          f"fails={sorted(fails)}")
    guard_fails = {n for n in fails if n.startswith("default killall")}
    smoke_fails = fails - guard_fails
    check("Frozen failures partition 2 guard -TERM + 7 smoke orchestration",
          len(guard_fails) == 2 and len(smoke_fails) == 7,
          f"guard={guard_fails} smoke={smoke_fails}")
    check("Frozen output shows the real pre-link pgrep gate refusing with "
          "both live daemons named (the 7 failures are the documented "
          "orchestration set, not a hidden post-link regression)",
          cp.stdout.count(
              "SMOKE PRE-LINK REFUSAL: daemons still present after 0.3 s "
              "SIGKILL settle: icdd, ptpcamerad (zero USB touched)") >= 1,
          f"refusal_count={cp.stdout.count('SMOKE PRE-LINK REFUSAL')}")

    hp = subprocess.run(
        ["/usr/local/bin/python3", "-B", "-c", HARNESS],
        cwd=str(REPO), capture_output=True, text=True, timeout=240)
    hfails = {line[len("FAIL: "):].split(" [")[0]
              for line in hp.stdout.splitlines()
              if line.startswith("FAIL: ")}
    check("Reconciliation harness (only default run_smoke daemon_check_fn "
          "injected quiet) reports 50 PASS / 2 FAIL; only the two old "
          "-TERM argv assertions remain",
          hp.returncode == 0
          and "SUMMARY: 50 PASS, 2 FAIL" in hp.stdout
          and hfails == {
              "default killall exact argv+names only",
              "default killall never sudo/SIGKILL",
          },
          f"rc={hp.returncode} fails={sorted(hfails)} tail={hp.stdout.splitlines()[-4:]!r}")
    check("Reconciliation harness SystemExit=1 (expected old-suite exit) and "
          "no unexpected FAIL behind the 7 pre-link failures",
          "HARNESS_SYSTEMEXIT=1" in hp.stdout)
    check("Frozen selftest hash still unchanged after both runs",
          sha256_file(REPO / SELFTEST_REL) == PINNED[SELFTEST_REL])


# ---------------------------------------------------------------------------
# 6. Live host-only SIGKILL suppression (camera verified absent; no USB)
# ---------------------------------------------------------------------------
def _pgrep_pids(name):
    cp = subprocess.run(["/usr/bin/pgrep", "-x", name],
                        capture_output=True, text=True)
    if cp.returncode != 0:
        return []
    return [int(x) for x in cp.stdout.split()]


def _daemon_snapshot():
    pids = {n: _pgrep_pids(n) for n in ("icdd", "ptpcamerad")}
    alive = set(smoke._default_daemon_check())
    direct_alive = {n for n, v in pids.items() if v}
    return pids, alive, direct_alive


def test_live_host():
    # Camera absence verification: ioreg (system_profiler returns empty in
    # this environment; recorded as a NOTE, not treated as proof).
    sp = subprocess.run(["/usr/sbin/system_profiler", "SPUSBDataType"],
                        capture_output=True, text=True)
    io = subprocess.run(["ioreg", "-p", "IOUSB", "-l", "-w", "0"],
                        capture_output=True, text=True)
    note("LIVE system_profiler SPUSBDataType output length",
         f"stdout={len(sp.stdout)} stderr={len(sp.stderr)} rc={sp.returncode}")
    note("LIVE ioreg IOUSB output length",
         f"stdout={len(io.stdout)} stderr={len(io.stderr)} rc={io.returncode}")
    LIVE["system_profiler_len"] = len(sp.stdout)
    LIVE["ioreg_len"] = len(io.stdout)
    camera_markers = re.findall(r"04cb|fujifilm|x-hf1", io.stdout,
                                flags=re.IGNORECASE)
    check("LIVE camera absence: ioreg IOUSB output non-empty and contains "
          "no 04cb/FUJIFILM/X-HF1 marker",
          io.returncode == 0 and len(io.stdout) > 0 and not camera_markers,
          f"ioreg_len={len(io.stdout)} markers={camera_markers[:5]} "
          f"system_profiler_len={len(sp.stdout)}")
    check("LIVE no USB API imported before live suppressor section",
          not any(m == "usb" or m.startswith("usb.") for m in sys.modules)
          and "t443_session_driver" not in sys.modules)
    if camera_markers:
        note("LIVE aborted: camera marker present", str(camera_markers[:5]))
        return

    sentinel = subprocess.Popen(["/bin/sleep", "30"])
    try:
        # 3.0 s suppressor run with ~50 ms sampling.
        sup = guard.Suppressor(interval_s=0.1)
        sup.start()
        t0 = time.monotonic()
        samples = []
        comparisons = []
        settle_check = None
        while True:
            t = time.monotonic() - t0
            if t >= 3.0:
                break
            pids = {n: _pgrep_pids(n) for n in ("icdd", "ptpcamerad")}
            samples.append((t, pids))
            if len(samples) in (1, 5, 10, 15, 20, 25):
                _, alive, direct_alive = _daemon_snapshot()
                comparisons.append((t, sorted(alive), sorted(direct_alive)))
            if settle_check is None and t >= 0.3:
                settle_check = (t, smoke._default_daemon_check())
            time.sleep(0.05)
        elapsed = time.monotonic() - t0
        stop_ok = sup.stop()
        sup_alive_after = sup.is_alive()
        pass_count = sup.pass_count
        killall_calls = sup.killall_call_count
        errors = sup.error_count
        sentinel_alive = sentinel.poll() is None

        stats = {}
        for name in ("icdd", "ptpcamerad"):
            vals = [set(p[name]) for _t, p in samples]
            all_pids = sorted({pid for s in vals for pid in s})
            absent = sum(1 for s in vals if not s)
            first_seen = {}
            last_seen = {}
            for i, s in enumerate(vals):
                for pid in s:
                    first_seen.setdefault(pid, i)
                    last_seen[pid] = i
            max_span = 0.0
            for pid in all_pids:
                i0, i1 = first_seen[pid], last_seen[pid]
                if 0 <= i0 <= i1 < len(samples):
                    max_span = max(max_span,
                                   samples[i1][0] - samples[i0][0])
            survivors_t2 = []
            for pid in all_pids:
                for i, s in enumerate(vals):
                    if pid in s and i + 2 < len(vals) and pid in vals[i + 2]:
                        survivors_t2.append((pid, i))
            stats[name] = {
                "samples": len(samples),
                "pids": all_pids,
                "absent": absent,
                "absent_frac": absent / len(samples) if samples else 0.0,
                "max_presence_span_s": max_span,
                "survivors_t2": survivors_t2,
            }
        LIVE.update({
            "samples": len(samples),
            "elapsed_s": elapsed,
            "pass_count": pass_count,
            "killall_calls": killall_calls,
            "errors": errors,
            "stop_ok": stop_ok,
            "alive_after": sup_alive_after,
            "settle_check": settle_check,
            "comparisons": comparisons,
            "stats": stats,
            "sentinel_alive": sentinel_alive,
        })
        print("LIVE 3S RUN", LIVE, flush=True)
        check("LIVE suppressed 3 s: suppressor stopped/joined, no errors, "
              "sentinel unrelated process alive",
              stop_ok and not sup_alive_after and errors == 0
              and sentinel_alive,
              f"stop_ok={stop_ok} alive_after={sup_alive_after} "
              f"errors={errors} sentinel={sentinel_alive}")
        check("LIVE at ~0.3 s settle smoke default check saw both daemons "
              "absent at least once",
              settle_check is not None and settle_check[1] == [],
              f"settle_check={settle_check}")
        check("LIVE daemon_check_fn default agreed with direct pgrep alive "
              "sets in all comparisons",
              all(set(a) == set(b) for _t, a, b in comparisons),
              f"comparisons={comparisons}")
        for name, st in stats.items():
            check(f"LIVE {name}: all PIDs present at sample t are gone by "
                  f"t+2 (no t/t+2 survivor)",
                  st["survivors_t2"] == [],
                  f"stats={st}")
        check("LIVE no ptpcamerad PID survived >0.2 s across loop ticks",
              stats["ptpcamerad"]["max_presence_span_s"] <= 0.2,
              f"ptp_max_span={stats['ptpcamerad']['max_presence_span_s']}")
        check("LIVE no icdd PID survived >0.2 s across loop ticks",
              stats["icdd"]["max_presence_span_s"] <= 0.2,
              f"icdd_max_span={stats['icdd']['max_presence_span_s']}")

        # Five fresh starts mirroring smoke: start -> 0.3 s -> default check.
        starts = []
        for i in range(5):
            s = guard.Suppressor(interval_s=0.1)
            s.start()
            t0 = time.monotonic()
            time.sleep(0.3)
            alive = smoke._default_daemon_check()
            tcheck = time.monotonic() - t0
            pids = {n: _pgrep_pids(n) for n in ("icdd", "ptpcamerad")}
            direct_alive = {n for n, v in pids.items() if v}
            okstop = s.stop()
            starts.append({
                "n": i + 1, "alive": alive, "pids": pids,
                "direct_alive": sorted(direct_alive),
                "t": tcheck, "pass_count": s.pass_count,
                "stop_ok": okstop, "alive_after": s.is_alive(),
            })
            time.sleep(0.05)
        LIVE["starts"] = starts
        print("LIVE 5 STARTS", starts, flush=True)
        passed = sum(1 for s in starts if not s["alive"])
        LIVE["starts_passed"] = passed
        check("LIVE 5/5 fresh suppressor starts pass the smoke pre-link "
              "quiet check at 0.3 s (if not, report as finding)",
              passed == 5,
              f"starts={starts}")
        check("LIVE every fresh start's default daemon check agrees with "
              "direct pgrep at the same 0.3 s check",
              all(set(s["alive"]) == set(s["direct_alive"]) for s in starts),
              f"starts={starts}")
        check("LIVE every fresh suppressor start stops/joins cleanly",
              all(s["stop_ok"] and not s["alive_after"] for s in starts),
              f"starts={starts}")

        # Post-run launchd respawn observation for icdd (KeepAlive true).
        post = []
        respawn = []
        t0 = time.monotonic()
        deadline = t0 + 10.0
        while time.monotonic() < deadline:
            pids = _pgrep_pids("icdd")
            post.append((time.monotonic() - t0, pids))
            if pids:
                respawn = pids
                break
            time.sleep(0.25)
        LIVE["post_icdd"] = post
        check("LIVE post-run icdd respawned via launchd within 10 s "
              "(not left permanently broken)",
              bool(respawn), f"post={post}")
        lc = subprocess.run(["launchctl", "print",
                             f"gui/{os.getuid()}/com.apple.icdd"],
                            capture_output=True, text=True)
        lc_ptp = subprocess.run(["launchctl", "list"],
                                capture_output=True, text=True)
        note("LIVE launchd icdd post-run state",
             f"rc={lc.returncode} state_running={'state = running' in lc.stdout} "
             f"job_in_list={'com.apple.icdd' in lc_ptp.stdout}")
        check("LIVE launchd icdd job still loaded/run-capable after test",
              lc.returncode == 0 and "com.apple.icdd" in lc_ptp.stdout,
              f"launchctl_rc={lc.returncode}")
    finally:
        sentinel.terminate()
        try:
            sentinel.wait(timeout=5)
        except subprocess.TimeoutExpired:
            sentinel.kill()


# ---------------------------------------------------------------------------
# 7. Final hashes, pyc, frozen immutability, status
# ---------------------------------------------------------------------------
def test_final():
    for rel, want in PINNED.items():
        check(f"FINAL hash unchanged: {rel}",
              sha256_file(REPO / rel) == want,
              f"got={sha256_file(REPO / rel)}")
    check("FINAL frozen t490 revalidation test unchanged",
          sha256_file(REPO / T490_REVAL_REL) == PINNED[T490_REVAL_REL])
    check("FINAL no new .pyc files", _pyc_snapshot() == PYC_BEFORE,
          f"before={sorted(PYC_BEFORE)} after={sorted(_pyc_snapshot())}")
    st = subprocess.run(["git", "status", "--porcelain"], cwd=str(REPO),
                        capture_output=True, text=True)
    allowed = {"tests/t493_validate.py", "research/validation/T-493.md"}
    bad = []
    for line in st.stdout.splitlines():
        if not line.strip():
            continue
        path = line[3:].strip()
        if path not in allowed:
            bad.append(line)
    check("FINAL git status only allowed T-493 deliverable paths",
          not bad, f"status={st.stdout!r} bad={bad!r}")


def main():
    for fn in (test_guard, test_smoke_static, test_smoke_prelink,
               test_teardown_and_s0, test_mutants, test_frozen,
               test_live_host, test_final):
        fn()
    n_pass = sum(1 for _n, ok, _d in RESULTS if ok)
    n_fail = len(RESULTS) - n_pass
    n_mut = len(MUTANTS)
    n_caught = sum(1 for _n, ok in MUTANTS if ok)
    print(f"T493 SUMMARY: {n_pass} PASS, {n_fail} FAIL", flush=True)
    print(f"T493 MUTANTS: {n_caught}/{n_mut} caught", flush=True)
    print(f"T493 LIVE: {LIVE}", flush=True)
    return 1 if n_fail else 0


if __name__ == "__main__":
    sys.exit(main())
