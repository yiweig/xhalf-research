#!/usr/bin/env python3
"""T-493 delta tests: SIGKILL suppressor + smoke pre-link quiet check.

Pure offline mocks in the unit sections (injected runner/killall_fn/
suppressor_factory/daemon_check_fn/sleep_fn, fake child, fake
driver/link). Zero USB, zero real killall. The host-only live daemon
suppression check is a separate inline script (see T-493 report),
not part of this file.

Run: /usr/local/bin/python3 -B tests/t493_guard_smoke_delta.py
"""
import ast
import hashlib
import inspect
import io
import math
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import types
from contextlib import redirect_stdout
from pathlib import Path

sys.dont_write_bytecode = True
REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts" / "patches"))

import t489_usb_exclusivity_guard as guard_mod  # noqa: E402
import t489_ptp_smoke as smoke_mod  # noqa: E402

RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond)))
    print(f"{'PASS' if cond else 'FAIL'}: {name}"
          + (f" [{detail}]" if detail and not cond else ""), flush=True)


def sha_of(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def quiet(fn, *args, **kwargs):
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = fn(*args, **kwargs)
    return rc, buf.getvalue()


def stage_smoke_root(tmp):
    root = Path(tmp)
    for rel in ("scripts/patches/t443_live_wrapper.py",
                "scripts/patches/t443_session_driver.py",
                "tools/h12/sidc-payload.py",
                "tools/h12/sidc-write.py"):
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO / rel, dest)
    logs = root / "research" / "sessions" / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    (logs / "s.log").write_text("HEADER pins/go/attestation\n")
    return root


def stage_guard_root(tmp):
    root = Path(tmp)
    dest = root / "scripts/patches/t443_live_wrapper.py"
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(REPO / "scripts/patches/t443_live_wrapper.py", dest)
    logs = root / "research/sessions/logs"
    logs.mkdir(parents=True, exist_ok=True)
    (logs / "g.log").write_text("HEADER\n")
    return root


# ------------------------------------------------------------------ guard
calls = []


def fake_runner(argv, **kw):
    calls.append((list(argv), kw))
    return types.SimpleNamespace(returncode=1)


guard_mod.default_killall_fn(("icdd", "ptpcamerad"), 2.0, runner=fake_runner)
check("default killall argv exactly -KILL icdd,ptpcamerad in order",
      [c[0] for c in calls] == [["/usr/bin/killall", "-KILL", "icdd"],
                                ["/usr/bin/killall", "-KILL", "ptpcamerad"]],
      f"{[c[0] for c in calls]}")
check("default killall kwargs timeout=2.0 check=False no shell/sudo/-9/-m",
      all(c[1].get("timeout") == 2.0 and c[1].get("check") is False
          and c[1].get("shell") is not True for c in calls)
      and all("sudo" not in c[0] and "-9" not in c[0] and "-m" not in c[0]
              and "-TERM" not in c[0] for c in calls))
sig = inspect.signature(guard_mod.default_killall_fn)
check("default_killall_fn signature (names, timeout_s=2.0, runner=None)",
      list(sig.parameters) == ["names", "timeout_s", "runner"]
      and sig.parameters["timeout_s"].default == 2.0
      and sig.parameters["runner"].default is None)

hits = []
sup = guard_mod.Suppressor(killall_fn=lambda n, t: hits.append(tuple(n)))
check("Suppressor defaults interval=0.1 names exact timeout=2.0",
      sup.interval_s == 0.1
      and sup.names == ("icdd", "ptpcamerad")
      and sup.killall_timeout_s == 2.0)
with sup:
    time.sleep(0.25)
check("Suppressor loop repeats and stops/joins cleanly",
      sup.pass_count >= 2 and len(hits) >= 2 and not sup.is_alive())

# AST/source: daemon killall is -KILL; child-group TERM->KILL untouched.
guard_src = (REPO / "scripts/patches/t489_usb_exclusivity_guard.py").read_text()
tree = guard_mod.ast = ast.parse(guard_src)
segs = {}
for node in ast.walk(tree):
    if isinstance(node, ast.FunctionDef):
        segs[node.name] = ast.get_source_segment(guard_src, node) or ""
check("default_killall_fn source uses -KILL and not -TERM/-9/sudo",
      '"/usr/bin/killall", "-KILL"' in segs.get("default_killall_fn", "")
      and "-TERM" not in segs.get("default_killall_fn", "")
      and '"/usr/bin/sudo"' not in segs.get("default_killall_fn", "")
      and '"-9"' not in segs.get("default_killall_fn", ""))
check("child-group termination still SIGTERM then SIGKILL",
      "signal.SIGTERM" in segs.get("_terminate_child_group", "")
      and "signal.SIGKILL" in segs.get("_terminate_child_group", ""))


class FakeChild:
    def __init__(self, behavior="rc", rc=0, pid=515001):
        self.behavior, self.rc, self.pid = behavior, rc, pid
        self.wait_calls = []
        self._n = 0

    def wait(self, timeout=None):
        self._n += 1
        self.wait_calls.append(timeout)
        if self.behavior == "rc":
            return self.rc
        if self.behavior == "timeout_then_kill":
            if self._n <= 2:
                raise subprocess.TimeoutExpired(cmd="fake", timeout=timeout)
            return -9
        if self.behavior == "keyboard":
            if self._n == 1:
                raise KeyboardInterrupt()
            return -15
        if self.behavior == "boom":
            if self._n == 1:
                raise RuntimeError("fake wait boom")
            return -15
        return self.rc


class GHarness:
    def __init__(self):
        self.popen_calls, self.killpg_calls = [], []
        self.killall_calls, self.suppressors = [], []

    def killall_fn(self, names, timeout_s):
        self.killall_calls.append(tuple(names))

    def make_suppressor(self):
        s = guard_mod.Suppressor(killall_fn=self.killall_fn, interval_s=0.02)
        self.suppressors.append(s)
        return s

    def popen_factory(self, child):
        def _f(argv, cwd=None, stdout=None, stderr=None, start_new_session=None):
            self.popen_calls.append({"argv": list(argv), "cwd": cwd,
                                     "stdout": stdout, "stderr": stderr,
                                     "start_new_session": start_new_session})
            return child
        return _f

    def run(self, root, child, **over):
        kw = dict(repo_root=str(root), popen_factory=self.popen_factory(child),
                  killpg_fn=lambda p, s: self.killpg_calls.append((p, s)),
                  sleep_fn=lambda s: None, killall_fn=self.killall_fn,
                  interval_s=0.02, settle_s=0.05,
                  suppressor_factory=self.make_suppressor)
        kw.update(over)
        return quiet(guard_mod.run_guard,
                     "research/sessions/logs/g.log",
                     "research/sessions/logs/g-console.log", **kw)


with tempfile.TemporaryDirectory() as tmp:
    root = stage_guard_root(tmp)
    console = root / "research/sessions/logs/g-console.log"
    for want, label in ((0, "rc0"), (7, "rc7")):
        h = GHarness()
        rc, out = h.run(root, FakeChild(rc=want))
        check(f"guard child {label} passthrough once, suppressor joined",
              rc == want and len(h.popen_calls) == 1
              and not h.suppressors[0].is_alive())
        console.unlink(missing_ok=True)
    h = GHarness()
    child = FakeChild(behavior="timeout_then_kill")
    rc, _o = h.run(root, child, timeout_s=3600)
    check("guard timeout 99 group SIGTERM->SIGKILL reaped joined",
          rc == 99 and h.killpg_calls == [(child.pid, signal.SIGTERM),
                                          (child.pid, signal.SIGKILL)]
          and len(child.wait_calls) >= 3
          and not h.suppressors[0].is_alive())
    console.unlink(missing_ok=True)
    h = GHarness()
    child = FakeChild(behavior="keyboard")
    rc, _o = h.run(root, child)
    check("guard KeyboardInterrupt 130 group TERM joined",
          rc == 130 and h.killpg_calls == [(child.pid, signal.SIGTERM)]
          and not h.suppressors[0].is_alive())
    console.unlink(missing_ok=True)
    h = GHarness()
    rc, out = h.run(root, FakeChild(behavior="boom"))
    check("guard internal error 98 joined",
          rc == 98 and "GUARD EXCEPTION" in out
          and not h.suppressors[0].is_alive())
    console.unlink(missing_ok=True)
    console.write_text("x\n")
    h = GHarness()
    rc, _o = h.run(root, FakeChild())
    check("guard console 'x' exclusivity refusal rc2 spawns nothing",
          rc == 2 and not h.popen_calls and not h.killall_calls)
    console.unlink()
    h = GHarness()
    rc, _o = quiet(guard_mod.run_guard, "../g.log",
                   "research/sessions/logs/g-console.log",
                   repo_root=str(root),
                   popen_factory=h.popen_factory(FakeChild()),
                   killpg_fn=lambda p, s: None, sleep_fn=lambda s: None,
                   killall_fn=h.killall_fn,
                   suppressor_factory=h.make_suppressor)
    check("guard log traversal refusal rc2 spawns nothing",
          rc == 2 and not h.popen_calls and not h.killall_calls)

# ------------------------------------------------------------------ smoke
ssig = inspect.signature(smoke_mod.run_smoke)
check("smoke settle_s default 0.3, sleep_fn/daemon_check_fn params present",
      ssig.parameters["settle_s"].default == 0.3
      and "sleep_fn" in ssig.parameters
      and "daemon_check_fn" in ssig.parameters
      and ssig.parameters["sleep_fn"].default is None
      and ssig.parameters["daemon_check_fn"].default is None)
check("smoke PGREP_PATH is /usr/bin/pgrep; default check argv shape",
      smoke_mod.PGREP_PATH == "/usr/bin/pgrep")
pg_calls = []
alive = smoke_mod._default_daemon_check(
    runner=lambda a, **k: pg_calls.append((list(a), k)) or types.SimpleNamespace(
        returncode=0 if a[-1] == "icdd" else 1))
check("default daemon check uses pgrep -x exact names, rc0=alive",
      alive == ["icdd"]
      and [c[0] for c in pg_calls] == [["/usr/bin/pgrep", "-x", "icdd"],
                                       ["/usr/bin/pgrep", "-x", "ptpcamerad"]]
      and all(c[1].get("check") is False for c in pg_calls))


class FakeSuppressor:
    def __init__(self, counter, order):
        self.counter, self.order = counter, order

    def __enter__(self):
        self.counter["entered"] += 1
        self.order.append("sup_enter")
        return self

    def __exit__(self, *a):
        self.counter["exited"] += 1
        self.order.append("sup_exit")
        return False


def fake_driver(order, behavior="clean"):
    writer = types.SimpleNamespace(PtpUsb=object())

    class IO:
        def __init__(s, link):
            order.append("io")

    class Link:
        def __init__(s, log_fn=None):
            s.log_fn = log_fn

        def reconnect(s, reason):
            order.append("reconnect")
            if s.log_fn:
                s.log_fn(f"reconnect: {reason}")

        def close_session(s):
            order.append("close_session")
            if behavior == "sleep_swallow":
                try:
                    time.sleep(0.3)
                except Exception:
                    pass

        def close(s):
            order.append("close")

    mod = types.SimpleNamespace(
        _load_writer=lambda: writer, _usb_port_reset=object(),
        Link=lambda **kw: Link(log_fn=kw.get("log_fn")), _ZpLinkIO=IO)

    def g(m, io, print_fn=print):
        order.append("guard")
        return behavior != "guard_false"

    return types.SimpleNamespace(_load_module=lambda: mod, guard=g)


def run_fake_smoke(root, behavior="clean", busy=(), timeout_s=None,
                   settle_s=0.3):
    order = []
    counter = {"entered": 0, "exited": 0}
    drv = fake_driver(order, behavior)
    loaded = []

    def loader():
        loaded.append(True)
        order.append("load_driver")
        return drv

    def sleep_fn(secs):
        order.append(("sleep", secs))

    def daemon_check():
        order.append("daemon_check")
        return list(busy)

    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = smoke_mod.run_smoke(
            "research/sessions/logs/s.log", repo_root=str(root),
            timeout_s=timeout_s, load_driver_fn=loader,
            suppressor_factory=lambda: FakeSuppressor(counter, order),
            settle_s=settle_s, sleep_fn=sleep_fn,
            daemon_check_fn=daemon_check)
    log_text = (root / "research/sessions/logs/s.log").read_text()
    return rc, order, buf.getvalue(), counter, loaded, log_text


with tempfile.TemporaryDirectory() as tmp:
    root = stage_smoke_root(tmp)
    log_file = root / "research/sessions/logs/s.log"

    rc, order, out, counter, loaded, log_text = run_fake_smoke(root)
    check("smoke quiet happy path rc0 order sup->sleep(0.3)->check->load",
          rc == 0 and order[:4] == ["sup_enter", ("sleep", 0.3),
                                    "daemon_check", "load_driver"]
          and counter == {"entered": 1, "exited": 1},
          f"rc={rc} order={order}")
    check("smoke QUIET line before reconnect line, exact PASS line",
          "SMOKE PRE-LINK DAEMONS QUIET: icdd and ptpcamerad absent "
          "after SIGKILL settle" in out
          and out.index("SMOKE PRE-LINK DAEMONS QUIET")
          < out.index("reconnect: pre-A0 read-only smoke test")
          and "SMOKE PASS: OpenSession + BRN GUARD PASS + "
              "CloseSession/USB close clean" in out)

    for busy, names in ((["ptpcamerad"], "ptpcamerad"),
                        (["icdd", "ptpcamerad"], "icdd, ptpcamerad")):
        log_file.write_text("HEADER reset\n")
        rc, order, out, counter, loaded, log_text = run_fake_smoke(
            root, busy=busy)
        check(f"smoke busy {busy} refusal rc1 zero USB loader never called",
              rc == 1 and not loaded and "load_driver" not in order
              and "reconnect" not in order
              and counter == {"entered": 1, "exited": 1}
              and ("sleep", 0.3) in order,
              f"rc={rc} order={order} loaded={loaded}")
        check(f"smoke busy {busy} refusal line exact, no FAIL/reconnect/OpenSession",
              f"SMOKE PRE-LINK REFUSAL: daemons still present after 0.3 s "
              f"SIGKILL settle: {names} (zero USB touched)" in log_text
              and "SMOKE FAIL" not in out and "SMOKE FAIL" not in log_text
              and "OpenSession OK" not in out)

    log_file.write_text("HEADER reset\n")
    rc, order, out, counter, loaded, log_text = run_fake_smoke(
        root, behavior="guard_false")
    check("smoke guard False (quiet) still rc1 SMOKE FAIL no PASS",
          rc == 1 and "SMOKE FAIL" in out and "SMOKE PASS:" not in out)

    log_file.write_text("HEADER reset\n")
    rc, order, out, counter, loaded, log_text = run_fake_smoke(
        root, behavior="sleep_swallow", timeout_s=0.05)
    check("smoke close-window expiry (T-491 F1) still rc1 no PASS",
          rc == 1 and "SMOKE FAIL" in out and "SMOKE PASS:" not in out
          and order[-2:] == ["close", "sup_exit"] or
          (rc == 1 and "close" in order))

    for bad in (-0.1, math.nan, math.inf, "0.3", None, True):
        order = []
        counter = {"entered": 0, "exited": 0}

        def loader2(order=order):
            order.append("load_driver")
            return fake_driver(order)

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = smoke_mod.run_smoke(
                "research/sessions/logs/s.log", repo_root=str(root),
                timeout_s=None, load_driver_fn=loader2,
                suppressor_factory=lambda: FakeSuppressor(counter, order),
                settle_s=bad, sleep_fn=lambda s: order.append(("sleep", s)),
                daemon_check_fn=lambda: [])
        check(f"smoke invalid settle_s={bad!r} rc2 suppressor never entered",
              rc == 2 and counter["entered"] == 0 and not order
              and "SMOKE PIN FAIL: invalid settle_s" in buf.getvalue(),
              f"rc={rc} order={order} counter={counter}")

# AST parse clean both scripts; hard pins + frozen files unchanged.
for rel in ("scripts/patches/t489_usb_exclusivity_guard.py",
            "scripts/patches/t489_ptp_smoke.py"):
    try:
        ast.parse((REPO / rel).read_text())
        ok = True
    except SyntaxError:
        ok = False
    check(f"AST parse clean {Path(rel).name}", ok)
check("hard pin wrapper unchanged",
      sha_of(REPO / "scripts/patches/t443_live_wrapper.py")
      == "93afa3ba517624656469bdb627d633f6124e99e2e5d8f7b316d61197e2a0cc85")
check("hard pin driver unchanged",
      sha_of(REPO / "scripts/patches/t443_session_driver.py")
      == "b8075dd1b40c6b2c350d3c981dea3a7d7fda3810a370c054e59975ee010251f8")
check("hard pin signed candidate unchanged",
      sha_of(REPO / "build/images/t482-v1v3-proving-signed.dat")
      == "579872bb751d41cce93f1fbad4713e1ac354bb3935a712b0c2ccc49e50a2a9a4")
check("hard pin stock unchanged",
      sha_of(REPO / "firmware/original/2.00/FPUPDATE.DAT")
      == "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68")
check("frozen t489-selftest unchanged",
      sha_of(REPO / "tests/t489-selftest.py")
      == "92980bd50dafcda92ed16ff17af699214396bf06d0032878095a4f125a412335")
check("frozen t490 revalidate unchanged",
      sha_of(REPO / "tests/t490_revalidate_t491.py")
      == "c9b0cdfbd1cf128e45570c56e583bd0fed17c93e0929a5055fbc85b041fb2bfa")

n_pass = sum(1 for _n, ok in RESULTS if ok)
n_fail = len(RESULTS) - n_pass
print(f"T493 SUMMARY: {n_pass} PASS, {n_fail} FAIL", flush=True)
sys.exit(1 if n_fail else 0)
