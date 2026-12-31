#!/usr/bin/env python3
"""T-489 offline self-tests for the USB-exclusivity guard + PTP smoke.

100% fakes: injected killall runners, fake child processes, fake
killpg/sleep/clocks and a fake driver/link stack.  Running this file
signals no real daemon, opens no USB device and imports no camera
driver.  Exit nonzero on any FAIL.

Run: /usr/local/bin/python3 -B tests/t489-selftest.py
"""
import ast
import hashlib
import io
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

WRAPPER_SHA = "93afa3ba517624656469bdb627d633f6124e99e2e5d8f7b316d61197e2a0cc85"
DRIVER_SHA = "b8075dd1b40c6b2c350d3c981dea3a7d7fda3810a370c054e59975ee010251f8"
PAYLOAD_SHA = "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3"
WRITE_SHA = "136fb9a98b2e10e7b46180f30d4cc833420340c62de2f62625fbdd7d5a6d2e0c"
SIGNED_SHA = "579872bb751d41cce93f1fbad4713e1ac354bb3935a712b0c2ccc49e50a2a9a4"
STOCK_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"

RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond), detail))
    print(f"{'PASS' if cond else 'FAIL'}: {name}"
          + (f" [{detail}]" if detail and not cond else ""), flush=True)


def sha_of(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def quiet(fn, *args, **kwargs):
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = fn(*args, **kwargs)
    return rc, buf.getvalue()


def stage_repo(tmp):
    """Stage a fake repo root: pinned files copied, logs/ + header log."""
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
    (logs / "t489-fake-session.log").write_text(
        "FAKE HEADER pins/go/attestation (pre-written by lead)\n")
    return root


class FakeChild:
    """Fake subprocess.Popen child with scripted wait() behaviour."""

    def __init__(self, behavior="rc", rc=0, pid=424242, wait_sleep_s=0.0):
        self.pid = pid
        self.behavior = behavior
        self.rc = rc
        self.wait_sleep_s = wait_sleep_s
        self.wait_calls = []
        self.killed_by = []
        self._n = 0

    def wait(self, timeout=None):
        self._n += 1
        self.wait_calls.append(timeout)
        if self.wait_sleep_s:
            time.sleep(self.wait_sleep_s)
        if self.behavior == "rc":
            return self.rc
        if self.behavior == "timeout_then_kill":
            if self._n <= 2:
                raise subprocess.TimeoutExpired(cmd="fake", timeout=timeout)
            return -9
        if self.behavior == "timeout_then_term_ok":
            if self._n == 1:
                raise subprocess.TimeoutExpired(cmd="fake", timeout=timeout)
            return -15
        if self.behavior == "keyboard":
            if self._n == 1:
                raise KeyboardInterrupt()
            return -15
        if self.behavior == "boom":
            if self._n == 1:
                raise RuntimeError("fake wait boom")
            return -15
        return self.rc


class Harness:
    """Records popen/killpg/sleep/killall/suppressor activity."""

    def __init__(self):
        self.popen_calls = []
        self.killpg_calls = []
        self.sleep_calls = []
        self.killall_calls = []
        self.suppressors = []

    def killall_fn(self, names, timeout_s):
        self.killall_calls.append((tuple(names), timeout_s,
                                    time.monotonic()))

    def make_suppressor(self):
        sup = guard_mod.Suppressor(killall_fn=self.killall_fn,
                                   interval_s=0.02)
        self.suppressors.append(sup)
        return sup

    def popen_factory(self, child):
        def _factory(argv, cwd=None, stdout=None, stderr=None,
                     start_new_session=None):
            self.popen_calls.append({
                "argv": list(argv), "cwd": cwd, "stdout": stdout,
                "stderr": stderr, "start_new_session": start_new_session,
            })
            child._stdout_handle = stdout
            return child
        return _factory

    def killpg_fn(self, pid, sig):
        self.killpg_calls.append((pid, sig))

    def sleep_fn(self, secs):
        self.sleep_calls.append(secs)

    def run(self, root, child, log_rel="research/sessions/logs/t489-fake-session.log",
            console_rel="research/sessions/logs/t489-fake-console.log",
            **over):
        kw = dict(repo_root=str(root),
                  popen_factory=self.popen_factory(child),
                  killpg_fn=self.killpg_fn,
                  sleep_fn=self.sleep_fn,
                  killall_fn=self.killall_fn,
                  interval_s=0.02, settle_s=0.05,
                  suppressor_factory=self.make_suppressor)
        kw.update(over)
        return quiet(guard_mod.run_guard, log_rel, console_rel, **kw)


class FakeSuppressor:
    def __init__(self, counter):
        self.counter = counter

    def __enter__(self):
        self.counter["entered"] += 1
        return self

    def __exit__(self, *args):
        self.counter["exited"] += 1
        return False


class FakeLink:
    def __init__(self, order, behavior):
        self.order = order
        self.behavior = behavior

    def reconnect(self, reason):
        self.order.append(f"reconnect:{reason}")
        if self.behavior == "reconnect_raises":
            raise RuntimeError("fake LinkLost EACCES")

    def close_session(self):
        self.order.append("close_session")
        if self.behavior == "close_raises":
            raise RuntimeError("fake close_session boom")

    def close(self):
        self.order.append("close")


def make_fake_driver(order, behavior="clean"):
    writer = types.SimpleNamespace(PtpUsb=object())

    class FakeIO:
        def __init__(self, link):
            order.append("ZpLinkIO")
            self.link = link

    class FakeLinkCls:
        def __new__(cls, factory=None, port_reset=None, log_fn=None,
                    retries=None):
            order.append("Link")
            inst = FakeLink(order, behavior)
            inst.factory = factory
            inst.port_reset = port_reset
            inst.log_fn = log_fn
            inst.retries = retries
            return inst

    mod = types.SimpleNamespace(
        _load_writer=lambda: order.append("load_writer") or writer,
        _usb_port_reset=object(),
        Link=FakeLinkCls,
        _ZpLinkIO=FakeIO,
        _writer=writer,
    )

    def fake_guard(m, io, print_fn=print):
        order.append("guard")
        if behavior == "guard_raises":
            raise TimeoutError("fake guard timeout")
        return behavior != "guard_false"

    driver = types.SimpleNamespace(
        _load_module=lambda: order.append("load_module") or mod,
        guard=fake_guard,
    )
    return driver, mod


def main():
    calls = []

    def fake_runner(argv, **kw):
        calls.append((list(argv), kw))
        return types.SimpleNamespace(returncode=1)

    guard_mod.default_killall_fn(("icdd", "ptpcamerad"), 2.0,
                                  runner=fake_runner)
    check("default killall exact argv+names only",
          [c[0] for c in calls] == [["/usr/bin/killall", "-TERM", "icdd"],
                                     ["/usr/bin/killall", "-TERM",
                                      "ptpcamerad"]]
          and all(c[1].get("check") is False for c in calls)
          and all(c[1].get("timeout") == 2.0 for c in calls))
    check("default killall never sudo/SIGKILL",
          all("sudo" not in c[0] and "-KILL" not in c[0]
              and "-9" not in c[0] for c in calls)
          and guard_mod.SUPPRESSED_NAMES == ("icdd", "ptpcamerad"))

    hits = []
    sup = guard_mod.Suppressor(
        killall_fn=lambda n, t: hits.append((tuple(n), t)), interval_s=0.02)
    with sup:
        time.sleep(0.15)
        alive_inside = sup.is_alive()
    check("suppressor loop runs repeatedly inside context",
          alive_inside and sup.pass_count >= 3 and len(hits) >= 3
          and all(h[0] == ("icdd", "ptpcamerad") for h in hits),
          f"passes={sup.pass_count} hits={len(hits)}")
    check("suppressor thread stopped+joined after context exit",
          not sup.is_alive() and sup.thread is not None
          and not sup.thread.is_alive())

    def bad_killall(names, timeout_s):
        raise OSError("fake killall failure")

    sup_err = guard_mod.Suppressor(killall_fn=bad_killall, interval_s=0.02)
    sup_err.start()
    time.sleep(0.12)
    stopped_err = sup_err.stop()
    check("suppressor survives+records killall errors, still stops",
          stopped_err and sup_err.error_count >= 2
          and bool(sup_err.error_counts))

    with tempfile.TemporaryDirectory() as tmp:
        root = stage_repo(tmp)

        for want_rc, label in ((0, "rc0"), (1, "rc1"), (5, "rc5")):
            h = Harness()
            child = FakeChild(behavior="rc", rc=want_rc)
            rc, out = h.run(root, child)
            console = root / "research/sessions/logs/t489-fake-console.log"
            log_text = (root / "research/sessions/logs/t489-fake-session.log").read_text()
            check(f"guard passes through child {label} verbatim",
                  rc == want_rc and f"WRAPPER_RC={want_rc} in " in out
                  and f"WRAPPER_RC={want_rc} in " in log_text
                  and f"WRAPPER_RC={want_rc} in " in console.read_text())
            check(f"child spawned exactly once ({label})",
                  len(h.popen_calls) == 1)
            check(f"suppressor stopped+joined after {label}",
                  h.suppressors and not h.suppressors[0].is_alive())
            console.unlink()

        h = Harness()
        child = FakeChild(behavior="rc", rc=0, wait_sleep_s=0.36)
        t_start = time.monotonic()
        rc, _out = h.run(root, child)
        t_end = time.monotonic()
        late = [c for c in h.killall_calls
                if t_start + 2 * (t_end - t_start) / 3 <= c[2] <= t_end + 0.05]
        check("suppression continues into final third of child life",
              rc == 0 and len(late) >= 2,
              f"late_calls={len(late)} total={len(h.killall_calls)}")
        check("suppressor stopped after long child",
              not h.suppressors[0].is_alive())
        (root / "research/sessions/logs/t489-fake-console.log").unlink()

        h = Harness()
        child = FakeChild(behavior="timeout_then_kill")
        rc, out = h.run(root, child, timeout_s=3600)
        check("guard timeout exits 99 with group SIGTERM then SIGKILL",
              rc == 99
              and h.killpg_calls == [(child.pid, signal.SIGTERM),
                                     (child.pid, signal.SIGKILL)]
              and len(child.wait_calls) >= 3,
              f"rc={rc} killpg={h.killpg_calls} waits={child.wait_calls}")
        check("timeout: child once, suppressor joined",
              len(h.popen_calls) == 1 and not h.suppressors[0].is_alive())
        (root / "research/sessions/logs/t489-fake-console.log").unlink()

        h = Harness()
        child = FakeChild(behavior="timeout_then_term_ok")
        rc, _out = h.run(root, child, timeout_s=3600)
        check("timeout via SIGTERM only exits 99 without SIGKILL",
              rc == 99 and h.killpg_calls == [(child.pid, signal.SIGTERM)])
        (root / "research/sessions/logs/t489-fake-console.log").unlink()

        h = Harness()
        child = FakeChild(behavior="keyboard")
        rc, _out = h.run(root, child)
        check("KeyboardInterrupt exits 130, group SIGTERM, reaped, joined",
              rc == 130
              and h.killpg_calls == [(child.pid, signal.SIGTERM)]
              and len(child.wait_calls) >= 2
              and len(h.popen_calls) == 1
              and not h.suppressors[0].is_alive(),
              f"rc={rc} killpg={h.killpg_calls}")
        (root / "research/sessions/logs/t489-fake-console.log").unlink()

        h = Harness()
        child = FakeChild(behavior="boom")
        rc, out = h.run(root, child)
        check("unexpected exception exits 98, child group cleaned, joined",
              rc == 98 and "GUARD EXCEPTION" in out
              and len(h.popen_calls) == 1
              and not h.suppressors[0].is_alive())
        (root / "research/sessions/logs/t489-fake-console.log").unlink()

        (root / "scripts/patches/t443_live_wrapper.py").write_text("tampered\n")
        h = Harness()
        rc, out = h.run(root, FakeChild())
        check("wrapper pin mismatch refuses rc=2, spawns nothing",
              rc == 2 and not h.popen_calls and not h.killall_calls
              and not h.suppressors)
        shutil.copyfile(REPO / "scripts/patches/t443_live_wrapper.py",
                        root / "scripts/patches/t443_live_wrapper.py")

        (root / "research/sessions/logs/t489-fake-console.log").write_text("x\n")
        h = Harness()
        rc, _o = h.run(root, FakeChild())
        check("pre-existing console refuses rc=2, spawns nothing",
              rc == 2 and not h.popen_calls and not h.killall_calls)
        (root / "research/sessions/logs/t489-fake-console.log").unlink()

        for bad_log, label in (
                ("../t489-fake-session.log", "dotdot traversal"),
                ("research/sessions/logs/../../t489-fake-session.log",
                 "nested traversal"),
                ("research/patches/t489-fake-session.log", "outside logs"),
                ("/etc/t489-fake-session.log", "absolute path")):
            h = Harness()
            rc, _o = h.run(root, FakeChild(), log_rel=bad_log)
            check(f"log path refused ({label}) rc=2 spawns nothing",
                  rc == 2 and not h.popen_calls and not h.killall_calls)

        h = Harness()
        rc, _o = h.run(root, FakeChild(),
                       console_rel="../t489-console.log")
        check("console traversal refused rc=2 spawns nothing",
              rc == 2 and not h.popen_calls and not h.killall_calls)

        h = Harness()
        rc, _o = h.run(root, FakeChild(),
                       log_rel="research/sessions/logs/nope.log")
        check("nonexistent canonical log refuses rc=2",
              rc == 2 and not h.popen_calls and not h.killall_calls)
        empty = root / "research/sessions/logs/empty.log"
        empty.write_text("")
        h = Harness()
        rc, _o = h.run(root, FakeChild(),
                       log_rel="research/sessions/logs/empty.log")
        check("empty canonical log refuses rc=2",
              rc == 2 and not h.popen_calls and not h.killall_calls)

        h = Harness()
        child = FakeChild(behavior="rc", rc=0)
        rc, _o = h.run(root, child)
        call = h.popen_calls[0] if h.popen_calls else {}
        check("child argv exact + start_new_session + stderr STDOUT + cwd",
              rc == 0
              and call.get("argv") == ["/usr/local/bin/python3", "-B",
                                       "scripts/patches/t443_live_wrapper.py",
                                       "research/sessions/logs/t489-fake-session.log"]
              and call.get("start_new_session") is True
              and call.get("stderr") == subprocess.STDOUT
              and call.get("cwd") == str(root)
              and call.get("stdout") is not None
              and Path(call["stdout"].name).exists())
        (root / "research/sessions/logs/t489-fake-console.log").unlink()

        check("smoke pin check passes on real repo",
              smoke_mod.check_pins(str(REPO)) == [])
        check("driver AST fail-closed flags exact",
              smoke_mod.check_driver_ast(str(REPO)) is None
              and smoke_mod.DRIVER_GO_REQUIRED == "OWNER-GO-T443-DRYRUN")

        counter = {"entered": 0, "exited": 0}
        loaded = []

        def tamper_loader():
            loaded.append(True)
            raise AssertionError("driver must not load on pin failure")

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = smoke_mod.run_smoke(
                "research/sessions/logs/t489-fake-session.log",
                repo_root=str(root), timeout_s=None,
                load_driver_fn=tamper_loader,
                suppressor_factory=lambda: FakeSuppressor(counter),
                hash_map={"scripts/patches/t443_live_wrapper.py": "0" * 64})
        check("smoke tampered pin exits 2, zero load/suppressor/USB",
              rc == 2 and "SMOKE PIN FAIL" in buf.getvalue()
              and not loaded and counter["entered"] == 0)

        def run_fake_smoke(behavior):
            order = []
            driver, mod = make_fake_driver(order, behavior)
            counter = {"entered": 0, "exited": 0}
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = smoke_mod.run_smoke(
                    "research/sessions/logs/t489-fake-session.log",
                    repo_root=str(root), timeout_s=None,
                    load_driver_fn=lambda: driver,
                    suppressor_factory=lambda: FakeSuppressor(counter))
            return rc, order, buf.getvalue(), counter, mod

        rc, order, out, counter, mod = run_fake_smoke("clean")
        check("smoke clean path rc=0 exact PASS line + suppressor balanced",
              rc == 0
              and "SMOKE PASS: OpenSession + BRN GUARD PASS + "
                  "CloseSession/USB close clean" in out
              and counter == {"entered": 1, "exited": 1},
              f"rc={rc} out tail={out[-200:]!r}")
        check("smoke clean call order exact",
              order == ["load_module", "load_writer", "Link", "ZpLinkIO",
                        "reconnect:pre-A0 read-only smoke test", "guard",
                        "close_session", "close"],
              f"order={order}")
        order2 = []
        driver2, mod2 = make_fake_driver(order2, "clean")
        captured = {}
        orig_link = mod2.Link

        class CapLink:
            def __new__(cls, **kw):
                captured.update(kw)
                return orig_link(**kw)

        mod2.Link = CapLink
        with redirect_stdout(io.StringIO()):
            smoke_mod.run_smoke(
                "research/sessions/logs/t489-fake-session.log",
                repo_root=str(root), timeout_s=None,
                load_driver_fn=lambda: driver2,
                suppressor_factory=lambda: FakeSuppressor(
                    {"entered": 0, "exited": 0}))
        check("smoke Link retries=1 factory/port_reset wired",
              captured.get("retries") == 1
              and captured.get("factory") is mod2._writer.PtpUsb
              and captured.get("port_reset") is mod2._usb_port_reset)

        rc, order, out, counter, _m = run_fake_smoke("guard_false")
        check("smoke guard False exits 1 SMOKE FAIL, closes still called",
              rc == 1 and "SMOKE FAIL" in out
              and order[-2:] == ["close_session", "close"]
              and counter == {"entered": 1, "exited": 1})

        rc, order, out, counter, _m = run_fake_smoke("reconnect_raises")
        check("smoke reconnect exception exits 1, finally closes called",
              rc == 1 and "SMOKE FAIL" in out
              and order[-2:] == ["close_session", "close"]
              and counter["exited"] == 1)

        rc, order, out, counter, _m = run_fake_smoke("guard_raises")
        check("smoke TimeoutError exits 1 SMOKE FAIL, suppressor exits",
              rc == 1 and "SMOKE FAIL: TimeoutError" in out
              and counter == {"entered": 1, "exited": 1}
              and order[-2:] == ["close_session", "close"])

        rc, order, out, counter, _m = run_fake_smoke("close_raises")
        check("smoke close exception logged, close still attempted, rc=0",
              rc == 0 and "SMOKE NOTE: close_session raised" in out
              and order[-1] == "close")

        smoke_text = (REPO / "scripts/patches/t489_ptp_smoke.py").read_text()
        check("smoke source wires setitimer/SIGALRM time budget",
              "setitimer" in smoke_text and "ITIMER_REAL" in smoke_text
              and "TimeoutError" in smoke_text)

    smoke_src = (REPO / "scripts/patches/t489_ptp_smoke.py").read_text()
    tree = ast.parse(smoke_src)
    forbidden_attrs = {"write16", "read16", "trigger", "arm", "run_round",
                       "real_run", "write", "cmd"}
    bad_calls = []
    bad_ints = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr in forbidden_attrs:
                bad_calls.append(node.func.attr)
        if isinstance(node, ast.Constant) and isinstance(node.value, int) \
                and not isinstance(node.value, bool):
            if 0x1021 <= node.value <= 0x1027:
                bad_ints.append(node.value)
    check("smoke AST: no forbidden call attributes",
          not bad_calls, f"bad={bad_calls}")
    check("smoke AST: no 0x1021..0x1027 integer literals",
          not bad_ints, f"bad={[hex(v) for v in bad_ints]}")

    for rel in ("scripts/patches/t489_usb_exclusivity_guard.py",
                "scripts/patches/t489_ptp_smoke.py"):
        text = (REPO / rel).read_text()
        check(f"{Path(rel).name} guarded main under __main__",
              'if __name__ == "__main__":' in text
              and "sys.exit(main(" in text)

    check("real wrapper SHA unchanged",
          sha_of(REPO / "scripts/patches/t443_live_wrapper.py") == WRAPPER_SHA)
    check("real driver SHA unchanged",
          sha_of(REPO / "scripts/patches/t443_session_driver.py") == DRIVER_SHA)
    check("real sidc-payload SHA unchanged",
          sha_of(REPO / "tools/h12/sidc-payload.py") == PAYLOAD_SHA)
    check("real sidc-write SHA unchanged",
          sha_of(REPO / "tools/h12/sidc-write.py") == WRITE_SHA)
    check("signed candidate SHA unchanged",
          sha_of(REPO / "build/images/t482-v1v3-proving-signed.dat") == SIGNED_SHA)
    check("stock FPUPDATE.DAT SHA unchanged",
          sha_of(REPO / "firmware/original/2.00/FPUPDATE.DAT") == STOCK_SHA)

    n_pass = sum(1 for _n, ok, _d in RESULTS if ok)
    n_fail = len(RESULTS) - n_pass
    print(f"SUMMARY: {n_pass} PASS, {n_fail} FAIL", flush=True)
    return 1 if n_fail else 0


if __name__ == "__main__":
    sys.exit(main())
