#!/usr/bin/env python3
"""T-240 — stub-transport reseat-resilience suite for tools/h12/sidc-payload.py.

Deterministic and offline: a fake transport models the camera's PTP surface and
the card reseats (the camera drops and re-raises USB on card-in, runbook §27).
No USB import, no device, no stdin.  Exercises the patched --run recovery layer:

  (a) card-in re-enumerations at every owner reinsert      (proactive reopen)
  (a2) a drop racing the first post-reseat op              (reactive reopen)
  (b) a spontaneous mid-round drop                         (reactive reopen)
  (c) a camera that never comes back                       (bounded abort + warning)
  (d) OpenSession 0x201E -> another port reset             (R3)
  (e) --run/--restore startup open; CloseSession 0x200A     (R1/R3, informational)
  (f) the owner gate still refuses --run without the flag   (R5)
  (g) --plan / --check-image byte-identical to the pre-patch output (R4)

and, to prove the suite tests the thing (F63 lesson), two mutations:
  M-A  bypass Link.reconnect after startup -> every reseat/drop scenario must FAIL;
  M-B  bypass the reactive disconnect test  -> (b) must FAIL, (a) still passes.

Usage: python3 -I tests/t240-reseat-resilience.py [--check]
Exit 0 = every check PASS; 1 = a check failed; 2 = the tool could not be loaded.
"--check" prints failures and the summary only.
"""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import os
import sys
import types

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.normpath(os.path.join(HERE, "..", "tools", "h12", "sidc-payload.py"))

#: sha256 of the pre-patch (a69beed) CLI outputs; the T-240 contract is that the
#: plan/command sequence did not move.  Recomputed from `git show a69beed:...`.
PLAN_SHA256 = "649ba660db2f775da5f0b316ace6198e616226eea388196f6b8dee713bd01300"
CHECK_IMAGE_SHA256 = "a375d2e705d0983f873ba8fcfa0f8ff3c8106ccf76504c00f867b836d07e0157"

_LOAD_N = [0]


def load_tool():
    """Load a fresh tool module (fresh classes) so mutations stay isolated."""
    _LOAD_N[0] += 1
    name = f"sidc_payload_t240_{_LOAD_N[0]}"
    spec = importlib.util.spec_from_file_location(name, TOOL)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {TOOL}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class StubUSBError(OSError):
    """The libusb stale-handle error: USBError(..., errno=19)."""

    def __init__(self, msg="No such device (it may have been disconnected)", errno=19):
        super().__init__(errno, msg)


class Device:
    """Shared fake-camera state; handles are epoch-bound like real USB handles."""

    def __init__(self, mod):
        self.hook = list(mod.FAMILY)
        self.place = [0] * 8
        self.counter = mod.COUNTER_SEED
        self.hook_off = mod.HOOK_OFF
        self.place_off = mod.PLACE_OFF
        self.epoch = 0
        self.handles = 0
        self.open_attempts = 0
        self.opens_ok = 0
        self.port_resets = 0
        self.closes = 0
        self.attempts = 0
        self.faults = 0
        self.reads = []
        self.writes = []
        self.op_log = []              # (attempt, kind, offset[, words])
        self.events = []              # ordered ("open", k) / ("port_reset",) / ("card",)
        self.script = {}              # attempt number -> "drop" (one-shot)
        self.dead_from = None         # every op/open at attempt >= this fails
        self.pending_201e = 0

    # -- simulated hardware events -----------------------------------------
    def new_handle(self):
        self.handles += 1
        return FakeHandle(self)

    def port_reset(self):
        self.port_resets += 1
        self.epoch += 1
        self.events.append(("port_reset", self.epoch))

    def card_event(self):
        """The camera drops and re-raises the connection (card-in)."""
        self.epoch += 1
        self.events.append(("card", self.epoch))


class FakeHandle:
    def __init__(self, dev):
        self.dev = dev
        self.epoch = dev.epoch
        self.closed = False
        self.queue = []

    def _fail(self):
        self.dev.faults += 1
        raise StubUSBError()

    def _check(self, kind, offset, words=None):
        dev = self.dev
        dev.attempts += 1
        n = dev.attempts
        entry = (n, kind, offset) if words is None else (n, kind, offset, tuple(words))
        dev.op_log.append(entry)
        dev.events.append(("op", n))
        if dev.script.pop(n, None) == "drop":
            dev.epoch += 1          # the port dropped just before this op
        if dev.dead_from is not None and n >= dev.dead_from:
            self._fail()
        if self.closed or self.epoch != dev.epoch:
            self._fail()
        return n

    def _dead(self):
        return self.dev.dead_from is not None and self.dev.attempts >= self.dev.dead_from

    # -- PTP transport surface ---------------------------------------------
    def cmd(self, code, params):
        dev = self.dev
        if code == 0x1002:
            dev.open_attempts += 1
            dev.events.append(("open", dev.open_attempts))
        if self.closed or self.epoch != dev.epoch or self._dead():
            dev.faults += 1
            raise StubUSBError()
        if code == 0x1002:
            if dev.pending_201e:
                dev.pending_201e -= 1
                self.queue.append((0x201E, 0, ()))
            else:
                dev.opens_ok += 1
                self.queue.append((0x2001, 1, (0,)))
        elif code == 0x1014:
            dev.closes += 1
            self.queue.append((0x200A, 1, ()))
        else:
            raise AssertionError(f"unexpected PTP op {code:#06x}")

    def read_reply(self, timeout=10000):
        if not self.queue:
            raise AssertionError("read_reply with no queued reply")
        return self.queue.pop(0)

    def read16(self, offset):
        self._check("read16", offset)
        dev = self.dev
        dev.reads.append(offset)
        if offset == dev.hook_off:
            words = list(dev.hook)
        elif offset == 0x121A:
            return (0x2001, (offset, 0x40E4D000, 0x40E4D020, 0, 0))
        elif offset == dev.place_off:
            words = dev.place[0:4]
        elif offset == dev.place_off + 0x10:
            words = dev.place[4:8]
        elif offset == dev.place_off + 0x1C:
            return (0x2001, (offset, dev.counter, 0, 0, 0))
        elif offset == 0x3F0:
            return (0x2001, (offset, 0x0000004D, 0, 0, 0))
        else:
            raise AssertionError(f"unexpected read offset {offset:#010x}")
        return (0x2001, (offset, *words))

    def write16(self, offset, words):
        if len(words) != 4:
            raise AssertionError("the framing always carries four words")
        self._check("write16", offset, words)
        dev = self.dev
        dev.writes.append((offset, tuple(words)))
        if offset == dev.hook_off:
            dev.hook = list(words)
        elif offset == dev.place_off:
            dev.place[0:4] = list(words)
        elif offset == dev.place_off + 0x10:
            dev.place[4:8] = list(words)
        else:
            raise AssertionError(f"unexpected write offset {offset:#010x}")
        return (0x2001, (offset, 0, 0, 0, 0))

    def close_session(self):
        self.cmd(0x1014, [])
        return self.read_reply()

    def close(self):
        self.closed = True


def make_confirm(dev, card_in_cues=(), cards_out_cues=()):
    """Owner cue callback; a reseat event fires just before the owner confirms."""
    n = [0]

    def confirm():
        n[0] += 1
        if n[0] in card_in_cues or n[0] in cards_out_cues:
            dev.card_event()

    return confirm


def make_link(mod, dev, logs, retries=None):
    kwargs = dict(factory=dev.new_handle, port_reset=dev.port_reset,
                  log_fn=logs.append, backoff_s=0.0, sleep=lambda _s: None)
    if retries is not None:
        kwargs["retries"] = retries
    return mod.Link(**kwargs)


def run_round_fresh(dev, confirm, retries=None):
    mod = load_tool()
    logs = []
    mod.log = logs.append
    link = make_link(mod, dev, logs, retries)
    link.reconnect("startup: stub")
    rc = mod.run_round(link, confirm=confirm)
    return mod, logs, rc


def trace_happy():
    """One clean round; return (mod, dev, logs, rc, op_log, events)."""
    mod = load_tool()
    dev = Device(mod)
    logs = []
    mod.log = logs.append
    link = make_link(mod, dev, logs)
    link.reconnect("startup: stub")
    rc = mod.run_round(link, confirm=make_confirm(dev, card_in_cues={2, 4, 6}))
    return mod, dev, logs, rc


def first_op_after_open(dev, k):
    seen = False
    for ev in dev.events:
        if ev[0] == "open" and ev[1] == k:
            seen = True
            continue
        if seen and ev[0] == "op":
            return ev[1]
    raise AssertionError(f"no op after open #{k}")


# --- checks ----------------------------------------------------------------

class Checker:
    def __init__(self, quiet):
        self.quiet = quiet
        self.n = 0
        self.fails = []

    def check(self, name, fn):
        self.n += 1
        try:
            detail = fn()
            if not self.quiet:
                print(f"PASS  {name}" + (f"  ({detail})" if detail else ""))
        except Exception as exc:                       # noqa: BLE001
            self.fails.append((name, exc))
            print(f"FAIL  {name}: {type(exc).__name__}: {exc}")

    def summary(self):
        ok = self.n - len(self.fails)
        print(f"\nT-240 reseat-resilience: {ok}/{self.n} checks PASS"
              + ("" if not self.fails else f" — {len(self.fails)} FAILED"))
        return 0 if not self.fails else 1


def main(argv):
    quiet = "--check" in argv
    if not os.path.exists(TOOL):
        print(f"BLOCKED: tool not found at {TOOL}")
        return 2
    try:
        probe = load_tool()
    except Exception as exc:                           # noqa: BLE001
        print(f"BLOCKED: cannot load the tool: {exc}")
        return 2

    c = Checker(quiet)

    # -- R4: plan identity (hashes of the pre-patch CLI outputs) -----------
    c.check("R4 plan output byte-identical (sha256)", lambda: _plan_identity(probe))
    c.check("R4 check-image output byte-identical (sha256)", lambda: _check_identity(probe))

    # -- R5: the owner gate is unchanged -----------------------------------
    c.check("R5 --run without the gate refuses (rc 2)", lambda: _gate_refusal())

    # -- R1: startup opens the session; restore-only path ------------------
    c.check("R1 --run startup opens one fresh session", lambda: _startup_run())
    c.check("R1 --restore startup restore PASS", lambda: _startup_restore())

    # -- the traced sequence (fixes the semantic indices the faults use) ---
    mod, dev, logs, rc = trace_happy()
    if rc != 0:
        print(f"FAIL  trace round did not complete (rc={rc}); later indices undefined")
        c.n += 1
        c.fails.append(("trace round", RuntimeError(f"rc={rc}")))
        return c.summary()

    post_reseat = first_op_after_open(dev, 3)     # open #1 startup, #2 pause, #3 card-in
    payload_write = next(n for n, kind, off, *rest in dev.op_log
                         if kind == "write16" and off == dev.hook_off
                         and rest and rest[0][1] == probe.PLACE_VA)

    # -- the behavioural scenarios -----------------------------------------
    c.check("R1 clean round with card-in re-enumeration completes",
            lambda: _clean_round(probe))
    c.check("R1 reactive: drop racing the first post-reseat op (attempt %d)" % post_reseat,
            lambda: _drop_race(probe, post_reseat))
    c.check("R1 reactive: spontaneous mid-round drop (attempt %d)" % payload_write,
            lambda: _midround_drop(probe, payload_write))
    c.check("R2 never-recovering camera: bounded abort + restore attempt + warning",
            lambda: _never_recovers(probe, payload_write))
    c.check("R3 0x201E -> another port reset, no CloseSession in recovery",
            lambda: _stale_tid(probe))
    c.check("R3 CloseSession 0x200A stays informational", lambda: _close_200a())
    c.check("R2 reconnect budget is bounded", lambda: _bounded_reconnect(probe))
    c.check("R2 disconnect classifier is scoped to ENODEV", lambda: _classifier(probe))

    # -- the suite tests the thing (mutations) -----------------------------
    c.check("M-A bypass reopen -> clean round FAILS (suite is not vacuous)",
            lambda: _mutation_no_reopen(probe, False))
    c.check("M-A bypass reopen -> drop-race FAILS", lambda: _mutation_no_reopen(probe, True))
    c.check("M-B bypass reactive check -> mid-round drop FAILS",
            lambda: _mutation_no_reactive(probe, payload_write))
    c.check("M-B bypass reactive check -> proactive reseat still completes",
            lambda: _mutation_no_reactive_proactive_ok(probe))

    return c.summary()


def _plan_identity(mod):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = mod.plan()
    if rc != 0:
        raise AssertionError(f"plan() rc={rc}")
    got = hashlib.sha256(out.getvalue().encode()).hexdigest()
    if got != PLAN_SHA256:
        raise AssertionError(f"plan sha256 {got} != pre-patch {PLAN_SHA256}")
    return got[:16] + "…"


def _check_identity(mod):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = mod._check_image()
    if rc != 0:
        raise AssertionError(f"check_image() rc={rc}")
    got = hashlib.sha256(out.getvalue().encode()).hexdigest()
    if got != CHECK_IMAGE_SHA256:
        raise AssertionError(f"check-image sha256 {got} != pre-patch {CHECK_IMAGE_SHA256}")
    return got[:16] + "…"


def _gate_refusal():
    mod = load_tool()
    old = sys.argv
    sys.argv = ["sidc-payload.py", "--run"]
    try:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = mod.main()
    finally:
        sys.argv = old
    txt = out.getvalue()
    if rc != 2 or "REFUSING" not in txt:
        raise AssertionError(f"rc={rc}, output={txt!r}")
    return "rc 2, REFUSING"


def _fake_writer(mod, dev):
    return types.SimpleNamespace(PtpUsb=dev.new_handle)


def _startup_run():
    mod = load_tool()
    dev = Device(mod)
    logs = []
    mod.log = logs.append
    mod._load_writer = lambda: _fake_writer(mod, dev)
    mod._usb_port_reset = dev.port_reset
    mod._default_confirm = make_confirm(dev, card_in_cues={2, 4, 6})
    # T-307 scoping: this check is about session/reopen counting, not the .brn guard
    # (tested with a card store by tests/t306-driver-safety.py Q4.cli.*).  The stub
    # has no card store, so the guard is replaced by a counting pass -- and the count
    # is asserted, so a run_live that stops calling the guard still fails here.
    guard_calls = []
    mod.brn_guard = lambda io, emit=None: guard_calls.append(1) or True
    rc = mod.run_live(False)
    if rc != 0:
        raise AssertionError(f"run_live rc={rc}")
    if len(guard_calls) != 4:
        raise AssertionError(f"expected 4 guard calls (round start + 3 arms), got {len(guard_calls)}")
    if dev.opens_ok != 7:
        raise AssertionError(f"expected 7 sessions (startup + 6 pauses), got {dev.opens_ok}")
    if dev.hook != list(mod.FAMILY):
        raise AssertionError("the final hook is not the installed family")
    if dev.closes != 1:
        raise AssertionError(f"expected one CloseSession, got {dev.closes}")
    return f"7 opens, {dev.port_resets} port resets, rc 0"


def _startup_restore():
    mod = load_tool()
    dev = Device(mod)
    logs = []
    mod.log = logs.append
    mod._load_writer = lambda: _fake_writer(mod, dev)
    mod._usb_port_reset = dev.port_reset
    rc = mod.run_live(True)
    if rc != 0:
        raise AssertionError(f"restore rc={rc}")
    if dev.opens_ok != 1 or dev.port_resets != 1:
        raise AssertionError(f"opens={dev.opens_ok} resets={dev.port_resets}")
    if dev.writes != [(dev.hook_off, tuple(mod.FAMILY))]:
        raise AssertionError(f"writes={dev.writes!r}")
    return "one startup session, family verified"


def _clean_round(mod):
    dev = Device(mod)
    logs = []
    mod.log = logs.append
    link = make_link(mod, dev, logs)
    link.reconnect("startup: stub")
    rc = mod.run_round(link, confirm=make_confirm(dev, card_in_cues={2, 4, 6}))
    if rc != 0:
        raise AssertionError(f"rc={rc}; tail={logs[-3:]}")
    if dev.opens_ok != 7:
        raise AssertionError(f"expected 7 opens, got {dev.opens_ok}")
    hook_writes = [w for off, w in dev.writes if off == dev.hook_off]
    expect = [tuple(mod.hook_block(mod.GADGET_D)), tuple(mod.FAMILY),
              tuple(mod.hook_block(mod.GADGET_I)), tuple(mod.FAMILY),
              tuple(mod.hook_block(mod.PLACE_VA)), tuple(mod.FAMILY)]
    if hook_writes != expect:
        raise AssertionError(f"hook write sequence drifted: {hook_writes!r}")
    if dev.place != list(mod.PAYLOAD_WORDS):
        raise AssertionError("the payload words are not A6")
    if dev.hook != list(mod.FAMILY):
        raise AssertionError("final hook != family")
    if dev.counter != mod.COUNTER_SEED:
        raise AssertionError("the stub executed the payload (it must not)")
    return "6 hook writes, payload intact, final hook = family"


def _drop_race(mod, at):
    dev = Device(mod)
    dev.script[at] = "drop"
    logs = []
    mod.log = logs.append
    link = make_link(mod, dev, logs)
    link.reconnect("startup: stub")
    rc = mod.run_round(link, confirm=make_confirm(dev, card_in_cues={2, 4, 6}))
    if rc != 0:
        raise AssertionError(f"rc={rc}; tail={logs[-3:]}")
    if not any("the handle went stale" in m for m in logs):
        raise AssertionError("the reactive reopen did not fire")
    if dev.opens_ok != 8:
        raise AssertionError(f"expected 8 opens (7 + reactive), got {dev.opens_ok}")
    if dev.hook != list(mod.FAMILY):
        raise AssertionError("final hook != family")
    return f"reconnected, rc 0, {dev.opens_ok} opens"


def _midround_drop(mod, at):
    dev = Device(mod)
    dev.script[at] = "drop"
    logs = []
    mod.log = logs.append
    link = make_link(mod, dev, logs)
    link.reconnect("startup: stub")
    rc = mod.run_round(link, confirm=make_confirm(dev))       # no card events
    if rc != 0:
        raise AssertionError(f"rc={rc}; tail={logs[-3:]}")
    if any("the handle went stale" not in m for m in logs if "went stale" in m):
        raise AssertionError("unexpected stale-handle log")
    if not any("USB disconnect during write16" in m for m in logs):
        raise AssertionError("the reactive reopen did not fire on the payload write")
    if dev.hook != list(mod.FAMILY):
        raise AssertionError("final hook != family")
    return f"reconnected on the payload write, rc 0, {dev.opens_ok} opens"


def _never_recovers(mod, at):
    dev = Device(mod)
    dev.dead_from = at
    logs = []
    mod.log = logs.append
    link = make_link(mod, dev, logs)
    link.reconnect("startup: stub")
    rc = mod.run_round(link, confirm=make_confirm(dev))
    if rc != mod.EXIT_LINK_LOST:
        raise AssertionError(f"rc={rc}, expected EXIT_LINK_LOST={mod.EXIT_LINK_LOST}")
    joined = "\n".join(logs)
    if "attempting the family restore" not in joined:
        raise AssertionError("no restore-first attempt was made")
    if "could NOT be verified restored" not in joined:
        raise AssertionError("no loud warning about the unverified hook")
    if dev.open_attempts > 16 or dev.faults > 14:
        raise AssertionError(f"retries not bounded: opens={dev.open_attempts}, "
                             f"faults={dev.faults}")
    if dev.attempts > at + 1:
        raise AssertionError(f"unbounded op retries: attempts={dev.attempts}, at={at}")
    return f"rc {rc}, {dev.open_attempts} open attempts total, warning emitted"


def _stale_tid(mod):
    dev = Device(mod)
    dev.pending_201e = 1
    logs = []
    mod.log = logs.append
    link = make_link(mod, dev, logs)
    link.reconnect("startup: stub")
    if dev.port_resets != 2:
        raise AssertionError(f"expected another port reset, got {dev.port_resets}")
    if dev.closes != 0:
        raise AssertionError("CloseSession was sent during the 0x201E recovery")
    if not any("another port reset" in m for m in logs):
        raise AssertionError("no 0x201E -> reset log line")
    rc = mod.run_round(link, confirm=make_confirm(dev, card_in_cues={2, 4, 6}))
    if rc != 0:
        raise AssertionError(f"round rc={rc}")
    if dev.closes != 1:
        raise AssertionError(f"the final CloseSession is not exactly one: {dev.closes}")
    return "one extra port reset, no recovery CloseSession, final close 0x200A ignored"


def _close_200a():
    mod = load_tool()
    dev = Device(mod)
    logs = []
    link = make_link(mod, dev, logs)
    link.reconnect("startup: stub")
    link.close_session()
    if dev.closes != 1:
        raise AssertionError(f"closes={dev.closes}")
    if dev.hook != list(mod.FAMILY):
        raise AssertionError("CloseSession disturbed the hook")
    return "0x200A returned, ignored, no exception"


def _bounded_reconnect(mod):
    dev = Device(mod)
    dev.dead_from = 0
    logs = []
    link = make_link(mod, dev, logs, retries=3)
    try:
        link.reconnect("startup: dead")
    except mod.LinkLost:
        pass
    else:
        raise AssertionError("reconnect did not raise LinkLost")
    if dev.open_attempts != 3:
        raise AssertionError(f"expected 3 open attempts, got {dev.open_attempts}")
    if dev.port_resets != 3:
        raise AssertionError(f"expected 3 port resets, got {dev.port_resets}")
    return "3 attempts, then LinkLost"


def _classifier(mod):
    cases = [
        (StubUSBError(), True),
        (OSError(19, "No such device"), True),
        (OSError("No such device"), True),
        (OSError(110, "Operation timed out"), False),
        (RuntimeError("OpenSession failed: 0x200f"), False),
    ]
    for exc, want in cases:
        got = mod.is_disconnect(exc)
        if got != want:
            raise AssertionError(f"is_disconnect({exc!r}) = {got}, want {want}")
    return "ENODEV only; timeouts/protocol errors propagate"


# --- mutations (each loads a fresh module; the class patch is local) --------

def _run_with_reconnect_bypassed(mod, dev, confirm):
    logs = []
    mod.log = logs.append
    link = make_link(mod, dev, logs)
    link.reconnect("startup: stub")
    link.reconnect = lambda *a, **k: None        # M-A: no reopen after startup
    try:
        rc = mod.run_round(link, confirm=confirm)
    except Exception as exc:                      # noqa: BLE001
        return None, logs, exc
    return rc, logs, None


def _mutation_no_reopen(mod, drop_race):
    dev = Device(mod)
    if drop_race:
        # locate the first post-reseat op in a throwaway clean trace
        tdev = Device(mod)
        logs0 = []
        mod.log = logs0.append
        lk = make_link(mod, tdev, logs0)
        lk.reconnect("startup: stub")
        mod.run_round(lk, confirm=make_confirm(tdev, card_in_cues={2, 4, 6}))
        at = first_op_after_open(tdev, 3)
        dev.script[at] = "drop"
        confirm = make_confirm(dev, card_in_cues={2, 4, 6})
        want = "LinkLost/rc 70"
    else:
        confirm = make_confirm(dev, card_in_cues={2, 4, 6})
        want = "LinkLost/rc 70"
    rc, logs, exc = _run_with_reconnect_bypassed(mod, dev, confirm)
    if exc is None and rc == 0:
        raise AssertionError(f"mutation A survived ({want}) — the suite is vacuous")
    if exc is not None and not isinstance(exc, mod.LinkLost):
        raise AssertionError(f"mutation A failed for the wrong reason: {exc!r}")
    if dev.hook != list(mod.FAMILY):
        raise AssertionError("mutated run left a non-family hook (stub bookkeeping)")
    return f"failed as required ({'exception' if exc else f'rc {rc}'})"


def _mutation_no_reactive(mod, at):
    dev = Device(mod)
    dev.script[at] = "drop"
    mod.is_disconnect = lambda _exc: False        # M-B: reactive path disabled
    logs = []
    mod.log = logs.append
    link = make_link(mod, dev, logs)
    link.reconnect("startup: stub")
    try:
        rc = mod.run_round(link, confirm=make_confirm(dev))
    except Exception as exc:                      # noqa: BLE001
        if isinstance(exc, UnboundLocalError):
            raise AssertionError("mutation B masked a tool bug with UnboundLocalError")
        return f"failed as required ({type(exc).__name__})"
    if rc == 0:
        raise AssertionError("mutation B survived the mid-round drop")
    return f"failed as required (rc {rc})"


def _mutation_no_reactive_proactive_ok(mod):
    dev = Device(mod)
    mod.is_disconnect = lambda _exc: False        # M-B again
    logs = []
    mod.log = logs.append
    link = make_link(mod, dev, logs)
    link.reconnect("startup: stub")
    rc = mod.run_round(link, confirm=make_confirm(dev, card_in_cues={2, 4, 6}))
    if rc != 0:
        raise AssertionError(f"proactive reopen alone should complete: rc={rc}")
    return "proactive path is independent of the reactive check"


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
