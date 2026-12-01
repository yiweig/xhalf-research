#!/usr/bin/env python3
"""T-241 — stub-transport suite for the merged-gadget (two-pop) plan.

Deterministic and offline: a fake camera models the PTP surface, the card-OUT
unmount free (the +0x890 hook runs inside FreeNode; the heads advance only when
the hook returns >= 0), the card-IN re-enumeration and stale handles.  No USB
import, no device, no stdin.

Exercises the variant's DISTINCT paths (a suite that replayed the default
round's scenarios would be vacuous here):

  (a)  the clean two-pop round: ONE merged pop (0x40002740) + one payload pop,
       counter seed+n, four hook writes (never 0x40002618/0x40002720);
  (b)  a drop racing the first post-merged-pop read: the reactive reconnect
       fires inside the variant and the round still completes;
  (c)  no free at the merged pop (heads do not move) -> abort 21 + restore;
  (c2) the merged pop returns < 0 -> same heads-do-not-move abort 21 + restore
       (a negative return is a second, distinct cause of the same silent mode);
  (d)  the counter moves during the merged pop -> abort 23 + restore;
  (e)  no free at the payload pop -> abort 42 + restore;
  (f)  the +0x890 family is written back BEFORE the card-IN reseat cue, at both
       pops (M1 ordering, not just "eventually restored");
  (g)  --run --merged without the gate flag still refuses (rc 2);
  (h)  the DEFAULT --plan/--check-image output is byte-identical to the T-240
       pinned hashes, and the merged plan has its own pinned sha256;
  (i)  distinctness: the same stub sees 6 hook writes / both referenced gadgets
       for the default round and 4 hook writes / only the merged gadget for the
       variant (the variant is not a cosmetic alias of the default).

Usage: python3 -I tests/t241-merged-round.py [--check]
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

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.normpath(os.path.join(HERE, "..", "tools", "h12", "sidc-payload.py"))

#: T-240 contract: the default CLI outputs did not move (pinned at f16d21b).
PLAN_SHA256 = "649ba660db2f775da5f0b316ace6198e616226eea388196f6b8dee713bd01300"
CHECK_IMAGE_SHA256 = "a375d2e705d0983f873ba8fcfa0f8ff3c8106ccf76504c00f867b836d07e0157"
#: T-241: the merged plan's own identity (two pops; the merged gadget warning).
MERGED_PLAN_SHA256 = "b7cea08ba9c53424d9913b40679ed3d57070230174e48b4226d16ef441cfbc3a"

_LOAD_N = [0]


def load_tool():
    """Load a fresh tool module (fresh classes) so mutations stay isolated."""
    _LOAD_N[0] += 1
    name = f"sidc_payload_t241_{_LOAD_N[0]}"
    spec = importlib.util.spec_from_file_location(name, TOOL)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {TOOL}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def load_mutant(replacements):
    """Load the tool from patched source (the T-240 M-A/M-B pattern at source level).

    Used only to prove this suite's assertions are not vacuous; the mutants are
    never written to disk or used for any other purpose.
    """
    _LOAD_N[0] += 1
    name = f"sidc_payload_t241_mut_{_LOAD_N[0]}"
    src = open(TOOL, encoding="utf-8").read()
    for old, new in replacements:
        n = src.count(old)
        if n != 1:
            raise RuntimeError(f"mutation anchor appears {n} times: {old[:60]!r}")
        src = src.replace(old, new)
    mod = type(sys)(name)
    mod.__file__ = TOOL
    exec(compile(src, TOOL, "exec"), mod.__dict__)
    return mod


class StubUSBError(OSError):
    """The libusb stale-handle error: USBError(..., errno=19)."""

    def __init__(self, msg="No such device (it may have been disconnected)", errno=19):
        super().__init__(errno, msg)


class Device:
    """Fake camera: PTP surface + the unmount free + epoch-bound USB handles.

    The head pair advances only when the free runs AND the +0x890 hook returns
    r0 >= 0 — that is the tool's live proof that the invocation ran and the
    FreeNode `subs r5,r0,#0; bge` accepted its return.
    """

    def __init__(self, mod):
        self.mod = mod
        self.hook = list(mod.FAMILY)
        self.place = [0] * 8
        self.counter = mod.COUNTER_SEED
        self.heads = [0x40E4D000, 0x40E4D020]
        self.hook_off = mod.HOOK_OFF
        self.place_off = mod.PLACE_OFF
        # knobs
        self.free_enabled = True
        self.ret_override = {}        # hook target -> r0 (e.g. -1 = FreeNode bge fails)
        self.counter_bump_at_merged = 0
        self.payload_n = 1
        # counters
        self.epoch = 0
        self.handles = 0
        self.open_attempts = 0
        self.opens_ok = 0
        self.port_resets = 0
        self.closes = 0
        self.attempts = 0
        self.faults = 0
        self.reads = []
        self.writes = []              # (attempt, offset, words)
        self.op_log = []              # (attempt, kind, offset[, words])
        self.events = []              # ("op", n) / ("open", k) / ("port_reset", e) / ("card", e)
        self.script = {}              # attempt number -> "drop" (one-shot)
        self.dead_from = None
        self.pending_201e = 0
        self.pops = []                # (target, r0) for every card-OUT unmount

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

    # -- the unmount free path ---------------------------------------------
    def _invoke(self, target):
        mod = self.mod
        if target in self.ret_override:
            return self.ret_override[target]
        if target == mod.FAMILY[1]:
            return 1                      # the installed hook returns 1
        if target in (mod.GADGET_D, mod.GADGET_I, mod.MERGED_GADGET):
            if target == mod.MERGED_GADGET and self.counter_bump_at_merged:
                self.counter += self.counter_bump_at_merged
            return 0x2000                 # positive, not 1
        if target == mod.PLACE_VA:
            self.counter += self.payload_n  # the A6 shim: counter += 1, tail -> 0x4005B90C
            return 1
        raise AssertionError(f"unexpected +0x890 hook target {target:#010x}")

    def unmount(self):
        """A card-OUT unmount: FreeNode frees, invoking the +0x890 target."""
        target = self.hook[1]
        r0 = self._invoke(target) if self.free_enabled else None
        self.pops.append((target, r0))
        if self.free_enabled and r0 is not None and r0 >= 0:
            self.heads[0] += 0x20
            self.heads[1] += 0x20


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
        n = self._check("read16", offset)
        dev = self.dev
        dev.reads.append(offset)
        if offset == dev.hook_off:
            words = list(dev.hook)
        elif offset == 0x121A:
            return (0x2001, (offset, dev.heads[0], dev.heads[1], 0, 0))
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
        n = self._check("write16", offset, words)
        dev = self.dev
        dev.writes.append((n, offset, tuple(words)))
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


CARD_OUT_CUES = {1, 3}          # P2 merged card-OUT, P3 payload card-OUT
CARD_IN_CUES = {2, 4}           # P2 card-IN, P3 card-IN


def make_confirm(dev, on_cue=None, card_out=CARD_OUT_CUES, card_in=CARD_IN_CUES):
    """Owner cue callback: the card event fires at the owner's confirmation.

    Cue 1/3 = card-OUT (the unmount free runs with whatever the hook holds);
    cue 2/4 = card-IN (the camera re-enumerates its USB connection).
    """
    n = [0]

    def confirm():
        n[0] += 1
        if on_cue is not None:
            on_cue(n[0], dev)
        if n[0] in card_out:
            dev.unmount()
        elif n[0] in card_in:
            dev.card_event()

    return confirm


def make_link(mod, dev, logs, retries=None):
    kwargs = dict(factory=dev.new_handle, port_reset=dev.port_reset,
                  log_fn=logs.append, backoff_s=0.0, sleep=lambda _s: None)
    if retries is not None:
        kwargs["retries"] = retries
    return mod.Link(**kwargs)


def run_merged(mod, dev, confirm, retries=None):
    """Run the merged round through *this* module (mutants included)."""
    logs = []
    mod.log = logs.append
    link = make_link(mod, dev, logs, retries)
    link.reconnect("startup: stub")
    rc = mod.run_round(link, confirm=confirm, merged=True)
    return mod, logs, rc


def new_device(mod):
    dev = Device(mod)
    return dev


def hook_writes(dev):
    return [w for w in dev.writes if w[1] == dev.hook_off]


# --- trace helpers ---------------------------------------------------------

def first_op_after_open(dev, k):
    seen = False
    for ev in dev.events:
        if ev[0] == "open" and ev[1] == k:
            seen = True
            continue
        if seen and ev[0] == "op":
            return ev[1]
    raise AssertionError(f"no op after open #{k}")


def assert_restore_before_reseat(dev, label):
    """At every card-IN event, the most recent +0x890 write is the family.

    This is an ordering assertion over the recorded event trace: if the tool
    reseated while a gadget or the shim still held the hook, the last hook
    write before that card-IN would not be FAMILY and the check fails.
    """
    writes = {n: w for n, off, w in dev.writes if off == dev.hook_off}
    cards = [i for i, ev in enumerate(dev.events) if ev[0] == "card"]
    if len(cards) != 2:
        raise AssertionError(f"{label}: expected 2 card-IN events, got {len(cards)}")
    for ci in cards:
        last = None
        for ev in dev.events[:ci]:
            if ev[0] == "op" and ev[1] in writes:
                last = ev[1]
        if last is None:
            raise AssertionError(f"{label}: no hook write before card-IN event {ci}")
        if list(writes[last]) != list(dev.mod.FAMILY):
            raise AssertionError(
                f"{label}: the card-IN at event {ci} followed a non-family hook "
                f"write {list(writes[last])!r}")
    return f"{label}: both card-IN events follow a family write"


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
        print(f"\nT-241 merged round: {ok}/{self.n} checks PASS"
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

    # -- identity: default unchanged, merged plan pinned --------------------
    c.check("default --plan byte-identical (sha256)", lambda: _plan_identity(probe))
    c.check("default --check-image byte-identical (sha256)", lambda: _check_identity(probe))
    c.check("merged --plan has its own pinned sha256", lambda: _merged_plan_identity(probe))
    c.check("merged plan names the merged gadget and no referenced gadget",
            lambda: _merged_plan_text(probe))
    c.check("merged plan has 2 card-OUT pops (default has 3)", lambda: _merged_plan_pops(probe))

    # -- the gate is unchanged ---------------------------------------------
    c.check("--run --merged without the gate refuses (rc 2)", lambda: _gate_refusal_merged())
    c.check("--run without --merged still refuses (rc 2)", lambda: _gate_refusal_default())

    # -- the traced clean round fixes the fault indices --------------------
    probe_dev = new_device(probe)
    probe_logs = []
    probe_mod, _, probe_rc = run_merged(
        probe, probe_dev, make_confirm(probe_dev))
    if probe_rc != 0:
        print(f"FAIL  clean merged trace did not complete (rc={probe_rc})")
        c.n += 1
        c.fails.append(("clean merged trace", RuntimeError(f"rc={probe_rc}")))
        return c.summary()
    at_post_merged = first_op_after_open(probe_dev, 2)

    # -- (a) the clean two-pop round ---------------------------------------
    c.check("(a) clean two-pop round: rc 0, counter seed+1, 4 hook writes",
            lambda: _clean(probe))
    # -- (i) distinctness on the same stub ---------------------------------
    c.check("(i) default round still installs both referenced gadgets (6 writes)",
            lambda: _default_distinct(probe))
    # -- (b) reactive reconnect inside the merged sequence -----------------
    c.check("(b) drop racing the post-merged-pop read: reactive reconnect, rc 0",
            lambda: _drop_merged(probe, at_post_merged))
    # -- (c) no free at the merged pop -> abort + restore ------------------
    c.check("(c) no free at the merged pop: abort 21 + restore attempted",
            lambda: _no_free_merged(probe))
    # -- (c2) merged pop returns < 0 -> same silent mode -------------------
    c.check("(c2) merged pop returns <0: abort 21 + restore attempted",
            lambda: _negative_ret_merged(probe))
    # -- (d) counter moved at the merged pop -> abort + restore ------------
    c.check("(d) counter moved at the merged pop: abort 23 + restore attempted",
            lambda: _counter_moved(probe))
    # -- (e) no free at the payload pop -> abort + restore -----------------
    c.check("(e) no free at the payload pop: abort 42 + restore attempted",
            lambda: _no_free_payload(probe))
    # -- (f) restore ordering before each card-IN --------------------------
    c.check("(f) family restore precedes the card-IN at both pops",
            lambda: _restore_ordering(probe))
    # -- mutations: the suite tests the thing ------------------------------
    c.check("(M1) ignoring --merged -> (a) must FAIL (suite is not vacuous)",
            lambda: _mutation_dispatch_ignored())
    c.check("(M2) dropping the merged no-free gate -> (c) must FAIL",
            lambda: _mutation_no_heads_gate())
    c.check("(M3) moving the restore after the reseat -> (f) must FAIL",
            lambda: _mutation_restore_after_reseat())

    return c.summary()


def _plan_identity(mod):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = mod.plan()
    if rc != 0:
        raise AssertionError(f"plan() rc={rc}")
    got = hashlib.sha256(out.getvalue().encode()).hexdigest()
    if got != PLAN_SHA256:
        raise AssertionError(f"plan sha256 {got} != pinned {PLAN_SHA256}")
    return got[:16] + "…"


def _check_identity(mod):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = mod._check_image()
    if rc != 0:
        raise AssertionError(f"check_image() rc={rc}")
    got = hashlib.sha256(out.getvalue().encode()).hexdigest()
    if got != CHECK_IMAGE_SHA256:
        raise AssertionError(f"check-image sha256 {got} != pinned {CHECK_IMAGE_SHA256}")
    return got[:16] + "…"


def _merged_plan_identity(mod):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = mod.plan_merged()
    if rc != 0:
        raise AssertionError(f"plan_merged() rc={rc}")
    got = hashlib.sha256(out.getvalue().encode()).hexdigest()
    if got != MERGED_PLAN_SHA256:
        raise AssertionError(f"merged plan sha256 {got} != pinned {MERGED_PLAN_SHA256}")
    return got[:16] + "…"


def _merged_plan_text(mod):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        mod.plan_merged()
    txt = out.getvalue()
    if f"{mod.MERGED_GADGET:#010x}" not in txt:
        raise AssertionError("the merged gadget address is absent from the plan")
    for gadget in (mod.GADGET_D, mod.GADGET_I):
        if f"{gadget:#010x}" in txt:
            raise AssertionError(f"the merged plan still installs {gadget:#010x}")
    if "UNREFERENCED" not in txt:
        raise AssertionError("the unreferenced-routine warning is absent")
    return "merged gadget + warning present, referenced gadgets absent"


def _merged_plan_pops(mod):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        mod.plan_merged()
    merged = out.getvalue()
    out2 = io.StringIO()
    with contextlib.redirect_stdout(out2):
        mod.plan()
    default = out2.getvalue()
    nm = merged.count("# PAUSE")
    nd = default.count("# PAUSE")
    if nm != 4 or nd != 6:
        raise AssertionError(f"pause cues: merged={nm} (want 4), default={nd} (want 6)")
    return f"{nm // 2} pops vs {nd // 2} pops"


def _gate_refusal_merged():
    mod = load_tool()
    old = sys.argv
    sys.argv = ["sidc-payload.py", "--run", "--merged"]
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


def _gate_refusal_default():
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


def _clean(mod, dev=None):
    dev = new_device(mod) if dev is None else dev
    m, logs, rc = run_merged(mod, dev, make_confirm(dev))
    if rc != 0:
        raise AssertionError(f"rc={rc}; tail={logs[-4:]}")
    hw = [w[2] for w in hook_writes(dev)]
    expect = [tuple(m.hook_block(m.MERGED_GADGET)), tuple(m.FAMILY),
              tuple(m.hook_block(m.PLACE_VA)), tuple(m.FAMILY)]
    if hw != expect:
        raise AssertionError(f"hook write sequence drifted: {hw!r}")
    if dev.place != list(m.PAYLOAD_WORDS):
        raise AssertionError("the payload words are not A6")
    if dev.hook != list(m.FAMILY):
        raise AssertionError("the final hook is not the installed family")
    if dev.counter != m.COUNTER_SEED + 1:
        raise AssertionError(f"counter {dev.counter:#x} != seed+1")
    if dev.opens_ok != 5:
        raise AssertionError(f"expected 5 sessions (startup + 4 pauses), got {dev.opens_ok}")
    if dev.heads[0] != 0x40E4D040:
        raise AssertionError(f"the heads advanced {dev.heads} (want +0x20 twice)")
    if dev.pops[0][0] != m.MERGED_GADGET or dev.pops[1][0] != m.PLACE_VA:
        raise AssertionError(f"pops {dev.pops!r}")
    if not any("merged post-pop counter: 0x5a5a0000" in msg for msg in logs):
        raise AssertionError("the merged-pop counter read is not logged at the seed")
    return "4 hook writes, counter 0x5A5A0001, heads +0x40, 5 sessions"


def _default_distinct(mod):
    dev = new_device(mod)
    logs = []
    mod.log = logs.append
    link = make_link(mod, dev, logs)
    link.reconnect("startup: stub")
    rc = mod.run_round(link, confirm=make_confirm(dev), merged=False)
    if rc != 0:
        raise AssertionError(f"the default round under this stub rc={rc}")
    hw = [w[2] for w in hook_writes(dev)]
    expect = [tuple(mod.hook_block(mod.GADGET_D)), tuple(mod.FAMILY),
              tuple(mod.hook_block(mod.GADGET_I)), tuple(mod.FAMILY),
              tuple(mod.hook_block(mod.PLACE_VA)), tuple(mod.FAMILY)]
    if hw != expect:
        raise AssertionError(f"default hook writes drifted: {hw!r}")
    if any(w[2][1] == mod.MERGED_GADGET for w in hook_writes(dev)):
        raise AssertionError("the default round installed the merged gadget")
    return "default = 6 writes, merged = 4 writes, disjoint gadget sets"


def _drop_merged(mod, at):
    dev = new_device(mod)
    dev.script[at] = "drop"
    m, logs, rc = run_merged(mod, dev, make_confirm(dev))
    if rc != 0:
        raise AssertionError(f"rc={rc}; tail={logs[-4:]}")
    if not any("the handle went stale" in msg for msg in logs):
        raise AssertionError("the reactive reopen did not fire")
    if dev.opens_ok != 6:
        raise AssertionError(f"expected 6 opens (5 + reactive), got {dev.opens_ok}")
    if dev.counter != m.COUNTER_SEED + 1:
        raise AssertionError(f"counter {dev.counter:#x} != seed+1")
    if dev.hook != list(m.FAMILY):
        raise AssertionError("the final hook is not the installed family")
    return f"reconnected at attempt {at}, rc 0, counter advanced"


def _no_free_merged(mod):
    dev = new_device(mod)
    dev.free_enabled = False
    m, logs, rc = run_merged(mod, dev, make_confirm(dev))
    if rc != 21:
        raise AssertionError(f"rc={rc}, expected 21; tail={logs[-4:]}")
    if not any("heads did not move at the merged pop" in msg for msg in logs):
        raise AssertionError("no heads-did-not-move abort line")
    if dev.hook != list(m.FAMILY):
        raise AssertionError("the hook was not restored after the abort")
    if any(w[2] == tuple(m.hook_block(m.PLACE_VA)) for w in hook_writes(dev)):
        raise AssertionError("the payload was installed despite the abort")
    if len(dev.pops) != 1 or dev.pops[0][1] is not None:
        raise AssertionError(f"expected exactly one (non-executed) pop, got {dev.pops!r}")
    if any("could NOT be verified restored" in msg for msg in logs):
        raise AssertionError("the restore was left to the cleanup instead of the body")
    return "rc 21, family restored in-body, payload never installed"


def _negative_ret_merged(mod):
    dev = new_device(mod)
    dev.ret_override[mod.MERGED_GADGET] = -1
    m, logs, rc = run_merged(mod, dev, make_confirm(dev))
    if rc != 21:
        raise AssertionError(f"rc={rc}, expected 21; tail={logs[-4:]}")
    if dev.free_enabled and dev.heads[0] != 0x40E4D000:
        raise AssertionError("the stub advanced the heads on a negative return")
    if dev.hook != list(m.FAMILY):
        raise AssertionError("the hook was not restored after the abort")
    return "negative return -> no free -> rc 21, family restored"


def _counter_moved(mod):
    dev = new_device(mod)
    dev.counter_bump_at_merged = 1
    m, logs, rc = run_merged(mod, dev, make_confirm(dev))
    if rc != 23:
        raise AssertionError(f"rc={rc}, expected 23; tail={logs[-4:]}")
    if not any("the counter moved during the merged pop" in msg for msg in logs):
        raise AssertionError("no counter-moved abort line")
    if dev.hook != list(m.FAMILY):
        raise AssertionError("the hook was not restored after the abort")
    return "rc 23, family restored"


def _no_free_payload(mod):
    def on_cue(n, dev):
        if n == 3:
            dev.free_enabled = False

    dev = new_device(mod)
    m, logs, rc = run_merged(mod, dev, make_confirm(dev, on_cue=on_cue))
    if rc != 42:
        raise AssertionError(f"rc={rc}, expected 42; tail={logs[-4:]}")
    if not any("heads did not move at the payload pop" in msg for msg in logs):
        raise AssertionError("no heads-did-not-move abort line at the payload pop")
    if dev.hook != list(m.FAMILY):
        raise AssertionError("the hook was not restored after the abort")
    if dev.counter != m.COUNTER_SEED:
        raise AssertionError("the payload ran despite the no-free abort")
    if any("could NOT be verified restored" in msg for msg in logs):
        raise AssertionError("the restore was left to the cleanup instead of the body")
    return "rc 42, family restored in-body, counter still the seed"


def _mutation_dispatch_ignored():
    mod = load_mutant([("rc = (_round_body_merged if merged else _round_body)(link, state, confirm)",
                        "rc = _round_body(link, state, confirm)")])
    dev = new_device(mod)
    try:
        _clean(mod, dev)
    except AssertionError as exc:
        return f"failed as required ({exc})"
    raise AssertionError("mutation M1 survived: the merged round was the default round")


def _mutation_no_heads_gate():
    mod = load_mutant([("""    if not heads_moved(heads_pre, heads_post):
        log(f"ABORT: the heads did not move at the merged pop""",
                        """    if False:
        log(f"ABORT: the heads did not move at the merged pop""")])
    dev = new_device(mod)
    dev.free_enabled = False
    m, logs, rc = run_merged(mod, dev, make_confirm(dev))
    if rc == 21:
        raise AssertionError("mutation M2 survived: the no-free abort still fired")
    return f"failed as required (rc {rc} instead of 21)"


def _mutation_restore_after_reseat():
    mod = load_mutant([(
        """    if not restore():
        log("ABORT: restore after the merged pop failed - do NOT reseat until the "
            "+0x890 slot is verified restored")
        return 30
    _pause("OWNER: reinsert the card; wait for the mount to settle", link, confirm)""",
        """    _pause("OWNER: reinsert the card; wait for the mount to settle", link, confirm)
    if not restore():
        log("ABORT: restore after the merged pop failed - do NOT reseat until the "
            "+0x890 slot is verified restored")
        return 30""")])
    dev = new_device(mod)
    try:
        _restore_ordering(mod)
    except AssertionError as exc:
        return f"failed as required ({str(exc)[:60]}…)"
    raise AssertionError("mutation M3 survived the extra reseat")


def _restore_ordering(mod):
    dev = new_device(mod)
    m, logs, rc = run_merged(mod, dev, make_confirm(dev))
    if rc != 0:
        raise AssertionError(f"clean round rc={rc}")
    return assert_restore_before_reseat(dev, "both pops")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
