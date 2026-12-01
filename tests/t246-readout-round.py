#!/usr/bin/env python3
"""T-246 — deterministic stub suite for the T-245 read-out round (--readout).

Offline and deterministic: a fake camera models the PTP window (an offset -> word
memory), the merged cache pop, the card-OUT unmount that reaches the +0x890 hook,
and — the point of this suite — the read-out payload's own side effects: the
counter advance (seed+n, even beyond the cap), the slot writes with the
ring-closing values (pre-push in-use next, post-push free head), the 14-word
trailer, and the saturating index.  No USB import, no device, no stdin.

What it exercises (the variant's distinct paths):

  (a)  the clean round: rc 0, PASS, counter seed+3, INDEX 3, MAGIC, LAST, 18 code
       + 26 output + 2 hook writes, the family restored before both reseats;
  (a2) the trailer's F0/U0 are the P3 PRE-PAYLOAD heads, not the P0 baseline
       (the merged pop already pushed nodes — the T-245 section-8 check-7
       correction is load-bearing, not cosmetic);
  (b)  the stub models the payload's side effects, and the tool read them after
       the payload install (F66 lesson: a stub must model what the sweep asserts);
  (c)  n = 0: the payload did not run -> INCONCLUSIVE (rc 100), block untouched;
  (d)  n = 12 > cap: PASS, INDEX saturates at 8, the counter keeps counting,
       LAST moves past slot 7, only 8 slots are written;
  (e)  a sparse run: PASS, reported SPARSE, the free-head ring still closes;
  (f)  a corrupted free-head ring -> ANOMALY (rc 101), the ring check named;
  (g)  a corrupted INDEX -> ANOMALY;  (h) a wrong trailer F0 -> ANOMALY;
  (i)  no free at the merged pop -> abort 87 + restore;
  (j)  the counter moves at the merged pop -> abort 88 + restore;
  (k)  no free at the payload pop -> abort 93 + restore, counter still the seed;
  (l)  a restore that does not read back as the family -> rc 90, FAIL logged
       in-flow and the cleanup warning logged (T-244 discipline);
  (m)  a drop racing the first post-merged-pop read -> reactive reconnect, rc 0;
  (n)  restore ordering: the family write precedes both card-IN events;
  (o)  the gate: --run --readout and --restore --readout without the flag refuse
       (rc 2); --merged and --readout together refuse (rc 2);
  (p)  identity: the default --plan / --check-image and the merged --plan keep
       their pinned hashes; the readout --plan has its own pinned hash; only
       0x1027, 18+26 writes at the T-245 offsets, no write below 0x400, four
       pauses, and a restore before each resume.

and the mutations that keep the suite honest (each loads the tool from patched
source or flips the stub's model; nothing is written to disk):

  M1  bypass the free-head ring check   -> the corrupted-ring scenario must lose
                                           its ANOMALY (the check is load-bearing);
  M2  bypass the INDEX check            -> the corrupted-index scenario likewise;
  M3  drop the stub's cap handling      -> the n>cap scenario must go ANOMALY;
  M4  drop the cap in the stub AND the tool's two cap checks -> the bad model
                                           passes (proving those checks are the catchers);
  M5  drop the stub's counter advance   -> the clean round must go INCONCLUSIVE.

Usage: python3 -I tests/t246-readout-round.py [--check]
Exit 0 = every check PASS; 1 = a check failed; 2 = the tool could not be loaded.
"--check" prints failures and the summary only.
"""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.normpath(os.path.join(HERE, "..", "tools", "h12", "sidc-payload.py"))

#: T-240/T-241 contract: the existing CLI outputs did not move.
PLAN_SHA256 = "649ba660db2f775da5f0b316ace6198e616226eea388196f6b8dee713bd01300"
CHECK_IMAGE_SHA256 = "a375d2e705d0983f873ba8fcfa0f8ff3c8106ccf76504c00f867b836d07e0157"
MERGED_PLAN_SHA256 = "b7cea08ba9c53424d9913b40679ed3d57070230174e48b4226d16ef441cfbc3a"
#: T-246: the read-out plan's own identity.
READOUT_PLAN_SHA256 = "48ed1b55008fbd5be06618600f56066927e280e185c673c128e76eeb03be7074"
#: T-245: the image the plan must install, byte for byte.
IMAGE_SHA256 = "66e37acf45f10e2806c3623204b3c139868c5b92e7ec78a61266553c655acc43"

MERGED_NODES = [0x41A00000 + 0x2A0 * i for i in range(4)]

_LOAD_N = [0]


def load_tool():
    """Load a fresh tool module (fresh classes) so runs stay isolated."""
    _LOAD_N[0] += 1
    name = f"sidc_payload_t246_{_LOAD_N[0]}"
    spec = importlib.util.spec_from_file_location(name, TOOL)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {TOOL}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def load_mutant(replacements):
    """Load the tool from patched source (never written to disk)."""
    _LOAD_N[0] += 1
    name = f"sidc_payload_t246_mut_{_LOAD_N[0]}"
    src = open(TOOL, encoding="utf-8").read()
    for old, new in replacements:
        n = src.count(old)
        if n != 1:
            raise RuntimeError(f"mutation anchor appears {n} times: {old[:70]!r}")
        src = src.replace(old, new)
    mod = type(sys)(name)
    mod.__file__ = TOOL
    exec(compile(src, TOOL, "exec"), mod.__dict__)
    return mod


class StubUSBError(OSError):
    """The libusb stale-handle error: USBError(..., errno=19)."""

    def __init__(self, msg="No such device (it may have been disconnected)", errno=19):
        super().__init__(errno, msg)


class Window:
    """The 0x1027 window as an offset -> 32-bit word memory (zero default)."""

    def __init__(self):
        self.mem = {}

    def word(self, off):
        return self.mem.get(off, 0)

    def set_word(self, off, val):
        self.mem[off] = val & 0xFFFFFFFF

    def block(self, off):
        return [self.word(off + 4 * i) for i in range(4)]

    def set_block(self, off, words):
        for i, w in enumerate(words):
            self.set_word(off + 4 * i, w)


class Device:
    """Fake camera: the window, the merged pop, and the payload's side effects."""

    def __init__(self, mod, n=3, sparse_at=None):
        self.mod = mod
        self.win = Window()
        self.n = n
        self.sparse_at = sparse_at
        # knobs
        self.free_enabled = True
        self.counter_bump_at_merged = 0
        self.corrupt_family_read = False
        self.corrupt_slot = None
        self.f0_override = None
        self.index_override = None
        self.slot_cap_model = True       # False = the cap handling is dropped
        self.counter_enabled = True      # False = the counter advance is dropped
        # state
        self.rec = 0x413E8000
        self.nodes = [0x413E9000 + 0x2A0 * i for i in range(16)]
        self.f0 = 0x40E60000
        self.u0 = self.nodes[0]
        self.hook_calls = 0
        self.family_writes = 0
        self.win.set_block(mod.HOOK_OFF, mod.FAMILY)
        self.win.set_word(mod.RO_HEADS_OFF, self.f0)
        self.win.set_word(mod.RO_HEADS_OFF + 4, self.u0)
        self.win.set_word(mod.RO_TAIL_OFF, 0x0000004D)
        # transport bookkeeping
        self.epoch = 0
        self.handles = 0
        self.open_attempts = 0
        self.opens_ok = 0
        self.port_resets = 0
        self.closes = 0
        self.attempts = 0
        self.faults = 0
        self.reads = []
        self.writes = []             # (offset, words)
        self.op_log = []             # (attempt, kind, offset[, words])
        self.events = []             # ("op", n) / ("open", k) / ("port_reset", e) / ("card", e)
        self.script = {}             # attempt number -> "drop" (one-shot)
        self.dead_from = None
        self.pending_201e = 0
        self.pops = []               # the hook target at each executed card-OUT

    @property
    def hook(self):
        """The current +0x890 block (dword 1 is the target)."""
        return self.win.block(self.mod.HOOK_OFF)

    # -- simulated hardware events -----------------------------------------
    def new_handle(self):
        self.handles += 1
        return FakeHandle(self)

    def port_reset(self):
        self.port_resets += 1
        self.epoch += 1
        self.events.append(("port_reset", self.epoch))

    def card_event(self):
        self.epoch += 1
        self.events.append(("card", self.epoch))

    # -- the unmount paths ---------------------------------------------------
    def unmount(self):
        target = self.win.word(self.mod.HOOK_OFF + 4)
        self.pops.append(target)
        if not self.free_enabled:
            return
        if target == self.mod.PLACE_VA:
            self._payload_pop()
        elif target == self.mod.MERGED_GADGET:
            self._merged_pop()
        else:
            raise AssertionError(f"unexpected +0x890 target {target:#010x}")

    def _merged_pop(self):
        """Three pushes on a distinct object set: both heads move, no payload."""
        self.win.set_word(self.mod.RO_HEADS_OFF, MERGED_NODES[2])
        self.win.set_word(self.mod.RO_HEADS_OFF + 4, MERGED_NODES[3])
        if self.counter_bump_at_merged:
            c = (self.win.word(self.mod.RO_STATE_OFF)
                 + self.counter_bump_at_merged) & 0xFFFFFFFF
            self.win.set_word(self.mod.RO_STATE_OFF, c)

    def _payload_pop(self):
        """Model the read-out payload's writes for each k=0 free, then the push."""
        mod, win = self.mod, self.win
        f0 = win.word(mod.RO_HEADS_OFF)
        u0 = win.word(mod.RO_HEADS_OFF + 4)
        free_idx = [i for i in range(len(self.nodes)) if i != self.sparse_at][:self.n]
        counter = win.word(mod.RO_STATE_OFF)
        free_head = f0
        for j, i in enumerate(free_idx):
            node = self.nodes[i]
            self.hook_calls += 1
            if self.counter_enabled:
                counter = (counter + 1) & 0xFFFFFFFF
            win.set_word(mod.RO_STATE_OFF, counter)       # every invocation
            win.set_word(mod.RO_LAST_OFF, node)           # every invocation
            if j == 0:                                    # the trailer, once
                tr = mod.RO_TRAILER_OFF
                for off, val in ((0x00, f0), (0x04, u0), (0x08, 0x2A0), (0x0C, 0x78),
                                 (0x10, self.rec), (0x14, self.nodes[0]),
                                 (0x18, self.nodes[0]), (0x1C, 3),
                                 (0x20, 0x40032B30), (0x24, mod.RO_MAGIC)):
                    win.set_word(tr + off, val)
            idx = min(j, mod.RO_CAP) if self.slot_cap_model else j
            if idx < mod.RO_CAP:
                nxt = self.nodes[i + 1] if i + 1 < len(self.nodes) else 0
                slot = [node, nxt, 0x11110000 + i, 0x22220000 + i,
                        0x33330000 + i, 0x44440000 + i, i + 1, 0x5000 + i,
                        self.rec, 0x00010001, free_head]
                base = mod.RO_OUT_OFF + 44 * idx
                for k, w in enumerate(slot):
                    win.set_word(base + 4 * k, w)
                if self.corrupt_slot == idx:
                    win.set_word(base + 40, 0xDEAD0000)   # break the free-head ring
                if self.slot_cap_model:
                    win.set_word(mod.RO_INDEX_OFF, idx + 1)  # saturating index
            if not self.slot_cap_model:
                win.set_word(mod.RO_INDEX_OFF, j + 1)        # the dropped cap
            # the push: [node] = prev free head; the free head becomes the node
            win.set_word(node, free_head)
            free_head = node
            win.set_word(mod.RO_HEADS_OFF, free_head)
        if not free_idx:
            # n = 0: the free happened on another record; the heads still move
            win.set_word(mod.RO_HEADS_OFF, (f0 + 0x40) & 0xFFFFFFFF)
            win.set_word(mod.RO_HEADS_OFF + 4, (u0 + 0x40) & 0xFFFFFFFF)
        else:
            tail = free_idx[-1]
            win.set_word(mod.RO_HEADS_OFF + 4,
                         self.nodes[tail + 1] if tail + 1 < len(self.nodes) else 0x41A00000)
        if self.index_override is not None:
            win.set_word(mod.RO_INDEX_OFF, self.index_override)
        if self.f0_override is not None:
            win.set_word(mod.RO_TRAILER_OFF, self.f0_override)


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
            dev.epoch += 1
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
        words = dev.win.block(offset)
        if (offset == dev.mod.HOOK_OFF and dev.corrupt_family_read
                and dev.family_writes and list(words) == list(dev.mod.FAMILY)):
            words = list(words)
            words[1] = dev.mod.GADGET_D          # a restore that does not take
        return (0x2001, (offset, *words))

    def write16(self, offset, words):
        if len(words) != 4:
            raise AssertionError("the framing always carries four words")
        if offset < 0x400:
            raise AssertionError(f"write below window offset 0x400: {offset:#06x}")
        if offset + 16 > 0x10000:
            raise AssertionError(f"write leaves the 16-bit window: {offset:#06x}")
        n = self._check("write16", offset, words)
        dev = self.dev
        dev.writes.append((offset, tuple(words)))
        dev.win.set_block(offset, words)
        if offset == dev.mod.HOOK_OFF and list(words) == list(dev.mod.FAMILY):
            dev.family_writes += 1
        return (0x2001, (offset, 0, 0, 0, 0))

    def close_session(self):
        self.cmd(0x1014, [])
        return self.read_reply()

    def close(self):
        self.closed = True


def make_confirm(dev, on_cue=None):
    """Owner cue: 1/3 = card-OUT (the unmount free), 2/4 = card-IN."""
    n = [0]

    def confirm():
        n[0] += 1
        if on_cue is not None:
            on_cue(n[0], dev)
        if n[0] in (1, 3):
            dev.unmount()
        elif n[0] in (2, 4):
            dev.card_event()

    return confirm


def run_readout(mod, dev, confirm=None, retries=None):
    logs = []
    mod.log = logs.append
    kwargs = dict(factory=dev.new_handle, port_reset=dev.port_reset,
                  log_fn=logs.append, backoff_s=0.0, sleep=lambda _s: None)
    if retries is not None:
        kwargs["retries"] = retries
    link = mod.Link(**kwargs)
    link.reconnect("startup: stub")
    rc = mod.run_round(link, confirm=confirm or make_confirm(dev), readout=True)
    return mod, logs, rc


# --- trace helpers ---------------------------------------------------------

def parse_plan(text):
    """[(op, [params], line)] for every CMD line; comments are dropped."""
    out = []
    for line in text.splitlines():
        m = re.match(r"CMD op=0x([0-9A-Fa-f]+)((?: p\d+=0x[0-9A-Fa-f]+)*)", line)
        if not m:
            continue
        op = int(m.group(1), 16)
        params = [int(x, 16) for x in re.findall(r"p\d+=0x([0-9A-Fa-f]+)", m.group(2))]
        out.append((op, params, line))
    return out


def hook_writes(dev):
    return [w for off, w in dev.writes if off == dev.mod.HOOK_OFF]


def assert_restore_before_reseat(dev, label):
    """At every card-IN event, the most recent hook write is the family."""
    writes = {n: rest[0] for n, kind, off, *rest in dev.op_log
              if kind == "write16" and off == dev.mod.HOOK_OFF and rest}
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
                f"{label}: the card-IN at event {ci} followed a non-family hook write "
                f"{list(writes[last])!r}")
    return f"{label}: both card-IN events follow a family write"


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
        print(f"\nT-246 read-out round: {ok}/{self.n} checks PASS"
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

    # -- identity: the existing outputs did not move ------------------------
    c.check("default --plan byte-identical (sha256)", lambda: _plan_identity(probe))
    c.check("default --check-image byte-identical (sha256)", lambda: _check_identity(probe))
    c.check("merged --plan byte-identical (sha256)", lambda: _merged_identity(probe))
    c.check("readout --plan has its own pinned sha256", lambda: _readout_identity(probe))
    c.check("readout --check-image verifies the pinned T-245 image",
            lambda: _readout_image_check(probe))
    c.check("readout plan: only 0x1027, 18+26 writes, 4 pauses, restore before resume",
            lambda: _plan_structure(probe))
    c.check("image tiling: 18 blocks == the 0x118 image + 8 B zero padding",
            lambda: _image_tiling(probe))
    c.check("output pre-state: 26 blocks, one non-zero word (the counter seed at 0xD86)",
            lambda: _prestate(probe))

    # -- the gate is unchanged ---------------------------------------------
    c.check("--run --readout without the gate refuses (rc 2)", lambda: _gate_refusal())
    c.check("--restore --readout without the gate refuses (rc 2)",
            lambda: _gate_refusal_restore())
    c.check("--plan --merged --readout refuses (rc 2)", lambda: _variant_conflict())

    # -- (a) the clean round ------------------------------------------------
    c.check("(a) clean round: rc 0, PASS, counter seed+3, 46 writes, 5 sessions",
            lambda: _clean(probe))
    c.check("(a2) trailer F0/U0 = the P3 pre-payload heads, not the P0 baseline",
            lambda: _baseline_reference(probe))
    c.check("(b) the stub models the side effects and the sweep read them after the install",
            lambda: _model_fidelity(probe))
    c.check("(c) n=0: INCONCLUSIVE (rc 100), the block untouched",
            lambda: _n0(probe))
    c.check("(d) n=12 > cap: PASS, INDEX 8, counter +12, LAST past slot 7", lambda: _n12(probe))
    c.check("(e) sparse run: PASS, reported SPARSE, the ring still closes",
            lambda: _sparse(probe))
    c.check("(f) corrupted free-head ring: ANOMALY (rc 101), ring check named",
            lambda: _bad_ring(probe))
    c.check("(g) corrupted INDEX: ANOMALY (rc 101)", lambda: _bad_index(probe))
    c.check("(h) wrong trailer F0: ANOMALY (rc 101)", lambda: _bad_f0(probe))
    c.check("(i) no free at the merged pop: abort 87 + restore", lambda: _merged_no_free(probe))
    c.check("(j) counter moved at the merged pop: abort 88 + restore",
            lambda: _merged_counter(probe))
    c.check("(k) no free at the payload pop: abort 93 + restore, counter at the seed",
            lambda: _payload_no_free(probe))
    c.check("(l) failed restore: rc 90, in-flow FAIL + cleanup warning",
            lambda: _restore_fail(probe))
    c.check("(m) drop racing the first post-merged-pop read: reactive reconnect, rc 0",
            lambda: _drop_race(probe))
    c.check("(n) family restore precedes both card-IN events", lambda: _restore_ordering(probe))
    c.check("(o) the sweep is not vacuous: >= 10 checks ran, all PASS",
            lambda: _sweep_checks_ran(probe))

    # -- mutations: the suite tests the thing ------------------------------
    c.check("(M1) ring check bypassed -> the corrupted ring no longer aborts",
            lambda: _mutation_ring_bypass())
    c.check("(M2) INDEX check bypassed -> the corrupted index no longer aborts",
            lambda: _mutation_index_bypass())
    c.check("(M3) stub cap handling dropped -> n=12 must go ANOMALY",
            lambda: _mutation_stub_cap_dropped(probe))
    c.check("(M4) stub cap dropped + tool INDEX check removed -> the bad model passes",
            lambda: _mutation_cap_check_load_bearing())
    c.check("(M5) stub counter advance dropped -> the round is no longer PASS",
            lambda: _mutation_counter_dropped(probe))

    return c.summary()


def _capture(fn):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = fn()
    return out.getvalue(), rc


def _plan_identity(mod):
    text, rc = _capture(mod.plan)
    if rc != 0:
        raise AssertionError(f"plan() rc={rc}")
    got = hashlib.sha256(text.encode()).hexdigest()
    if got != PLAN_SHA256:
        raise AssertionError(f"plan sha256 {got} != pinned {PLAN_SHA256}")
    return got[:16] + "…"


def _check_identity(mod):
    text, rc = _capture(mod._check_image)
    if rc != 0:
        raise AssertionError(f"check_image() rc={rc}")
    got = hashlib.sha256(text.encode()).hexdigest()
    if got != CHECK_IMAGE_SHA256:
        raise AssertionError(f"check-image sha256 {got} != pinned {CHECK_IMAGE_SHA256}")
    return got[:16] + "…"


def _merged_identity(mod):
    text, rc = _capture(mod.plan_merged)
    if rc != 0:
        raise AssertionError(f"plan_merged() rc={rc}")
    got = hashlib.sha256(text.encode()).hexdigest()
    if got != MERGED_PLAN_SHA256:
        raise AssertionError(f"merged plan sha256 {got} != pinned {MERGED_PLAN_SHA256}")
    return got[:16] + "…"


def _readout_identity(mod):
    text, rc = _capture(mod.plan_readout)
    if rc != 0:
        raise AssertionError(f"plan_readout() rc={rc}")
    got = hashlib.sha256(text.encode()).hexdigest()
    if got != READOUT_PLAN_SHA256:
        raise AssertionError(f"readout plan sha256 {got} != pinned {READOUT_PLAN_SHA256}")
    if IMAGE_SHA256 not in text:
        raise AssertionError("the readout plan does not state the pinned image hash")
    return got[:16] + "…"


def _readout_image_check(mod):
    text, rc = _capture(mod._check_image_readout)
    if rc != 0:
        raise AssertionError(f"readout image check rc={rc}: {text.splitlines()[-3:]}")
    if IMAGE_SHA256 not in text:
        raise AssertionError("the readout image check did not print the pinned hash")
    sha = hashlib.sha256(mod.readout_image()).hexdigest()
    if sha != IMAGE_SHA256 or sha != mod.RO_IMAGE_SHA256:
        raise AssertionError(f"image sha {sha} != pinned {IMAGE_SHA256}")
    return IMAGE_SHA256[:16] + "…"


def _plan_structure(mod):
    text, rc = _capture(mod.plan_readout)
    if rc != 0:
        raise AssertionError(f"plan_readout() rc={rc}")
    cmds = parse_plan(text)
    ops = {op for op, _, _ in cmds}
    if not ops <= {0x1027, 0x1002, 0x1014}:
        raise AssertionError(f"unexpected ops: {sorted(hex(o) for o in ops)}")
    if {op for op, p, _ in cmds if p} - {0x1027, 0x1002, 0x1014}:
        raise AssertionError("a window command uses an op other than 0x1027")
    if [op for op, _, _ in cmds].count(0x1027) + 2 != len(cmds):
        raise AssertionError("unexpected non-session command count")
    writes = [(p[0] & 0xFFFF, p[1:]) for op, p, _ in cmds if p and p[0] & 0x10000]
    for off, _w in writes:
        if not 0x400 <= off <= 0xFFFF:
            raise AssertionError(f"write offset {off:#06x} outside 0x400..0xFFFF")
        if off + 16 > 0x10000:
            raise AssertionError(f"write at {off:#06x} leaves the window")
    code = [off for off, _ in writes if 0x9FE <= off < 0xB1E]
    if code != [0x9FE + 16 * i for i in range(18)]:
        raise AssertionError(f"code write offsets drifted: {code[:3]}…{code[-2:]}")
    out = [off for off, _ in writes if 0xBFE <= off < 0xD9E]
    if out != [0xBFE + 16 * i for i in range(26)]:
        raise AssertionError(f"output write offsets drifted: {out[:3]}…{out[-2:]}")
    hook = [off for off, _ in writes if off == mod.HOOK_OFF]
    if len(hook) != 4:
        raise AssertionError(f"{len(hook)} hook-block writes, expected 4 (2 installs + 2 restores)")
    if len(writes) != 48:
        raise AssertionError(f"{len(writes)} writes, expected 48 (18+26+4)")
    if text.count("# PAUSE") != 4:
        raise AssertionError(f"{text.count('# PAUSE')} pauses, expected 4")
    for needle in ("0x40002618", "0x40002720"):
        if needle in text:
            raise AssertionError(f"the readout plan names the referenced gadget {needle}")
    lines = text.splitlines()

    def at(s):
        for i, line in enumerate(lines):
            if s in line:
                return i
        raise AssertionError(f"plan line missing: {s!r}")

    pauses = [i for i, line in enumerate(lines) if line.startswith("# PAUSE")]
    i_merge = at("install merged gadget 0x40002740")
    i_post = at("post-merged-pop heads")
    i_restore1 = at("RESTORE the installed hook family BEFORE the reseat")
    i_payload = at("install the read-out payload 0x40e4e900")
    i_state = at("COUNTER/INDEX/LAST/pad read (+0xD86)")
    i_final = at("final counter/index/last/pad")
    i_restore2 = max(i for i, line in enumerate(lines)
                     if "RESTORE the installed hook family BEFORE the reseat" in line)
    if not (i_merge < i_post < i_restore1 < pauses[1] < i_payload
            < i_state < i_restore2 < pauses[3] < i_final):
        raise AssertionError("the plan ordering violates the T-245 section 7.2 sequence")
    if "p3=0x40002740" not in lines[i_merge] or "p3=0x40E4E900" not in lines[i_payload]:
        raise AssertionError("the install hook blocks are wrong")
    for line in lines:
        if "RESTORE" in line and "p3=0x4005B90C" not in line:
            raise AssertionError("a restore does not carry the family word")
        if "install merged" in line or "install the read-out payload" in line:
            for nb in ("p2=0x4005B8E4", "p4=0x4005B72C", "p5=0x40E62C58"):
                if nb not in line:
                    raise AssertionError(f"neighbour dropped: {nb}")
    return f"{len(cmds)} commands, 48 writes, 4 pauses, ordered P0->P1->P2->P3->P4"


def _image_tiling(mod):
    blocks = mod.readout_install_blocks()
    if len(blocks) != 18 or any(len(b) != 4 for b in blocks):
        raise AssertionError(f"install tiling {len(blocks)} blocks")
    flat = [w for b in blocks for w in b]
    if flat[:70] != list(mod.RO_IMAGE_WORDS):
        raise AssertionError("the install blocks do not start with the image")
    if flat[70:] != [0, 0]:
        raise AssertionError("the install padding is not two zero words")
    if len(flat) != 0x120 // 4:
        raise AssertionError(f"{len(flat)} install words, expected 72")
    return "18 x 16 B = 0x118 image + 8 B zero pad"


def _prestate(mod):
    blocks = mod.readout_prestate_blocks()
    if len(blocks) != 26 or any(len(b) != 4 for b in blocks):
        raise AssertionError("pre-state block tiling drifted")
    flat = [w for b in blocks for w in b]
    nz = [(i, w) for i, w in enumerate(flat) if w]
    if nz != [(98, mod.RO_SEED)]:
        raise AssertionError(f"non-zero pre-state words {nz}, expected the seed at word 98")
    if mod.RO_STATE_OFF - mod.RO_OUT_OFF != 4 * 98:
        raise AssertionError("the seed word is not at 0xD86")
    return "26 blocks; MAGIC 0, INDEX 0, seed at 0xD86"


def _gate_refusal():
    mod = load_tool()
    old = sys.argv
    sys.argv = ["sidc-payload.py", "--run", "--readout"]
    try:
        text, rc = _capture(mod.main)
    finally:
        sys.argv = old
    if rc != 2 or "REFUSING" not in text:
        raise AssertionError(f"rc={rc}, output={text!r}")
    return "rc 2, REFUSING"


def _gate_refusal_restore():
    mod = load_tool()
    old = sys.argv
    sys.argv = ["sidc-payload.py", "--restore", "--readout"]
    try:
        text, rc = _capture(mod.main)
    finally:
        sys.argv = old
    if rc != 2 or "REFUSING" not in text:
        raise AssertionError(f"rc={rc}, output={text!r}")
    return "rc 2, REFUSING"


def _variant_conflict():
    mod = load_tool()
    old = sys.argv
    sys.argv = ["sidc-payload.py", "--plan", "--merged", "--readout"]
    try:
        text, rc = _capture(mod.main)
    finally:
        sys.argv = old
    if rc != 2 or "REFUSING" not in text:
        raise AssertionError(f"rc={rc}, output={text!r}")
    return "rc 2, REFUSING"


def _clean(mod):
    dev = Device(mod)
    m, logs, rc = run_readout(mod, dev)
    if rc != 0:
        raise AssertionError(f"rc={rc}; tail={logs[-6:]}")
    if not any("ROUND RESULT: READOUT PASS" in msg for msg in logs):
        raise AssertionError("no PASS result line")
    if dev.win.word(m.RO_STATE_OFF) != (m.RO_SEED + 3) & 0xFFFFFFFF:
        raise AssertionError("counter is not seed+3")
    if dev.win.word(m.RO_INDEX_OFF) != 3:
        raise AssertionError(f"index {dev.win.word(m.RO_INDEX_OFF)} != 3")
    if dev.win.word(m.RO_TRAILER_OFF + 0x24) != m.RO_MAGIC:
        raise AssertionError("MAGIC absent")
    if dev.win.word(m.RO_TRAILER_OFF + 0x30) != dev.nodes[2]:
        raise AssertionError("LAST is not the third node")
    if dev.hook_calls != 3:
        raise AssertionError(f"{dev.hook_calls} payload invocations, expected 3")
    if dev.pops != [m.MERGED_GADGET, m.PLACE_VA]:
        raise AssertionError(f"pops {[hex(p) for p in dev.pops]}")
    if len([1 for off, _ in dev.writes if 0x9FE <= off < 0xB1E]) != 18:
        raise AssertionError("the 18 code writes are missing")
    if len([1 for off, _ in dev.writes if 0xBFE <= off < 0xD9E]) != 26:
        raise AssertionError("the 26 output writes are missing")
    if len(hook_writes(dev)) != 4:
        raise AssertionError(f"{len(hook_writes(dev))} hook writes, expected 4")
    if dev.family_writes != 2:
        raise AssertionError(f"{dev.family_writes} family restores, expected 2")
    if dev.opens_ok != 5:
        raise AssertionError(f"{dev.opens_ok} sessions, expected 5")
    if dev.hook != list(m.FAMILY):
        raise AssertionError("the final hook is not the family")
    if any(off < 0x400 for off, _ in dev.writes):
        raise AssertionError("a write below 0x400 reached the stub")
    return ("18+26+4 writes, counter 0x5A5A0003, index 3, MAGIC present, "
            "5 sessions, family restored twice")


def _baseline_reference(mod):
    dev = Device(mod)
    m, logs, rc = run_readout(mod, dev)
    if rc != 0:
        raise AssertionError(f"rc={rc}")
    trailer_f0 = dev.win.word(m.RO_TRAILER_OFF)
    posts_merged = MERGED_NODES[2]
    if trailer_f0 != posts_merged:
        raise AssertionError(f"trailer F0 {trailer_f0:#x} != the post-merged free head "
                             f"{posts_merged:#x}")
    if trailer_f0 == dev.f0:
        raise AssertionError("the trailer captured the P0 baseline head: the merged pop "
                             "did not move the captured free head (model broken)")
    if dev.win.word(m.RO_TRAILER_OFF + 4) != MERGED_NODES[3]:
        raise AssertionError("trailer U0 != the post-merged in-use head")
    return f"F0 {posts_merged:#x} (post-merged), not the P0 {dev.f0:#x}"


def _model_fidelity(mod):
    dev = Device(mod)
    m, logs, rc = run_readout(mod, dev)
    if rc != 0:
        raise AssertionError(f"rc={rc}")
    if dev.counter_enabled is False:
        raise AssertionError("the stub model is disabled")
    want = (m.RO_SEED + 3) & 0xFFFFFFFF
    if dev.win.word(m.RO_STATE_OFF) != want:
        raise AssertionError("the stub does not hold the advanced counter")
    install = None
    for n, kind, off, *rest in dev.op_log:
        if (kind == "write16" and off == m.HOOK_OFF and rest
                and rest[0][1] == m.PLACE_VA):
            install = n
    if install is None:
        raise AssertionError("the payload was never installed in the hook slot")
    after = [n for n, kind, off, *rest in dev.op_log
             if kind == "read16" and off == m.RO_STATE_OFF and n > install]
    if not after:
        raise AssertionError("no 0xD86 read after the payload install")
    swap = [n for n, kind, off, *rest in dev.op_log
            if kind == "read16" and off == m.RO_OUT_OFF and n > install]
    if not swap:
        raise AssertionError("no output-region read after the payload install")
    if dev.win.word(m.RO_OUT_OFF) != dev.nodes[0]:
        raise AssertionError("the stub's slot 0 is not the first freed node")
    return f"counter 0x{want:08x}, slot 0 = node 0, sweep read after the install"


def _round_for(mod, **dev_kw):
    dev = Device(mod, **dev_kw)
    m, logs, rc = run_readout(mod, dev)
    return dev, logs, rc


def _n0(mod):
    dev, logs, rc = _round_for(mod, n=0)
    if rc != mod.RC_RO_INCONCLUSIVE:
        raise AssertionError(f"rc={rc}, expected {mod.RC_RO_INCONCLUSIVE}; tail={logs[-4:]}")
    if not any("READOUT INCONCLUSIVE" in msg for msg in logs):
        raise AssertionError("no INCONCLUSIVE result line")
    if dev.hook_calls != 0:
        raise AssertionError("the payload ran on an n=0 round")
    pre = mod.readout_prestate_words()
    got = []
    for i in range(mod.RO_OUT_BLOCKS):
        got.extend(dev.win.block(mod.RO_OUT_OFF + 16 * i))
    if got != pre:
        raise AssertionError("the output region was not left untouched except the seed")
    if dev.hook != list(mod.FAMILY):
        raise AssertionError("the hook was not restored")
    return "rc 100, payload never ran, block untouched"


def _n12(mod):
    dev, logs, rc = _round_for(mod, n=12)
    if rc != 0:
        raise AssertionError(f"rc={rc}, expected 0; tail={logs[-4:]}")
    if not any("READOUT PASS" in msg for msg in logs):
        raise AssertionError("no PASS result line")
    if dev.win.word(mod.RO_STATE_OFF) != (mod.RO_SEED + 12) & 0xFFFFFFFF:
        raise AssertionError("the counter stopped at the cap")
    if dev.win.word(mod.RO_INDEX_OFF) != 8:
        raise AssertionError(f"index {dev.win.word(mod.RO_INDEX_OFF)} != 8 (no saturation)")
    if dev.win.word(mod.RO_LAST_OFF) != dev.nodes[11]:
        raise AssertionError("LAST is not the 12th node")
    if dev.win.word(mod.RO_LAST_OFF) == dev.win.word(mod.RO_OUT_OFF + 7 * 44):
        raise AssertionError("LAST equals slot 7's node: the cap gate did not stop the slot")
    if dev.win.word(mod.RO_TRAILER_OFF) != MERGED_NODES[2]:
        raise AssertionError("a 9th slot write overwrote the trailer")
    return "counter seed+12, index 8, LAST = node 11, only 8 slots"


def _sparse(mod):
    dev, logs, rc = _round_for(mod, n=3, sparse_at=1)
    if rc != 0:
        raise AssertionError(f"rc={rc}, expected 0; tail={logs[-4:]}")
    if not any("SPARSE" in msg for msg in logs):
        raise AssertionError("the sparse run was not reported")
    if not any("READOUT PASS" in msg for msg in logs):
        raise AssertionError("a sparse run must still PASS")
    if dev.win.word(mod.RO_OUT_OFF) != dev.nodes[0]:
        raise AssertionError("slot 0 is not the first freed node")
    return "PASS with the SPARSE note"


def _bad_ring(mod):
    dev = Device(mod)
    dev.corrupt_slot = 1
    m, logs, rc = run_readout(mod, dev)
    if rc != mod.RC_RO_ANOMALY:
        raise AssertionError(f"rc={rc}, expected {mod.RC_RO_ANOMALY}; tail={logs[-5:]}")
    if not any("SWEEP FAIL" in msg and "free-head ring" in msg for msg in logs):
        raise AssertionError("the ring check did not fail by name")
    if not any("READOUT ANOMALY" in msg for msg in logs):
        raise AssertionError("no ANOMALY result line")
    if dev.hook != list(mod.FAMILY):
        raise AssertionError("the hook was not restored after the anomaly")
    return "rc 101, the ring check is named"


def _bad_index(mod):
    dev = Device(mod)
    dev.index_override = 7
    m, logs, rc = run_readout(mod, dev)
    if rc != mod.RC_RO_ANOMALY:
        raise AssertionError(f"rc={rc}, expected {mod.RC_RO_ANOMALY}; tail={logs[-5:]}")
    if not any("SWEEP FAIL" in msg and "INDEX = min(n, cap)" in msg for msg in logs):
        raise AssertionError("the INDEX check did not fail by name")
    return "rc 101, the INDEX check is named"


def _bad_f0(mod):
    dev = Device(mod)
    dev.f0_override = 0xDEAD0000
    m, logs, rc = run_readout(mod, dev)
    if rc != mod.RC_RO_ANOMALY:
        raise AssertionError(f"rc={rc}, expected {mod.RC_RO_ANOMALY}; tail={logs[-5:]}")
    if not any("SWEEP FAIL" in msg and "F0/U0" in msg for msg in logs):
        raise AssertionError("the F0/U0 check did not fail by name")
    return "rc 101, the F0/U0 check is named"


def _merged_no_free(mod):
    def on_cue(n, dev):
        if n == 1:
            dev.free_enabled = False

    dev = Device(mod)
    m, logs, rc = run_readout(mod, dev, confirm=make_confirm(dev, on_cue))
    if rc != mod.RC_RO_MERGED_NO_FREE:
        raise AssertionError(f"rc={rc}, expected {mod.RC_RO_MERGED_NO_FREE}; tail={logs[-4:]}")
    if not any("heads did not move at the merged pop" in msg for msg in logs):
        raise AssertionError("no heads-did-not-move line")
    if dev.hook != list(m.FAMILY):
        raise AssertionError("the hook was not restored after the abort")
    if any(w[1] == m.PLACE_VA for w in hook_writes(dev)):
        raise AssertionError("the payload was installed despite the abort")
    if any("could NOT be verified restored" in msg for msg in logs):
        raise AssertionError("the restore was left to the cleanup instead of the body")
    return "rc 87, family restored in-body, payload never installed"


def _merged_counter(mod):
    dev = Device(mod)
    dev.counter_bump_at_merged = 1
    m, logs, rc = run_readout(mod, dev)
    if rc != mod.RC_RO_MERGED_COUNTER:
        raise AssertionError(f"rc={rc}, expected {mod.RC_RO_MERGED_COUNTER}; tail={logs[-4:]}")
    if not any("the payload state moved during the merged pop" in msg for msg in logs):
        raise AssertionError("no counter-moved abort line")
    if dev.hook != list(m.FAMILY):
        raise AssertionError("the hook was not restored after the abort")
    return "rc 88, family restored"


def _payload_no_free(mod):
    def on_cue(n, dev):
        if n == 3:
            dev.free_enabled = False

    dev = Device(mod)
    m, logs, rc = run_readout(mod, dev, confirm=make_confirm(dev, on_cue))
    if rc != mod.RC_RO_PAYLOAD_NO_FREE:
        raise AssertionError(f"rc={rc}, expected {mod.RC_RO_PAYLOAD_NO_FREE}; tail={logs[-4:]}")
    if not any("heads did not move at the payload pop" in msg for msg in logs):
        raise AssertionError("no payload heads-did-not-move line")
    if dev.hook != list(m.FAMILY):
        raise AssertionError("the hook was not restored after the abort")
    if dev.win.word(m.RO_STATE_OFF) != m.RO_SEED:
        raise AssertionError("the payload ran despite the no-free abort")
    return "rc 93, family restored, counter still the seed"


def _restore_fail(mod):
    dev = Device(mod)
    dev.corrupt_family_read = True
    m, logs, rc = run_readout(mod, dev)
    if rc != mod.RC_RO_MERGED_RESTORE:
        raise AssertionError(f"rc={rc}, expected {mod.RC_RO_MERGED_RESTORE}; tail={logs[-4:]}")
    if not any("RESTORE +0x890 hook family: FAIL" in msg for msg in logs):
        raise AssertionError("no explicit FAIL restore line")
    if not any("restore after the merged pop failed" in msg for msg in logs):
        raise AssertionError("no in-flow abort line")
    if not any("could NOT be verified restored" in msg for msg in logs):
        raise AssertionError("no cleanup warning")
    return "rc 90, FAIL logged in-flow and in the cleanup"


def _drop_race(mod):
    dev = Device(mod)
    # locate the first post-merged-pop op in a throwaway trace
    t = Device(mod)
    m0, _logs0, rc0 = run_readout(mod, t)
    if rc0 != 0:
        raise AssertionError(f"the throwaway clean run rc={rc0}")
    at = first_op_after_open(t, 2)
    dev.script[at] = "drop"
    m, logs, rc = run_readout(mod, dev)
    if rc != 0:
        raise AssertionError(f"rc={rc}; tail={logs[-4:]}")
    if not any("the handle went stale" in msg for msg in logs):
        raise AssertionError("the reactive reopen did not fire")
    if dev.opens_ok != 6:
        raise AssertionError(f"{dev.opens_ok} sessions, expected 6 (5 + reactive)")
    if dev.hook != list(m.FAMILY):
        raise AssertionError("the final hook is not the family")
    return f"drop at attempt {at}, reactive reopen, rc 0"


def _restore_ordering(mod):
    dev = Device(mod)
    m, logs, rc = run_readout(mod, dev)
    if rc != 0:
        raise AssertionError(f"clean round rc={rc}")
    return assert_restore_before_reseat(dev, "both pops")


def _sweep_checks_ran(mod):
    dev = Device(mod)
    m, logs, rc = run_readout(mod, dev)
    if rc != 0:
        raise AssertionError(f"rc={rc}")
    sweep = [msg for msg in logs if msg.startswith("SWEEP ")]
    if len(sweep) < 10:
        raise AssertionError(f"only {len(sweep)} sweep checks ran")
    if any("SWEEP FAIL" in msg for msg in sweep):
        raise AssertionError("a sweep check failed on the clean round")
    return f"{len(sweep)} sweep checks, all PASS"


# --- mutations --------------------------------------------------------------

def _mutation_ring_bypass():
    mod = load_mutant([(
        """            all(free_heads[i] == (t(0x00) if i == 0 else slots[i - 1][0])
                for i in range(k)),""",
        """            all(True for i in range(k)),""")])
    dev = Device(mod)
    dev.corrupt_slot = 1
    m, logs, rc = run_readout(mod, dev)
    if rc == mod.RC_RO_ANOMALY:
        raise AssertionError("the ring bypass was still caught: the suite cannot tell")
    return f"failed as required (rc {rc}: the corrupted ring survived without the check)"


def _mutation_index_bypass():
    mod = load_mutant([(
        'add("INDEX = min(n, cap)", index == k, f"index {index}, min({n},{RO_CAP}) = {k}")',
        'add("INDEX = min(n, cap)", True, f"index {index}, min({n},{RO_CAP}) = {k}")')])
    dev = Device(mod)
    dev.index_override = 7
    m, logs, rc = run_readout(mod, dev)
    if rc == mod.RC_RO_ANOMALY:
        raise AssertionError("the INDEX bypass was still caught: the suite cannot tell")
    return f"failed as required (rc {rc}: the corrupted INDEX survived without the check)"


def _mutation_stub_cap_dropped(mod):
    dev = Device(mod, n=12)
    dev.slot_cap_model = False
    m, logs, rc = run_readout(mod, dev)
    if rc != mod.RC_RO_ANOMALY:
        raise AssertionError(f"dropping the stub cap did not produce ANOMALY (rc={rc})")
    if not any("SWEEP FAIL" in msg and "INDEX = min(n, cap)" in msg for msg in logs):
        raise AssertionError("the INDEX check did not catch the un-saturated model")
    return "failed as required (rc 101, the INDEX check catches index 12)"


def _mutation_cap_check_load_bearing():
    """Remove both cap-shape checks and show the un-saturated model then passes.

    The cap shape is guarded twice (INDEX = min(n, cap), and the n>cap branch's
    index == RO_CAP), so the mutation must remove both to isolate what they catch.
    """
    mod = load_mutant([
        ('add("INDEX = min(n, cap)", index == k, f"index {index}, min({n},{RO_CAP}) = {k}")',
         'add("INDEX = min(n, cap)", True, f"index {index}, min({n},{RO_CAP}) = {k}")'),
        ("                index == RO_CAP and last != slots[RO_CAP - 1][0],",
         "                last != slots[RO_CAP - 1][0],"),
    ])
    dev = Device(mod, n=12)
    dev.slot_cap_model = False
    m, logs, rc = run_readout(mod, dev)
    if rc == mod.RC_RO_ANOMALY:
        raise AssertionError("another check masked the missing cap checks")
    return f"without both cap checks the bad model passes (rc {rc}): they are load-bearing"


def _mutation_counter_dropped(mod):
    dev = Device(mod)
    dev.counter_enabled = False
    m, logs, rc = run_readout(mod, dev)
    if rc == 0:
        raise AssertionError("a missing counter advance still produced PASS")
    if rc != mod.RC_RO_ANOMALY:
        raise AssertionError(f"a counter/slot inconsistency classified as {rc}, "
                             f"expected the ANOMALY code {mod.RC_RO_ANOMALY}")
    if not any("READOUT ANOMALY" in msg for msg in logs):
        raise AssertionError("no ANOMALY result line")
    return "failed as required (rc 101: the counter stayed at the seed while slots moved)"


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
