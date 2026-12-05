#!/usr/bin/env python3
"""T-323: the PA-0 tail probe session driver (the T-323 plan @ a39dd5f).

MODE OF THIS FILE: PLAN-ONLY BY DEFAULT.  `--plan` (or no flag) prints every
command the session would send and sends NOTHING.  `--run` requires
``--i-understand-this-is-owner-gated`` and the owner at the camera; without the
flag it refuses with rc 2.  The driver is host-side only: it changes no image
word, no tool constant and no camera state in plan mode.

THE PLAN (research/plans/2026-12-04-pa0-tail-probe-plan.md @ a39dd5f): read the
runtime PA window [0xC60, 0x5000) through the m4c C' mapping to look for the
low-address services at 0x2700/0x2D18/0x31D8/0x4E34 (Finding F109).

THE VEHICLE (UNCHANGED; sha 76a9fef7...): the m4c continuation image
(use_m4c_image, 428 B).  The plan said "the read window is request arguments,
not image words".  T-324 measured the image words and found that this is only
half true -- and the missing half blocks the session:

  * the in-image bound (w18..w21) is `mov r0,#0x10000; add r3,r1,#0x160;
    cmp r3,r0; bhi refuse` with r1 = the request's arg0 ([ip,#8], w13).  It is
    a FIXED 0x160 end, not start+len: arg1 ([ip,#0xC], w14) is loaded and then
    never consulted.  So a `len=0x40` request at arg0=0x4FC0 is *accepted by
    the bound* (0x4FC0+0x160=0x5120 <= 0x10000) but arg1 selects nothing.
  * the copy end is stashed at [ip,#0x3C] (w22) and the loop head (w63)
    reloads it with `ldr r2,[ip,#0x3C]` -- but ip is r12 and w62 is
    `mov ip,#0` (the checksum accumulator).  The load therefore reads VA 0x3C,
    whose runtime value is 0 (the T-289 round-1 capture: the vector window is
    ~0x2C bytes then zeros).  `cmp r1,r2` with r2=0 takes `bhs` on the first
    iteration: EVERY round copies 0 words.  Worse, the loop's checksum
    `add r12,r12,r2` (w68) destroys r12 after one word, so the loop could not
    run two iterations even if VA 0x3C were nonzero.
    Emulated: 183 steps, RES_STATE=1, RES_COUNT=88, RES_SUM=0, data untouched.
  * the bound refusal (w21 -> w92) stores r2, which on that path still holds
    arg1 (w14); it does not set 0xE0.  A scenario guard, not a blocker.

T-324 CONCLUSION: the pinned m4c image cannot copy a multi-word region.  The
plan's [0xC60,0x5000) read is NOT realizable without an image change.  This
driver therefore refuses `--run` after preflight (vehicle adequacy: a nonzero
PA-0 canary is not copied) -- the owner flag alone is not enough.  Fixing the
image is a separate owner decision (the T-324 stop condition); nothing here
changes the image.

THE CHUNK PROGRAM (after the T-324 static resolution; the lead updates plan
section 5): the image's only native read is a fixed 0x160.  The plan's short
round (arg0=0x4FC0, arg1=0x40) is not implementable.  The range is covered by
49 full rounds at 0xC60 + k*0x160 (k=0..48, [0xC60,0x4FC0)) plus ONE shifted
full round [0x4EA0,0x5000) (a 0x120 overlap with the 49th, no over-read past
0x5000, the union exactly [0xC60,0x5000)).  `PLAN_SHORT_ROUND` records the
unrealizable plan round for the report.

THE C-2/C-3 TREATMENT (ported verbatim in shape from the validated
scripts/disassembly/t300_strap_read_session.py @ 976495ba, the T-313 C-3/C-4
reference): the pre-flight .brn guard (PTP 0x1007 enumeration + one 0x1008 per
handle, UTF-16 '.brn' scan, fail closed), the C-3 generation capture and the
re-guard after any mid-session reconnect (go_zeropop_run's guard/guard_generation
arguments), the fail-closed restore path, and the per-round P0 0x123A strict
free-head check.

--plan prints, in order, the guard commands and then every PTP/container
command of every round (0x1027 reads/writes, 0x1007, 0x1008), produced by
executing the SAME session body against a no-USB recorded stub.  Deterministic.
"""
import argparse
import hashlib
import importlib.util
import os
import struct
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

M4C_SHA256 = "76a9fef7dc3115357c8a30cd69232c6cdf0dbb1d917f6f5d725c314e67df6c72"
M4C_LEN = 428
FREE_HEAD_OFF = 0x123A

START, END = 0xC60, 0x5000
CHUNK = 0x160
FULL_ROUNDS = [(START + k * CHUNK, CHUNK) for k in range(49)]      # [0xC60,0x4FC0)
SHIFTED_FINAL = (0x4EA0, CHUNK)                                    # [0x4EA0,0x5000)
CHUNKS = FULL_ROUNDS + [SHIFTED_FINAL]
PLAN_SHORT_ROUND = (0x4FC0, 0x40)          # the plan's round 50; NOT implementable
OUT_TXT = "research/captures/t323-pa0-tail-<date>.txt"

# the companions this driver is sealed against (printed at runtime; the gate
# script pins THIS driver's sha and the report pins all three)
COMPANION_FILES = ("scripts/disassembly/t324_pa0_tail_gates.py",
                   "research/disassembly/T-324-pa0-tail-driver-delta.md")


def _sha256_file(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "sidc_payload_mod", os.path.join(REPO, "tools/h12/sidc-payload.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def load_cprime():
    spec = importlib.util.spec_from_file_location(
        "t289_cprime_mod", os.path.join(REPO, "scripts/disassembly/t289_cprime_image.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def check_chunks():
    """The chunk grid invariants (raises SystemExit(2) on a bad grid)."""
    covered = []
    for arg0, arg1 in CHUNKS:
        if arg1 != CHUNK:
            raise SystemExit(f"REFUSING: chunk {arg0:#x}/{arg1:#x} is not a fixed "
                             f"{CHUNK:#x} round (the m4c accepts no other length)")
        if arg0 % 4:
            raise SystemExit(f"REFUSING: chunk {arg0:#x} is not word-aligned")
        if arg0 + arg1 > 0x10000:
            raise SystemExit(f"REFUSING: chunk {arg0:#x}+{arg1:#x} leaves the page")
        covered.append((arg0, arg0 + arg1))
    covered.sort()
    for (a0, a1), (b0, _b1) in zip(covered, covered[1:]):
        if b0 > a1:
            raise SystemExit(f"REFUSING: gap [{a1:#x},{b0:#x}) in the chunk grid")
    if covered[0][0] != START or max(e for _s, e in covered) != END:
        raise SystemExit(f"REFUSING: the grid does not cover [{START:#x},{END:#x})")


# ===========================================================================
# The no-USB stub (plan mode + the T-324 gate share it)
# ===========================================================================
class StubIO:
    """A recording PTP / 0x1027 stub: same surface as _ZpLinkIO, no USB.

    read16/write16 address the 0x1027 window (offsets 0..0xFFFF); cmd_data
    models 0x1007 (handles) and 0x1008 (object info; a JPG 0x1008 fires the
    0x124A slot).  When the slot holds the m4c entry, the ACTUAL image words run
    on the S4 Machine (the t289_cprime_image model) over the request block, so
    the stub's replies carry the true image behaviour (including the inert
    read).  Every command is appended to ``cmds`` as (round, kind, op, detail).
    """

    def __init__(self, mod, *, page0=None, objects=None, gen=0):
        self.mod = mod
        self.gen = gen
        self.mem = {}
        self.cmds = []
        self.round = 0
        self.objects = list(objects if objects is not None else
                            [(1, 0x3001, "DCIM"), (2, 0x3801, "DSCF0001.JPG")])
        self.page0 = dict(page0 if page0 is not None else {0x3C: 0})
        self.fires = []
        self.trace = None            # optional print callback for --plan
        self._put(0x124A, [mod.ZP_WORKER, 0, 0, 0x40E4F3F8])
        self._put(0x123A, [0x40E62C70, 0x40E62C58, 0x18, 0x3C])
        self._put(0x121A, [0x40E62C58 + 3 * 0x2A0, 0x40E62C58 + 7 * 0x2A0, 0x2A0, 0x78])

    # -- the 0x1027 window
    def _put(self, off, words):
        for i, w in enumerate(words):
            self.mem[(off + 4 * i) & 0xFFFF] = w & 0xFFFFFFFF

    def _get(self, off, n=4):
        return [self.mem.get((off + 4 * i) & 0xFFFF, 0) for i in range(n)]

    def generation(self):
        return self.gen

    def add_object(self, handle, fmt, name):
        self.objects.append((handle, fmt, name))

    def _record(self, kind, op, detail):
        rec = (self.round, kind, op, detail)
        self.cmds.append(rec)
        if self.trace is not None:
            self.trace(*rec)

    def read16(self, off):
        self._record("R", 0x1027, off)
        return 0x2001, self._get(off)

    def write16(self, off, words):
        assert len(words) == 4
        self._record("W", 0x1027, off)
        self._put(off, words)
        return 0x2001, []

    def cmd_data(self, op, params):
        self._record("C", op, tuple(int(x) & 0xFFFFFFFF for x in params))
        if op == 0x1007:
            hs = [h for h, _f, _n in self.objects]
            data = struct.pack("<I", len(hs)) + b"".join(struct.pack("<I", h) for h in hs)
            return 0x2001, [], data
        if op in (0x1008, 0x1009):
            h = params[0] if params else 0
            obj = [o for o in self.objects if o[0] == h]
            if not obj:
                return 0x2009, [], b""
            _h, fmt, name = obj[0]
            if op == 0x1009:
                return 0x2001, [], b"\xff" * 64
            data = _objinfo(fmt, name)
            if fmt == 0x3801:
                self._fire_jpg()
            return 0x2001, [], data
        return 0x2005, [], b""

    # -- the hook
    def _fire_jpg(self):
        slot = self._get(0x124A)[0]
        self.fires.append((self.round, slot))
        if slot == self.mod.MR_A_VA:
            self._run_m4c()

    def _run_m4c(self):
        mod = self.mod
        cpi = load_cprime()
        for _ in range(2):                       # two AllocNode invocations (T-283)
            m = cpi.Machine(page0=dict(self.page0), l1={})
            for i in range(mod.MR_OUT_LEN // 4):
                m.mem[cpi.OUT + 4 * i] = self.mem.get(mod.MR_OUT_OFF + 4 * i, 0)
            for i, w in enumerate(mod.MR4C_IMAGE_WORDS):
                m.mem[cpi.A + 4 * i] = w & 0xFFFFFFFF
            m.words = list(mod.MR4C_IMAGE_WORDS)
            m.regs[0] = 0x40E50000               # a non-zero FS record
            m.regs[1] = 0x40E62C70               # the P0 free head (node 1)
            try:
                m.run(m.words, {}, {})
            except cpi.Abort:
                return                            # the image aborted (not in the stub path)
            for i in range(mod.MR_OUT_LEN // 4):
                self.mem[mod.MR_OUT_OFF + 4 * i] = m.mem.get(cpi.OUT + 4 * i, 0)


def _objinfo(fmt, name):
    b = struct.pack("<IHHI", 0x00010001, fmt, 0, 1000) + b"\0" * 40
    s = name + "\0"
    return b + bytes([len(s)]) + s.encode("utf-16-le") + b"\0\0\0"


# ===========================================================================
# The S4 emulation helpers (shared with the T-324 gate)
# ===========================================================================
def m4c_emulate(mod, arg0, arg1, page0, *, l1=None, l2=None,
                ttbr0=None, n=1, mode=4, record_writes=True):
    """Execute the REAL m4c image words on the t289 Machine for one request.

    Returns a dict: flat (the 0x1A0-byte output block), writes, l1, l1_writes,
    steps, abort.  No device; the tool's image words are read, never changed.
    """
    cpi = load_cprime()
    class _Rec(cpi.Machine):
        def __init__(self, **kw):
            super().__init__(**kw)
            self.writes = []

        def write(self, va, val):
            if record_writes:
                self.writes.append(va)
            return super().write(va, val)

    kw = {}
    if ttbr0 is not None:
        kw["ttbr0"] = ttbr0
    m = _Rec(page0=dict(page0), l1=dict(l1 or {}),
             l2=dict(l2) if l2 is not None else None, **kw)
    pre = mod.mr_prestate_words(mode, arg0, arg1)
    pre[mod.MR_COUNTER_OFF // 4] = (mod.MR_SEED + (0 if n == 1 else n - 1)) & 0xFFFFFFFF
    pre[mod.MR_REQ_MODE_OFF // 4] = mode & 0xFFFFFFFF
    pre[mod.MR_REQ_ARG0_OFF // 4] = arg0 & 0xFFFFFFFF
    pre[mod.MR_REQ_ARG1_OFF // 4] = arg1 & 0xFFFFFFFF
    pre[mod.MR_REQ_CHECK_OFF // 4] = mod.mr_request_check(mode, arg0, arg1)
    for i, w in enumerate(pre):
        m.mem[cpi.OUT + 4 * i] = w & 0xFFFFFFFF
    for i, w in enumerate(mod.MR4C_IMAGE_WORDS):
        m.mem[cpi.A + 4 * i] = w & 0xFFFFFFFF
    m.words = list(mod.MR4C_IMAGE_WORDS)
    m.regs[0] = 0x40E50000
    m.regs[1] = 0x40E62C70
    out = {"abort": None, "steps": 0, "writes": m.writes,
           "l1_writes": 0, "l1": m.l1, "flat": None}
    try:
        r = m.run(m.words, {}, {})
        out["steps"] = r["steps"]
    except cpi.Abort as exc:
        out["abort"] = str(exc)
    out["l1_writes"] = m.l1_writes
    out["flat"] = [m.mem.get(cpi.OUT + 4 * i, 0) for i in range(mod.MR_OUT_LEN // 4)]
    return out


def vehicle_adequacy(mod):
    """Does the pinned image actually COPY a requested region?

    A canary: PA [0xC60, 0xDC0) holds known nonzero words, PA 0x3C = 0 (the
    measured runtime value).  A working fixed-0x160 read would copy them; the
    shipped image copies 0 words.  Returns (ok, lines).
    """
    cpi = load_cprime()
    want = [0xC0DE0000 | (0xC60 + 4 * i) for i in range(CHUNK // 4)]
    page0 = {0x3C: 0}
    for i in range(CHUNK // 4):
        page0[0xC60 + 4 * i] = want[i]
    r = m4c_emulate(mod, 0xC60, CHUNK, page0)
    data = r["flat"][mod.MR_DATA_OFF // 4: mod.MR_DATA_OFF // 4 + CHUNK // 4]
    lines = []
    ok = r["abort"] is None and data == want
    if not ok:
        lines.append("VEHICLE ADEQUACY: FAIL -- the m4c image did not copy the PA-0 "
                     "canary")
        lines.append(f"  request arg0=0xC60 arg1=0x160; abort {r['abort']}; "
                     f"RES_COUNT {r['flat'][mod.MR_RES_COUNT_OFF // 4]}, "
                     f"RES_SUM {r['flat'][mod.MR_RES_SUM_OFF // 4]:#010x}")
        lines.append(f"  data[0] {data[0]:#010x} (canary {want[0]:#010x}); "
                     f"words matching the canary "
                     f"{sum(1 for a, b in zip(data, want) if a == b)}/{len(want)}")
        lines.append("  CAUSE (the bytes): w62 mov ip,#0 zeroes r12 (the checksum) "
                     "before w63 ldr r2,[ip,#0x3C] reloads the stashed end; the load "
                     "reads VA 0x3C (=0 at runtime) -> bhs on the first iteration. "
                     "The image also conflates r12 (checksum) with the block pointer, "
                     "so it could not copy two words even if VA 0x3C were nonzero.")
        lines.append("  STOP CONDITION (T-324): an image change is needed; the "
                     "unchanged-image session would read nothing. Nothing armed.")
    else:
        lines.append("VEHICLE ADEQUACY: PASS -- the image copied the canary")
    # the bound is fixed 0x160 and arg1 is ignored: show it (accepted, 0 words)
    q = m4c_emulate(mod, PLAN_SHORT_ROUND[0], PLAN_SHORT_ROUND[1], {0x3C: 0})
    st = q["flat"][mod.MR_RES_STATE_OFF // 4]
    lines.append(f"BOUND PROBE arg0=0x4FC0 arg1=0x40: RES_STATE {st:#x} "
                 f"(0xE0 would be the bound refusal), words copied "
                 f"{q['flat'][mod.MR_RES_COUNT_OFF // 4]} (hard-coded 88), "
                 f"abort {q['abort']}")
    return ok, lines


# ===========================================================================
# The pre-flight gates + the C-2/C-3 guard (ported from t300)
# ===========================================================================
def preflight(mod):
    """The in-process image checks, the ABI gate and the two standing tests."""
    mod.use_memread_layout_b()
    mod.use_m4c_image()
    fails = []
    blob = b"".join(struct.pack("<I", w) for w in mod.MR4C_IMAGE_WORDS)
    if hashlib.sha256(blob).hexdigest() != M4C_SHA256 or mod.MR_IMAGE_LEN != M4C_LEN:
        fails.append("the m4c image sha/length changed (FAIL CLOSED)")
    if mod._check_image_memread() != 0:
        fails.append("the tool's m4c image checks failed")
    viol = mod.abi_gate_current()
    if viol:
        fails.append(f"the m4c image writes a callee-saved register at word(s) {viol[:6]}")
    import subprocess
    for test in ("tests/t300-abi-gates.py", "tests/t289c-m4c-image-audit.py"):
        try:
            r = subprocess.run([sys.executable, "-I", os.path.join(REPO, test)],
                               capture_output=True, text=True)
        except OSError as exc:
            fails.append(f"{test} could not run: {exc}")
            continue
        if r.returncode != 0:
            fails.append(f"{test} FAILED:\n" + (r.stdout or "")[-600:])
    if fails:
        print("T323 PREFLIGHT FAIL: " + "; ".join(fails), flush=True)
        return False
    print("T323 PREFLIGHT PASS: the m4c image checks, the ABI gate (widened C-4), "
          "tests/t300-abi-gates.py and tests/t289c-m4c-image-audit.py are green",
          flush=True)
    return True


def _brn_guard(mod, io):
    """The standing .brn rule (ported from t300 @ 976495ba; T-313 C-3).

    Enumerate the card store (0x1007), one 0x1008 per handle, scan for the
    UTF-16 '.brn'; REFUSE on a hit, an unreadable handle, or a reconnect during
    the sweep (fail closed).  The PTP listing is format-filtered; the plan
    carries the owner's card-state attestation as the authoritative check.
    """
    gen0 = io.generation()
    code, _params, data = io.cmd_data(0x1007, [0x00010001, 0, 0])
    if code != 0x2001:
        print(f"T323 BRN GUARD: GetObjectHandles 0x1007 -> {code:#06x} -> REFUSING "
              f"(fail-closed)", flush=True)
        return False
    handles, how = mod._go_parse_handles(data)
    if not handles:
        print(f"T323 BRN GUARD: no handles ({how}) -> REFUSING (fail-closed)",
              flush=True)
        return False
    hits, unread = [], []
    needle = b".\x00b\x00r\x00n\x00"
    for cand in sorted(handles):
        c, _p, odata = io.cmd_data(0x1008, [cand])
        if c != 0x2001 or not odata:
            unread.append(hex(cand))
            continue
        if needle in odata.lower():
            hits.append(hex(cand))
    if hits:
        print(f"T323 BRN GUARD: REFUSING -- a '.brn' object is visible (handles "
              f"{hits}); the standing rule is absolute", flush=True)
        return False
    if unread:
        print(f"T323 BRN GUARD: 0x1008 failed for {unread} -> REFUSING "
              f"(fail-closed)", flush=True)
        return False
    if io.generation() != gen0:
        print("T323 BRN GUARD: REFUSING (fail-closed) -- the link reconnected "
              "during the sweep", flush=True)
        return False
    print(f"T323 BRN GUARD: PASS -- no '.brn' among the {len(handles)} enumerated "
          f"objects (best-effort; the owner's attestation is authoritative)",
          flush=True)
    return True


def _p0(io):
    code, blk = io.read16(FREE_HEAD_OFF)
    if code != 0x2001 or not blk or len(blk) != 4:
        print(f"T323 ABORT: the 0x123A P0 read -> {code:#06x}", flush=True)
        return None
    return int(blk[0]) & 0xFFFFFFFF


def _round(mod, io, rnd, arg0, arg1, gstate, emit=print):
    """One round: P0, go_zeropop_run (with the C-3 guard plumbing), read-back."""
    if hasattr(io, "round"):
        io.round = rnd
    mod.use_memread_layout_b()
    mod.use_m4c_image()
    free_head = _p0(io)
    if free_head is None:
        return None
    res = mod.go_zeropop_run(io, 4, arg0, arg1, emit=emit,
                             guard=lambda: _brn_guard(mod, io),
                             guard_generation=io.generation,
                             guarded_at=gstate["at"])
    if res.get("guard_gen") is not None:
        gstate["at"] = res["guard_gen"]
    st = res.get("state")
    saved_r1 = (int(st[1]) & 0xFFFFFFFF) if st else None
    v = res.get("verdict")
    if v != "PASS":
        print(f"T323 STOP round {rnd}: verdict {v}; " + "; ".join(res.get("reasons", []))
              + " -- the tool's restore ran; stop, record, the owner decides",
              flush=True)
        return None
    if saved_r1 != free_head:
        print("T323 STOP: the STRICT free-head check failed -- abort attribution",
              flush=True)
        return None
    blocks = []
    for i in range(mod.MR_OUT_BLOCKS):
        c, b = io.read16(mod.MR_OUT_OFF + 16 * i)
        if c != 0x2001 or not b or len(b) != 4:
            print(f"T323 ABORT: the read-back block {i} -> {c:#06x}", flush=True)
            return None
        blocks.append([int(w) & 0xFFFFFFFF for w in b])
    flat = [w for b in blocks for w in b]
    data = flat[mod.MR_DATA_OFF // 4: mod.MR_DATA_OFF // 4 + arg1 // 4]
    # the C' status words, exactly the fields the prior captures record
    rec = {
        "round": rnd, "arg0": arg0, "arg1": arg1,
        "state": flat[mod.MR_RES_STATE_OFF // 4],
        "count": flat[mod.MR_RES_COUNT_OFF // 4],
        "sum": flat[mod.MR_RES_SUM_OFF // 4],
        "magic": flat[mod.MR_RES_MAGIC_OFF // 4],
        "obs_l1": flat[mod.MR_RES_ARG0_OFF // 4],
        "cpsr": flat[mod.MR_RES_ARG1_OFF // 4],
        "l1_post": flat[15],
        "chunk_sum": sum(data) & 0xFFFFFFFF,
        "nonzero": sum(1 for w in data if w),
        "data": data,
        "free_head": free_head, "saved_r1": saved_r1,
    }
    print(f"T323 ROUND {rnd:02d}: arg0 {arg0:#06x} arg1 {arg1:#04x} verdict {v} "
          f"n {res.get('n')} state {rec['state']:#x} count {rec['count']} "
          f"sum {rec['sum']:#010x} (chunk {rec['chunk_sum']:#010x}) "
          f"nonzero {rec['nonzero']}/{arg1 // 4} "
          f"obs_L1 {rec['obs_l1']:#010x} CPSR {rec['cpsr']:#010x} "
          f"L1_post {rec['l1_post']:#010x}", flush=True)
    if rec["nonzero"]:
        print(f"T323 NOTE round {rnd:02d}: NON-ZERO bytes captured -- the plan "
              f"section 6 pre-declared outcome applies (CODE or non-code); record, "
              f"finish the sweep, bring the bytes to the owner, no extension",
              flush=True)
    return rec


def execute_session(mod, io, gstate, emit=print):
    """The round loop.  Returns (rc, records)."""
    records = []
    for rnd, (arg0, arg1) in enumerate(CHUNKS, start=1):
        rec = _round(mod, io, rnd, arg0, arg1, gstate, emit=emit)
        if rec is None:
            return 1, records
        records.append(rec)
    return 0, records


def _render_capture(records):
    lines = ["# T-323 the PA-0 tail probe capture (the m4c, UNCHANGED)",
             "# fields: state/count/sum/magic/obs_L1/CPSR/L1_post + the chunk sum",
             ""]
    for r in records:
        lines.append(f"round {r['round']:02d} [{r['arg0']:#06x},{r['arg0'] + r['arg1']:#06x}) "
                     f"state {r['state']:#x} count {r['count']} sum {r['sum']:#010x} "
                     f"magic {r['magic']:#010x} obs_L1 {r['obs_l1']:#010x} "
                     f"CPSR {r['cpsr']:#010x} L1_post {r['l1_post']:#010x} "
                     f"chunk {r['chunk_sum']:#010x}")
        for i in range(0, len(r["data"]), 8):
            base = r["arg0"] + 4 * i
            lines.append("  " + " ".join(
                f"{base + 4 * j:04x}:{w:08x}" for j, w in enumerate(r["data"][i:i + 8])))
    return "\n".join(lines) + "\n"


# ===========================================================================
# plan / run / main
# ===========================================================================
def _companion_shas():
    lines = []
    for rel in COMPANION_FILES:
        p = os.path.join(REPO, rel)
        lines.append(f"# companion {rel}: "
                     + (_sha256_file(p) if os.path.exists(p) else "(absent at plan time)"))
    return lines


def plan_only(mod):
    print("# T-323 --plan (send NOTHING): the PA-0 tail probe session")
    print(f"# the m4c image: {M4C_LEN} B sha {M4C_SHA256}")
    print(f"# rounds: {len(CHUNKS)} fixed-0x160 rounds covering "
          f"[{START:#06x},{END:#06x}); the plan's short round "
          f"{PLAN_SHORT_ROUND[0]:#x}/{PLAN_SHORT_ROUND[1]:#x} is NOT implementable")
    print("#   (arg1 is never consulted by the image; a 0x40 read does not exist)")
    for rel in COMPANION_FILES:
        p = os.path.join(REPO, rel)
        print(f"# companion {rel}: "
              + (_sha256_file(p) if os.path.exists(p) else "(absent at plan time)"))
    # preflight (read-only)
    if not preflight(mod):
        print("# PLAN REFUSED: preflight failed")
        return 2
    print("# guard: 0x1007 enumerate + one 0x1008 per handle, UTF-16 '.brn' scan, "
          "fail closed; the C-3 re-guard after any reconnect")
    # the C-3 reference replay against the recorded stub, so the printed plan is
    # exactly the command stream the session body produces
    stub = StubIO(mod)
    # every command is printed IN EXECUTION ORDER as the session body emits it
    last_round = [None]

    def _trace(rnd, kind, op, detail):
        if rnd != last_round[0]:
            tag = (f"# round {rnd:02d} arg0 {CHUNKS[rnd - 1][0]:#06x} "
                   f"arg1 {CHUNKS[rnd - 1][1]:#04x}" if 1 <= rnd <= len(CHUNKS)
                   else "# guard")
            print(tag)
            last_round[0] = rnd
        if kind in ("R", "W"):
            print(f"CMD op=0x{op:04X} mode={1 if kind == 'W' else 0} "
                  f"off=0x{detail & 0xFFFF:04X}")
        else:
            ps = " ".join(f"p{i + 1}=0x{p:08X}" for i, p in enumerate(detail))
            print(f"CMD op=0x{op:04X} {ps}".rstrip())

    stub.trace = _trace
    if not _brn_guard(mod, stub):
        print("# PLAN REFUSED: the stub's .brn guard refused")
        return 2
    gstate = {"at": stub.generation()}
    rc, records = execute_session(mod, stub, gstate, emit=lambda *a, **k: None)
    print(f"# commands: {len(stub.cmds)} (deterministic; the T-324 gate compares two "
          f"runs byte-for-byte)")
    if rc != 0:
        print("# PLAN: the stub session stopped before the end (see above)")
    ok, lines = vehicle_adequacy(mod)
    for ln in lines:
        print(ln)
    if ok:
        print("# PLAN RESULT: READY")
    else:
        print("# PLAN RESULT: BLOCKED -- the unchanged m4c image cannot read the "
              "requested region; an image change is needed (T-324)")
    print("# --run is owner-gated AND refuses while the vehicle adequacy check "
          "fails; nothing was armed and no USB access occurred")
    return 0   # the plan is a report; --run carries the refusal


def run_live(mod):
    if not preflight(mod):
        return 2
    ok, lines = vehicle_adequacy(mod)
    for ln in lines:
        print(ln, flush=True)
    if not ok:
        print("T323 REFUSED: the pinned m4c image cannot copy the requested "
              "region; an image change is needed before any session (T-324). "
              "Nothing armed; no USB device opened.", flush=True)
        return 2
    mod.use_memread_layout_b()
    writer = mod._load_writer()
    link = mod.Link(factory=writer.PtpUsb, port_reset=mod._usb_port_reset, log_fn=print)
    io = mod._ZpLinkIO(link)
    prev_handlers = mod.install_termination_handlers()
    try:
        link.reconnect("T-323: the PA-0 tail probe")
        if not _brn_guard(mod, io):
            print("T323 REFUSED: the standing .brn rule -- nothing armed", flush=True)
            return 1
        gstate = {"at": io.generation()}
        mod.use_memread_layout_b()
        rc, records = execute_session(mod, io, gstate, emit=print)
        if rc != 0:
            return rc
        import time
        stamp = time.strftime("%Y-%m-%d")
        out = os.path.join(REPO, OUT_TXT.replace("<date>", stamp))
        text = _render_capture(records)
        with open(out, "w") as fh:
            fh.write(text)
        print(f"T323 CAPTURE: {out} sha256 "
              f"{hashlib.sha256(text.encode()).hexdigest()}", flush=True)
        print("T323 COMPLETE: the camera ends stock; every L1[0] write restored "
              "and verified", flush=True)
        return 0
    finally:
        mod.restore_termination_handlers(prev_handlers)
        try:
            io.close()
        except Exception:
            pass


def main():
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument("--plan", action="store_true")
    ap.add_argument("--run", action="store_true")
    ap.add_argument("--i-understand-this-is-owner-gated", action="store_true")
    args, _unknown = ap.parse_known_args()
    check_chunks()
    mod = load_tool()
    mod.use_memread_layout_b()
    if args.plan or not args.run:
        return plan_only(mod)
    if not args.i_understand_this_is_owner_gated:
        print("T323 REFUSED: --run requires --i-understand-this-is-owner-gated "
              "(the owner's explicit day-of go)", flush=True)
        return 2
    return run_live(mod)


if __name__ == "__main__":
    sys.exit(main())
