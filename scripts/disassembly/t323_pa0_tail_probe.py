#!/usr/bin/env python3
"""T-323/T-326/T-331: the PA-0 tail probe session driver (the CORRECTED m4c2 vehicle).

MODE OF THIS FILE: PLAN-ONLY BY DEFAULT.  `--plan` (or no flag) prints every
command the session would send and sends NOTHING.  `--run` requires
``--i-understand-this-is-owner-gated`` AND the selected range's session approval;
it refuses with rc 2 otherwise (and it still refuses today: SESSION_APPROVED is
False -- no live session is approved until the lead records the plan update, the
independent validation and the owner's go).  The driver is host-side only in
plan mode.

THE RANGES.  ``--range lo`` (the default) is the COMPLETED 2026-12-05 sweep;
``--range hi`` (T-331) is the extension.  Both use the same fixed-0x160 vehicle
and the same sentinel/guard/restore plumbing; each writes to its OWN files.

THE LO RANGE (T-326, the corrected grid): read the runtime PA window
``[0x160, 0x5000)`` -- the start moved from 0xC60 because ``[0x160, 0xC60)`` was
never really read (the m4c rounds 2-9 were the host pre-state, X113/XHF-550).
58 rounds: 57 full 0x160 rounds at ``0x160 + k*0x160`` (k = 0..56), covering
``[0x160, 0x4FC0)``, plus ONE shifted full round at ``0x4EA0`` covering
``[0x4EA0, 0x5000)`` (a 0x120 overlap with round 57, no read past 0x5000).  The
union is exactly ``[0x160, 0x5000)``.  The plan's short ``(0x4FC0, 0x40)`` round
stays recorded and excluded: with the fixed-0x160 image it would read
``[0x4FC0, 0x5120)`` -- PAST the declared scope.  Its capture and readback
targets are IMMUTABLE (the storage proposal below is for the extension only).

THE HI RANGE (T-331, the extension): read the rest of the same 64-KiB PA-0
large page, ``[0x5000, 0x10000)``.  The arithmetic is exact:
``0x10000 - 0x5000 = 0xB000 = 45,056 = 128 x 0x160`` -> exactly 128 full rounds,
``arg0 = 0x5000 + k*0x160`` for k = 0..127, every ``arg1 = 0x160``; the last
round ``(0xFEA0, 0x160)`` ends exactly at ``0x10000``.  No shift, no overlap.
THE BOUND EQUALITY: the image's bound is ``arg0 + 0x160 <= 0x10000`` (unsigned;
``cmp r3,r0 ; bhi`` -> the branch is false when r3 == r0), so
``0xFEA0 + 0x160 == 0x10000`` PASSES and is the grid's last point; any start past
it (e.g. 0xFEB0) is REFUSED in-image with 0xE0.  The equality case is explicit
in the gates.  Nothing past ``0x10000`` is requested: that page boundary is the
line where a 1-MiB section descriptor -- a different risk class -- would begin.

THE VEHICLE (the T-326 corrected image, built and gated emulator-only):
``scripts/disassembly/t326_m4c2_image.py`` (105 words / 420 B, sha printed at
run time).  It differs from the pinned broken m4c (which stays UNCHANGED, sha
76a9fef7..., the negative control) in exactly the X113 defects:

  * the copy END lives only in r3 and is never reloaded; the checksum lives only
    in r12; the loop compares the source cursor against r3 and adds into r12 --
    there is no load from [r12,#k] in the loop and no write to the end register;
  * arg1 is a FIXED 0x160, unused and unread (documented; chosen because the
    tool's mode-4 sweep hard-requires RES_COUNT == 88, so a short round would be
    mislabelled ANOMALY by a tool this task may not edit, and because the
    shifted final round yields a free overlap-consistency control);
  * the bound refusal stores its OWN code 0xE0 (D5), never arg1.

Everything else is the validated C' design: the in-image refusals, the measured
CP15 gate, IRQ/FIQ masked across the mapping, L1[0] restored to 0 AND verified,
the n==2 no-op, AAPCS, layout B, the k=1 zero-pop tail.

THE SENTINEL RULE (new standing rule, T-326): before every pop the output data
area is pre-filled with a nonzero sentinel pattern derived from arg0 (through a
scoped in-process wrap of the tool's mr_prestate_blocks -- the tool FILE is never
edited).  After the round, a data area that still holds the sentinel is reported
as "NOTHING COPIED (ANOMALY)" -- never as zeros.  The tool's own sweep also sees
it (RES_SUM 0 vs the sentinel sum).

THE C-2/C-3 TREATMENT: the pre-flight .brn guard (PTP 0x1007 enumeration + one
0x1008 per handle, UTF-16 '.brn' scan, fail closed), the C-3 generation capture
and the re-guard after any mid-session reconnect, the fail-closed restore path,
and the per-round P0 0x123A strict free-head check -- all ported unchanged in
shape from scripts/disassembly/t300_strap_read_session.py (the T-313 C-3/C-4
reference).

--plan prints, in order, the guard commands and then every PTP/container command
of every round, produced by executing the SAME session body against a no-USB
recorded stub.  Deterministic.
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

START, END = 0x160, 0x5000
CHUNK = 0x160
FULL_ROUNDS = [(START + k * CHUNK, CHUNK) for k in range(57)]     # [0x160,0x4FC0)
SHIFTED_FINAL = (0x4EA0, CHUNK)                                   # [0x4EA0,0x5000)
CHUNKS = FULL_ROUNDS + [SHIFTED_FINAL]
PLAN_SHORT_ROUND = (0x4FC0, 0x40)      # the plan's round 50; NOT used (would read past 0x5000)

# --- the extension range (T-331): the rest of the 64-KiB PA-0 large page -----
# 0x10000 - 0x5000 = 0xB000 = 45,056 = 128 x 0x160 -> exactly 128 full rounds,
# no shift, no overlap.  The last round (0xFEA0, 0x160) ends exactly at the page
# boundary 0x10000; the in-image bound `arg0 + 0x160 <= 0x10000` is INCLUSIVE
# (the bhi is false when the compare is equal), so the equality case is legal.
HI_START, HI_END = 0x5000, 0x10000
HI_ROUNDS = 128
HI_CHUNKS = [(HI_START + k * CHUNK, CHUNK) for k in range(HI_ROUNDS)]
HI_PAGE_LIMIT = 0x10000          # past this the read needs a 1-MiB section descriptor

# Fail-closed between sessions (restored by the lead, 2026-12-05, post-session):
# the 2026-12-05 T-323 session flew at the APPROVED state sha bc928dfa307b72
# 9aeed33a845c39b2e75b9f4e250cf809fd169aa3795b2a096 (the go + the day-of card
# attestation recorded in the runbook section 67 and the T-326 readback
# provenance); every future session needs its own plan update + validation +
# the owner's explicit go before this is set again.  That approval covered the
# LO range only.
#
# T-331 EXTENSION APPROVAL SLOT (a NEW dated approval; do not reuse the lo go):
# no extension session is approved.  The go sequence repeats -- the plan update
# (T-323 addendum #3) + the independent validation + the owner's explicit go;
# only then does the lead set `SESSION_APPROVED = True` AND
# `SESSION_APPROVAL_SCOPE = "hi"`, with a dated comment, and resets BOTH to
# fail-closed after the session.
# Fail-closed between sessions (restored by the lead, 2026-12-05, post-session):
# the hi extension session flew at the APPROVED state sha ab9757bae1247ef0b671c390f8
# db7af51fbda7968946c13502eb8e8b0a582f16 (the go + the day-of card attestation recorded
# in the runbook section 68 and the T-326 readback-hi provenance); every future session
# needs its own plan update + validation + the owner's explicit go.
SESSION_APPROVED = False
SESSION_APPROVAL_SCOPE = None

SENTINEL_BASE = 0x5EED0000
# the raw capture CONTAINS the PA-0 bytes: it goes to the git-ignored
# firmware/extracted/ tree (AGENTS.md: commit only reports and hashes)
OUT_TXT = "firmware/extracted/t326-pa0-tail-<date>.txt"

# The per-range session spec.  `out_bin` is None for `lo`: the first union is
# IMMUTABLE and is never rewritten by this driver (the 2026-12-05 readback is
# the owner-approved evidence; the driver's live path refuses to clobber an
# existing output file in any case).  The extension writes NEW files.
RANGES = {
    "lo": dict(start=START, end=END, chunks=CHUNKS,
               out_txt=OUT_TXT, out_bin=None,
               title="# T-326 the PA-0 tail probe capture (the CORRECTED m4c2 image)",
               label="the completed [0x160,0x5000) sweep"),
    "hi": dict(start=HI_START, end=HI_END, chunks=HI_CHUNKS,
               out_txt="firmware/extracted/t326-pa0-tail-hi-<date>.txt",
               out_bin="firmware/extracted/t326-pa0-readback-hi-<date>.bin",
               title="# T-331 the PA-0 extension capture [0x5000,0x10000) "
                     "(the CORRECTED m4c2 image)",
               label="the extension [0x5000,0x10000) sweep"),
}

# the companions this driver is sealed against (printed at run time)
COMPANION_FILES = ("scripts/disassembly/t326_m4c2_image.py",
                   "scripts/disassembly/t326_pa0_tail_gates2.py",
                   "research/disassembly/T-326-corrected-m4c.md")


def _sha256_file(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, os.path.join(REPO, rel))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def load_tool():
    return _load("sidc_payload_t323", "tools/h12/sidc-payload.py")


def load_builder():
    return _load("t326_m4c2_t323", "scripts/disassembly/t326_m4c2_image.py")


def check_chunks(chunks=None, start=None, end=None):
    """The chunk grid invariants (raises SystemExit(2) on a bad grid).

    The page bound is INCLUSIVE (``arg0 + 0x160 <= 0x10000``): a chunk ending
    exactly at 0x10000 is legal -- the image's ``cmp r3,r0 ; bhi`` is false on
    equality.  A chunk that ends past the page is refused.  The union must be
    exactly ``[start, end)``.  Overlap is permitted only where the declared grid
    has it (the lo grid's shifted final round); coverage is checked by walking
    the intervals, not by counting rounds.
    """
    chunks = CHUNKS if chunks is None else chunks
    start = START if start is None else start
    end = END if end is None else end
    if end > HI_PAGE_LIMIT:
        raise SystemExit(f"REFUSING: the range end {end:#x} leaves the 64-KiB page "
                         f"(limit {HI_PAGE_LIMIT:#x}; a further read needs a 1-MiB "
                         f"section descriptor -- a different risk class)")
    covered = []
    for arg0, arg1 in chunks:
        if arg1 != CHUNK:
            raise SystemExit(f"REFUSING: chunk {arg0:#x}/{arg1:#x} is not a fixed "
                             f"{CHUNK:#x} round (the image honours no other length)")
        if arg0 % 4:
            raise SystemExit(f"REFUSING: chunk {arg0:#x} is not word-aligned")
        if arg0 + arg1 > HI_PAGE_LIMIT:
            raise SystemExit(f"REFUSING: chunk {arg0:#x}+{arg1:#x} leaves the page")
        covered.append((arg0, arg0 + arg1))
    covered.sort()
    for (a0, a1), (b0, _b1) in zip(covered, covered[1:]):
        if b0 > a1:
            raise SystemExit(f"REFUSING: gap [{a1:#x},{b0:#x}) in the chunk grid")
    if covered[0][0] != start or max(e for _s, e in covered) != end:
        raise SystemExit(f"REFUSING: the grid does not cover [{start:#x},{end:#x})")


def check_extension():
    """The extension's own invariants (called before ANY mode, fail-closed).

    The extension must start exactly where the completed sweep ended (no gap
    between the two sessions), stay inside the 64-KiB page, and be exactly the
    128 x 0x160 tiling whose last round ends AT the page boundary.
    """
    if HI_START != END:
        raise SystemExit(f"REFUSING: the extension start {HI_START:#x} != the "
                         f"completed sweep's end {END:#x}")
    if HI_END != HI_PAGE_LIMIT:
        raise SystemExit(f"REFUSING: the extension end {HI_END:#x} != the page "
                         f"boundary {HI_PAGE_LIMIT:#x}")
    if HI_END - HI_START != HI_ROUNDS * CHUNK:
        raise SystemExit(f"REFUSING: {HI_END - HI_START:#x} != {HI_ROUNDS} x {CHUNK:#x}")
    if HI_CHUNKS[-1] != (HI_END - CHUNK, CHUNK) or HI_CHUNKS[-1][0] + CHUNK != HI_END:
        raise SystemExit(f"REFUSING: the last extension round does not end at "
                         f"{HI_END:#x}: {HI_CHUNKS[-1]}")
    check_chunks(HI_CHUNKS, HI_START, HI_END)


# ===========================================================================
# The vehicle install (in-process; the tool file is never edited)
# ===========================================================================
def install_image(mod, bld=None):
    """Install the CORRECTED m4c2 image on the tool module."""
    (bld or load_builder()).install(mod)


def install_broken(mod, bld=None):
    """Install the PINNED broken m4c (the negative control)."""
    (bld or load_builder()).install_broken(mod)


# ===========================================================================
# The sentinel pre-state (a scoped in-process wrap; the tool file is unchanged)
# ===========================================================================
def sent_word(arg0, i):
    return (SENTINEL_BASE | ((arg0 + 4 * i) & 0xFFFF)) & 0xFFFFFFFF


def sentinel_words(arg0, arg1):
    return [sent_word(arg0, i) for i in range(arg1 // 4)]


class SentinelPrestate:
    """Wrap the tool's mr_prestate_blocks so the data area carries the sentinel.

    The request words are the tool's; only [MR_DATA_OFF, MR_DATA_OFF+arg1) is
    replaced with the round's sentinel.  The wrap is scoped to the session and
    restored in __exit__; the tool source is not touched.
    """

    def __init__(self, mod):
        self.mod = mod
        self.orig = None

    def __enter__(self):
        self.orig = self.mod.mr_prestate_blocks
        orig = self.orig
        mod = self.mod

        def patched(mode, arg0, arg1, arg2=0):
            blocks = [list(b) for b in orig(mode, arg0, arg1, arg2)]
            if mode == 4 and arg1 > 0:
                for i in range(min(arg1 // 4, (mod.MR_OUT_LEN - mod.MR_DATA_OFF) // 4)):
                    off = mod.MR_DATA_OFF + 4 * i
                    blocks[off // 16][(off % 16) // 4] = sent_word(arg0, i)
            return blocks

        self.mod.mr_prestate_blocks = patched
        return self

    def __exit__(self, *exc):
        self.mod.mr_prestate_blocks = self.orig
        return False


# ===========================================================================
# The no-USB stub (plan mode + the gates share it)
# ===========================================================================
class StubIO:
    """A recording PTP / 0x1027 stub: same surface as _ZpLinkIO, no USB.

    read16/write16 address the 0x1027 window (offsets 0..0xFFFF); cmd_data
    models 0x1007 (handles) and 0x1008 (object info; a JPG 0x1008 fires the
    0x124A slot).  When the slot holds the installed image entry, the ACTUAL
    image words run on the S4 Machine over the request block.  Every command is
    appended to ``cmds`` as (round, kind, op, detail).
    """

    def __init__(self, mod, *, page0=None, objects=None, gen=0):
        self.mod = mod
        self.gen = gen
        self.mem = {}
        self.cmds = []
        self.round = 0
        self.objects = list(objects if objects is not None else
                            [(1, 0x3001, "DCIM"), (2, 0x3801, "DSCF0001.JPG")])
        self.page0 = dict(page0 if page0 is not None else
                          {pa: (0xB0B00000 | pa) & 0xFFFFFFFF
                           for pa in range(0, 0x10000, 4)})
        self.page0[0x3C] = 0
        self.fires = []
        self.is_stub = True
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
            for i, w in enumerate(mod.MR_IMAGE_WORDS):
                m.mem[cpi.A + 4 * i] = w & 0xFFFFFFFF
            m.words = list(mod.MR_IMAGE_WORDS)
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


def load_cprime():
    return _load("t289_cprime_t323", "scripts/disassembly/t289_cprime_image.py")


# ===========================================================================
# The S4 emulation helpers (shared with the T-326 gate)
# ===========================================================================
def m4c_emulate(mod, arg0, arg1, page0, *, l1=None, l2=None, ttbr0=None,
                ttbcr=None, dacr=None, n=1, mode=4, words=None):
    """Execute the installed image words on the S4 Machine for one request."""
    bld = load_builder()
    use = list(words if words is not None else mod.MR_IMAGE_WORDS)
    r = bld.run_case(use, arg0, arg1, page0=page0, l1=l1, l2=l2, ttbr0=ttbr0,
                     ttbcr=ttbcr, dacr=dacr, mode=mode, n=n)
    return {"abort": r["abort"], "steps": r["steps"], "writes": r["writes"],
            "l1_writes": r["l1_writes"], "l1": r["l1"], "flat": r["flat"],
            "data": r["data"], "sentinel_ok": r["sentinel_ok"]}


def vehicle_adequacy(mod, sel="lo"):
    """Does the CORRECTED image actually copy a requested region?  And does the
    PINNED broken image fail the same test (the standing negative control)?

    Returns (ok, lines).  A canary is planted over the selected range's FIRST
    window and its LAST window; the corrected image must copy all 88 words of
    each in order; the pinned m4c must not.  For ``hi`` the last window is
    ``[0xFEA0,0x10000)`` -- the inclusive-bound equality case.
    """
    bld = load_builder()
    spec = RANGES[sel]
    lines = []
    ok = True
    first = spec["chunks"][0][0]
    last = spec["chunks"][-1][0]
    windows = [first] if first == last else [first, last]
    for arg0 in windows:
        c_ok, d = bld.canary_case(bld.WORDS, arg0, CHUNK)
        lines.append(f"VEHICLE ADEQUACY canary [{arg0:#06x},{arg0 + CHUNK:#06x}): "
                     f"{'PASS' if c_ok else 'FAIL'} -- copied {d['copied']}/88, "
                     f"dest writes {d['dest_writes']}, sum {d['sum']:#010x}, "
                     f"abort {d['abort']}")
        ok = ok and c_ok
    if sel == "hi":
        lines.append("VEHICLE ADEQUACY: the last canary [0xFEA0,0x10000) IS the bound "
                     "equality case (no read at or past the page boundary)")
    b_ok, bd = bld.canary_case(mod.MR4C_IMAGE_WORDS, first, CHUNK)
    lines.append(f"VEHICLE NEGATIVE CONTROL (the pinned m4c, sha {M4C_SHA256[:12]}..): "
                 f"{'COPIED (unexpected!)' if b_ok else 'NOTHING COPIED (expected)'} "
                 f"-- {bd['copied']}/88")
    ok = ok and (not b_ok)
    if not ok:
        lines.append("VEHICLE ADEQUACY: FAIL -- do not arm; no USB path is reached")
    else:
        lines.append("VEHICLE ADEQUACY: PASS -- the corrected image copies; the "
                     "pinned image copies nothing")
    return ok, lines


# ===========================================================================
# The pre-flight gates + the C-2/C-3 guard (ported from t300)
# ===========================================================================
def preflight(mod):
    """The in-process image pins, the ABI gate and the two standing tests."""
    bld = load_builder()
    mod.use_memread_layout_b()
    fails = []
    # 1. the pinned broken m4c must be present and unchanged (the negative control)
    install_broken(mod, bld)
    blob = b"".join(struct.pack("<I", w) for w in mod.MR4C_IMAGE_WORDS)
    if hashlib.sha256(blob).hexdigest() != M4C_SHA256 or mod.MR4C_IMAGE_LEN != M4C_LEN:
        fails.append("the pinned m4c image sha/length changed (FAIL CLOSED)")
    if mod._check_image_memread() != 0:
        fails.append("the tool's m4c image checks failed (negative control broken)")
    # 2. install the corrected image and check it
    install_image(mod, bld)
    if mod.MR_IMAGE_SHA256 != bld.IMAGE_SHA256 or mod.MR_IMAGE_LEN != bld.IMAGE_LEN:
        fails.append("the corrected image did not install")
    if bld.decode_check():
        fails.append("the corrected image does not decode cleanly: "
                     + bld.decode_check()[0])
    if len(bld.WORDS) * 4 > mod.MR_CODE_SPAN or mod.MR_IMAGE_BLOCKS != mod.MR_CODE_SPAN // 16:
        fails.append("the corrected image does not fit the 27-block layout-B span")
    viol = mod.abi_gate_current()
    if viol:
        fails.append(f"the corrected image writes a callee-saved register at word(s) {viol[:6]}")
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
    print(f"T323 PREFLIGHT PASS: the pinned m4c unchanged ({M4C_SHA256[:12]}..) and its "
          f"checks green; the corrected image {mod.MR_IMAGE_LEN} B "
          f"{mod.MR_IMAGE_SHA256[:12]}.. decodes, fits and passes the ABI gate "
          f"(widened C-4); tests/t300-abi-gates.py and tests/t289c-m4c-image-audit.py green",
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


def _round(mod, io, rnd, arg0, arg1, gstate, emit=print, installer=None,
           sentinel=None):
    """One round: P0, go_zeropop_run (with the C-3 guard plumbing), read-back,
    and THE SENTINEL CHECK (a data area still holding the pre-pop sentinel is
    NOTHING COPIED -- an ANOMALY, never zeros)."""
    if hasattr(io, "round"):
        io.round = rnd
    mod.use_memread_layout_b()
    (installer or install_image)(mod)
    free_head = _p0(io)
    if free_head is None:
        return None
    res = mod.go_zeropop_run(io, 4, arg0, arg1, emit=emit,
                             guard=lambda: _brn_guard(mod, io),
                             guard_generation=io.generation,
                             guarded_at=gstate["at"])
    if res.get("guard_gen") is not None:
        gstate["at"] = res["guard_gen"]
    want_sent = sentinel_words(arg0, arg1)
    sweep = res.get("sweep")
    sent_survived = bool(sweep and sweep.get("data")
                         and list(sweep["data"]) == want_sent)
    st = res.get("state")
    saved_r1 = (int(st[1]) & 0xFFFFFFFF) if st else None
    v = res.get("verdict")
    if v == "REFUSED":
        # a refusal is a legitimate outcome: the payload refused BEFORE any table
        # write.  The sentinel surviving is expected here and is NOT "nothing copied".
        state = (int(st[3]) & 0xFFFFFFFF) if st else None
        print(f"T323 ROUND {rnd:02d}: REFUSED -- state {state:#x} at [{arg0:#06x},"
              f"{arg0 + arg1:#06x}); no table write; stop, record, the owner decides",
              flush=True)
        return None
    if v != "PASS":
        if sent_survived:
            print(f"T323 ROUND {rnd:02d}: NOTHING COPIED (ANOMALY) -- the output data "
                  f"area still holds the pre-pop sentinel for [{arg0:#06x},"
                  f"{arg0 + arg1:#06x}); the image did not copy (verdict {v}). STOP.",
                  flush=True)
            return None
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
    if data == want_sent:
        print(f"T323 ROUND {rnd:02d}: NOTHING COPIED (ANOMALY) -- the sentinel survived "
              f"the round; STOP.", flush=True)
        return None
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
        "sentinels_matched": sum(1 for a, b in zip(data, want_sent) if a == b),
        "free_head": free_head, "saved_r1": saved_r1,
    }
    print(f"T323 ROUND {rnd:02d}: arg0 {arg0:#06x} arg1 {arg1:#04x} verdict {v} "
          f"n {res.get('n')} state {rec['state']:#x} count {rec['count']} "
          f"sum {rec['sum']:#010x} (chunk {rec['chunk_sum']:#010x}) "
          f"nonzero {rec['nonzero']}/{arg1 // 4} "
          f"obs_L1 {rec['obs_l1']:#010x} CPSR {rec['cpsr']:#010x} "
          f"L1_post {rec['l1_post']:#010x}", flush=True)
    if rec["nonzero"] and not getattr(io, "is_stub", False):
        print(f"T323 NOTE round {rnd:02d}: NON-ZERO bytes captured -- the plan "
              f"section 6 pre-declared outcome applies (CODE or non-code); record, "
              f"finish the sweep, bring the bytes to the owner, no extension",
              flush=True)
    return rec


def execute_session(mod, io, gstate, emit=print, installer=None, chunks=None):
    """The round loop, inside the scoped sentinel pre-state wrap."""
    chunks = CHUNKS if chunks is None else chunks
    records = []
    with SentinelPrestate(mod) as sp:
        for rnd, (arg0, arg1) in enumerate(chunks, start=1):
            rec = _round(mod, io, rnd, arg0, arg1, gstate, emit=emit,
                         installer=installer, sentinel=sp)
            if rec is None:
                return 1, records
            records.append(rec)
    return 0, records


def _render_capture(records, title=None):
    lines = [title or "# T-326 the PA-0 tail probe capture (the CORRECTED m4c2 image)",
             "# fields: state/count/sum/magic/obs_L1/CPSR/L1_post + the chunk sum",
             "# each round's data area was pre-filled with a nonzero sentinel; a",
             "# round whose data still matched the sentinel would be NOTHING COPIED",
             ""]
    for r in records:
        lines.append(f"round {r['round']:02d} [{r['arg0']:#06x},{r['arg0'] + r['arg1']:#06x}) "
                     f"state {r['state']:#x} count {r['count']} sum {r['sum']:#010x} "
                     f"magic {r['magic']:#010x} obs_L1 {r['obs_l1']:#010x} "
                     f"CPSR {r['cpsr']:#010x} L1_post {r['l1_post']:#010x} "
                     f"chunk {r['chunk_sum']:#010x} sentinels {r['sentinels_matched']}/"
                     f"{r['arg1'] // 4}")
        for i in range(0, len(r["data"]), 8):
            base = r["arg0"] + 4 * i
            lines.append("  " + " ".join(
                f"{base + 4 * j:04x}:{w:08x}" for j, w in enumerate(r["data"][i:i + 8])))
    return "\n".join(lines) + "\n"


def _render_readback(records, start, end):
    """The exact [start,end) little-endian union of the round data areas.

    Every byte must be written exactly once; where the grid overlaps, the two
    copies must agree word-for-word.  A missing round or a mismatching overlap
    raises ValueError (the caller refuses to write a partial or contradictory
    readback).  Byte-for-byte deterministic; never touches the filesystem.
    """
    out = bytearray(end - start)
    seen = bytearray(end - start)
    for r in records:
        a0, a1 = r["arg0"], r["arg1"]
        if a0 < start or a0 + a1 > end:
            raise ValueError(f"round [{a0:#x},{a0 + a1:#x}) leaves [{start:#x},{end:#x})")
        for i, w in enumerate(r["data"]):
            off = a0 + 4 * i - start
            b = struct.pack("<I", w & 0xFFFFFFFF)
            if any(seen[off:off + 4]) and out[off:off + 4] != b:
                raise ValueError(f"the overlap at {start + off:#x} disagrees")
            out[off:off + 4] = b
            seen[off:off + 4] = b"\x01\x01\x01\x01"
    if not all(seen):
        first = seen.find(0)
        raise ValueError(f"the union is incomplete at {start + first:#x}")
    return bytes(out)


# ===========================================================================
# plan / run / main
# ===========================================================================
def plan_only(mod, sel="lo"):
    spec = RANGES[sel]
    chunks = spec["chunks"]
    bld = load_builder()
    print("# T-323/T-326/T-331 --plan (send NOTHING): the PA-0 tail probe session")
    print(f"# range {sel}: [{spec['start']:#06x},{spec['end']:#06x}) -- {len(chunks)} "
          f"fixed-0x160 rounds; the union is exactly the range")
    print(f"# the corrected image: {bld.IMAGE_LEN} B sha {bld.IMAGE_SHA256}")
    print(f"# the pinned broken m4c (negative control): {M4C_LEN} B sha {M4C_SHA256}")
    if sel == "lo":
        print(f"#   the plan's short round {PLAN_SHORT_ROUND[0]:#x}/{PLAN_SHORT_ROUND[1]:#x} "
              f"is EXCLUDED (it would read past 0x5000)")
    else:
        print(f"# the extension arithmetic: {spec['end']:#x}-{spec['start']:#x} = "
              f"{spec['end'] - spec['start']:#x} = {len(chunks)} x {CHUNK:#x}")
        print(f"#   the last round ({chunks[-1][0]:#06x},{chunks[-1][1]:#x}) ends exactly at "
              f"{spec['end']:#x}; no shift, no overlap")
        print(f"# the bound equality: arg0+0x160 <= 0x10000 is INCLUSIVE -- "
              f"{chunks[-1][0]:#06x}+{CHUNK:#x} == {spec['end']:#x} PASSES; any start past "
              f"{chunks[-1][0]:#06x} is REFUSED in-image (0xE0)")
        print(f"# storage (PROPOSED, not executed): {spec['out_txt']} (the raw capture) and "
              f"{spec['out_bin']} (the {spec['end'] - spec['start']}-byte union); both "
              f"git-ignored; commit only reports and hashes")
        print(f"# the completed [0x160,0x5000) sweep stays available: --range lo; its "
              f"capture/readback targets are immutable")
    for rel in COMPANION_FILES:
        p = os.path.join(REPO, rel)
        print(f"# companion {rel}: "
              + (_sha256_file(p) if os.path.exists(p) else "(absent at plan time)"))
    if not preflight(mod):
        print("# PLAN REFUSED: preflight failed")
        return 2
    print("# guard: 0x1007 enumerate + one 0x1008 per handle, UTF-16 '.brn' scan, "
          "fail closed; the C-3 re-guard after any reconnect")
    print("# sentinel: each round's output data area is pre-filled with a nonzero "
          "sentinel pattern; a surviving sentinel is NOTHING COPIED (ANOMALY)")
    stub = StubIO(mod)
    last_round = [None]

    def _trace(rnd, kind, op, detail):
        if rnd != last_round[0]:
            tag = (f"# round {rnd:02d} arg0 {chunks[rnd - 1][0]:#06x} "
                   f"arg1 {chunks[rnd - 1][1]:#04x}" if 1 <= rnd <= len(chunks)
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
    rc, records = execute_session(mod, stub, gstate, emit=lambda *a, **k: None,
                                  chunks=chunks)
    print(f"# commands: {len(stub.cmds)} (deterministic; the T-331 gate compares two "
          f"runs byte-for-byte)")
    print(f"# stub rounds completed: {len(records)}/{len(chunks)}")
    if rc != 0:
        print("# PLAN: the stub session stopped before the end (see above)")
    ok, lines = vehicle_adequacy(mod, sel)
    for ln in lines:
        print(ln)
    if ok:
        print("# PLAN RESULT: READY (the vehicle is adequate; the session is still "
              "NOT owner-approved -- see SESSION_APPROVED)")
    else:
        print("# PLAN RESULT: BLOCKED -- the corrected image failed the canary or the "
              "negative control moved")
    print("# --run is owner-gated, refuses while SESSION_APPROVED is False, and refuses "
          "if the adequacy gate fails; nothing was armed and no USB access occurred")
    return 0


def _output_paths(spec):
    """The range's dated output paths (computed only on the live path)."""
    import time
    stamp = time.strftime("%Y-%m-%d")
    txt = os.path.join(REPO, spec["out_txt"].replace("<date>", stamp))
    binp = (os.path.join(REPO, spec["out_bin"].replace("<date>", stamp))
            if spec["out_bin"] else None)
    return txt, binp


def run_live(mod, sel="lo"):
    spec = RANGES[sel]
    if not preflight(mod):
        return 2
    ok, lines = vehicle_adequacy(mod, sel)
    for ln in lines:
        print(ln, flush=True)
    if not ok:
        print("T323 REFUSED: the vehicle adequacy gate failed. Nothing armed; no USB "
              "device opened.", flush=True)
        return 2
    if not SESSION_APPROVED:
        print("T323 REFUSED: the selected session is NOT owner-approved "
              "(SESSION_APPROVED is False). The lead sets it only after the plan "
              "update, the independent validation and the owner's explicit go. "
              "Nothing armed; no USB device opened.", flush=True)
        return 2
    if SESSION_APPROVAL_SCOPE != sel:
        print(f"T323 REFUSED: the owner approval scope is {SESSION_APPROVAL_SCOPE!r}, "
              f"not {sel!r} -- an extension session needs its OWN dated go. Nothing "
              f"armed; no USB device opened.", flush=True)
        return 2
    out_txt, out_bin = _output_paths(spec)
    for p in (out_txt, out_bin):
        if p and os.path.exists(p):
            print(f"T323 REFUSED: the output {os.path.relpath(p, REPO)} already exists "
                  f"-- refusing to overwrite evidence (fail-closed). Nothing armed; no "
                  f"USB device opened.", flush=True)
            return 2
    mod.use_memread_layout_b()
    install_image(mod, load_builder())
    writer = mod._load_writer()
    link = mod.Link(factory=writer.PtpUsb, port_reset=mod._usb_port_reset, log_fn=print)
    io = mod._ZpLinkIO(link)
    prev_handlers = mod.install_termination_handlers()
    try:
        link.reconnect("T-323/T-331: the PA-0 tail probe (the corrected m4c2 vehicle, "
                       f"range {sel})")
        if not _brn_guard(mod, io):
            print("T323 REFUSED: the standing .brn rule -- nothing armed", flush=True)
            return 1
        gstate = {"at": io.generation()}
        mod.use_memread_layout_b()
        rc, records = execute_session(mod, io, gstate, emit=print, chunks=spec["chunks"])
        if rc != 0:
            return rc
        text = _render_capture(records, title=spec["title"])
        with open(out_txt, "w") as fh:
            fh.write(text)
        print(f"T323 CAPTURE: {out_txt} sha256 "
              f"{hashlib.sha256(text.encode()).hexdigest()}", flush=True)
        if out_bin:
            blob = _render_readback(records, spec["start"], spec["end"])
            with open(out_bin, "wb") as fh:
                fh.write(blob)
            print(f"T323 READBACK: {out_bin} {len(blob)} B sha256 "
                  f"{hashlib.sha256(blob).hexdigest()}", flush=True)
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
    ap.add_argument("--range", choices=tuple(RANGES), default="lo")
    ap.add_argument("--i-understand-this-is-owner-gated", action="store_true")
    args, _unknown = ap.parse_known_args()
    sel = args.range
    check_extension()
    check_chunks(RANGES[sel]["chunks"], RANGES[sel]["start"], RANGES[sel]["end"])
    mod = load_tool()
    mod.use_memread_layout_b()
    if args.plan or not args.run:
        return plan_only(mod, sel)
    if not args.i_understand_this_is_owner_gated:
        print("T323 REFUSED: --run requires --i-understand-this-is-owner-gated "
              "(the owner's explicit day-of go)", flush=True)
        return 2
    return run_live(mod, sel)


if __name__ == "__main__":
    sys.exit(main())
