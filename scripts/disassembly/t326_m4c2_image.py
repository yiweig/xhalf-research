#!/usr/bin/env python3
"""T-326 / XHF-551 -- the CORRECTED m4c image (m4c2): build, dual-encode, emulate.

STATIC, OFFLINE, READ-ONLY.  This module never opens a device, never writes to the
repo, never changes the pinned images.  The broken m4c stays pinned and unchanged
(sha 76a9fef7...) as the negative control.

WHAT IS CORRECTED (the X113/XHF-550 defects, as the T-325 validator stated them):

  1. THE COPY LOOP (B2/the blocker).  The broken image stashes the copy end at
     OUT+0x3C (w22), zeroes r12 for the checksum (w62), then reloads the end with
     `ldr r2,[r12,#0x3C]` (w63) -- r12 is 0 there, so it reads VA 0x3C (=0 at
     runtime) and the loop exits on the first comparison.  Its w68
     (`add r12,r12,r2`) also sums the checksum into the block register.
     THE FIX: the end lives ONLY in r3 (never reloaded); the checksum lives ONLY
     in r12; the loop compares `r1` (the source cursor) against `r3` (the end) and
     adds into `r12`.  There is no load from [r12,#k] in the loop at all, and the
     end register is never written by the loop body.

  2. arg1 (the length argument): CHOSEN AS FIXED 0x160, arg1 UNUSED.  The image
     never reads [r12,#0xC]; the request's arg1 field is host data only.  WHY (see
     the report): the tool's mode-4 `memread_sweep` hard-requires RES_COUNT == 88
     (`count == MR4_COUNT`), so a short `arg1=0x40` round would be labelled ANOMALY
     by a tool this task may not edit; the fixed length keeps the validated C'
     semantics and shrinks the change surface; the shifted final round's 0x120
     overlap doubles as a free consistency control.  The final round therefore
     ends exactly at 0x5000 via `arg0 = 0x4EA0` (a full 0x160 round).

  3. D5: the bound refusal stores its OWN code 0xE0.  The refusal code is set once
     (`mov r2,#0xE0`, w14) before the mode/bound checks, so BOTH the mode refusal
     and the bound refusal store 0xE0 -- never arg1.

EVERYTHING ELSE is the validated C' design, unchanged in substance: the in-image
refusals (L1[0]==0 before the write; the 16 L2 words == 0x00005615; the measured
TTBR0/TTBCR/DACR; mode==4), IRQ/FIQ masked across the mapping (cpsid if after the
n==2 guard exits), L1[0] restored to 0 AND verified by read-back before the tail,
the n==2 no-op that exits before any CP15/MMU work, AAPCS (no write to r4-r11/sp/lr),
the layout-B placement (entry A = 0x40E4EF10), and the `ldr pc,[pc,#0] ; nop ; TAIL`
tail whose +1 literal is OUT (the tool's zp_image() contract).

LAYOUT: 105 words / 420 B (26 install blocks of data; 27 x 16-B span).  The pool is
7 words in first-use order: OUT, SEED1, TTBR0, L2, TTB, L1E, RES.

DUAL ENCODER: the program is assembled by the repo's own encoder (the enc_* helpers
of t289_cprime_image.py) AND by clang (`--target=armv7-none-eabi`); both byte
streams must agree and both SHA-256s are printed (`image_sha256`).

Run standalone:  python3 -I scripts/disassembly/t326_m4c2_image.py
Exit 0 = built + dual-encoded + decoded + the canary self-check green; 1 = a check
failed; 2 = an input/dependency error (fail closed).
"""
from __future__ import annotations

import hashlib
import importlib.util
import os
import struct
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, os.path.join(REPO, rel))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


CPI = _load("t289_cprime_t326", "scripts/disassembly/t289_cprime_image.py")

# --- the measured machine facts (from t289_cprime_image; not re-invented) ------
A = CPI.A                      # 0x40E4EF10, layout B
OUT = CPI.OUT                  # 0x40E4EB00
LEN = CPI.LEN                  # 0x160, fixed
MODE = CPI.MODE                # 4
RC_REQ = CPI.RC_REQ            # 0xE0
RC_GATE = CPI.RC_GATE          # 0xE2
RC_L1 = CPI.RC_L1              # 0xE3
RC_L2 = CPI.RC_L2              # 0xE4
RC_POST = CPI.RC_POST          # 0xE5
RC_DONE = CPI.RC_DONE          # 1
SEED1 = CPI.SEED1
L2_WORD = CPI.L2_WORD          # 0x5615
TTBR0_MEASURED = CPI.TTBR0_MEASURED
TTBCR_MEASURED = CPI.TTBCR_MEASURED
DACR_MEASURED = CPI.DACR_MEASURED
CPSR_MEASURED = CPI.CPSR_MEASURED
RAWS = CPI.RAW

# the tool's request/result-block layout (the T-249 constants; asserted equal to
# the tool's own values by the gate script, fail closed)
MR_OUT_LEN = 0x1A0
MR_DATA_OFF = 0x40
MR_REQ_MAGIC_OFF = 0x00
MR_REQ_MODE_OFF = 0x04
MR_REQ_ARG0_OFF = 0x08
MR_REQ_ARG1_OFF = 0x0C
MR_REQ_CHECK_OFF = 0x14
MR_COUNTER_OFF = 0x20
MR_RES_STATE_OFF = 0x24
MR_RES_COUNT_OFF = 0x28
MR_RES_SUM_OFF = 0x2C
MR_RES_MAGIC_OFF = 0x30
REQ_MAGIC = 0x52455100
SALT = 0x5A5A5A5A

# ===========================================================================
# 1. The corrected program (word 0 = the entry A).  One instruction per word.
#    Delphi: the only differences from the validated m4 head/loop are marked.
# ===========================================================================
PROGRAM = [
    ("entry",   "ldr_lit", ("r12", "OUT")),
    (None,      "str",     ("r0", "r12", 0x18)),
    (None,      "str",     ("r1", "r12", 0x1C)),
    (None,      "ldr",     ("r3", "r12", 0x20)),
    (None,      "add_i",   ("r3", "r3", 1)),
    (None,      "str",     ("r3", "r12", 0x20)),
    (None,      "ldr_lit", ("r2", "SEED1")),
    (None,      "cmp_r",   ("r3", "r2")),
    (None,      "b",       ("ne", "exit")),          # the n==2 guard: exit before CP15
    (None,      "mrs",     ("r2",)),
    (None,      "str",     ("r2", "r12", 0x38)),
    (None,      "raw",     ("cpsid_if",)),
    # --- request: mode 4 and a fixed 0x160 end at arg0 -----------------------
    ("req",     "ldr",     ("r0", "r12", 0x04)),
    (None,      "ldr",     ("r1", "r12", 0x08)),     # arg0 = the read start
    (None,      "mov_i",   ("r2", RC_REQ)),          # D5: the refusal code; arg1 NOT read
    (None,      "cmp_i",   ("r0", MODE)),
    (None,      "b",       ("ne", "store")),
    (None,      "mov_i",   ("r0", 0x10000)),
    (None,      "add_i",   ("r3", "r1", LEN)),       # end = arg0 + 0x160 (FIXED)
    (None,      "cmp_r",   ("r3", "r0")),
    (None,      "b",       ("hi", "store")),         # D5 FIXED: r2 == 0xE0 here
    # --- the CP15 gate: the whole measured words ---------------------------
    ("gate",    "mrc",     ("r2", 0, 2, 0, 0)),      # TTBR0
    (None,      "ldr_lit", ("r3", "TTBR0")),
    (None,      "cmp_r",   ("r2", "r3")),
    (None,      "movne_i", ("r2", RC_GATE)),
    (None,      "b",       ("ne", "store")),
    (None,      "mrc",     ("r2", 0, 2, 0, 2)),      # TTBCR
    (None,      "cmp_i",   ("r2", TTBCR_MEASURED)),
    (None,      "movne_i", ("r2", RC_GATE)),
    (None,      "b",       ("ne", "store")),
    (None,      "mrc",     ("r2", 0, 3, 0, 0)),      # DACR
    (None,      "cmp_i",   ("r2", DACR_MEASURED)),
    (None,      "movne_i", ("r2", RC_GATE)),
    (None,      "b",       ("ne", "store")),
    # --- the dormant PA-0 L2 table: 16 x 0x00005615 ------------------------
    ("l2",      "ldr_lit", ("r1", "L2")),
    (None,      "movw",    ("r2", L2_WORD)),
    (None,      "mov_i",   ("r0", 16)),
    ("l2loop",  "ldr_p",   ("r3", "r1", 4)),
    (None,      "cmp_r",   ("r3", "r2")),
    (None,      "movne_i", ("r2", RC_L2)),
    (None,      "b",       ("ne", "store")),
    (None,      "subs_i",  ("r0", "r0", 1)),
    (None,      "b",       ("ne", "l2loop")),
    # --- L1[0] must be 0 (recorded), then map it and maintain --------------
    ("l1",      "ldr_lit", ("r3", "TTB")),
    (None,      "ldr",     ("r2", "r3", 0)),
    (None,      "str",     ("r2", "r12", 0x34)),
    (None,      "cmp_i",   ("r2", 0)),
    (None,      "movne_i", ("r2", RC_L1)),
    (None,      "b",       ("ne", "store")),
    (None,      "ldr_lit", ("r2", "L1E")),
    (None,      "str",     ("r2", "r3", 0)),
    (None,      "dccmvau", ("r3",)),
    (None,      "raw",     ("dsb",)),
    (None,      "mov_i",   ("r0", 0)),
    (None,      "tlbi",    ("r0",)),
    (None,      "raw",     ("dsb",)),
    (None,      "raw",     ("isb",)),
    # --- the bounded read [arg0, arg0+0x160): the END in r3, the SUM in r12 -
    ("read",    "add_i",   ("r0", "r12", 0x40)),     # dest = OUT+0x40
    (None,      "ldr",     ("r1", "r12", 0x08)),     # src = arg0 (reloaded; r1 was reused)
    (None,      "add_i",   ("r3", "r1", LEN)),       # THE END: recomputed (r3 was clobbered)
    (None,      "mov_i",   ("r12", 0)),              # THE SUM: separate register
    ("rdloop",  "cmp_r",   ("r1", "r3")),            # compare the cursor with r3 (the end)
    (None,      "b",       ("hs", "rdone")),
    (None,      "ldr_p",   ("r2", "r1", 4)),
    (None,      "str_p",   ("r2", "r0", 4)),
    (None,      "add_r",   ("r12", "r12", "r2")),    # the sum, never the end register
    (None,      "b",       ("al", "rdloop")),
    ("rdone",   "mov_r",   ("r2", "r12")),
    (None,      "ldr_lit", ("r12", "OUT")),
    (None,      "str",     ("r2", "r12", 0x2C)),     # RES_SUM
    (None,      "mov_i",   ("r0", LEN // 4)),
    (None,      "str",     ("r0", "r12", 0x28)),     # RES_COUNT = 88
    (None,      "ldr_lit", ("r2", "RES")),
    (None,      "str",     ("r2", "r12", 0x30)),     # RES_MAGIC = READ
    (None,      "mov_i",   ("r2", RC_DONE)),
    (None,      "str",     ("r2", "r12", 0x24)),     # RES_STATE = 1
    (None,      "ldr_lit", ("r3", "TTB")),           # TTB reload: r3 held the loop end
    # --- unmap, maintain, and verify the read-back -------------------------
    ("unmap",   "mov_i",   ("r2", 0)),
    (None,      "str",     ("r2", "r3", 0)),
    (None,      "dccmvau", ("r3",)),
    (None,      "raw",     ("dsb",)),
    (None,      "mov_i",   ("r0", 0)),
    (None,      "tlbi",    ("r0",)),
    (None,      "raw",     ("dsb",)),
    (None,      "raw",     ("isb",)),
    (None,      "ldr",     ("r2", "r3", 0)),
    (None,      "str",     ("r2", "r12", 0x3C)),     # RES_L1_POST
    (None,      "cmp_i",   ("r2", 0)),
    (None,      "movne_i", ("r2", RC_POST)),
    (None,      "b",       ("eq", "restore")),
    ("store",   "str",     ("r2", "r12", 0x24)),
    ("restore", "ldr",     ("r2", "r12", 0x38)),
    (None,      "msr_c",   ("r2",)),
    ("exit",    "ldr",     ("r0", "r12", 0x18)),
    (None,      "ldr",     ("r1", "r12", 0x1C)),
    (None,      "ldr_pc",  ()),
    (None,      "raw",     ("nop",)),
    ("tail",    "word",    ("TAIL",)),
]

POOL = {"OUT": OUT, "SEED1": SEED1, "TTBR0": TTBR0_MEASURED,
        "L2": CPI.L2_BASE, "TTB": CPI.TTB, "L1E": CPI.L1E, "RES": CPI.RES_MAGIC}
TAIL = CPI.TAIL
POOL_WORDS = 7


# ===========================================================================
# 2. The assembler (the repo's enc_* helpers; the pool in first-use order)
# ===========================================================================
def pool_tag_order(program):
    seen = []
    for _label, kind, args in program:
        if kind == "ldr_lit":
            tag = args[1]
            if tag not in seen:
                seen.append(tag)
    return seen


def assemble(program=PROGRAM):
    labels = {}
    addr = A
    for label, _kind, _args in program:
        if label:
            if label in labels:
                raise CPI.AsmError(f"duplicate label {label}")
            labels[label] = addr
        addr += 4
    tags = pool_tag_order(program)
    pool_base = addr
    lit_addr = {tag: pool_base + 4 * i for i, tag in enumerate(tags)}
    words = []
    addr = A
    for _label, kind, args in program:
        if kind == "ldr_lit":
            rd, tag = args
            w = CPI.enc_ldr_lit(CPI.reg(rd), lit_addr[tag] - (addr + 8))
        elif kind == "ldr":
            rd, rn, off = args
            w = CPI.enc_ldr_str(True, CPI.reg(rd), CPI.reg(rn), off)
        elif kind == "str":
            rd, rn, off = args
            w = CPI.enc_ldr_str(False, CPI.reg(rd), CPI.reg(rn), off)
        elif kind == "ldr_p":
            rd, rn, off = args
            w = CPI.enc_ldr_str(True, CPI.reg(rd), CPI.reg(rn), off, post=True)
        elif kind == "str_p":
            rd, rn, off = args
            w = CPI.enc_ldr_str(False, CPI.reg(rd), CPI.reg(rn), off, post=True)
        elif kind == "add_i":
            rd, rn, imm = args
            w = CPI.enc_dp_imm("add", CPI.reg(rd), CPI.reg(rn), imm)
        elif kind == "add_r":
            rd, rn, rm = args
            w = CPI.enc_dp_reg("add", CPI.reg(rd), CPI.reg(rn), CPI.reg(rm))
        elif kind == "subs_i":
            rd, rn, imm = args
            w = CPI.enc_dp_imm("sub", CPI.reg(rd), CPI.reg(rn), imm, s=1)
        elif kind == "mov_i":
            rd, imm = args
            w = CPI.enc_dp_imm("mov", CPI.reg(rd), 0, imm)
        elif kind == "movne_i":
            rd, imm = args
            w = CPI.enc_dp_imm("mov", CPI.reg(rd), 0, imm, cond="ne")
        elif kind == "mov_r":
            rd, rm = args
            w = CPI.enc_dp_reg("mov", CPI.reg(rd), 0, CPI.reg(rm))
        elif kind == "cmp_i":
            rn, imm = args
            w = CPI.enc_dp_imm("cmp", 0, CPI.reg(rn), imm, s=1)
        elif kind == "cmp_r":
            rn, rm = args
            w = CPI.enc_dp_reg("cmp", 0, CPI.reg(rn), CPI.reg(rm), s=1)
        elif kind == "movw":
            rd, imm = args
            w = CPI.enc_movw(CPI.reg(rd), imm)
        elif kind == "mrc":
            rd, opc1, crn, crm, opc2 = args
            w = CPI.enc_mrc(opc1, CPI.reg(rd), crn, crm, opc2)
        elif kind == "tlbi":
            w = CPI.enc_mcr(0, CPI.reg(args[0]), 8, 7, 1)
        elif kind == "dccmvau":
            w = CPI.enc_mcr(0, CPI.reg(args[0]), 7, 11, 1)
        elif kind == "mrs":
            w = 0xE10F0000 | (CPI.reg(args[0]) << 12)
        elif kind == "msr_c":
            w = 0xE121F000 | CPI.reg(args[0])
        elif kind == "ldr_pc":
            w = 0xE59FF000
        elif kind == "b":
            cond, target = args
            w = CPI.enc_branch(cond, (labels[target] - (addr + 8)) // 4)
        elif kind == "raw":
            w = RAWS[args[0]]
        elif kind == "word":
            w = TAIL
        else:
            raise CPI.AsmError(f"unknown kind {kind}")
        words.append(w & 0xFFFFFFFF)
        addr += 4
    for tag in tags:
        words.append(POOL[tag] & 0xFFFFFFFF)
    return words, labels, lit_addr, tags


# ===========================================================================
# 3. The mutants (the X113 reintroductions; only used by the canary harness)
# ===========================================================================
def _loop_mutant(kind):
    """Rebuild the program with one X113 defect reintroduced.

    kind == "reload": the stash + the reload through zeroed r12 (the w62/w63 bug).
    kind == "endcorrupt": the checksum summed into the END register (the w68 class).
    """
    prog = []
    for label, k, args in PROGRAM:
        if k == "cmp_r" and args == ("r1", "r3") and label == "rdloop":
            if kind == "reload":
                prog.append((None, "str", ("r3", "r12", 0x3C)))   # the X113 stash
                prog.append((None, "mov_i", ("r12", 0)))
                prog.append((None, "ldr", ("r2", "r12", 0x3C)))   # the reload (r12==0)
                prog.append(("rdloop", "cmp_r", ("r1", "r2")))
            else:
                prog.append((label, k, args))
        elif k == "mov_i" and args == ("r12", 0) and kind == "reload":
            continue                                              # the earlier mov is the mutant's
        elif k == "add_r" and args == ("r12", "r12", "r2") and kind == "endcorrupt":
            prog.append((None, "add_r", ("r3", "r3", "r2")))      # the w68-class corruption
        else:
            prog.append((label, k, args))
    return prog


def mutant_reload_words():
    return assemble(_loop_mutant("reload"))[0]


def mutant_endcorrupt_words():
    return assemble(_loop_mutant("endcorrupt"))[0]


# ===========================================================================
# 4. The canonical image handle
# ===========================================================================
_WORDS, LABELS, LIT_ADDR, TAGS = assemble()
assert TAGS == ["OUT", "SEED1", "TTBR0", "L2", "TTB", "L1E", "RES"], TAGS
WORDS = list(_WORDS)
IMAGE_LEN = 4 * len(WORDS)
IMAGE_BYTES = b"".join(struct.pack("<I", w) for w in WORDS)
IMAGE_SHA256 = hashlib.sha256(IMAGE_BYTES).hexdigest()
ENTRY = A
END_VA = A + IMAGE_LEN


def install(mod) -> None:
    """Install the corrected image in-process on the tool module (no file edit).

    The exclusivity/span/blocks/pool are set by the tool's own use_m4c_image();
    then the words/len/sha are replaced with the corrected ones.  M4CREAD stays
    True so the tool's mode-4 memread_sweep checks apply unchanged (RES_COUNT=88,
    the checksum, OBS_L1/L1_POST/CPSR).  The tool FILE is never edited; the new
    first-class `use_m4c2_image()` is reported for the lead to apply.
    """
    mod.use_m4c_image()
    mod.MR_IMAGE_WORDS = list(WORDS)
    mod.MR_IMAGE_LEN = IMAGE_LEN
    mod.MR_IMAGE_SHA256 = IMAGE_SHA256
    mod.MR_POOL_WORDS = POOL_WORDS
    mod.MR_IMAGE_SPAN = mod.MR_CODE_SPAN
    mod.MR_IMAGE_BLOCKS = mod.MR_CODE_SPAN // 16


def install_broken(mod) -> None:
    """Install the PINNED broken m4c (the negative control), unchanged."""
    mod.use_m4c_image()


# ===========================================================================
# 5. The instruction-level runner (the t289 Machine; explicit image words)
# ===========================================================================
SENTINELS = {4: 0xC0DE0004, 5: 0xC0DE0005, 6: 0xC0DE0006, 7: 0xC0DE0007,
             8: 0xC0DE0008, 9: 0xC0DE0009, 10: 0xC0DE000A, 11: 0xC0DE000B,
             13: 0xD00D0000, 14: 0xE11E0000}


def run_case(words, arg0, arg1, *, page0, l1=None, l2=None, ttbr0=None,
             ttbcr=None, dacr=None, mode=MODE, n=1, counter_seed=CPI.SEED, regs=None):
    """Execute ``words`` (the REAL image words) on the S4 Machine for one request.

    The prestate is the tool's mr_prestate_words (mode/arg0/arg1/check) with the
    counter set for ``n``.  Returns a dict: flat (the 0x1A0-byte block), data
    (the 88 data words), writes, l1, l1_writes, steps, abort, regs_after.
    """
    class _Rec(CPI.Machine):
        def __init__(self, **kw):
            super().__init__(**kw)
            self.writes = []

        def write(self, va, val):
            self.writes.append(va)
            return super().write(va, val)

    kw = {}
    if ttbr0 is not None:
        kw["ttbr0"] = ttbr0
    if ttbcr is not None:
        kw["ttbcr"] = ttbcr
    if dacr is not None:
        kw["dacr"] = dacr
    m = _Rec(page0=dict(page0), l1=dict(l1 or {}),
             l2=dict(l2) if l2 is not None else None, **kw)
    pre = [0] * (MR_OUT_LEN // 4)
    pre[MR_REQ_MAGIC_OFF // 4] = REQ_MAGIC
    pre[MR_REQ_MODE_OFF // 4] = mode & 0xFFFFFFFF
    pre[MR_REQ_ARG0_OFF // 4] = arg0 & 0xFFFFFFFF
    pre[MR_REQ_ARG1_OFF // 4] = arg1 & 0xFFFFFFFF
    pre[MR_REQ_CHECK_OFF // 4] = (CPI.MODE + arg0 + arg1 + SALT) & 0xFFFFFFFF
    pre[MR_COUNTER_OFF // 4] = (counter_seed + (0 if n == 1 else n - 1)) & 0xFFFFFFFF
    for i, w in enumerate(pre):
        m.mem[OUT + 4 * i] = w & 0xFFFFFFFF
    for i, w in enumerate(words):
        m.mem[A + 4 * i] = w & 0xFFFFFFFF
    m.words = list(words)
    m.regs[0] = 0x40E50000
    m.regs[1] = 0x40E62C70
    if regs:
        for r, v in regs.items():
            m.regs[r] = v
    for r, v in SENTINELS.items():
        m.regs[r] = v
    out = {"abort": None, "steps": 0, "writes": m.writes, "l1_writes": 0,
           "l1": m.l1, "flat": None, "data": None, "tail": None}
    try:
        r = m.run(m.words, {}, {})
        out["steps"] = r["steps"]
        out["tail"] = r["tail"]
    except CPI.Abort as exc:
        out["abort"] = str(exc)
    out["l1_writes"] = m.l1_writes
    out["flat"] = [m.mem.get(OUT + 4 * i, 0) for i in range(MR_OUT_LEN // 4)]
    out["data"] = out["flat"][MR_DATA_OFF // 4: MR_DATA_OFF // 4 + LEN // 4]
    out["regs_after"] = list(m.regs)
    out["events"] = list(m.events)
    out["sentinel_ok"] = all(m.regs[r] == v for r, v in SENTINELS.items())
    return out


def field(res, off):
    return res["flat"][off // 4]


# ===========================================================================
# 6. The canary method (the vehicle-adequacy harness)
# ===========================================================================
def page_distinct(size=0x10000):
    """Every PA word distinct and nonzero: 0xB0B00000 | pa."""
    return {pa: (0xB0B00000 | pa) & 0xFFFFFFFF for pa in range(0, size, 4)}


def canary_case(words, arg0, arg1, *, markers=True, page0=None, pa3c=0, **kw):
    """Plant first/middle/last canaries in [arg0,arg0+arg1) and check the copy.

    Returns (ok, detail): ok iff every requested word was copied IN ORDER, the
    three marker canaries are at their exact slots, RES_COUNT == arg1/4, and
    RES_SUM is the sum of the copied words.
    """
    page = dict(page0 if page0 is not None else page_distinct())
    page[0x3C] = pa3c & 0xFFFFFFFF                 # the measured runtime PA 0x3C (default 0)
    want = [page[arg0 + 4 * i] for i in range(arg1 // 4)]
    mk = {}
    if markers:
        mk = {0: 0xC0DE0001, (arg1 // 4) // 2: 0xC0DE0002, arg1 // 4 - 1: 0xC0DE0003}
        for i, v in mk.items():
            page[arg0 + 4 * i] = v
            want[i] = v
        # a decoy just past the end (must NOT be copied)
        page[arg0 + arg1] = 0xDEAD0000
    r = run_case(words, arg0, arg1, page0=page, **kw)
    data = r["data"]
    dest = r["writes"]
    in_win = [va for va in dest if OUT + 0x40 <= va < OUT + 0x40 + arg1]
    past = [va for va in dest if OUT + 0x40 + arg1 <= va <= CPI.OUT + MR_OUT_LEN]
    dest_ok = (len(in_win) == arg1 // 4 and len(set(in_win)) == arg1 // 4
               and in_win == [OUT + 0x40 + 4 * i for i in range(arg1 // 4)]
               and not past)
    count = field(r, MR_RES_COUNT_OFF)
    summ = field(r, MR_RES_SUM_OFF)
    exact = (r["abort"] is None and data == want)
    marks = all(data[i] == v for i, v in mk.items())
    count_ok = count == arg1 // 4
    sum_ok = summ == (sum(want) & 0xFFFFFFFF)
    state_ok = field(r, MR_RES_STATE_OFF) == RC_DONE
    no_over = (not markers) or all(data[i] != 0xDEAD0000 for i in range(len(data)))
    detail = {"abort": r["abort"], "copied": sum(1 for a, b in zip(data, want) if a == b),
              "count": count, "sum": summ, "want_sum": sum(want) & 0xFFFFFFFF,
              "state": field(r, MR_RES_STATE_OFF), "exact": exact,
              "markers": marks, "count_ok": count_ok, "sum_ok": sum_ok,
              "state_ok": state_ok, "no_overread": no_over, "steps": r["steps"],
              "dest_writes": len(in_win), "past_writes": len(past), "dest_ok": dest_ok,
              "l1_writes": r["l1_writes"], "l1_final": r["l1"].get(0, 0),
              "l1_post": field(r, 0x3C), "sentinel_ok": r["sentinel_ok"],
              "data": data, "want": want}
    ok = (exact and marks and count_ok and sum_ok and state_ok and no_over and dest_ok
          and r["l1_writes"] == 2 and r["l1"].get(0, 0) == 0
          and field(r, 0x3C) == 0 and r["sentinel_ok"])
    return ok, detail


# ===========================================================================
# 7. Decode checks (capstone + the t289 independent decoder)
# ===========================================================================
def capstone_words(words):
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    out = []
    for i, w in enumerate(words):
        ins = list(md.disasm(struct.pack("<I", w), A + 4 * i))
        out.append((ins[0].mnemonic + " " + ins[0].op_str) if ins else "???")
    return out


def decode_check(words=WORDS):
    """Every instruction word decodes; branch/literal targets recompute.

    Compares the expected kind (from PROGRAM) with the t289 decoder, and
    re-derives every branch and PC-relative literal mechanically.
    """
    fails = []
    addr = A
    for (label, kind, args), w in zip(PROGRAM, words):
        if kind == "word":
            addr += 4
            continue
        try:
            mnem, _ops, _n = CPI.decode_one(addr, w)
        except CPI.DecodeError as exc:
            fails.append(f"{addr:#x}: undecodable: {exc}")
            addr += 4
            continue
        want = {"ldr_lit": "ldr", "ldr": "ldr", "str": "str", "ldr_p": "ldr",
                "str_p": "str", "add_i": "add", "add_r": "add", "subs_i": "sub",
                "mov_i": "mov", "movne_i": "mov", "mov_r": "mov", "cmp_i": "cmp",
                "cmp_r": "cmp", "movw": "movw", "mrc": "mrc", "tlbi": "mcr",
                "dccmvau": "mcr", "mrs": "mrs", "msr_c": "msr", "ldr_pc": "ldr",
                "raw": None, "b": "b"}.get(kind)
        if want and mnem != want:
            fails.append(f"{addr:#x}: {kind} decoded as {mnem}")
        if kind == "ldr_lit":
            rd, tag = args
            off = w & 0xFFF
            if addr + 8 + off != LIT_ADDR[tag]:
                fails.append(f"{addr:#x}: literal -> {addr + 8 + off:#x} "
                             f"!= {LIT_ADDR[tag]:#x}")
            if CPI.reg(rd) != ((w >> 12) & 0xF):
                fails.append(f"{addr:#x}: literal Rd")
        if kind == "b":
            cond, target = args
            off = w & 0xFFFFFF
            if off & 0x800000:
                off -= 0x1000000
            tgt = addr + 8 + 4 * off
            if tgt != LABELS[target]:
                fails.append(f"{addr:#x}: branch -> {tgt:#x} != {LABELS[target]:#x}")
            if (w >> 28) & 0xF != CPI.COND[cond]:
                fails.append(f"{addr:#x}: branch cond")
        addr += 4
    # the tail contract
    if words.count(TAIL) != 1:
        fails.append("the tail literal is not unique")
    else:
        idx = words.index(TAIL)
        if words[idx - 2:idx + 2] != [0xE59FF000, 0xE320F000, TAIL, OUT]:
            fails.append("the ldr pc + nop + TAIL + OUT contract does not hold")
    return fails


# ===========================================================================
# 8. The clang cross-encoder
# ===========================================================================
def asm_text(kind, args):
    if kind in ("str", "ldr"):
        rd, rn, off = args
        return f"{kind} {rd}, [{rn}, #{off:#x}]"
    if kind in ("ldr_p", "str_p"):
        rd, rn, off = args
        mn = "ldr" if kind == "ldr_p" else "str"
        return f"{mn} {rd}, [{rn}], #{off:#x}"
    if kind in ("add_i", "add_r", "subs_i", "mov_i", "movne_i", "mov_r",
                "cmp_i", "cmp_r", "movw"):
        if kind == "add_i":
            rd, rn, imm = args
            return f"add {rd}, {rn}, #{imm:#x}"
        if kind == "add_r":
            rd, rn, rm = args
            return f"add {rd}, {rn}, {rm}"
        if kind == "subs_i":
            rd, rn, imm = args
            return f"subs {rd}, {rn}, #{imm:#x}"
        if kind == "mov_i":
            rd, imm = args
            return f"mov {rd}, #{imm:#x}"
        if kind == "movne_i":
            rd, imm = args
            return f"movne {rd}, #{imm:#x}"
        if kind == "mov_r":
            rd, rm = args
            return f"mov {rd}, {rm}"
        if kind == "cmp_i":
            rn, imm = args
            return f"cmp {rn}, #{imm:#x}"
        if kind == "cmp_r":
            rn, rm = args
            return f"cmp {rn}, {rm}"
        if kind == "movw":
            rd, imm = args
            return f"movw {rd}, #{imm:#x}"
    if kind == "mrc":
        rd, opc1, crn, crm, opc2 = args
        return f"mrc p15, {opc1}, {rd}, c{crm}, c{crn}, {opc2}" if False else \
               f"mrc p15, {opc1}, {rd}, c{crn}, c{crm}, {opc2}"
    if kind == "tlbi":
        return f"mcr p15, 0, {args[0]}, c8, c7, 1"
    if kind == "dccmvau":
        return f"mcr p15, 0, {args[0]}, c7, c11, 1"
    if kind == "mrs":
        return f"mrs {args[0]}, cpsr"
    if kind == "msr_c":
        return f"msr cpsr_c, {args[0]}"
    if kind == "ldr_pc":
        return "ldr pc, [pc, #0]"
    if kind == "raw":
        return {"cpsid_if": "cpsid if", "dsb": "dsb sy", "isb": "isb sy",
                "dmb": "dmb sy", "nop": "nop"}[args[0]]
    raise RuntimeError(kind)


def clang_bytes(program=PROGRAM, words=None, labels=None, lit_addr=None):
    words, labels, lit_addr, tags = assemble(program)
    label_at = {labels[n]: f"L{labels[n]:x}" for n in labels}
    lines = [".syntax unified", ".arm", ".text", ".global _start", "_start:"]
    addr = A
    for (label, kind, args), _w in zip(program, words):
        if label:
            lines.append(f"{label_at[addr]}:")
        if kind == "word":
            lines.append(f"  .word 0x{TAIL:08x}")
        elif kind == "ldr_lit":
            rd, tag = args
            off = lit_addr[tag] - (addr + 8)
            lines.append(f"  ldr {rd}, [pc, #{off:#x}]")
        elif kind == "b":
            cond, target = args
            lines.append(f"  b{cond} {label_at[labels[target]]}")
        else:
            lines.append("  " + asm_text(kind, args))
        addr += 4
    for tag in tags:
        lines.append(f"  .word 0x{POOL[tag]:08x}")
    src = "\n".join(lines) + "\n"
    d = tempfile.mkdtemp(prefix="t326-")
    s, o = os.path.join(d, "p.s"), os.path.join(d, "p.o")
    with open(s, "w") as fh:
        fh.write(src)
    subprocess.run(["clang", "-target", "armv7-none-eabi", "-c", s, "-o", o],
                   check=True, capture_output=True)
    elf = open(o, "rb").read()
    shoff = struct.unpack_from("<I", elf, 0x20)[0]
    shent = struct.unpack_from("<H", elf, 0x2E)[0]
    shnum = struct.unpack_from("<H", elf, 0x30)[0]
    for i in range(shnum):
        sh = struct.unpack_from("<IIIIIIIIII", elf, shoff + i * shent)
        if sh[1] == 1 and sh[5] > 0:
            return elf[sh[4]:sh[4] + sh[5]]
    raise RuntimeError("no .text section")


# ===========================================================================
# 9. Self-check
# ===========================================================================
def selfcheck():
    checks = []

    def ck(ok, name, detail=""):
        checks.append((bool(ok), name, detail))
        print(f"{'ok  ' if ok else 'FAIL'} {name}" + (f"  [{detail}]" if detail else ""))

    ck(len(WORDS) == 105 and IMAGE_LEN == 420,
       "S0 the corrected image is 105 words / 420 B", f"{len(WORDS)}/{IMAGE_LEN}")
    ck(len(WORDS) * 4 <= CPI.MR_CODE_SPAN and A + IMAGE_LEN <= CPI.OBJ1_PLUS_400,
       "S1 fits the 27-block layout-B span and object 1's boundary")
    ck(WORDS[14] == 0xE3A020E0,
       "S2 w14 = mov r2,#0xE0 (the D5 refusal code; arg1 is not read)", f"{WORDS[14]:#010x}")
    arg1_loads = [i for i, w in enumerate(WORDS)
                  if (w & 0x0C000000) == 0x04000000 and ((w >> 20) & 1) == 1
                  and ((w >> 16) & 0xF) == 12 and (w & 0xFFF) == 0x0C]
    tool_pin = _load("sidc_t326_self", "tools/h12/sidc-payload.py")
    tool_pin.use_m4c_image()
    broken_loads = [i for i, w in enumerate(tool_pin.MR4C_IMAGE_WORDS)
                    if (w & 0x0C000000) == 0x04000000 and ((w >> 20) & 1)
                    and ((w >> 16) & 0xF) == 12 and (w & 0xFFF) == 0x0C]
    ck(not arg1_loads and broken_loads == [14],
       "S3 no ldr from [r12,#0xC] in the corrected image (the canonical scan finds "
       "the broken m4c's at w14 -- positive control)",
       f"corrected {arg1_loads}; broken {broken_loads}")
    ck(WORDS.count(0xE59C203C) == 0, "S4 no [r12,#0x3C] reload anywhere")
    # the loop: find the cmp r1,r3 and verify the end/sum separation
    li = next(i for i, (l, k, a) in enumerate(PROGRAM) if l == "rdloop")
    ck(WORDS[li] == 0xE1510003 and WORDS[li + 1] == 0x2A000003,
       "S5 the loop head is cmp r1,r3 ; bhs", f"w{li} {WORDS[li]:#010x}")
    ck(WORDS[li + 4] == 0xE08CC002 and ((WORDS[li + 4] >> 16) & 0xF) == 12,
       "S6 the checksum add targets r12, not the end r3", f"{WORDS[li + 4]:#010x}")
    ck(WORDS[li - 2] == 0xE2813E16, "S7 the end is recomputed in r3 before the loop")
    ck(WORDS[li - 1] == 0xE3A0C000, "S8 the checksum starts after the block pointer is used")
    ck(WORDS[li + 1] == 0x2A000003, "S9 the exit is end-exclusive (bhs)")
    ck(not decode_check(), "S11 every word decodes and every target recomputes",
       "; ".join(decode_check()[:2]))
    try:
        cs = capstone_words(WORDS)
        ck(cs[li].startswith("cmp") and cs[li + 1].startswith("bhs"),
           "S12 capstone agrees on the loop head", f"{cs[li]} / {cs[li + 1]}")
    except ImportError:
        ck(False, "S12 capstone missing (a dependency, fail closed)")
    repo_sha = IMAGE_SHA256
    try:
        cl = clang_bytes()
        ck(cl == IMAGE_BYTES, "S13 clang produces the identical bytes",
           f"clang {hashlib.sha256(cl).hexdigest()[:16]}.. vs repo {repo_sha[:16]}..")
        ck(hashlib.sha256(cl).hexdigest() == repo_sha, "S14 the dual-encoder hashes agree")
    except (subprocess.CalledProcessError, FileNotFoundError, RuntimeError) as exc:
        ck(False, "S13 clang cross-encode", str(exc)[:200])
    # the canary on the corrected image
    ok, d = canary_case(WORDS, 0x160, LEN)
    ck(ok, "S15 canary [0x160,0x2C0): 88/88 in order, sum, markers, restore",
       f"copied {d['copied']}/88 sum {d['sum']:#010x}")
    ok2, d2 = canary_case(WORDS, 0x4EA0, LEN)
    ck(ok2, "S16 canary [0x4EA0,0x5000) (the final shifted round)",
       f"copied {d2['copied']}/88")
    ok3, d3 = canary_case(WORDS, 0x0, LEN, markers=False)
    ck(ok3, "S17 canary [0,0x160) (the vector window)", f"copied {d3['copied']}/88")
    # the mutants must fail
    for nm, mw in (("reload (w62/w63)", mutant_reload_words()),
                   ("end-corrupt (w68)", mutant_endcorrupt_words())):
        mok, md = canary_case(mw, 0x160, LEN)
        ck(not mok, f"S18 mutant {nm} FAILS the canary",
           f"copied {md['copied']}/88 dest_writes {md['dest_writes']} "
           f"past {md['past_writes']} abort {md['abort']}")
    # the pinned broken image must fail
    tool = tool_pin
    bok, bd = canary_case(tool.MR4C_IMAGE_WORDS, 0x160, LEN)
    ck(not bok, "S19 the pinned broken m4c FAILS the canary (negative control)",
       f"copied {bd['copied']}/88")
    ck(hashlib.sha256(b"".join(struct.pack("<I", w)
                               for w in tool.MR4C_IMAGE_WORDS)).hexdigest()
       == tool.MR4C_IMAGE_SHA256, "S20 the broken m4c is unchanged (76a9fef7..)")
    nf = sum(1 for okk, _n, _d in checks if not okk)
    print(f"\nSELFCHECK: {len(checks) - nf}/{len(checks)} checks passed")
    print(f"image words: {len(WORDS)}; bytes: {IMAGE_LEN}; sha256: {IMAGE_SHA256}")
    for i in range(0, len(WORDS), 4):
        print("  " + " ".join(f"0x{w:08X}" for w in WORDS[i:i + 4]))
    return 0 if nf == 0 else 1


if __name__ == "__main__":
    try:
        sys.exit(selfcheck())
    except (FileNotFoundError, OSError) as exc:
        print(f"input error: {exc}")
        sys.exit(2)
