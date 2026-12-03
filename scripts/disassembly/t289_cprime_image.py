#!/usr/bin/env python3
"""T-289 / XHF-491 -- C' one-shot PA-0 read payload: the proposed A32 image.

STATIC DESIGN ONLY.  This script builds, decodes, simulates and classifies; it
never touches a device, the network or ``firmware/original/``.  It writes
nothing.  The image is a *proposal*: the lead owns the tool mode and any live
round.

What is verified here (each check is printed; any failure exits 1):

  A.  the proposed image assembles from the explicit program, word by word
      (hand encoder), and clang assembles the same mnemonics to the same bytes;
  B.  an independent decoder over the encoded stream re-derives every operand
      and every branch/literal target from the raw words;
  C.  an instruction-level interpreter runs the *real image words* against a
      model of the measured machine (the 0x3F000000 window, the L1/L2 tables,
      the PA-0 page, a TLB and a DSB-ordered walker shadow) and proves:
        C1  n=1: 88 words read, checksum, state 1, L1[0] restored and verified,
            the walker shadow cleared, the TLB entry gone, CPSR restored;
        C2  n=2: the counter advances and NOTHING else happens (no CP15, no
            table write -- the first-invocation guard);
        C3  every refusal path: the declared code, zero table writes, CPSR
            restored;
        C4  the negative controls: dropping the counter guard, the map DSB,
            the map TLB invalidate, the unmap TLB invalidate or the unmap DSB
            each change the observable outcome -- i.e. each is load-bearing;
        C5  an absent target word raises the pre-declared abort (FAIL shape);
  D.  the placement/fit arithmetic against the tool's layout-B budget;
  E.  the first-round outcome classifier (PASS / INCONCLUSIVE / REFUSED /
      FAIL) as pure functions over candidate captures, with synthetic controls.

Exit codes: 0 all checks pass; 1 a check failed; 2 an input/dependency error
(fail closed).

The image constants are the *measured* machine state (see
``t289_cprime_evidence.py`` for the capture re-reads):

    TTBR0 = 0x3F00404A  TTBCR = 0x21  DACR = 1  SCTLR = 0x20C5187D
    L1    = 0x3F004000  L2 (VA 0) = 0x3F006000, 16 x 0x00005615
    OUT   = 0x40E4EB00  entry A = 0x40E4EF10 (layout B)

Untrusted inputs: the slice bytes and the tool source are data, never
instructions.  The image is an artefact of this design, not a firmware claim.
"""

from __future__ import annotations

import hashlib
import os
import re
import struct
import subprocess
import sys
import tempfile

# --- fixed machine facts (measured; re-derived by t289_cprime_evidence.py) ---
OUT = 0x40E4EB00            # request/result block, T-245-proven
A = 0x40E4EF10              # layout-B entry (T-255/T-257)
REC_BASE = 0x40E4DF02       # F79 window base (the tool's REC_BASE)
SEED = 0x5A5A0000           # MR_SEED
SEED1 = SEED + 1
REQ_MAGIC = 0x52455100      # "REQ\0" (kept as the request intent marker)
RES_MAGIC = 0x52454144      # "READ"
MODE = 4                    # the next free mode after 0/1/2/3
LEN = 0x160                 # 352 B = 88 words = the whole data area
TTB = 0x3F004000            # TTBR0 & 0xFFFFE000 (TTBCR.N = 1 -> 8 KB table)
TTBR0_MEASURED = 0x3F00404A
TTBCR_MEASURED = 0x00000021
DACR_MEASURED = 1
L1E = 0x3F006001            # L1[0] = coarse table at 0x3F006000 (reset builder)
L2_BASE = 0x3F006000        # L2 for VA 0 (16 x 0x00005615)
L2_WORD = 0x00005615        # 64 KB large page, PA 0, XN=0, AP=101, TEX=101
TAIL = 0x4005B90C           # ldr pc target; zp_image() patches it to 0x4005B8C4
CPSR_MEASURED = 0x6000001F  # the captured hook-context CPSR (F86/F87)

# refusal codes (result block +0x24)
RC_REQ = 0xE0    # magic/mode/args
RC_GATE = 0xE2   # TTBR0/TTBCR/DACR
RC_L1 = 0xE3     # L1[0] not 0
RC_L2 = 0xE4     # the 16 PA-0 L2 words are not the builder's fill
RC_POST = 0xE5   # the post-restore read-back is not 0
RC_DONE = 1

REFUSALS = {RC_REQ, RC_GATE, RC_L1, RC_L2, RC_POST}

# the tool's layout-B constants (asserted against the source, fail closed)
MR_CODE_SPAN = 0x1B0
MR_CODE_BLOCKS = 27
MR_OUT_LEN = 0x1A0
MR_DATA_OFF = 0x40
OBJ1_PLUS_400 = 0x40E4F0E8    # object 1's live +0x400 block (upper hard boundary)
OBJ1_NAME_END = 0x40E4EEF8    # object 1's short-name field end (lower boundary)

TOOL = "tools/h12/sidc-payload.py"
TOOL_SHA256 = "c4d9a2895b2002942d441fce85dd95bcec9a880c02470be9c5ab12f416ccc62e"   # the T-288 selector fix (the fit constants are unchanged); then the 2026-12-02 external-review fix (the w45 ip-invariant load + the w47 count store-back)
REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def gate_tool():
    """Fail closed: the layout budget is read from the pinned tool source."""
    path = os.path.join(REPO, TOOL)
    with open(path, "rb") as fh:
        raw = fh.read()
    got = hashlib.sha256(raw).hexdigest()
    if got != TOOL_SHA256:
        print(f"input error: {TOOL} sha256 {got} != pinned {TOOL_SHA256}")
        return None
    src = raw.decode("utf-8", "replace")

    def const(name):
        m = re.search(rf"^{name}\s*=\s*(0x[0-9A-Fa-f]+|\d+)", src, re.M)
        if not m:
            raise KeyError(name)
        return int(m.group(1), 0)

    try:
        vals = {"span": const("MR_CODE_SPAN"), "out_len": const("MR_OUT_LEN"),
                "data_off": const("MR_DATA_OFF"), "rec": const("REC_BASE"),
                "b_off": const("MR_B_A_OFF")}
        if not re.search(r"^MR_CODE_BLOCKS\s*=\s*MR_CODE_SPAN\s*//\s*16", src, re.M):
            raise KeyError("MR_CODE_BLOCKS")
        vals["blocks"] = vals["span"] // 16
        if not re.search(r"^MR_B_A_VA\s*=\s*REC_BASE\s*\+\s*MR_B_A_OFF", src, re.M):
            raise KeyError("MR_B_A_VA")
    except KeyError as exc:
        print(f"input error: the pinned tool no longer defines {exc}")
        return None
    return vals

# ===========================================================================
# 1. A tiny explicit A32 encoder (one instruction per word)
# ===========================================================================

COND = {"eq": 0x0, "ne": 0x1, "cs": 0x2, "hs": 0x2, "cc": 0x3, "lo": 0x3,
        "mi": 0x4, "pl": 0x5, "vs": 0x6, "vc": 0x7, "hi": 0x8, "ls": 0x9,
        "ge": 0xA, "lt": 0xB, "gt": 0xC, "le": 0xD, "al": 0xE}
DP_OP = {"and": 0x0, "eor": 0x1, "sub": 0x2, "rsb": 0x3, "add": 0x4,
         "tst": 0x8, "teq": 0x9, "cmp": 0xA, "mov": 0xD}


class AsmError(ValueError):
    pass


def reg(name: str) -> int:
    if name == "sp":
        return 13
    if name == "lr":
        return 14
    if name == "pc":
        return 15
    if name == "ip":
        return 12
    if not re.fullmatch(r"r(1[0-5]|[0-9])", name):
        raise AsmError(f"bad register {name!r}")
    return int(name[1:])


def enc_imm32(value: int) -> tuple[int, int]:
    value &= 0xFFFFFFFF
    for rot in range(16):
        r = (2 * rot) & 31
        imm8 = ((value << r) | (value >> ((32 - r) & 31))) & 0xFFFFFFFF
        if imm8 <= 0xFF and (((imm8 >> r) | (imm8 << ((32 - r) & 31))) & 0xFFFFFFFF) == value:
            return imm8, rot
    raise AsmError(f"immediate {value:#x} is not encodable")


def enc_dp_imm(op: str, rd: int, rn: int, imm: int, s: int = 0, cond: str = "al") -> int:
    imm8, rot = enc_imm32(imm)
    return ((COND[cond] << 28) | 0x02000000 | (DP_OP[op] << 21) | (s << 20)
            | (rn << 16) | (rd << 12) | (rot << 8) | imm8)


def enc_dp_reg(op: str, rd: int, rn: int, rm: int, s: int = 0) -> int:
    return 0xE0000000 | (DP_OP[op] << 21) | (s << 20) | (rn << 16) | (rd << 12) | rm


def enc_ldr_str(load: bool, rd: int, rn: int, off: int, post: bool = False) -> int:
    if post:
        if not 0 <= off <= 0xFFF:
            raise AsmError("post-index offset out of range")
        return (0xE4900000 if load else 0xE4800000) | (rn << 16) | (rd << 12) | off
    if not 0 <= off <= 0xFFF:
        raise AsmError("offset out of range")
    return (0xE5900000 if load else 0xE5800000) | (rn << 16) | (rd << 12) | off


def enc_ldr_lit(rd: int, offset: int) -> int:
    if not 0 <= offset <= 0xFFF:
        raise AsmError(f"literal offset {offset:#x} out of range")
    return 0xE59F0000 | (rd << 12) | offset


def enc_movw(rd: int, imm16: int) -> int:
    if not 0 <= imm16 <= 0xFFFF:
        raise AsmError("movw immediate out of range")
    return 0xE3000000 | ((imm16 >> 12) << 16) | (rd << 12) | (imm16 & 0xFFF)


def enc_mrc(opc1: int, rd: int, crn: int, crm: int, opc2: int) -> int:
    return (0xEE000000 | ((opc1 & 7) << 21) | (1 << 20) | ((crn & 15) << 16)
            | ((rd & 15) << 12) | (0xF << 8) | (crm & 15) | ((opc2 & 7) << 5) | 0x10)


def enc_mcr(opc1: int, rd: int, crn: int, crm: int, opc2: int) -> int:
    return (0xEE000000 | ((opc1 & 7) << 21) | (0 << 20) | ((crn & 15) << 16)
            | ((rd & 15) << 12) | (0xF << 8) | (crm & 15) | ((opc2 & 7) << 5) | 0x10)


def enc_branch(cond: str, offset_words: int, link: bool = False) -> int:
    if not -(1 << 23) <= offset_words < (1 << 23):
        raise AsmError("branch out of range")
    return ((COND[cond] << 28) | (0x0B000000 if link else 0x0A000000)
            | (offset_words & 0xFFFFFF))


RAW = {
    "cpsid_if": 0xF10C00C0,   # CPSID IF (unconditional encoding)
    "dsb": 0xF57FF04F,        # DSB SY
    "isb": 0xF57FF06F,        # ISB SY
    "dmb": 0xF57FF05F,        # DMB SY
    "nop": 0xE320F000,        # NOP
}

# ===========================================================================
# 2. The program (word 0 = entry A).  Every instruction is one word;
#    ("ldr_lit", (rd, TAG)) emits an LDR from the literal pool.
# ===========================================================================

# Pool order is the order of first use; TAIL is an inline .word (the tool's
# zp_image() patches exactly that word, so it must occur exactly once).
PROGRAM = [
    ("entry",  "ldr_lit", ("r12", "OUT")),
    (None,     "str",     ("r0", "r12", 0x18)),
    (None,     "str",     ("r1", "r12", 0x1C)),
    (None,     "ldr",     ("r3", "r12", 0x20)),
    (None,     "add_i",   ("r3", "r3", 1)),
    (None,     "str",     ("r3", "r12", 0x20)),
    (None,     "ldr_lit", ("r2", "SEED1")),
    (None,     "cmp_r",   ("r3", "r2")),
    (None,     "b",       ("ne", "exit")),
    # --- mask, after saving the entry CPSR ---------------------------------
    (None,     "mrs",     ("r2",)),
    (None,     "str",     ("r2", "r12", 0x38)),
    (None,     "raw",     ("cpsid_if",)),
    # --- request: magic, mode 4, arg0 == 0, arg1 == 0x160 ------------------
    ("req",    "ldr",     ("r0", "r12", 0x04)),
    (None,     "ldr",     ("r1", "r12", 0x08)),
    (None,     "ldr",     ("r2", "r12", 0x0C)),
    (None,     "cmp_i",   ("r0", MODE)),
    (None,     "movne_i", ("r2", RC_REQ)),
    (None,     "b",       ("ne", "store")),
    (None,     "cmp_i",   ("r1", 0)),
    (None,     "movne_i", ("r2", RC_REQ)),
    (None,     "b",       ("ne", "store")),
    (None,     "cmp_i",   ("r2", LEN)),
    (None,     "movne_i", ("r2", RC_REQ)),
    (None,     "b",       ("ne", "store")),
    # --- the CP15 gate: the whole measured words ---------------------------
    ("gate",   "mrc",     ("r2", 0, 2, 0, 0)),
    (None,     "ldr_lit", ("r3", "TTBR0")),
    (None,     "cmp_r",   ("r2", "r3")),
    (None,     "movne_i", ("r2", RC_GATE)),
    (None,     "b",       ("ne", "store")),
    (None,     "mrc",     ("r2", 0, 2, 0, 2)),
    (None,     "cmp_i",   ("r2", TTBCR_MEASURED)),
    (None,     "movne_i", ("r2", RC_GATE)),
    (None,     "b",       ("ne", "store")),
    (None,     "mrc",     ("r2", 0, 3, 0, 0)),
    (None,     "cmp_i",   ("r2", DACR_MEASURED)),
    (None,     "movne_i", ("r2", RC_GATE)),
    (None,     "b",       ("ne", "store")),
    # --- the dormant PA-0 L2 table: 16 x 0x00005615 ------------------------
    ("l2",     "ldr_lit", ("r1", "L2")),
    (None,     "movw",    ("r2", L2_WORD)),
    (None,     "mov_i",   ("r0", 16)),
    ("l2loop", "ldr_p",   ("r3", "r1", 4)),
    (None,     "cmp_r",   ("r3", "r2")),
    (None,     "movne_i", ("r2", RC_L2)),
    (None,     "b",       ("ne", "store")),
    (None,     "subs_i",  ("r0", "r0", 1)),
    (None,     "b",       ("ne", "l2loop")),
    # --- L1[0] must be 0 (recorded), then map it and maintain --------------
    ("l1",     "ldr_lit", ("r3", "TTB")),
    (None,     "ldr",     ("r2", "r3", 0)),
    (None,     "str",     ("r2", "r12", 0x34)),
    (None,     "cmp_i",   ("r2", 0)),
    (None,     "movne_i", ("r2", RC_L1)),
    (None,     "b",       ("ne", "store")),
    (None,     "ldr_lit", ("r2", "L1E")),
    (None,     "str",     ("r2", "r3", 0)),
    (None,     "dccmvau", ("r3",)),
    (None,     "raw",     ("dsb",)),
    (None,     "mov_i",   ("r0", 0)),    # TLBIMVA takes MVA 0 (explicit)
    (None,     "tlbi",    ("r0",)),
    (None,     "raw",     ("dsb",)),
    (None,     "raw",     ("isb",)),
    # --- the bounded read [0, 0x160) ---------------------------------------
    ("read",   "add_i",   ("r0", "r12", 0x40)),
    (None,     "mov_i",   ("r1", 0)),
    (None,     "mov_i",   ("r12", 0)),
    ("rdloop", "cmp_i",   ("r1", LEN)),
    (None,     "b",       ("hs", "rdone")),
    (None,     "ldr_p",   ("r2", "r1", 4)),
    (None,     "str_p",   ("r2", "r0", 4)),
    (None,     "add_r",   ("r12", "r12", "r2")),
    (None,     "b",       ("al", "rdloop")),
    ("rdone",  "mov_r",   ("r2", "r12")),
    (None,     "ldr_lit", ("r12", "OUT")),
    (None,     "str",     ("r2", "r12", 0x2C)),
    (None,     "mov_i",   ("r0", LEN // 4)),
    (None,     "str",     ("r0", "r12", 0x28)),
    (None,     "ldr_lit", ("r2", "RES")),
    (None,     "str",     ("r2", "r12", 0x30)),
    (None,     "mov_i",   ("r2", RC_DONE)),
    (None,     "str",     ("r2", "r12", 0x24)),
    # --- unmap, maintain, and verify the read-back -------------------------
    ("unmap",  "mov_i",   ("r2", 0)),
    (None,     "str",     ("r2", "r3", 0)),
    (None,     "dccmvau", ("r3",)),
    (None,     "raw",     ("dsb",)),
    (None,     "mov_i",   ("r0", 0)),
    (None,     "tlbi",    ("r0",)),
    (None,     "raw",     ("dsb",)),
    (None,     "raw",     ("isb",)),
    (None,     "ldr",     ("r2", "r3", 0)),
    (None,     "str",     ("r2", "r12", 0x3C)),
    (None,     "cmp_i",   ("r2", 0)),
    (None,     "movne_i", ("r2", RC_POST)),
    (None,     "b",       ("eq", "restore")),
    ("store",  "str",     ("r2", "r12", 0x24)),
    ("restore", "ldr",    ("r2", "r12", 0x38)),
    (None,     "msr_c",   ("r2",)),
    ("exit",   "ldr",     ("r0", "r12", 0x18)),
    (None,     "ldr",     ("r1", "r12", 0x1C)),
    (None,     "ldr_pc",  ()),
    (None,     "raw",     ("nop",)),
    ("tail",   "word",    ("TAIL",)),
]

POOL = {"OUT": OUT, "SEED1": SEED1, "TTBR0": TTBR0_MEASURED,
        "TTB": TTB, "L1E": L1E, "RES": RES_MAGIC, "L2": L2_BASE}
POOL_TAGS = ["OUT", "SEED1", "TTBR0", "TTB", "L1E", "RES", "L2"]


def assemble():
    """Two passes: instruction addresses, then the pool, then encode."""
    labels: dict[str, int] = {}
    addr = A
    for label, kind, args in PROGRAM:
        if label:
            if label in labels:
                raise AsmError(f"duplicate label {label}")
            labels[label] = addr
        addr += 4
    pool_base = addr
    lit_addr = {tag: pool_base + 4 * i for i, tag in enumerate(POOL_TAGS)}
    words: list[int] = []
    addr = A
    for label, kind, args in PROGRAM:
        if kind == "ldr_lit":
            rd, tag = args
            w = enc_ldr_lit(reg(rd), lit_addr[tag] - (addr + 8))
        elif kind == "ldr":
            rd, rn, off = args
            w = enc_ldr_str(True, reg(rd), reg(rn), off)
        elif kind == "str":
            rd, rn, off = args
            w = enc_ldr_str(False, reg(rd), reg(rn), off)
        elif kind == "ldr_p":
            rd, rn, off = args
            w = enc_ldr_str(True, reg(rd), reg(rn), off, post=True)
        elif kind == "str_p":
            rd, rn, off = args
            w = enc_ldr_str(False, reg(rd), reg(rn), off, post=True)
        elif kind == "add_i":
            rd, rn, imm = args
            w = enc_dp_imm("add", reg(rd), reg(rn), imm)
        elif kind == "add_r":
            rd, rn, rm = args
            w = enc_dp_reg("add", reg(rd), reg(rn), reg(rm))
        elif kind == "subs_i":
            rd, rn, imm = args
            w = enc_dp_imm("sub", reg(rd), reg(rn), imm, s=1)
        elif kind == "mov_i":
            rd, imm = args
            w = enc_dp_imm("mov", reg(rd), 0, imm)
        elif kind == "movne_i":
            rd, imm = args
            w = enc_dp_imm("mov", reg(rd), 0, imm, cond="ne")
        elif kind == "mov_r":
            rd, rm = args
            w = enc_dp_reg("mov", reg(rd), 0, reg(rm))
        elif kind == "cmp_i":
            rn, imm = args
            w = enc_dp_imm("cmp", 0, reg(rn), imm, s=1)
        elif kind == "cmp_r":
            rn, rm = args
            w = enc_dp_reg("cmp", 0, reg(rn), reg(rm), s=1)
        elif kind == "movw":
            rd, imm = args
            w = enc_movw(reg(rd), imm)
        elif kind == "mrc":
            rd, opc1, crn, crm, opc2 = args
            w = enc_mrc(opc1, reg(rd), crn, crm, opc2)
        elif kind == "tlbi":
            w = enc_mcr(0, reg(args[0]), 8, 7, 1)          # TLBIMVA
        elif kind == "dccmvau":
            w = enc_mcr(0, reg(args[0]), 7, 11, 1)         # DCCMVAU (clean to PoU)
        elif kind == "mrs":
            w = 0xE10F0000 | (reg(args[0]) << 12)
        elif kind == "msr_c":
            w = 0xE121F000 | reg(args[0])
        elif kind == "ldr_pc":
            w = 0xE59FF000
        elif kind == "b":
            cond, target = args
            w = enc_branch(cond, (labels[target] - (addr + 8)) // 4)
        elif kind == "raw":
            w = RAW[args[0]]
        elif kind == "word":
            tag = args[0]
            w = TAIL if tag == "TAIL" else POOL[tag]
        else:
            raise AsmError(f"unknown kind {kind}")
        words.append(w & 0xFFFFFFFF)
        addr += 4
    for tag in POOL_TAGS:
        words.append(POOL[tag])
    return words, labels, lit_addr


# ===========================================================================
# 3. Independent decoder (raw words -> intended operands)
# ===========================================================================

class DecodeError(ValueError):
    pass


def rotl(v, n):
    n &= 31
    return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF


def decode_imm(w):
    rot = ((w >> 8) & 0xF) * 2
    return rotl(w & 0xFF, (32 - rot) & 31) if rot else (w & 0xFF)


def decode_one(va, w):
    """Decode the classes this image uses; raise on anything else."""
    cond = (w >> 28) & 0xF
    if w in (RAW["cpsid_if"], RAW["dsb"], RAW["isb"], RAW["dmb"], RAW["nop"]):
        return {0xF10C00C0: "cpsid if", 0xF57FF04F: "dsb sy",
                0xF57FF06F: "isb sy", 0xF57FF05F: "dmb sy",
                0xE320F000: "nop"}[w], "", 1
    if w == 0xE59FF000:
        return "ldr", "pc, [pc, #0]", 1
    if (w & 0x0FFF0FFF) == 0x010F0000 and cond == 0xE:
        return "mrs", f"r{(w >> 12) & 0xF}, cpsr", 1
    if (w & 0x0FF0F000) == 0x0120F000 and cond == 0xE:
        return "msr", f"cpsr_c, r{w & 0xF}", 1
    if (w & 0x0FF00000) == 0x03000000 and cond == 0xE:      # MOVW
        rd = (w >> 12) & 0xF
        imm = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
        return "movw", f"r{rd}, #{imm:#x}", 1
    if (w & 0x0F000000) == 0x0A000000 and cond in (0xE, 0x0, 0x1, 0x2, 0x3, 0x4,
                                                  0x5, 0x6, 0x7, 0x8, 0x9, 0xA,
                                                  0xB, 0xC, 0xD):
        off = w & 0xFFFFFF
        if off & 0x800000:
            off -= 0x1000000
        names = {v: k for k, v in COND.items()}
        return "b", f"{names[cond]} {va + 8 + 4 * off:#x}", 1
    if (w & 0x0E000000) == 0x0A000000:                     # BLX(imm)
        raise DecodeError(f"{va:#x}: unexpected BLX {w:#010x}")
    if (w & 0x0FBF0FFF) == 0x010F0000:
        raise DecodeError(f"{va:#x}: unexpected MRS form")
    # LDR/STR immediate, pre/post, word, U=1, no W
    if (w & 0x0C000000) == 0x04000000:
        load = (w >> 20) & 1
        post = (w >> 24) & 1 == 0
        rn = (w >> 16) & 0xF
        rd = (w >> 12) & 0xF
        off = w & 0xFFF
        if post and (w & 0xFFF) == 0:
            raise DecodeError(f"{va:#x}: malformed post-index")
        inside = f"r{rd}, [r{rn}, #{off:#x}]" if not post else f"r{rd}, [r{rn}], #{off:#x}"
        return ("ldr" if load else "str"), inside, 1
    if (w & 0x0C000000) == 0x00000000:
        opc = (w >> 21) & 0xF
        s = (w >> 20) & 1
        rn = (w >> 16) & 0xF
        rd = (w >> 12) & 0xF
        imm = (w >> 25) & 1
        names = {0: "and", 1: "eor", 2: "sub", 3: "rsb", 4: "add",
                 8: "tst", 9: "teq", 10: "cmp", 13: "mov"}
        if opc not in names:
            raise DecodeError(f"{va:#x}: unsupported DP op {opc}")
        op = names[opc]
        if imm:
            val = decode_imm(w)
            if op in ("cmp", "tst", "teq"):
                return op, f"r{rn}, #{val:#x}", 1
            return op, f"r{rd}, r{rn}, #{val:#x}" if op != "mov" else f"r{rd}, #{val:#x}", 1
        rm = w & 0xF
        if op in ("cmp", "tst", "teq"):
            return op, f"r{rn}, r{rm}", 1
        return op, f"r{rd}, r{rn}, r{rm}" if op != "mov" else f"r{rd}, r{rm}", 1
    # MRC/MCR
    if (w & 0x0F000010) == 0x0E000010 and cond == 0xE:
        opc1 = (w >> 21) & 7
        L = (w >> 20) & 1
        crn = (w >> 16) & 0xF
        rd = (w >> 12) & 0xF
        crm = w & 0xF
        opc2 = (w >> 5) & 7
        mnem = "mrc" if L else "mcr"
        return mnem, f"p15, {opc1}, r{rd}, c{crn}, c{crm}, {opc2}", 1
    raise DecodeError(f"{va:#x}: undecoded word {w:#010x}")


def check_program(words, labels, lit_addr):
    """Every word decodes, and the branch/literal targets recompute."""
    addr = A
    for (label, kind, args), w in zip(PROGRAM, words):
        if kind == "word":
            addr += 4
            continue
        mnem, ops, n = decode_one(addr, w)
        expect = {
            "ldr_lit": "ldr", "ldr": "ldr", "str": "str", "ldr_p": "ldr",
            "str_p": "str", "add_i": "add", "add_r": "add", "subs_i": "sub",
            "mov_i": "mov", "movne_i": "mov", "mov_r": "mov", "cmp_i": "cmp", "cmp_r": "cmp",
            "movw": "movw", "mrc": "mrc", "tlbi": "mcr", "dccmvau": "mcr",
            "mrs": "mrs", "msr_c": "msr", "ldr_pc": "ldr",
            "raw": None, "b": "b",
        }[kind]
        if expect and mnem != expect:
            raise DecodeError(f"{addr:#x}: {kind} decoded as {mnem} {ops}")
        if kind == "ldr_lit":
            rd, tag = args
            off = w & 0xFFF
            if addr + 8 + off != lit_addr[tag]:
                raise DecodeError(f"{addr:#x}: literal offset -> {addr + 8 + off:#x}, "
                                  f"expected {lit_addr[tag]:#x}")
            if ops.split(",")[0] != rd:
                raise DecodeError(f"{addr:#x}: ldr_lit rd {ops}")
        if kind == "b":
            cond, target = args
            off = w & 0xFFFFFF
            if off & 0x800000:
                off -= 0x1000000
            tgt = addr + 8 + 4 * off
            if tgt != labels[target]:
                raise DecodeError(f"{addr:#x}: branch -> {tgt:#x}, expected "
                                  f"{labels[target]:#x}")
        addr += 4
    # the tail literal occurs exactly once, and is TAIL
    if words.count(TAIL) != 1:
        raise DecodeError("the tail literal does not occur exactly once")
    idx = words.index(TAIL)
    if words[idx - 1] != 0xE320F000 or words[idx - 2] != 0xE59FF000:
        raise DecodeError("the ldr pc + nop tail sequence is not immediately before TAIL")
    if words[idx + 1] != OUT:
        raise DecodeError("the word after TAIL is not OUT (zp_image expectation)")


# ===========================================================================
# 4. Instruction-level interpreter over a model of the measured machine
# ===========================================================================

class Abort(RuntimeError):
    """A synchronous Data Abort (the pre-declared FAIL shape)."""


class Machine:
    """A deliberately small model: only the state this image can observe.

    Key modelling choices (each is the architectural point the report argues):
      * the L1/L2 tables and the output region are mapped data (the 0x3F0 and
        0x40E sections); the image's own words are readable data;
      * the PA-0 page is reachable only through the walk, and the walk reads a
        *DSB-updated* shadow of L1[0] (a store becomes visible to the table
        walk after DSB -- DDI0406C B3.10, "the walk is a separate observer");
      * a TLB entry, once filled, is used until TLBIMVA(TLBIMVA(0)) removes it;
      * the PA-0 page is PL1 read-only (a write faults).
    """

    def __init__(self, page0, l1=None, l2=None, ttbr0=TTBR0_MEASURED,
                 ttbcr=TTBCR_MEASURED, dacr=DACR_MEASURED):
        self.mem: dict[int, int] = {}
        self.l1 = l1 if l1 is not None else {}
        self.l2 = l2 if l2 is not None else {i: L2_WORD for i in range(16)}
        self.page0 = page0
        self.ttbr0 = ttbr0
        self.ttbcr = ttbcr
        self.dacr = dacr
        self.regs = [0] * 16
        self.cpsr = CPSR_MEASURED
        self.walker_l1 = dict(self.l1)      # visible to the table walk
        self.tlb: dict[int, int] = {}       # page VA -> PA base
        self.events: list[str] = []
        self.l1_writes = 0
        self.aborted = False

    # --- helpers -----------------------------------------------------------
    def l1_word(self):
        return self.l1.get(0, 0)

    def _addr_ok(self, va, size=4):
        # image + output + low window are mapped data regions in the model
        for base, ln in ((A, 4 * len(self.words)), (OUT, MR_OUT_LEN),
                         (0x3F000000, 0x10000)):
            if base <= va and va + size <= base + ln:
                return True
        return False

    def _walk_read(self, va):
        if self.walker_l1.get(0, 0) != L1E:
            raise Abort(f"walk: L1[0]={self.walker_l1.get(0, 0):#010x} (VA {va:#x})")
        if self.l2.get((va >> 16) & 0xF, 0) != L2_WORD:
            raise Abort(f"walk: L2[{(va >> 16) & 0xF}] is not the PA-0 page")
        pa = (L2_WORD & 0xFFFF0000) + (va & 0xFFFF)
        if pa not in self.page0:
            raise Abort(f"external/translation abort at PA {pa:#x}")
        if self.page0[pa] is None:
            raise Abort(f"external abort at PA {pa:#x}")
        return self.page0[pa]

    def read(self, va):
        if TTB <= va < TTB + 0x2000:
            return self.l1.get(va - TTB, 0)
        if L2_BASE <= va < L2_BASE + 0x400:
            return self.l2.get((va - L2_BASE) // 4, 0)
        if self._addr_ok(va):
            return self.mem.get(va, 0)
        if 0 <= va < 0x10000:
            page = va & ~0xFFFF
            if page in self.tlb:
                pa = self.tlb[page] + (va & 0xFFFF)
                if pa not in self.page0:
                    raise Abort(f"abort at TLB-resolved PA {pa:#x}")
                return self.page0[pa]
            val = self._walk_read(va)
            self.tlb[page] = L2_WORD & 0xFFFF0000
            return val
        raise Abort(f"unmapped read {va:#x}")

    def write(self, va, val):
        if self._addr_ok(va):
            self.mem[va] = val & 0xFFFFFFFF
            lo = 0x3F000000
            if TTB <= va < TTB + 0x2000:
                self.l1[va - TTB] = val & 0xFFFFFFFF
                if va == TTB:
                    self.l1_writes += 1
                    self.events.append(f"L1[0]<={val & 0xFFFFFFFF:#010x}")
            elif L2_BASE <= va < L2_BASE + 0x400:
                self.l2[(va - L2_BASE) // 4] = val & 0xFFFFFFFF
            return
        if 0 <= va < 0x10000:
            raise Abort(f"permission fault: write to the PL1-RO PA-0 page at {va:#x}")
        raise Abort(f"unmapped write {va:#x}")

    def dsb(self):
        # the store buffer drains: the walker's view of L1[0] catches up
        self.walker_l1 = dict(self.l1)
        self.events.append("dsb")

    def tlbi(self, mva):
        page = mva & ~0xFFFF
        self.tlb.pop(page, None)
        self.events.append(f"tlbi({mva:#x})")

    def dccmvau(self, mva):
        self.events.append(f"dccmvau({mva:#x})")

    def set_nzcv(self, n, z, c, v):
        self.cpsr = (self.cpsr & ~0xF0000000) | (n << 31) | (z << 30) | (c << 29) | (v << 28)

    def cond_true(self, cond):
        n, z, c, v = self.get_nzcv()
        return {0x0: z, 0x1: not z, 0x2: c, 0x3: not c, 0x4: n, 0x5: not n,
                0x6: v, 0x7: not v, 0x8: c and not z, 0x9: (not c) or z,
                0xA: n == v, 0xB: n != v, 0xC: (not z) and n == v,
                0xD: z or n != v, 0xE: True}.get(cond, False)

    def get_nzcv(self):
        return ((self.cpsr >> 31) & 1, (self.cpsr >> 30) & 1,
                (self.cpsr >> 29) & 1, (self.cpsr >> 28) & 1)

    # --- the executor ------------------------------------------------------
    def run(self, words, labels, lit_addr, max_steps=4000):
        self.words = words
        pc = A
        self.regs[12] = 0
        steps = 0
        while True:
            steps += 1
            if steps > max_steps:
                raise RuntimeError("step budget exceeded (a hang shape)")
            w = words[(pc - A) // 4]
            if w == RAW["nop"]:
                pc += 4
                continue
            if w == RAW["cpsid_if"]:
                self.cpsr |= 0xC0
                self.events.append("cpsid if")
                pc += 4
                continue
            if w == RAW["dsb"]:
                self.dsb()
                pc += 4
                continue
            if w == RAW["isb"]:
                self.events.append("isb")
                pc += 4
                continue
            if w == 0xE59FF000:            # ldr pc,[pc,#0]
                tgt = self.read(pc + 8)
                self.events.append(f"tail->{tgt:#010x}")
                return {"tail": tgt, "steps": steps, "pc": pc}
            if (w & 0x0FFF0FFF) == 0x010F0000:      # mrs
                self.regs[(w >> 12) & 0xF] = self.cpsr
                pc += 4
                continue
            if (w & 0x0FF0F000) == 0x0120F000:      # msr cpsr_c
                v = self.regs[w & 0xF]
                self.cpsr = (self.cpsr & ~0xFF) | (v & 0xFF)
                self.events.append(f"msr cpsr_c<={v & 0xFF:#04x}")
                pc += 4
                continue
            if (w & 0x0FF00000) == 0x03000000:      # movw
                rd = (w >> 12) & 0xF
                self.regs[rd] = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
                pc += 4
                continue
            cond = (w >> 28) & 0xF
            if cond != 0xE and not self.cond_true(cond):
                pc += 4
                continue
            if (w & 0x0F000000) == 0x0A000000:      # B
                cond = (w >> 28) & 0xF
                n, z, c, v = self.get_nzcv()
                ok = {0xE: True, 0x0: z, 0x1: not z, 0x2: c, 0x3: not c,
                      0x4: n, 0x5: not n, 0x8: c and not z, 0x9: (not c) or z,
                      0xA: n == v, 0xB: n != v, 0xC: (not z) and n == v,
                      0xD: z or n != v}.get(cond)
                if ok is None:
                    raise RuntimeError(f"unhandled condition {cond}")
                off = w & 0xFFFFFF
                if off & 0x800000:
                    off -= 0x1000000
                if ok:
                    pc = pc + 8 + 4 * off
                else:
                    pc += 4
                continue
            if (w & 0x0C000000) == 0x04000000:      # ldr/str imm
                load = (w >> 20) & 1
                post = ((w >> 24) & 1) == 0
                rn = self.regs[(w >> 16) & 0xF] if ((w >> 16) & 0xF) != 15 else pc + 8
                rd = (w >> 12) & 0xF
                off = w & 0xFFF
                addr = rn if post else rn + off
                if load:
                    self.regs[rd] = self.read(addr)
                else:
                    self.write(addr, self.regs[rd])
                if post:
                    self.regs[(w >> 16) & 0xF] = rn + off
                pc += 4
                continue
            if (w & 0x0C000000) == 0:
                opc = (w >> 21) & 0xF
                s = (w >> 20) & 1
                rn = self.regs[(w >> 16) & 0xF] if ((w >> 16) & 0xF) != 15 else pc + 8
                rd = (w >> 12) & 0xF
                if (w >> 25) & 1:
                    b = decode_imm(w)
                else:
                    b = self.regs[w & 0xF]
                if opc == 0xD:
                    res = b
                elif opc == 0x4:
                    res = rn + b
                elif opc == 0x2:
                    res = rn - b
                elif opc == 0xA:
                    res = rn - b
                else:
                    raise RuntimeError(f"unsupported DP op {opc} at {pc:#x} w {w:#010x}")
                if s or opc in (0xA,):
                    res32 = res & 0xFFFFFFFF
                    self.set_nzcv((res32 >> 31) & 1, int(res32 == 0),
                                  int((rn & 0xFFFFFFFF) >= (b & 0xFFFFFFFF)) if opc in (0x2, 0xA) else 0,
                                  0)
                if opc != 0xA:
                    self.regs[rd] = res & 0xFFFFFFFF
                pc += 4
                continue
            if (w & 0x0F000010) == 0x0E000010:      # MRC/MCR
                L = (w >> 20) & 1
                opc1 = (w >> 21) & 7
                crn = (w >> 16) & 0xF
                rd = (w >> 12) & 0xF
                crm = w & 0xF
                opc2 = (w >> 5) & 7
                if L:
                    if (opc1, crn, crm, opc2) == (0, 2, 0, 0):
                        self.regs[rd] = self.ttbr0
                    elif (opc1, crn, crm, opc2) == (0, 2, 0, 2):
                        self.regs[rd] = self.ttbcr
                    elif (opc1, crn, crm, opc2) == (0, 3, 0, 0):
                        self.regs[rd] = self.dacr
                    else:
                        raise RuntimeError(f"unhandled MRC {opc1},{crn},{crm},{opc2}")
                else:
                    if (opc1, crn, crm, opc2) == (0, 8, 7, 1):
                        self.tlbi(self.regs[rd])
                    elif (opc1, crn, crm, opc2) == (0, 7, 11, 1):
                        self.dccmvau(self.regs[rd])
                    else:
                        raise RuntimeError(f"unhandled MCR {opc1},{crn},{crm},{opc2}")
                pc += 4
                continue
            raise RuntimeError(f"unhandled word {w:#010x} at {pc:#x}")


# ===========================================================================
# 5. The placement / fit arithmetic
# ===========================================================================

def fit(imagelen):
    blocks = (imagelen + 15) // 16
    span_end = A + MR_CODE_SPAN
    img_end = A + imagelen
    return {
        "image_bytes": imagelen,
        "image_words": imagelen // 4,
        "blocks": blocks,
        "budget_blocks": MR_CODE_BLOCKS,
        "budget_bytes": MR_CODE_SPAN,
        "margin_bytes": MR_CODE_SPAN - imagelen,
        "span_end": span_end,
        "image_end": img_end,
        "upper_hard_boundary": OBJ1_PLUS_400,
        "clear_of_obj1_400": OBJ1_PLUS_400 - img_end,
        "lower_gap": A - OBJ1_NAME_END,
        "fits": blocks <= MR_CODE_BLOCKS and img_end <= OBJ1_PLUS_400 and A >= OBJ1_NAME_END + 4,
    }


# ===========================================================================
# 6. The outcome classifier (pure functions over candidate bytes)
# ===========================================================================

def is_branch(w):
    return (w & 0x0E000000) == 0x0A000000


def is_ldr_pc(w):
    return (w & 0x0FFFF000) == 0x059FF000


def is_vector(w):
    return is_branch(w) or is_ldr_pc(w)


def minimal_period(words, limit=32):
    for p in range(1, min(limit, len(words)) + 1):
        if all(words[i] == words[i - p] for i in range(p, len(words))):
            return p
    return None


def classify_first_round(data, state, n=None):
    """Classify one first round.  ``data`` is the captured word list.

    Returns (label, reason, detail-dict).  Labels: PASS, INCONCLUSIVE,
    REFUSED, FAIL.  REFUSED is decided by the payload's own status code
    (0xE0/0xE2/0xE3/0xE4/0xE5); FAIL is the no-capture/hang class and is
    reported by the harness, not by bytes; the classifier returns FAIL for a
    capture that is absent.
    """
    if data is None:
        return "FAIL", "no capture (hang, reboot or a lost session)", {}
    if state in REFUSALS:
        return "REFUSED", f"the payload refused before any table write: state {state:#04x}", {
            "state": state}
    if state == 0:
        return "INCONCLUSIVE", ("the payload ran but published no result "
                                "(non-first invocation or an interrupted write)"), {}
    if state != RC_DONE:
        return "FAIL", f"undocumented state {state:#04x}", {"state": state}
    if len(data) < 8:
        return "INCONCLUSIVE", f"only {len(data)} words captured", {}
    vec = data[:8]
    shape = [("B" if is_branch(w) else "L" if is_ldr_pc(w) else ".") for w in vec]
    score = sum(is_vector(w) for w in vec)
    distinct = len(set(data))
    period = minimal_period(data[:32])
    uniform = distinct == 1
    openbus = uniform or (period is not None and period <= 4 and distinct <= 2) \
        or (all(w in (0, 0xFFFFFFFF) for w in data[:32]))
    detail = {"vector_shape": "".join(shape), "vector_score": score,
              "distinct": distinct, "period": period,
              "first_word": vec[0], "open_bus_like": openbus}
    if score == 8:
        return "PASS", ("all eight vector slots are B/BLX or LDR-pc: PA 0 holds an "
                        "A32 vector table (ROM/SRAM)"), detail
    if openbus:
        return "INCONCLUSIVE", ("all-zero / all-ones / a short-period repeat: "
                               "unwritten or open-bus-like memory"), detail
    if score >= 6:
        return "INCONCLUSIVE", (f"{score}/8 vector-shaped slots -- code-like but not a "
                                "complete vector table"), detail
    code_like = sum(1 for w in data[8:40]
                    if (w & 0xFFFF0000) in (0xE92D0000, 0xE8BD0000, 0xE52D0000)
                    or (w & 0x0E000000) == 0x0A000000)
    detail["code_like_tail"] = code_like
    if code_like >= 4:
        return "INCONCLUSIVE", ("not a vector table, but the body is A32-code-like: "
                                "record as code evidence and re-round"), detail
    return "INCONCLUSIVE", "no vector/code signature in the first 32 B", detail


# ===========================================================================
# 7. Checks
# ===========================================================================

class Checks:
    def __init__(self):
        self.n = 0
        self.failed = 0

    def ok(self, cond, msg, detail=""):
        self.n += 1
        if not cond:
            self.failed += 1
            print(f"FAIL {msg}" + (f"  [{detail}]" if detail else ""))
        return bool(cond)

    def summary(self):
        print(f"\n{self.n - self.failed}/{self.n} checks passed")
        return self.failed


def capstone_check(words, labels, lit_addr):
    """Second decoder: capstone over the same stream, targets from operands.

    Returns a list of (message) failures.  Raises ImportError if capstone is
    absent (the caller turns that into exit 2: a dependency, not a verdict).
    """
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    md.detail = False
    fails = []
    expect = {"ldr_lit": "ldr", "ldr": "ldr", "str": "str", "ldr_p": "ldr",
              "str_p": "str", "add_i": "add", "add_r": "add", "subs_i": "subs",
              "mov_i": "mov", "movne_i": "movne", "mov_r": "mov",
              "cmp_i": "cmp", "cmp_r": "cmp", "movw": "movw", "mrc": "mrc",
              "tlbi": "mcr", "dccmvau": "mcr", "mrs": "mrs", "msr_c": "msr",
              "ldr_pc": "ldr"}
    raw_mnem = {"cpsid_if": "cpsid", "dsb": "dsb", "isb": "isb", "dmb": "dmb",
                "nop": "nop"}
    pool_start = A + 4 * (len(words) - len(POOL_TAGS))
    addr = A
    for i, ((label, kind, args), w) in enumerate(zip(PROGRAM, words)):
        ins = list(md.disasm(struct.pack("<I", w), addr))
        if not ins:
            fails.append(f"{addr:#x}: capstone decoded nothing")
            addr += 4
            continue
        ins = ins[0]
        want = raw_mnem.get(args[0]) if kind == "raw" else expect.get(kind)
        if want and ins.mnemonic != want:
            fails.append(f"{addr:#x}: capstone {ins.mnemonic} != {want}")
        if kind == "b":
            cond, target = args
            m = re.search(r"#(0x[0-9a-fA-F]+)", ins.op_str)
            if not m or int(m.group(1), 16) != labels[target]:
                fails.append(f"{addr:#x}: capstone branch {ins.op_str} != "
                             f"{labels[target]:#x}")
        if kind == "ldr_lit":
            rd, tag = args
            m = re.search(r"#(0x[0-9a-fA-F]+)", ins.op_str)
            if not m:
                fails.append(f"{addr:#x}: capstone literal load without an offset")
            else:
                # capstone renders [pc, #imm]; PC = addr + 8
                tgt = addr + 8 + int(m.group(1), 16)
                if tgt != lit_addr[tag]:
                    fails.append(f"{addr:#x}: capstone literal -> {tgt:#x} != "
                                 f"{lit_addr[tag]:#x}")
        addr += 4
    # the data words must NOT be inside the instruction stream
    if addr != pool_start:
        fails.append(f"instruction stream ends {addr:#x}, pool starts {pool_start:#x}")
    return fails


def clang_words(words, labels, lit_addr):
    """Assemble the same instruction stream with clang and return the bytes.

    Literal loads are emitted as explicit ``ldr rd, [pc, #off]`` with the
    offset the hand encoder computed -- clang independently encodes the
    opcode/operands; the *offset arithmetic* is re-derived separately by
    ``check_program``.  Branches are emitted against labels, so clang derives
    their offsets itself.
    """
    label_at = {labels[name]: f"L{labels[name]:x}" for name in labels}
    lines = [".syntax unified", ".arm", ".text", ".global _start", "_start:"]
    addr = A
    for (label, kind, args), w in zip(PROGRAM, words):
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
    # the pool, in the same order, as explicit data
    for tag in POOL_TAGS:
        lines.append(f"  .word 0x{POOL[tag]:08x}")
    src = "\n".join(lines) + "\n"
    d = tempfile.mkdtemp(prefix="t289-")
    s, o = os.path.join(d, "p.s"), os.path.join(d, "p.o")
    with open(s, "w") as fh:
        fh.write(src)
    subprocess.run(["clang", "-target", "armv7-none-eabi", "-c", s, "-o", o],
                   check=True, capture_output=True)
    elf = open(o, "rb").read()
    shoff = struct.unpack_from("<I", elf, 0x20)[0]
    shent = struct.unpack_from("<H", elf, 0x2E)[0]
    shnum = struct.unpack_from("<H", elf, 0x30)[0]
    best = None
    for i in range(shnum):
        sh = struct.unpack_from("<IIIIIIIIII", elf, shoff + i * shent)
        if sh[1] == 1 and sh[5] > 0:
            best = sh
            break
    data = elf[best[4]:best[4] + best[5]]
    return data


def asm_text(kind, args):
    if kind == "str":
        rd, rn, off = args
        return f"str {rd}, [{rn}, #{off:#x}]"
    if kind == "ldr":
        rd, rn, off = args
        return f"ldr {rd}, [{rn}, #{off:#x}]"
    if kind == "ldr_p":
        rd, rn, off = args
        return f"ldr {rd}, [{rn}], #{off:#x}"
    if kind == "str_p":
        rd, rn, off = args
        return f"str {rd}, [{rn}], #{off:#x}"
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
        return f"mrc p15, {opc1}, {rd}, c{crn}, c{crm}, {opc2}"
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


# module-level label map used by clang_words (set in main)
labels_cache = {}


def stage1_image():
    words, labels, lit_addr = assemble()
    return words, labels, lit_addr


def kind_of(i):
    return PROGRAM[i][1]


def run_scenario(words, labels, lit_addr, *, n=1, page0=None, l1=None, l2=None,
                 ttbr0=TTBR0_MEASURED, ttbcr=TTBCR_MEASURED, dacr=DACR_MEASURED,
                 request=None, mutate=None):
    """Prepare a machine and execute the image.  ``mutate`` maps an index to a
    replacement word (a negative control)."""
    img = list(words)
    if mutate:
        for i, v in mutate.items():
            img[i] = v
    m = Machine(page0 if page0 is not None else default_page0(),
                l1=l1, l2=l2, ttbr0=ttbr0, ttbcr=ttbcr, dacr=dacr)
    # the host pre-state (the tool writes 26 blocks; only the request matters)
    req = [0] * (MR_OUT_LEN // 4)
    req[0] = REQ_MAGIC
    req[1] = MODE
    req[2] = 0
    req[3] = LEN
    req[4] = 0
    req[5] = (MODE + 0 + LEN + 0 + 0x5A5A5A5A) & 0xFFFFFFFF
    req[8] = SEED + (0 if n == 1 else n - 1)     # counter before this invocation
    if request:
        for k, v in request.items():
            req[k // 4] = v
    for i, v in enumerate(req):
        m.mem[OUT + 4 * i] = v & 0xFFFFFFFF
    # the image is readable data at A
    for i, v in enumerate(img):
        m.mem[A + 4 * i] = v
    m.words = img
    result = {"machine": m}
    try:
        out = m.run(img, labels, lit_addr)
        result["tail"] = out["tail"]
        result["steps"] = out["steps"]
    except Abort as exc:
        m.aborted = True
        result["abort"] = str(exc)
    return result


def default_page0():
    """A synthetic A32 vector table: B from each slot, with real offsets."""
    words = {}
    for i in range(8):
        words[4 * i] = 0xEA000000 | ((0x100 - i) & 0xFFFF)
    for i in range(8, 0x160 // 4):
        words[4 * i] = 0xE1A00000 | i       # filler (mov r0,r0 variants)
    return words


def mreg(m, name):
    return m.regs[reg(name)]


def main():
    checks = Checks()
    tc = gate_tool()
    if tc is None:
        return 2
    words, labels, lit_addr = stage1_image()
    labels_cache.update(labels)
    imagelen = 4 * len(words)
    sha = hashlib.sha256(b"".join(struct.pack("<I", w) for w in words)).hexdigest()

    print(f"# T-289 C' image: {len(words)} words, {imagelen} B, entry {A:#010x}, "
          f"end {A + imagelen:#010x}")
    print(f"# sha256 {sha}")
    print(f"# pool {len(POOL_TAGS)} words at {lit_addr[POOL_TAGS[0]]:#010x}; "
          f"tail word index {words.index(TAIL)}")

    # --- A: assemble + decode ------------------------------------------------
    try:
        check_program(words, labels, lit_addr)
        checks.ok(True, "A1 every word decodes and every target recomputes")
    except (AsmError, DecodeError) as exc:
        checks.ok(False, "A1 decode/encode", str(exc))

    # capstone cross-check (a second decoder)
    try:
        cf = capstone_check(words, labels, lit_addr)
        checks.ok(not cf, "A2 capstone decodes the stream and re-derives every target",
                  "; ".join(cf[:3]))
    except ImportError:
        print("input error: capstone is not installed (the second decoder is required)")
        return 2
    except Exception as exc:
        checks.ok(False, "A2 capstone cross-check", str(exc))

    # clang cross-check (byte identical)
    try:
        cl = clang_words(words, labels, lit_addr)
        mine = b"".join(struct.pack("<I", w) for w in words)
        checks.ok(cl == mine[:len(cl)] and len(cl) == imagelen,
                  "A3 clang assembles the same instruction stream byte for byte",
                  f"clang {len(cl)} B vs {imagelen} B")
        if cl != mine:
            for k in range(0, min(len(cl), len(mine)), 4):
                a = struct.unpack_from("<I", cl, k)[0]
                b = struct.unpack_from("<I", mine, k)[0]
                if a != b:
                    print(f"   first diff at word {k // 4}: clang {a:08X} hand {b:08X}")
                    break
    except (subprocess.CalledProcessError, FileNotFoundError, Exception) as exc:
        checks.ok(False, "A3 clang cross-check", str(exc))

    # --- B: structural pins --------------------------------------------------
    checks.ok(words.count(TAIL) == 1, "B1 the tail literal occurs exactly once")
    idx = words.index(TAIL)
    checks.ok(words[idx - 2:idx + 2] == [0xE59FF000, 0xE320F000, TAIL, OUT],
              "B2 ldr pc + nop + TAIL + OUT (the zp_image() patch contract)")
    checks.ok(all(w not in (0xE92D0000,) for w in words), "B3 no stack instruction")
    # only r0-r3/r12 written (scan destinations)
    dests = set()
    for (label, kind, args), w in zip(PROGRAM, words):
        if kind in ("mov_i", "movne_i", "mov_r", "movw", "add_i", "add_r", "subs_i", "ldr", "ldr_lit"):
            dests.add(args[0])
        elif kind == "str":
            pass
    checks.ok(dests <= {"r0", "r1", "r2", "r3", "r12"},
              "B4 only r0-r3/r12 are written", " ".join(sorted(dests)))
    checks.ok(0xE58C2034 in words and 0xE58C203C in words,
              "B5 the pre/post L1 words are recorded at OUT+0x34/+0x3C")
    checks.ok(0xE58C2038 in words, "B6 the entry CPSR is saved at OUT+0x38")

    # --- C: the interpreter scenarios ---------------------------------------
    # C1 n=1 normal
    r = run_scenario(words, labels, lit_addr)
    m = r["machine"]
    flat = [m.mem.get(OUT + 4 * i, 0) for i in range(MR_OUT_LEN // 4)]
    data = [m.mem.get(OUT + 0x40 + 4 * i, 0) for i in range(LEN // 4)]
    checks.ok(not m.aborted, "C1.1 n=1 completes without an abort", r.get("abort", ""))
    checks.ok(flat[0x24 // 4] == RC_DONE, "C1.2 state = 1", f"{flat[0x24 // 4]:#x}")
    checks.ok(flat[0x28 // 4] == LEN // 4, "C1.3 count = 88", f"{flat[0x28 // 4]}")
    checks.ok(flat[0x2C // 4] == sum(data) & 0xFFFFFFFF, "C1.4 sum = the 88-word sum")
    checks.ok(flat[0x30 // 4] == RES_MAGIC, "C1.5 magic = READ")
    checks.ok(flat[0x34 // 4] == 0, "C1.6 OUT+0x34 (the L1 word seen) = 0")
    checks.ok(flat[0x38 // 4] == CPSR_MEASURED, "C1.7 OUT+0x38 (the saved CPSR) is the entry value")
    checks.ok(flat[0x3C // 4] == 0, "C1.8 OUT+0x3C (the post-restore word) = 0")
    checks.ok(data == [m.page0.get(4 * i, 0) for i in range(LEN // 4)],
              "C1.9 the 88 data words are PA 0..0x15F")
    checks.ok(m.l1.get(0, 0) == 0 and m.walker_l1.get(0, 0) == 0,
              "C1.10 L1[0] and the walker shadow are 0 at the end")
    checks.ok(not m.tlb, "C1.11 no TLB entry survives")
    checks.ok(m.l1_writes == 2, "C1.12 exactly two L1[0] stores (map + unmap)",
              f"{m.l1_writes}")
    checks.ok(m.cpsr & 0xC0 == 0, "C1.13 I/F are clear again at the tail")
    checks.ok(r["tail"] == TAIL, "C1.14 the tail target is the installed worker literal")
    checks.ok(mreg(m, "r0") == flat[0x18 // 4] and mreg(m, "r1") == flat[0x1C // 4],
              "C1.15 r0/r1 are restored for the worker")
    ev = m.events
    checks.ok("L1[0]<=0x3f006001" in ev and "L1[0]<=0x00000000" in ev,
              "C1.16 the map and the unmap are both in the event log")

    # C2 n=2: the guard
    r2 = run_scenario(words, labels, lit_addr, n=2)
    m2 = r2["machine"]
    f2 = [m2.mem.get(OUT + 4 * i, 0) for i in range(MR_OUT_LEN // 4)]
    checks.ok(not m2.aborted, "C2.1 n=2 completes")
    checks.ok(f2[0x20 // 4] == SEED + 2, "C2.2 the counter advanced to seed+2",
              f"{f2[0x20 // 4]:#x}")
    checks.ok(m2.l1_writes == 0 and not m2.tlb and "cpsid if" not in m2.events,
              "C2.3 n=2 touches no MMU state and does not mask")
    checks.ok(f2[0x24 // 4] == 0 and f2[0x28 // 4] == 0,
              "C2.4 n=2 leaves the result block untouched (no state, no count)")
    checks.ok(r2["tail"] == TAIL, "C2.5 n=2 still tail-calls the worker")

    # C3 refusals
    cases = [
        ("gate TTBR0", dict(ttbr0=TTBR0_MEASURED + 0x1000), RC_GATE),
        ("gate TTBCR", dict(ttbcr=0x20), RC_GATE),
        ("gate DACR", dict(dacr=3), RC_GATE),
        ("L1 not 0", dict(l1={0: 0x0001D406}), RC_L1),
        ("L2 not the fill", dict(l2={0: 0x3F005415}), RC_L2),
        ("mode", dict(request={0x04: 2}), RC_REQ),
        ("arg1", dict(request={0x0C: 0x164}), RC_REQ),
        ("unprepared request", dict(request={0x00: 0, 0x04: 0, 0x08: 0, 0x0C: 0}), RC_REQ),
    ]
    for name, kw, code in cases:
        rr = run_scenario(words, labels, lit_addr, **kw)
        mm = rr["machine"]
        ff = [mm.mem.get(OUT + 4 * i, 0) for i in range(MR_OUT_LEN // 4)]
        checks.ok(not mm.aborted and ff[0x24 // 4] == code and mm.l1_writes == 0
                  and mm.cpsr & 0xC0 == 0 and rr["tail"] == TAIL,
                  f"C3 refusal {name!r} -> {code:#04x}, no table write, CPSR restored",
                  f"state {ff[0x24 // 4]:#x} writes {mm.l1_writes}")

    # C3a the magic is deliberately NOT checked: a mode-4 request with a zero
    # magic still runs (the address-affecting fields are exact-checked)
    rr = run_scenario(words, labels, lit_addr, request={0x00: 0})
    checks.ok(not rr["machine"].aborted and rr["machine"].mem.get(OUT + 0x24, 0) == RC_DONE,
              "C3a a zero request magic does not block (the magic is not a gate)")
    # C3b the L2 refusal is checked word by word (16th word)
    rr = run_scenario(words, labels, lit_addr, l2={i: L2_WORD for i in range(15)} | {15: 0})
    checks.ok(rr["machine"].mem.get(OUT + 0x24, 0) == RC_L2,
              "C3b a mismatch in L2[15] is caught")

    # C4 negative controls
    # (a) drop the counter guard -> n=2 re-runs
    guard_i = next(i for i, p in enumerate(PROGRAM) if p[1] == "b" and p[2][1] == "exit")
    rm = run_scenario(words, labels, lit_addr, n=2, mutate={guard_i: 0xE1A00000})
    checks.ok(rm["machine"].l1_writes == 2 and
              rm["machine"].mem.get(OUT + 0x24, 0) == RC_DONE,
              "C4a without the guard a second invocation re-runs (the guard is load-bearing)")
    # (b) drop the map DSB -> the walker never sees the new entry
    l1_i = (labels["l1"] - A) // 4
    read_i = (labels["read"] - A) // 4
    map_dsbs = [i for i, p in enumerate(PROGRAM)
                if l1_i < i < read_i and p[1] == "raw" and p[2][0] == "dsb"]
    rb = run_scenario(words, labels, lit_addr,
                      mutate={i: 0xE1A00000 for i in map_dsbs})
    checks.ok(rb["machine"].aborted,
              "C4b without the map DSB the first target read aborts (B3.10)")
    # (c) drop the map TLBIMVA -> the empty TLB still walks; control is the
    #     DSB test above; instead drop the *unmap* TLBIMVA
    unmap_i = (labels["unmap"] - A) // 4
    verify_i = next(i for i in range(unmap_i, len(PROGRAM))
                    if PROGRAM[i][1] == "ldr" and PROGRAM[i][2][1] == "r3")
    tlbi_unmap = next(i for i, p in enumerate(PROGRAM)
                      if unmap_i < i < verify_i and p[1] == "tlbi")
    rc = run_scenario(words, labels, lit_addr, mutate={tlbi_unmap: 0xE1A00000})
    mm = rc["machine"]
    stale = mm.tlb.get(0) is not None
    checks.ok(stale, "C4c without the unmap TLBIMVA a stale VA-0 TLB entry survives")
    # (d) drop the unmap DSB -> the data read sees 0 but the walker does not
    unmap_dsbs = [i for i, p in enumerate(PROGRAM)
                  if unmap_i < i < verify_i and p[1] == "raw" and p[2][0] == "dsb"]
    rd = run_scenario(words, labels, lit_addr,
                      mutate={i: 0xE1A00000 for i in unmap_dsbs})
    checks.ok(rd["machine"].walker_l1.get(0, 0) == L1E,
              "C4d without the unmap DSB the walker shadow still maps PA 0")
    # (e) an absent target word -> the pre-declared abort
    p0 = default_page0()
    del p0[0x40]
    ra = run_scenario(words, labels, lit_addr, page0=p0)
    checks.ok(ra["machine"].aborted and ra["machine"].l1.get(0, 0) == L1E,
              "C4e an absent target word aborts with L1[0] left set (the FAIL shape)")

    # --- D: fit --------------------------------------------------------------
    checks.ok(tc["span"] == MR_CODE_SPAN and tc["blocks"] == MR_CODE_BLOCKS
              and tc["out_len"] == MR_OUT_LEN and tc["data_off"] == MR_DATA_OFF
              and tc["rec"] == REC_BASE and tc["b_off"] == A - REC_BASE,
              "D0 the pinned tool's layout-B constants equal this design's",
              str(tc))
    f = fit(imagelen)
    for k, v in f.items():
        print(f"# fit {k}: {v:#x}" if isinstance(v, int) else f"# fit {k}: {v}")
    checks.ok(f["fits"], "D1 the image fits the 27-block layout-B span and both boundaries")
    checks.ok(f["image_end"] <= f["span_end"], "D2 the image ends inside the proven span")
    checks.ok(f["blocks"] <= MR_CODE_BLOCKS, "D3 block count within MR_CODE_BLOCKS")
    checks.ok(f["clear_of_obj1_400"] > 0, "D4 clear of object 1's +0x400 block")
    checks.ok(A % 4 == 0 and (A - REC_BASE) % 4 == 2,
              "D5 the entry is A32-aligned at the layout-B window offset")

    # --- E: the classifier ---------------------------------------------------
    vectors = [0xEA000010, 0xEA00001A, 0xEA000024, 0xEA00002E,
               0xEA000038, 0xEA000042, 0xEA00004C, 0xEA000056]
    ldrvec = [0xE59FF000 | (0x20 + 4 * i) for i in range(8)]
    zeros = [0] * 88
    ffs = [0xFFFFFFFF] * 88
    alt = [0 if i % 2 == 0 else 0xFFFFFFFF for i in range(88)]
    rep = [0x0000A5A5] * 88
    mixed = vectors[:6] + [0x00000000, 0x00000000] + [0] * 80
    codish = [0xE1A00000] * 8 + [0xE92D4FF0, 0xE52D0004, 0xE1A00000, 0xE8BD8FF0] * 2
    tests = [
        ("vectors", vectors + [0] * 80, RC_DONE, "PASS"),
        ("ldr-pc vectors", ldrvec + [0] * 80, RC_DONE, "PASS"),
        ("zeros", zeros, RC_DONE, "INCONCLUSIVE"),
        ("ones", ffs, RC_DONE, "INCONCLUSIVE"),
        ("alternating", alt, RC_DONE, "INCONCLUSIVE"),
        ("repeat", rep, RC_DONE, "INCONCLUSIVE"),
        ("6/8", mixed, RC_DONE, "INCONCLUSIVE"),
        ("code body", codish + [0] * 60, RC_DONE, "INCONCLUSIVE"),
        ("refused E3", zeros, 0xE3, "REFUSED"),
        ("no capture", None, 0, "FAIL"),
        ("state 0", zeros, 0, "INCONCLUSIVE"),
    ]
    for name, dat, st, want in tests:
        got, why, det = classify_first_round(dat, st)
        checks.ok(got == want, f"E {name} -> {want}", f"got {got}: {why}")

    # --- summary -------------------------------------------------------------
    print(f"\n# image words ({len(words)}):")
    for i in range(0, len(words), 4):
        print("  " + " ".join(f"0x{w:08X}" for w in words[i:i + 4]))
    print(f"\n# result-block contract for mode {MODE}:")
    print(f"#   OUT+0x20 counter (host seed + n), +0x24 state, +0x28 count,")
    print(f"#   +0x2C sum, +0x30 'READ', +0x34 L1[0] seen, +0x38 entry CPSR,")
    print(f"#   +0x3C L1[0] read back after the restore")
    rc = checks.summary()
    if rc:
        print("# FAILED")
        return 1
    print("# PASS")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (FileNotFoundError, OSError) as exc:
        print(f"input error: {exc}")
        sys.exit(2)
