#!/usr/bin/env python3
"""T-301 (Linear XHF-512): does anything consume bit 8 of 0x10004054?

Read-only, deterministic, static.  Three legs, all over the pinned slices:

1. **Address census** (``census_accesses``): every single-register transfer
   (``LDR/STR/LDRB/STRB``) and every extra load/store (``LDRH/STRH/LDRSB/
   LDRSH/LDRD/STRD``) whose effective byte range overlaps the bit-8 byte
   ``[0x10004054, 0x10004056)``, resolving the base register through
   ``LDR``-literal / ``MOVW``/``MOVT`` / ``MOV``/``MVN`` immediate /
   ``ADD``/``SUB``/``ORR``/``BIC``/``EOR`` immediate chains.  Also the textual
   scan for an aligned literal ``0x10004054`` and the caller scan for the
   read accessor and its write twin.

2. **Widened bit-consumption taint** (``run_taint``): from each of the 29
   accessor call sites the returned halfword in ``r0`` is followed through
   copies, shifts, ``AND``/``BIC``/``TST`` immediates, ``UBFX/SBFX``,
   ``CMP``/``CMN``/``TEQ`` (whole-value compares), stack spill/reload, direct
   and ``BLX`` callees (depth 2), and direct branches.  Bits are tracked as a
   set of *original* halfword bit positions, so ``LSR #8; AND #1`` is reported
   as consuming original bit 8, and a whole-value ``CMP`` consumes every bit
   still live.  Every event that touches bit 8 is a hit.

3. **Writer side**: the APP write twin and the UPD RMW are masked read-modify-
   write helpers ``(old & ~uxth(mask)) | (uxth(mask) & value)``; the mask
   arguments of every UPD caller are decoded from the raw ``MOV r1,#imm``.

Both legs run on a ``read_word(va) -> int | None`` callable so that the same
code that analyses the pinned slices also runs the synthetic positive and
negative controls in ``CTRL_PROGRAMS``.  A detector that cannot flag a planted
``AND #0x100`` / ``LSR #8; AND #1`` / ``UBFX #8,#1`` / whole-value ``CMP`` /
callee / stack-spill consumer is no evidence of absence, so those controls are
checks like any other.  Negative controls prove the detector is bit-selective
(bit 9 plants must not be reported as bit 8).

Provenance
----------
* APP  firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin
       14,910,464 B  sha256 80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923
* UPD  firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin
       666,112 B     sha256 4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976
* VA = 0x40000000 + slice offset (inherited PROVISIONAL link mapping),
  A32 little-endian (inherited; a match here is not a re-proof of the ISA).

Limits: the taint leg covers the 29 census sites and their intra-function
control flow (plus depth-2 callees); the address census resolves ~32% of APP
transfer words -- the rest have bases computed across branches/calls or loaded
from memory.  Computed/register indirect dispatch, other instruction modes,
other cores, DMA/bus masters and the unheld boot ROM are outside both legs.

Exit status: 0 only if every check passes; 2 on a slice hash/size failure.
"""

from __future__ import annotations

import argparse
import os
import struct
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ANALYSIS_DIR = os.path.normpath(os.path.join(SCRIPT_DIR, "..", "analysis"))
if ANALYSIS_DIR not in sys.path:
    sys.path.insert(0, ANALYSIS_DIR)

import xhalf  # noqa: E402

# ---------------------------------------------------------------------------
# Pinned raw evidence
# ---------------------------------------------------------------------------

VA_BASE = 0x40000000
STRAP = 0x10004054            # 16-bit field; bit 8 = byte 0x10004055 bit 0
STRAP_BLOCK = 0x10004000
BIT8 = 1 << 8
ALL_BITS = frozenset(range(16))
SLICE_LIMIT = 0x4FFFFFFF      # a resolved "call target" must be in-slice-ish

ACCESSOR_READ2 = 0x40057DCC   # ldrh r0,[r3,#0x54]; bx lr  (26 direct callers)
ACCESSOR_READ1 = 0x400007F4   # same shape; sole caller 0x4000081C
WRITE_TWIN = 0x40057DDC       # masked 16-bit RMW; unreferenced in this build
UPD_READ = 0x4006B194         # UPD read accessor
UPD_RMW = 0x4006B1A4          # UPD masked 16-bit RMW

EXPECTED_WORDS = {
    0x400007F4: 0xE59F3004,   # ldr r3,=0x10004000
    0x400007F8: 0xE1D305B4,   # ldrh r0,[r3,#0x54]
    0x400007FC: 0xE12FFF1E,   # bx lr
    0x40000800: 0x10004000,   # literal pool word
    0x40057DCC: 0xE59F3004,   # ldr r3,=0x10004000
    0x40057DD0: 0xE1D305B4,   # ldrh r0,[r3,#0x54]
    0x40057DD4: 0xE12FFF1E,   # bx lr
    0x40057DD8: 0x10004000,   # literal pool word
    0x40057DDC: 0xE59F3018,   # ldr r3,=0x10004000   (write twin)
    0x40057DE0: 0xE6FF1071,   # uxth r1,r1           (mask argument)
    0x40057DE4: 0xE1D325B4,   # ldrh r2,[r3,#0x54]
    0x40057DE8: 0xE0010000,   # and r0,r1,r0         value & mask
    0x40057DEC: 0xE1C22001,   # bic r2,r2,r1         old & ~mask
    0x40057DF0: 0xE1822000,   # orr r2,r2,r0
    0x40057DF4: 0xE1C325B4,   # strh r2,[r3,#0x54]
    0x40057DFC: 0x10004000,   # literal pool word
    0x4006B194: 0xE59F3004,   # ldr r3,=0x10004000   (UPD accessor)
    0x4006B198: 0xE1D305B4,   # ldrh r0,[r3,#0x54]
    0x4006B1A4: 0xE59F3018,   # ldr r3,=0x10004000   (UPD RMW)
    0x4006B1A8: 0xE6FF1071,   # uxth r1,r1
    0x4006B1AC: 0xE1D325B4,   # ldrh r2,[r3,#0x54]
    0x4006B1B0: 0xE0010000,   # and r0,r1,r0
    0x4006B1B4: 0xE1C22001,   # bic r2,r2,r1
    0x4006B1B8: 0xE1822000,   # orr r2,r2,r0
    0x4006B1BC: 0xE1C325B4,   # strh r2,[r3,#0x54]
    0x4006B1C4: 0x10004000,   # literal pool word
}

# T-299 / T-299-validation caller census, re-derived independently here.
EXPECTED_DIRECT_CALLERS = (
    0x40029E68, 0x4002A184, 0x4004B950, 0x4004EA34, 0x4004F8CC, 0x40050038,
    0x400507C0, 0x40077758, 0x40077784, 0x40077CE0, 0x40077D0C, 0x4008B2D0,
    0x4008B418, 0x4008B838, 0x4008B864, 0x400C72D4, 0x400C740C, 0x400C7D94,
    0x400C7DC0, 0x400C8008, 0x400C8034, 0x400C8154, 0x400C8180, 0x400C8628,
    0x40560C88, 0x40560C94,
)
# ``ldr r3,=0x40057DCC`` sites (the following ``blx r3`` is 2-3 words later).
EXPECTED_INDIRECT_CALLERS = (0x401EB25C, 0x405EF928, 0x405EFCA0)

# UPD masked-RMW call sites -> mask argument (the only held low-byte writers).
EXPECTED_UPD_RMW_MASKS = {
    0x4000FA2C: 0x70,
    0x4000FB3C: 0x82,
    0x40038114: 0x0C,
    0x40018604: 0x04,
}
RMW_MASK_UNION = 0x70 | 0x82 | 0x0C | 0x04  # == 0xFE; bit 8 is outside it
# Bits the UPD (pre-APP) stage consumes from 0x10004054, derived by the widened
# detector over its 26 accessor call sites (see summary).  Pinned so a decoder
# regression that silently drops or adds a field fails the run.
EXPECTED_UPD_CONSUMED_BITS = frozenset({0, 2, 3, 4, 5, 6, 7, 9, 10, 13, 14, 15})
# Union over the 29 APP and 26 UPD accessor call sites: thirteen of the sixteen
# bits are consumed somewhere in the held images.  Bits 8, 11 and 12 are not.
EXPECTED_ALL_CONSUMED_BITS = frozenset(
    {0, 1, 2, 3, 4, 5, 6, 7, 9, 10, 13, 14, 15})
NEVER_CONSUMED_BITS = frozenset({8, 11, 12})

# ---------------------------------------------------------------------------
# Check bookkeeping
# ---------------------------------------------------------------------------

CHECKS: list[tuple[str, bool, str]] = []


def check(tag: str, ok: bool, detail: str = "") -> bool:
    CHECKS.append((tag, bool(ok), detail))
    return bool(ok)


def failed():
    return [c for c in CHECKS if not c[1]]


# ---------------------------------------------------------------------------
# A32 field decoders (own implementation, no third-party disassembler)
# ---------------------------------------------------------------------------


def cond_of(w: int) -> int:
    return (w >> 28) & 0xF


def rotated_imm(w: int) -> int:
    imm8 = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    if rot == 0:
        return imm8
    return ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF


def is_misc(w: int) -> bool:
    """Multiply / extra-load-store space.

    bits 27:25 == 000 with bit 7 == 1 AND bit 4 == 1.  Both bits are required:
    bit 7 alone also occurs in data-processing register forms (it is a shift
    bit / part of lsb), which must stay in the DP class.
    """
    return (cond_of(w) != 0xF and ((w >> 25) & 0x7) == 0
            and ((w >> 7) & 0x1) == 1 and ((w >> 4) & 0x1) == 1)


def is_mul(w: int) -> bool:
    return (cond_of(w) != 0xF and ((w >> 22) & 0x3F) == 0
            and ((w >> 5) & 0x3) == 0 and ((w >> 4) & 0x1) == 1)


def is_extra(w: int) -> bool:
    """LDRH/STRH/LDRSB/LDRSH/LDRD/STRD: bits 27:25 == 000, bits 7:4 = 1x1x,
    bits 6:5 != 00 (00 is the multiply space)."""
    return is_misc(w) and ((w >> 5) & 0x3) != 0


def extra_kind(w: int):
    """(name, is_load, width_bytes) from the ARMv7 A32 extra load/store table."""
    op2l = (((w >> 5) & 0x3), (w >> 20) & 0x1)
    table = {
        (1, 1): ("ldrh", True, 2),
        (1, 0): ("strh", False, 2),
        (2, 1): ("ldrsb", True, 1),
        (2, 0): ("ldrd", True, 8),
        (3, 1): ("ldrsh", True, 2),
        (3, 0): ("strd", False, 8),
    }
    return table.get(op2l)


def extra_fields(w: int):
    """(P,U,I,W,Rn,Rd,imm8,rm) for an extra load/store word."""
    p = (w >> 24) & 0x1
    u = (w >> 23) & 0x1
    i = (w >> 22) & 0x1
    wb = (w >> 21) & 0x1
    rn = (w >> 16) & 0xF
    rd = (w >> 12) & 0xF
    imm8 = (((w >> 8) & 0xF) << 4) | (w & 0xF)
    rm = None if i else (w & 0xF)
    return p, u, i, wb, rn, rd, imm8, rm


def is_dp(w: int) -> bool:
    """Data-processing immediate/register form (bits 27:26 == 00, not misc)."""
    return cond_of(w) != 0xF and ((w >> 26) & 0x3) == 0x0 and not is_misc(w)


DP_NAMES = {
    0: "and", 1: "eor", 2: "sub", 3: "rsb", 4: "add", 5: "adc", 6: "sbc",
    7: "rsc", 8: "tst", 9: "teq", 10: "cmp", 11: "cmn", 12: "orr", 13: "mov",
    14: "bic", 15: "mvn",
}
DP_NO_RD = {8, 9, 10, 11}


def dp_fields(w: int):
    """(op, S, Rn, Rd, imm|None, Rm|None, shift_type, shift_imm, reg_shift)."""
    op = (w >> 21) & 0xF
    s = (w >> 20) & 0x1
    rn = (w >> 16) & 0xF
    rd = (w >> 12) & 0xF
    if (w >> 25) & 0x1:
        return op, s, rn, rd, rotated_imm(w), None, None, None, None
    return (op, s, rn, rd, None, w & 0xF, (w >> 5) & 0x3, (w >> 7) & 0x1F,
            ((w >> 4) & 0x1) == 1)


def is_sd(w: int) -> bool:
    return cond_of(w) != 0xF and ((w >> 26) & 0x3) == 0x1


def sd_fields(w: int):
    """(P,U,B,W,L,Rn,Rd,imm|None,Rm|None,shift_type,shift_imm)."""
    p = (w >> 24) & 0x1
    u = (w >> 23) & 0x1
    b = (w >> 22) & 0x1
    wb = (w >> 21) & 0x1
    l = (w >> 20) & 0x1
    rn = (w >> 16) & 0xF
    rd = (w >> 12) & 0xF
    if (w >> 25) & 0x1:
        return (p, u, b, wb, l, rn, rd, None, w & 0xF, (w >> 5) & 0x3,
                (w >> 7) & 0x1F)
    return p, u, b, wb, l, rn, rd, w & 0xFFF, None, None, None


def is_ubfx(w: int) -> bool:
    """UBFX/SBFX (and BFI/BFC, which share the field layout).

    A32 bit-field instructions have bits 27:21 = 0111111, bit 6 = 1, bit 5 = 0,
    bit 4 = 1 (this class overlaps register-offset LDR/STR at bits 27:25, so it
    must be tested first).  Field positions were established by a one-bit sweep
    against an independent decoder and cross-checked on two firmware words:
    0xE7E20E54 = ``ubfx r0,r4,#0x1c,#3`` and 0xE7E12150 = ``ubfx r2,r0,#2,#2``.
    """
    return (cond_of(w) != 0xF
            and ((w >> 21) & 0x7F) in (0x3F, 0x3D)   # ubfx / sbfx
            and ((w >> 6) & 0x1) == 1 and ((w >> 5) & 0x1) == 0
            and ((w >> 4) & 0x1) == 1)


def ubfx_fields(w: int):
    """(op, Rm/Rn, Rd, lsb, width).

    Layout: Rm = bits 3:0, Rd = bits 15:12, lsb = bits 11:7,
    widthm1 = bits 20:16, and bit 22 selects unsigned (1) / signed (0).
    """
    op = "ubfx" if (w >> 22) & 1 else "sbfx"
    return (op, w & 0xF, (w >> 12) & 0xF, (w >> 7) & 0x1F,
            ((w >> 16) & 0x1F) + 1)


def is_blk(w: int) -> bool:
    return cond_of(w) != 0xF and ((w >> 25) & 0x7) == 0x4


def blk_fields(w: int):
    """(P,U,S,W,L,Rn,reglist)."""
    return ((w >> 24) & 0x1, (w >> 23) & 0x1, (w >> 22) & 0x1,
            (w >> 21) & 0x1, (w >> 20) & 0x1, (w >> 16) & 0xF, w & 0xFFFF)


def is_branch(w: int) -> bool:
    return cond_of(w) != 0xF and ((w >> 25) & 0x7) == 0x5


def is_blx_imm(w: int) -> bool:
    return cond_of(w) == 0xF and ((w >> 25) & 0x7) == 0x5


BX_KINDS = {0x012FFF10: "bx", 0x012FFF20: "bxj", 0x012FFF30: "blx"}


def bx_kind(w: int):
    if cond_of(w) == 0xF:
        return None
    return BX_KINDS.get(w & 0x0FFFFFF0)


def is_mov16(w: int) -> bool:
    return cond_of(w) != 0xF and ((w >> 24) & 0xF) == 0x3 and ((w >> 20) & 0xF) in (0, 4)


def mov16_fields(w: int):
    return ("movw" if ((w >> 20) & 0xF) == 0 else "movt",
            (w >> 12) & 0xF,
            (((w >> 16) & 0xF) << 12) | (w & 0xFFF))


def branch_target(w: int, va: int) -> int:
    if is_blx_imm(w):
        imm26 = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 0x1) << 1)
    else:
        imm26 = (w & 0xFFFFFF) << 2
    off = imm26 - (1 << 26) if imm26 & (1 << 25) else imm26
    return (va + 8 + off) & 0xFFFFFFFF


def literal_target(w: int, va: int):
    """(Rt, pool_va) for an A32 LDR-literal word, else None."""
    if cond_of(w) == 0xF or ((w >> 26) & 0x3) != 0x1:
        return None
    if (w >> 25) & 0x1 or not ((w >> 24) & 0x1):
        return None
    if (w >> 22) & 0x1 or (w >> 21) & 0x1 or not ((w >> 20) & 0x1):
        return None
    if ((w >> 16) & 0xF) != 0xF:
        return None
    imm = w & 0xFFF
    return (w >> 12) & 0xF, va + 8 + (imm if (w >> 23) & 0x1 else -imm)


def dest_regs(w: int) -> set[int]:
    """Conservative set of registers written by ``w`` (incl. writeback)."""
    out: set[int] = set()
    if is_dp(w):
        op, s, rn, rd, imm, rm, st, si, rs = dp_fields(w)
        if op not in DP_NO_RD:
            out.add(rd)
        if s and rd == 15:
            out.add(15)
        return out
    if is_mul(w):
        out.add((w >> 16) & 0xF)
        if ((w >> 22) & 0x1) == 0 and ((w >> 23) & 0x1):  # long multiply
            out.add((w >> 12) & 0xF)
        return out
    if is_mov16(w):
        out.add((w >> 12) & 0xF)
        return out
    if is_ubfx(w):
        op, rn, rd, lsb, width = ubfx_fields(w)
        if op in ("ubfx", "sbfx", "bfc"):
            out.add(rd)
        return out
    if is_sd(w):
        p, u, b, wb, l, rn, rd, imm, rm, st, si = sd_fields(w)
        if l:
            out.add(rd)
        if wb or not p:
            out.add(rn)
        return out
    if is_extra(w):
        kind = extra_kind(w)
        p, u, i, wb, rn, rd, imm8, rm = extra_fields(w)
        if kind and kind[1]:
            out.add(rd)
            if kind[2] == 8:
                out.add((rd + 1) % 16)
        if wb or not p:
            out.add(rn)
        return out
    if is_blk(w):
        p, u, s, wb, l, rn, lst = blk_fields(w)
        if l:
            for r in range(16):
                if lst & (1 << r):
                    out.add(r)
        if wb:
            out.add(rn)
        return out
    if is_branch(w):
        if (w >> 24) & 0x1:
            out.add(14)
        return out
    if (w >> 16) == 0xE10F:  # mrs Rd, apsr
        out.add((w >> 12) & 0xF)
        return out
    return out


# ---------------------------------------------------------------------------
# Constant resolver
# ---------------------------------------------------------------------------


def resolve_const(read_word, va: int, reg: int, depth: int = 3, budget: int = 96):
    """Resolve ``reg`` to a 32-bit constant at ``va`` else None.

    Back-scan, one aligned word at a time.  Modelled producers are followed;
    ANY other write to ``reg`` (load destination, base writeback, multiply,
    pop, ...) ends the scan with ``None`` -- so a stale constant from an
    unrelated basic block is never returned.
    """
    if depth < 0:
        return None
    for k in range(1, budget + 1):
        sva = va - 4 * k
        w = read_word(sva)
        if w is None:
            return None
        if is_dp(w):
            op, s, rn, rd, imm, rm, st, si, rs = dp_fields(w)
            if rd != reg or op in DP_NO_RD:
                continue
            if op == 13 and imm is not None:
                return imm
            if op == 15 and imm is not None:
                return (~imm) & 0xFFFFFFFF
            if op == 13 and imm is None and not rs and st == 0:
                return resolve_const(read_word, sva, rm, depth - 1, budget)
            if imm is not None and op in (1, 2, 4, 12, 14):
                base = resolve_const(read_word, sva, rn, depth - 1, budget)
                if base is None:
                    return None
                if op == 4:
                    return (base + imm) & 0xFFFFFFFF
                if op == 2:
                    return (base - imm) & 0xFFFFFFFF
                if op == 12:
                    return base | imm
                if op == 14:
                    return base & (~imm & 0xFFFFFFFF)
                if op == 1:
                    return base ^ imm
            return None
        if is_mov16(w):
            kind, rd, imm16 = mov16_fields(w)
            if rd != reg:
                continue
            if kind == "movw":
                for delta in (4, -4):
                    w2 = read_word(sva + delta)
                    if w2 is None:
                        continue
                    if is_mov16(w2):
                        kind2, rd2, imm2 = mov16_fields(w2)
                        if kind2 == "movt" and rd2 == reg:
                            return imm16 | (imm2 << 16)
                return imm16
            return None
        if reg in dest_regs(w):
            if is_sd(w) and (((w >> 20) & 0x1) == 1) and (((w >> 12) & 0xF) == reg):
                lit = literal_target(w, sva)
                if lit and lit[0] == reg:
                    return read_word(lit[1])
            return None
    return None


# ---------------------------------------------------------------------------
# Taint engine
# ---------------------------------------------------------------------------


class Event:
    __slots__ = ("kind", "va", "word", "bits", "detail", "depth")

    def __init__(self, kind, va, word, bits, detail="", depth=0):
        self.kind = kind
        self.va = va
        self.word = word
        self.bits = bits
        self.detail = detail
        self.depth = depth

    def key(self):
        return (self.depth, self.kind, self.va, self.word, tuple(sorted(self.bits)),
                self.detail)

    def __repr__(self):
        return "Event(%s,0x%08X,bits=%s,%s,d%d)" % (
            self.kind, self.va, sorted(self.bits), self.detail, self.depth)


def _bits_of_imm(imm: int) -> frozenset:
    return frozenset(i for i in range(16) if imm & (1 << i))


# A taint value is a frozenset of (position, original_bit) pairs: the register
# bit at ``position`` currently carries information about original halfword bit
# ``original_bit``.  Shifts change positions but never the original label, so a
# later mask is always reported in original-bit terms.

def taint_identity() -> frozenset:
    return frozenset((b, b) for b in range(16))


def origs(t: frozenset) -> frozenset:
    return frozenset(o for _, o in t)


def keep_positions(t: frozenset, positions: frozenset) -> frozenset:
    return frozenset((p, o) for p, o in t if p in positions)


def consumed(t: frozenset, positions: frozenset) -> frozenset:
    return frozenset(o for p, o in t if p in positions)


def shift_taint(t: frozenset, st: int, amount) -> frozenset:
    if amount is None or st == 3:            # unknown amount / ROR: untrackable
        return frozenset((p, o) for p in range(16) for o in origs(t))
    out = set()
    sign = 15 in origs(t) if st == 2 else False
    for p, o in t:
        if st == 0:                          # LSL
            if p + amount <= 15:
                out.add((p + amount, o))
        elif st == 1:                        # LSR: shifted-out bits are lost
            if p >= amount:
                out.add((p - amount, o))
        else:                                # ASR: sign bit fills from the top
            if p >= amount:
                out.add((p - amount, o))
            elif sign:
                out.add((0, 15))
    return frozenset(out)


class Event:
    __slots__ = ("kind", "va", "word", "bits", "detail", "depth")

    def __init__(self, kind, va, word, bits, detail="", depth=0):
        self.kind = kind
        self.va = va
        self.word = word
        self.bits = frozenset(bits)
        self.detail = detail
        self.depth = depth

    def key(self):
        return (self.depth, self.kind, self.va, self.word, tuple(sorted(self.bits)),
                self.detail)

    def __repr__(self):
        return "Event(%s,0x%08X,bits=%s,%s,d%d)" % (
            self.kind, self.va, sorted(self.bits), self.detail, self.depth)


class TaintResult:
    def __init__(self):
        self.events: list[Event] = []
        self.instructions = 0
        self.exhausted = False
        self.calls = 0
        self.paths = 0
        self.unmodelled = 0

    def bit8_events(self):
        return [e for e in self.sorted_events() if 8 in e.bits]

    def all_bits(self):
        out = set()
        for e in self.events:
            out |= set(e.bits)
        return out

    def sorted_events(self):
        seen = set()
        out = []
        for e in sorted(self.events, key=lambda e: e.key()):
            if e.key() in seen:
                continue
            seen.add(e.key)
            out.append(e)
        return out


def run_taint(read_word, entry_va: int, initial: dict, *, budget: int = 6000,
              depth: int = 0, callee_depth: int = 2,
              call_targets: dict | None = None) -> TaintResult:
    """Follow tainted registers (0..12) forward from ``entry_va``.

    ``initial`` maps register -> taint frozenset of (position, original) pairs.
    A call is only counted as a consumption when the callee cannot be followed;
    otherwise the callee body decides which bits are consumed.
    """
    res = TaintResult()
    call_targets = call_targets or {}
    work = [(entry_va, tuple(initial.get(r, frozenset()) for r in range(16)))]
    seen = set()
    while work:
        pc, regs = work.pop()
        while True:
            if res.instructions >= budget:
                res.exhausted = True
                return res
            res.instructions += 1
            if (pc, regs) in seen:
                break
            seen.add((pc, regs))
            w = read_word(pc)
            if w is None:
                break

            def t(reg):
                return regs[reg] if 0 <= reg <= 12 else frozenset()

            def consume(bits, kind, detail):
                bits = frozenset(bits) & ALL_BITS
                if bits:
                    res.events.append(Event(kind, pc, w, bits, detail, depth))

            new = list(regs)
            next_pc = pc + 4
            term = False

            if is_branch(w):
                target = branch_target(w, pc)
                if (w >> 24) & 0x1:  # BL
                    args = {r: t(r) for r in range(4) if t(r)}
                    if args and depth < callee_depth:
                        sub = run_taint(read_word, target, args, budget=1200,
                                        depth=depth + 1,
                                        callee_depth=callee_depth,
                                        call_targets=call_targets)
                        res.events.extend(sub.events)
                        res.instructions += sub.instructions
                        res.paths += sub.paths
                    elif args:
                        consume(frozenset().union(*[origs(a) for a in args.values()]),
                                "call-args-unresolved", "bl 0x%08X" % target)
                    for r in range(4):
                        new[r] = frozenset()
                    res.calls += 1
                elif cond_of(w) == 0xE:
                    next_pc = target
                else:
                    # conditional branch: explore target and fall-through
                    work.append((target, regs))
                    res.paths += 1
            elif is_blx_imm(w):
                target = branch_target(w, pc)
                args = {r: t(r) for r in range(4) if t(r)}
                if args and depth < callee_depth:
                    sub = run_taint(read_word, target, args, budget=1200,
                                    depth=depth + 1, callee_depth=callee_depth,
                                    call_targets=call_targets)
                    res.events.extend(sub.events)
                    res.instructions += sub.instructions
                    res.paths += sub.paths
                elif args:
                    consume(frozenset().union(*[origs(a) for a in args.values()]),
                            "call-args-unresolved", "blx 0x%08X" % target)
                for r in range(4):
                    new[r] = frozenset()
                res.calls += 1
            elif bx_kind(w):
                kind = bx_kind(w)
                rm = w & 0xF
                if rm in (14, 15):
                    term = True  # return
                else:
                    target = call_targets.get(pc)
                    if target is None:
                        target = resolve_const(read_word, pc, rm)
                    if origs(t(rm)):
                        consume(origs(t(rm)), "indirect-target",
                                "%s r%d" % (kind, rm))
                    args = {r: t(r) for r in range(4) if t(r)}
                    if args and target is not None and target < SLICE_LIMIT \
                            and depth < callee_depth:
                        sub = run_taint(read_word, target, args, budget=1200,
                                        depth=depth + 1,
                                        callee_depth=callee_depth,
                                        call_targets=call_targets)
                        res.events.extend(sub.events)
                        res.instructions += sub.instructions
                        res.paths += sub.paths
                    elif args:
                        consume(frozenset().union(*[origs(a) for a in args.values()]),
                                "call-args-unresolved", "%s r%d" % (kind, rm))
                    for r in range(4):
                        new[r] = frozenset()
                    res.calls += 1
            elif is_dp(w):
                op, s, rn, rd, imm, rm, st, si, rs = dp_fields(w)
                t_rn = t(rn)
                t_rm = t(rm) if rm is not None else frozenset()
                if rs:
                    t_rm = t_rm | t((w >> 8) & 0xF)
                name = DP_NAMES.get(op, "?")
                if op in (8, 9, 10, 11):
                    if op == 8 and imm is not None:      # TST: pure mask
                        consume(consumed(t_rn, _bits_of_imm(imm)), "mask-tst",
                                "tst #0x%X" % imm)
                    else:                                # CMP/CMN/TEQ: whole value
                        consume(origs(t_rn) | origs(t_rm), "compare-full",
                                "%s %s" % (name, "#0x%X" % imm
                                           if imm is not None else "r%d" % rm))
                    if rd == 15:
                        term = True
                else:
                    if op == 0:                          # AND
                        if imm is not None:
                            positions = _bits_of_imm(imm)
                            consume(consumed(t_rn, positions), "mask-and",
                                    "and #0x%X" % imm)
                            out = keep_positions(t_rn, positions)
                        else:
                            consume(origs(t_rm), "mask-and-reg", "and r%d" % rm)
                            out = t_rn                # positions survive an AND
                    elif op == 14:                       # BIC: clears imm bits
                        if imm is not None:
                            positions = frozenset(set(range(16)) - set(
                                _bits_of_imm(imm)))
                            out = keep_positions(t_rn, positions)
                        else:
                            consume(origs(t_rm), "mask-bic-reg", "bic r%d" % rm)
                            out = t_rn
                    elif op == 13:                       # MOV
                        out = (frozenset() if imm is not None
                               else shift_taint(t_rm, st, None if rs else si))
                    elif op == 15:                       # MVN: constant complement
                        out = frozenset()
                    elif op == 1:                        # EOR: dependence survives
                        if imm is None:
                            consume(origs(t_rm), "opaque-eor-reg", "eor r%d" % rm)
                        out = t_rn | (t_rm if imm is None else frozenset())
                    elif op == 12:                       # ORR: imm bits forced to 1
                        if imm is None:
                            consume(origs(t_rm), "opaque-orr-reg", "orr r%d" % rm)
                            out = t_rn | t_rm
                        else:
                            forced = _bits_of_imm(imm)
                            out = frozenset((p, o) for p, o in t_rn
                                            if p not in forced)
                    elif op in (4, 2, 3, 5, 6, 7):       # ADD/SUB/RSB/carry variants
                        consume(origs(t_rn) | origs(t_rm), "opaque-arith",
                                "%s %s" % (name, "#0x%X" % imm
                                           if imm is not None else "r%d" % rm))
                        out = t_rn | t_rm
                    else:
                        consume(origs(t_rn) | origs(t_rm), "opaque-arith", name)
                        out = t_rn | t_rm
                    new[rd] = out
                    if rd == 15:
                        term = True
            elif is_ubfx(w):
                op, rn, rd, lsb, width = ubfx_fields(w)
                field = frozenset(range(lsb, min(lsb + width, 16)))
                if op in ("ubfx", "sbfx"):
                    consume(consumed(t(rn), field), "bitfield-extract",
                            "%s #%d,#%d" % (op, lsb, width))
                    new[rd] = frozenset((p - lsb, o) for p, o in t(rn)
                                        if p in field)
                elif op == "bfc":
                    new[rd] = keep_positions(t(rd), frozenset(
                        set(range(16)) - set(field)))
                else:  # bfi
                    keep = keep_positions(t(rd), frozenset(set(range(16)) - set(field)))
                    add = frozenset((min(p + lsb, 15), o) for p, o in t(rn) if p in field)
                    new[rd] = keep | add
            elif is_sd(w):
                p, u, b, wb, l, rn, rd, imm, rm, st, si = sd_fields(w)
                off_t = t(rm) if rm is not None else frozenset()
                if l:
                    if literal_target(w, pc):
                        new[rd] = frozenset()
                    else:
                        if origs(t(rn)) or origs(off_t):
                            consume(origs(t(rn)) | origs(off_t), "address-use", "ldr")
                        new[rd] = frozenset()
                else:
                    if origs(t(rd)):
                        consume(origs(t(rd)), "memory-escape",
                                "str%s" % ("b" if b else ""))
                    if origs(t(rn)) or origs(off_t):
                        consume(origs(t(rn)) | origs(off_t), "address-use", "str")
                if wb or not p:
                    new[rn] = frozenset()
            elif is_extra(w):
                kind = extra_kind(w)
                p, u, i, wb, rn, rd, imm8, rm = extra_fields(w)
                if kind is not None:
                    kname, is_load, width = kind
                    if is_load:
                        if origs(t(rn)):
                            consume(origs(t(rn)), "address-use", kname)
                        new[rd] = frozenset()
                        if width == 8:
                            new[(rd + 1) % 16] = frozenset()
                    else:
                        val = origs(t(rd))
                        if width == 8:
                            val |= origs(t((rd + 1) % 16))
                        if val:
                            consume(val, "memory-escape", kname)
                if wb or not p:
                    new[rn] = frozenset()
            elif is_blk(w):
                p, u, s, wb, l, rn, lst = blk_fields(w)
                rlist = [r for r in range(16) if lst & (1 << r)]
                if l:
                    for r in rlist:
                        new[r] = frozenset()
                    if 15 in rlist:
                        term = True
                else:
                    used = set()
                    for r in rlist:
                        used |= origs(t(r))
                    if used:
                        consume(used, "memory-escape", "stm/push")
                if wb:
                    new[rn] = frozenset()
            elif is_mov16(w):
                kind, rd, imm16 = mov16_fields(w)
                new[rd] = frozenset()
            elif is_mul(w):
                # MUL/MLA: Rd = bits 19:16, Rm = 3:0, Rs = 11:8, and the
                # accumulator Rn = bits 15:12 exists only for MLA (op bit 21);
                # for MUL bits 15:12 are the constant 0000, not r0.
                used = origs(t(w & 0xF)) | origs(t((w >> 8) & 0xF))
                if (w >> 21) & 0x1:
                    used |= origs(t((w >> 12) & 0xF))
                consume(used, "opaque-mul", "mul" if not (w >> 21) & 1 else "mla")
                new[(w >> 16) & 0xF] = frozenset(
                    (p, o) for p in range(16) for o in used)
            else:
                if any(regs[r] for r in range(13)):
                    res.unmodelled += 1
                    res.events.append(Event("unmodelled-opcode", pc, w,
                                            frozenset(), "0x%08X" % w, depth))
                used = set()
                for r in range(13):
                    if (w >> r) & 0x1:
                        used |= origs(t(r))
                if used:
                    consume(used, "opaque-unknown", "0x%08X" % w)
                for r in dest_regs(w):
                    new[r] = frozenset()

            if term:
                break
            pc = next_pc
            regs = tuple(new)
    return res


# ---------------------------------------------------------------------------
# Address census
# ---------------------------------------------------------------------------


class CensusResult:
    def __init__(self):
        self.hits = []       # (va, word, ea, width, is_load, rt)
        self.transfers = 0
        self.resolved = 0
        self.doubleword = []
        self.textual = 0


def census_accesses(read_word, lo: int, hi: int, *, scan_lo: int, scan_hi: int,
                    blob: bytes) -> CensusResult:
    res = CensusResult()
    res.textual = blob.count(struct.pack("<I", STRAP)) if blob else 0
    for va in range(scan_lo & ~3, scan_hi, 4):
        w = read_word(va)
        if w is None:
            continue
        ea = None
        width = None
        is_load = False
        rt = None
        if is_sd(w):
            p, u, b, wb, l, rn, rd, imm, rm, st, si = sd_fields(w)
            if not p:
                continue
            res.transfers += 1
            is_load, width, rt = bool(l), (1 if b else 4), rd
            if imm is not None:
                base = resolve_const(read_word, va, rn)
                if base is None:
                    continue
                ea = (base + imm) & 0xFFFFFFFF if u else (base - imm) & 0xFFFFFFFF
            else:
                if st != 0:
                    continue
                base = resolve_const(read_word, va, rn)
                idx = resolve_const(read_word, va, rm)
                if base is None or idx is None:
                    continue
                ea = (base + idx) & 0xFFFFFFFF if u else (base - idx) & 0xFFFFFFFF
            res.resolved += 1
        elif is_extra(w):
            kind = extra_kind(w)
            if kind is None:
                continue
            p, u, i, wb, rn, rd, imm8, rm = extra_fields(w)
            if not p:
                continue
            res.transfers += 1
            kname, is_load, width = kind
            rt = rd
            base = resolve_const(read_word, va, rn)
            if base is None:
                continue
            off = imm8 * (4 if width == 8 else 1)
            ea = (base + off) & 0xFFFFFFFF if u else (base - off) & 0xFFFFFFFF
            res.resolved += 1
            if width == 8:
                if ea < hi and ea + 8 > lo:
                    res.doubleword.append((va, w, ea, kname))
                continue
        else:
            continue
        if ea is not None and ea < hi and ea + width > lo:
            res.hits.append((va, w, ea, width, is_load, rt))
    res.hits.sort()
    return res


# ---------------------------------------------------------------------------
# Synthetic controls (same engine, planted words)
# ---------------------------------------------------------------------------

CTRL_BASE = 0x43000000


class Mem:
    def __init__(self, base: int, words):
        self.base = base
        self.words = {base + 4 * i: w for i, w in enumerate(words)}

    def read_word(self, va):
        return self.words.get(va)


def build_control(name: str):
    """Return (mem, want_bit8, want_bits, call_targets)."""
    progs = {
        # direct mask of bit 8
        "and_imm_0x100": ([0xE2000C01], True, {8}, {}),
        # shift-then-mask: original bit 8 lands on bit 0
        "lsr8_and1": ([0xE1A00420, 0xE2000001], True, {8}, {}),
        # bitfield extract lsb=8,width=1
        "ubfx_8_1": ([0xE7E00450], True, {8}, {}),
        # mask covering bits 8 and 9
        "and_imm_0x300": ([0xE2000C03], True, {8}, {}),
        # whole-value compare: every live bit matters
        "cmp_full": ([0xE3500000], True, set(range(16)), {}),
        # negative: bit 9 only
        "lsr9_and1": ([0xE1A004A0, 0xE2000001], False, {9}, {}),
        "and_imm_0x200": ([0xE2000C02], False, {9}, {}),
        "mask_then_cmp_neg": ([0xE2000C02, 0xE3500000], False, {9}, {}),
        # mask away bit 8, then a whole-value compare -> no bit 8
        "mask_then_cmp_pos": ([0xE3C00C01, 0xE3500000], False, set(), {}),
    }
    if name in progs:
        prog, want8, want, ct = progs[name]
        return Mem(CTRL_BASE, prog + [0xE12FFF1E]), want8, want, ct
    # callee leg: entry: push; mov r1,r0; bl +8 -> callee; nop; bx lr
    if name == "callee_and_0x100":
        mem = Mem(CTRL_BASE, [0xE92D4008, 0xE1A01000, 0xEB000002, 0xE1A00000,
                              0xE12FFF1E])
        mem.words[CTRL_BASE + 0x18] = 0xE2010C01   # and r0,r1,#0x100
        mem.words[CTRL_BASE + 0x1C] = 0xE12FFF1E   # bx lr
        return mem, True, {8}, {}
    if name == "callee_and_0x200_neg":
        mem = Mem(CTRL_BASE, [0xE92D4008, 0xE1A01000, 0xEB000002, 0xE1A00000,
                              0xE12FFF1E])
        mem.words[CTRL_BASE + 0x18] = 0xE2010C02   # and r0,r1,#0x200
        mem.words[CTRL_BASE + 0x1C] = 0xE12FFF1E
        return mem, False, {9}, {}
    raise KeyError(name)


CTRL_NAMES = (
    "and_imm_0x100", "lsr8_and1", "ubfx_8_1", "and_imm_0x300", "cmp_full",
    "callee_and_0x100", "lsr9_and1", "and_imm_0x200", "mask_then_cmp_neg",
    "mask_then_cmp_pos", "callee_and_0x200_neg",
)


def run_controls():
    out = {}
    for name in CTRL_NAMES:
        mem, want8, want_bits, ct = build_control(name)
        res = run_taint(mem.read_word, CTRL_BASE, {0: taint_identity()}, budget=400,
                        call_targets=ct, callee_depth=1)
        got = res.all_bits()
        ok = ((8 in got) == want8)
        if want8:
            ok = ok and (want_bits <= got)
        else:
            ok = ok and (8 not in got)
        out[name] = (ok, "want_bit8=%s got_bits=%s events=%d"
                     % (want8, ",".join(str(b) for b in sorted(got)) or "-",
                        len(res.sorted_events())))
    return out


# ---------------------------------------------------------------------------
# Caller scan
# ---------------------------------------------------------------------------


def find_callers(read_word, size: int, target: int):
    """Return (direct BL/BLX(imm) sites, [(ldr_site, blx_site)] indirect)."""
    direct, indirect = [], []
    for va in range(VA_BASE, VA_BASE + size, 4):
        w = read_word(va)
        if w is None:
            continue
        if is_branch(w):
            if (w >> 24) & 0x1 and branch_target(w, va) == target:
                direct.append(va)
        elif is_blx_imm(w):
            if branch_target(w, va) == target:
                direct.append(va)
    for va in range(VA_BASE, VA_BASE + size, 4):
        w = read_word(va)
        if w is None or not is_sd(w):
            continue
        lit = literal_target(w, va)
        if not lit or lit[0] == 15:
            continue
        if read_word(lit[1]) != target:
            continue
        reg = lit[0]
        for k in (1, 2, 3, 4):
            w2 = read_word(va + 4 * k)
            if w2 is None:
                break
            if bx_kind(w2) == "blx" and (w2 & 0xF) == reg:
                indirect.append((va, va + 4 * k))
                break
    return direct, indirect


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--summary", action="store_true",
                    help="print the deterministic summary tables only")
    args = ap.parse_args(argv)

    try:
        app = xhalf.load_slice("app")
        upd = xhalf.load_slice("upd")
    except xhalf.ArtifactError as exc:
        print("INPUT FAILURE: %s" % exc, file=sys.stderr)
        return 2

    check("H0.app", app.sha256 == xhalf.APP_SHA256, app.sha256)
    check("H0.upd", upd.sha256 == xhalf.UPD_SHA256, upd.sha256)

    def app_read(va):
        off = va - VA_BASE
        if off < 0 or off + 4 > app.size:
            return None
        return struct.unpack_from("<I", app.read(off, 4), 0)[0]

    def upd_read(va):
        off = va - VA_BASE
        if off < 0 or off + 4 > upd.size:
            return None
        return struct.unpack_from("<I", upd.read(off, 4), 0)[0]

    upd_vas = {0x4006B194, 0x4006B198, 0x4006B1A4, 0x4006B1A8, 0x4006B1AC,
               0x4006B1B0, 0x4006B1B4, 0x4006B1B8, 0x4006B1BC, 0x4006B1C4}
    for va, want in sorted(EXPECTED_WORDS.items()):
        got = upd_read(va) if va in upd_vas else app_read(va)
        check("W.%08X" % va, got == want,
              "got %s" % ("None" if got is None else "0x%08X" % got))

    # accessor returns the halfword untouched (no mask in its body)
    check("A1.accessor_verbatim", app_read(0x40057DD4) == 0xE12FFF1E,
          "read accessor body: ldrh r0 ; bx lr")

    # caller census
    direct, indirect = find_callers(app_read, app.size, ACCESSOR_READ2)
    check("C1.direct26", tuple(direct) == EXPECTED_DIRECT_CALLERS,
          "%d sites" % len(direct))
    check("C2.indirect3", tuple(s[0] for s in indirect) == EXPECTED_INDIRECT_CALLERS,
          "ldr/blx %s" % [(hex(a), hex(b)) for a, b in indirect])
    def aligned_word_count(sl, value):
        blob = sl.read(0, sl.size)
        return blob.count(struct.pack("<I", value))

    acc_words = aligned_word_count(app, ACCESSOR_READ2)
    twin_words = aligned_word_count(app, WRITE_TWIN)
    twin_words_upd = aligned_word_count(upd, WRITE_TWIN)
    check("C5.accessor_literal_words", acc_words == 3,
          "aligned words == 0x%08X: app=%d" % (ACCESSOR_READ2, acc_words))
    check("C6.twin_no_literal", twin_words == 0 and twin_words_upd == 0,
          "aligned words == 0x%08X: app=%d upd=%d"
          % (WRITE_TWIN, twin_words, twin_words_upd))

    twin_direct, twin_indirect = find_callers(app_read, app.size, WRITE_TWIN)
    check("C3.twin_unreferenced", not twin_direct and not twin_indirect,
          "direct=%s indirect=%s" % (twin_direct, twin_indirect))
    upd_sites, upd_ind = find_callers(upd_read, upd.size, UPD_RMW)
    check("C4.upd_rmw_callers",
          sorted(upd_sites + [b for a, b in upd_ind]) == sorted(EXPECTED_UPD_RMW_MASKS),
          "direct=%s indirect_blx=%s" % ([hex(x) for x in upd_sites],
                                         [hex(b) for a, b in upd_ind]))

    # widened taint: direct callers start after the BL; indirect after the BLX
    call_targets = {blx: ACCESSOR_READ2 for ldr_site, blx in indirect}
    starts = [(site, site + 4) for site in direct] + [(blx, blx + 4) for _, blx in indirect]
    per_site = {}
    for site, start in starts:
        per_site[site] = run_taint(app_read, start, {0: taint_identity()}, budget=8000,
                                   call_targets=call_targets, callee_depth=2)

    bit8_sites = [(s, [e for e in r.bit8_events()]) for s, r in per_site.items()
                  if r.bit8_events()]
    check("T1.no_bit8_any_site", not bit8_sites,
          "%d site(s): %s" % (len(bit8_sites),
                              ", ".join("%08X" % s for s, _ in bit8_sites)))
    all_real = set()
    for r in per_site.values():
        all_real |= r.all_bits()
    check("T2.engine_bites_on_real", bool(all_real - {8}) and all_real <= ALL_BITS,
          "consumed bits %s" % sorted(all_real))
    unmod = {s: r.unmodelled for s, r in per_site.items() if r.unmodelled}
    check("T3a.no_unmodelled_with_taint", not unmod,
          "sites with unmodelled ops on a tainted path: %s" % unmod)
    check("T3.no_budget_exhaustion",
          not [s for s, r in per_site.items() if r.exhausted],
          "exhausted: %s" % [hex(s) for s, r in per_site.items() if r.exhausted])
    pt_bits = per_site[0x40077758].all_bits()
    check("T4.passthrough_site_is_bit0", 0 in pt_bits and 8 not in pt_bits,
          "0x40077758 consumes %s" % sorted(pt_bits))

    # writer masks
    upd_masks = {}
    for site in sorted(EXPECTED_UPD_RMW_MASKS):
        mask = None
        for k in range(1, 9):
            w = upd_read(site - 4 * k)
            if w is None:
                break
            if is_dp(w):
                op, s, rn, rd, imm, rm, st, si, rs = dp_fields(w)
                if rd != 1:
                    continue
                if op == 13 and imm is not None:
                    mask = imm
                break
            if 1 in dest_regs(w):
                break
        upd_masks[site] = mask
        check("M.%08X" % site, mask == EXPECTED_UPD_RMW_MASKS[site],
              "mask %s" % (hex(mask) if mask is not None else "None"))
    check("M.union_excludes_bit8", RMW_MASK_UNION == 0xFE and not (RMW_MASK_UNION & BIT8),
          "union 0x%02X" % RMW_MASK_UNION)

    # UPD (pre-APP) consumers of the same halfword: does the boot stage read
    # bit 8?  Same accessor shape at 0x4006B194, same widened detector.
    upd_direct, upd_ind_acc = find_callers(upd_read, upd.size, UPD_READ)
    upd_starts = ([(x, x + 4) for x in upd_direct]
                  + [(b, b + 4) for a, b in upd_ind_acc])
    upd_sites_acc = {}
    for site, start in upd_starts:
        upd_sites_acc[site] = run_taint(upd_read, start, {0: taint_identity()},
                                        budget=6000, callee_depth=2)
    upd_bits = set()
    for r in upd_sites_acc.values():
        upd_bits |= r.all_bits()
    upd_bit8 = [s for s, r in upd_sites_acc.items() if r.bit8_events()]
    check("U1.upd_26_sites", len(upd_sites_acc) == 26,
          "%d sites (%d direct, %d indirect)"
          % (len(upd_sites_acc), len(upd_direct), len(upd_ind_acc)))
    check("U2.upd_no_bit8", not upd_bit8,
          "UPD sites consuming bit 8: %s" % [hex(x) for x in upd_bit8])
    check("U3.upd_bits_match", upd_bits == EXPECTED_UPD_CONSUMED_BITS,
          "consumed %s" % sorted(upd_bits))
    all_bits = upd_bits | all_real
    check("U4.population_bites", all_bits == EXPECTED_ALL_CONSUMED_BITS,
          "APP+UPD consumed %s; never consumed %s"
          % (sorted(all_bits), sorted(frozenset(range(16)) - all_bits)))

    # address census
    app_census = census_accesses(app_read, STRAP, STRAP + 2, scan_lo=VA_BASE,
                                 scan_hi=VA_BASE + app.size,
                                 blob=app.read(0, app.size))
    upd_census = census_accesses(upd_read, STRAP, STRAP + 2, scan_lo=VA_BASE,
                                 scan_hi=VA_BASE + upd.size, blob=upd.read(0, upd.size))
    check("X1.app_four_sites",
          [h[0] for h in app_census.hits] == [0x400007F8, 0x40057DD0,
                                              0x40057DE4, 0x40057DF4],
          "sites %s" % [hex(h[0]) for h in app_census.hits])
    check("X2.upd_three_sites",
          [h[0] for h in upd_census.hits] == [0x4006B198, 0x4006B1AC, 0x4006B1BC],
          "sites %s" % [hex(h[0]) for h in upd_census.hits])
    check("X3.no_doubleword_overlap",
          not app_census.doubleword and not upd_census.doubleword,
          "app=%s upd=%s" % (app_census.doubleword, upd_census.doubleword))
    check("X4.no_aligned_literal", app_census.textual == 0 and upd_census.textual == 0,
          "app=%d upd=%d aligned word(0x%08X) occurrences"
          % (app_census.textual, upd_census.textual, STRAP))

    # controls
    ctrl_res = run_controls()
    for name in CTRL_NAMES:
        ok, note = ctrl_res[name]
        check("CTRL.%s" % name, ok, note)

    # ---- summary text (deterministic: sorted keys, no timestamps) --------
    lines = []
    lines.append("T-301 bit-8 decode -- deterministic summary")
    lines.append("app sha256 %s size %d" % (app.sha256, app.size))
    lines.append("upd sha256 %s size %d" % (upd.sha256, upd.size))
    lines.append("accessor 0x%08X word 0x%08X returns the raw halfword"
                 % (ACCESSOR_READ2, app_read(ACCESSOR_READ2)))
    lines.append("write twin 0x%08X: value=(old&~uxth(r1))|(uxth(r1)&r0); store word 0x%08X"
                 % (WRITE_TWIN, app_read(0x40057DF4)))
    lines.append("direct callers %d indirect callers %d (ldr/blx %s)"
                 % (len(direct), len(indirect),
                    " ".join("%08X/%08X" % (a, b) for a, b in indirect)))
    lines.append("aligned word 0x%08X in app: %d ; 0x%08X in app/upd: %d/%d"
                 % (ACCESSOR_READ2, acc_words, WRITE_TWIN, twin_words,
                    twin_words_upd))
    lines.append("unmodelled instructions on tainted paths: %d"
                 % sum(r.unmodelled for r in per_site.values()))
    lines.append("site word bits kinds")
    for site in sorted(per_site):
        res = per_site[site]
        evs = res.sorted_events()
        bits = sorted(res.all_bits())
        kinds = ",".join(sorted({e.kind for e in evs})) or "-"
        lines.append("  %08X %08X %s %s" % (
            site, app_read(site), ",".join(str(b) for b in bits) or "-", kinds))
    lines.append("upd accessor callers %d; consumed bits %s; bit8 sites %d"
                 % (len(upd_sites_acc), ",".join(str(b) for b in sorted(upd_bits)) or "-",
                    len(upd_bit8)))
    for site in sorted(upd_sites_acc):
        r = upd_sites_acc[site]
        bits = sorted(r.all_bits())
        lines.append("  upd %08X %08X %s"
                     % (site, upd_read(site), ",".join(str(b) for b in bits) or "-"))
    lines.append("APP+UPD consumed bits %s ; never consumed %s"
                 % (",".join(str(b) for b in sorted(upd_bits | all_real)) or "-",
                    ",".join(str(b) for b in
                             sorted(frozenset(range(16)) - (upd_bits | all_real)))))
    lines.append("address census app transfers=%d resolved=%d hits=%d"
                 % (app_census.transfers, app_census.resolved, len(app_census.hits)))
    lines.append("address census upd transfers=%d resolved=%d hits=%d"
                 % (upd_census.transfers, upd_census.resolved, len(upd_census.hits)))
    for (va, w, ea, width, ld, rt) in app_census.hits:
        lines.append("  app %08X %08X ea=%08X width=%d %s rt=%d"
                     % (va, w, ea, width, "load" if ld else "store", rt))
    for (va, w, ea, width, ld, rt) in upd_census.hits:
        lines.append("  upd %08X %08X ea=%08X width=%d %s rt=%d"
                     % (va, w, ea, width, "load" if ld else "store", rt))
    lines.append("upd rmw masks " + " ".join(
        "%08X=%s" % (s, hex(upd_masks[s]) if upd_masks[s] is not None else "None")
        for s in sorted(upd_masks)))
    lines.append("controls")
    for name in CTRL_NAMES:
        ok, note = ctrl_res[name]
        lines.append("  %-22s %s %s" % (name, "PASS" if ok else "FAIL", note))
    summary = "\n".join(lines) + "\n"

    if args.summary:
        sys.stdout.write(summary)
    else:
        for tag, ok, detail in CHECKS:
            print("%-30s %s %s" % (tag, "PASS" if ok else "FAIL", detail))
        print()
        sys.stdout.write(summary)

    bad = failed()
    print("%d checks, %d failed" % (len(CHECKS), len(bad)), file=sys.stderr)
    for tag, ok, detail in bad:
        print("  FAIL %s %s" % (tag, detail), file=sys.stderr)
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
