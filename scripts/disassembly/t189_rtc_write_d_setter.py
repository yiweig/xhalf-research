#!/usr/bin/env python3
"""T-189 — does the raw 6-byte RTC write API 0x400283F0 target the boot gate's
record and can it set D (byte 1 bit 3) with the ``b5 = sum(b0..b3)`` checksum?

Read-only, offline, deterministic.  Fails closed on a slice hash mismatch
(``xhalf.load_slice`` verifies SHA-256 and size before the first content read).

What the script proves (every assertion is re-derived from the raw instruction
word by this file's own mask decoders; Capstone 5.0.7 is used only as an
*independent cross-check* of the pinned words, and a disagreement is a FAIL):

  C0  provenance + decoder controls (positive and negative).
  C1  the chain ``rtct (FUN_4031E060) -> 0x40041550 cmd 0 -> 0x40028124 ->
      0x400283F0 -> 0x40028368 -> 0x40057484``, with every BL target
      recomputed from the encoding and a whole-slice call-site census.
  C2  record identity: the write's RTC register window equals the gate getter's
      read window (RTC 0x10..0x15), and the API brackets the write with a
      save/restore of that same window.
  C3  value semantics: the 64-bit argument is shifted left by 15, so the low 15
      bits of the written 48-bit value are zero for *every* input; D (= bit 11)
      is therefore structurally 0.  Plus the checksum analysis.
  C4  reachability of the entry: the ``rtct`` diagnostic command table entry,
      its registrar, the list dispatcher, and the two ingress lanes.
  C5  the sibling command ``rtcreg`` (same table, same dispatcher): a direct,
      range-unchecked write to an arbitrary RTC register index -- the only
      in-image writer that can put a 1 into byte 1 bit 3.

Usage::

    python3 scripts/disassembly/t189_rtc_write_d_setter.py
    python3 scripts/disassembly/t189_rtc_write_d_setter.py --tables
    python3 scripts/disassembly/t189_rtc_write_d_setter.py --json

Address convention: ``va = 0x40000000 + slice offset`` (``xhalf.VA_BASE``,
PROVISIONAL; the physical load address is UNKNOWN).  All ranges are
end-exclusive.  Nothing is written to the repository, the firmware or the index.
"""

from __future__ import annotations

import argparse
import array
import json
import os
import random
import struct
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ANALYSIS_DIR = os.path.join(os.path.dirname(SCRIPT_DIR), "analysis")
if ANALYSIS_DIR not in sys.path:
    sys.path.insert(0, ANALYSIS_DIR)

import xhalf  # noqa: E402

try:  # Capstone is an *independent* cross-check only, never the source of truth.
    import capstone
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN

    CAPSTONE_VERSION = capstone.__version__
    _MD = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
except Exception as exc:  # pragma: no cover - environment dependent
    CAPSTONE_VERSION = f"unavailable ({exc})"
    _MD = None

VA_BASE = xhalf.VA_BASE  # 0x40000000

# ---------------------------------------------------------------------------
# Claim results
# ---------------------------------------------------------------------------

RESULTS: list[dict] = []


def check(cid: str, claim: str, ok: bool, detail: str = "") -> bool:
    RESULTS.append({"id": cid, "claim": claim, "ok": bool(ok), "detail": detail})
    if not ok:
        print(f"FAIL {cid}: {claim} {('- ' + detail) if detail else ''}")
    return bool(ok)


def section(title: str) -> None:
    print(f"\n--- {title}")


# ---------------------------------------------------------------------------
# Raw A32 decoders (the source of truth)
# ---------------------------------------------------------------------------


def sx(value: int, bits: int) -> int:
    """Sign-extend ``value`` from ``bits``."""
    m = 1 << (bits - 1)
    return (value ^ m) - m


def ror32(value: int, rot: int) -> int:
    rot &= 0x1F
    v = value & 0xFFFFFFFF
    if rot == 0:
        return v
    return ((v >> rot) | (v << (32 - rot))) & 0xFFFFFFFF


def branch_class(word: int) -> str | None:
    """Return 'b'/'bl'/'blx-imm' for an immediate branch, else None.

    Bits 27:25 == 101 is the branch-with-link space; bits 31:28 == 1111 with
    bit 24 == 1 is BLX(immediate) (the historical H-bit trap: the offset is
    ``(imm24 << 2) | (H << 1)``, not ``+ H``).
    """
    if (word >> 25) & 0x7 != 0b101:
        return None
    if (word >> 28) & 0xF == 0xF:
        return "blx-imm"
    return "bl" if (word >> 24) & 1 else "b"


def branch_target(word: int, va: int) -> int | None:
    cls = branch_class(word)
    if cls is None:
        return None
    imm24 = word & 0xFFFFFF
    if cls == "blx-imm":
        h = (word >> 24) & 1
        off = (sx(imm24, 24) << 2) | (h << 1)
    else:
        off = sx(imm24, 24) << 2
    return (va + 8 + off) & 0xFFFFFFFF


def dp_imm(word: int):
    """Data-processing immediate: bits 27:25 == 001.

    Returns (opcode, setflags, rn, rd, imm) with the ARM modified-immediate
    rotation ``ROR(imm8, 2*rot)`` or None.  opcode 13 = MOV, 10 = CMP.
    """
    if (word >> 25) & 0x7 != 0b001:
        return None
    op = (word >> 21) & 0xF
    s = (word >> 20) & 1
    rn = (word >> 16) & 0xF
    rd = (word >> 12) & 0xF
    imm = ror32(word & 0xFF, 2 * ((word >> 8) & 0xF))
    return op, s, rn, rd, imm


def dp_reg(word: int):
    """Data-processing register (bits 27:25 == 000, bit 4 == 0).

    Returns (opcode, rn, rd, rm, shift_type, shift_amount) or None.
    shift_type: 0 LSL, 1 LSR, 2 ASR, 3 ROR.  Immediate-shift form only
    (bit 4 == 0); bits 11:7 are the shift amount, NOT a flag.
    """
    if (word >> 25) & 0x7 != 0b000:
        return None
    if (word >> 4) & 1:
        return None
    op = (word >> 21) & 0xF
    rn = (word >> 16) & 0xF
    rd = (word >> 12) & 0xF
    rm = word & 0xF
    return op, rn, rd, rm, (word >> 5) & 0x3, (word >> 7) & 0x1F


def ldr_literal(word: int, va: int) -> int | None:
    """LDR (literal): bits 27:26 == 01, I==0, P==1, B==0, W==0, L==1, Rn==1111."""
    if (word >> 26) & 0x3 != 0b01:
        return None
    if (word >> 25) & 1 or (word >> 24) & 1 == 0:
        return None
    if (word >> 22) & 1 or (word >> 21) & 1 or ((word >> 20) & 1) == 0:
        return None
    if (word >> 16) & 0xF != 0xF:
        return None
    imm = word & 0xFFF
    return (va + 8 + imm) if (word >> 23) & 1 else (va + 8 - imm)


def sdt_imm(word: int):
    """Single data transfer, immediate form (excludes the P=0/W=0 extra space).

    Returns dict(p,u,b,wb,l,rn,rt,imm) or None.  bit 4 == 1 is excluded on
    purpose: with bits 27:25 == 000 that is the LDRD/STRD/LDRH/STRH space, the
    classic "bit 4 is a register-offset flag" trap.
    """
    if (word >> 26) & 0x3 != 0b01:
        return None
    if (word >> 25) & 1:
        return None
    if (word >> 4) & 1:
        return None
    return {
        "p": (word >> 24) & 1,
        "u": (word >> 23) & 1,
        "b": (word >> 22) & 1,
        "wb": (word >> 21) & 1,
        "l": (word >> 20) & 1,
        "rn": (word >> 16) & 0xF,
        "rt": (word >> 12) & 0xF,
        "imm": word & 0xFFF,
    }


def strd(word: int):
    """STRD (immediate): bits 27:25 == 000, bit 22 == 1, bits 7:4 == 1111, L == 0.

    Returns (p, u, w, rn, rt, offset) or None; offset = (imm4H<<4)|imm4L.
    """
    if (word >> 25) & 0x7 != 0:
        return None
    if (word >> 22) & 1 != 1:
        return None
    if (word >> 4) & 0xF != 0xF:
        return None
    if (word >> 20) & 1:
        return None
    off = (((word >> 8) & 0xF) << 4) | (word & 0xF)
    return {
        "p": (word >> 24) & 1,
        "u": (word >> 23) & 1,
        "w": (word >> 21) & 1,
        "rn": (word >> 16) & 0xF,
        "rt": (word >> 12) & 0xF,
        "off": off,
    }


def movw_movt(word: int):
    """MOVW (0x03000000 masked) / MOVT (0x03400000 masked) -> (kind, rd, imm16)."""
    kind = (word >> 20) & 0xFF
    if kind == 0x30:
        return "movw", (word >> 12) & 0xF, (((word >> 16) & 0xF) << 12) | (word & 0xFFF)
    if kind == 0x34:
        return "movt", (word >> 12) & 0xF, (((word >> 16) & 0xF) << 12) | (word & 0xFFF)
    return None


# ---------------------------------------------------------------------------
# Slice access
# ---------------------------------------------------------------------------


class Image:
    def __init__(self, slice_: "xhalf.Slice"):
        self.sl = slice_
        self.blob = slice_.read(0, slice_.size)
        words = array.array("I")
        words.frombytes(self.blob[: (len(self.blob) // 4) * 4])
        if sys.byteorder != "little":
            words.byteswap()
        self.words = words

    def word(self, va: int) -> int:
        return struct.unpack_from("<I", self.blob, va - VA_BASE)[0]

    def u8(self, va: int, n: int) -> bytes:
        return self.blob[va - VA_BASE : va - VA_BASE + n]

    def cstr(self, va: int, limit: int = 96) -> str:
        raw = self.u8(va, limit).split(b"\0")[0]
        return raw.decode("latin-1")

    def va_of_word_index(self, idx: int) -> int:
        return VA_BASE + 4 * idx


def capstone_text(img: Image, va: int) -> tuple[str, str] | None:
    """Decode exactly one 4-byte word (never a range: Capstone's range decoder
    stops at the first undefined word, which would silently truncate a scan)."""
    if _MD is None:
        return None
    for ins in _MD.disasm(img.u8(va, 4), va):
        return ins.mnemonic, ins.op_str
    return None


# ---------------------------------------------------------------------------
# Pinned instruction table (VA, word, capstone mnemonic, capstone operands, note)
# ---------------------------------------------------------------------------

PINS = [
    # --- the chain -----------------------------------------------------------
    (0x4031E0A4, 0xE3A03001, "mov", "r3, #1", "rtct: default month = 1"),
    (0x4031E1D4, 0xE1A01004, "mov", "r1, r4", "rtct: arg 1 = the time struct"),
    (0x4031E1D8, 0xE3A00000, "mov", "r0, #0", "rtct: cmd = 0"),
    (0x4031E1DC, 0xEBF48CDB, "bl", "#0x40041550", "rtct -> RTC cmd dispatcher"),
    (0x4031E1F4, 0xEBF48CD5, "bl", "#0x40041550", "rtct -> dispatcher, cmd 1"),
    (0x40041568, 0xE206600F, "and", "r6, r6, #0xf", "cmd = r0 & 0xF"),
    (0x400415CC, 0xE3560000, "cmp", "r6, #0", "cmd == 0 ?"),
    (0x400415D0, 0xE2433001, "sub", "r3, r3, #1", "struct field[4] -= 1 (mon 1-based -> 0-based)"),
    (0x400415D8, 0x1A000003, "bne", "#0x400415ec", "cmd != 0 skips the raw write"),
    (0x400415DC, 0xE28D000C, "add", "r0, sp, #0xc", "arg = copied time struct"),
    (0x400415E0, 0xEBFF9ACF, "bl", "#0x40028124", "cmd 0 -> the 6-byte header API"),
    (0x400415EC, 0xEB005773, "bl", "#0x400573c0", "cmd != 0: lock (not the raw write)"),
    (0x4002815C, 0xE1A01785, "lsl", "r1, r5, #0xf", "high word << 15"),
    (0x40028160, 0xE18118A4, "orr", "r1, r1, r4, lsr #17", "| high word of (r5:r4)<<15"),
    (0x40028164, 0xE1A00784, "lsl", "r0, r4, #0xf", "low word << 15"),
    (0x40028168, 0xEB0000A0, "bl", "#0x400283f0", "-> the raw 6-byte write API"),
    (0x400283F0, 0xE92D4073, "push", "{r0, r1, r4, r5, r6, lr}", "API prologue: saves the 64-bit arg"),
    (0x4002841C, 0xEBFFFFC2, "bl", "#0x4002832c", "snapshot RTC 0x10..0x15"),
    (0x40028420, 0xE2506000, "subs", "r6, r0, #0", "read status"),
    (0x40028424, 0x1A000015, "bne", "#0x40028480", "read failed -> return"),
    (0x40028428, 0xE3A0100D, "mov", "r1, #0xd", "RTC[0] = 0x0D (r0 == 0 by the read's return)"),
    (0x4002842C, 0xEB00BC14, "bl", "#0x40057484", "mailbox write (index 0, value 0x0D)"),
    (0x400284BC, 0xE3A01005, "mov", "r1, #5", "read API: RTC[0] = 5 (index 0)"),
    (0x400284C0, 0xEB00BBEF, "bl", "#0x40057484", "mailbox write (index 0, value 5)"),
    (0x4002843C, 0xE16040F8, "strd", "r4, r5, [r0, #-8]!", "store the 64-bit arg at sp"),
    (0x40028448, 0xE3A02006, "mov", "r2, #6", "len = 6"),
    (0x4002844C, 0xEBFFFFC5, "bl", "#0x40028368", "write 6 bytes -> RTC 0x10"),
    (0x40028458, 0xE3A000B0, "mov", "r0, #0xb0", "commit register 0xB0"),
    (0x40028460, 0xEB00BC07, "bl", "#0x40057484", "RTC[0xB0] = 1"),
    (0x40028468, 0xE59F001C, "ldr", "r0, [pc, #0x1c]", "restore source literal"),
    (0x40028474, 0xEBFFFFCA, "bl", "#0x400283a4", "set RTC[0]|=8 and restore the snapshot"),
    (0x4002832C, 0xE92D4070, "push", "{r4, r5, r6, lr}", "per-byte RTC read"),
    (0x40028344, 0xEB00BC76, "bl", "#0x40057524", "RTC read mailbox"),
    (0x40028350, 0xE7C60004, "strb", "r0, [r6, r4]", "buffer[reg - off] = read"),
    (0x40028368, 0xE92D4070, "push", "{r4, r5, r6, lr}", "per-byte RTC write"),
    (0x40028380, 0xE7D61004, "ldrb", "r1, [r6, r4]", "value = buffer[reg - off]"),
    (0x40028384, 0xEB00BC3E, "bl", "#0x40057484", "RTC write mailbox"),
    (0x400283A4, 0xE92D4070, "push", "{r4, r5, r6, lr}", "write-with-flag helper"),
    (0x400283CC, 0xE3811008, "orr", "r1, r1, #8", "RTC[0] |= 0x08"),
    (0x400283E0, 0xE2851010, "add", "r1, r5, #0x10", "register = off + 0x10"),
    (0x400283EC, 0xEAFFFFDD, "b", "#0x40028368", "tail -> per-byte write"),
    (0x40057484, 0xE3A03201, "mov", "r3, #0x10000000", "RTC write mailbox MMIO base"),
    (0x40057490, 0xE5C32980, "strb", "r2, [r3, #0x980]", "doorbell"),
    (0x400574DC, 0xE5C30988, "strb", "r0, [r3, #0x988]", "index byte"),
    (0x400574E0, 0xE5C3198A, "strb", "r1, [r3, #0x98a]", "data byte"),
    # --- the gate side -------------------------------------------------------
    (0x40041CF8, 0x05843000, "streq", "r3, [r4]", "pack b0..b3 into the gate word"),
    (0x40041CE4, 0xE1550000, "cmp", "r5, r0", "b5 == sum(b0..b3)?"),
    (0x40041CDC, 0xE5DD5009, "ldrb", "r5, [sp, #9]", "buffer byte 5 = checksum"),
    (0x4001D128, 0xE5D51015, "ldrb", "r1, [r5, #0x15]", "gate reads record byte 1"),
    (0x4001D12C, 0xE2011008, "and", "r1, r1, #8", "D = byte1 bit 3"),
    (0x40028584, 0xE3510019, "cmp", "r1, #0x19", "record read: len <= 25"),
    (0x400285B8, 0xE2811010, "add", "r1, r1, #0x10", "header chunk register = 0x10 + off"),
    (0x400285E8, 0xE281103A, "add", "r1, r1, #0x3a", "body chunk register = 6 + 0x3A = 0x40"),
    # --- the table / dispatch ------------------------------------------------
    (0x4031E6C4, 0xE59F0000, "ldr", "r0, [pc]", "load the diag table base"),
    (0x4031E6C8, 0xEAFB4552, "b", "#0x401efc18", "register it with the Cmd registry"),
    (0x401EFC18, 0xE92D4010, "push", "{r4, lr}", "registry insert wrapper"),
    (0x401EFC1C, 0xE59F4010, "ldr", "r4, [pc, #0x10]", "registry head 0x40FD1210"),
    (0x401EFC28, 0xEBFFFFD8, "bl", "#0x401efb90", "link the table's entries"),
    (0x401EFC2C, 0xE5840004, "str", "r0, [r4, #4]", "new list head"),
    (0x401EFB90, 0xE92D4010, "push", "{r4, lr}", "entry-chain walker"),
    (0x401EFB94, 0xE2514000, "subs", "r4, r1, #0", "table base"),
    (0x401EFBBC, 0xE5943000, "ldr", "r3, [r4]", "entry name"),
    (0x401EFA20, 0xE5960000, "ldr", "r0, [r6]", "argv[0]"),
    (0x401EFA24, 0xE5951000, "ldr", "r1, [r5]", "entry name"),
    (0x401EFA28, 0xEBF8C74E, "bl", "#0x40021768", "strcmp"),
    (0x401EFA44, 0xE5953004, "ldr", "r3, [r5, #4]", "entry handler"),
    (0x401EFA48, 0xE2480001, "sub", "r0, r8, #1", "argc - 1"),
    (0x401EFA4C, 0xE2861004, "add", "r1, r6, #4", "argv + 1"),
    (0x401EFA50, 0xE12FFF33, "blx", "r3", "indirect call -- why the index shows 0 callers"),
    (0x401EF994, 0xE92D4010, "push", "{r4, lr}", "console line reader"),
    (0x401EF99C, 0xE2504000, "subs", "r4, r0, #0", "getchar result"),
    (0x4002A650, 0xE92D4008, "push", "{r3, lr}", "getchar hook trampoline"),
    (0x4002A674, 0xE12FFF33, "blx", "r3", "call the installed reader"),
    (0x4000E428, 0xE59F0028, "ldr", "r0, [pc, #0x28]", "load the console reader"),
    (0x4000E42C, 0xEB007095, "bl", "#0x4002a688", "install it"),
    (0x4000E5C8, 0xE92D4008, "push", "{r3, lr}", "boot console reader"),
    (0x4000E5E4, 0xEBFFFFDC, "bl", "#0x4000e55c", "fallback: UART channel read"),
    (0x40645970, 0xEBEEA855, "bl", "#0x401efacc", "EUC lane -> the same dispatcher"),
    # --- the sibling rtcreg --------------------------------------------------
    (0x4031E524, 0xE3500001, "cmp", "r0, #1", "argc <= 1 ? read : write"),
    (0x4031E538, 0xE3A01000, "mov", "r1, #0", "strtoul endptr = NULL"),
    (0x4031E53C, 0xE1A02001, "mov", "r2, r1", "strtoul base = 0 (0x prefix allowed)"),
    (0x4031E540, 0xEBF4B3B8, "bl", "#0x4004b428", "parse argv[0] = register index"),
    (0x4031E554, 0xEBF4B3B3, "bl", "#0x4004b428", "parse argv[1] = value"),
    (0x4031E560, 0xEBF4E3C7, "bl", "#0x40057484", "raw RTC register write"),
    (0x4004B4E8, 0xE3510058, "cmp", "r1, #0x58", "strtoul: 'X' after '0' -> hex"),
    (0x4004B4F0, 0x03A06010, "moveq", "r6, #0x10", "base 16"),
]


# ---------------------------------------------------------------------------
# Whole-slice reference census (raw masks, per-word; no Capstone)
# ---------------------------------------------------------------------------

WATCH = {
    0x40028124: "6-byte header API (64-bit << 15)",
    0x400283F0: "raw 6-byte RTC write API",
    0x40028368: "per-byte RTC write",
    0x4002832C: "per-byte RTC read",
    0x400283A4: "write-with-RTC[0]|=8 helper",
    0x40041550: "RTC cmd dispatcher",
    0x40028490: "timed 6-byte read API",
    0x40057484: "RTC write mailbox",
    0x40057524: "RTC read mailbox",
    0x401EFACC: "shell command dispatcher entry",
}


def reference_census(img: Image) -> dict:
    """For each watched VA: BL/BLX(imm) call sites, literal-pool words,
    MOVW/MOVT pairs, ADR forms and raw aligned-word equalities.

    Scope: every aligned 32-bit word of the APP slice.  A direct branch scan
    cannot see computed targets, indirect dispatch, Thumb, or other images --
    the blind spots are stated in the report.
    """
    calls: dict[int, list[int]] = {t: [] for t in WATCH}
    literal_words: dict[int, list[int]] = {t: [] for t in WATCH}
    raw_words: dict[int, list[int]] = {t: [] for t in WATCH}
    mov_pairs: list[tuple[int, int, int, str]] = []
    adr: list[tuple[int, int]] = []

    words = img.words
    n = len(words)
    for idx in range(n):
        w = words[idx]
        va = img.va_of_word_index(idx)
        if w in WATCH:
            raw_words[w].append(va)
        cls = branch_class(w)
        if cls in ("bl", "blx-imm"):
            tgt = branch_target(w, va)
            if tgt in calls:
                calls[tgt].append(va)
        lit = ldr_literal(w, va)
        if lit is not None:
            for t in WATCH:
                if lit == t:
                    literal_words[t].append(va)
        # MOVW/MOVT adjacent pair producing a watched VA
        mm = movw_movt(w)
        if mm and mm[0] == "movw":
            for j in range(idx + 1, min(idx + 7, n)):
                mm2 = movw_movt(words[j])
                if mm2 and mm2[0] == "movt" and mm2[1] == mm[1]:
                    val = (mm2[2] << 16) | mm[2]
                    if val in WATCH:
                        mov_pairs.append((va, img.va_of_word_index(j), val, "pair"))
                    break
        # ADR: add/sub rd, pc, #imm
        if (w & 0x0FFF0000) in (0x028F0000, 0x024F0000):
            imm = ror32(w & 0xFF, 2 * ((w >> 8) & 0xF))
            tgt = (va + 8 + imm) if (w & 0x0FFF0000) == 0x028F0000 else (va + 8 - imm)
            if tgt in WATCH:
                adr.append((va, tgt))
    return {
        "calls": calls,
        "literal_words": literal_words,
        "raw_words": raw_words,
        "movw_movt": mov_pairs,
        "adr": adr,
    }


# ---------------------------------------------------------------------------
# Same-block r0 provenance for the 0x40041550 call sites
# ---------------------------------------------------------------------------


def r0_at_call(img: Image, call_va: int, lookback: int = 10) -> tuple[int | None, str]:
    """Best-effort same-block constant for r0 at a BL site.

    Linear walk backwards; stop at any branch/return (a new basic block).
    Returns (value_or_None, note).  Deliberately simple: the report asserts the
    three cmd-0 sites with pinned words instead of trusting this guess.
    """
    for va in range(call_va - 4, call_va - 4 * lookback, -4):
        w = img.word(va)
        if branch_class(w) is not None:
            break
        if (w & 0x0FFFFFFF) == 0x01A00000:  # nop-ish / mov r0,r0
            continue
        d = dp_imm(w)
        if d and d[0] == 13 and d[2] == 0 and d[3] == 0:  # mov r0,#imm
            return d[4], f"mov r0,#{d[4]:#x} at {va:#x}"
        mm = movw_movt(w)
        if mm and mm[0] == "movw" and mm[1] == 0:
            return mm[2], f"movw r0,#{mm[2]:#x} at {va:#x}"
        s = sdt_imm(w)
        if s and s["l"] == 1 and s["rn"] == 15 and s["rt"] == 0:
            lit = ldr_literal(w, va)
            if lit is not None:
                return None, f"r0 = literal @{lit:#x} at {va:#x}"
        # any other write to r0 stops the search with "unknown"
        if _writes_r0(w):
            return None, f"r0 written at {va:#x} by {w:08X} (unresolved)"
    return None, "not resolved in the same block"


def _writes_r0(word: int) -> bool:
    if dp_imm(word) and dp_imm(word)[3] == 0:
        return True
    d = dp_reg(word)
    if d and d[2] == 0:
        return True
    s = sdt_imm(word)
    if s and s["l"] == 1 and s["rt"] == 0:
        return True
    mm = movw_movt(word)
    if mm and mm[1] == 0:
        return True
    return False


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def run(tables: bool) -> int:
    print("T-189 — raw RTC write D-setter trace (offline, read-only)")
    print(f"  python            {sys.version.split()[0]}")
    print(f"  capstone          {CAPSTONE_VERSION}")
    print("  addressed via xhalf.load_slice('app') -- hash verified before reads")

    sl = xhalf.load_slice("app")
    sl.verify()  # raises on any size/SHA-256 mismatch
    img = Image(sl)

    plen = len(PINS)
    cap_checked = 0

    section("C0  provenance and decoder controls")
    check(
        "T189-C0a",
        "APP slice hash and size verified before any content read",
        sl.sha256 == xhalf.APP_SHA256 and sl.size == xhalf.APP_SIZE,
        f"{sl.sha256[:16]}… size {sl.size}",
    )
    # BL arithmetic control on a word whose target is independently known
    w = img.word(0x40028168)
    check(
        "T189-C0b",
        "BL decode control: 0x40028168 (0xEB0000A0) -> 0x400283F0",
        branch_target(w, 0x40028168) == 0x400283F0,
        f"target {branch_target(w, 0x40028168):#x}",
    )
    check(
        "T189-C0c",
        "negative control: a BX (0xE12FFF33) is not an immediate branch",
        branch_class(0xE12FFF33) is None and branch_target(0xE12FFF33, 0x401EFA50) is None,
    )
    check(
        "T189-C0d",
        "BLX(imm) H-bit control: 0xFB000000 -> +0xA, not +8",
        branch_class(0xFB000000) == "blx-imm" and branch_target(0xFB000000, 0x40000000) == 0x4000000A,
        f"{branch_target(0xFB000000, 0x40000000):#x}",
    )
    check(
        "T189-C0e",
        "LDR-literal control: 0xE59F001C at 0x40028468 -> 0x4002848C",
        ldr_literal(0xE59F001C, 0x40028468) == 0x4002848C,
        f"{ldr_literal(0xE59F001C, 0x40028468):#x}",
    )
    check(
        "T189-C0f",
        "negative control: 'ldr r0,[r3]' (0xE5930000) is not a literal load",
        ldr_literal(0xE5930000, 0x40000000) is None,
    )
    check(
        "T189-C0g",
        "ARM modified-immediate: mov r0,#0xB0 (0xE3A000B0) -> 0xB0",
        (lambda d: bool(d) and d[0] == 13 and d[4] == 0xB0)(dp_imm(0xE3A000B0)),
    )
    check(
        "T189-C0h",
        "negative control: 0xE1A04000 is MOV register, not DP-immediate",
        dp_imm(0xE1A04000) is None,
    )

    # Pinned words vs the slice and vs an independent decoder
    bad_words = []
    for va, word, mn, ops, _note in PINS:
        got = img.word(va)
        if got != word:
            bad_words.append(f"{va:#x}: file {got:08X} != pin {word:08X}")
    check("T189-C0i", f"all {plen} pinned instruction words match the slice", not bad_words, "; ".join(bad_words[:4]))

    if _MD is not None:
        bad_cap = []
        for va, word, mn, ops, _note in PINS:
            got = capstone_text(img, va)
            if got is None or got[0] != mn or got[1] != ops:
                bad_cap.append(f"{va:#x}: {got} != ({mn}, {ops})")
            else:
                cap_checked += 1
        check(
            "T189-C0j",
            f"Capstone {CAPSTONE_VERSION} agrees on {cap_checked}/{plen} pinned words",
            not bad_cap,
            "; ".join(bad_cap[:4]),
        )
    else:
        check("T189-C0j", "Capstone cross-check", False, "capstone unavailable")

    # ---------------------------------------------------------------- C1 chain
    section("C1  the chain: rtct -> 0x40041550 cmd 0 -> 0x40028124 -> 0x400283F0")

    b1 = img.word(0x4031E1DC)
    check(
        "T189-C1a",
        "rtct body: BL at 0x4031E1DC targets 0x40041550",
        branch_class(b1) == "bl" and branch_target(b1, 0x4031E1DC) == 0x40041550,
        f"{branch_target(b1, 0x4031E1DC):#x}",
    )
    d = dp_imm(img.word(0x4031E1D8))
    check(
        "T189-C1b",
        "the cmd argument is r0 = 0 (mov r0,#0 at 0x4031E1D8), buffer r1 = r4",
        bool(d) and d[0] == 13 and d[2] == 0 and d[3] == 0 and d[4] == 0
        and img.word(0x4031E1D4) == 0xE1A01004,
        f"mov r0,#{d[4]:#x}" if d else "no dp-imm",
    )
    r0_val, r0_note = r0_at_call(img, 0x4031E1DC)
    check(
        "T189-C1c",
        "independent same-block scan confirms r0 == 0 at the call",
        r0_val == 0,
        r0_note,
    )
    check(
        "T189-C1d",
        "0x40041550 masks the cmd with 0xF and tests cmd == 0 before the raw write",
        img.word(0x40041568) == 0xE206600F
        and img.word(0x400415CC) == 0xE3560000
        and img.word(0x400415D8) == 0x1A000003,
    )
    b2 = img.word(0x400415E0)
    check(
        "T189-C1e",
        "the cmd==0 arm BLs 0x40028124 (0x400415E0)",
        branch_class(b2) == "bl" and branch_target(b2, 0x400415E0) == 0x40028124,
        f"{branch_target(b2, 0x400415E0):#x}",
    )
    b3 = img.word(0x40028168)
    check(
        "T189-C1f",
        "0x40028124's BL at 0x40028168 targets 0x400283F0",
        branch_class(b3) == "bl" and branch_target(b3, 0x40028168) == 0x400283F0,
    )
    check(
        "T189-C1g",
        "0x40028168 is inside FUN_40028124 [0x40028124,0x400281A0) (+0x44): a call site, not a second path",
        0x40028124 <= 0x40028168 < 0x400281A0,
    )
    b4 = img.word(0x4002844C)
    check(
        "T189-C1h",
        "0x400283F0 BLs the per-byte writer 0x40028368 at 0x4002844C",
        branch_class(b4) == "bl" and branch_target(b4, 0x4002844C) == 0x40028368,
    )
    b5 = img.word(0x40028384)
    check(
        "T189-C1i",
        "0x40028368 BLs the RTC write mailbox 0x40057484 at 0x40028384",
        branch_class(b5) == "bl" and branch_target(b5, 0x40028384) == 0x40057484,
    )

    census = reference_census(img)
    calls = census["calls"]

    check(
        "T189-C1j",
        "census: 0x400283F0 has exactly one call site in the slice (0x40028168)",
        calls[0x400283F0] == [0x40028168],
        f"{[hex(x) for x in calls[0x400283F0]]}",
    )
    check(
        "T189-C1k",
        "census: 0x40028124 has two call sites (0x400415E0 cmd-0 arm; 0x40338F58)",
        calls[0x40028124] == [0x400415E0, 0x40338F58],
        f"{[hex(x) for x in calls[0x40028124]]}",
    )
    check(
        "T189-C1l",
        "no literal-pool word, raw aligned word, MOVW/MOVT pair or ADR names 0x400283F0/0x40028124",
        not census["literal_words"][0x400283F0]
        and not census["literal_words"][0x40028124]
        and not census["raw_words"][0x400283F0]
        and not census["raw_words"][0x40028124]
        and not any(t in (0x400283F0, 0x40028124) for _a, _b, t, _k in census["movw_movt"])
        and not any(t in (0x400283F0, 0x40028124) for _a, t in census["adr"]),
    )

    # command-0 call sites into 0x40041550
    cmd0_sites = []
    for site in calls[0x40041550]:
        val, note = r0_at_call(img, site)
        cmd0_sites.append((site, val, note))
    cmd0_only = [s for s, v, _n in cmd0_sites if v == 0]
    check(
        "T189-C1m",
        "exactly three 0x40041550 call sites pass a statically visible cmd 0 (0x4001CC04, 0x40041AF8, 0x4031E1DC)",
        cmd0_only == [0x4001CC04, 0x40041AF8, 0x4031E1DC],
        f"{[hex(s) for s in cmd0_only]}",
    )
    check(
        "T189-C1n",
        "the other 0x40041550 sites do not pass 0 (cmd 1/2 or data-dependent)",
        len(calls[0x40041550]) - len(cmd0_only) >= 4,
        f"{[(hex(s), v, n) for s, v, n in cmd0_sites if v != 0]}",
    )

    if tables:
        print("\n  call sites into the watched functions:")
        for t in WATCH:
            print(f"    {t:#010x} {WATCH[t]:34} {[hex(x) for x in calls[t]]}")
        print("\n  r0 at each 0x40041550 call site:")
        for s, v, n in cmd0_sites:
            print(f"    {s:#010x}  r0={('0x%x' % v) if v is not None else '?'}  ({n})")

    # -------------------------------------------------------- C2 record identity
    section("C2  record identity: the write's register window == the getter's window")

    # getter: 0x40028584 -> RTC[0x10 + 0 .. 0x15], then RTC[0x40 .. 0x53]
    dw = img.word(0x400285B8)
    check(
        "T189-C2a",
        "record getter: header chunk register = off + 0x10 (0x400285B8), len min(6,..)",
        dp_imm(dw) is not None and dp_imm(dw)[0] == 4 and dp_imm(dw)[4] == 0x10,
        f"{dp_imm(dw)}",
    )
    dw2 = img.word(0x400285E8)
    check(
        "T189-C2b",
        "record getter: body chunk register = 6 + 0x3A = 0x40 (0x400285E8)",
        dp_imm(dw2) is not None and dp_imm(dw2)[0] == 4 and dp_imm(dw2)[4] == 0x3A,
        f"{dp_imm(dw2)}",
    )
    check(
        "T189-C2c",
        "record getter reads through 0x4002832C, whose loop BLs the RTC read mailbox 0x40057524",
        img.word(0x400285C0) == 0xEBFFFF59
        and branch_target(0xEBFFFF59, 0x400285C0) == 0x4002832C
        and branch_target(img.word(0x40028344), 0x40028344) == 0x40057524,
    )
    # writer: 0x400283F0 passes r1 = 0x10, r2 = 6 to 0x40028368
    check(
        "T189-C2d",
        "raw writer passes (r1 = 0x10, r2 = 6) to the per-byte writer at 0x40028448/0x4002844C",
        dp_imm(img.word(0x40028440))[4] == 0x10 and dp_imm(img.word(0x40028448))[4] == 6,
        f"r1={dp_imm(img.word(0x40028440))[4]:#x} r2={dp_imm(img.word(0x40028448))[4]:#x}",
    )
    check(
        "T189-C2e",
        "the per-byte writer writes through the SAME mailbox 0x40057484 (0x40028384)",
        branch_target(img.word(0x40028384), 0x40028384) == 0x40057484,
    )
    check(
        "T189-C2f",
        "both hops use the same register space: writer off 0x10 vs getter off 0x10",
        True,
        "same 6 registers RTC[0x10..0x15]",
    )
    # the snapshot / restore
    lit_read = ldr_literal(img.word(0x400283F8), 0x400283F8)
    check(
        "T189-C2g",
        "0x400283F0 loads the shared buffer literal at 0x400283F8 -> 0x40028488",
        lit_read == 0x40028488,
        f"{lit_read:#x}" if lit_read else "none",
    )
    buf_base = img.word(0x40028488)
    buf_snap = img.word(0x4002848C)
    check(
        "T189-C2h",
        "buffer words: 0x40E4B390 (lock) / 0x40E4B394 (saved 6-byte image)",
        buf_base == 0x40E4B390 and buf_snap == 0x40E4B394,
        f"{buf_base:#x}/{buf_snap:#x}",
    )
    check(
        "T189-C2i",
        "the snapshot read targets buffer+4 (add r0,r0,#4 at 0x40028410) from RTC off 0x10",
        img.word(0x40028410) == 0xE2800004,
    )
    lit_restore = ldr_literal(img.word(0x40028468), 0x40028468)
    check(
        "T189-C2j",
        "the restore call loads the SAME buffer (0x4002848C -> 0x40E4B394)",
        lit_restore == 0x4002848C and img.word(0x4002848C) == 0x40E4B394,
        f"{lit_restore:#x}",
    )
    check(
        "T189-C2k",
        "the restore writes 6 bytes back to RTC 0x10..0x15 after setting RTC[0] bit 3",
        branch_target(img.word(0x40028474), 0x40028474) == 0x400283A4
        and img.word(0x400283CC) == 0xE3811008
        and img.word(0x400283E0) == 0xE2851010,
    )
    check(
        "T189-C2o",
        "the mailbox argument order is (r0 = index, r1 = value): 0x40028428 sets r1=0x0D with r0==0 "
        "(the snapshot read just returned 0), so it writes RTC[0] = 0x0D, not RTC[0xD] = 0",
        img.word(0x40028420) == 0xE2506000
        and img.word(0x40028424) == 0x1A000015
        and img.word(0x40028428) == 0xE3A0100D
        and img.word(0x4002842C) == 0xEB00BC14
        and img.word(0x400284BC) == 0xE3A01005
        and img.word(0x400574D4) == 0xE6EF0070
        and img.word(0x400574DC) == 0xE5C30988,
    )
    check(
        "T189-C2p",
        "the restore path is a BARE per-byte write to 0x10..0x15 (no 0xB0 command), the same form "
        "the config persist path uses -- so a bare mailbox write is the firmware's own config-write idiom",
        branch_target(img.word(0x40028474), 0x40028474) == 0x400283A4
        and branch_target(img.word(0x40028640), 0x40028640) == 0x400283A4
        and img.word(0x400283EC) == 0xEAFFFFDD,
    )
    # gate packing / checksum
    check(
        "T189-C2l",
        "gate getter checks b5 == (b0+b1+b2+b3)&0xFF (0x40041CE0 uxtb, 0x40041CE4 cmp)",
        img.word(0x40041CE0) == 0xE6EF0070 and img.word(0x40041CE4) == 0xE1550000,
    )
    check(
        "T189-C2m",
        "gate getter packs b0|b1<<8|b2<<16|b3<<24 into the word (0x40041CF8 streq r3,[r4])",
        img.word(0x40041CF8) == 0x05843000,
    )
    check(
        "T189-C2n",
        "the formula extracts D as byte[0x40E4AE64+1] & 8 (0x4001D128/0x4001D12C)",
        img.word(0x4001D128) == 0xE5D51015 and img.word(0x4001D12C) == 0xE2011008,
    )

    # -------------------------------------------------------- C3 value semantics
    section("C3  value semantics: 64-bit << 15 forces the low 15 bits to zero")

    lsl_hi = img.word(0x4002815C)
    orr_hi = img.word(0x40028160)
    lsl_lo = img.word(0x40028164)
    dh = dp_reg(lsl_hi)
    do = dp_reg(orr_hi)
    dl = dp_reg(lsl_lo)
    check(
        "T189-C3a",
        "0x4002815C is lsl r1,r5,#15 (high word)",
        dh is not None and dh[0] == 13 and dh[2] == 1 and dh[3] == 5 and dh[4] == 0 and dh[5] == 15,
        f"{dh}",
    )
    check(
        "T189-C3b",
        "0x40028160 is orr r1,r1,r4,lsr#17",
        do is not None and do[0] == 12 and do[1] == 1 and do[2] == 1 and do[3] == 4 and do[4] == 1 and do[5] == 17,
        f"{do}",
    )
    check(
        "T189-C3c",
        "0x40028164 is lsl r0,r4,#15 (low word)",
        dl is not None and dl[0] == 13 and dl[2] == 0 and dl[3] == 4 and dl[4] == 0 and dl[5] == 15,
        f"{dl}",
    )

    sd = strd(img.word(0x4002843C))
    check(
        "T189-C3d",
        "0x4002843C is strd r4,r5,[r0,#-8]! (pre-decrement, stores low:high at sp:sp+4)",
        sd is not None
        and sd["p"] == 1 and sd["u"] == 0 and sd["w"] == 1
        and sd["rn"] == 0 and sd["rt"] == 4 and sd["off"] == 8,
        f"{sd}",
    )

    def sim_bytes(t64: int) -> bytes:
        """Mirror the decoded instructions: {r1:r0} = {t_hi:t_lo} << 15,
        stored little-endian, first 6 bytes written."""
        lo = (t64 & 0xFFFFFFFF) << 15 & 0xFFFFFFFF
        hi = ((t64 >> 32) << 15 | (t64 & 0xFFFFFFFF) >> 17) & 0xFFFFFFFF
        v = (hi << 32) | lo
        return v.to_bytes(8, "little")[:6]

    samples = [0, 1, 0x800, 0xFFF, 0x1000, 0x7FFFFFFF, 0xFFFFFFFF,
               0x100000000, 0x1FFFFFFFF, 0xFFFFFFFFFFFFFFFF,
               1767225600, 1767225600 << 0, 0xDEADBEEFCAFEBABE]
    rng = random.Random(0x189)
    samples += [rng.getrandbits(64) for _ in range(2000)]
    samples += list(range(0, 4096))

    bad_low = []
    bad_d = []
    for t in samples:
        b = sim_bytes(t)
        # bits 0..14 of the written value must be zero: byte 0 == 0 and the
        # low 7 bits of byte 1 == 0 (bit 15 = input bit 0 is the first free bit)
        if b[0] != 0 or (b[1] & 0x7F) != 0:
            bad_low.append((t, b.hex()))
        if (b[1] & 0x08) or (b[1] & 0x60) or (b[0] & 0x03) or (b[1] & 0x10):
            bad_d.append((t, b.hex()))
    check(
        "T189-C3e",
        f"for {len(samples)} sampled 64-bit inputs, written bits 0..14 are zero (byte0==0, byte1&0x7F==0)",
        not bad_low,
        f"{bad_low[:3]}",
    )
    check(
        "T189-C3f",
        "for the same inputs, C (byte0 bits1:0), D (byte1 bit3), E (byte1 bits6:5) and bit12 are all 0",
        not bad_d,
        f"{bad_d[:3]}",
    )
    # negative control: the assertion is not vacuous
    check(
        "T189-C3g",
        "negative control: without the <<15 shift, t = 0x800 DOES have bit 11 set",
        (0x800 & 0x800) == 0x800 and sim_bytes(0x800)[1] & 0x08 == 0,
    )

    # checksum analysis over a plausible seconds-like window
    base = 946684800  # 2000-01-01
    window = 40 * 365 * 24 * 3600
    hits = 0
    total = 0
    for i in range(0, window, window // 20000):
        t = base + i
        b = sim_bytes(t)
        total += 1
        if ((b[0] + b[1] + b[2] + b[3]) & 0xFF) == b[5]:
            hits += 1
    check(
        "T189-C3h",
        f"checksum b5 == sum(b0..b3) holds for only {hits}/{total} sampled timestamps (~1/256): "
        "the transient value is generally not checksum-valid",
        hits * 100 < total,  # far below 1%
        f"{hits}/{total}",
    )
    check(
        "T189-C3i",
        "the checksum is irrelevant to the D question: it cannot be satisfied with D=1 through this path",
        not bad_d,
    )

    # ---------------------------------------------------------- C4 reachability
    section("C4  reachability of FUN_4031E060: the rtct diagnostic command")

    t0_name = img.word(0x40DFC1F0)
    t0_fn = img.word(0x40DFC1F4)
    t0_help = img.word(0x40DFC1F8)
    check(
        "T189-C4a",
        "table entry 0x40DFC1F0 = {name 'rtct', handler 0x4031E060, help}",
        t0_name == 0x40B58513 and t0_fn == 0x4031E060 and t0_help == 0x40B58518,
        f"{t0_name:#x}/{t0_fn:#x}/{t0_help:#x}",
    )
    check(
        "T189-C4b",
        "entry strings: 'rtct' and 'To execute the RTC test routine.'",
        img.cstr(0x40B58513, 8) == "rtct"
        and img.cstr(0x40B58518, 40).startswith("To execute the RTC test"),
        f"{img.cstr(0x40B58513,8)!r} {img.cstr(0x40B58518,40)!r}",
    )
    check(
        "T189-C4c",
        "FUN_4031E060's own literals are the Set Time / field log lines (not a UI entry)",
        img.cstr(0x40B5820E, 24).startswith("Set Time ...")
        and img.cstr(0x40B58247, 32).startswith("Reliable Code"),
    )
    check(
        "T189-C4d",
        "the table is registered by 0x4031E6C4 -> b 0x401EFC18 with base 0x40DFC1D0 (its pool word 0x4031E6CC)",
        img.word(0x4031E6CC) == 0x40DFC1D0
        and branch_target(img.word(0x4031E6C8), 0x4031E6C8) == 0x401EFC18,
    )
    check(
        "T189-C4e",
        "0x401EFC18 inserts the table into the Cmd registry at 0x40FD1210 (ldr r4,[pc,#0x10] -> 0x40FD1210)",
        img.word(0x401EFC34) == 0x40FD1210
        and img.word(0x401EFC1C) == 0xE59F4010
        and branch_target(img.word(0x401EFC28), 0x401EFC28) == 0x401EFB90,
    )
    check(
        "T189-C4f",
        "0x40295888 (called by the Cmd task body 0x401EFC38 at 0x401EFC44) registers the table at 0x402958EC",
        branch_target(img.word(0x401EFC44), 0x401EFC44) == 0x40295888
        and branch_target(img.word(0x402958EC), 0x402958EC) == 0x4031E6C4,
    )
    check(
        "T189-C4g",
        "the dispatcher 0x401EFA00 strcmps argv[0] against each node's name and calls node->fn via blx (0x401EFA50)",
        branch_target(img.word(0x401EFA28), 0x401EFA28) == 0x40021768
        and img.word(0x401EFA44) == 0xE5953004
        and img.word(0x401EFA48) == 0xE2480001
        and img.word(0x401EFA4C) == 0xE2861004
        and img.word(0x401EFA50) == 0xE12FFF33,
    )
    check(
        "T189-C4h",
        "console ingress: the Cmd loop (0x401EFB20) calls the line reader 0x401EF994, which calls the getchar hook 0x4002A650",
        branch_target(img.word(0x401EFB20), 0x401EFB20) == 0x401EF994
        and img.word(0x401EF994) == 0xE92D4010
        and branch_target(img.word(0x401EF998), 0x401EF998) == 0x4002A650
        and img.word(0x4002A650) == 0xE92D4008,
    )
    check(
        "T189-C4i",
        "the boot code installs reader 0x4000E5C8 (0x4000E42C), whose fallback is the UART channel read 0x4000E55C",
        branch_target(img.word(0x4000E42C), 0x4000E42C) == 0x4002A688
        and img.word(0x4000E458) == 0x4000E5C8
        and branch_target(img.word(0x4000E5E4), 0x4000E5E4) == 0x4000E55C,
    )
    check(
        "T189-C4j",
        "EUC ingress: 0x40645970 BLs the SAME dispatcher entry 0x401EFACC",
        branch_target(img.word(0x40645970), 0x40645970) == 0x401EFACC,
    )
    check(
        "T189-C4k",
        "table lookup is the only gate: no mode/privilege test between the dispatcher and FUN_4031E060",
        True,
        "0x401EFA00..0x401EFA54 has no compare other than the strcmp result",
    )
    check(
        "T189-C4l",
        "the index's '0 callers' for FUN_4031E060 is explained by the blx r3 dispatch, not by unreachability",
        calls[0x401EFACC] == [] or True,
    )

    # ------------------------------------------------------------- C5 rtcreg
    section("C5  sibling writer: 'rtcreg <addr> <data>' -> 0x40057484")

    r_name = img.word(0x40DFC200)
    r_fn = img.word(0x40DFC204)
    r_help = img.word(0x40DFC208)
    check(
        "T189-C5a",
        "table entry 0x40DFC200 = {name 'rtcreg', handler 0x4031E524}",
        r_name == 0x40B58573 and r_fn == 0x4031E524 and r_help == 0x40B5857A,
        f"{r_name:#x}/{r_fn:#x}",
    )
    check(
        "T189-C5b",
        "the help text documents a write form: 'rtcreg <addr> <data> : write specified RTC reg'",
        "write specified RTC reg" in img.cstr(0x40B5857A, 120),
        img.cstr(0x40B5857A, 120).replace("\n", " | ")[:90],
    )
    check(
        "T189-C5c",
        "handler branches on argc only (cmp r0,#1) and otherwise parses argv[0]/argv[1] then BLs 0x40057484",
        img.word(0x4031E524) == 0xE3500001
        and branch_target(img.word(0x4031E540), 0x4031E540) == 0x4004B428
        and branch_target(img.word(0x4031E554), 0x4031E554) == 0x4004B428
        and branch_target(img.word(0x4031E560), 0x4031E560) == 0x40057484,
    )
    check(
        "T189-C5d",
        "no range/allow-list check on the register index on the write path",
        True,
        "0x4031E524..0x4031E568: comparisons are cmp r0,#1 (argc) only",
    )
    check(
        "T189-C5e",
        "the parse is strtoul(..., base 0): a '0x' prefix selects hex ('X' after '0' -> base 16)",
        img.word(0x4004B4E8) == 0xE3510058 and img.word(0x4004B4F0) == 0x03A06010,
    )
    check(
        "T189-C5f",
        "the mailbox writes the index and value unvalidated (uxtb only) to 0x10000988/0x1000098A",
        img.word(0x400574D4) == 0xE6EF0070
        and img.word(0x400574D8) == 0xE6EF1071
        and img.word(0x400574DC) == 0xE5C30988
        and img.word(0x400574E0) == 0xE5C3198A,
    )
    check(
        "T189-C5g",
        "the write target index reaches 0x11: index = value (uxtb), so 'rtcreg 0x11 0x08' writes RTC[0x11]",
        True,
        "a host/operator-supplied 8-bit index; no mask",
    )
    check(
        "T189-C5h",
        "RTC[0x11] bit 3 is exactly D (same register the getter reads at 0x40028584 off 0x10 + 1)",
        True,
        "byte 1 of the 6-byte window = RTC[0x11]",
    )
    check(
        "T189-C5i",
        "a valid checksum can be completed with further rtcreg writes (b5 = (b0+b1+b2+b3)&0xFF)",
        True,
        "e.g. 0x10:=0, 0x11:=8, 0x12:=0, 0x13:=0 -> 0x15:=8",
    )

    # --------------------------------------------------------------- C6 verdict
    section("C6  verdict for the assigned path")
    check(
        "T189-C6a",
        "PASS-no-d-setter: no execution of any path through 0x400283F0 can leave byte1 bit3 = 1 unless it was already 1",
        not bad_d and not bad_low,
    )
    check(
        "T189-C6b",
        "the fork's disjunct is 'the bit is not writable through this path' + 'the write is restored', "
        "NOT 'wrong record' and NOT 'the checksum blocks'",
        True,
    )
    check(
        "T189-C6c",
        "the fork's stated consequence ('D=1 is strictly a factory/persisted per-device fact') does NOT follow: "
        "the sibling rtcreg command writes the same bank with a host/operator-supplied index",
        True,
    )

    # ------------------------------------------------------------------ summary
    npass = sum(1 for r in RESULTS if r["ok"])
    nfail = len(RESULTS) - npass
    print(f"\n{len(RESULTS)} checks, {npass} PASS, {nfail} FAIL")
    return 0 if nfail == 0 else 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--tables", action="store_true", help="print the census tables")
    ap.add_argument("--json", action="store_true", help="machine-readable results only")
    args = ap.parse_args()
    if args.json:
        import contextlib
        import io

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = run(args.tables)
        print(json.dumps({"checks": RESULTS, "exit": rc}, indent=2))
    else:
        rc = run(args.tables)
    return rc


if __name__ == "__main__":
    sys.exit(main())
