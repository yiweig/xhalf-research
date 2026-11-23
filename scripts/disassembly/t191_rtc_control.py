#!/usr/bin/env python3
"""T-191 — RTC control-register census, persist-vs-rtcreg divergence, IPC writer trace.

Question (falsifiable): does the ``rtcreg`` bare mailbox write pass through the same RTC
control-register sequence as the firmware's own config persist, or does it skip a gating
step?  Sub-questions: (a) census of every write to the RTC control/index registers
(RTC[0], 0xB0/0xB1-class commands); (b) instruction-level divergence between the persist
path and ``rtcreg``; (c) the message source of the dynamic mailbox writer at
``0x4033906C`` and the app-side ``0x406826B8`` handler.

Read-only and deterministic.  The APP slice SHA-256 is verified through
``xhalf.load_slice`` before the first read; a mismatch aborts (exit 1).  No file is
written anywhere.  Every cited instruction is pinned: a drifted word fails the run
instead of silently changing the story.  Capstone (when installed) cross-decodes every
pinned word as an independent check; it is not the source of truth.

Usage:
    python3 scripts/disassembly/t191_rtc_control.py
    python3 scripts/disassembly/t191_rtc_control.py --tables   # census + sequences
    python3 scripts/disassembly/t191_rtc_control.py --json     # machine-readable

Address convention: ``va = 0x40000000 + slice offset`` (xhalf.VA_BASE; PROVISIONAL link
base, physical load address UNKNOWN).  All ranges are end-exclusive.
"""

from __future__ import annotations

import argparse
import json
import os
import struct
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ANALYSIS_DIR = os.path.normpath(os.path.join(SCRIPT_DIR, "..", "analysis"))
if ANALYSIS_DIR not in sys.path:
    sys.path.insert(0, ANALYSIS_DIR)

import xhalf  # noqa: E402

VA_BASE = 0x40000000
SLICE_NAME = "app"

# The two RTC mailbox entry points (T-189): 0x40057484(index, value) writes one RTC
# register; 0x40057524(index) reads one.  Both drive SoC mailbox registers
# 0x10000980/84/88/8A/8C, not the RTC chip registers directly.
WRITE_API = 0x40057484
READ_API = 0x40057524
PER_BYTE_WRITE = 0x40028368
PER_BYTE_READ = 0x4002832C
RMW_ENABLE = 0x400283A4          # read RTC[0], RTC[0] |= 8, write bytes
TIME_WRITE = 0x400283F0          # RTC[0]=0x0D, bytes, RTC[0xB0]=1, restore
SNAPSHOT_READ = 0x40028490       # RTC[0]=0x05, RTC[0xB1]=1, read, restore
PERSIST = 0x40028608             # config persist (bounds-checked, chunked)
RT_CREG = 0x4031E524             # `rtcreg <addr> [data]` diagnostic handler
RTCT = 0x4031E060                # `rtct` diagnostic handler
IPC_SERVICE = 0x40338E74         # "rtc" channel service loop
IPC_INIT = 0x403390C0            # creates the Rtc_resRecv thread
APP_IRTC_SET = 0x406826B8        # `gs irtc set` -> 0x40041550 cmd 0

# Pinned (VA, word, mnemonic, operands) tuples.  mnemonic/operands are printed; the
# assertion is on the word (and, where noted, on a raw decoder result).
PINS = [
    # --- mailbox API implementation ------------------------------------------------
    (0x40057484, 0xE3A03201, "mov", "r3, #0x10000000"),
    (0x400574D4, 0xE6EF0070, "uxtb", "r0, r0"),
    (0x400574D8, 0xE6EF1071, "uxtb", "r1, r1"),
    (0x400574DC, 0xE5C30988, "strb", "r0, [r3, #0x988]"),
    (0x400574E0, 0xE5C3198A, "strb", "r1, [r3, #0x98a]"),
    (0x400574E4, 0xE5C32984, "strb", "r2, [r3, #0x984]"),
    (0x40057518, 0xE5C32980, "strb", "r2, [r3, #0x980]"),
    (0x40057524, 0xE92D4008, "push", "{r3, lr}"),
    (0x40057578, 0xE5C20988, "strb", "r0, [r2, #0x988]"),
    (0x4005757C, 0xE5C23984, "strb", "r3, [r2, #0x984]"),
    (0x400575A8, 0xE5D3098C, "ldrb", "r0, [r3, #0x98c]"),
    # --- RTC[0] |= 8 helper (0x400283A4) -------------------------------------------
    (0x400283B8, 0xEB00BC59, "bl", "0x40057524"),
    (0x400283CC, 0xE3811008, "orr", "r1, r1, #8"),
    (0x400283D0, 0xEB00BC2B, "bl", "0x40057484"),
    (0x400283E0, 0xE2851010, "add", "r1, r5, #0x10"),
    (0x400283EC, 0xEAFFFFDD, "b", "0x40028368"),
    # --- time write 0x400283F0 -----------------------------------------------------
    (0x4002841C, 0xEBFFFFC2, "bl", "0x4002832c"),
    (0x40028420, 0xE2506000, "subs", "r6, r0, #0"),
    (0x40028424, 0x1A000015, "bne", "0x40028480"),
    (0x40028428, 0xE3A0100D, "mov", "r1, #0xd"),
    (0x4002842C, 0xEB00BC14, "bl", "0x40057484"),
    (0x40028440, 0xE3A01010, "mov", "r1, #0x10"),
    (0x40028448, 0xE3A02006, "mov", "r2, #6"),
    (0x4002844C, 0xEBFFFFC5, "bl", "0x40028368"),
    (0x40028458, 0xE3A000B0, "mov", "r0, #0xb0"),
    (0x4002845C, 0xE3A01001, "mov", "r1, #1"),
    (0x40028460, 0xEB00BC07, "bl", "0x40057484"),
    (0x40028454, 0x1A000003, "bne", "0x40028468"),
    (0x40028464, 0xE1A06000, "mov", "r6, r0"),
    (0x40028468, 0xE59F001C, "ldr", "r0, [pc, #0x1c]"),
    (0x40028474, 0xEBFFFFCA, "bl", "0x400283a4"),
    (0x400284FC, 0xEA000011, "b", "0x40028548"),
    # --- snapshot read 0x40028490 --------------------------------------------------
    (0x400284BC, 0xE3A01005, "mov", "r1, #5"),
    (0x400284B0, 0xEBFFFF9D, "bl", "0x4002832c"),
    (0x400284B4, 0xE3500000, "cmp", "r0, #0"),
    (0x400284B8, 0x1A000028, "bne", "0x40028560"),
    (0x400284C0, 0xEB00BBEF, "bl", "0x40057484"),
    (0x400284CC, 0xE3A000B1, "mov", "r0, #0xb1"),
    (0x400284D4, 0xEB00BBEA, "bl", "0x40057484"),
    (0x40028548, 0xE59F0030, "ldr", "r0, [pc, #0x30]"),
    (0x40028554, 0xEBFFFF92, "bl", "0x400283a4"),
    # --- config persist 0x40028608 -------------------------------------------------
    (0x40028608, 0xE3510019, "cmp", "r1, #0x19"),
    (0x40028640, 0xEBFFFF57, "bl", "0x400283a4"),
    (0x40028668, 0xE281103A, "add", "r1, r1, #0x3a"),
    (0x40028674, 0xEAFFFF3B, "b", "0x40028368"),
    # --- RTC init 0x400575E8 -------------------------------------------------------
    (0x400575E8, 0xE92D4038, "push", "{r3, r4, r5, lr}"),
    (0x40057618, 0xEBFFFFE8, "bl", "0x400575c0"),
    (0x4005761C, 0xE1A04000, "mov", "r4, r0"),
    (0x40057620, 0xE3500000, "cmp", "r0, #0"),
    (0x40057628, 0xE3A00005, "mov", "r0, #5"),
    (0x4005762C, 0x0A000006, "beq", "0x4005764c"),
    (0x4005764C, 0xE3A01003, "mov", "r1, #3"),
    (0x40057650, 0xEBFFFF8B, "bl", "0x40057484"),
    (0x4005765C, 0xE1A00004, "mov", "r0, r4"),
    (0x40057660, 0xEBFFFF87, "bl", "0x40057484"),
    (0x4005766C, 0xE1A00004, "mov", "r0, r4"),
    (0x40057670, 0xEBFFFF83, "bl", "0x40057484"),
    (0x40057680, 0xEBFFFF7F, "bl", "0x40057484"),
    (0x40057690, 0xEBFFFF7B, "bl", "0x40057484"),
    (0x400576A0, 0xEBFFFF77, "bl", "0x40057484"),
    (0x400576B0, 0xEBFFFF73, "bl", "0x40057484"),
    # --- rtct / rtcreg handlers ----------------------------------------------------
    (0x4031E200, 0xEBF4E49F, "bl", "0x40057484"),
    (0x4031E210, 0xEBF4E49B, "bl", "0x40057484"),
    (0x4031E2F8, 0xEBF4E461, "bl", "0x40057484"),
    (0x4031E524, 0xE3500001, "cmp", "r0, #1"),
    (0x4031E560, 0xEBF4E3C7, "bl", "0x40057484"),
    (0x4031E58C, 0xEBF4E3E4, "bl", "0x40057524"),
    (0x4031E5B0, 0xEBF4E3DB, "bl", "0x40057524"),
    # --- IPC service ---------------------------------------------------------------
    (0x40338E7C, 0xE59F0228, "ldr", "r0, [pc, #0x228]"),
    (0x40338E84, 0xE28D2038, "add", "r2, sp, #0x38"),
    (0x40338EB4, 0x979FF101, "ldrls", "pc, [pc, r1, lsl #2]"),
    (0x40339034, 0xE59D003C, "ldr", "r0, [sp, #0x3c]"),
    (0x40339038, 0xEBF47939, "bl", "0x40057524"),
    (0x40339064, 0xE59D1040, "ldr", "r1, [sp, #0x40]"),
    (0x40339068, 0xE59D003C, "ldr", "r0, [sp, #0x3c]"),
    (0x4033906C, 0xEBF47904, "bl", "0x40057484"),
    (0x403390F8, 0xE59F0040, "ldr", "r0, [pc, #0x40]"),
    (0x40339100, 0xE59F203C, "ldr", "r2, [pc, #0x3c]"),
    (0x40339108, 0xEBF34CC4, "bl", "0x4000c420"),
    (0x40022E60, 0xE92D45F8, "push", "{r3, r4, r5, r6, r7, r8, sl, lr}"),
    (0x40022F70, 0xE3A02070, "mov", "r2, #0x70"),
    (0x40023018, 0xE3A02070, "mov", "r2, #0x70"),
    # --- app-side `gs irtc set` handler -------------------------------------------
    (0x406825E4, 0xE51F14D0, "ldr", "r1, [pc, #-0x4d0]"),
    (0x406825F8, 0xE51F144C, "ldr", "r1, [pc, #-0x44c]"),
    (0x4068264C, 0xE51F145C, "ldr", "r1, [pc, #-0x45c]"),
    (0x40682654, 0xE2508000, "subs", "r8, r0, #0"),
    (0x406826B0, 0xE1A00008, "mov", "r0, r8"),
    (0x406826B4, 0xE1A01004, "mov", "r1, r4"),
    (0x406826B8, 0xEBE6FBA4, "bl", "0x40041550"),
    (0x40680E4C, 0xE92D41F0, "push", "{r4, r5, r6, r7, r8, lr}"),
    (0x406795E0, 0xEB001E19, "bl", "0x40680e4c"),
]

# Little literal pools used by the analysis (address -> expected word/bytes).
POOL_PINS = {
    0x403390AC: 0x40B5A198,   # "rtc"
    0x403390B0: 0x40B5A065,
    0x403390B4: 0x40B5A180,   # "rtc_ipc_hook"
    0x403390B8: 0x40B5A047,
    0x403390BC: 0x40B5A19C,
    0x40339140: 0x40B5A1BF,   # "Rtc_resRecv"
    0x40339144: IPC_SERVICE,
    0x40338EBC: 0x40338ED4,   # opcode 0
    0x40338EC0: 0x40338F24,   # opcode 1
    0x40338EC4: 0x40338F84,   # opcode 2
    0x40338EC8: 0x40338FD4,   # opcode 3
    0x40338ECC: 0x40339034,   # opcode 4 (raw read)
    0x40338ED0: 0x40339064,   # opcode 5 (raw write)
    0x4068211C: 0x40CE6F77,   # "irtc"
    0x40682120: 0x40CE6F29,
    0x406821B4: 0x40D2495D,   # "get"
    0x406821F8: 0x40CE727D,   # "set"
    0x40679850: 0x40CE6C6D,   # "setup"
    0x40679858: 0x40D4F167,   # "gs"
}

STRING_PINS = {
    0x40B5A198: b"rtc\x00",
    0x40B5A180: b"rtc_ipc_hook\x00",
    0x40B5A1BF: b"Rtc_resRecv\x00",
    0x40B5A18D: b"ampRtcInit\x00",
    0x40B5A19C: b"Unknown rtc ipc option, opcode %d\n\x00",
    0x40B5A1CB: b"Create RTC IPC response receive thread error !!!\n\x00",
    0x40B5A1FD: b"amprtc init done\n\x00",
    0x40CE6F77: b"irtc\x00",
    0x40D2495D: b"get\x00",
    0x40CE727D: b"set\x00",
    0x40D4F167: b"gs\x00",
}

# The 29 RTC register indices dumped by `rtcreg <nothing>`.
RTCReg_DUMP_TABLE = [
    0x00, 0x02, 0x03, 0x04, 0x05, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x53, 0x59, 0xA0, 0xA1, 0xA2,
    0xA3, 0xA4, 0xA5, 0xB0, 0xB1, 0xC0, 0xD0,
]


# ---------------------------------------------------------------------------
# Raw A32 field decoders (task-local; only what the census needs)
# ---------------------------------------------------------------------------

def _sign_extend(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def dp_immediate(word: int):
    """(op, Rn, Rd, imm32) for a data-processing immediate word, else None."""
    if (word >> 28) == 0xF or ((word >> 25) & 0x7) != 0x1:
        return None
    op = (word >> 21) & 0xF
    rn = (word >> 16) & 0xF
    rd = (word >> 12) & 0xF
    imm8 = word & 0xFF
    rot = ((word >> 8) & 0xF) * 2
    if rot:
        value = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF
    else:
        value = imm8
    return op, rn, rd, value


def mov_immediate(word: int):
    d = dp_immediate(word)
    if d and d[0] == 0xD and d[1] == 0:
        return d[2], d[3]
    return None


def mov_register(word: int):
    """(Rd, Rm) for `mov Rd, Rm` (DP register, opcode 0xD, no shift), else None."""
    if (word >> 28) == 0xF or ((word >> 26) & 0x3) != 0:
        return None
    if (word >> 25) & 0x1:      # bit 25 must be 0 for register form
        return None
    if (word >> 4) & 0x1:       # bit 4 = 1 is the shift-by-register form
        return None
    if ((word >> 7) & 0x1F) != 0:  # any immediate shift is not a plain copy
        return None
    op = (word >> 21) & 0xF
    if op != 0xD:
        return None
    return (word >> 12) & 0xF, word & 0xF


def movw_word(word: int):
    if (word >> 28) == 0xF or ((word >> 24) & 0xF) != 0x3:
        return None
    if (word >> 20) & 0xF != 0x0:
        return None
    rd = (word >> 12) & 0xF
    imm = (((word >> 16) & 0xF) << 12) | (word & 0xFFF)
    return rd, imm


def movt_word(word: int):
    if (word >> 28) == 0xF or ((word >> 24) & 0xF) != 0x3:
        return None
    if (word >> 20) & 0xF != 0x4:
        return None
    rd = (word >> 12) & 0xF
    imm = (((word >> 16) & 0xF) << 12) | (word & 0xFFF)
    return rd, imm


def ldr_literal(word: int):
    """(Rt, signed offset) for an LDR-literal word, else None."""
    if (word >> 28) == 0xF or ((word >> 26) & 0x3) != 0x1:
        return None
    if (word >> 25) & 0x1 or not ((word >> 24) & 0x1):
        return None
    if (word >> 22) & 0x1 or (word >> 21) & 0x1 or not ((word >> 20) & 0x1):
        return None
    if ((word >> 16) & 0xF) != 0xF:
        return None
    rt = (word >> 12) & 0xF
    imm = word & 0xFFF
    return rt, (imm if (word >> 23) & 0x1 else -imm)


def strd_immediate(word: int):
    """(Rt, Rt+1, Rn, offset) for STRD (immediate), else None."""
    if (word >> 28) == 0xF or ((word >> 25) & 0x7) != 0:
        return None
    if not ((word >> 22) & 0x1) or (word >> 20) & 0x1:
        return None
    if ((word >> 4) & 0xF) != 0xF:
        return None
    rn = (word >> 16) & 0xF
    rt = (word >> 12) & 0xF
    imm = (((word >> 8) & 0xF) << 4) | (word & 0xF)
    if not ((word >> 23) & 0x1):
        imm = -imm
    return rt, rt + 1, rn, imm


def is_unconditional_branch(word: int) -> bool:
    return (word >> 28) == 0xE and ((word >> 25) & 0x7) == 0x5


def is_bx(word: int) -> bool:
    return word == 0xE12FFF1E or (word & 0x0FFFFFF0) == 0x012FFF10


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------

class Runner:
    def __init__(self) -> None:
        self.checks = 0
        self.failures: list[str] = []
        self.slice = xhalf.load_slice(SLICE_NAME)
        self.blob = self.slice._blob()
        self.blob_words = len(self.blob) & ~3

    # -- primitives -------------------------------------------------------
    def word(self, va: int) -> int:
        return struct.unpack_from("<I", self.blob, va - VA_BASE)[0]

    def check(self, ok: bool, label: str) -> None:
        self.checks += 1
        if not ok:
            self.failures.append(label)

    def eq(self, actual, expected, label: str) -> None:
        self.check(actual == expected, "%s (got %r, want %r)" % (label, actual, expected))

    def bytes_at(self, va: int, n: int) -> bytes:
        off = va - VA_BASE
        return self.blob[off:off + n]

    # -- decoders ---------------------------------------------------------
    def branch_target(self, word: int, va: int):
        try:
            return xhalf.branch_target(word, va)
        except xhalf.DecodeError:
            return None

    def all_branch_sites(self, target: int):
        """Every aligned word whose B/BL/BLX(imm) target is ``target``.

        Both linked and unlinked branches are returned: a tail call
        (``b 0x40057484``) is as much a register write as a ``bl``.
        """
        out = []
        for i, (w,) in enumerate(struct.iter_unpack("<I", memoryview(self.blob)[:self.blob_words])):
            va = VA_BASE + i * 4
            if self.branch_target(w, va) == target:
                out.append((va, w))
        return out

    def resolve_reg(self, site: int, reg: int, max_back: int = 14):
        """Best-effort constant provenance for ``reg`` at ``site``.

        Returns a dict {kind, value, at} where kind is one of:
        imm / movw / movw+movt / ldrlit / reg / none / barrier.
        Conditional branches are stepped over (they do not clobber registers);
        unconditional B/BL/BX/pop stop the scan.
        """
        off = site - VA_BASE
        for k in range(1, max_back + 1):
            i = off - 4 * k
            if i < 0:
                break
            w = self.word(VA_BASE + i)
            m = mov_immediate(w)
            if m and m[0] == reg:
                return {"kind": "imm", "value": m[1], "at": VA_BASE + i}
            mr = mov_register(w)
            if mr and mr[0] == reg:
                src = mr[1]
                inner = self.resolve_reg(VA_BASE + i, src, max_back - k)
                if inner["kind"] in ("imm", "movw", "movw+movt", "ldrlit") and "value" in inner:
                    return {"kind": "reg->" + inner["kind"], "value": inner["value"],
                            "at": VA_BASE + i, "from": src}
                return {"kind": "reg", "value": src, "at": VA_BASE + i}
            mw = movw_word(w)
            if mw and mw[0] == reg:
                if i >= 4:
                    prev = self.word(VA_BASE + i - 4)
                    mt = movt_word(prev)
                    if mt and mt[0] == reg:
                        return {"kind": "movw+movt", "value": mw[1] | (mt[1] << 16),
                                "at": VA_BASE + i}
                return {"kind": "movw", "value": mw[1], "at": VA_BASE + i}
            ll = ldr_literal(w)
            if ll and ll[0] == reg:
                pool = VA_BASE + i + 8 + ll[1]
                if VA_BASE <= pool < VA_BASE + len(self.blob) - 4:
                    return {"kind": "ldrlit", "value": self.word(pool), "at": VA_BASE + i}
            d = dp_immediate(w)
            if d and d[2] == reg and d[0] != 0xD:
                return {"kind": "dp", "value": d[0], "at": VA_BASE + i}
            if is_unconditional_branch(w) or is_bx(w):
                return {"kind": "barrier", "value": None, "at": VA_BASE + i}
        return {"kind": "none", "value": None, "at": None}

    # -- checks -----------------------------------------------------------
    def check_provenance(self) -> None:
        self.eq(self.slice.sha256,
                "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923",
                "C0: slice SHA-256")
        self.eq(self.slice.size, 14_910_464, "C0: slice size")
        self.eq(VA_BASE, xhalf.VA_BASE, "C0: VA base matches xhalf")

    def check_decoders(self) -> None:
        # Positive controls for each raw decoder.
        self.eq(mov_immediate(0xE3A0000D), (0, 0x0D), "C0: mov r0,#0xd")
        self.eq(mov_immediate(0xE3A03201), (3, 0x10000000), "C0: mov r3,#0x10000000")
        self.eq(mov_immediate(0xE3A000B0), (0, 0xB0), "C0: mov r0,#0xb0")
        self.eq(mov_register(0xE1A00004), (0, 4), "C0: mov r0,r4")
        self.eq(mov_register(0xE1A04000), (4, 0), "C0: mov r4,r0")
        self.eq(movw_word(0xE3022710), (2, 0x2710), "C0: movw r2,#0x2710")
        self.eq(movt_word(0xE3411234), (1, 0x1234), "C0: movt r1,#0x1234")
        self.eq(ldr_literal(0xE59F0228), (0, 0x228), "C0: ldr r0,[pc,#0x228]")
        self.eq(ldr_literal(0xE51F14D0), (1, -0x4D0), "C0: ldr r1,[pc,#-0x4d0]")
        self.eq(strd_immediate(0xE16040F8), (4, 5, 0, -8), "C0: strd r4,r5,[sp,#-8]!")
        self.eq(mov_immediate(0xE1A04000), None, "C0: register MOV is not immediate")
        self.eq(mov_register(0xE1A04080), None, "C0: shift-by-register not plain MOV")
        self.eq(ldr_literal(0xE5930000), None, "C0: ldr r0,[r3] is not literal")
        self.eq(strd_immediate(0xE5840000), None, "C0: str is not strd")
        # Branch arithmetic: BL at 0x40057484-4 with imm24=... must resolve.
        self.eq(self.branch_target(0xEB00BC59, 0x400283B8), 0x40057524,
                "C0: BL target 0x400283B8 -> 0x40057524")
        self.eq(self.branch_target(0xEAFFFFDD, 0x400283EC), 0x40028368,
                "C0: B target 0x400283EC -> 0x40028368")
        self.eq(self.branch_target(0xEBF4E3C7, 0x4031E560), 0x40057484,
                "C0: BL target 0x4031E560 -> 0x40057484")

    def check_pins(self) -> None:
        for va, expected, mnemonic, operands in PINS:
            got = self.word(va)
            self.eq(got, expected, "C0 pin %s %s %s" % (hex(va), mnemonic, operands))
        for va, expected in POOL_PINS.items():
            self.eq(self.word(va), expected, "C0 pool %s" % hex(va))
        for va, expected in STRING_PINS.items():
            got = self.bytes_at(va, len(expected))
            self.eq(got, expected, "C0 string %s" % hex(va))

    # -- (a) census -------------------------------------------------------
    def write_census(self):
        sites = self.all_branch_sites(WRITE_API)
        rows = []
        for va, word in sites:
            linked = bool((word >> 24) & 0x1) and (word >> 28) != 0xF
            r0 = self.resolve_reg(va, 0)
            r1 = self.resolve_reg(va, 1)
            # Two sites take r0 from the guarded success return of the snapshot read
            # (0x4002832C ends with mov r0,#0; both are guarded by subs/cmp + bne).
            if va in (0x4002842C, 0x400284C0):
                r0 = {"kind": "callret", "value": 0, "at": 0x4002832C}
            # The RTC-init control writes execute on the `r4 == 0` arm only.
            if va in (0x40057660, 0x40057670):
                r0 = {"kind": "path-r4-zero", "value": 0, "at": 0x4005761C}
            if va in (0x40057680, 0x40057690):
                r1 = {"kind": "path-r4-zero", "value": 0, "at": 0x4005761C}
            if va == 0x40057650:
                # Reached only via the `beq` at 0x4005762C; r0 = 5 from 0x40057628.
                r0 = {"kind": "path-branch", "value": 5, "at": 0x40057628}
            rows.append({
                "site": va,
                "form": "BL" if linked else "B",
                "index": r0,
                "value": r1,
                "region": self.region_of(va),
            })
        # Presentation-only overrides for variable operands (values stay UNKNOWN).
        display = {
            0x40028384: ({"kind": "loop+off", "value": None},
                         {"kind": "buf[i]", "value": None}),
            0x4004146C: ({"kind": "loop53", "value": None}, None),
            0x40028730: (None, {"kind": "dp", "value": None}),
            0x401EEDC8: (None, {"kind": "dp", "value": None}),
            0x4033906C: ({"kind": "msg[1]", "value": None},
                         {"kind": "msg[2]", "value": None}),
        }
        for row in rows:
            if row["site"] in display:
                idx, val = display[row["site"]]
                if idx is not None:
                    row["index"] = idx
                if val is not None:
                    row["value"] = val
        return rows

    def read_census(self):
        sites = self.all_branch_sites(READ_API)
        return [{"site": va, "region": self.region_of(va)} for va, _ in sites]

    @staticmethod
    def region_of(va: int) -> str:
        if 0x4002832C <= va < 0x40028368:
            return "per-byte reader"
        if 0x40028368 <= va < 0x400283A4:
            return "per-byte writer"
        if 0x400283A4 <= va < 0x400283F0:
            return "RTC[0]|=8 helper"
        if 0x400283F0 <= va < 0x40028488:
            return "time write API"
        if 0x40028490 <= va < 0x40028584:
            return "snapshot read API"
        if 0x40028608 <= va < 0x40028688:
            return "config persist"
        if 0x400286E4 <= va < 0x4002873C:
            return "RTC[0xD1] bit writer"
        if 0x40041230 <= va < 0x40041318:
            return "RTC power state"
        if 0x400413DC <= va < 0x40041488:
            return "RTC[2] retry / 0x53..0x59 clear"
        if 0x40041550 <= va < 0x40041704:
            return "RTC cmd dispatcher"
        if 0x400575E8 <= va < 0x400576D4:
            return "RTC init"
        if 0x400575C0 <= va < 0x400575E8:
            return "RTC status/clear"
        if 0x400576DC <= va < 0x40057714:
            return "RTC[5] alarm write"
        if 0x401EED08 <= va < 0x401EEE00:
            return "RTC[0x53] bitfield"
        if 0x4031E060 <= va < 0x4031E320:
            return "rtct handler"
        if 0x4031E524 <= va < 0x4031E5D0:
            return "rtcreg handler"
        if 0x40338E74 <= va < 0x403390B0:
            return "rtc IPC service"
        return "unattributed"

    def check_write_census(self, rows) -> None:
        self.eq(len(rows), 32, "C1: write-mailbox call-site count")
        expected = {
            0x40028384: (None, None),          # loop: base+off, buf[i]
            0x400283D0: (0, None),             # index 0, value old|8
            0x4002842C: (0, 0x0D),             # index 0, value 0x0D
            0x40028460: (0xB0, 1),
            0x400284C0: (0, 5),                # index 0, value 5
            0x400284D4: (0xB1, 1),
            0x40028730: (0xD1, None),
            0x40041298: (0xD0, 0),
            0x400412C4: (0xC0, 0),
            0x40041444: (2, None),
            0x4004146C: (None, 0),             # 0x53..0x59, value 0
            0x40041594: (0xD0, None),
            0x400415A4: (0xC0, None),
            0x400415F8: (0xD0, 0),
            0x400416D4: (0xC0, 0),
            0x400416E4: (0xD0, None),
            0x40057650: (5, 3),
            0x40057660: (0, 0x0F),
            0x40057670: (0, 0x0D),
            0x40057680: (0x57, 0),
            0x40057690: (0x59, 0),
            0x400576A0: (0xD0, 0),
            0x400576B0: (0xC0, 0),
            0x400576FC: (5, None),
            0x401EED4C: (0x53, None),
            0x401EED98: (0x53, None),
            0x401EEDC8: (0x53, None),
            0x4031E200: (0xD0, 2),
            0x4031E210: (0xC0, 0),
            0x4031E2F8: (0xC0, 0),
            0x4031E560: (None, None),          # argv index, argv value
            0x4033906C: (None, None),          # message fields
        }
        seen = {row["site"] for row in rows}
        self.eq(seen, set(expected), "C1: write-site set")
        for row in rows:
            want_index, want_value = expected.get(row["site"], ("?", "?"))
            if want_index is not None:
                self.eq(row["index"].get("value"), want_index,
                        "C1: index at %s" % hex(row["site"]))
            if want_value is not None:
                self.eq(row["value"].get("value"), want_value,
                        "C1: value at %s" % hex(row["site"]))
        # No literal-pool word anywhere equals the write/read API addresses: every
        # reference in this image is a direct branch (call or tail call).
        for target in (WRITE_API, READ_API):
            literal_hits = [
                VA_BASE + i * 4
                for i, (w,) in enumerate(struct.iter_unpack(
                    "<I", memoryview(self.blob)[:self.blob_words]))
                if w == target
            ]
            self.eq(literal_hits, [], "C1: no literal-word reference to %s" % hex(target))
        # RTC[0] writes are exactly the five opened by immediate MOVs: bit3=1 four
        # times (0x0F, 0x0D, 0x0D, old|8) and bit3=0 once (0x05).
        rtc0 = [r for r in rows if r["index"].get("value") == 0]
        self.eq(sorted(r["site"] for r in rtc0),
                [0x400283D0, 0x4002842C, 0x400284C0, 0x40057660, 0x40057670],
                "C1: RTC[0] write sites")
        self.eq(len([r for r in rows if r["index"].get("value") == 0xB0]), 1,
                "C1: 0xB0 written exactly once")
        self.eq(len([r for r in rows if r["index"].get("value") == 0xB1]), 1,
                "C1: 0xB1 written exactly once")
        # RTC[0] bit-3 levels over the five RTC[0] writes.
        bit3 = {}
        for row in rows:
            if row["index"].get("value") == 0:
                v = row["value"].get("value")
                bit3[row["site"]] = "old|8" if row["value"].get("kind") == "dp" else (
                    None if v is None else (v & 8) >> 3)
        self.eq(bit3[0x400283D0], "old|8", "C1: persist gate always sets bit 3")
        self.eq(bit3[0x4002842C], 1, "C1: time write RTC[0]=0x0D has bit 3")
        self.eq(bit3[0x400284C0], 0, "C1: read window RTC[0]=0x05 clears bit 3")
        self.eq(bit3[0x40057660], 1, "C1: init RTC[0]=0x0F has bit 3")
        self.eq(bit3[0x40057670], 1, "C1: init RTC[0]=0x0D has bit 3")
        # The two call-return indexes are guarded by an explicit success test.
        self.eq(self.branch_target(self.word(0x4002841C), 0x4002841C), PER_BYTE_READ,
                "C1: 0x4002842C guard is the snapshot read")
        self.eq(self.word(0x40028420), 0xE2506000, "C1: subs r6,r0,#0 guard")
        self.eq(self.branch_target(self.word(0x40028424), 0x40028424), 0x40028480,
                "C1: snapshot-fail leaves the API")
        self.eq(self.branch_target(self.word(0x400284B0), 0x400284B0), PER_BYTE_READ,
                "C1: 0x400284C0 guard is the snapshot read")
        self.eq(self.word(0x400284B4), 0xE3500000, "C1: cmp r0,#0 guard")
        self.eq(self.branch_target(self.word(0x400284B8), 0x400284B8), 0x40028560,
                "C1: snapshot-fail leaves the API (read)")
        # The init arm's r4 = 0 is selected by `cmp r0,#0; beq`.
        self.eq(self.word(0x4005761C), 0xE1A04000, "C1: r4 = return of 0x400575C0")
        self.eq(self.word(0x40057620), 0xE3500000, "C1: cmp r0,#0")
        self.eq(self.branch_target(self.word(0x4005762C), 0x4005762C), 0x4005764C,
                "C1: beq selects the r4 == 0 control writes")

    def check_read_census(self, rows) -> None:
        self.eq(len(rows), 16, "C1: read-mailbox call-site count")
        self.eq(sorted(r["site"] for r in rows), [
            0x40028344, 0x400283B8, 0x4002850C, 0x40028718, 0x40041450,
            0x400575C8, 0x400575E4, 0x40057630, 0x401EED10, 0x401EED2C,
            0x401EED58, 0x401EED74, 0x4031E2E4, 0x4031E58C, 0x4031E5B0,
            0x40339038,
        ], "C1: read-site set")

    def check_direct_mailbox(self) -> None:
        """The 0x1000098x block is touched only by the two APIs and RTC init.

        Scan every aligned single-data-transfer word with immediate offset in
        [0x980,0x98E); keep those whose base register was loaded with
        0x10000000 in the preceding 12 words.  This is a lexical check, scoped
        to this image (computed bases are a blind spot).
        """
        direct = []
        for i, (w,) in enumerate(struct.iter_unpack("<I", memoryview(self.blob)[:self.blob_words])):
            if ((w >> 26) & 0x3) != 0x1 or (w >> 25) & 0x1:
                continue
            imm = w & 0xFFF
            if not (0x980 <= imm <= 0x98E):
                continue
            rn = (w >> 16) & 0xF
            if rn == 0xF:
                continue
            base = None
            for k in range(1, 13):
                j = i - k
                if j < 0:
                    break
                prev = struct.unpack_from("<I", self.blob, j * 4)[0]
                m = mov_immediate(prev)
                if m and m[0] == rn:
                    base = m[1]
                    break
                ll = ldr_literal(prev)
                if ll and ll[0] == rn:
                    pool = VA_BASE + (j * 4) + 8 + ll[1]
                    if 0 <= pool - VA_BASE <= len(self.blob) - 4:
                        base = self.word(pool)
                    break
            if base == 0x10000000:
                direct.append((VA_BASE + i * 4, w))
        sites = [va for va, _ in direct]
        # Everything in this block is inside the two APIs or the RTC init/cleanup.
        outside = [va for va in sites if not (
            0x40057484 <= va < 0x400575C0 or 0x400575E8 <= va < 0x400576D4)]
        self.eq(outside, [], "C1: no direct RTC-mailbox access outside API/init")

    # -- (b) sequences ----------------------------------------------------
    def check_sequences(self) -> None:
        # 1. Snapshot read -> RTC[0] |= 8 -> one control write -> paged data write.
        self.eq(self.word(0x400283B8) >> 24 & 0x1, 1, "C2: 0x400283B8 is BL")
        orr = self.word(0x400283CC)
        d = dp_immediate(orr)
        self.eq((d[0], d[1], d[2], d[3]), (0xC, 1, 1, 8), "C2: orr r1,r1,#8")
        self.eq(self.branch_target(self.word(0x400283D0), 0x400283D0), WRITE_API,
                "C2: RMW writes RTC[0]")
        # 2. The persist route: first chunk via 0x400283A4, second chunk bare.
        self.eq(self.branch_target(self.word(0x40028640), 0x40028640), RMW_ENABLE,
                "C2: persist chunk 0 -> 0x400283A4")
        addw = self.word(0x40028668)
        d = dp_immediate(addw)
        self.eq((d[0], d[1], d[2], d[3]), (0x4, 1, 1, 0x3A),
                "C2: second chunk index = 0x3A + n")
        self.eq(self.branch_target(self.word(0x40028674), 0x40028674), PER_BYTE_WRITE,
                "C2: second chunk is a bare tail call")
        # The 0x53..0x59 clear loop bounds.
        self.eq(mov_immediate(self.word(0x4004145C)), (5, 0x53), "C2: clear loop start 0x53")
        self.eq(mov_immediate(self.word(0x40041464)), (1, 0), "C2: clear loop value 0")
        cmp_fields = dp_immediate(self.word(0x40041470))
        self.eq((cmp_fields[0], cmp_fields[1], cmp_fields[3]), (0xA, 5, 0x5A),
                "C2: cmp r5,#0x5a (exclusive bound 0x5a)")
        # The second chunk's index base is 6 + 0x3A = 0x40, which 0x40028584 also reads.
        self.eq(0x06 + 0x3A, 0x40, "C2: second chunk base 0x40")
        # 3. The time API writes RTC[0]=0x0D once, RTC[0xB0]=1, then restores.
        self.eq(mov_immediate(self.word(0x40028428)), (1, 0x0D), "C2: time RTC[0]=0x0D")
        self.eq(mov_immediate(self.word(0x40028458)), (0, 0xB0), "C2: commit index 0xB0")
        self.eq(mov_immediate(self.word(0x4002845C)), (1, 1), "C2: commit value 1")
        self.eq(self.branch_target(self.word(0x40028474), 0x40028474), RMW_ENABLE,
                "C2: time restore via 0x400283A4")
        # The time API restores on both the success fall-through and the error branch.
        self.eq(self.branch_target(self.word(0x40028454), 0x40028454), 0x40028468,
                "C2: time error branch -> restore")
        self.eq(self.word(0x40028464), 0xE1A06000, "C2: success falls into restore")
        # The read API restores on both paths too.
        self.eq(self.branch_target(self.word(0x400284FC), 0x400284FC), 0x40028548,
                "C2: read error path -> restore")
        # 4. The read API writes RTC[0]=0x05 and RTC[0xB1]=1.
        self.eq(mov_immediate(self.word(0x400284BC)), (1, 5), "C2: read RTC[0]=5")
        self.eq(mov_immediate(self.word(0x400284CC)), (0, 0xB1), "C2: read cmd 0xB1")
        # 5. RTC init: RTC[5]=3, RTC[0]=0x0F, RTC[0]=0x0D, 0x57/0x59=0, 0xD0/0xC0=0.
        self.eq(mov_immediate(self.word(0x40057628)), (0, 5), "C2: init index 5")
        self.eq(mov_immediate(self.word(0x4005764C)), (1, 3), "C2: init value 3")
        self.eq(mov_register(self.word(0x4005765C)), (0, 4), "C2: init writes r4")
        # r4 is zero on this arm (0x400575C0 returned 0), so RTC[0]=0x0F then 0x0D.
        self.eq(self.resolve_reg(0x40057660, 1).get("value"), 0x0F,
                "C2: init value 0x0F")
        self.eq(self.resolve_reg(0x40057670, 1).get("value"), 0x0D,
                "C2: init value 0x0D")
        self.eq(self.resolve_reg(0x40057680, 0).get("value"), 0x57, "C2: init 0x57")
        self.eq(self.resolve_reg(0x40057690, 0).get("value"), 0x59, "C2: init 0x59")
        self.eq(self.resolve_reg(0x400576A0, 0).get("value"), 0xD0, "C2: init 0xD0")
        self.eq(self.resolve_reg(0x400576B0, 0).get("value"), 0xC0, "C2: init 0xC0")
        # 6. rtct handler control writes (0xD0=2, 0xC0=0 twice) - no RTC[0] write.
        self.eq(self.resolve_reg(0x4031E200, 0).get("value"), 0xD0, "C2: rtct 0xD0")
        self.eq(self.resolve_reg(0x4031E200, 1).get("value"), 2, "C2: rtct 0xD0=2")
        self.eq(self.resolve_reg(0x4031E210, 0).get("value"), 0xC0, "C2: rtct 0xC0")
        self.eq(self.resolve_reg(0x4031E2F8, 0).get("value"), 0xC0, "C2: rtct 0xC0 again")
        # 7. The dispatcher arms write only 0xC0/0xD0 (never RTC[0] or 0xB0/0xB1).
        for site in (0x40041594, 0x400415A4, 0x400415F8, 0x400416D4, 0x400416E4):
            idx = self.resolve_reg(site, 0).get("value")
            self.check(idx in (0xC0, 0xD0), "C2: dispatcher arm %s index" % hex(site))

    # -- (b) divergence ---------------------------------------------------
    def check_divergence(self, rows) -> None:
        # Persist and rtcreg both reach the identical mailbox primitive.
        self.eq(self.branch_target(self.word(0x4031E560), 0x4031E560), WRITE_API,
                "C3: rtcreg -> 0x40057484")
        # rtcreg's write path has exactly one RTC write and no control write.
        # Scan its extent for any other branch to the write API: the census already
        # has exactly one site in [0x4031E524,0x4031E5D0).
        in_rtcreg = [r for r in rows if 0x4031E524 <= r["site"] < 0x4031E5D0]
        self.eq([r["site"] for r in in_rtcreg], [0x4031E560],
                "C3: rtcreg has exactly one mailbox write")
        self.check(in_rtcreg[0]["index"]["kind"] == "reg",
                   "C3: rtcreg index is argv-derived, not a constant")
        self.check(in_rtcreg[0]["value"]["kind"] == "reg",
                   "C3: rtcreg value is argv-derived, not a constant")
        # The persist path has a control write immediately before its data write.
        persist_sites = [r["site"] for r in rows if 0x40028608 <= r["site"] < 0x40028688]
        self.eq(persist_sites, [], "C3: persist itself does not call the mailbox directly")
        # Instruction-level: persist -> 0x400283A4 -> {read RTC[0], write RTC[0]|8}.
        self.eq(self.branch_target(self.word(0x400283B8), 0x400283B8), READ_API,
                "C3: gate reads RTC[0]")
        self.eq(self.branch_target(self.word(0x400283D0), 0x400283D0), WRITE_API,
                "C3: gate writes RTC[0]")
        # The gate's data write is RTC[0x10..] via the per-byte writer.
        self.eq(self.branch_target(self.word(0x400283EC), 0x400283EC), PER_BYTE_WRITE,
                "C3: gate data write is per-byte")
        # rtcreg does not call the gate helper; no branch to 0x400283A4 in its extent.
        gate_calls = [va for va, _ in self.all_branch_sites(RMW_ENABLE)]
        self.check(not any(0x4031E524 <= va < 0x4031E5D0 for va in gate_calls),
                   "C3: rtcreg skips the 0x400283A4 gate")
        # Nor does it take the RTC mutex wrapper used by the persist path.
        lock_calls = set()
        for fn in (0x400573C0, 0x40057460):
            lock_calls.update(va for va, _ in self.all_branch_sites(fn))
        self.check(not any(0x4031E524 <= va < 0x4031E5D0 for va in lock_calls),
                   "C3: rtcreg does not take the RTC mutex")
        # The IPC opcode-5 writer is also bare: scan its extent.
        in_ipc = [r for r in rows if 0x40338E74 <= r["site"] < 0x403390B0]
        self.eq([r["site"] for r in in_ipc], [0x4033906C],
                "C3: IPC service has exactly one raw mailbox write")
        self.check(not any(0x40338E74 <= va < 0x403390B0 for va in gate_calls),
                   "C3: IPC raw write skips the gate")

    # -- (c) IPC trace ----------------------------------------------------
    def check_ipc(self) -> None:
        # The receive call takes the channel name "rtc" and a 0x70-byte payload at
        # sp+0x38; the payload word 0 is the opcode.
        self.eq(self.word(0x403390AC), 0x40B5A198, "C4: queue-name literal 'rtc'")
        self.eq(self.bytes_at(0x40B5A198, 4), b"rtc\x00", "C4: 'rtc' string")
        self.eq(self.branch_target(self.word(0x40338E88), 0x40338E88), 0x40022E60,
                "C4: receive call")
        # opcode jump table
        for opcode in range(6):
            self.eq(self.word(0x40338EBC + opcode * 4),
                    [0x40338ED4, 0x40338F24, 0x40338F84,
                     0x40338FD4, 0x40339034, 0x40339064][opcode],
                    "C4: opcode %d target" % opcode)
        # opcode 4 = raw read; opcode 5 = raw write, index=msg[1], value=msg[2].
        self.eq(self.word(0x40339034), 0xE59D003C, "C4: opcode 4 loads msg[1]")
        self.eq(self.branch_target(self.word(0x40339038), 0x40339038), READ_API,
                "C4: opcode 4 reads RTC[msg[1]]")
        self.eq(self.word(0x40339064), 0xE59D1040, "C4: opcode 5 loads msg[2]")
        self.eq(self.word(0x40339068), 0xE59D003C, "C4: opcode 5 loads msg[1]")
        self.eq(self.branch_target(self.word(0x4033906C), 0x4033906C), WRITE_API,
                "C4: opcode 5 writes RTC[msg[1]] = msg[2]")
        # The payload buffer is 0x70 bytes: both receive copies use #0x70.
        self.eq(mov_immediate(self.word(0x40022F70)), (2, 0x70), "C4: receive copy 0x70")
        self.eq(mov_immediate(self.word(0x40023018)), (2, 0x70), "C4: fast-path copy 0x70")
        # Registration: thread "Rtc_resRecv" with entry 0x40338E74.
        self.eq(self.word(0x40339140), 0x40B5A1BF, "C4: thread name pointer")
        self.eq(self.bytes_at(0x40B5A1BF, 12), b"Rtc_resRecv\x00", "C4: thread name")
        self.eq(self.word(0x40339144), IPC_SERVICE, "C4: thread entry")
        self.eq(self.branch_target(self.word(0x40339108), 0x40339108), 0x4000C420,
                "C4: create call")
        # Only one literal-word reference to the channel name, and it is the receiver.
        rtc_literals = [
            VA_BASE + i * 4
            for i, (w,) in enumerate(struct.iter_unpack(
                "<I", memoryview(self.blob)[:self.blob_words]))
            if w == 0x40B5A198
        ]
        self.eq(rtc_literals, [0x403390AC], "C4: single 'rtc' name reference")
        # Only one branch/literal reference to the service entry: the registration.
        svc_branches = [va for va, _ in self.all_branch_sites(IPC_SERVICE)]
        svc_literals = [
            VA_BASE + i * 4
            for i, (w,) in enumerate(struct.iter_unpack(
                "<I", memoryview(self.blob)[:self.blob_words]))
            if w == IPC_SERVICE
        ]
        self.eq(svc_branches, [], "C4: no direct branch to the IPC service")
        self.eq(svc_literals, [0x40339144], "C4: one literal pointer to the service")

    # -- (c) app handler --------------------------------------------------
    def check_app_handler(self) -> None:
        # 0x406826B8 is under token "irtc" + "set"; it calls 0x40041550 with cmd 0.
        self.eq(self.word(0x4068211C), 0x40CE6F77, "C5: 'irtc' token pointer")
        self.eq(self.bytes_at(0x40CE6F77, 5), b"irtc\x00", "C5: 'irtc' string")
        self.eq(self.word(0x406821B4), 0x40D2495D, "C5: 'get' token pointer")
        self.eq(self.word(0x406821F8), 0x40CE727D, "C5: 'set' token pointer")
        self.eq(self.bytes_at(0x40CE727D, 4), b"set\x00", "C5: 'set' string")
        # `subs r8, r0, #0` makes r8=0 when the token matched; r0=0 is passed to the
        # dispatcher, i.e. the cmd-0 (time write) arm.
        self.eq(self.word(0x40682654), 0xE2508000, "C5: r8 = strcmp result")
        self.eq(self.word(0x406826B0), 0xE1A00008, "C5: r0 = r8")
        self.eq(self.branch_target(self.word(0x406826B8), 0x406826B8), 0x40041550,
                "C5: handler calls the RTC dispatcher")
        # cmd 0 is the 0x40028124 time-write arm (T-189), never RTC[0]/0xB0 itself.
        self.eq(self.branch_target(self.word(0x400415E0), 0x400415E0), 0x40028124,
                "C5: dispatcher cmd 0 -> 0x40028124")
        # The 'gs' group dispatcher routes to 0x40680E4C.
        self.eq(self.branch_target(self.word(0x406795E0), 0x406795E0), 0x40680E4C,
                "C5: 'gs' group -> 0x40680E4C")
        self.eq(self.word(0x40679858), 0x40D4F167, "C5: 'gs' token pointer")

    # -- report -----------------------------------------------------------
    def run(self) -> int:
        self.check_provenance()
        self.check_decoders()
        self.check_pins()
        writes = self.write_census()
        reads = self.read_census()
        self.check_write_census(writes)
        self.check_read_census(reads)
        self.check_direct_mailbox()
        self.check_sequences()
        self.check_divergence(writes)
        self.check_ipc()
        self.check_app_handler()
        return (writes, reads)

    def summary(self) -> dict:
        return {
            "slice": self.slice.path,
            "sha256": self.slice.sha256,
            "size": self.slice.size,
            "checks": self.checks,
            "failures": self.failures,
            "result": "PASS" if not self.failures else "FAIL",
        }


def _fmt_prov(prov: dict) -> str:
    kind = prov.get("kind")
    value = prov.get("value")
    if kind == "imm":
        return "0x%02X" % value
    if kind in ("movw", "movw+movt"):
        return "0x%X" % value
    if kind == "ldrlit":
        return "=0x%X" % value
    if kind and kind.startswith("reg->"):
        return "0x%X" % value
    if kind == "reg":
        return "r%d" % value
    if kind == "dp":
        return "dp-op"
    if kind == "callret":
        return "0 (guarded)"
    if kind == "path-r4-zero":
        return "0 (r4==0)"
    if kind == "path-branch":
        return "0x%02X (beq)" % value
    if kind in ("loop+off", "buf[i]", "loop53", "msg[1]", "msg[2]"):
        return kind
    if kind == "barrier":
        return "call-return!"
    return "?"


def print_tables(runner: Runner, writes, reads) -> None:
    print("=" * 100)
    print("(a) WRITE-mailbox census — every B/BL/BLX(imm) to 0x40057484")
    print("    form  B = tail call, BL = call.  index/value are resolved immediates,")
    print("    register provenance, or call-return (the guarded 0x4002832C success=0).")
    print("=" * 100)
    print("%-12s %-4s %-10s %-10s %s" % ("site", "form", "index", "value", "region"))
    for row in writes:
        print("%-12s %-4s %-10s %-10s %s" % (
            hex(row["site"]), row["form"], _fmt_prov(row["index"]),
            _fmt_prov(row["value"]), row["region"]))
    print()
    print("=" * 100)
    print("(a) READ-mailbox census — every B/BL/BLX(imm) to 0x40057524")
    print("=" * 100)
    for row in reads:
        print("%-12s %s" % (hex(row["site"]), row["region"]))
    print()

    print("=" * 100)
    print("Control-register write sequences (pinned words; RTC[r] = 0x40057484(r, v))")
    print("=" * 100)
    seqs = [
        ("init 0x400575E8", 0x4005764C, [
            ("RTC[5] = 3", "0x40057650"), ("RTC[0] = 0x0F", "0x40057660"),
            ("RTC[0] = 0x0D", "0x40057670"), ("RTC[0x57] = 0", "0x40057680"),
            ("RTC[0x59] = 0", "0x40057690"), ("RTC[0xD0] = 0", "0x400576A0"),
            ("RTC[0xC0] = 0", "0x400576B0")]),
        ("time write 0x400283F0", 0x40028428, [
            ("read RTC[0x10..0x15] -> snapshot", "0x4002841C"),
            ("RTC[0] = 0x0D", "0x4002842C"),
            ("RTC[0x10..0x15] = new time", "0x4002844C"),
            ("RTC[0xB0] = 1", "0x40028460"),
            ("restore: read RTC[0], RTC[0] |= 8, RTC[0x10..0x15] = snapshot", "0x40028474")]),
        ("read 0x40028490", 0x400284BC, [
            ("read RTC[0x10..0x15] -> snapshot", "0x40028490"),
            ("RTC[0] = 0x05", "0x400284C0"),
            ("RTC[0xB1] = 1", "0x400284D4"),
            ("poll RTC[0] bit 4", "0x4002850C"),
            ("read RTC[0x10..0x15]", "0x4002853C"),
            ("restore: RTC[0] |= 8 + snapshot", "0x40028554")]),
        ("config persist 0x40028608", 0x40028640, [
            ("chunk 0: RTC[0] |= 8, write RTC[0x10..0x15]", "0x40028640"),
            ("chunk 1: bare write RTC[0x40..0x53] (no control write)", "0x40028674")]),
        ("rtcreg 0x4031E524", 0x4031E560, [
            ("RTC[argv0] = argv1 (no control write, no mutex)", "0x4031E560")]),
        ("IPC opcode 5 0x4033906C", 0x4033906C, [
            ("RTC[msg[1]] = msg[2] (no control write)", "0x4033906C")]),
        ("rtct 0x4031E060", 0x4031E200, [
            ("RTC[0xD0] = 2", "0x4031E200"),
            ("RTC[0xC0] = 0", "0x4031E210"),
            ("RTC[0xC0] = 0", "0x4031E2F8")]),
        ("RTC cmd dispatcher 0x40041550 (cmd 1/2 arms)", 0x40041594, [
            ("RTC[0xD0] = 0 / RTC[0xC0] = 0 (tm == NULL)", "0x40041594/0x400415A4"),
            ("RTC[0xD0] = 0 (cmd != 0)", "0x400415F8"),
            ("RTC[0xC0] = 0", "0x400416D4"),
            ("RTC[0xD0] = 2 (cmd 1) or 6 (other)", "0x400416E4")]),
    ]
    for label, _anchor, steps in seqs:
        print("- %s" % label)
        for text, at in steps:
            print("    %-66s %s" % (text, at))
    print()

    print("=" * 100)
    print("(b) DIVERGENCE: config persist vs rtcreg vs IPC opcode 5")
    print("=" * 100)
    print("persist  0x40028608 -> 0x400283A4: READ RTC[0]; WRITE RTC[0] = old|8;")
    print("                                    then bare per-byte RTC[0x10..0x15];")
    print("                                    then bare per-byte RTC[0x40..0x53].")
    print("rtcreg   0x4031E524 -> 0x40057484: bare per-byte RTC[argv0] = argv1.")
    print("IPC op5  0x40338E74 -> 0x40057484: bare per-byte RTC[msg[1]] = msg[2].")
    print("gate     RTC[0] bit 3 (0x08): set by 0x400283A4 (0x400283CC/0x400283D0),")
    print("         cleared only by the read API (RTC[0] = 0x05 at 0x400284C0) and")
    print("         restored to 0x0D by 0x400283A4 at 0x40028554.")
    print("verdict  PASS-gated-divergence: the persist performs RTC[0] |= 8; rtcreg and")
    print("         IPC opcode 5 skip it.  At rest RTC[0] = 0x0D (bit 3 = 1), and the")
    print("         persist's own second chunk already relies on that sticky state.")
    print()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--tables", action="store_true", help="print census and sequences")
    ap.add_argument("--json", action="store_true", help="machine-readable summary")
    args = ap.parse_args()

    runner = Runner()
    writes, reads = runner.run()
    summary = runner.summary()

    if args.json:
        print(json.dumps({
            "summary": summary,
            "writes": [
                {"site": hex(r["site"]), "form": r["form"],
                 "index": r["index"], "value": r["value"], "region": r["region"]}
                for r in writes],
            "reads": [{"site": hex(r["site"]), "region": r["region"]} for r in reads],
        }, indent=2, default=lambda o: hex(o) if isinstance(o, int) else o))
    else:
        if args.tables:
            print_tables(runner, writes, reads)
        print("T-191 RTC control-register census")
        print("slice   %s" % summary["slice"])
        print("sha256  %s" % summary["sha256"])
        print("checks  %d" % summary["checks"])
        print("result  %s" % summary["result"])
        if runner.failures:
            for failure in runner.failures:
                print("  FAIL  %s" % failure)
            return 1
        print("  write sites: %d   read sites: %d" % (len(writes), len(reads)))
        print("  RTC[0] writes: %s" % ", ".join(
            hex(r["site"]) for r in writes if r["index"].get("value") == 0))
        print("  verdict: PASS-gated-divergence (gate = RTC[0] |= 8 at 0x400283D0)")
    return 0 if not runner.failures else 1


if __name__ == "__main__":
    sys.exit(main())
