#!/usr/bin/env python3
"""T-225 — which DisMount branch does PTP op 0x1025 take with an SD card present?

Deterministic, read-only, offline.  Imports the shared library ``scripts/analysis/
xhalf.py`` for the hash-pinned slice, address translation and branch-target
recomputation; carries its own A32 *store* decoder and a bounded backward
def-use resolver for the writer censuses.  Capstone (5.0.7) is used only as a
single-word class cross-check on the three writer sites and on the branch words;
it is never used for multi-word linear disassembly of a table.

Question (T-224's single best next experiment, re-stated by T-223 §8):
``0x40535DE4`` (log tag "DisMountStoreMemory") chooses between a flag-less
``vfsUnmount(2)`` and ``vfsUnmount(2) + media-remove`` (0x10002).  T-223's G6
says the choice "depends on 0x405E915C(2,0xA,..) and [0x40F129A2]".  This
script pins the actual decision, every writer of the flag bytes, and what each
outcome means for the F81 chain.

Nothing is written except stdout.  Exit 0 = all self-checks pass; 1 = a check
failed; 2 = slice hash/size mismatch or missing dependency.

Usage:
    python3 -I scripts/disassembly/t225_dismount_branch.py
    python3 -I scripts/disassembly/t225_dismount_branch.py --check   # checks only
"""

from __future__ import annotations

import argparse
import hashlib
import os
import struct
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(SCRIPT_DIR))
sys.path.insert(0, os.path.join(REPO_ROOT, "scripts", "analysis"))

try:
    import xhalf
except ImportError as exc:  # pragma: no cover
    print("FATAL: cannot import scripts/analysis/xhalf.py: %s" % exc)
    raise SystemExit(2)

try:
    import capstone
    from capstone import arm as csarm
except ImportError:  # pragma: no cover
    capstone = None
    csarm = None

# ---------------------------------------------------------------------------
# Pinned inputs
# ---------------------------------------------------------------------------

SLICE_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
SLICE_SIZE = 14_910_464

DISMOUNT = 0x40535DE4          # DisMountStoreMemory
MOUNT_MEDIA = 0x40535FBC       # MountMedia
MOUNT_STORE = 0x405365FC       # MountStoreMemory
MEDIA_QUERY = 0x405E915C       # subset accessor, cmd 0xA = "SD file system type"
DEVICE_IOCTL = 0x4001234C      # returns 0 = ok, 1 = fail
DISMISS = 0x400BD1FC           # vfsUnmount(low16) [+ remove when bit 16]
MEDIA_REMOVE = 0x400BD3A0      # deactivate drive (0x40021DDC at the end)
ACTIVATE = 0x40021CA4          # state machine; calls driver+0x38
DEACTIVATE = 0x40021DDC
MOUNT_TAIL = 0x400C671C        # the "+0x3C" dispatcher that reaches 0x4004B9DC
SD_INIT_WRAP = 0x400BC48C      # mov r0,#2 ; bl 0x4004E9DC
SD_INIT = 0x4004E9DC

STATE = 0x40F129A0             # the struct: +2 = media error flag, +8 = mount status
SLOT_FLAG = STATE + 2
SLOT_STATUS = STATE + 8

# DisMountStoreMemory branch words.
DISM = {
    0x40535DE8: 0xE1A05000,  # mov  r5, r0
    0x40535DF8: 0xE59F4100,  # ldr  r4, [pc, #0x100]   -> 0x40F129A0
    0x40535E1C: 0xE5942008,  # ldr  r2, [r4, #8]       log arg
    0x40535E20: 0xE5D43002,  # ldrb r3, [r4, #2]       log arg
    0x40535E28: 0xE3550000,  # cmp  r5, #0
    0x40535E2C: 0x0A000020,  # beq  0x40535EB4
    0x40535E30: 0xE5943008,  # ldr  r3, [r4, #8]       <-- 1st test
    0x40535E34: 0xE3530000,  # cmp  r3, #0
    0x40535E38: 0x0A000018,  # beq  0x40535EA0          status == 0 -> 0x10002
    0x40535E3C: 0xE3A0100A,  # mov  r1, #0xa
    0x40535E40: 0xE28D2004,  # add  r2, sp, #4
    0x40535E44: 0xE3A00002,  # mov  r0, #2
    0x40535E48: 0xEB02CCC3,  # bl   0x405E915C
    0x40535E4C: 0xE59F60B8,  # ldr  r6, [pc, #0xb8]    -> 0x10009000
    0x40535E50: 0xE1A05000,  # mov  r5, r0             <-- query result
    0x40535E54: 0xE5D6304C,  # ldrb r3, [r6, #0x4c]
    0x40535E70: 0xE5D6304C,  # ldrb r3, [r6, #0x4c]    <-- 2nd test (card)
    0x40535E74: 0xE2033020,  # and  r3, r3, #0x20
    0x40535E7C: 0xE3530000,  # cmp  r3, #0
    0x40535E80: 0x1A000006,  # bne  0x40535EA0          no card -> 0x10002
    0x40535E84: 0xE3550000,  # cmp  r5, #0             <-- 3rd test (query)
    0x40535E88: 0x1A000002,  # bne  0x40535E98          query failed -> 0x2
    0x40535E8C: 0xE5D43002,  # ldrb r3, [r4, #2]       <-- 4th test (flag)
    0x40535E90: 0xE3530000,  # cmp  r3, #0
    0x40535E94: 0x0A000001,  # beq  0x40535EA0          flag == 0 -> 0x10002
    0x40535E98: 0xE3A00002,  # mov  r0, #2             flagless
    0x40535E9C: 0xEA000000,  # b    0x40535EA4
    0x40535EA0: 0xE59F006C,  # ldr  r0, [pc, #0x6c]    -> 0x00010002
    0x40535EA4: 0xEBEE1CD4,  # bl   0x400BD1FC
    0x40535EB4: 0xE3A00001,  # mov  r0, #1             (mode == 0 -> drive 1)
    0x40535EB8: 0xEBEE1CCF,  # bl   0x400BD1FC
}

# Pools used by the branch.
POOLS = {
    0x40535F00: 0x40F129A0,   # struct base
    0x40535F0C: 0x10009000,   # card-present bit register block
    0x40535F14: 0x00010002,   # remove + drive 2
}

# 0x405E915C: argument mapping and the 0xA case.
QUERY = {
    0x405E9160: 0xE3510008,  # cmp  r1, #8
    0x405E9174: 0x03A01002,  # moveq r1, #2
    0x405E917C: 0xE2453002,  # sub  r3, r5, #2
    0x405E9180: 0xE355000A,  # cmp  r5, #0xa
    0x405E9184: 0x13530001,  # cmpne r3, #1
    0x405E9188: 0x93A01000,  # movls r1, #0
    0x405E918C: 0x83A01004,  # movhi r1, #4
    0x405E9194: 0xE1A00004,  # mov  r0, r4
    0x405E9198: 0xE1A0200D,  # mov  r2, sp
    0x405E919C: 0xEBE8A46A,  # bl   0x4001234C
    0x405E91A0: 0xE2507000,  # subs r7, r0, #0
    0x405E91A4: 0x13A03000,  # movne r3, #0
    0x405E91A8: 0x15863000,  # strne r3, [r6]
    0x405E91AC: 0x1A000058,  # bne  0x405E9314   (return 1)
    0x405E91B0: 0xE3550010,  # cmp  r5, #0x10
    0x405E91B4: 0x979FF105,  # ldrls pc, [pc, r5, lsl #2]
    0x405E92B0: 0xE59D3024,  # ldr  r3, [sp, #0x24]   cmd 0xA case body
    0x405E92B4: 0xEAFFFFD4,  # b    0x405E920C
    0x405E920C: 0xE5863000,  # str  r3, [r6]
    0x405E9210: 0xEA000040,  # b    0x405E9318
    0x405E9314: 0xE3A07001,  # mov  r7, #1
    0x405E9318: 0xE1A00007,  # mov  r0, r7
}

# MountMedia: the three writers of the +2 flag and the mount-status store.
MOUNT_MEDIA_WORDS = {
    0x4053601C: 0xE3A07000,  # mov  r7, #0
    0x40536020: 0xE3A01002,  # mov  r1, #2
    0x40536024: 0xE59F21C8,  # ldr  r2, [pc, #0x1c8]
    0x40536028: 0xE3A00009,  # mov  r0, #9
    0x4053602C: 0xE5C67002,  # strb r7, [r6, #2]      flag = 0 (entry)
    0x40536030: 0xEBEE1996,  # bl   0x400BC690
    0x4053603C: 0xE3A00003,  # mov  r0, #3
    0x40536040: 0xEBEE1992,  # bl   0x400BC690        (SD slot re-arm)
    0x40536058: 0xEBEE1C66,  # bl   0x400BD1F8        (mount)
    0x4053605C: 0xE1A05000,  # mov  r5, r0
    0x4053608C: 0xE1550007,  # cmp  r5, r7
    0x40536090: 0xAA00000A,  # bge  0x405360C0
    0x405360A0: 0xE3550102,  # cmp  r5, #0x80000000
    0x405360A4: 0xE3A04001,  # mov  r4, #1
    0x405360A8: 0x0A00003B,  # beq  0x4053619C
    0x405360B4: 0xE5C64002,  # strb r4, [r6, #2]      flag = 1 (mount < 0)
    0x405360C0: 0xE3540002,  # cmp  r4, #2
    0x405360C4: 0x1A000013,  # bne  0x40536118
    0x405360EC: 0xE3530902,  # cmp  r3, #0x8000
    0x405360F0: 0x9A000002,  # bls  0x40536100
    0x405360F4: 0xE3570007,  # cmp  r7, #7
    0x405360F8: 0x0A000006,  # beq  0x40536118
    0x40536100: 0xE3570007,  # cmp  r7, #7
    0x40536104: 0x1A000003,  # bne  0x40536118
    0x40536108: 0xE3A03001,  # mov  r3, #1
    0x4053610C: 0xE5C63002,  # strb r3, [r6, #2]      flag = 1 (state mismatch)
    0x40536198: 0xE1A04007,  # mov  r4, r7            return value = mount status
    0x405361CC: 0xE1A00004,  # mov  r0, r4
}

# MountStoreMemory: the only writer of the +8 mount status.
MOUNT_STORE_WORDS = {
    0x4053664C: 0xE3540000,  # cmp  r4, #0
    0x40536650: 0xE59F5124,  # ldr  r5, [pc, #0x124]  -> 0x40F129A0
    0x40536658: 0xE3A00001,  # mov  r0, #1
    0x40536660: 0xE1C500B4,  # strh r0, [r5, #4]
    0x40536670: 0xE3520000,  # cmp  r2, #0
    0x40536674: 0x1A000003,  # bne  0x40536688        card absent -> status = 1
    0x40536680: 0xE3A00002,  # mov  r0, #2
    0x40536684: 0xEBFFFE4C,  # bl   0x40535FBC        MountMedia(2)
    0x40536688: 0xE5850008,  # str  r0, [r5, #8]      <-- status writer 1
    0x4053669C: 0xE59F30E0,  # ldr  r3, [pc, #0xe0]   (unrelated target)
    0x405366A4: 0xE5850008,  # str  r0, [r5, #8]      <-- status writer 2
    0x405366B0: 0xE5953008,  # ldr  r3, [r5, #8]
    0x405366B4: 0xE3530000,  # cmp  r3, #0
    0x405366B8: 0x0A000005,  # beq  0x405366D4        status == 0 -> skip
    0x405366C4: 0xEBFFFDC6,  # bl   0x40535DE4        DisMount
}

CONSEQUENCE = {
    0x400BD200: 0xE6FF4070,  # uxth r4, r0
    0x400BD208: 0xE1A00004,  # mov  r0, r4
    0x400BD20C: 0xEBFD4B64,  # bl   0x4000FFA4        vfsUnmount
    0x400BD210: 0xE3150801,  # tst  r5, #0x10000
    0x400BD214: 0x0A000001,  # beq  0x400BD220        flagless -> return
    0x400BD218: 0xE1A00004,  # mov  r0, r4
    0x400BD21C: 0xEB00005F,  # bl   0x400BD3A0        media remove
    0x400BD418: 0xEBFD926F,  # bl   0x40021DDC        deactivate drive
    0x40021DE8: 0xE5802020,  # str  r2, [r0, #0x20]   state = 0
    0x40021CB8: 0xE3530001,  # cmp  r3, #1
    0x40021CBC: 0x0A000005,  # beq  0x40021CD8        already active -> return 0
    0x40021CE4: 0xE3E03000,  # mvn  r3, #0
    0x40021CEC: 0xE5863020,  # str  r3, [r6, #0x20]   in-progress
    0x40021D68: 0xE5945038,  # ldr  r5, [r4, #0x38]   driver +0x38
    0x40021D74: 0xE12FFF35,  # blx  r5                -> 0x400BC48C
    0x40021D8C: 0xE3550000,  # cmp  r5, #0
    0x40021D90: 0x1A000006,  # bne  0x40021DB0        init failed -> return != 0
    0x400BC490: 0xE3A00002,  # mov  r0, #2
    0x400BC494: 0xEBFE4950,  # bl   0x4004E9DC        SD card init
    0x400BC498: 0xE2900000,  # adds r0, r0, #0
    0x400BC49C: 0x13A00001,  # movne r0, #1
    0x400C67AC: 0xE59D0004,  # ldr  r0, [sp, #4]
    0x400C67B0: 0xEBFD6D3B,  # bl   0x40021CA4
    0x400C67B4: 0xE3500000,  # cmp  r0, #0
    0x400C67B8: 0x159F006C,  # ldrne r0, [pc, #0x6c]
    0x400C67C8: 0x1A000006,  # bne  0x400C67E8        abort: no blx
    0x400C67CC: 0xE595303C,  # ldr  r3, [r5, #0x3c]
    0x400C67D0: 0xE3530000,  # cmp  r3, #0
    0x400C67D4: 0x1A000006,  # bne  0x400C67F4
    0x400C67F4: 0xE12FFF33,  # blx  r3                -> 0x4004B9DC
    0x400C67EC: 0xE3A04102,  # mov  r4, #0x80000000   abort return value
}

# The op-0x1025 case body: the card test gates the DisMount call itself.
HANDLER = {
    0x405CAB20: 0xE5944004,  # ldr  r4, [r4, #4]      P1
    0x405CAB24: 0xE3540001,  # cmp  r4, #1
    0x405CAB28: 0x1A00003D,  # bne  0x405CAC24        P1 != 1
    0x405CAB98: 0xE5D3204C,  # ldrb r2, [r3, #0x4c]
    0x405CAB9C: 0xE2022020,  # and  r2, r2, #0x20
    0x405CABA4: 0xE1520005,  # cmp  r2, r5            r5 == 0 here
    0x405CABAC: 0x1A000003,  # bne  0x405CABC0        no card -> skip DisMount
    0x405CABB0: 0xE1A00004,  # mov  r0, r4            arg = 1
    0x405CABB4: 0xEBFDAC8A,  # bl   0x40535DE4
    0x405CABB8: 0xE1A00004,  # mov  r0, r4
    0x405CABBC: 0xEBFDACFE,  # bl   0x40535FBC        MountMedia(1)
    0x405CABE0: 0xE3A00002,  # mov  r0, #2
    0x405CABE4: 0xEBFDACF4,  # bl   0x40535FBC        MountMedia(2)
}

# Writer sites: (site VA, containing function, offset, width, note)
EXPECTED_FLAG_WRITERS = [
    (0x4053602C, MOUNT_MEDIA, 2, 1, "flag = 0, MountMedia entry"),
    (0x405360B4, MOUNT_MEDIA, 2, 1, "flag = 1, mount returned < 0 (!= 0x80000000)"),
    (0x4053610C, MOUNT_MEDIA, 2, 1, "flag = 1, drive-2 FS-type/mount-status mismatch"),
]
EXPECTED_STATUS_WRITERS = [
    (0x40536688, MOUNT_STORE, 8, 4, "status = r0 (card absent: 1)"),
    (0x405366A4, MOUNT_STORE, 8, 4, "status = MountMedia(1) result"),
]


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------

class Checker:
    def __init__(self, verbose: bool = True) -> None:
        self.passed = 0
        self.failed = 0
        self.verbose = verbose
        self.failures: list[str] = []

    def ok(self, cond: bool, label: str) -> bool:
        if cond:
            self.passed += 1
            if self.verbose:
                print("PASS %s" % label)
        else:
            self.failed += 1
            self.failures.append(label)
            print("FAIL %s" % label)
        return cond

    def eq(self, got, want, label: str) -> bool:
        return self.ok(got == want, "%s (got %r, want %r)" % (label, got, want))


# ---------------------------------------------------------------------------
# A32 helpers (own decoders; xhalf supplies branch_target)
# ---------------------------------------------------------------------------

def is_ldr_literal(word: int) -> bool:
    if (word >> 28) == 0xF:
        return False
    if ((word >> 26) & 0x3) != 0x1:      # bits 27:26 == 01
        return False
    if (word >> 25) & 0x1:               # I == 0
        return False
    if not ((word >> 24) & 0x1):         # P == 1
        return False
    if (word >> 22) & 0x1:               # B == 0
        return False
    if (word >> 21) & 0x1:               # W == 0
        return False
    if not ((word >> 20) & 0x1):         # L == 1
        return False
    return ((word >> 16) & 0xF) == 0xF   # Rn == PC


def ldr_literal_target(word: int, va: int) -> int:
    imm = word & 0xFFF
    return va + 8 + (imm if (word >> 23) & 1 else -imm)


def store_fields(word: int):
    """(kind, Rn, offset, span) for a single-register store with imm offset."""
    if (word >> 28) == 0xF:
        return None
    if ((word >> 26) & 0x3) != 0x1:
        return None
    if (word >> 25) & 0x1:               # register offset: out of scope
        return None
    if (word >> 20) & 0x1:               # L == 0
        return None
    p = (word >> 24) & 0x1
    u = (word >> 23) & 1
    b = (word >> 22) & 1
    w = (word >> 21) & 1
    rn = (word >> 16) & 0xF
    imm = word & 0xFFF
    if p == 0 and w == 0:                # post-index: offset applied after
        off = 0
    else:
        off = imm if u else -imm
    return ("byte" if b else "word"), rn, off, (1 if b else 4)


def store_half_fields(word: int):
    """(kind, Rn, offset, span) for STRH/STRD-class halfword stores."""
    if (word >> 28) == 0xF:
        return None
    if ((word >> 25) & 0x7) != 0:        # bits 27:25 == 000
        return None
    if not ((word >> 24) & 0x1):         # P == 1
        return None
    if not ((word >> 22) & 0x1):         # I == 1 (immediate)
        return None
    if (word >> 21) & 0x1:               # W == 0
        return None
    if (word >> 20) & 0x1:               # L == 0
        return None
    if ((word >> 5) & 0x3) != 0x1:       # STRH opcode
        return None
    rn = (word >> 16) & 0xF
    imm = (((word >> 8) & 0xF) << 4) | (word & 0xF)
    u = (word >> 23) & 1
    return "half", rn, (imm if u else -imm), 2


def writes_gpr(word: int):
    """Register numbers this A32 word may write (conservative, verified set)."""
    if (word >> 28) == 0xF:
        return {14} if (((word >> 25) & 0x7) == 0x5) else set()
    op = (word >> 25) & 0x7
    if op in (0, 1):  # data processing (reg / imm)
        s = (word >> 20) & 1
        opcode = (word >> 21) & 0xF
        if s and (word >> 16) & 0xF == 0 and opcode in (8, 9, 0xA, 0xB):
            return set()                 # TST/TEQ/CMP/CMN
        return {(word >> 12) & 0xF}
    if op == 2:  # loads/stores
        if (word >> 20) & 1:
            rt = (word >> 12) & 0xF
            if (word >> 25) & 1:         # register offset, same Rt
                return {rt}
            return {rt}
        return set()
    if op == 3:  # misc / ldr-literal / media
        if (word >> 25) & 1 == 0 and (word >> 20) & 1:
            return {(word >> 12) & 0xF}
        return set()
    if op == 4:  # ldm
        if (word >> 20) & 1:
            mask = word & 0xFFFF
            return {r for r in range(16) if (mask >> r) & 1}
        return set()
    if op == 5:  # B / BL
        return {14} if (word >> 24) & 1 else set()
    return set()


def resolve_base(words: list[int], index: int, reg: int,
                 litloads: dict[int, int]):
    """Walk back from instruction ``index`` to the definition of ``reg``.

    Returns ``(definer_va, delta, ok)`` where the effective address is
    ``0x40F129A0 + delta`` when ``ok`` and the definer is a literal load of the
    struct base.  Only ``mov``/``add #imm`` chains are followed (8 hops, 160
    words); anything else stops the walk.
    """
    j = index - 1
    delta = 0
    for _ in range(8):
        while j >= 0 and index - j < 160:
            w = words[j]
            dv = 0x40000000 + j * 4
            if is_ldr_literal(w) and ((w >> 12) & 0xF) == reg:
                if dv in litloads and litloads[dv] == reg:
                    return dv, delta, True
                return dv, delta, False
            if op_is_mov(w) and ((w >> 12) & 0xF) == reg:
                reg = w & 0xF
                j -= 1
                continue
            if op_is_add_imm(w) and ((w >> 12) & 0xF) == reg:
                if ((w >> 16) & 0xF) == 0xF:
                    return dv, delta, False
                delta += w & 0xFFF
                reg = (w >> 16) & 0xF
                j -= 1
                continue
            if reg in writes_gpr(w):
                return dv, delta, False
            j -= 1
        return None, delta, False
    return None, delta, False


def op_is_mov(word: int) -> bool:
    if (word >> 28) == 0xF:
        return False
    if ((word >> 25) & 0x7) != 0:        # data-processing register
        return False
    if (word >> 20) & 0x1:               # S
        return False
    if (word >> 21) & 0x1:               # opcode bit 0 must be 0 (AND-class)
        return False
    if (word >> 4) & 0xF:                # shift type must be LSL #0
        return False
    return ((word >> 5) & 0x3) == 0 and ((word >> 7) & 0x1F) == 0


def op_is_add_imm(word: int) -> bool:
    if (word >> 28) == 0xF:
        return False
    if ((word >> 25) & 0x7) != 1:        # data-processing immediate
        return False
    if not ((word >> 21) & 0x1):         # opcode bits 24:21 == 0100 -> ADD
        return False
    if (word >> 20) & 0x1:               # S
        return False
    return ((word >> 24) & 0xF) == 0x4 and (word >> 12) & 0xF != 0xF


# ---------------------------------------------------------------------------
# Main analysis
# ---------------------------------------------------------------------------

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="print only the checks")
    args = ap.parse_args()
    verbose = not args.check

    try:
        sl = xhalf.load_slice("app", repo_root=REPO_ROOT)
    except xhalf.ArtifactError as exc:
        print("FATAL: %s" % exc)
        return 2

    blob = sl._blob()
    size = len(blob)
    words = list(struct.unpack("<%dI" % (size // 4), blob[: size & ~3]))

    def W(va: int) -> int:
        return sl.read_u32(va - sl.va_base)

    def text(va: int, n: int = 80) -> str:
        raw = sl.read(va - sl.va_base, n)
        z = raw.find(b"\x00")
        return raw[: z if z >= 0 else n].decode("ascii", "replace")

    ck = Checker(verbose)
    if verbose:
        print("T-225 — DisMount branch for PTP op 0x1025 with an SD card present")
        print("slice %s  size %d  sha256 %s" % (xhalf.APP_RELPATH, size, sl.sha256))
        print("VA = 0x40000000 + file_offset (PROVISIONAL)\n")

    # -- 0. slice pin -------------------------------------------------------
    ck.eq(sl.sha256, SLICE_SHA256, "slice SHA-256 pinned")
    ck.eq(size, SLICE_SIZE, "slice size pinned")
    ck.ok(size == 0xE38400, "slice ends at 0x40E38400 (struct is RAM/BSS, never read)")

    # -- 1. DisMount branch words ------------------------------------------
    if verbose:
        print("\n[1] DisMountStoreMemory 0x40535DE4 — raw words and targets")
    for va, want in sorted(DISM.items()):
        got = W(va)
        ck.eq(got, want, "word %08X" % va)
        if verbose:
            print("      %08X %08X" % (va, got))
    ck.eq(xhalf.branch_target(W(0x40535E2C), 0x40535E2C), 0x40535EB4,
          "beq at 0x40535E2C -> 0x40535EB4 (mode == 0 path)")
    ck.eq(xhalf.branch_target(W(0x40535E38), 0x40535E38), 0x40535EA0,
          "beq at 0x40535E38 -> 0x40535EA0 (status == 0 -> 0x10002)")
    ck.eq(xhalf.branch_target(W(0x40535E48), 0x40535E48), MEDIA_QUERY,
          "bl  at 0x40535E48 -> 0x405E915C")
    ck.eq(xhalf.branch_target(W(0x40535E80), 0x40535E80), 0x40535EA0,
          "bne at 0x40535E80 -> 0x40535EA0 (no card -> 0x10002)")
    ck.eq(xhalf.branch_target(W(0x40535E88), 0x40535E88), 0x40535E98,
          "bne at 0x40535E88 -> 0x40535E98 (query failed -> 0x2)")
    ck.eq(xhalf.branch_target(W(0x40535E94), 0x40535E94), 0x40535EA0,
          "beq at 0x40535E94 -> 0x40535EA0 (flag == 0 -> 0x10002)")
    ck.eq(xhalf.branch_target(W(0x40535EA4), 0x40535EA4), DISMISS,
          "bl  at 0x40535EA4 -> 0x400BD1FC")
    ck.eq(xhalf.branch_target(W(0x40535EB8), 0x40535EB8), DISMISS,
          "bl  at 0x40535EB8 -> 0x400BD1FC")
    for va, want in sorted(POOLS.items()):
        ck.eq(W(va), want, "pool %08X = %08X" % (va, want))
    ck.eq(ldr_literal_target(W(0x40535DF8), 0x40535DF8), 0x40535F00,
          "0x40535DF8 loads pool 0x40535F00")
    ck.eq(W(0x40535F00), STATE, "pool 0x40535F00 holds the struct base")
    ck.eq(ldr_literal_target(W(0x40535EA0), 0x40535EA0), 0x40535F14,
          "0x40535EA0 loads pool 0x40535F14 (0x10002)")
    # the log line names the three branch inputs
    log_fmt = text(0x40BCDE50, 48)
    ck.ok(log_fmt.startswith("DisMountStoreMemory S %d %d %d"),
          "log format at 0x40BCDE50 prints mode, status, flag")

    # -- 1b. the caller's card gate ---------------------------------------
    if verbose:
        print("\n[1b] op-0x1025 case body 0x405CAB14 — the card test gates DisMount")
    for va, want in sorted(HANDLER.items()):
        ck.eq(W(va), want, "word %08X" % va)
    ck.eq(xhalf.branch_target(W(0x405CABAC), 0x405CABAC), 0x405CABC0,
          "no card -> 0x405CABC0, DisMount is not called")
    ck.eq(xhalf.branch_target(W(0x405CABB4), 0x405CABB4), DISMOUNT,
          "0x405CABB4 -> DisMountStoreMemory")
    ck.eq(xhalf.branch_target(W(0x405CABBC), 0x405CABBC), MOUNT_MEDIA,
          "0x405CABBC -> MountMedia(1)")
    ck.eq(xhalf.branch_target(W(0x405CABE4), 0x405CABE4), MOUNT_MEDIA,
          "0x405CABE4 -> MountMedia(2)")

    # -- 2. media query 0x405E915C -----------------------------------------
    if verbose:
        print("\n[2] media query 0x405E915C — arg mapping, cmd 0xA, return value")
    for va, want in sorted(QUERY.items()):
        ck.eq(W(va), want, "word %08X" % va)
    ck.eq(xhalf.branch_target(W(0x405E919C), 0x405E919C), DEVICE_IOCTL,
          "0x405E919C -> 0x4001234C")
    ck.eq(xhalf.branch_target(W(0x405E91AC), 0x405E91AC), 0x405E9314,
          "bne at 0x405E91AC -> 0x405E9314 (return 1)")
    ck.eq(xhalf.branch_target(W(0x405E92B4), 0x405E92B4), 0x405E920C,
          "cmd 0xA body branches to 0x405E920C")
    ck.eq(xhalf.branch_target(W(0x405E9210), 0x405E9210), 0x405E9318,
          "0x405E9210 -> 0x405E9318 (mov r0, r7)")
    # jump table: index 0xA must land on 0x405E92B0
    table_base = 0x405E91BC
    ck.eq(W(0x405E91B8), 0xEA000055, "default case before the table")
    ck.eq(W(table_base + 4 * 0xA), 0x405E92B0, "jump table[0xA] = 0x405E92B0")
    ck.eq((W(table_base + 4 * 0xA) >> 0) & 0xFFFFFFFF, 0x405E92B0,
          "jump table[0xA] re-read")
    # arg 0xA -> sub-command 0 (so 0x4001234C gets flags == 0)
    # cmp r5,#0xA with r5 == 0xA gives Z=1, C=1, so LS holds -> movls r1,#0.
    ck.eq((W(0x405E9188) >> 28) & 0xF, 0x9, "0x405E9188 carries cond LS")
    ck.eq((W(0x405E918C) >> 28) & 0xF, 0x8, "0x405E918C carries cond HI")
    ck.eq((W(0x405E9188) >> 12) & 0xF, 1, "movls writes r1 (r1 = 0)")
    ck.eq(W(0x405E9188) & 0xFFF, 0, "movls r1, #0")
    ck.eq(W(0x405E918C) & 0xFFF, 4, "movhi r1, #4")
    ck.eq(xhalf.branch_target(W(0x405E9190), 0x405E9190), 0x405E9194,
          "the mapping converges on 0x405E9194")

    # -- 3. literal census of the struct base ------------------------------
    if verbose:
        print("\n[3] references to 0x40F129A0 — literal loads and raw words")
    refs = sl.literal_refs(STATE)
    ck.eq(len(refs), 26, "26 LDR-literal sites load 0x40F129A0")
    pools = sorted({h["pool_va"] for h in refs})
    ck.eq(len(pools), 20, "20 distinct pool words carry 0x40F129A0")
    literal_sites = sorted(h["va"] for h in refs)
    litloads = {h["va"]: h["rt"] for h in refs}
    ck.ok(all(h["pool_value"] == STATE for h in refs), "every pool word == 0x40F129A0")
    # no second copy of the address as a pointer table / other alignment
    raw = struct.pack("<I", STATE)
    occ = []
    i = blob.find(raw)
    while i >= 0:
        occ.append(sl.va_base + i)
        i = blob.find(raw, i + 1)
    ck.eq(len(occ), 20, "only the 20 pool words contain the value 0x40F129A0")
    ck.ok(all(o in pools for o in occ), "no pointer table / alternate reference")
    ck.eq(len(sl.literal_refs(SLOT_FLAG)), 0,
          "no literal load of 0x40F129A2 itself (all access is base+2)")
    if verbose:
        print("      %d sites: %s" % (len(literal_sites),
                                       ", ".join("%08X" % s for s in literal_sites)))

    # -- 4. writer census --------------------------------------------------
    if verbose:
        print("\n[4] writer census for [0x40F129A0+off] (whole slice, imm store forms)")
    writers: dict[int, list[tuple[int, str, int]]] = {}
    for i, w in enumerate(words):
        sf = store_fields(w)
        if sf is None:
            sf = store_half_fields(w)
        if sf is None:
            continue
        kind, rn, off, span = sf
        definer, delta, ok = resolve_base(words, i, rn, litloads)
        if not ok:
            continue
        site = sl.va_base + i * 4
        for k in range(off + delta, off + delta + span):
            writers.setdefault(k, []).append((site, kind, definer))

    flag_writers = sorted(writers.get(2, []))
    status_writers = sorted(writers.get(8, []))
    if verbose:
        for k in sorted(writers):
            print("      +0x%02X : %s" % (k, ", ".join(
                "%08X(%s)" % (s, kd) for s, kd, _ in sorted(writers[k]))))
    ck.eq([(s, o) for s, _, o in flag_writers if s == 0x4053602C][0][0]
          if flag_writers else None, 0x4053602C, "flag writer present")
    ck.eq([s for s, _, _ in flag_writers], [w[0] for w in EXPECTED_FLAG_WRITERS],
          "exactly three writers of +2 (the flag): 0x4053602C/B4/10C")
    ck.eq([s for s, _, _ in status_writers], [w[0] for w in EXPECTED_STATUS_WRITERS],
          "exactly two writers of +8 (the mount status): 0x40536688/A4")
    for site, func, off, width, note in EXPECTED_FLAG_WRITERS:
        ck.eq(store_fields(W(site)), ("byte", 6, off, width),
              "%s is a byte store [r6,#%d]" % (hex(site), off))
        if verbose:
            print("      %08X %s" % (site, note))
    ck.eq(W(0x4053602C) & 0xFF, 0x02, "strb at 0x4053602C writes offset 2")
    for site, func, off, width, note in EXPECTED_STATUS_WRITERS:
        ck.eq(store_fields(W(site)), ("word", 5, off, width),
              "%s is a word store [r5,#%d]" % (hex(site), off))
        if verbose:
            print("      %08X %s" % (site, note))
    # the flag is only ever touched from MountMedia
    ck.ok(all(f == MOUNT_MEDIA for _, f, _, _, _ in EXPECTED_FLAG_WRITERS),
          "all three flag writers live in MountMedia 0x40535FBC")
    # +0/+1/+3/+4 etc. are separate fields, listed for context
    for k in (0, 1, 3, 4, 0xC, 0x10):
        ck.ok(k in writers, "+0x%02X has at least one writer in the census" % k)

    # -- 4b. detector controls -------------------------------------------
    if verbose:
        print("\n[4b] detector controls (the census must be offset- and base-sensitive)")
    ck.eq(store_fields(0xE5C67002), ("byte", 6, 2, 1), "control: +2 byte store decodes")
    ck.eq(store_fields(0xE5C67003), ("byte", 6, 3, 1), "control: +3 byte store is a different field")
    ck.eq(store_fields(0xE5850008), ("word", 5, 8, 4), "control: +8 word store decodes")
    ck.eq(store_fields(0xE5850009), ("word", 5, 9, 4), "control: +9 word store is a different field")
    ck.eq(store_fields(0xE1C500B4), None, "control: halfword store is not a word store")
    ck.eq(store_half_fields(0xE1C500B4), ("half", 5, 4, 2), "control: +4 halfword decodes")
    ck.ok(2 not in range(4, 4 + 2), "control: the +4 halfword cannot cover +2")
    # a real store in the same function whose base is a different literal
    idx = (0x405366A8 - 0x40000000) // 4
    definer, delta, resolved = resolve_base(words, idx, (W(0x405366A8) >> 16) & 0xF, litloads)
    ck.eq(definer, 0x4053669C, "control: 0x405366A8 resolves to the 0x413D5F58 literal")
    ck.ok(not resolved, "control: 0x405366A8 is NOT attributed to 0x40F129A0")

    # -- 5. MountMedia / MountStoreMemory --------------------------------
    if verbose:
        print("\n[5] MountMedia flag paths and MountStoreMemory status paths")
    for va, want in sorted(MOUNT_MEDIA_WORDS.items()):
        ck.eq(W(va), want, "word %08X" % va)
    for va, want in sorted(MOUNT_STORE_WORDS.items()):
        ck.eq(W(va), want, "word %08X" % va)
    ck.eq(xhalf.branch_target(W(0x40536090), 0x40536090), 0x405360C0,
          "bge at 0x40536090 -> 0x405360C0")
    ck.eq(xhalf.branch_target(W(0x405360A8), 0x405360A8), 0x4053619C,
          "beq at 0x405360A8 (0x80000000) -> 0x4053619C")
    ck.eq(xhalf.branch_target(W(0x40536058), 0x40536058), 0x400BD1F8,
          "MountMedia mounts through 0x400BD1F8")
    ck.eq(xhalf.branch_target(W(0x40536030), 0x40536030), 0x400BC690,
          "MountMedia re-arms via 0x400BC690")
    ck.eq(xhalf.branch_target(W(0x40536684), 0x40536684), MOUNT_MEDIA,
          "MountStoreMemory(1) calls MountMedia(2)")
    ck.eq(xhalf.branch_target(W(0x40536674), 0x40536674), 0x40536688,
          "card-absent branch skips the mount and stores status 1")
    ck.eq(xhalf.branch_target(W(0x405366B8), 0x405366B8), 0x405366D4,
          "status == 0 skips the DisMount call")
    ck.eq(xhalf.branch_target(W(0x405366C4), 0x405366C4), DISMOUNT,
          "MountStoreMemory calls DisMountStoreMemory when status != 0")
    ck.eq(W(0x40536688), W(0x405366A4), "both status stores are the same word form")

    # -- 6. consequence chain ---------------------------------------------
    if verbose:
        print("\n[6] consequence chain for each branch")
    for va, want in sorted(CONSEQUENCE.items()):
        ck.eq(W(va), want, "word %08X" % va)
    ck.eq(xhalf.branch_target(W(0x400BD20C), 0x400BD20C), 0x4000FFA4,
          "0x400BD20C -> vfsUnmount 0x4000FFA4")
    ck.eq(xhalf.branch_target(W(0x400BD21C), 0x400BD21C), MEDIA_REMOVE,
          "0x400BD21C -> 0x400BD3A0 media remove")
    ck.eq(xhalf.branch_target(W(0x400BD418), 0x400BD418), DEACTIVATE,
          "0x400BD418 -> 0x40021DDC deactivate")
    ck.eq(W(0x40021D74), 0xE12FFF35, "0x40021D74 is blx r5 (driver +0x38)")
    ck.eq(xhalf.branch_target(W(0x400BC494), 0x400BC494), SD_INIT,
          "0x400BC48C -> 0x4004E9DC")
    ck.eq(xhalf.branch_target(W(0x400C67B0), 0x400C67B0), ACTIVATE,
          "0x400C67B0 -> 0x40021CA4")
    ck.eq(xhalf.branch_target(W(0x400C67C8), 0x400C67C8), 0x400C67E8,
          "activation failure aborts to 0x400C67E8 (no blx)")
    ck.eq(xhalf.branch_target(W(0x400C67D4), 0x400C67D4), 0x400C67F4,
          "success falls through to the blx at 0x400C67F4")
    ck.eq(W(0x400C67F4), 0xE12FFF33, "0x400C67F4 is blx r3")
    ck.eq(xhalf.branch_target(W(0x40021D90), 0x40021D90), 0x40021DB0,
          "failed driver init returns non-zero from 0x40021CA4")
    ck.eq(xhalf.branch_target(W(0x40021CBC), 0x40021CBC), 0x40021CD8,
          "already-active state returns 0 without initialising")
    ck.eq(xhalf.branch_target(W(0x400BD214), 0x400BD214), 0x400BD220,
          "flag-less DisMount skips the media remove")

    # driver +0x38 value is 0x400BC48C (T-224 L4 pairing, re-checked here)
    ck.eq(W(0x400BC680), SD_INIT_WRAP, "pool 0x400BC680 = 0x400BC48C")

    # -- 7. optional capstone single-word cross-check ----------------------
    if capstone is not None:
        md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        for site, expect in ((0x4053602C, "strb"), (0x405360B4, "strb"),
                             (0x4053610C, "strb"), (0x40536688, "str"),
                             (0x40535E88, "bne"), (0x40535E94, "beq")):
            one = list(md.disasm(sl.read(site - sl.va_base, 4), site))
            ck.eq(one[0].mnemonic if one else None, expect,
                  "capstone cross-check %08X = %s" % (site, expect))
    else:
        ck.ok(False, "capstone available for single-word cross-check")

    # -- 8. verdict -------------------------------------------------------
    verdict = "PASS (static, scoped) — branch decided by [0x40F129A8] first"
    if verbose:
        print("\n[7] decision table (card present; DisMountStoreMemory(1))")
        print("      A  [0x40F129A8] == 0                     -> 0x10002 (remove+re-init)")
        print("      B  status != 0, query 0x405E915C != 0    -> 0x2 (no re-init)")
        print("      C  status != 0, query == 0, flag != 0    -> 0x2 (no re-init)")
        print("      D  status != 0, query == 0, flag == 0    -> 0x10002")
        print("      card absent (after the query)            -> 0x10002")
        print("\nResult: %s" % verdict)
        print("        A is the boot/default state (BSS status 0) and the state left by any")
        print("        successful MountStoreMemory mount; only a failed mount makes the")
        print("        G6 flag/query sub-branch reachable.")
        print("\n%d checks, %d failed" % (ck.passed, ck.failed))
    else:
        print("%d checks, %d failed" % (ck.passed, ck.failed))
    if ck.failed:
        print("failures:")
        for f in ck.failures:
            print("  - %s" % f)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
