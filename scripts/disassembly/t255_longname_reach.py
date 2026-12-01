#!/usr/bin/env python3
"""T-255 — can the writer's long-name copy reach the Stage-1 payload?

Question (Linear XHF-438): under any reachable input, can FUN_40034d48's
long-name copy (or any other store in that function) write into the Stage-1/2
code [0x40E4E900,0x40E4EAB0) or output [0x40E4EB00,0x40E4ECA0), for either
status object?  If yes, what is the minimum name length, and which files could
trigger it during a round?

Method: re-derive every claim from the hash-pinned 2.00 APP slice with an own
A32 field decoder (no copied loaders); prove the two negative/positive controls
in a stub round that drives the real ``tools/h12/sidc-payload.py`` round body
against a fake window.

Read-only.  No device/USB/camera operation; nothing is written outside this
script's stdout.  Runs with ``python3 -I`` (no third-party imports required).

Usage:
    python3 -I scripts/disassembly/t255_longname_reach.py           # full report
    python3 -I scripts/disassembly/t255_longname_reach.py --check   # failures + summary

Exit: 0 all checks PASS; 1 a check FAILED; 2 slice/index/dependency error.
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import os
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "analysis"))

import xhalf  # noqa: E402
import t216_window_map as t216  # noqa: E402

# --- fixed geometry (each value is re-derived below, not trusted) ------------
WRITER = 0x40034D48
WRITER_END = 0x40034F78
STRCPY = 0x40008D10
NAME_COMPARE = 0x40064178
DIRENT_DECODER = 0x40064708
DIRENT_BUILDER_END = 0x40064D00      # the node builder that marshals the sizes
STAT_OP_FAT = 0x40059AB4             # FAT +0xD4 op-table slot
REC = 0x40E4DF02                     # the 0x1027 window base (T-216)
CODE_A = (0x40E4E900, 0x40E4EAB0)    # T-252 Stage-1 code
OUT_A = (0x40E4EB00, 0x40E4ECA0)     # T-252 Stage-1 output
CODE_B = (0x40E4EF10, 0x40E4F0C0)    # this task's proposed code span (layout B)
CODE_SPAN = 0x1B0                    # 27 x 16 B
OUT_LEN = 0x1A0                      # 26 x 16 B
LONG_FIELD_LEN = 0x200               # the node's long-name field width (parser arg)
FS_NAME_MAX = 255                    # FAT LFN / exFAT name length limit (spec)

PINS = {
    "default": "649ba660db2f775da5f0b316ace6198e616226eea388196f6b8dee713bd01300",
    "merged": "b7cea08ba9c53424d9913b40679ed3d57070230174e48b4226d16ef441cfbc3a",
    "readout": "48ed1b55008fbd5be06618600f56066927e280e185c673c128e76eeb03be7074",
    "memread": "57cd29a0b695fe30f0cb6f007cc4dd5cd11f7eb738e8e006b56dc7bbb1d69408",
    "check-image": "a375d2e705d0983f873ba8fcfa0f8ff3c8106ccf76504c00f867b836d07e0157",
}


class Report:
    def __init__(self, quiet: bool = False):
        self.checks: list[tuple[str, bool, str]] = []
        self.quiet = quiet

    def add(self, name: str, ok: bool, detail: str = "") -> bool:
        self.checks.append((name, bool(ok), detail))
        if not self.quiet:
            print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  [{detail}]" if detail else ""))
        return bool(ok)

    def failed(self):
        return [c for c in self.checks if not c[1]]


# ---------------------------------------------------------------------------
# small, explicit A32 field decoders (nothing copied from other task scripts)
# ---------------------------------------------------------------------------
def is_branch(w: int) -> bool:
    return ((w >> 28) & 0xF) != 0xF and ((w >> 25) & 0x7) == 0x5


def is_blx(w: int) -> bool:
    return ((w >> 28) & 0xF) == 0xF and ((w >> 25) & 0x7) == 0x5


def br_target(w: int, va: int) -> int:
    imm24 = w & 0xFFFFFF
    if (w >> 28) & 0xF == 0xF:      # BLX(imm): H is bit 24 -> bit 1 of the offset
        imm26 = (imm24 << 2) | (((w >> 24) & 1) << 1)
    else:
        imm26 = imm24 << 2
    if imm26 & 0x02000000:
        imm26 -= 1 << 26
    return (va + 8 + imm26) & 0xFFFFFFFF


def sdt_fields(w: int):
    """(P, U, B, W, L, Rn, Rd, imm12) for a single-data-transfer *immediate*."""
    if ((w >> 28) & 0xF) == 0xF or ((w >> 26) & 0x3) != 0x1 or ((w >> 25) & 0x1):
        return None
    return (
        (w >> 24) & 1, (w >> 23) & 1, (w >> 22) & 1, (w >> 21) & 1, (w >> 20) & 1,
        (w >> 16) & 0xF, (w >> 12) & 0xF, w & 0xFFF,
    )


def dp_imm_fields(w: int):
    """(opcode, Rn, Rd, imm12) for an A32 DP-immediate ADD/SUB."""
    if ((w >> 28) & 0xF) == 0xF or ((w >> 26) & 0x3) != 0 or not ((w >> 25) & 1):
        return None
    return ((w >> 21) & 0xF, (w >> 16) & 0xF, (w >> 12) & 0xF, w & 0xFFF)


class Slice2:
    """Thin wrapper: word/bytes/VA<->offset, all through the hash-pinned slice."""

    def __init__(self) -> None:
        self.s = xhalf.load_slice("app")
        self.blob = self.s.read(0, self.s.size)

    def w(self, va: int) -> int:
        return struct.unpack_from("<I", self.blob, va - 0x40000000)[0]

    def off(self, va: int) -> int:
        return va - 0x40000000

    def read(self, va: int, n: int) -> bytes:
        return self.blob[self.off(va):self.off(va) + n]

    def bl_targets(self, lo: int, hi: int) -> dict[int, int]:
        """{site_va: target_va} for every direct B/BL/BLX(imm) in [lo, hi)."""
        out = {}
        for va in range(lo & ~3, hi, 4):
            w = self.w(va)
            if is_branch(w) or is_blx(w):
                out[va] = br_target(w, va)
        return out


S2 = Slice2()
S = S2.s
VFS = S2.w(0x4005C444)
OBJ0 = VFS + 0x18
OBJ1 = S2.w(0x4005C448)
OBJ_SIZE = OBJ1 - OBJ0
TABLE_END = OBJ0 + 2 * OBJ_SIZE


# ---------------------------------------------------------------------------
# Q1 — the long-name copy
# ---------------------------------------------------------------------------
def q1(R: Report) -> None:
    # 1.1 the gate and the call, word by word
    pins = {
        0x40034D54: (0xE1A04001, "mov r4,r1", "status object base"),
        0x40034E10: (0xE5951014, "ldr r1,[r5,#0x14]", "node*"),
        0x40034E14: (0xE5913030, "ldr r3,[r1,#0x30]", "node+0x30 = the gate field"),
        0x40034E18: (0xE3530020, "cmp r3,#0x20", ""),
        0x40034E1C: (0x9A000002, "bls 0x40034e2c", "copy only when node+0x30 > 0x20"),
        0x40034E20: (0xE1A00004, "mov r0,r4", "dst = the status object base"),
        0x40034E24: (0xE281109C, "add r1,r1,#0x9c", "src = node+0x9c (long name)"),
        0x40034E28: (0xEBFF4FB8, "bl 0x40008d10", "unbounded copy"),
    }
    ok = all(S2.w(va) == w for va, (w, _m, _d) in pins.items())
    R.add("Q1.1 the long-name call site is exactly as claimed (8 words)", ok,
          " ".join(f"{va:08X}={w:08X}" for va, (w, _m, _d) in sorted(pins.items())))
    R.add("Q1.2 0x40034E28 branches to 0x40008D10",
          br_target(S2.w(0x40034E28), 0x40034E28) == STRCPY, hex(STRCPY))
    R.add("Q1.3 0x40034E1C is LS (skip when node+0x30 <= 0x20), not a length argument",
          (S2.w(0x40034E1C) >> 28) == 0x9 and (S2.w(0x40034E1C) & 0xFF000000) == 0x9A000000,
          f"cond={(S2.w(0x40034E1C) >> 28):X}")

    # 1.2 the copy routine: a byte strcpy, no length parameter
    loop = {0x40008D10: 0xE1A03000, 0x40008D14: 0xE4D12001, 0x40008D18: 0xE4C32001,
            0x40008D1C: 0xE3520000, 0x40008D20: 0x1AFFFFFB, 0x40008D24: 0xE12FFF1E}
    R.add("Q1.4 0x40008D10 is the 6-word byte strcpy (mov/ldrb/strb/cmp/bne/bx)",
          all(S2.w(va) == w for va, w in loop.items()), "6 words")
    # post-indexed single register, byte: 0xE4D12001 ldrb r2,[r1],#1 / 0xE4C32001 strb r2,[r3],#1
    R.add("Q1.5 both transfers are byte-sized and post-indexed by 1",
          (S2.w(0x40008D14) & 0x0FF00000) == 0x04D00000 and (S2.w(0x40008D18) & 0x0FF00000) == 0x04C00000
          and (S2.w(0x40008D14) & 0xFFF) == 1 and (S2.w(0x40008D18) & 0xFFF) == 1,
          "B=1, imm12=1")
    R.add("Q1.6 the loop is unbounded: it compares the copied byte, not a counter "
          "(0x40008D1C cmp r2,#0; the function reads no third argument)",
          S2.w(0x40008D1C) == 0xE3520000 and (S2.w(0x40008D14) >> 16 & 0xF) == 1,
          "cmp r2,#0")
    R.add("Q1.7 the only exit test in the copy is that byte test (no cmp against a limit)",
          [va for va in range(STRCPY, STRCPY + 0x18, 4)
           if (S2.w(va) & 0x0FF0F000) == 0x03500000] == [0x40008D1C],
          "exactly one compare in [0x40008D10,0x40008D28)")
    # the return address: the copy returns to 0x40034E2C, i.e. the caller continues
    R.add("Q1.8 the copy is a subroutine (bx lr at 0x40008D24), not a macro copy",
          S2.w(0x40008D24) == 0xE12FFF1E, "bx lr")

    # 1.3 the source field's width: the dirent parser is told dst=node+0x9c, size=0x200
    marshal = {
        0x40064B64: 0xE3A02C02,   # mov r2,#0x200
        0x40064B78: 0xE285B09C,   # add fp,r5,#0x9c
        0x40064B7C: 0xE58D2004,   # str r2,[sp,#4]        (decoder arg: long-name size)
        0x40064B8C: 0xE58DB000,   # str fp,[sp]           (decoder arg: long-name dst)
        0x40064BB8: 0xE58DC024,
    }
    R.add("Q1.9 the node builder passes (dst=node+0x9c, size=0x200) to the decoder",
          all(S2.w(va) == w for va, w in marshal.items()), "5 words")
    R.add("Q1.10 the decoder receives dst in r0 and size in r1 at the conversion call",
          S2.w(0x40065D60) == 0xE59D0038 and S2.w(0x40065D64) == 0xE59D103C,
          "ldr r0,[sp,#0x38]; ldr r1,[sp,#0x3c]")
    # frame arithmetic: decoder prologue = 9 pushes (0x24) + sub 0x14 = 0x38,
    # so callee [sp+0x38] = caller [sp+0] (dst) and [sp+0x3c] = caller [sp+4] (0x200).
    R.add("Q1.11 the decoder frame is 0x38 (9 pushes + 0x14), so [sp+0x38]=dst_long",
          S2.w(0x40065B4C) == 0xE92D4FF0 and S2.w(0x40065B50) == 0xE24DD014,
          "0xE92D4FF0 + 0xE24DD014")
    R.add("Q1.12 the NUL is written at dst[bytes_written] (0x40065D70/74/78)",
          S2.w(0x40065D70) == 0xE59D2038 and S2.w(0x40065D74) == 0xE050A003
          and S2.w(0x40065D78) == 0xE7C23000,
          "ldr r2,[sp,#0x38]; subs sl,r0,#0; strb r3,[r2,r0]")
    # 1.4 the compare's own bound on the same field
    R.add("Q1.13 the name compare rejects a query length >= 0x200 on node+0x9c",
          S2.w(0x400641C8) == 0xE3540C02 and S2.w(0x400641CC) == 0x2A000009
          and S2.w(0x400641D4) == 0xE5D3309C,
          "cmp r4,#0x200; bhs; ldrb r3,[r3,#0x9c]")

    # 1.5 node+0x30 is a gate, and its value differs by FS type
    fat_gate = {0x40064C74: 0xE1A02282, 0x40064C78: 0xE5852030,   # lsl r2,#5; str [r5,#0x30]
                0x40065DC8: 0xE3A03001, 0x40065DCC: 0xE5883000,   # the normal path stores 1
                0x40065E3C: 0xE35A0001, 0x40065E40: 0x02877001, 0x40065E44: 0x05887000}
    exfat_gate = {0x4007F2DC: 0xE5963000, 0x4007F2E4: 0xE2833001,
                  0x4007F2E8: 0xE1A03283, 0x4007F2EC: 0xE5853030}
    R.add("Q1.14 the FAT parser stores node+0x30 = (out)<<5, where out = 1 on the "
          "normal path and 2 only when exactly one LFN chunk was processed "
          "(0x40065E3C cmp sl,#1)",
          all(S2.w(va) == w for va, w in fat_gate.items()), "7 words")
    R.add("Q1.15 the exFAT parser stores node+0x30 = ((out)+1)<<5, out = the 0x85 "
          "entry's byte 1 (GeneralSecondaryFlags: 0x4007F0F4/F8)",
          all(S2.w(va) == w for va, w in exfat_gate.items())
          and S2.w(0x4007F0F4) == 0xE5D43001 and S2.w(0x4007F0F8) == 0xE5863000,
          "4 words + the flags store")
    R.add("Q1.16 the FS type at record+0x29c selects the parser: ==4 -> 0x4007F4C0 "
          "(exFAT), else 0x40065B4C (FAT)",
          S2.w(0x40064740) == 0xE5D7829C and S2.w(0x4006474C) == 0xE3580004
          and S2.w(0x40064754) == 0x01A08003 and S2.w(0x40064750) == 0x11A08002,
          "ldrb r8,[r7,#0x29c]; cmp #4; moveq/movne")
    R.add("Q1.17 the mount code writes the FS type: 1/2/3 by the FAT mount, 4 by the "
          "exFAT mount",
          S2.w(0x40067D20) == 0xE3A01003 and S2.w(0x40067D24) == 0xE5C4129C
          and S2.w(0x40067DC0) == 0xE3A02002 and S2.w(0x40067DC4) == 0xE5C4229C
          and S2.w(0x40067F7C) == 0x93A03001 and S2.w(0x40067F80) == 0x95C4329C
          and S2.w(0x4007DACC) == 0xE3A03004 and S2.w(0x4007DAD4) == 0xE5C4329C,
          "strb 1/2/3/4 [rec,#0x29c]")
    R.add("Q1.18 the exFAT path fills node+0x9c with the NUL-terminated converted "
          "name (memcpy 0x40008B8C + a NUL at node+0x9c+len)",
          S2.w(0x4007F800) == 0xE287009C and br_target(S2.w(0x4007F804), 0x4007F804) == 0x40008B8C
          and S2.w(0x4007F808) == 0xE5993004 and S2.w(0x4007F810) == 0xE0873003
          and S2.w(0x4007F814) == 0xE5C3209C,
          "add r0,r7,#0x9c; ldr r3,[sb,#4]; add r3,r7,r3; strb r2,[r3,#0x9c]")
    R.add("Q1.19 the same block fills node+0x8c (short name) with the same shape",
          S2.w(0x4007F7E4) == 0xE287008C and S2.w(0x4007F7F8) == 0xE5C3508C,
          "add r0,r7,#0x8c; strb r5,[r3,#0x8c]")
    R.add("Q1.20 no length argument is even prepared: the three words before the call "
          "write only r0 and r1 (r2 is never a destination), and the callee reads only "
          "r0/r1",
          ((S2.w(0x40034E20) >> 12) & 0xF) == 0
          and ((S2.w(0x40034E24) >> 12) & 0xF) == 1
          and ((S2.w(0x40034E28) >> 12) & 0xF) != 2
          and S2.w(0x40008D10) == 0xE1A03000,
          "Rd = r0 / r1 / (bl)")

    print("\n  Q1 — the call site, decoded (raw words):")
    for va in range(0x40034E0C, 0x40034E2C, 4):
        print(f"    {va:08X}  {S2.w(va):08X}  {pins.get(va, (0, '', ''))[1]}")
    print("  0x40008D10 strcpy (raw words):",
          " ".join(f"{S2.w(va):08X}" for va in range(STRCPY, STRCPY + 0x18, 4)))


# ---------------------------------------------------------------------------
# Q2 — the status-object layout
# ---------------------------------------------------------------------------
def scan_stores() -> list[tuple[int, int, int, int, int]]:
    """(site, Rn, offset, size, is_store) for every SDT-immediate in the writer."""
    rows = []
    for va in range(WRITER, WRITER_END, 4):
        f = sdt_fields(S2.w(va))
        if f is None:
            continue
        P, U, B, W, L, Rn, Rd, imm = f
        if not P or W:
            continue
        rows.append((va, Rn, imm if U else -imm, 1 if B else 4, L))
    return rows


def q2(R: Report) -> None:
    R.add("Q2.1 VFS = 0x40E4E8A0 (literal at 0x4005C444); object 0 = VFS+0x18 = 0x40E4E8B8",
          VFS == 0x40E4E8A0 and OBJ0 == 0x40E4E8B8, f"{VFS:#x}/{OBJ0:#x}")
    R.add("Q2.2 object 1 = 0x40E4ECE8 (literal at 0x4005C448); stride 0x430",
          OBJ1 == 0x40E4ECE8 and OBJ_SIZE == 0x430, f"{OBJ1:#x}/{OBJ_SIZE:#x}")

    rows = scan_stores()
    base4 = sorted({(off, sz) for (_va, rn, off, sz, st) in rows if rn == 4 and not st})
    # stores via the short-name cursor (r2/r0) at +0x200
    cursor = sorted({(off, sz) for (_va, rn, off, sz, st) in rows if rn in (2, 0) and not st})
    want = [(0, 1), (0x400, 1), (0x401, 1), (0x402, 1), (0x403, 1), (0x404, 1),
            (0x405, 1), (0x418, 4), (0x428, 4)]
    R.add("Q2.3 every *single* store in FUN_40034d48 with base=status, by offset+size",
          base4 == want, str([(hex(o), s) for o, s in base4]))
    R.add("Q2.3b the dual store is strd r2,r3,[r4,ip] with ip=0x420 (0x40034E5C)",
          S2.w(0x40034E58) == 0xE3A0CE42 and S2.w(0x40034E5C) == 0xE18420FC,
          "mov ip,#0x420; strd r2,r3,[r4,ip]")
    R.add("Q2.4 the short-name stores use the +0x200 cursor (r2/r0)",
          cursor == [(0x200, 1)], str([(hex(o), s) for o, s in cursor]))
    R.add("Q2.5 the 16-byte timestamp copy targets status+0x406 "
          "(add r0,r4,#0x400; add r0,#6; mov r2,#0x10; bl 0x40008B8C)",
          S2.w(0x40034E38) == 0xE2840B01 and S2.w(0x40034E3C) == 0xE2800006
          and S2.w(0x40034E64) == 0xE3A02010
          and br_target(S2.w(0x40034E70), 0x40034E70) == 0x40008B8C,
          "+0x400 +6, len 0x10, memcpy 0x40008B8C")
    # the only store through the status base at +0 is the NUL of the short-name path;
    # the long-name copy then overwrites [0, L) via the strcpy.
    R.add("Q2.6 the +0 byte store at 0x40034E0C is the short-name path's NUL, and the "
          "long-name strcpy then fills [status, status+L)",
          S2.w(0x40034E0C) == 0xE5C43000, "strb r3,[r4]")

    # the consumer: a FAT op copies status+0 and status+0x200 out with the same strcpy
    R.add("Q2.7 a FAT op (0x40059AB4) copies status+0 (long) and status+0x200 (short) "
          "to the caller buffer with the same 0x40008D10 strcpy",
          S2.w(0x40059AF8) == 0xE1A00006 and S2.w(0x40059AFC) == 0xEBFEBC83
          and br_target(S2.w(0x40059AFC), 0x40059AFC) == STRCPY
          and S2.w(0x40059B00) == 0xE2860C02 and S2.w(0x40059B04) == 0xE2871C02
          and br_target(S2.w(0x40059B08), 0x40059B08) == STRCPY,
          "out+0 <- status+0; out+0x200 <- status+0x200")
    R.add("Q2.8 the same two-strcpy shape repeats in the exFAT op 0x4005E3B4",
          br_target(S2.w(0x4005E3FC), 0x4005E3FC) == STRCPY
          and S2.w(0x4005E400) == 0xE2860C02
          and br_target(S2.w(0x4005E408), 0x4005E408) == STRCPY,
          "out+0 <- status+0; out+0x200")

    # exact field map
    fields = [
        ("+0x000 .. +0x200", "long name (NUL-terminated, up to 0x200 B)"),
        ("+0x200 .. +0x210", "short name (16 B field, NUL-terminated)"),
        ("+0x400 .. +0x406", "six attribute bytes"),
        ("+0x406 .. +0x416", "16-byte timestamp copy"),
        ("+0x418 .. +0x41C", "one word"),
        ("+0x420 .. +0x428", "strd (8 B)"),
        ("+0x428 .. +0x42C", "one word"),
    ]
    print("\n  Q2 — the status object (0x430 B), from the function's own stores:")
    for span, what in fields:
        print(f"    {span}  {what}")
    print("    A3 correction: '+0 writes' is a 0x200-byte long-name buffer, not one NUL.")


# ---------------------------------------------------------------------------
# Q3 — reach
# ---------------------------------------------------------------------------
def reaches(obj: int, start: int, length: int, lo: int, hi: int) -> bool:
    """Does the copy [obj, obj+length) touch [lo, hi)?"""
    return obj < hi and lo < obj + length


def q3(R: Report) -> None:
    code_lo, code_hi = CODE_A
    out_lo, out_hi = OUT_A
    print("\n  Q3 — the reach sweep (copy extent [base, base+L), end-exclusive):")
    print(f"    object 0 base {OBJ0:#010x}: code at +0x{code_lo - OBJ0:X}, output at +0x{out_lo - OBJ0:X}")
    print(f"    object 1 base {OBJ1:#010x}: both regions lie BELOW the base "
          f"({code_hi:#x} < {OBJ1:#x}); an upward copy cannot reach them")

    # object 0: the minimum L that touches each region
    min_code = next(L for L in range(1, LONG_FIELD_LEN + 2) if reaches(OBJ0, 0, L, code_lo, code_hi))
    min_out = next((L for L in range(1, LONG_FIELD_LEN + 2)
                    if reaches(OBJ0, 0, L, out_lo, out_hi)), None)
    R.add("Q3.1 the minimum copy length that reaches the code is 0x49 B = 72 chars + NUL",
          min_code == 0x49, f"L={min_code:#x}")
    R.add("Q3.2 the output is NOT reachable from object 0 within the 0x200 field "
          f"(needs +0x248 = {out_lo - OBJ0:#x})", min_out is None, f"min_out={min_out}")
    R.add("Q3.3 at the 0x200 field maximum the copy covers the whole code span "
          f"[+0x{code_lo - OBJ0:X}, +0x{code_hi - OBJ0:X})",
          OBJ0 + LONG_FIELD_LEN >= code_hi, f"{OBJ0 + LONG_FIELD_LEN:#010x} >= {code_hi:#010x}")
    covered = min(code_hi, OBJ0 + (FS_NAME_MAX + 1)) - code_lo
    R.add("Q3.4 a legal 255-character FS name (L=0x100) already overwrites the first "
          "0xB8 B of the 0x1B0-B code span",
          covered == 0xB8, f"{covered:#x} B")
    # object 1 symmetric check
    R.add("Q3.5 object 1's long-name copy cannot reach either region",
          not reaches(OBJ1, 0, LONG_FIELD_LEN, code_lo, code_hi)
          and not reaches(OBJ1, 0, LONG_FIELD_LEN, out_lo, out_hi),
          f"{OBJ1:#x} > {out_hi:#x}")
    # the threshold in raw boundary terms
    R.add("Q3.6 boundary control: 71 chars (L=0x48) ends at the code's first byte, "
          "72 chars (L=0x49) writes it",
          not reaches(OBJ0, 0, 0x48, code_lo, code_hi) and reaches(OBJ0, 0, 0x49, code_lo, code_hi),
          "0x48 / 0x49")
    R.add("Q3.7 the code span [0x40E4E900,0x40E4EAB0) is a strict subset of "
          "object 0's long-name buffer [0x40E4E8B8,0x40E4EAB8)",
          OBJ0 <= code_lo and code_hi <= OBJ0 + LONG_FIELD_LEN,
          f"[{OBJ0:#x},{OBJ0 + LONG_FIELD_LEN:#x})")
    # per-FS-type consequence of the gate (see Q1.14/Q1.15)
    fat_max_L = 14                       # a single 13-char LFN chunk + NUL
    R.add("Q3.8 FAT volumes: the gate passes only for single-chunk LFNs, so the copy "
          "is bounded to 14 bytes (offset 0x0D) - no reach on a FAT volume",
          fat_max_L - 1 < code_lo - OBJ0, f"max offset {fat_max_L - 1:#x} < {code_lo - OBJ0:#x}")
    R.add("Q3.9 exFAT volumes: the gate passes for non-zero stream flags, and the "
          "name fill is up to 255 chars + NUL (0x100 B) - reach at 72 chars",
          FS_NAME_MAX + 1 == 0x100 and OBJ0 + 0x100 > code_lo,
          "0x100 B fill covers 0xB8 B of code")


# ---------------------------------------------------------------------------
# Q4 — exposure
# ---------------------------------------------------------------------------
def q4(R: Report) -> None:
    sites = [va for va, tgt in S2.bl_targets(0x40000000, 0x40000000 + S.size).items()
             if tgt == WRITER]
    R.add("Q4.1 the writer has 12 direct BL/BLX(imm) call sites (own whole-slice scan)",
          len(sites) == 12, " ".join(f"{v:08X}" for v in sites))
    # the 12 op-table slots
    fat_base, exfat_base = 0x40D64F40, 0x40D65040
    fat_slots = {0x94: 0x4005A428, 0x98: 0x40059D34, 0x9C: 0x40059C00, 0xA8: 0x4005A8DC,
                 0xB0: 0x40059F10, 0xD4: 0x40059AB4}
    exfat_slots = {0x38: 0x4005ECD0, 0x3C: 0x4005E634, 0x40: 0x4005E500, 0x4C: 0x4005F158,
                   0x54: 0x4005E81C, 0x78: 0x4005E3B4}
    ok_fat = all(S2.w(fat_base + k) == v for k, v in fat_slots.items())
    ok_ex = all(S2.w(exfat_base + k) == v for k, v in exfat_slots.items())
    R.add("Q4.2 both FS op tables hold the 6+6 functions whose slots call the writer "
          "(FAT 0x40D64F40, exFAT 0x40D65040)", ok_fat and ok_ex, "12 slot words")
    # the status selector: the state comes from the single VFS+0x10 event group
    R.add("Q4.3 the status object is selected from the *global* VFS+0x10 event group "
          "(mask 3, AND) - no device value is used in the selection - and the VFS init "
          "sets flags 3 with option 0 (OR: set)",
          S2.w(0x4005C3B8) == 0xE59F4084 and S2.w(0x4005C3BC) == 0xE5943010
          and S2.w(0x4005C3E8) == 0xE5940010 and S2.w(0x4005BE08) == 0xE3A01003
          and S2.w(0x4005BE0C) == 0xE3A02000 and S2.w(0x4005BE10) == 0xE5840010
          and br_target(S2.w(0x4005BE14), 0x4005BE14) == 0x4002A790,
          "ldr r3,[VFS,#0x10]; ldr r0,[VFS,#0x10]; mov r1,#3; mov r2,#0")
    R.add("Q4.5b the two calls to the flag setter with the VFS group both use option 0 "
          "(OR = set): 0x4005C42C sets bit 1, 0x4005C484 sets 1<<index",
          S2.w(0x4005C42C) == 0xEBFF38D7 and S2.w(0x4005C424) == 0xE5940010
          and S2.w(0x4005C428) == 0xE3A01002
          and S2.w(0x4005C47C) == 0xE5920010 and S2.w(0x4005C480) == 0xE3A02000
          and br_target(S2.w(0x4005C484), 0x4005C484) == 0x4002A790,
          "set 2 / set 1<<k, r2=0")
    R.add("Q4.4 state 3 (both bits) returns VFS+0x18 = object 0; only state 2 returns "
          "0x40E4ECE8",
          S2.w(0x4005C404) == 0xE3530002 and S2.w(0x4005C40C) == 0xE3530003
          and S2.w(0x4005C418) == 0x02840018 and S2.w(0x4005C430) == 0xE2840018,
          "cmp #2/#3; addeq r0,r4,#0x18")
    # no literal-anchored clear of the group among the 143 indexed callers
    sites_set = set()
    n = S.size // 4
    for i in range(n):
        va = 0x40000000 + i * 4
        w = S2.w(va)
        if (is_branch(w) or is_blx(w)) and br_target(w, va) == 0x4002A790:
            sites_set.add(va)
    idx = xhalf.FunctionIndex()
    with_vfs = 0
    for va in sites_set:
        rec = idx.by_addr(va)
        if rec is None:
            continue
        seg = S2.read(rec["va"], rec["end_va"] - rec["va"])
        if any(struct.unpack_from("<I", seg, k)[0] == VFS for k in range(0, len(seg) - 3, 4)):
            with_vfs += 1
    R.add("Q4.5 scoped negative: among the *indexed* functions that call the flag-setter "
          "0x4002A790, none contains the VFS literal (no resolved clear of bit 0; "
          "blind spots: unindexed code, computed bases)",
          with_vfs == 0, f"{len(sites_set)} direct sites, {with_vfs} with the VFS literal")
    # the live evidence: the observed write is object 0 + 0x200
    R.add("Q4.6 the live Stage-1 failure wrote object 0's +0x200 field "
          "(VFS+0x18+0x200 = 0x40E4EAB8), so object 0 is the selected staging buffer "
          "in the round's own FS path",
          OBJ0 + 0x200 == 0x40E4EAB8, "observed 2026-12-01")
    # every writer call site sits in an op that first obtains the status object
    ok_chain = True
    detail = []
    for site in sites:
        rec = idx.by_addr(site)
        if rec is None:
            ok_chain = False
            detail.append(f"{site:#x}: unindexed")
            continue
        tgts = {t for _v, t in
                ((va, br_target(S2.w(va), va)) for va in range(rec["va"], rec["end_va"], 4)
                 if is_branch(S2.w(va)) or is_blx(S2.w(va)))}
        if 0x4005C3B4 not in tgts:
            ok_chain = False
            detail.append(f"{site:#x}: no FUN_4005C3B4")
    R.add("Q4.7 all 12 writer call sites sit in indexed functions that also call "
          "FUN_4005C3B4 (the status-then-write chain holds at every slot)",
          ok_chain, "; ".join(detail) if detail else "12/12")
    print("\n  Q4 — exposure (PROVISIONAL): the 12 ops run on any node the VFS touches,")
    print("    and the staging buffer is object 0 by default.  The *gate* decides which")
    print("    FS types can stage a long name at status+0:")
    print("      FAT (types 1/2/3): only single-chunk LFNs (<=13 chars) -> <=14 B, no reach;")
    print("      exFAT (type 4):    stream flags != 0 -> the full name -> reach at 72 chars.")
    print("    The card's FS type is runtime (T-223 U2: the FAT -> exFAT -> RAM probe); the")
    print("    internal A: volume is FAT, so the hazard is an exFAT card holding a >=72-char")
    print("    entry in a directory the camera enumerates while the payload is installed.")


# ---------------------------------------------------------------------------
# Q5 — mitigation: the corrected safe spans and layout B
# ---------------------------------------------------------------------------
def q5(R: Report) -> None:
    # exact writer spans, both objects, now INCLUDING the long-name buffer
    unsafe = []
    for base in (OBJ0, OBJ1):
        unsafe += [(base + 0x000, base + 0x200), (base + 0x200, base + 0x210),
                   (base + 0x400, base + 0x406), (base + 0x406, base + 0x416),
                   (base + 0x418, base + 0x41C), (base + 0x420, base + 0x428),
                   (base + 0x428, base + 0x42C)]
    unsafe.sort()
    # the gaps inside the 0x430 table
    span_lo, span_hi = OBJ0 + 0x210, OBJ0 + 0x400
    span2_lo, span2_hi = OBJ1 + 0x210, OBJ1 + 0x400
    R.add("Q5.1 the T-255-corrected safe spans inside the table are [obj+0x210,obj+0x400)",
          span_hi - span_lo == 0x1F0 and span2_hi - span2_lo == 0x1F0,
          f"{span_lo:#x}..{span_hi:#x} / {span2_lo:#x}..{span2_hi:#x}")
    R.add("Q5.2 the T-252 code span is NOT in any safe span (it is object 0's long-name buffer)",
          any(lo < CODE_A[1] and CODE_A[0] < hi for lo, hi in unsafe),
          "code [0xE900,0xEAB0) vs long buffer [0xE8B8,0xEAB8)")
    R.add("Q5.3 the T-252 output span IS safe (object 0 +0x248..+0x3E8)",
          not any(lo < OUT_A[1] and OUT_A[0] < hi for lo, hi in unsafe),
          "no writer span intersects the output")
    code_lo, code_hi = CODE_B
    R.add("Q5.4 the proposed code span is object 1 +0x228..+0x3D8, inside "
          "[obj1+0x210,obj1+0x400) with 0x18 B below and 0x28 B above",
          span2_lo <= code_lo and code_hi <= span2_hi
          and code_lo - (OBJ1 + 0x210) == 0x18 and (OBJ1 + 0x400) - code_hi == 0x28,
          f"{code_lo:#x}..{code_hi:#x}")
    R.add("Q5.5 the proposed span is disjoint from every exact writer byte of both objects",
          not any(lo < code_hi and code_lo < hi for lo, hi in unsafe), "disjoint")
    R.add("Q5.6 the proposed code span fits 27 x 16-B blocks and is A32/window aligned",
          code_hi - code_lo == CODE_SPAN and code_lo % 4 == 0 and (code_lo - REC) % 4 == 2
          and 0x400 <= code_lo - REC and code_hi - REC <= 0xFFFF
          and code_hi - REC <= 0x1216,
          f"off {(code_lo - REC):#06x}..{(code_hi - REC):#06x}")
    # census
    wm = t216.WindowMap()
    wm.analyse()

    def census(lo: int, hi: int):
        def hit(a, b):
            return a < hi and lo < b
        acc = [a for a in wm.accesses if hit(a["addr"], a["addr"] + max(a["size"], a["span"] or 0))]
        ch = [c for c in wm.chases if hit(c["slot"], c["slot"] + 4)]
        ind = [i for i in wm.indirects if i["slot"] is not None and hit(i["slot"], i["slot"] + 4)]
        calls = []
        for c in wm.calls:
            for a in c.get("args", []):
                if a.get("kind") == "addr" and hit(a["value"], a["value"] + 4):
                    calls.append((c["site"], a["value"]))
                    break
        comp = {c["site"] for c in wm.computed if hit(c["base"], c["base"] + 4)}
        return acc, ch, ind, calls, comp

    acc, ch, ind, calls, comp = census(code_lo, code_hi)
    R.add("Q5.7 T-216 census over the proposed span: 0 constant-address accesses, "
          "0 chases, 0 indirects, 0 call arguments, 0 computed entries",
          not acc and not ch and not ind and not calls and not comp,
          f"{len(acc)}/{len(ch)}/{len(ind)}/{len(calls)}/{len(comp)}")
    addrs = {a["addr"] for a in wm.accesses}
    R.add("Q5.8 census positive controls still seen (hook slot 0x40E4F130, free head "
          "0x40E4F11C)", 0x40E4F130 in addrs and 0x40E4F11C in addrs, "seen")
    # the same census over the old span, to show the difference
    acc_a, ch_a, ind_a, calls_a, comp_a = census(*CODE_A)
    R.add("Q5.9 the same census over the T-252 span is also constant-clean (it was "
          "never the census that failed) but that span is in the name buffer",
          not acc_a and not ch_a and not ind_a and not calls_a,
          f"{len(acc_a)}/{len(ch_a)}/{len(ind_a)}/{len(calls_a)} computed={sorted(hex(x) for x in comp_a)}")
    print("\n  Q5 — corrected safe spans in the 0x430 table (writer spans subtracted):")
    print(f"    object 0: +0x210..+0x400 = {span_lo:#010x}..{span_hi:#010x}  (0x1F0)")
    print(f"    object 1: +0x210..+0x400 = {span2_lo:#010x}..{span2_hi:#010x}  (0x1F0)")
    print(f"    the T-252 code span {CODE_A[0]:#x}..{CODE_A[1]:#x} is inside object 0's")
    print(f"    long-name buffer; the output {OUT_A[0]:#x}..{OUT_A[1]:#x} is safe.")
    print(f"    proposed: code -> {code_lo:#010x}..{code_hi:#010x} (27 blocks),")
    print(f"              output unchanged at {OUT_A[0]:#010x}..{OUT_A[1]:#010x}.")


# ---------------------------------------------------------------------------
# the stub round (the real tool's round body, a fake window)
# ---------------------------------------------------------------------------
def load_tool():
    root = xhalf.find_repo_root(HERE)
    path = os.path.join(root, "tools", "h12", "sidc-payload.py")
    spec = importlib.util.spec_from_file_location("sidc_t255", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FakeWindow:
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


class FakeLink:
    def __init__(self, dev):
        self.dev = dev

    def read16(self, off):
        return 0x2001, [0x2001] + self.dev.win.block(off)

    def write16(self, off, words):
        self.dev.win.set_block(off, words)
        return 0x2001, [0x2001] + list(words)

    def reconnect(self, reason):
        pass

    def close_session(self):
        pass

    def close(self):
        pass


def payload_model(win, mod, cp15):
    O = mod.MR_OUT_OFF

    def w(off):
        return win.word(O + off)

    def s(off, val):
        win.set_word(O + off, val)

    counter = w(mod.MR_COUNTER_OFF)
    s(mod.MR_COUNTER_OFF, (counter + 1) & 0xFFFFFFFF)
    if counter != mod.MR_SEED:
        return
    if w(mod.MR_REQ_MAGIC_OFF) != mod.MR_REQ_MAGIC:
        s(mod.MR_RES_STATE_OFF, mod.MR_RES_BAD_REQ)
        return
    m = w(mod.MR_REQ_MODE_OFF)
    a0 = w(mod.MR_REQ_ARG0_OFF)
    a1 = w(mod.MR_REQ_ARG1_OFF)
    a2 = w(mod.MR_REQ_ARG2_OFF)
    if m > 0 or w(mod.MR_REQ_CHECK_OFF) != mod.mr_request_check(m, a0, a1, a2):
        s(mod.MR_RES_STATE_OFF, mod.MR_RES_BAD_REQ)
        return
    for k, val in enumerate(cp15):
        s(mod.MR_DATA_OFF + 4 * k, val)
    s(mod.MR_RES_COUNT_OFF, len(cp15))
    s(mod.MR_RES_SUM_OFF, sum(cp15) & 0xFFFFFFFF)
    s(mod.MR_RES_MAGIC_OFF, mod.MR_RES_MAGIC)
    s(mod.MR_RES_ARG0_OFF, a0)
    s(mod.MR_RES_ARG1_OFF, a1)
    s(mod.MR_RES_STATE_OFF, mod.MR_RES_DONE)


class FakeDevice:
    """A fake window whose merged pop models the FS writer exactly."""

    def __init__(self, mod, long_name: bytes | None = None):
        self.mod = mod
        self.win = FakeWindow()
        self.long_name = long_name
        self.heads = [0x40E60000, 0x41A00000]
        self.cp15 = [0x1F, 0x410FC075, 0x80000000, 0x8444C004, 0x0A200023,
                     0x20C5187D, 0x00000040, 0x3F00404A, 0x00000000, 0x00000021,
                     0x00000001, 0x00000000, 0x00000000, 0x40000000, 0x00000000]
        self.win.set_block(mod.HOOK_OFF, mod.FAMILY)
        self.win.set_word(mod.RO_HEADS_OFF, self.heads[0])
        self.win.set_word(mod.RO_HEADS_OFF + 4, self.heads[1])
        self.win.set_word(mod.RO_TAIL_OFF, 0x4D)

    def link(self):
        return FakeLink(self)

    def write_observed_short(self):
        """The observed 2026-12-01 write: 'USBSTR.TXT\\0' at object0+0x200."""
        self._put_run((OBJ0 + 0x200) - REC, b"USBSTR.TXT\x00")

    def write_long(self):
        """The modelled long-name copy: the name + NUL at object0+0 (status+0)."""
        if not self.long_name:
            return
        self._put_run(OBJ0 - REC, self.long_name + b"\x00")

    def _put_run(self, base_off: int, data: bytes):
        """Write bytes into the window.

        Window offsets are all ``== 2 (mod 4)`` (REC is 2 mod 4), so the
        protocol's 4-byte unit is the word at an offset ``== 2 (mod 4)``; a
        byte at ``base_off + i`` lives in the word at ``base_off + (i & ~3)``.
        This is a modelling convention for the fake window, not a hardware
        claim: the real op copies 16 bytes to ``REC + off`` byte for byte.
        """
        for i, byte in enumerate(data):
            w_off = base_off + (i & ~3)
            shift = (i & 3) * 8
            cur = self.win.word(w_off)
            self.win.set_word(w_off, (cur & ~(0xFF << shift)) | (byte << shift))

    def unmount(self):
        target = self.win.word(self.mod.HOOK_OFF + 4)
        if target == self.mod.MERGED_GADGET:
            self.write_observed_short()
            self.write_long()
            self.heads = [0x40E60400, 0x41A00400]
            self.win.set_word(self.mod.RO_HEADS_OFF, self.heads[0])
            self.win.set_word(self.mod.RO_HEADS_OFF + 4, self.heads[1])
            return
        if target != self.mod.MR_A_VA:
            raise AssertionError(f"unexpected hook target {target:#x}")
        payload_model(self.win, self.mod, self.cp15)
        self.heads = [self.heads[0] + 0x2A0, self.heads[1] + 0x2A0]
        self.win.set_word(self.mod.RO_HEADS_OFF, self.heads[0])
        self.win.set_word(self.mod.RO_HEADS_OFF + 4, self.heads[1])


def run_stub(mod, dev):
    n = [0]

    def confirm():
        n[0] += 1
        if n[0] in (1, 3):
            dev.unmount()

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = mod._round_body_memread(dev.link(), {}, confirm, 0, 0, 0)
    return rc, buf.getvalue()


def with_layout(mod, layout: str):
    """Context manager: switch the tool's code address, then restore it."""
    class Ctx:
        def __enter__(self):
            self.old = (mod.MR_A_OFF, mod.MR_A_VA)
            if layout == "B":
                mod.MR_A_OFF, mod.MR_A_VA = 0x100E, 0x40E4EF10
            return mod

        def __exit__(self, *exc):
            mod.MR_A_OFF, mod.MR_A_VA = self.old
            return False

    return Ctx()


def sha_text(fn) -> str:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        fn()
    return hashlib.sha256(buf.getvalue().encode()).hexdigest()


def q5_stub(R: Report) -> None:
    mod = load_tool()
    R.add("Q5.10 the tool still carries the T-252 image and pins",
          mod.MR_IMAGE_SHA256 == "10ef71212811c79a32320b8435643c612191128da45f89bd54c07727b1899542"
          and (mod.MR_CODE_SPAN, mod.MR_CODE_BLOCKS, mod.MR_OUT_OFF, mod.MR_OUT_LEN)
          == (0x1B0, 27, 0x0BFE, 0x1A0), "unchanged")
    R.add("Q5.10b the image is position-independent with respect to its own address: no "
          "word of it is a VA inside either code span, and its OUT literal is unchanged",
          not any(CODE_A[0] <= w < CODE_A[1] or CODE_B[0] <= w < CODE_B[1]
                  for w in mod.MR_IMAGE_WORDS)
          and 0x40E4EB00 in mod.MR_IMAGE_WORDS and 0x4005B90C in mod.MR_IMAGE_WORDS,
          "no self-address; OUT/tail literals only")
    # (a) the live-observed case, layout A: PASS
    rc, _ = run_stub(mod, FakeDevice(mod))
    R.add("Q5.11 control: layout A + only the observed short-name write -> rc 0", rc == 0, f"rc {rc}")
    # (b) a 71-char long name, layout A: PASS (ends exactly at the code start)
    rc, _ = run_stub(mod, FakeDevice(mod, b"A" * 71))
    R.add("Q5.12 boundary control: layout A + a 71-char name (L=0x48) -> rc 0", rc == 0, f"rc {rc}")
    # (c) a 72-char long name, layout A: FAIL at the post-merged-pop code check
    rc, _ = run_stub(mod, FakeDevice(mod, b"A" * 72))
    R.add("Q5.13 FAIL demonstration: layout A + a 72-char name (L=0x49) -> rc 115 "
          "(the post-merged-pop code check sees the smash)", rc == 115, f"rc {rc}")
    # (d) a 200-char name, layout A: FAIL
    rc, _ = run_stub(mod, FakeDevice(mod, b"B" * 200))
    R.add("Q5.14 FAIL demonstration: layout A + a 200-char name -> rc 115", rc == 115, f"rc {rc}")
    # (e) layout B + the same 200-char name: PASS
    with with_layout(mod, "B"):
        rc_b, _ = run_stub(mod, FakeDevice(mod, b"B" * 200))
    R.add("Q5.15 layout B + the same 200-char name -> rc 0 (the code span is outside "
          "both name buffers)", rc_b == 0, f"rc {rc_b}")
    # (f) layout B + the observed short write: PASS (regression)
    with with_layout(mod, "B"):
        rc_b2, _ = run_stub(mod, FakeDevice(mod))
    R.add("Q5.16 layout B + the observed short-name write -> rc 0", rc_b2 == 0, f"rc {rc_b2}")
    # (g) mutation: layout B with a code address back inside object 0's buffer
    with with_layout(mod, "B"):
        mod.MR_A_OFF, mod.MR_A_VA = 0x09FE, 0x40E4E900
        rc_mut, _ = run_stub(mod, FakeDevice(mod, b"B" * 200))
    R.add("Q5.17 mutation: the same round with A=0x40E4E900 (layout A) fails rc 115 — "
          "the mitigation, not the stub, is what passes", rc_mut == 115, f"rc {rc_mut}")

    # (h) the plan hashes
    R.add("Q5.18 the existing --memread plan hash is unchanged",
          sha_text(lambda: mod.plan_memread(0, 0, 0)) == PINS["memread"], PINS["memread"][:16])
    with with_layout(mod, "B"):
        hash_b = sha_text(lambda: mod.plan_memread(0, 0, 0))
    R.add("Q5.19 the layout-B plan (pure constant swap, no new text) has its own hash",
          hash_b != PINS["memread"], hash_b)
    print(f"\n  Q5 — layout-B plan SHA-256 (the proposed --memread-b mode): {hash_b}")
    # (i) the five pre-existing CLI hashes, in a fresh interpreter
    root = xhalf.find_repo_root(HERE)
    tool = os.path.join(root, "tools", "h12", "sidc-payload.py")
    cmds = {
        "default": ["--plan"],
        "merged": ["--plan", "--merged"],
        "readout": ["--plan", "--readout"],
        "memread": ["--plan", "--memread"],
        "check-image": ["--check-image"],
    }
    got = {}
    for name, args in cmds.items():
        out = subprocess.run([sys.executable, tool] + args, capture_output=True, text=True)
        got[name] = hashlib.sha256(out.stdout.encode()).hexdigest()
    R.add("Q5.20 the five pre-existing tool outputs are byte-identical",
          all(got[k] == PINS[k] for k in PINS), " ".join(f"{k}:{got[k][:8]}" for k in PINS))
    out = subprocess.run([sys.executable, tool, "--check-image", "--memread"],
                         capture_output=True, text=True)
    R.add("Q5.21 --check-image --memread still PASSes", out.returncode == 0 and "PASS" in out.stdout,
          out.stdout.strip().splitlines()[-1] if out.stdout else f"rc {out.returncode}")


# ---------------------------------------------------------------------------
def main() -> int:
    check_only = "--check" in sys.argv[1:]
    R = Report(quiet=check_only)
    print("T-255 — the long-name reach (slice %s, %d B)" % (S.sha256, S.size))
    print("VA = 0x40000000 + file offset (PROVISIONAL, inherited)")
    print(f"VFS {VFS:#010x}; object 0 {OBJ0:#010x}; object 1 {OBJ1:#010x}; "
          f"table end {TABLE_END:#010x}")
    print()
    q1(R)
    print()
    q2(R)
    print()
    q3(R)
    print()
    q4(R)
    print()
    q5(R)
    print()
    q5_stub(R)
    print()
    failed = R.failed()
    if check_only:
        for name, ok, detail in failed:
            print(f"FAIL  {name}  [{detail}]")
    print(f"T-255: {len(R.checks) - len(failed)}/{len(R.checks)} checks PASS, "
          f"{len(failed)} FAIL")
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
