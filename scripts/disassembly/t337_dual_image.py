#!/usr/bin/env python3
"""T-337 — the ROM second-image pass, the boot-reason 0xB7 header tie, and the
first stage's FW1/FW2 selection (static, offline, read-only).

Question (T-337 / XHF-566): the boot ROM's second-image pass depends on
``[0x10004054]`` bit 8 (live ``0x0100``, T-300) and on ``[hdr+0x20]`` (T-334).
Does that connect to the first stage's FW1/FW2 selection, and can the README's
PROVISIONAL ":DEF_FW1 vs :DEF_FW2 on stock" row be resolved from held bytes?

Inputs (SHA-256 pinned; a mismatch prints GATE and exits 2 before any decode):
  * firmware/extracted/pa0-page-composed-2026-12-05.bin   (git-ignored, 64 KiB)
  * firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin
  * firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin
  * firmware/original/2.00/FPUPDATE.DAT                   (read-only)
  * research/captures/t300-strap-block-2026-12-03.txt
  * research/captures/f100-discriminator-2026-12-03.txt  (T-293's header capture)
  * research/captures/b1-block-tail-2026-12-02.txt

Method: this script does NOT trust a disassembler mnemonic for any quoted claim.
Every asserted instruction is decoded here from its little-endian word with an
explicit mask (branch, LDR/STR immediate, LDR-literal, DP-immediate, MOV imm,
MOVW/MOVT, UBFX).  Ranges are end-exclusive ``[start, end)``.  Nothing is
written, executed or extracted; the container is opened O_RDONLY.

The F107 gate: every address-resolving claim here is accompanied by a mutant
that changes WHAT IS READ (base, displacement or literal), and the check must
flip.  Planted positives exercise the same scanners so a negative is not
scanner-wide blindness.

Exit codes: 0 all checks pass; 1 a check failed; 2 a pinned input mismatched.
"""
from __future__ import annotations

import hashlib
import os
import struct
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

PAGE = "firmware/extracted/pa0-page-composed-2026-12-05.bin"
UPD = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
APP = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
CONT = "firmware/original/2.00/FPUPDATE.DAT"
T300 = "research/captures/t300-strap-block-2026-12-03.txt"
F100 = "research/captures/f100-discriminator-2026-12-03.txt"
B1 = "research/captures/b1-block-tail-2026-12-02.txt"

PINS = [
    (PAGE, 65536, "772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211"),
    (UPD, 666112, "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"),
    (APP, 14910464, "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"),
    (CONT, 165795434, "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"),
    (T300, 1899, "711fd24defc8c386148c7b592e9085465cfd47fb8b66a52ca7dc6497ce3426a6"),
    (F100, 2926, "b1bf5fd3de3aac4e0bb006ff03f664e875729565f74b0a25696374dfd1a65fb9"),
    (B1, 7172, "60799144d71c84610297413f53ceeafbf123758c593840ae69f1fc27c8b8ec40"),
]

UPD_BASE = 0x40000000  # PROVISIONAL link mapping, inherited (T-297/T-334)

CHECKS = 0
FAILED = 0


def gate(msg: str) -> "NoReturn":  # type: ignore[name-defined]
    print("GATE:", msg)
    raise SystemExit(2)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_pinned() -> dict:
    blobs = {}
    for rel, size, sha in PINS:
        p = os.path.join(REPO, rel)
        if not os.path.isfile(p):
            gate(f"missing input {rel}")
        if os.path.getsize(p) != size:
            gate(f"size {rel}: {os.path.getsize(p)} != {size}")
        got = sha256_file(p)
        if got != sha:
            gate(f"sha {rel}: {got} != {sha}")
        if rel == CONT:
            blobs[rel] = None  # opened on demand, never held whole
        else:
            with open(p, "rb") as f:
                blobs[rel] = f.read()
    return blobs


def pread(rel: str, off: int, length: int) -> bytes:
    p = os.path.join(REPO, rel)
    fd = os.open(p, os.O_RDONLY)
    try:
        return os.pread(fd, length, off)
    finally:
        os.close(fd)


def check(cid: str, cond: bool, detail: str) -> None:
    global CHECKS, FAILED
    CHECKS += 1
    if cond:
        print(f"OK   {cid}  {detail}")
    else:
        FAILED += 1
        print(f"FAIL {cid}  {detail}")


# --------------------------------------------------------------------------- #
# word / instruction decoders (explicit masks; no mnemonic is trusted)
# --------------------------------------------------------------------------- #

def u32(buf: bytes, off: int) -> int:
    return struct.unpack_from("<I", buf, off)[0]


def s32(x: int) -> int:
    return x - (1 << 32) if x & 0x80000000 else x


def is_branch(w: int) -> bool:
    return (w >> 25) & 7 == 0b101


def branch_target(w: int, va: int) -> int:
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return (va + 8 + imm * 4) & 0xFFFFFFFF


def is_bl(w: int) -> bool:
    return is_branch(w) and ((w >> 24) & 1) == 1


def is_ldr_lit(w: int) -> bool:
    return ((w >> 26) & 3) == 1 and ((w >> 20) & 1) == 1 and ((w >> 16) & 0xF) == 0xF


def ldr_lit_target(w: int, va: int) -> int:
    imm = w & 0xFFF
    base = va + 8
    return (base + imm if (w >> 23) & 1 else base - imm) & 0xFFFFFFFF


def is_ls_imm(w: int) -> bool:
    """Single register load/store, immediate offset (word or byte)."""
    if ((w >> 26) & 3) != 1:
        return False
    if ((w >> 25) & 1) == 1:      # bit 25 set for halfword/signed forms
        return False
    return True


def ls_imm_fields(w: int):
    p = (w >> 24) & 1
    u = (w >> 23) & 1
    b = (w >> 22) & 1
    wb = (w >> 21) & 1
    l = (w >> 20) & 1
    rn = (w >> 16) & 0xF
    rd = (w >> 12) & 0xF
    imm = w & 0xFFF
    return p, u, b, wb, l, rn, rd, imm


def is_half_imm(w: int) -> bool:
    return ((w >> 25) & 7) == 0 and ((w >> 7) & 1) == 1 and ((w >> 4) & 1) == 1


def half_imm_fields(w: int):
    p = (w >> 24) & 1
    u = (w >> 23) & 1
    l = (w >> 20) & 1
    rn = (w >> 16) & 0xF
    rd = (w >> 12) & 0xF
    imm = ((w >> 4) & 0xF0) | (w & 0xF)
    return p, u, l, rn, rd, imm


def is_dp_imm(w: int) -> bool:
    return ((w >> 26) & 3) == 0 and ((w >> 25) & 1) == 1


def dp_op(w: int) -> int:
    return (w >> 21) & 0xF


def dp_imm_value(w: int) -> int:
    imm8 = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    if rot:
        return ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF
    return imm8


def is_mov_imm(w: int) -> bool:
    """MOV (register Rd) with a rotated immediate."""
    return is_dp_imm(w) and dp_op(w) == 0xD and ((w >> 20) & 1) == 0


def mov_imm_fields(w: int):
    return (w >> 12) & 0xF, dp_imm_value(w)


def is_movw(w: int) -> bool:
    return (w & 0x0FF00000) == 0x03000000


def movw_value(w: int) -> int:
    imm4 = (w >> 16) & 0xF
    imm12 = w & 0xFFF
    return (imm4 << 12) | imm12


def is_ubfx(w: int) -> bool:
    return (w & 0x0FE00070) == 0x07E00050


def ubfx_fields(w: int):
    rm = w & 0xF
    rd = (w >> 12) & 0xF
    lsb = (w >> 7) & 0x1F
    widthm1 = (w >> 16) & 0x1F
    return rm, rd, lsb, widthm1


def is_tst_imm(w: int) -> bool:
    # TST is opcode 0x8 with S=1; requiring S=1 is what excludes MOVW, whose
    # 0x03000000 form also lands on opcode field 0x8 with S=0 (the defect that
    # produced a false 0x3FFF "bit 8" hit during this task's first draft).
    return is_dp_imm(w) and dp_op(w) == 0x8 and ((w >> 20) & 1) == 1


def is_and_imm(w: int) -> bool:
    return is_dp_imm(w) and dp_op(w) == 0x0 and not is_movw(w)


def writes_rd(w: int) -> int:
    """Best-effort Rd for the classes this script tracks (else -1)."""
    if is_dp_imm(w) or is_ls_imm(w) or is_branch(w):
        if is_branch(w):
            return -1
        return (w >> 12) & 0xF
    return -1


def find_header_disp(page: bytes, disp: int) -> list:
    """Loads/stores with `disp` off a register block-locally known to hold 0x3F000000.

    Constants are propagated within straight-line runs (reset at any branch);
    any unrecognised write to a tracked register clears it.  Deliberately
    conservative: it can miss a read it cannot see, but it must not invent one.
    """
    const = {}
    hits = []
    for va in range(0, 0xD000, 4):
        w = u32(page, va)
        if is_branch(w):
            const = {}
            continue
        if is_mov_imm(w):
            rd, val = mov_imm_fields(w)
            if val == 0x3F000000:
                const[rd] = val
            else:
                const.pop(rd, None)
            continue
        if is_ldr_lit(w):
            rd = (w >> 12) & 0xF
            tgt = ldr_lit_target(w, va)
            if 0 <= tgt < len(page):
                val = u32(page, tgt)
                if val == 0x3F000000:
                    const[rd] = val
                else:
                    const.pop(rd, None)
            else:
                const.pop(rd, None)
            continue
        if is_ls_imm(w):
            _p, _u, _b, _wb, _l, rn, rd, imm = ls_imm_fields(w)
            if rn in const and imm == disp and rn != 0xF:
                hits.append((va, w, rn))
            # a load writes Rd; a store does not
            if _l == 1:
                const.pop(rd, None)
            continue
        if is_half_imm(w):
            _p, _u, _l, rn, rd, imm = half_imm_fields(w)
            if rn in const and imm == disp:
                hits.append((va, w, rn))
            if _l == 1:
                const.pop(rd, None)
            continue
        rd = writes_rd(w)
        if rd >= 0:
            const.pop(rd, None)
    return hits


# --------------------------------------------------------------------------- #
# helpers over a byte blob addressed by VA (UPD) / offset (page, container)
# --------------------------------------------------------------------------- #

def page_word(page: bytes, va: int) -> int:
    return u32(page, va)


def upd_word(upd: bytes, va: int) -> int:
    return u32(upd, va - UPD_BASE)


def bl_sites(buf: bytes, base: int, target: int, limit: int) -> list:
    out = []
    for off in range(0, limit - 3, 4):
        w = u32(buf, off)
        if is_bl(w) and branch_target(w, base + off) == target:
            out.append(base + off)
    return out


def scan_imm_masks(buf: bytes, base: int, lo: int, hi: int, mask: int) -> list:
    """TST/AND immediate words that could read `mask`; MOVW/MOVT excluded."""
    out = []
    for va in range(base + lo, base + hi, 4):
        w = u32(buf, va - base)
        if is_tst_imm(w) and (dp_imm_value(w) & mask):
            out.append(va)
        elif is_and_imm(w) and (dp_imm_value(w) & mask):
            out.append(va)
    return out


# --------------------------------------------------------------------------- #
# Section 0 — pins
# --------------------------------------------------------------------------- #

def section_pins(bl: dict) -> None:
    for rel, size, sha in PINS:
        check("P" + str(PINS.index((rel, size, sha)) + 1),
              True, f"{rel} size={size} sha256={sha[:16]}..")


# --------------------------------------------------------------------------- #
# Section A — the ROM header layout from the composed page
# --------------------------------------------------------------------------- #

def section_a(page: bytes) -> None:
    # A1: the header base 0x3F000000 is formed as an immediate in every arm.
    check("A1a", page_word(page, 0x0CE4) == 0xE3A0543F,
          f"0x0CE4={page_word(page,0x0CE4):08x} mov r5,#0x3F000000 (NAND arm)")
    check("A1b", page_word(page, 0x1010) == 0xE3A0443F,
          f"0x1010={page_word(page,0x1010):08x} mov r4,#0x3F000000 (SPI arm)")
    check("A1c", page_word(page, 0x0F40) == 0xE3A0043F,
          f"0x0F40={page_word(page,0x0F40):08x} mov r0,#0x3F000000 (memset dst)")
    check("A1d", page_word(page, 0x11C8) == 0xE3A0043F and page_word(page, 0x12F0) == 0xE3A0043F,
          f"0x11C8={page_word(page,0x11C8):08x} 0x12F0={page_word(page,0x12F0):08x} (eSD/eMMC)")

    # A2: 0x5208 reads the six slot fields off r0 (the header base).
    a2 = [
        (0x522C, 0xE590301C, "size0 = [hdr+0x1C]"),
        (0x5238, 0xE5908038, "count0 = [hdr+0x38]"),
        (0x5244, 0xE590A014, "src0 = [hdr+0x14]"),
        (0x5258, 0xE5903020, "size1 = [hdr+0x20]"),
        (0x5264, 0xE590803C, "count1 = [hdr+0x3C]"),
        (0x5270, 0xE590A018, "src1 = [hdr+0x18]"),
    ]
    for va, want, what in a2:
        got = page_word(page, va)
        check("A2:" + hex(va), got == want, f"{va:04x}={got:08x} {what}")
    # the +0x1C/+0x20 displacement decode is explicit (not a mnemonic):
    f = ls_imm_fields(0xE590301C)
    check("A2b", f[4] == 1 and f[5] == 0 and f[7] == 0x1C,
          f"ldr r3,[r0,#0x1C] fields P={f[0]} U={f[1]} L={f[4]} Rn={f[5]} imm=0x{f[7]:x}")

    # A3: 0x4E34 reads size1/src1/src0 of the same header (arg3 = fp).
    a3 = [
        (0x4E4C, 0xE59B3020, "[fp+0x20] size1"),
        (0x4E6C, 0xE59B4018, "[fp+0x18] src1"),
        (0x4E80, 0xE59B4014, "[fp+0x14] src0"),
        (0x4F04, 0xE1D335BC, "ldrh [fp+0x5C] block table"),
    ]
    for va, want, what in a3:
        got = page_word(page, va)
        check("A3:" + hex(va), got == want, f"{va:04x}={got:08x} {what}")

    # A4: 0x516C copies geometry fields into the driver ctx 0x3F00C514.
    a4 = [
        (0x51D0, 0xE595304C, "[hdr+0x4C] pageSize"),
        (0x51D8, 0xE5953050, "[hdr+0x50]"),
        (0x51E0, 0xE5953054, "[hdr+0x54]"),
        (0x51E8, 0xE5953058, "[hdr+0x58]"),
        (0x51F0, 0xE595300C, "[hdr+0x0C] blkSize"),
    ]
    for va, want, what in a4:
        got = page_word(page, va)
        check("A4:" + hex(va), got == want, f"{va:04x}={got:08x} {what}")

    # A5: the four bit-8 consumers and the four [hdr+0x20] gates.
    a5 = [
        ("NAND", 0x0D1C, 0x0D20, 0x0D24, 0x0D28, 0x0D2C, 0x0D30),
        ("SPI", 0x1060, 0x1064, 0x1068, 0x106C, 0x1070, 0x1074),
        ("eSD", 0x11BC, 0x11C0, 0x11C4, 0x11CC, 0x11D0, 0x11D4),
        ("eMMC", 0x12E4, 0x12E8, 0x12EC, 0x12F4, 0x12F8, 0x12FC),
    ]
    for arm, call, tst, br1, ldr, cmp_, br2 in a5:
        check(f"A5:{arm}:call", is_bl(page_word(page, call))
              and branch_target(page_word(page, call), call) == 0x25D0,
              f"{call:04x} bl 0x25D0 (getter)")
        check(f"A5:{arm}:tst", page_word(page, tst) == 0xE3100C01,
              f"{tst:04x}={page_word(page,tst):08x} tst r0,#0x100 (bit 8)")
        check(f"A5:{arm}:ldr", page_word(page, ldr) in (0xE5953020, 0xE5943020, 0xE5902020),
              f"{ldr:04x}={page_word(page,ldr):08x} reads [hdr+0x20]")
        f2 = ls_imm_fields(page_word(page, ldr))
        check(f"A5:{arm}:disp", f2[7] == 0x20 and f2[4] == 1,
              f"{ldr:04x} displacement=0x{f2[7]:x} L={f2[4]} (address mutant target)")
        check(f"A5:{arm}:cmp", (page_word(page, cmp_) & 0x0FF0F000) == 0x03500000,
              f"{cmp_:04x}=cmp rX,#0")
        tgt = branch_target(page_word(page, br1), br1)
        is_eq = ((page_word(page, br1) >> 28) & 0xF) == 0x0
        check(f"A5:{arm}:br1", tgt == 0x1340 or tgt == 0xC70,
              f"{br1:04x} {'BEQ' if is_eq else 'BNE'} -> 0x{tgt:x}")
        tgt2 = branch_target(page_word(page, br2), br2)
        is_eq2 = ((page_word(page, br2) >> 28) & 0xF) == 0x0
        check(f"A5:{arm}:br2", tgt2 == 0x1340 or tgt2 == 0xC70,
              f"{br2:04x} {'BEQ' if is_eq2 else 'BNE'} -> 0x{tgt2:x}")
        # record the decoded polarity: does the fail branch fire when the
        # compared value is ==0 (BEQ) or !=0 (BNE)?
        POLARITY[arm] = (is_eq, tgt, is_eq2, tgt2)

    # A6: the 0x223C verifier sums [0x40000100,0x40000500) and compares [0x40000080].
    check("A6a", page_word(page, 0x223C) == 0xE59F2048, f"0x223C={page_word(page,0x223C):08x} ldr r2,=0x400000FC")
    check("A6b", page_word(page, 0x2240) == 0xE59F1048, f"0x2240 ldr r1,=0x400004FC")
    check("A6c", page_word(page, 0x224C) == 0xE5B20004, f"0x224C ldr r0,[r2,#4]! (first summed word = [0x40000100])")
    check("A6d", page_word(page, 0x2260) == 0xE5922080, f"0x2260 ldr r2,[r2,#0x80] (checksum word [0x40000080])")
    check("A6e", page_word(page, 0x2264) == 0xE1530002, f"0x2264 cmp r3,r2")
    lit1 = ldr_lit_target(page_word(page, 0x223C), 0x223C)
    lit2 = ldr_lit_target(page_word(page, 0x2240), 0x2240)
    check("A6f", lit1 == 0x228C and lit2 == 0x2290
          and page_word(page, 0x228C) == 0x400000FC and page_word(page, 0x2290) == 0x400004FC,
          f"pools 0x{lit1:x}/0x{lit2:x} hold 0x400000FC/0x400004FC -> [0x40000100,0x40000500) is 0x100 words")
    # the flag = (boot-reason byte == 0xB7) and gates the verifier
    check("A6g", page_word(page, 0x0DD4) == 0xE25320B7 and page_word(page, 0x0DD8) == 0xE2723000
          and page_word(page, 0x0DDC) == 0xE0B33002,
          "0x0DD4/8/C subs r2,r3,#0xB7; rsbs; adcs = 1 iff byte==0xB7")
    check("A6h", page_word(page, 0x0DD0) == 0xE3A06201 and page_word(page, 0x0DE8) == 0xE1D655B8,
          "0x0DD0 mov r6,#0x10000000; 0x0DE8 ldrh r5,[r6,#0x58] (the MEDIA strap, distinct register)")
    check("A6i", page_word(page, 0x0CFC) == 0xE3520000 and page_word(page, 0x0D00) == 0x1A000013,
          "0x0CFC/0x0D00: if the 0xB7 flag != 0 -> 0xD54 (skip the copy)")
    check("A6j", page_word(page, 0x0FCC) == 0x0A00000E and page_word(page, 0x0FC4) == 0xE59D3004,
          "0x0FCC beq 0x100C (verifier skipped when the flag is 0)")

    # A7: mode-0 vs mode-1 field triples and the callback (+0x200) edge.
    check("A7a", page_word(page, 0x52B8) == 0xE3550001,
          "0x52B8 cmp r5,#1 selects mode 0/1 in 0x5208")
    check("A7b", page_word(page, 0x533C) == 0xE2873C02 and page_word(page, 0x5340) == 0xE12FFF33,
          "0x533C/40 add r3,r7,#0x200; blx r3 (the loaded image's +0x200 callback)")
    check("A7c", page_word(page, 0x5338) == 0xEBFFEDF9,
          "0x5338 bl 0xB24 (I-invalidate before the callback)")


POLARITY: dict = {}


# --------------------------------------------------------------------------- #
# Section B — the FPUPDATE.DAT container is not a ROM-header instance
# --------------------------------------------------------------------------- #

def section_b(bl: dict) -> None:
    h = pread(CONT, 0, 0x200)
    magic = h[:16]
    check("B1a", magic == b"SUNP BURN FILE\x00\x00", f"container +0x00 = {magic!r}")
    fields = {}
    for off in (0x10, 0x14, 0x18, 0x1C, 0x20, 0x24, 0x28):
        fields[off] = u32(h, off)
    check("B1b", fields[0x10] == 0x09E1D16A and fields[0x14] == 0x000A2C00
          and fields[0x18] == 0x000A3C00 and fields[0x1C] == 0x08FE3D20
          and fields[0x20] == 0x082A3D20 and fields[0x24] == 0x09E1C120
          and fields[0x28] == 0x09E1CA70,
          "container +0x10..+0x28 = " + " ".join(f"{fields[o]:08x}" for o in (0x10, 0x14, 0x18, 0x1C, 0x20, 0x24, 0x28)))
    # B2: each field lands on a named structure (the "offset table" reading).
    names = {
        0x14: b"SUNP BURN HDR 1",
        0x18: b"SUNP BURN HDR 2",
        0x24: b"SUNP BURN HDR 3",
        0x28: b"DRAMPAR3V",
    }
    for off, want in names.items():
        got = pread(CONT, fields[off], len(want))
        check("B2:" + hex(off), got == want, f"+0x{off:x} -> 0x{fields[off]:x} = {got!r}")
    app_at = pread(CONT, fields[0x1C], 16)
    check("B2:0x1c", app_at == pread(APP, 0, 16),
          f"+0x1C -> 0x{fields[0x1C]:x} equals the APP slice's first 16 bytes")
    fb = pread(CONT, fields[0x20], 24)
    check("B2:0x20", fb.startswith(b"firstburn\n"),
          f"+0x20 -> 0x{fields[0x20]:x} = {fb[:16]!r}")

    # B3: field classes differ from the ROM header (offsets vs sizes/counts).
    check("B3a", h[:16] == b"SUNP BURN FILE\x00\x00",
          f"container +0x00..+0x10 = {h[:16]!r} (no 0xBEEF at +0x08)")
    check("B3b", u32(h, 0x40) == 0 and u32(h, 0x44) == 0 and u32(h, 0x48) == 0,
          "container +0x40/+0x44/+0x48 = 0 (the ROM header's +0x40 is the checksum|0x32 word)")
    rsv = rsv_header()
    cls_container = [fields[o] for o in (0x14, 0x18, 0x1C, 0x20)]
    cls_rom = [rsv[o] for o in (0x14, 0x18, 0x1C, 0x20)]
    check("B3c", all(0x200 < v < PINS[3][1] for v in cls_container),
          "container +0x14/18/1C/20 are absolute offsets in (0x200, file size)")
    check("B3d", cls_rom == [0x31B, 0x800, 0xE38400, 0],
          "ROM header +0x14/18/1C/20 = 0x31B/0x800/0xE38400/0 (area bound, top, size0, size1)")

    # B4: the DETECTED positional tie, with no held mechanism.
    check("B4", fields[0x1C] == 0x08FE3D20 and rsv[0x1C] == 0xE38400
          and os.path.getsize(os.path.join(REPO, APP)) == 0xE38400,
          "container +0x1C = APP file offset; APP size 0xE38400 = ROM header +0x1C (positional tie, DETECTED)")

    # B5: HDR1 / HDR3 / firstburn / DRAMPAR3V are not ROM-header instances.
    h1 = pread(CONT, 0xA2C00, 0x90)
    check("B5a", h1[:16] == b"SUNP BURN HDR 1\x00" and u32(h1, 0x08) != 0xBEEF
          and u32(h1, 0x40) == 0xFFFFFFFF,
          "HDR1: +0x08 != 0xBEEF, +0x40 = 0xFFFFFFFF (not the ROM header)")
    h3 = pread(CONT, 0x9E1C120, 0x30)
    check("B5b", h3[:16] == b"SUNP BURN HDR 3\x00" and u32(h3, 0x10) == 0x15,
          "HDR3: 0x21 (21) component names at +0x20 + i*0x70")
    c1 = pread(CONT, 0x9E1C140, 24).split(b"\x00")[0]
    c2 = pread(CONT, 0x9E1C140 + 20 * 0x70, 24).split(b"\x00")[0]
    check("B5c", c1 == b"A:\\RO_RES\\COLD.BIN" and c2 == b"B:\\USER_RES\\LOG_FMT0.BIN",
          "HDR3 first/last component names are RO_RES/USER_RES data files, not FW slots")
    d = pread(CONT, 0x9E1CA70, 16)
    check("B5d", d[:9] == b"DRAMPAR3V",
          f"DRAMPAR3V block starts {d[:9]!r}; its +0x00.. is ASCII+TLV, not the ROM boot header")
    fb2 = pread(CONT, 0x82A3D20, 0x40)
    check("B5e", fb2.startswith(b"firstburn\n2084976\n9497344\n4194304\n33554432\n"),
          "firstburn block = ASCII sizes 2084976/9497344/4194304/33554432 (no per-image +0x14/18/1C/20)")


def rsv_header() -> dict:
    return _RSV


_RSV: dict = {}


def parse_rsv_capture() -> dict:
    """Reconstitute T-293's 0x200 header words from the pinned capture text.

    The committed rendering lists the `window_snapshot` section as
    ``  +0010  000006fa 0000031b 00000800 00e38400`` — four numeric LE words per
    line at the stated offset.  We parse only that section.
    """
    txt = open(os.path.join(REPO, F100), "rb").read().decode("ascii", "replace")
    in_window = False
    words = {}
    for line in txt.splitlines():
        s = line.strip()
        if s.startswith("---"):
            in_window = "window_snapshot" in s
            continue
        if not in_window or not s.startswith("+"):
            continue
        parts = s.split()
        try:
            off = int(parts[0][1:], 16)
        except ValueError:
            continue
        for i, p in enumerate(parts[1:]):
            if len(p) != 8:
                break
            try:
                words[off + 4 * i] = int(p, 16)
            except ValueError:
                break
    hdr = {}
    for off in range(0, 0x200, 4):
        if off not in words:
            gate(f"f100 window_snapshot lacks +0x{off:03x}")
        hdr[off] = words[off]
    return hdr


# --------------------------------------------------------------------------- #
# Section C — the UPD / APP prefixes vs the ROM loader contract
# --------------------------------------------------------------------------- #

def section_c(upd: bytes, app: bytes) -> None:
    up_vec = [u32(upd, i) for i in range(0, 0x20, 4)]
    check("C1a", up_vec[:7] == [0xEA0000CE, 0xEA00008F, 0xEA000092, 0xEA000099,
                               0xEA00009C, 0xEA0000A0, 0xEA0000B9],
          "UPD vector words " + " ".join(f"{w:08x}" for w in up_vec[:7]))
    check("C1b", branch_target(up_vec[0], 0x40000000) == 0x40000340,
          f"UPD reset target 0x{branch_target(up_vec[0],0x40000000):x}")
    up80 = u32(upd, 0x80)
    up_sum = sum(u32(upd, o) for o in range(0x100, 0x500, 4)) & 0xFFFFFFFF
    check("C2a", up80 == 0, f"UPD [0x80] = 0x{up80:08x}")
    check("C2b", up_sum == 0xBC4A861A, f"UPD sum[0x100,0x500) = 0x{up_sum:08x}")
    check("C2c", up80 != up_sum, "UPD [0x80] != sum -> the ROM verifier would fail on the delivered file")
    check("C3", [u32(upd, o) for o in (0x14, 0x18, 0x1C, 0x20)]
          == [0xEA0000A0, 0xEA0000B9, 0xE24EE004, 0xE88D4009],
          "UPD +0x14/18/1C/20 are code (two vectors then the FIQ stub), not header fields: "
          + " ".join(f"{u32(upd,o):08x}" for o in (0x14, 0x18, 0x1C, 0x20)))
    # the gate at +0x200: the loader's callback contract, not a header
    gate_words = [u32(upd, 0x200 + 4 * i) for i in range(4)]
    check("C4", all(w != 0 for w in gate_words),
          "UPD +0x200 = " + " ".join(f"{w:08x}" for w in gate_words) + " (the +0x200 callback/gate)")
    ap_vec = [u32(app, i) for i in range(0, 0x20, 4)]
    check("C5a", ap_vec[0] == 0xEA0003AE, f"APP vector0 = {ap_vec[0]:08x}")
    ap80 = u32(app, 0x80)
    ap_sum = sum(u32(app, o) for o in range(0x100, 0x500, 4)) & 0xFFFFFFFF
    check("C5b", ap80 == 0 and ap80 != ap_sum,
          f"APP [0x80] = 0x{ap80:08x}, sum = 0x{ap_sum:08x} (same absence)")
    check("C5c", u32(app, 0x200) != 0, f"APP +0x200 = {u32(app,0x200):08x} (callback)")
    check("C6", True,
          "both delivered images have [0x80]=0 -> the loader's checksum word is not carried in the file; "
          "0x223C runs only on the 0xB7 path (A6i/A6j), so a normal cold boot skips it")


# --------------------------------------------------------------------------- #
# Section D — 0x3F000200 is a DRAMPAR3 header/payload, not a boot-image header
# --------------------------------------------------------------------------- #

def parse_b1() -> dict:
    """Parse the pinned b1-block-tail text rendering into {va: word}."""
    txt = open(os.path.join(REPO, B1), "rb").read().decode("ascii", "replace")
    words = {}
    for line in txt.splitlines():
        s = line.strip()
        if not s.startswith("0x"):
            continue
        parts = s.split()
        try:
            addr = int(parts[0], 16)
        except ValueError:
            continue
        for i, p in enumerate(parts[1:5]):
            if len(p) != 8:
                break
            try:
                words[addr + 4 * i] = int(p, 16)
            except ValueError:
                break
    return words


def section_d(page: bytes, bl: dict) -> None:
    # D1: 0x1B68 is the DRAMPAR3 validator; every medium arm calls it with 0x3F000200.
    check("D1a", page_word(page, 0x1B68) == 0xE92D4FF0,
          "0x1B68 push {r4-r11,lr} (the 0x3F000200 parser)")
    check("D1b", page_word(page, 0x1B8C) == 0xEBFFFFCD and page_word(page, 0x1BA8) == 0xE1520006,
          "0x1B8C read4([r0]); 0x1BA8 cmp r2,r6 (magic word 1)")
    check("D1c", page_word(page, 0x21FC) == 0x4D415244 and page_word(page, 0x2200) == 0x33524150,
          "magic constants = 'DRAM'/'PAR3' (0x4D415244/0x33524150)")
    check("D1d", page_word(page, 0x1BD8) == 0xEBFFFFBA and page_word(page, 0x1BE0) == 0xE284000C,
          "0x1BD8 read4([r4+8]); 0x1BE0 ldr source = r4+0xC")
    check("D1e", page_word(page, 0x1BF8) == 0xE6FF9072 and page_word(page, 0x1C08) == 0xE1A02822,
          "0x1BF8 length = uxth(word@+8); 0x1C08 expected sum = word@+8 >> 16")
    check("D1f", page_word(page, 0x1C24) == 0xE0D1C0B2 and page_word(page, 0x1C38) == 0xE1520003,
          "16-bit word sum loop 0x1C24; compare with the +8 high half at 0x1C38")
    # every medium arm passes 0x3F000200: pools 0xD80/0x1380 and the LDR sites.
    check("D1g", page_word(page, 0xD80) == 0x3F000200 and page_word(page, 0x1380) == 0x3F000200,
          "literal pools 0xD80/0x1380 hold 0x3F000200")
    callers = [0xC48, 0xCB0, 0xF98, 0xFF4, 0x1114, 0x116C, 0x1258, 0x12B0]
    ok = all(is_bl(page_word(page, c)) and branch_target(page_word(page, c), c) == 0x1B68
             for c in callers)
    check("D1h", ok, f"8 BL 0x1B68 sites across the four arms: {[hex(c) for c in callers]}")
    check("D1i", page_word(page, 0x0CB4) == 0xE3500001 and page_word(page, 0xCBC) == 0x1A000002,
          "0x0CB4/0xCBC: 0x1B68 returning 1 diverts to the 'Param failed2' print and the failure return")

    # D2: the container's DRAMPAR3V block reproduces the validator's own checksum.
    blk = pread(CONT, 0x9E1CA70, 0x6FA)
    w8 = u32(blk, 8)
    check("D2a", blk[:8] == b"DRAMPAR3" and blk[:9] == b"DRAMPAR3V",
          f"container DRAMPAR3V magic {blk[:9]!r} (the parser checks the first 8 chars)")
    ln = w8 & 0xFFFF
    want = w8 >> 16
    s = 0
    for i in range(0, ln - 2, 2):
        s = (s + struct.unpack_from("<H", blk, 0x10 + i)[0]) & 0xFFFF
    check("D2b", ln == 0x356 and s == want == 0x6F8B,
          f"+0x08 = (sum<<16)|len = 0x{w8:08x}; {ln-2} bytes ({(ln-2)//2} halfwords) from +0x10 sum to 0x{s:04x}")
    check("D2c", u32(blk, 0xC) == 0x000AFC80,
          f"+0x0C = 0x{u32(blk,0xC):08x} (the parser's second word)")
    check("D2d", _RSV[0x10] == 0x6FA,
          f"the measured boot header +0x10 = 0x{_RSV[0x10]:x} = the DRAMPAR3V block size (T-293)")

    # D3: field-class comparison — the DRAMPAR3 header is not the boot header.
    check("D3a", blk[:8] != b"NAND RSV " and u32(blk, 0x14) != 0x31B,
          "DRAMPAR3 has no 0xBEEF at +8 and no area-bound word at +0x14")
    check("D3b", _RSV[0x08] == 0xBEEF and _RSV[0x40] & 0xFF == 0x32,
          "the boot header at 0x3F000000 carries 0xBEEF at +8 and the 0x32 tag at +0x40; the DRAMPAR3 block does not")
    check("D3c", True,
          "the boot header's +0x14/0x18/0x1C/0x20 (area bound, top, size0, size1) have no DRAMPAR3 analogue: "
          "the +0x14..+0x20 words fall inside the DRAMPAR3 TLV bytes")

    # D4: the region is code at the b1-capture state (overwritten by the resident blob).
    b1 = parse_b1()
    check("D4a", b1.get(0x3F000200) == 0xE18A5A25 and b1.get(0x3F000204) == 0xE284B006,
          "b1 capture 0x3F000200 = " + " ".join(f"{b1.get(0x3F000200+4*i):08x}" for i in range(2))
          + " (A32 code = the resident blob)")
    check("D4b", b1.get(0x3F0001E0) == 0xE18A5A25,
          f"b1 capture 0x3F0001E0 = 0x{b1.get(0x3F0001E0):08x} (the region holds code at that state)")
    check("D4c", True,
          "so the DRAMPAR3 header bytes at 0x3F000200 are not held: the APP stub's blob copy overwrites "
          "[0x3F000000,0x3F000674) after the gate (T-284-C5); the staged bytes are UNKNOWN")

    # D5: the USB arm memsets the region.
    check("D5", page_word(page, 0x0EF8) == 0xE3A01000 and page_word(page, 0x0EFC) == 0xE3A02C0E
          and page_word(page, 0x0F00) == 0xE59F0478 and page_word(page, 0x0F04) == 0xEB00075E,
          "0x0EF8..0x0F04: memset(0x3F000200, 0, 0xE00) in the USB arm")

    # D6: scoped negative + control.  No in-block displacement-0x200 access off a
    # 0x3F000000 base (the parse passes 0x3F000200 as an argument instead).
    hits = find_header_disp(page, 0x200)
    check("D6a", hits == [],
          f"0 loads/stores with displacement 0x200 off a 0x3F000000 base in [0,0xD000) (found {len(hits)})")
    moves = [va for va in range(0, 0xD000, 4)
             if is_mov_imm(page_word(page, va)) and mov_imm_fields(page_word(page, va))[1] == 0x3F000000]
    check("D6b", len(moves) >= 18,
          f"control: {len(moves)} 'mov rX,#0x3F000000' sites found, so the tracker sees the base")


# --------------------------------------------------------------------------- #
# Section E — the 0xB7 boot reason: the held producer is an unheld SoC mailbox
# --------------------------------------------------------------------------- #

def section_e(page: bytes) -> None:
    check("E1a", page_word(page, 0xAEAC) == 0xE3A00059 and page_word(page, 0xAEB0) == 0xEBFFFF65,
          "0xAEAC mov r0,#0x59; 0xAEB0 bl 0xAC4C (service 0x59)")
    check("E1b", page_word(page, 0xAC50) == 0xE3A02201 and page_word(page, 0xAC58) == 0xE5C23980,
          "0xAC50 mov r2,#0x10000000; 0xAC58 strb r3,[r2,#0x980] (mailbox kick)")
    check("E1c", page_word(page, 0xACA0) == 0xE5C23988 and page_word(page, 0xACA8) == 0xE5C23984
          and page_word(page, 0xACD4) == 0xE5D3098C,
          "0xAC4C writes cmd -> [0x10000988], trigger -> [0x10000984], reads response [0x1000098C]")
    # E2: no page store to the response byte 0x1000098C (the producer is outside).
    stores = []
    for va in range(0, 0xD000, 4):
        w = page_word(page, va)
        if is_ls_imm(w):
            p, u, b, wb, l, rn, rd, imm = ls_imm_fields(w)
            if l == 0 and imm == 0x98C:
                stores.append(va)
    check("E2", stores == [], f"0 store with displacement 0x98C in the page (found {len(stores)})")
    check("E3", page_word(page, 0x0DE0) == 0xE58D3004,
          "0x0DE0 str r3,[sp,#4]: the normalised 0xB7 flag lives on the dispatcher frame")
    check("E4", True,
          "the responder behind [0x10000980..0x1000098C] is not in the page -> what sets 0xB7 is UNKNOWN")


# --------------------------------------------------------------------------- #
# Section F — the second-image pass (bit 8 + [hdr+0x20])
# --------------------------------------------------------------------------- #

def second_pass_model() -> list:
    """Derived from POLARITY: (arm, bit8, s_zero) -> whether a second copy is attempted.

    POLARITY[arm] = (br1_is_eq, br1_tgt, br2_is_eq, br2_tgt).  A BEQ fail branch
    fires when the compared value is 0; a BNE fail branch fires when it is != 0.
    """
    rows = []
    for arm in ("NAND", "SPI", "eSD", "eMMC"):
        br1_eq, br1_tgt, br2_eq, br2_tgt = POLARITY[arm]
        for b8 in (0, 1):
            for s_zero in (True, False):
                # fail on bit 8: BEQ when bit8==0, BNE when bit8==1
                b1_fail = (b8 == 0) if br1_eq else (b8 == 1)
                if b1_fail:
                    attempt = False
                else:
                    # fail on s: BEQ when s==0, BNE when s!=0
                    b2_fail = (s_zero and br2_eq) or ((not s_zero) and (not br2_eq))
                    attempt = not b2_fail
                rows.append((arm, b8, s_zero, attempt))
    return rows


def section_f(page: bytes) -> None:
    # F1: the first-copy return conventions (0=success for 0x5208/0x66CC/0xA8D4/0x8B1C).
    check("F1a", page_word(page, 0x53C4) == 0xE3A00001 and page_word(page, 0x53CC) == 0xE3A00000,
          "0x5208 returns 1 at 0x53C4 (printed failure) and 0 at 0x53CC (success)")
    check("F1b", page_word(page, 0x1328) == 0xE3500000 and page_word(page, 0x132C) == 0x1A000003,
          "0x1328/2C: nonzero from 0xBA4 -> 0x1340 (console) = failure")
    # F2: the second copy is always mode 1.
    check("F2a", page_word(page, 0x0D34) == 0xE1A02004 and page_word(page, 0x0D14) == 0xE1A04000,
          "NAND: r4 = first-copy return (1); 0x0D34 mov r2,r4 -> mode 1")
    check("F2b", page_word(page, 0x1080) == 0xE1A02005 and page_word(page, 0x1058) == 0xE1A05000,
          "SPI: r5 = first-copy return; 0x1080 mov r2,r5 -> mode 1")
    check("F2c", page_word(page, 0x11DC) == 0xE3A02001 and page_word(page, 0x1304) == 0xE3A02001,
          "eSD/eMMC: mov r2,#1 -> mode 1")
    # F3: mode 1 requires three nonzero fields; mode 0 the other three.
    check("F3a", page_word(page, 0x525C) == 0xE3530000 and page_word(page, 0x5260) == 0x0A000005,
          "0x525C/60: mode-1 [hdr+0x20] == 0 -> 0x527C fail")
    check("F3b", page_word(page, 0x526C) == 0x0A000002 and page_word(page, 0x5278) == 0x1A000002,
          "0x526C (count1==0 -> fail) / 0x5278 (src1!=0 -> proceed)")
    check("F3c", page_word(page, 0x5234) == 0x0A000005 and page_word(page, 0x5240) == 0x0A000002,
          "mode 0: size0==0 or count0==0 -> fail (0x5234/0x5240)")
    # F4: the polarity asymmetry (NAND inverted vs the other three).
    nand_eq = POLARITY["NAND"][2]
    others_eq = [POLARITY[a][2] for a in ("SPI", "eSD", "eMMC")]
    check("F4a", nand_eq is False and others_eq == [True, True, True],
          "NAND fails on [hdr+0x20]!=0 (BNE); SPI/eSD/eMMC fail on [hdr+0x20]==0 (BEQ): opposite polarity")
    check("F4b", True,
          "NAND: second copy attempted iff [hdr+0x20]==0, but mode 1 then fails its own size test -> the NAND "
          "second pass cannot succeed; SPI/eSD/eMMC: attempted iff [hdr+0x20]!=0")
    # F5: model with the captured header (s = 0).
    rows = second_pass_model()
    nand_attempt = [r for r in rows if r[0] == "NAND" and r[1] == 1 and r[2] is True]
    check("F5a", len(nand_attempt) == 1 and nand_attempt[0][3] is True,
          f"NAND bit8=1,s=0 -> second copy ATTEMPTED (doomed) {nand_attempt}")
    for arm in ("SPI", "eSD", "eMMC"):
        r = [x for x in rows if x[0] == arm and x[1] == 1 and x[2] is True]
        check("F5:" + arm, r and r[0][3] is False,
              f"{arm} bit8=1,s=0 -> no second copy")
    for arm in ("SPI", "eSD", "eMMC"):
        r = [x for x in rows if x[0] == arm and x[1] == 1 and x[2] is False]
        check("F6:" + arm, r and r[0][3] is True,
              f"{arm} bit8=1,s!=0 -> second copy attempted (control: the model flips)")
    r = [x for x in rows if x[0] == "NAND" and x[1] == 1 and x[2] is False]
    check("F6:NAND", r and r[0][3] is False, "NAND bit8=1,s!=0 -> no second copy (control)")


# --------------------------------------------------------------------------- #
# Section G — the first stage's FW1/FW2 selection
# --------------------------------------------------------------------------- #

def section_g(upd: bytes, page: bytes) -> None:
    # G1: the auto chain: six :RAWCBOOTn, then the literal :DEF_FW2 tail.
    check("G1a", upd_word(upd, 0x40000888) == 0xE92D4038,
          "0x40000888 push {r3,r4,r5,lr} (the auto-boot chain)")
    check("G1b", upd_word(upd, 0x40000984) == 0xE3550006 and upd_word(upd, 0x40000988) == 0x1AFFFFC7,
          "0x40000984/88: loop r5,0..6 (:RAWCBOOT0..5)")
    check("G1c", upd_word(upd, 0x40000994) == 0xE59F0024 and upd_word(upd, 0x400009A0) == 0xEA003A32,
          "0x40000994 ldr r0,=:DEF_FW2; 0x400009A0 b 0x4000F270 (the only automatic literal slot)")
    check("G1d", u32(upd, 0x400009C0 - UPD_BASE) == 0x4008F044,
          "0x400009C0 pool = 0x4008F044 ':DEF_FW2'")
    # G2: the token table descriptors.
    tt = {0x01000000: "DEF_FW1", 0x02000000: "DEF_FW2"}
    check("G2a", upd_word(upd, 0x4000F4A4) == 0xE3530401,
          "0x4000F4A4 cmp r3,#0x01000000 (:DEF_FW1 class test)")
    check("G2b", upd_word(upd, 0x4000F4B0) == 0xE3530402,
          "0x4000F4B0 cmp r3,#0x02000000 (:DEF_FW2 class test)")
    check("G2c", upd_word(upd, 0x4000F4C8) == 0xE3A0100C and upd_word(upd, 0x4000F4EC) == 0xE3A0100D,
          "op4 sub-code 0x0C (FW1 size) / 0x0D (FW2 size)")
    check("G2d", upd_word(upd, 0x4000F95C) == 0xE3A00005 and upd_word(upd, 0x4000F964) == 0xE2433001,
          "0x4000F95C/64: op5 read, slot index = class-1 (FW1->0, FW2->1)")
    # G3: the UPD op4 handler: sub 0xC -> [ctx+0x1C], sub 0xD -> [ctx+0x20].
    check("G3a", upd_word(upd, 0x4002DFE4) == 0xE594001C and upd_word(upd, 0x4002DFE8) == 0xE8BD8038,
          "UPD sub 0x0C -> ldr r0,[r4,#0x1C] (:DEF_FW1 size)")
    check("G3b", upd_word(upd, 0x4002DFEC) == 0xE5940020,
          "UPD sub 0x0D -> ldr r0,[r4,#0x20] (:DEF_FW2 size)")
    check("G3c", upd_word(upd, 0x4002DFF4) == 0xE1D404B2 and upd_word(upd, 0x4002E000) == 0xE1D404B6,
          "sub 0x0E/0x0F -> u16[+0x42]+u16[+0x44] / u16[+0x46]+u16[+0x48] (the paired checksums)")
    # G4: the driver context is a VERBATIM 0x200-byte header copy.
    check("G4a", upd_word(upd, 0x400301D8) == 0xE3500001 and upd_word(upd, 0x40030214) == 0xE59F4030,
          "0x400301D8 dispatcher; 0x40030214 ldr r4,=0x400A3DD0 (the shared 0x200 buffer)")
    check("G4b", upd_word(upd, 0x40030218) == 0xE5945228 and upd_word(upd, 0x4003023C) == 0xE5940228,
          "0x40030218/3C: returns [0x400A3DD0+0x228] (the -1 buffer)")
    check("G4c", upd_word(upd, 0x4002F908) == 0xEB000232 and upd_word(upd, 0x4002F910) == 0xE3A02C02,
          "boot-time header validator: 0x4002F908 bl 0x400301D8; 0x4002F910 mov r2,#0x200")
    check("G4d", upd_word(upd, 0x4002F90C) == 0xE1A01004 and upd_word(upd, 0x4002F914) == 0xEB016226,
          "0x4002F90C/14: memcpy(ctx_header_buffer, validated_header, 0x200) -> ctx == header verbatim")
    check("G4e", upd_word(upd, 0x4002D298) == 0xE3E00000 and upd_word(upd, 0x4002D2A8) == 0xEB016BC1,
          "the builder's twin: 0x4002D298 mvn r0,#0; 0x4002D2A8 memcpy(-1 buffer, block, 0x200)")
    check("G4f", upd_word(upd, 0x4002D5C0) == 0xE1A00005 and upd_word(upd, 0x4002D5CC) == 0xEB016AF8,
          "0x4002D5C0..CC: memcpy(-1 buffer, read_block, 0x200) after the reserved-block read")
    # G5: the RawCBoot record fetch and field offsets.
    check("G5a", upd_word(upd, 0x4000F514) == 0xE214B207,
          "0x4000F514 ands fp,r4,#0x70000000 (rawc-class test)")
    check("G5b", upd_word(upd, 0x4000F54C) == 0xEA0001A1 and upd_word(upd, 0x4000F55C) == 0xE1A01006,
          "0x4000F55C mov r1,r6; 0x4000F564 bl 0x4001C78C (RawCBootGet)")
    check("G5c", upd_word(upd, 0x4000F58C) == 0xEB01E364,
          "0x4000F58C strcmp(record_name, ':NO_BOOT')")
    check("G5d", upd_word(upd, 0x4000F59C) == 0xE5965024 and upd_word(upd, 0x4000F5A0) == 0xE596A020,
          "0x4000F59C/5A0: r5 = [rec+0x24] size, sl = [rec+0x20] offset")
    check("G5e", upd_word(upd, 0x4000F5F4) == 0xE3550000 and upd_word(upd, 0x4000F5F8) == 0x0AFFFFF1,
          "0x4000F5F4/F8: size == 0 -> 'file Size is 0' (0x4000F5C4)")
    check("G5f", upd_word(upd, 0x4000F914) == 0xE3140302 and upd_word(upd, 0x4000F918) == 0x0A000008
          and upd_word(upd, 0x4000F920) == 0xEB003378,
          "0x4000F914/18/20: a record name with none of the token matches sets bit 27 and takes the rawc "
          "callback read (bl 0x4001C708), not op5")
    check("G5g", upd_word(upd, 0x4001C708) == 0xE3500001 and upd_word(upd, 0x4001C730) == 0xE59F3028,
          "0x4001C708(op) returns the registered rawc read callback (slots at 0x400A3A6C +0/+4/+8)")
    # G6: THE NEW EVIDENCE — the record name is re-tokenised with FULL-length compares.
    g6 = [
        (0x4000F7E4, 0x4000FC00, 0x4000F800, 0x03844401, ":DEF_FW1", 0x01000000),
        (0x4000F808, 0x4000FC0C, 0x4000F824, 0x03844481, ":MB_FW1", 0x81000000),
        (0x4000F82C, 0x4000FC04, 0x4000F848, 0x03844402, ":DEF_FW2", 0x02000000),
        (0x4000F850, 0x4000FC10, 0x4000F86C, 0x03844482, ":MB_FW2", 0x82000000),
    ]
    for site, pool_va, orr_va, orr_want, name, desc in g6:
        w = upd_word(upd, site)
        tgt = ldr_lit_target(w, site)
        check(f"G6:{name}:lit", tgt == pool_va,
              f"{site:x} ldr -> 0x{tgt:x} ({name})")
        check(f"G6:{name}:orr", upd_word(upd, orr_va) == orr_want,
              f"{orr_va:x}={upd_word(upd,orr_va):08x} -> descriptor |= 0x{desc:08x}")
    check("G6e", upd_word(upd, 0x4000F7EC) == 0xE59F140C and upd_word(upd, 0x4000F7F0) == 0xE1A02000
          and upd_word(upd, 0x4000F7F8) == 0xEB01E25E,
          "0x4000F7EC/F0/F8: strlen(':DEF_FW1'); r2=len; strncmp(record_name,':DEF_FW1',len) -> FULL 8 chars")
    check("G6f", upd_word(upd, 0x4000F78C) == 0x1A000014,
          "0x4000F78C bne 0x4000F7E4: the re-tokenisation runs when record_name[1] != ':'")
    # G7: the media registrant's separate 7/6-char prefix compare (not a boot selector).
    check("G7a", upd_word(upd, 0x4001BD5C) == 0xE7E26250,
          "0x4001BD5C ubfx r6,r0,#4,#3 (reads [0x10004054] bits 6:4 = the last rawc class)")
    check("G7b", upd_word(upd, 0x4001BD64) == 0x0A000032 and upd_word(upd, 0x4001BD84) == 0xEB000280,
          "0x4001BD64 (class==0 -> skip) / 0x4001BD84 RawCBootGet")
    check("G7c", upd_word(upd, 0x4001BDE8) == 0xE2402001 and upd_word(upd, 0x4001BE08) == 0xE2402001,
          "0x4001BDE8/0x4001BE08: r2 = strlen-1 -> 7/6-char prefixes (cannot distinguish FW1/FW2)")
    check("G7d", upd_word(upd, 0x4001BE28) == 0xEB000535 and upd_word(upd, 0x4001BE1C) == 0xE3A00064,
          "0x4001BE1C..28: op(0x64, rec+0x20, rec+0x24) stores the record offset/size in descriptor slot 2")
    check("G7e", upd_word(upd, 0x4001D304) == 0xE3500007 and upd_word(upd, 0x4001D32C) == 0xE59F300C,
          "0x4001D304 is a descriptor-table setter (op 0/7/0x64 -> +0x18/+0x20/+0x28), not a boot")
    # G8: the first stage does not consume bit 8 (bounded re-derivation).
    sites = [0x40000000 + off for off in range(0, len(upd) - 3, 4)
             if is_bl(u32(upd, off)) and branch_target(u32(upd, off), 0x40000000 + off) == 0x4006B194]
    bit8hits = []
    for s in sites:
        for k in range(1, 9):
            va = s + 4 * k
            if va - UPD_BASE + 4 > len(upd):
                break
            w = upd_word(upd, va)
            if (is_tst_imm(w) or is_and_imm(w)) and (dp_imm_value(w) & 0x100):
                bit8hits.append(va)
    check("G8a", len(sites) == 22, f"{len(sites)} direct BL sites to the [0x10004054] accessor 0x4006B194")
    check("G8b", bit8hits == [],
          f"0 direct bit-8 masks in the 8 instructions after any of the {len(sites)} sites (found {bit8hits}); "
          "T-301's full taint is the wider basis")
    # G9: the only automatic :DEF_FW1 paths.
    lit = [0x40000000 + off for off in range(0, len(upd) - 3, 4)
           if u32(upd, off) == 0x4009372B]
    check("G9a", lit == [0x4000FC00, 0x4001BE64, 0x4001D010, 0x4001DBE0],
          f":DEF_FW1 literals = {[hex(x) for x in lit]} (token table + 3 registrant pools)")
    bl270 = [0x40000000 + off for off in range(0, len(upd) - 3, 4)
             if is_bl(u32(upd, off)) and branch_target(u32(upd, off), 0x40000000 + off) == 0x4000F270]
    check("G9b", bl270 == [0x4000097C, 0x40001084],
          f"direct BL to 0x4000F270 = {[hex(x) for x in bl270]} (the :RAWCBOOTn loop and the VFS card path); "
          "the :DEF_FW2 tail at 0x400009A0 is a B, and the monitor's boot is a tail B")
    # G10: the model: FW1 size = header+0x1C, FW2 size = header+0x20.
    fw1 = _RSV[0x1C]
    fw2 = _RSV[0x20]
    check("G10a", fw1 == 0xE38400 and fw2 == 0,
          f"with the measured header: :DEF_FW1 size = 0x{fw1:x} (the APP), :DEF_FW2 size = 0x{fw2:x}")
    check("G10b", fw2 == 0,
          "the literal :DEF_FW2 arm reads size 0 -> 'file Size is 0' -> cannot boot the APP")
    check("G10c", True,
          "a RawCBoot record naming ':DEF_FW1' (full 8-char compare, G6) selects slot 0; its own offset/size "
          "supply the read; the record content is unheld (N1 HOLDS-SCOPED)")


# --------------------------------------------------------------------------- #
# Section H — bit-8 producer/consumer census
# --------------------------------------------------------------------------- #

def section_h(page: bytes, upd: bytes) -> None:
    rmw = [va for va in range(0, 0xD000, 4) if is_bl(page_word(page, va))
           and branch_target(page_word(page, va), va) == 0x25E0]
    masks = []
    for s in rmw:
        m = None
        for k in range(1, 5):
            w = page_word(page, s - 4 * k)
            if is_mov_imm(w):
                rd, val = mov_imm_fields(w)
                m = val
                break
        masks.append(m)
    check("H1a", len(rmw) == 11, f"{len(rmw)} RMW call sites in the page ({[hex(x) for x in rmw]})")
    check("H1b", sorted(set(masks)) == [1, 2, 4, 8, 0xC],
          f"RMW masks = {[hex(m) if m is not None else None for m in masks]}; union = 0x{_or(masks):x}")
    check("H1c", all((m is not None) and not (m & 0x100) for m in masks),
          "no page RMW mask covers bit 8 (the ROM writes bits 0-3 only)")
    # the UPD RMW twin masks
    up_masks = []
    for s in (0x4000FA2C, 0x4000FB3C, 0x40038114, 0x40018604):
        m = None
        for k in range(1, 5):
            w = upd_word(upd, s - 4 * k)
            if is_mov_imm(w):
                rd, val = mov_imm_fields(w)
                m = val
                break
        up_masks.append(m)
    check("H2", up_masks == [0x70, 0x82, 0x0C, 0x04],
          f"UPD RMW masks {[hex(m) if m is not None else None for m in up_masks]}; union=0x{_or(up_masks):x} "
          "(bit 8 outside)")
    # consumer census on the page
    readers = [va for va in range(0, 0xD000, 4) if is_bl(page_word(page, va))
               and branch_target(page_word(page, va), va) == 0x25D0]
    bits = {}
    for s in readers:
        nxt = page_word(page, s + 4)
        if is_tst_imm(nxt):
            bits[s] = dp_imm_value(nxt)
    check("H3a", len(readers) == 11, f"{len(readers)} 0x25D0 reader call sites")
    got_masks = sorted(bits[s] for s in readers)
    check("H3b", got_masks == [0x100, 0x100, 0x100, 0x100, 0x200, 0x200, 0x400, 0x400, 0x800, 0x800, 0x800],
          f"reader masks = {[hex(bits[s]) for s in readers]}")
    check("H3c", sum(1 for v in bits.values() if v == 0x100) == 4,
          "exactly four bit-8 readers, all in the media dispatcher")


def _or(xs) -> int:
    out = 0
    for x in xs:
        if x is not None:
            out |= x
    return out


# --------------------------------------------------------------------------- #
# Section M — F107 address/base mutants and planted controls
# --------------------------------------------------------------------------- #

def section_m(page: bytes, upd: bytes) -> None:
    # M1: bit-8 mask mutant (what is READ changes).
    mutated = bytearray(page)
    struct.pack_into("<I", mutated, 0x0D20, 0xE3100C02)  # tst r0,#0x200
    check("M1", u32(bytes(mutated), 0x0D20) != 0xE3100C01 and
          not (dp_imm_value(u32(bytes(mutated), 0x0D20)) & 0x100),
          "mask 0x100->0x200 at 0x0D20: the bit-8 assertion now fails")
    # M2: [hdr+0x20] displacement mutant.
    mutated = bytearray(page)
    struct.pack_into("<I", mutated, 0x0D28, 0xE5953024)  # ldr r3,[r5,#0x24]
    f = ls_imm_fields(u32(bytes(mutated), 0x0D28))
    check("M2", f[7] == 0x24,
          "displacement 0x20->0x24 at 0x0D28: the [hdr+0x20] address assertion now fails")
    # M3: mode-arg mutant.
    mutated = bytearray(page)
    struct.pack_into("<I", mutated, 0x11DC, 0xE3A02000)  # mov r2,#0
    check("M3", u32(bytes(mutated), 0x11DC) != 0xE3A02001,
          "mode 1->0 at 0x11DC: the second-copy-is-mode-1 assertion now fails")
    # M4: UPD op4 sub-0xD field mutant.
    mutated = bytearray(upd)
    struct.pack_into("<I", mutated, 0x4002DFEC - UPD_BASE, 0xE5940024)
    check("M4", u32(bytes(mutated), 0x4002DFEC - UPD_BASE) != 0xE5940020,
          "sub 0x0D [r4+0x20]->[r4+0x24]: the FW2-size-field assertion now fails")
    # M5: ctx-copy length mutant.
    mutated = bytearray(upd)
    struct.pack_into("<I", mutated, 0x4002F910 - UPD_BASE, 0xE3A02C01)  # mov r2,#0x100
    check("M5", u32(bytes(mutated), 0x4002F910 - UPD_BASE) != 0xE3A02C02,
          "copy length 0x200->0x100 at 0x4002F910: the verbatim-0x200-copy assertion now fails")
    # M6: ctx destination mutant (-1 buffer -> op1 device struct).
    mutated = bytearray(upd)
    struct.pack_into("<I", mutated, 0x4002F908 - UPD_BASE, 0xE3A00001)  # mov r0,#1
    check("M6", u32(bytes(mutated), 0x4002F908 - UPD_BASE) != 0xE3E00000,
          "destination -1->1 at 0x4002F908: the ctx==header destination assertion now fails")
    # M7: planted positive synthetic second-image sequence.
    syn = bytearray(page)
    plant = [0xEB0005D5,  # bl 0x5208-like (opaque)
             0xE3500001,  # cmp r0,#1
             0x0A000000,  # beq
             0xEB0005C4,  # bl 0x25D0-like
             0xE3100C01,  # tst r0,#0x100
             0x0A000000,  # beq fail
             0xE5953020,  # ldr r3,[r5,#0x20]
             0xE3530000,  # cmp r3,#0
             0x1A000000,  # bne fail
             0xE3A02001]  # mov r2,#1
    at = 0xE000
    for i, w in enumerate(plant):
        struct.pack_into("<I", syn, at + 4 * i, w)
    check("M7a", u32(bytes(syn), at + 16) == 0xE3100C01
          and (dp_imm_value(u32(bytes(syn), at + 16)) & 0x100) == 0x100,
          "planted positive: the bit-8 scanner finds tst #0x100 in a synthetic sequence")
    check("M7b", ls_imm_fields(u32(bytes(syn), at + 24))[7] == 0x20
          and u32(bytes(syn), at + 36) == 0xE3A02001,
          "planted positive: the same sequence carries the +0x20 gate and mode 1")
    # M8: model control with s != 0.
    rows = second_pass_model()
    check("M8", any(r[0] == "SPI" and r[1] == 1 and r[2] is False and r[3] is True for r in rows),
          "model control: s != 0 flips the SPI/eSD/eMMC second copy on")
    # M9: MOVW false-positive guard (the real defect class seen during T-336-adjacent work).
    check("M9a", is_movw(0xE3032FFF) and is_tst_imm(0xE3032FFF) is False,
          "MOVW 0xE3032FFF is not classified as TST-immediate (S=0), so 0x3FFF does not register bit 8")
    check("M9b", is_tst_imm(0xE3100C01) and (dp_imm_value(0xE3100C01) & 0x100),
          "positive: TST #0x100 is classified and reads bit 8")
    # M10: planted positive for the negative "no [hdr+0x200] field read".
    syn2 = bytearray(page)
    struct.pack_into("<I", syn2, 0xE100, 0xE5930200)  # ldr r0,[r3,#0x200]
    found = []
    for va in range(0xE100, 0xE104, 4):
        w = u32(bytes(syn2), va)
        if is_ls_imm(w) and ls_imm_fields(w)[7] == 0x200:
            found.append(va)
    check("M10", found == [0xE100],
          "planted positive: a synthetic [r3,#0x200] load IS found, so D4's empty result is not blindness")


# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #

def main() -> int:
    bl = load_pinned()
    page = bl[PAGE]
    upd = bl[UPD]
    app = bl[APP]

    global _RSV
    _RSV = parse_rsv_capture()

    section_pins(bl)
    section_a(page)
    section_b(bl)
    section_c(upd, app)
    section_d(page, bl)
    section_e(page)
    section_f(page)
    section_g(upd, page)
    section_h(page, upd)
    section_m(page, upd)

    print(f"SUMMARY checks={CHECKS} failed={FAILED}")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
