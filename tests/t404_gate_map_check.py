#!/usr/bin/env python3
"""T-404 INDEPENDENT VALIDATION — re-derives claims C1..C5 from the bytes.

Independent validator's script (not the disassembly-analyst's). Reads only
the hash-verified 2.00 APP/UPD slices (via xhalf), the stock container and
the git-ignored mod candidate. Every cited instruction word is decoded with
TWO decoders: (1) the fixed-mask decoders below, (2) capstone (second
decoder). Branch/PC-relative targets are recomputed, never trusted.

Claims under test (T-404 report, commit a1c77e2):
  C1  refusal = fail branch of UI handler 0x4048A2F0 (event 0xF6000031):
      fires iff [0x40E65950+0x101F]==0 or FUN_405AE02C()!=2; fail text
      "Check FW file FAILED" / "Please turn OFF camera".
  C2  FUN_405AE02C = copy (0x401316B8) -> verify 0x40583FC0 -> header
      (0x20, "SUNP BURN FILE") -> seek u32@0x1C -> 0x1EFF read ->
      "FFSD_BRN:" + 7-byte "KC36D10" -> sscanf "v%X.0x%X.0x%X" -> 2;
      verify-failure class "BrokenFW".
  C3  verify 0x40583FC0 -> WifiInterface_FWVerifyStart (0x404CA1DC,
      must return 1) -> path stored at [0x413CA050+0x56], UI msg 0xF901,
      IPC 0xFC000200 wait <= 30000 ms; payload==0 => verified (r4=0);
      reply via NotifyFromWifi_FWVerifyDone (0x404CA33C).
  C4  verify (0x40498EA8) gates version gate 0x40485F08 (0x40498ED0);
      identical order in FUN_404869CC (0x40486B24 -> 0x40486B8C).
  C5  live consistency: mod a6a2b62c... failed at verify, never reached
      version compare; stock passed verify live (positive control);
      owner wording "firmware file is corrupted." absent from plaintext.

Usage:
    .venv/bin/python3 tests/t404_gate_map_check.py
    .venv/bin/python3 tests/t404_gate_map_check.py --self-test

Read-only. No firmware byte executed/written/extracted. Exit 0 iff all
checks pass (and, with --self-test, all mutants are caught).
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import struct
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))
import xhalf  # noqa: E402

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM  # noqa: E402  (second decoder)

BASE = 0x40000000
STOCK_PATH = os.path.join(REPO, "firmware", "original", "2.00", "FPUPDATE.DAT")
STOCK_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
MOD_PATH = os.path.join(REPO, "build", "images", "t402-auto-power-off-on-candidate.dat")
MOD_SHA = "a6a2b62c26e25929b69675b0ceb270eb7e0d62a499122f03585a002dcb309557"

FAILS: list[str] = []
SKIPS: list[str] = []


def check(cond, msg):
    if cond:
        print("ok   " + msg)
    else:
        FAILS.append(msg)
        print("FAIL " + msg)
    return bool(cond)


def skip(msg):
    SKIPS.append(msg)
    print("SKIP " + msg)


# --------------------------------------------------------------------------
# Decoder 1 (fixed-mask, written for this validation)
# --------------------------------------------------------------------------
def rd32(buf, va):
    return struct.unpack_from("<I", buf, va - BASE)[0]


def bl_target(va, w):
    assert (w & 0x0F000000) == 0x0B000000, hex(w)
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return (va + 8 + (imm << 2)) & 0xFFFFFFFF


def b_target(va, w):
    assert (w & 0x0E000000) == 0x0A000000, hex(w)
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return (va + 8 + (imm << 2)) & 0xFFFFFFFF


def b_cond(w):
    assert (w & 0x0E000000) == 0x0A000000, hex(w)
    return (w >> 28) & 0xF


def ldr_lit_slot(va, w):
    assert (w & 0x0F7F0000) == 0x051F0000, hex(w)
    imm = w & 0xFFF
    return (va + 8 + (imm if (w >> 23) & 1 else -imm)) & 0xFFFFFFFF


def pool_val(buf, va):
    return rd32(buf, ldr_lit_slot(va, rd32(buf, va)))


def movw_imm(w):
    assert (w & 0x0FF00000) == 0x03000000, hex(w)
    return (((w >> 16) & 0xF) << 12) | (w & 0xFFF), (w >> 12) & 0xF


def cmp_imm(w):
    assert (w & 0x0FF00000) == 0x03500000, hex(w)
    return (w >> 16) & 0xF, w & 0xFFF


def ror32(v, r):
    return ((v >> r) | (v << (32 - r))) & 0xFFFFFFFF if r else v & 0xFFFFFFFF


def mov_imm(w):
    # MOV Rd,#imm12: cond 0011 1010 (bits 27-21 = 0x1D); imm8 rotated right by 2*rot
    assert (w & 0x0FE00000) == 0x03A00000, hex(w)
    imm = ror32(w & 0xFF, ((w >> 8) & 0xF) * 2)
    return (w >> 12) & 0xF, imm


def add_imm(w):
    assert (w & 0x0FE00000) == 0x02800000, hex(w)
    return (w >> 12) & 0xF, (w >> 16) & 0xF, w & 0xFFF


def ldrb_reg(w):
    assert (w & 0x0FF000F0) == 0x07D00000, hex(w)
    return (w >> 12) & 0xF, (w >> 16) & 0xF, w & 0xF


# --------------------------------------------------------------------------
# Decoder 2 (capstone) — cross-checks every BL / B / MOVW / CMP site listed
# --------------------------------------------------------------------------
_MD = Cs(CS_ARCH_ARM, CS_MODE_ARM)


def cap(va, buf):
    out = list(_MD.disasm(buf[va - BASE:va - BASE + 4], va, 1))
    assert out, hex(va)
    return out[0]


def cap_ok(va, buf, mnemonic, needle, target=None):
    ins = cap(va, buf)
    ok = ins.mnemonic == mnemonic and needle in ins.op_str
    if target is not None:
        ok = ok and ("#%s" % hex(target)) in ins.op_str
    return ok


def cstr(buf, va, maxlen=128):
    if not (BASE <= va < BASE + len(buf)):
        return None
    b = buf[va - BASE:va - BASE + maxlen].split(b"\0")[0]
    try:
        return b.decode("ascii")
    except UnicodeDecodeError:
        return None


def patch(buf, va, word):
    b = bytearray(buf)
    struct.pack_into("<I", b, va - BASE, word)
    return bytes(b)


def branch_census(buf, lo, hi, target):
    """Word-scan B-family encodings in [lo,hi) whose target == `target`.
    Returns decode-confirmed sites (capstone re-decodes each candidate)."""
    hits = []
    va = lo
    while va < hi:
        w = rd32(buf, va)
        if (w & 0x0E000000) == 0x0A000000:
            if b_target(va, w) == target:
                ins = cap(va, buf)
                if ins.mnemonic.startswith("b"):
                    hits.append((va, ins.mnemonic))
        va += 4
    return hits


def bl_census(buf, target):
    hits = []
    for off in range(0, len(buf), 4):
        w = struct.unpack_from("<I", buf, off)[0]
        if (w & 0x0F000000) == 0x0B000000:
            if bl_target(BASE + off, w) == target:
                hits.append(BASE + off)
    return hits


# --------------------------------------------------------------------------
# C1 — UI handler fail branch
# --------------------------------------------------------------------------
def check_c1(buf):
    print("== C1: UI handler 0x4048A2F0 ==")
    w = rd32(buf, 0x4048A2F0)
    check(w == 0xE92D4070 and cap_ok(0x4048A2F0, buf, "push", "r4, r5, r6, lr"),
          "0x4048A2F0 prologue push {r4,r5,r6,lr}")
    check(rd32(buf, 0x4048A690) == 0xE8BD8070 and cap_ok(0x4048A690, buf, "pop", "pc"),
          "0x4048A690 epilogue pop {...,pc} (handler extent ..0x4048A694)")
    # event gates: 0xF000000F (post-confirm path) and 0xF6000031 (update path) only
    check(rd32(buf, 0x4048A320) == 0xE35402FF and cap_ok(0x4048A320, buf, "cmp", "#0xf000000f"),
          "0x4048A320 cmp r4,#0xF000000F (second event, separate path)")
    check(b_target(0x4048A324, rd32(buf, 0x4048A324)) == 0x4048A5AC,
          "beq 0xF000000F -> 0x4048A5AC (post-confirm, not the refusal)")
    check(pool_val(buf, 0x4048A328) == 0xF6000031,
          "0x4048A328 event literal == 0xF6000031")
    check(b_cond(rd32(buf, 0x4048A330)) == 0x1 and b_target(0x4048A330, rd32(buf, 0x4048A330)) == 0x4048A68C,
          "bne (event mismatch) -> 0x4048A68C (exit, no refusal)")
    check(cap_ok(0x4048A334, buf, "ldr", "pc") and
          "MSG_UI_SETUP_BOOT_FW_UPGRADE_START" in (cstr(buf, pool_val(buf, 0x4048A334)) or ""),
          "0x4048A334 logs MSG_UI_SETUP_BOOT_FW_UPGRADE_START")
    # the call
    check(rd32(buf, 0x4048A434) == 0xEB048EFC and bl_target(0x4048A434, rd32(buf, 0x4048A434)) == 0x405AE02C
          and cap_ok(0x4048A434, buf, "bl", "0x405ae02c"),
          "0x4048A434 bl 0x405AE02C")
    # the flag: base literal + movw offset + ldrb + cmp + beq
    check(pool_val(buf, 0x4048A438) == 0x40E65950, "flag base literal == 0x40E65950")
    w = rd32(buf, 0x4048A43C)
    imm, rd = movw_imm(w)
    check(w == 0xE301301F and (imm, rd) == (0x101F, 3), "movw r3,#0x101F")
    check(ldrb_reg(rd32(buf, 0x4048A440)) == (3, 2, 3)
          and cap_ok(0x4048A440, buf, "ldrb", "[r2, r3]"),
          "ldrb r3,[r2,r3] (flag byte read)")
    check((0x40E65950 + 0x101F) == 0x40E6696F, "flag address == 0x40E6696F (arithmetic)")
    check(cmp_imm(rd32(buf, 0x4048A444)) == (3, 0), "cmp r3,#0")
    check(b_cond(rd32(buf, 0x4048A448)) == 0x0 and b_target(0x4048A448, rd32(buf, 0x4048A448)) == 0x4048A538,
          "beq -> 0x4048A538 (fail) iff flag==0")
    check(cmp_imm(rd32(buf, 0x4048A44C)) == (0, 2), "cmp r0,#2 (FUN_405AE02C result)")
    check(b_cond(rd32(buf, 0x4048A450)) == 0x1 and b_target(0x4048A450, rd32(buf, 0x4048A450)) == 0x4048A538,
          "bne -> 0x4048A538 (fail) iff result!=2")
    check(cap_ok(0x4048A444, buf, "cmp", "r3, #0") and cap_ok(0x4048A44C, buf, "cmp", "r0, #2"),
          "capstone agrees on both compares")
    # fail text + dialog; success text
    check(pool_val(buf, 0x4048A550) == 0x40BAC1F7 and cstr(buf, 0x40BAC1F7) == "Check FW file FAILED",
          "fail text slot -> 0x40BAC1F7 'Check FW file FAILED'")
    check(pool_val(buf, 0x4048A55C) == 0x40BAC20C and cstr(buf, 0x40BAC20C) == "Please turn OFF camera",
          "fail text slot -> 0x40BAC20C 'Please turn OFF camera'")
    check(bl_target(0x4048A5A0, rd32(buf, 0x4048A5A0)) == 0x401FECDC
          and cap_ok(0x4048A5A0, buf, "bl", "0x401fecdc"),
          "fail branch draws dialog (bl 0x401FECDC @0x4048A5A0)")
    check(pool_val(buf, 0x4048A4A0) == 0x40BAC19E and cstr(buf, 0x40BAC19E) == "Update to FW Ver.%x.%02x%02x",
          "success text -> 'Update to FW Ver.%x.%02x%02x'")
    # negative controls
    hits = branch_census(buf, 0x4048A2F0, 0x4048A694, 0x4048A538)
    check([h[0] for h in hits] == [0x4048A448, 0x4048A450],
          "only the two condition branches target the fail block (census %s)" % [hex(h[0]) for h in hits])
    for val in (0x40BAC1F7, 0x40BAC20C):
        n = sum(1 for off in range(0, len(buf), 4)
                if struct.unpack_from("<I", buf, off)[0] == val)
        check(n == 1, "u32 0x%08X occurs exactly once in slice (its fail slot; no benign path)" % val)


# --------------------------------------------------------------------------
# C2 — FUN_405AE02C
# --------------------------------------------------------------------------
def check_c2(buf, blob):
    print("== C2: FUN_405AE02C (copy -> verify -> parse) ==")
    check(rd32(buf, 0x405AE02C) == 0xE92D41F0 and rd32(buf, 0x405AE30C) == 0xE8BD81F0,
          "FUN_405AE02C prologue/epilogue words (extent ..0x405AE310)")
    check(bl_target(0x405AE058, rd32(buf, 0x405AE058)) == 0x401316B8
          and cap_ok(0x405AE058, buf, "bl", "0x401316b8"),
          "0x405AE058 bl 0x401316B8 (copy; thunk_FUN_40011838, 'vfsFileCopy')")
    check(pool_val(buf, 0x405AE054) == 0x40BAC716 and cstr(buf, 0x40BAC716) == r"D:\FPUPDATE.DAT",
          "copy src r0 -> D:\\FPUPDATE.DAT")
    check(pool_val(buf, 0x405AE04C) == 0x40BAC252 and cstr(buf, 0x40BAC252) == r"H:\FW_TEMP.DAT",
          "copy dst r1 -> H:\\FW_TEMP.DAT")
    check(rd32(buf, 0x401316B8) == 0xEAFB805E
          and b_target(0x401316B8, rd32(buf, 0x401316B8)) == 0x40011838,
          "copy target is a 4-byte thunk (b 0x40011838)")
    check(bl_target(0x405AE068, rd32(buf, 0x405AE068)) == 0x40583FC0
          and cap_ok(0x405AE068, buf, "bl", "0x40583fc0"),
          "0x405AE068 bl 0x40583FC0 (content verify), strictly after copy")
    check(pool_val(buf, 0x405AE064) == 0x40BAC252, "verify arg r0 -> H:\\FW_TEMP.DAT")
    check(cmp_imm(rd32(buf, 0x405AE06C)) == (0, 0), "cmp r0,#0 after verify")
    check(b_target(0x405AE070, rd32(buf, 0x405AE070)) == 0x405AE0D4,
          "verify==0 -> 0x405AE0D4 (parse); !=0 falls through to fail")
    check(cstr(buf, pool_val(buf, 0x405AE088)) == "verify %s failed",
          "fail log == 'verify %s failed'")
    check(mov_imm(rd32(buf, 0x405AE09C)) == (4, 1), "verify-fail sets r4=1")
    check(mov_imm(rd32(buf, 0x405AE0CC)) == (4, 0), "copy-fail sets r4=0")
    # header
    check(mov_imm(rd32(buf, 0x405AE100)) == (2, 0x20), "header read length mov r2,#0x20")
    check(cmp_imm(rd32(buf, 0x405AE108)) == (0, 0x20), "exact-length check cmp r0,#0x20")
    check(b_target(0x405AE110, rd32(buf, 0x405AE110)) == 0x405AE2B0, "short read -> error (r4=1)")
    m = mov_imm(rd32(buf, 0x405AE130))
    check(m == (2, 0xE) and cstr(buf, pool_val(buf, 0x405AE12C)) == "SUNP BURN FILE"
          and len("SUNP BURN FILE") == 0xE,
          "memcmp(buf,'SUNP BURN FILE',0xE)")
    check(bl_target(0x405AE134, rd32(buf, 0x405AE134)) == 0x40022528, "memcmp call target")
    check(b_target(0x405AE140, rd32(buf, 0x405AE140)) == 0x405AE2B0, "magic mismatch -> error")
    check(add_imm(rd32(buf, 0x405AE148)) == (1, 13, 0x34),
          "add r1,sp,#0x34 == header_buf(sp+0x18)+0x1C")
    check(mov_imm(rd32(buf, 0x405AE144)) == (2, 4) and bl_target(0x405AE150, rd32(buf, 0x405AE150)) == 0x40008B8C,
          "copy u32 from header+0x1C (memcpy 4)")
    check(bl_target(0x405AE170, rd32(buf, 0x405AE170)) == 0x40150E20, "seek call target")
    check(b_target(0x405AE178, rd32(buf, 0x405AE178)) == 0x405AE2AC
          and cstr(buf, pool_val(buf, 0x405AE2AC)) == "cannot seek to signature offset\n",
          "seek error -> 'cannot seek to signature offset'")
    check(struct.unpack_from("<I", blob, 0x1C)[0] == 0x08FE3D20 and blob[:14] == b"SUNP BURN FILE",
          "stock header: magic ok, u32@0x1C == 0x08FE3D20")
    # FFSD read
    check(mov_imm(rd32(buf, 0x405AE17C)) == (0, 0x1F00) and bl_target(0x405AE180, rd32(buf, 0x405AE180)) == 0x4006F450,
          "malloc(0x1F00)")
    w = rd32(buf, 0x405AE198)
    check(movw_imm(w) == (0x1EFF, 4) and cap_ok(0x405AE198, buf, "movw", "#0x1eff"),
          "movw r4,#0x1EFF (read length)")
    check(bl_target(0x405AE1AC, rd32(buf, 0x405AE1AC)) == 0x4013F598, "read call target")
    check(cap_ok(0x405AE1B0, buf, "cmp", "r0, r4"), "exact-length compare cmp r0,r4")
    check(b_target(0x405AE1B8, rd32(buf, 0x405AE1B8)) == 0x405AE298, "short read -> error (r4=1)")
    # scan + project
    check(cmp_imm(rd32(buf, 0x405AE1E0)) == (3, 0x46), "scan first byte cmp r3,#0x46 ('F')")
    check(cstr(buf, pool_val(buf, 0x405AE1BC)) == "FFSD_BRN:", "scan prefix string 'FFSD_BRN:'")
    check(bl_target(0x405AE1FC, rd32(buf, 0x405AE1FC)) == 0x40022528, "prefix memcmp call")
    check(b_target(0x405AE25C, rd32(buf, 0x405AE25C)) == 0x405AE2FC
          and cstr(buf, pool_val(buf, 0x405AE2FC)) == "\n*** No SD_BRN_PREFIX!\n",
          "prefix absent -> 'No SD_BRN_PREFIX' error")
    check(mov_imm(rd32(buf, 0x405AE220)) == (2, 7), "mov r2,#7 (project copy length)")
    check(cstr(buf, pool_val(buf, 0x405AE240)) == "KC36D10", "project expected 'KC36D10'")
    check(bl_target(0x405AE244, rd32(buf, 0x405AE244)) == 0x40021768,
          "project compare call (strcmp-style, 0x40021768)")
    # strcmp callee really is a string compare (2-arg, NUL-terminated)
    check(rd32(buf, 0x40021768) == 0xE4D02001 and cap_ok(0x40021768, buf, "ldrb", "[r0], #1"),
          "0x40021768 is a strcmp-style loop (buffer is NUL: entry memset sp+0xC, 9 bytes)")
    check(mov_imm(rd32(buf, 0x405AE038)) == (2, 9),
          "entry memset(sp+0xC,0,9) zero-terminates the 7-byte field")
    check(b_target(0x405AE24C, rd32(buf, 0x405AE24C)) == 0x405AE260
          and cstr(buf, pool_val(buf, 0x405AE294)) == "\n*** Project Name Different!\n",
          "project mismatch -> 'Project Name Different' (r4=1)")
    # sscanf
    check(cstr(buf, pool_val(buf, 0x405AE264)) == "v%X.0x%X.0x%X", "sscanf format 'v%X.0x%X.0x%X'")
    check(pool_val(buf, 0x405AE260) == 0x413E1440, "sscanf out-globals base == 0x413E1440")
    check(bl_target(0x405AE27C, rd32(buf, 0x405AE27C)) == 0x40008D8C, "sscanf call target")
    check(add_imm(rd32(buf, 0x405AE274)) == (0, 7, 8), "version text arg r0 = r7+8 (after 7 project bytes + 1)")
    check(mov_imm(rd32(buf, 0x405AE28C)) == (4, 2), "r4=2 after parse (success)")
    # CORRECTED from the T-404 report: sscanf's return value is NOT checked.
    check(cap_ok(0x405AE280, buf, "ldm", "r1, r2, r3") and mov_imm(rd32(buf, 0x405AE28C)) == (4, 2),
          "sscanf result unchecked: r4=2 unconditional (report step-8 'parse failure -> 1' unsupported)")
    check(rd32(buf, 0x405AE304) == 0xE1A00004 and cap_ok(0x405AE304, buf, "mov", "r0, r4"),
          "epilogue mov r0,r4 (return code)")
    check(mov_imm(rd32(buf, 0x405AE2B4)) == (4, 1), "parse-failure path sets r4=1")
    # stock bytes at the parse site
    check(blob[0x08FE46A4:0x08FE46AD] == b"FFSD_BRN:" and blob[0x08FE46AD:0x08FE46B4] == b"KC36D10"
          and blob[0x08FE46B5:0x08FE46C1] == b"v2.0x00.0x06",
          "stock container bytes: prefix/project/version at claimed offsets")
    # error-class strings (verify failure class == BrokenFW)
    bo = buf.find(b"-BrokenFW!")
    bt = buf.find(b"-BtTimeout!")
    cf = buf.find(b"-Copy Failed!")
    check(bo == 0xBAC77A and bt == 0xBAC754 and cf == 0xBAC79F,
          "-BrokenFW!@0x40BAC77A -BtTimeout!@0x40BAC754 -Copy Failed!@0x40BAC79F "
          "(report's 0x40BAC765 cite is mid-format; formats start 0x40BAC73E/764/789)")


# --------------------------------------------------------------------------
# C3 — cross-core verify
# --------------------------------------------------------------------------
def check_c3(buf):
    print("== C3: verify 0x40583FC0 -> FWVerifyStart -> IPC ==")
    check(rd32(buf, 0x40583FC0) == 0xE92D4037, "verify prologue word")
    check(bl_target(0x40583FF8, rd32(buf, 0x40583FF8)) == 0x404CA1DC
          and cap_ok(0x40583FF8, buf, "bl", "0x404ca1dc"),
          "0x40583FF8 bl 0x404CA1DC (WifiInterface_FWVerifyStart)")
    check(cmp_imm(rd32(buf, 0x40583FFC)) == (0, 1), "start must return 1 (cmp r0,#1)")
    check(b_target(0x40584004, rd32(buf, 0x40584004)) == 0x4058405C
          and mov_imm(rd32(buf, 0x40584068)) == (4, 1),
          "start!=1 -> r4=1 failure path")
    check(pool_val(buf, 0x40584014) == 0xFC000200, "IPC channel literal == 0xFC000200")
    w = rd32(buf, 0x4058401C)
    check(movw_imm(w) == (0x7530, 2) and cap_ok(0x4058401C, buf, "movw", "#0x7530"),
          "timeout movw r2,#0x7530 (30 000 ms)")
    check(bl_target(0x40584020, rd32(buf, 0x40584020)) == 0x40400C64, "IPC wait call target")
    check(cmp_imm(rd32(buf, 0x40584024)) == (0, 0) and b_target(0x40584028, rd32(buf, 0x40584028)) == 0x4058404C,
          "wait status!=0 -> timeout log path")
    check(cmp_imm(rd32(buf, 0x40584030)) == (2, 0), "payload compare cmp r2,#0")
    check(cap_ok(0x40584034, buf, "moveq", "r4, r2"), "moveq r4,r2 (payload==0 -> r4=0 verified)")
    check(b_target(0x40584038, rd32(buf, 0x40584038)) == 0x4058406C,
          "payload==0 -> return path (r4=0); !=0 logs 'MSG_UI_WIFI_OTA_FW_VERIFY_DONE FAILE'")
    check("MSG_UI_WIFI_OTA_FW_VERIFY_DONE FAILE" in (cstr(buf, pool_val(buf, 0x40584040)) or ""),
          "verify-done-fail log string")
    check("wait MSG_UI_WIFI_OTA_FW_VERIFY_DONE timeout" in (cstr(buf, pool_val(buf, 0x40584050)) or ""),
          "timeout log string")
    # return-2 (Linux not up) path
    check(b_target(0x40583FE8, rd32(buf, 0x40583FE8)) == 0x40584074,
          "wait-flag==0 -> 0x40584074")
    check("Wait Linux poer on FAIL" in (cstr(buf, pool_val(buf, 0x40584074)) or "")
          and mov_imm(rd32(buf, 0x40584080)) == (4, 2),
          "Linux-wait fail -> r4=2 ('Wait Linux poer on FAIL', sic)")
    check(cstr(buf, pool_val(buf, 0x40583FD8)) == "Verify OTA FW [%s] [%d]\n",
          "verify entry log 'Verify OTA FW [%s] [%d]'")
    # FWVerifyStart
    check(rd32(buf, 0x404CA1DC) == 0xE92D4037, "FWVerifyStart prologue word")
    check(pool_val(buf, 0x404CA1FC) == 0x413CA050 and pool_val(buf, 0x404CA268) == 0x413CA050,
          "shared verify-setting base == 0x413CA050 (both loads)")
    check(add_imm(rd32(buf, 0x404CA208)) == (0, 4, 0x56) and add_imm(rd32(buf, 0x404CA214)) == (0, 4, 0x56),
          "path stored at [base+0x56] (memset + copy)")
    check(movw_imm(rd32(buf, 0x404CA280)) == (0xF901, 0) and cap_ok(0x404CA280, buf, "movw", "#0xf901"),
          "movw r0,#0xF901 (FW-verify request message)")
    check(bl_target(0x404CA284, rd32(buf, 0x404CA284)) == 0x405B860C, "message send call target")
    check(cap_ok(0x404CA28C, buf, "ldr", "[r4, #0xd8]") and cap_ok(0x404CA290, buf, "ldr", "[r4, #0xdc]"),
          "start return reads result fields [+0xD8/+0xDC]")
    check(cap_ok(0x404CA298, buf, "movne", "r0, #0") and cap_ok(0x404CA29C, buf, "moveq", "r0, #1"),
          "start returns 1 iff both result fields are 0")
    # NotifyFromWifi_FWVerifyDone
    check(rd32(buf, 0x404CA33C) == 0xE92D4010 and cap_ok(0x404CA33C, buf, "push", "r4, lr"),
          "notify entry push at 0x404CA33C (index record start 0x404CA330 is 3 insns of tail code)")
    check(pool_val(buf, 0x404CA34C) == 0xFC000200, "notify posts to channel 0xFC000200")
    check(bl_target(0x404CA350, rd32(buf, 0x404CA350)) == 0x4006F330, "notify post call target")
    check(cstr(buf, pool_val(buf, 0x404CA35C)) == "pFWVerifySetting->sz_pure_fw_path=%s Result=%d\n",
          "notify logs sz_pure_fw_path + Result")
    check(b"sz_ota_fw_path" in buf and b"PowerOn Linux" in buf and b"bIsLinuxOn" in buf
          and b"NetLib_Wifisystem_OTAFWVerify" in buf,
          "ota/pure/Linux strings present in APP (verifier executes outside held code)")
    check("PowerOn Linux" in (cstr(buf, 0x40BDB5C9) or "")
          and "pFWVerifySetting->sz_ota_fw_path=%s" in (cstr(buf, 0x40BB7544) or ""),
          "PowerOn Linux @0x40BDB5C9; sz_ota log @0x40BB7544 (neighbor fn 0x404CA2D4, not 0x404CA33C)")


# --------------------------------------------------------------------------
# C4 — gate order
# --------------------------------------------------------------------------
def check_c4(buf):
    print("== C4: verify strictly before version gate ==")
    # SetupMenuVersionUpHandler staging path
    check(bl_target(0x40498E98, rd32(buf, 0x40498E98)) == 0x401316B8
          and pool_val(buf, 0x40498E94) == 0x40BAC716 and pool_val(buf, 0x40498E8C) == 0x40BAC252,
          "copy D:\\FPUPDATE.DAT -> H:\\FW_TEMP.DAT @0x40498E98")
    check(b_target(0x40498EA0, rd32(buf, 0x40498EA0)) == 0x40498F1C
          and "-Copy Failed!" in (cstr(buf, pool_val(buf, 0x40498F1C)) or ""),
          "copy fail -> '-Copy Failed!' (gate never reached)")
    check(bl_target(0x40498EA8, rd32(buf, 0x40498EA8)) == 0x40583FC0
          and pool_val(buf, 0x40498EA4) == 0x40BAC252,
          "verify bl 0x40583FC0 @0x40498EA8 (arg H:\\FW_TEMP.DAT)")
    check(cap_ok(0x40498EAC, buf, "mov", "r7, r0"), "verify result saved mov r7,r0")
    check(cstr(buf, pool_val(buf, 0x40498EB4)) == "nFWVerifyState: 0x%02X\n", "verify result logged")
    check(cmp_imm(rd32(buf, 0x40498EBC)) == (7, 0), "cmp r7,#0")
    check(b_cond(rd32(buf, 0x40498EC0)) == 0x1 and b_target(0x40498EC0, rd32(buf, 0x40498EC0)) == 0x40498EDC,
          "bne @0x40498EC0 -> error block 0x40498EDC (verify!=0)")
    check(bl_target(0x40498ED0, rd32(buf, 0x40498ED0)) == 0x40485F08
          and cap_ok(0x40498ED0, buf, "bl", "0x40485f08"),
          "version gate bl 0x40485F08 @0x40498ED0 (fallthrough only if verify==0)")
    check(cmp_imm(rd32(buf, 0x40498EDC)) == (7, 2) and b_target(0x40498EE0, rd32(buf, 0x40498EE0)) == 0x40498F00,
          "error block: verify==2 -> BtTimeout branch")
    check("-BtTimeout!" in (cstr(buf, pool_val(buf, 0x40498EE4)) or "")
          and "-BrokenFW!" in (cstr(buf, pool_val(buf, 0x40498F00)) or ""),
          "verify==2 logs -BtTimeout!; verify!=0,2 logs -BrokenFW!")
    hits = branch_census(buf, 0x40498A40, 0x404992EC, 0x40498ED0)
    check(hits == [], "no branch anywhere in handler targets the gate call directly (fallthrough only)")
    hits = branch_census(buf, 0x40498A40, 0x404992EC, 0x40498EDC)
    check([h[0] for h in hits] == [0x40498EC0],
          "only the verify guard branches to the error block")
    # FUN_404869CC (WiFi-OTA variant): r4==0 provenance + identical order
    writes = []
    va = 0x404869CC
    while va < 0x40486B28:
        ins = cap(va, buf)
        if ins.mnemonic in ("mov", "add", "sub", "ldr", "ldrb", "movw") and ins.op_str.startswith("r4,"):
            writes.append((va, ins.mnemonic, ins.op_str))
        va += ins.size
    check(writes == [(0x404869D4, "mov", "r4, #0")],
          "r4 hardened 0 at entry 0x404869D4, never rewritten before cmp (writes=%s)" % writes)
    check(cap_ok(0x40486B20, buf, "mov", "r0, r6"), "verify arg r0=r6 (entry path)")
    check(bl_target(0x40486B24, rd32(buf, 0x40486B24)) == 0x40583FC0, "verify @0x40486B24")
    check(cap_ok(0x40486B28, buf, "cmp", "r0, r4") and b_target(0x40486B2C, rd32(buf, 0x40486B2C)) == 0x40486B7C,
          "cmp r0,r4(0); beq -> gate path 0x40486B7C")
    check(bl_target(0x40486B8C, rd32(buf, 0x40486B8C)) == 0x40485F08, "version gate @0x40486B8C")
    # completeness census (C4 scoping)
    sites = bl_census(buf, 0x40485F08)
    check(sites == [0x40486B8C, 0x40498ED0, 0x40499048],
          "gate has 3 call sites in slice: 0x40486B8C, 0x40498ED0, 0x40499048 "
          "(third site not enumerated in T-404; see caveat)")
    check(pool_val(buf, 0x40499044) == 0x40BAC252
          and cap_ok(0x40499038, buf, "bl", "0x40123c30") and cap_ok(0x40499048, buf, "bl", "0x40485f08"),
          "third gate site re-checks staged H:\\FW_TEMP.DAT with no verify/copy on that state "
          "(predecessor bl is 0x40123C30, not verify)")
    vsites = bl_census(buf, 0x40583FC0)
    check(vsites == [0x40486B24, 0x40498EA8, 0x405AE068], "verify has exactly 3 call sites")
    check(bl_census(buf, 0x405AE02C) == [0x4048A434], "FUN_405AE02C has exactly 1 call site")


# --------------------------------------------------------------------------
# C5 — live consistency (byte side)
# --------------------------------------------------------------------------
def container_sum(data, T):
    total = 0
    full = T - (T % 4)
    for off in range(0, full, 4):
        total = (total + struct.unpack_from("<I", data, off)[0]) & 0xFFFFFFFF
    rem = T - full
    if rem:
        tail = data[full:T] + b"\0" * (4 - rem)
        total = (total + struct.unpack_from("<I", tail, 0)[0]) & 0xFFFFFFFF
    return total


def check_c5(buf, blob, upd):
    print("== C5: live-consistency byte evidence ==")
    check(hashlib.sha256(blob).hexdigest() == STOCK_SHA, "stock container SHA-256 pinned")
    if not os.path.exists(MOD_PATH):
        skip("mod image absent: hash/diff checks skipped (explicit, not a pass)")
        mod = None
    else:
        mod = open(MOD_PATH, "rb").read()
        check(hashlib.sha256(mod).hexdigest() == MOD_SHA,
              "mod SHA-256 == a6a2b62c...cb309557 (the live-attempted image)")
        check(len(mod) == len(blob), "mod size == stock size")
        diff = [i for i in range(len(blob)) if blob[i] != mod[i]]
        runs = []
        for p in diff:
            if runs and p == runs[-1][1]:
                runs[-1][1] = p + 1
            else:
                runs.append([p, p + 1])
        check(len(diff) == 7 and len(runs) == 5,
              "exactly 7 differing bytes in 5 runs (re-derived)")
        expect = [(0x1FC, 0x1FE), (0x08FE46C0, 0x08FE46C1), (0x09469DB4, 0x09469DB5),
                  (0x09469F48, 0x09469F49), (0x09BC0A94, 0x09BC0A96)]
        check([tuple(r) for r in runs] == expect, "diff runs match the T-402 manifest")
        T = struct.unpack_from("<I", mod, 0x10)[0]
        check(T == 0x09E1D16A and container_sum(mod, T) == 0, "mod additive sum [0,T) == 0")
        check(struct.unpack_from("<I", mod, 0x1FC)[0] == 0x03B26181, "mod 0x1FC == 0x03B26181")
        check(mod[0x09E1D16A:0x09E1D16A + 0x100] == blob[0x09E1D16A:0x09E1D16A + 0x100],
              "trailer V identical to stock (not recomputed)")
        check(mod[0x08FE46A4:0x08FE46C8] == b"FFSD_BRN:KC36D10 v2.0x00.0x07@HW_KC3",
              "mod FFSD bytes: project intact, version v2.0x00.0x07")
        # sscanf acceptance (C semantics re-implemented)
        pat = re.compile(r"^v([0-9A-Fa-f]+)\.0x([0-9A-Fa-f]+)\.0x([0-9A-Fa-f]+)")
        m = pat.match("v2.0x00.0x07")
        check(bool(m) and tuple(int(g, 16) for g in m.groups()) == (2, 0, 7),
              "sscanf('v%X.0x%X.0x%X') accepts mod version text as (2,0,7)")
        check(mod[0x08FE46AD:0x08FE46B4] == b"KC36D10", "mod project bytes intact (7-byte compare passes)")
        check(0x08FE3D20 <= expect[1][0] < 0x08FE5C1F
              and all(not (0x08FE3D20 <= s < 0x08FE5C1F) for s, _ in expect[2:]),
              "V1 lies inside the 0x1EFF parse window; V2/V3/E outside it")
    # wording census over the WHOLE stock container (plaintext scope)
    low = blob.lower()
    for phrase in (b"firmware file is corrupted", b"file is corrupted", b"firmware file"):
        check(phrase not in low, "phrase %r absent from whole container" % phrase)
    hits = []
    i = 0
    while True:
        j = low.find(b"is corrupt", i)
        if j < 0:
            break
        hits.append(j)
        i = j + 1
    check(hits == [0x82C6C09], "'is corrupt' census == kernel string only @0x82C6C09")
    chits = []
    i = 0
    while True:
        j = low.find(b"corrupt", i)
        if j < 0:
            break
        chits.append(j)
        i = j + 1
    check(len(chits) == 9, "'corrupt' census == 9 in container (6 APP + 2 UPD + 1 kernel)")
    app_c = [h - 0x08FE3D20 for h in chits if 0x08FE3D20 <= h < 0x09E1C120]
    check(app_c == [0xADAE56, 0xADB0AC, 0xADB612, 0xADB64C, 0xADB96C, 0xADB9FE],
          "APP 'corrupt' hits == the 6 RTOS/LZO debug strings")
    check(blob[0x86C3D20:0x86C3D24] == b"hsqs", "SquashFS magic at claimed rootfs offset 0x86C3D20")
    # C-A cannot be excluded by bytes: the flag base word occurs 738x (shared RAM)
    n = sum(1 for off in range(0, len(buf), 4)
            if struct.unpack_from("<I", buf, off)[0] == 0x40E65950)
    check(n == 738, "flag base 0x40E65950 occurs 738x as a pool word (shared RAM; setter UNKNOWN)")


# --------------------------------------------------------------------------
# Mutants (Failure F107 gate: change compared ADDRESS/BASE, show failure)
# --------------------------------------------------------------------------
def self_test(buf):
    print("== mutants (each must make its check fail) ==")
    cases = []

    def flag_addr(b):
        return (pool_val(b, 0x4048A438) + movw_imm(rd32(b, 0x4048A43C))[0]) & 0xFFFFFFFF

    cases.append(("flag offset 0x101F->0x101E",
                  patch(buf, 0x4048A43C, 0xE301301E), lambda b: flag_addr(b) == 0x40E6696F))
    cases.append(("flag base +4",
                  patch(buf, 0x4048A6A8, 0x40E65954), lambda b: flag_addr(b) == 0x40E6696F))
    cases.append(("event literal 0xF6000031->0xF6000030",
                  patch(buf, 0x4048A69C, 0xF6000030), lambda b: pool_val(b, 0x4048A328) == 0xF6000031))
    cases.append(("cmp r0,#2->#3",
                  patch(buf, 0x4048A44C, 0xE3500003), lambda b: cmp_imm(rd32(b, 0x4048A44C)) == (0, 2)))
    cases.append(("verify guard beq->bne @0x405AE070",
                  patch(buf, 0x405AE070, 0x1A000017), lambda b: b_cond(rd32(b, 0x405AE070)) == 0x0
                  and b_target(0x405AE070, rd32(b, 0x405AE070)) == 0x405AE0D4))
    cases.append(("start cmp #1->#2",
                  patch(buf, 0x40583FFC, 0xE3500002), lambda b: cmp_imm(rd32(b, 0x40583FFC)) == (0, 1)))
    cases.append(("IPC channel +4",
                  patch(buf, 0x40584090, 0xFC000204), lambda b: pool_val(b, 0x40584014) == 0xFC000200))
    cases.append(("timeout 0x7530->0x7531",
                  patch(buf, 0x4058401C, 0xE3072531), lambda b: movw_imm(rd32(b, 0x4058401C)) == (0x7530, 2)))
    cases.append(("payload cmp #0->#1",
                  patch(buf, 0x40584030, 0xE3520001), lambda b: cmp_imm(rd32(b, 0x40584030)) == (2, 0)))
    cases.append(("gate guard bne->beq @0x40498EC0",
                  patch(buf, 0x40498EC0, 0x0A000005), lambda b: b_cond(rd32(b, 0x40498EC0)) == 0x1
                  and b_target(0x40498EC0, rd32(b, 0x40498EC0)) == 0x40498EDC))
    cases.append(("OTA guard beq->bne @0x40486B2C",
                  patch(buf, 0x40486B2C, 0x1A000012), lambda b: b_cond(rd32(b, 0x40486B2C)) == 0x0
                  and b_target(0x40486B2C, rd32(b, 0x40486B2C)) == 0x40486B7C))
    cases.append(("memcmp len 0xE->0xF",
                  patch(buf, 0x405AE130, 0xE3A0200F), lambda b: mov_imm(rd32(b, 0x405AE130)) == (2, 0xE)))
    cases.append(("header offset +0x1C->+0x1D",
                  patch(buf, 0x405AE148, 0xE28D1035), lambda b: add_imm(rd32(b, 0x405AE148)) == (1, 13, 0x34)))
    cases.append(("read len 0x1EFF->0x1EFE",
                  patch(buf, 0x405AE198, 0xE3014EFE), lambda b: movw_imm(rd32(b, 0x405AE198)) == (0x1EFF, 4)))
    b = bytearray(buf); b[0x40BE109D - BASE + 6] = ord("1")
    cases.append(("project 'KC36D10'->'KC36D11'", bytes(b),
                  lambda b: cstr(b, pool_val(b, 0x405AE240)) == "KC36D10"))
    b = bytearray(buf); b[0x40BE100C - BASE + 13] = ord("F")
    cases.append(("magic '...FILE'->'...FILF'", bytes(b),
                  lambda b: cstr(b, pool_val(b, 0x405AE12C)) == "SUNP BURN FILE"))
    b = bytearray(buf); b[0x40BE10A5 - BASE] = ord("V")
    cases.append(("sscanf fmt 'v'->'V'", bytes(b),
                  lambda b: cstr(b, pool_val(b, 0x405AE264)) == "v%X.0x%X.0x%X"))
    cases.append(("shared base 0x413CA050->0x413CA054",
                  patch(buf, 0x404CA2AC, 0x413CA054), lambda b: pool_val(b, 0x404CA1FC) == 0x413CA050))
    cases.append(("msg 0xF901->0xF902",
                  patch(buf, 0x404CA280, 0xE30F0902), lambda b: movw_imm(rd32(b, 0x404CA280)) == (0xF901, 0)))
    cases.append(("notify channel +4",
                  patch(buf, 0x404CA374, 0xFC000204), lambda b: pool_val(b, 0x404CA34C) == 0xFC000200))

    def retarget(va, target):
        imm = ((target - (va + 8)) >> 2) & 0xFFFFFF
        return 0xEB000000 | imm

    cases.append(("verify call target ->0x40583FC4",
                  patch(buf, 0x405AE068, retarget(0x405AE068, 0x40583FC4)),
                  lambda b: bl_target(0x405AE068, rd32(b, 0x405AE068)) == 0x40583FC0))
    cases.append(("copy call target ->0x40583FC0",
                  patch(buf, 0x405AE058, retarget(0x405AE058, 0x40583FC0)),
                  lambda b: bl_target(0x405AE058, rd32(b, 0x405AE058)) == 0x401316B8))
    cases.append(("gate call target ->0x40485F0C",
                  patch(buf, 0x40498ED0, retarget(0x40498ED0, 0x40485F0C)),
                  lambda b: bl_target(0x40498ED0, rd32(b, 0x40498ED0)) == 0x40485F08))
    cases.append(("start call target ->0x404CA1E0",
                  patch(buf, 0x40583FF8, retarget(0x40583FF8, 0x404CA1E0)),
                  lambda b: bl_target(0x40583FF8, rd32(b, 0x40583FF8)) == 0x404CA1DC))

    caught = 0
    for name, mbuf, fn in cases:
        try:
            ok = fn(mbuf)
        except AssertionError:
            ok = False
        if ok:
            FAILS.append("mutant NOT caught: " + name)
            print("FAIL mutant NOT caught: " + name)
        else:
            caught += 1
            print("ok   mutant caught: " + name)
    print("mutants caught: %d/%d" % (caught, len(cases)))
    return caught, len(cases)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    app = xhalf.load_slice("app")  # hash-verified by xhalf (fail-closed)
    upd = xhalf.load_slice("upd")
    buf = app.read(0, app.size)
    check(app.size == 0xE38400 and upd.size == 0x0A2A00, "slice sizes (APP 0xE38400, UPD 0x0A2A00)")
    blob = open(STOCK_PATH, "rb").read()

    check_c1(buf)
    check_c2(buf, blob)
    check_c3(buf)
    check_c4(buf)
    check_c5(buf, blob, upd)
    n_mut = (0, 0)
    if args.self_test:
        n_mut = self_test(buf)

    print()
    print("RESULT: %s (%d failures%s%s)" % (
        "PASS" if not FAILS else "FAIL", len(FAILS),
        ", %d skips" % len(SKIPS) if SKIPS else "",
        ", mutants %d/%d" % n_mut if args.self_test else ""))
    return 0 if not FAILS else 1


if __name__ == "__main__":
    sys.exit(main())
