#!/usr/bin/env python3
"""T-035 independent verification of the T-034 card-BRN claims.

Read-only static analysis. No execution, extraction, network, device or media
action. Written from scratch; the analyst's scripts are audited separately in
research/validation/T-035.md and are not imported or rerun as evidence.

Decision-critical encodings are decoded with own A32 field extraction
(branch imm24/cond, MOV rotate immediate, ADD/SUB immediate, LDR/STR
immediate, BLX register). Capstone 5.0.7 is used only as a second decoder.

Exit 0 only if every check below passes. A passing count is NOT evidence for
claims the checks do not cover; see the report for scope.
"""
import hashlib
import struct
import sys

UPD_PATH = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
APP_PATH = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
ORIG_PATH = "firmware/original/2.00/FPUPDATE.DAT"
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
ORIG_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
UPD_ORIG_BASE = 0x200
APP_ORIG_BASE = 0x8FE3D20
BASE = 0x40000000

checks = []


def check(cid, ok, detail):
    checks.append((cid, bool(ok), detail))
    print(("PASS " if ok else "FAIL ") + cid + " :: " + detail)


def load(path, sha, size):
    with open(path, "rb") as fh:
        data = fh.read()
    got = hashlib.sha256(data).hexdigest()
    return data, got, len(data)


upd, upd_sha, upd_size = load(UPD_PATH, UPD_SHA, 0xA2A00)
app, app_sha, app_size = load(APP_PATH, APP_SHA, 0xE38400)
orig, orig_sha, orig_size = load(ORIG_PATH, ORIG_SHA, 0)


def u32(data, f):
    return struct.unpack_from("<I", data, f)[0]


def u32_orig(off):
    return struct.unpack_from("<I", orig, off)[0]


# ---------------------------------------------------------------- identity
check("I1.upd", upd_sha == UPD_SHA and upd_size == 0xA2A00, f"sha256={upd_sha} size={upd_size}")
check("I2.app", app_sha == APP_SHA and app_size == 0xE38400, f"sha256={app_sha} size={app_size}")
check("I3.orig", orig_sha == ORIG_SHA and orig_size == 165795434, f"sha256={orig_sha} size={orig_size}")
# Full byte-for-byte provenance of the two slices against the original, not a spot check.
check("I4.upd_slice_from_original",
      upd == orig[UPD_ORIG_BASE:UPD_ORIG_BASE + len(upd)],
      f"UPD == FPUPDATE.DAT[0x{UPD_ORIG_BASE:X},0x{UPD_ORIG_BASE+len(upd):X})")
check("I5.app_slice_from_original",
      app == orig[APP_ORIG_BASE:APP_ORIG_BASE + len(app)],
      f"APP == FPUPDATE.DAT[0x{APP_ORIG_BASE:X},0x{APP_ORIG_BASE+len(app):X})")
# Negative control: the slice is not the file at the wrong base.
check("I6.neg_wrong_base", upd != orig[0:len(upd)] and app != orig[0:len(app)],
      "neither slice equals FPUPDATE.DAT starting at 0")

# ------------------------------------------------------- own A32 decoders
def sext(v, bits):
    m = 1 << (bits - 1)
    return (v & (m - 1)) - (v & m)


def dec_branch(w, va):
    """Return (kind, cond, target, imm24) for A32 B/BL/BLX(imm), else None."""
    if (w >> 25) & 0x7 != 0x5:
        return None
    cond = (w >> 28) & 0xF
    imm24 = w & 0xFFFFFF
    if imm24 & 0x800000:
        imm24 -= 0x1000000
    if cond == 0xF:
        # BLX imm: target = Align(PC,4) + (SignExtend(imm24)<<2) + (H<<1),
        # where H is instruction bit 24, not part of imm24.  H may be 0 or 1.
        h = (w >> 24) & 1
        return ("blx", cond, (((va + 8) & ~3) + (imm24 << 2) + (h << 1)) & 0xFFFFFFFF, imm24)
    kind = "bl" if (w >> 24) & 1 else "b"
    return (kind, cond, (va + 8 + (imm24 << 2)) & 0xFFFFFFFF, imm24)


def dec_mov_imm(w):
    if (w & 0x0FE00000) != 0x03A00000:
        return None
    imm8 = w & 0xFF            # imm8, not the whole imm12 field
    rot = ((w >> 8) & 0xF) * 2
    val = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8
    return ((w >> 12) & 0xF, val)


def dec_addsub_imm(w):
    """ADD/SUB (immediate, A1) only: 0x02800000 / 0x02400000.
    Rejects MOV/CMP/other DP-immediate classes and applies ARM imm8 ROR.
    """
    if (w & 0x0FE00000) not in (0x02800000, 0x02400000):
        return None
    op = "add" if (w & 0x0FE00000) == 0x02800000 else "sub"
    imm8 = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    val = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8
    return (op, (w >> 20) & 1, (w >> 16) & 0xF, (w >> 12) & 0xF, val)


def dec_sdt_imm(w):
    """LDR/STR immediate-offset, A1. Returns dict or None."""
    if (w >> 26) & 0x3 != 0x1 or (w >> 25) & 1:
        return None
    return {"load": (w >> 20) & 1, "byte": (w >> 22) & 1, "rn": (w >> 16) & 0xF,
            "rd": (w >> 12) & 0xF, "imm12": w & 0xFFF, "pre": (w >> 24) & 1,
            "up": (w >> 23) & 1, "wb": (w >> 21) & 1}


def dec_blx_reg(w):
    return (w & 0xF) if (w & 0x0FFFFFF0) == 0x012FFF30 else None


def dec_bx_reg(w):
    return (w & 0xF) if (w & 0x0FFFFFF0) == 0x012FFF10 else None


def ldr_rd(w):
    """Return Rd for an LDR (immediate or register offset, any condition), else None."""
    if (w & 0x0E000000) in (0x04000000, 0x06000000) and (w >> 20) & 1:
        return (w >> 12) & 0xF
    return None


# known-arm semantics self-tests (values from ARM ARM field definitions, not
# from Capstone). Includes a negative-offset branch and a rotate-immediate MOV.
check("D1.bl_positive", dec_branch(0xEB003B08, 0x40001048) == ("bl", 0xE, 0x4000FC70, 0x3B08),
      f"{dec_branch(0xEB003B08, 0x40001048)}")
check("D2.bl_negative", dec_branch(0xEBFFFEFE, 0x4001733C) == ("bl", 0xE, 0x40016F3C, -0x102),
      f"{dec_branch(0xEBFFFEFE, 0x4001733C)}")
check("D3.cond_b_negative", dec_branch(0x1AFFFF99, 0x40017240) == ("b", 0x1, 0x400170AC, -0x67),
      f"{dec_branch(0x1AFFFF99, 0x40017240)}")
check("D4.mov_rotate", dec_mov_imm(0xE3A00602) == (0, 0x200000),
      f"{dec_mov_imm(0xE3A00602)}")
check("D5.add_imm", dec_addsub_imm(0xE2850008) == ("add", 0, 5, 0, 8),
      f"{dec_addsub_imm(0xE2850008)}")
# Controls for the ADD/SUB helper: reject MOV/CMP and decode rotated immediates.
check("D10.addsub_mov_reject", dec_addsub_imm(0xE3A00001) is None,
      f"mov r0,#1 -> {dec_addsub_imm(0xE3A00001)}")
check("D11.addsub_cmp_reject", dec_addsub_imm(0xE3500000) is None,
      f"cmp r0,#0 -> {dec_addsub_imm(0xE3500000)}")
check("D12.addsub_rot", dec_addsub_imm(0xE2810C01) == ("add", 0, 1, 0, 0x100),
      f"add r0,r1,#0x100 (imm8=1,ror24) -> {dec_addsub_imm(0xE2810C01)}")
check("D13.sub_rot", dec_addsub_imm(0xE2432C01) == ("sub", 0, 3, 2, 0x100),
      f"sub r2,r3,#0x100 (imm8=1,ror24) -> {dec_addsub_imm(0xE2432C01)}")
check("D6.str_sp", dec_sdt_imm(0xE58D5020) ==
      {"load": 0, "byte": 0, "rn": 13, "rd": 5, "imm12": 0x20, "pre": 1, "up": 1, "wb": 0},
      f"{dec_sdt_imm(0xE58D5020)}")
# negative controls for the decoders
check("D7.neg_be", int.from_bytes(upd[0x1733C:0x17340], "big") == 0xFEFEFFEB
      and int.from_bytes(upd[0x1733C:0x17340], "big") != 0xEBFFFEFE,
      f"BE bytes 0xFEFEFFEB != LE 0xEBFFFEFE")
check("D8.neg_wrong_va", dec_branch(0xEBFFFEFE, 0x4001733C - 4)[2] == 0x40016F38,
      "same word at a shifted VA yields a different target (no accidental match)")
check("D9.neg_not_branch", dec_branch(0xE2850008, 0x40017338) is None,
      "add r0,r5,#8 is not decoded as a branch")

# ------------------------------------------------ starting chain and caller
check("C2a.word_1048", upd[0x1048:0x104C].hex() == "083b00eb"
      and u32(upd, 0x1048) == 0xEB003B08,
      "f=0x1048 bytes 08 3b 00 eb; LE word 0xEB003B08; BE-looking 0x083B00EB is byte order")
check("C2b.target_1048", dec_branch(u32(upd, 0x1048), 0x40001048)[2] == 0x4000FC70,
      "BL 0x4000FC70")
check("C2c.words_17338_1733c",
      u32(upd, 0x17338) == 0xE2850008 and u32(upd, 0x1733C) == 0xEBFFFEFE
      and dec_branch(u32(upd, 0x1733C), 0x4001733C)[2] == 0x40016F3C,
      "add r0,r5,#8; BL 0x40016F3C")

# Whole-image B/BL scan, ALL conditions (not just cond=0xE), plus literal
# equality. BLX-immediate is included as a target check too.
hits, lit_hits = [], []
for f in range(0, len(upd) - 3, 4):
    w = u32(upd, f)
    b = dec_branch(w, BASE + f)
    if b and b[2] == 0x40016F3C:
        hits.append((f, b))
    if w == 0x40016F3C:
        lit_hits.append(f)
check("C2d.only_branch_caller", [h[0] for h in hits] == [0x1733C],
      "all-cond B/BL/BLX-imm targets: " + ", ".join(f"f=0x{h[0]:X}:{h[1][0]} cond={h[1][1]:X}" for h in hits))
check("C2e.no_literal_word", lit_hits == [],
      f"literal words equal to 0x40016F3C in UPD: {[hex(x) for x in lit_hits]}")

# ------------------------------------------------------- function extents
check("F1.f16f3c", u32(upd, 0x16F3C) == 0xE92D47F0 and u32(upd, 0x1724C) == 0xE8BD87F0
      and (u32(upd, 0x1724C) >> 15) & 1 == 1,
      "0x16F3C push {r4-r8,sb,sl,lr}; 0x1724C pop {...,pc}; extent [0x16F3C,0x17250)")
check("F2.f16758", u32(upd, 0x16758) == 0xE92D4FF0 and u32(upd, 0x16BEC) == 0xE8BD8FF0,
      "parser extent [0x16758,0x16BF0); 0x16BF0 starts its literal pool")
check("F3.f1831c", u32(upd, 0x1831C) == 0xE92D4FF0 and u32(upd, 0x1A208) == 0xE8BD8FF0,
      "engine extent [0x1831C,0x1A20C)")

# ---------------------------------------- allocation CFG / length semantics
check("L1.scratch_malloc", u32(upd, 0x16FA0) == 0xE3A00602 and u32(upd, 0x16FA4) == 0xE12FFF35
      and u32(upd, 0x16FA8) == 0xE2508000 and u32(upd, 0x16FAC) == 0x0A00002C,
      "malloc(0x200000) -> r8; beq 0x17064 on failure")
check("L2.size_malloc", u32(upd, 0x16FB8) == 0xE1A00004 and u32(upd, 0x16FBC) == 0xE12FFF39
      and u32(upd, 0x16FC0) == 0xE2505000 and u32(upd, 0x16FC4) == 0x1A000008,
      "malloc(r4=file size) -> r5; success bne 0x16FEC")
check("L3.retry_reduce", u32(upd, 0x16FC8) == 0xE1A040A4 and u32(upd, 0x16FCC) == 0xE3C44C7F
      and u32(upd, 0x16FD0) == 0xE3C440FF and u32(upd, 0x16FD4) == 0xE154000A
      and u32(upd, 0x16FD8) == 0x8AFFFFF6,
      "on malloc failure: r4 = (r4>>1) & ~0x7FFF; retry malloc while r4 > [0x17268]=0xFFFFF")
check("L4.retry_exit", u32(upd, 0x16FDC) == 0xE1A00008 and u32(upd, 0x16FE0) == 0xE59F3284
      and u32(upd, 0x16FE4) == 0xE12FFF33 and u32(upd, 0x16FE8) == 0xEA00001D
      and dec_branch(u32(upd, 0x16FE8), 0x40016FE8)[2] == 0x40017064,
      "reduced size <= 0xFFFFF: free(r8) and b 0x17064 (error/cleanup), NOT a reduced read")
check("L5.mask_literal", u32_orig(UPD_ORIG_BASE + 0x17268) == 0x000FFFFF,
      "mask literal 0x000FFFFF at f=0x17268")
# read length is r4 (capacity), not the stat size ([sp+0x14])
check("L6.read_args", u32(upd, 0x17024) == 0xE1A00007 and u32(upd, 0x17028) == 0xE1A01005
      and u32(upd, 0x1702C) == 0xE1A02004 and u32(upd, 0x17034) == 0xE12FFF33
      and u32(upd, 0x17038) == 0xE1500004,
      "read(fd=r7, buf=r5, len=r4); cmp r0,r4 (requested capacity, not stat size)")
check("L7.size_vs_capacity", u32(upd, 0x17040) == 0xE59D3014 and u32(upd, 0x17044) == 0xE59D2024
      and u32(upd, 0x17048) == 0xE1520003 and u32(upd, 0x1704C) == 0x3A000078,
      "r3=[sp+0x14]=stat size; r2=[sp+0x24]=capacity; if capacity<size -> b 0x17234 (parser, fd kept open)")
desc = [(0x16F8C, 0xE58D7010), (0x16F98, 0xE58D0014), (0x17008, 0xE3A08000),
        (0x17010, 0xE58D5020), (0x17014, 0xE58D4024), (0x17018, 0xE58D8018),
        (0x1701C, 0xE58D401C)]
check("L8.descriptor", all(u32(upd, a) == w for a, w in desc),
      "descriptor stores: +0x10 fd, +0x14 stat size, +0x18 0, +0x1C capacity, +0x20 buffer, +0x24 capacity")
check("L9.parser_copies_buffer", u32(upd, 0x167AC) == 0xE5946278 and u32(upd, 0x167B0) == 0xE3A02C02
      and u32(upd, 0x167B8) == 0xE1A00004 and u32(upd, 0x167BC) == 0xE12FFF35,
      "parser memcpy(object, [object+0x278]=descriptor+0x10=buffer, 0x200) -> first 0x200 file bytes")
check("L10.engine_clamps_to_capacity", u32(upd, 0x18350) == 0xE5943274
      and u32(upd, 0x18354) == 0xE0872005 and u32(upd, 0x18358) == 0xE1520003
      and u32(upd, 0x1835C) == 0x8A000005,
      "engine bounds checksum range against [parser+0x274] (= descriptor+0x0C = capacity); over-range -> 0x17654 read fallback")
check("L11.fd_close_late", u32(upd, 0x171C8) == 0xE59D0010 and u32(upd, 0x171D0) == 0x0A000001
      and u32(upd, 0x171D4) == 0xE59F309C and u32(upd, 0x171D8) == 0xE12FFF33,
      "fd at [sp+0x10] is closed after the engine if still nonzero (truncated path)")

# ------------------------------------------------------------- call sites
check("S1.parser_call", u32(upd, 0x17234) == 0xE28D0010 and u32(upd, 0x17238) == 0xEBFFFD46
      and dec_branch(u32(upd, 0x17238), 0x40017238)[2] == 0x40016758,
      "add r0,sp,#0x10; BL 0x40016758")
check("S2.engine_call", u32(upd, 0x17194) == 0xE1A00005 and u32(upd, 0x17198) == 0xE1A01007
      and u32(upd, 0x1719C) == 0xE59F30FC and u32(upd, 0x171A0) == 0xE12FFF33
      and u32_orig(UPD_ORIG_BASE + 0x172A0) == 0x4001831C,
      "engine(buffer, parser) at 0x17194..0x171A0; literal [0x172A0]=0x4001831C")
check("S3.parser_zero_frees", u32(upd, 0x17240) == 0x1AFFFF99 and u32(upd, 0x17244) == 0xEAFFFF8F
      and dec_branch(u32(upd, 0x17244), 0x40017244)[2] == 0x40017088,
      "parser!=0 -> 0x170AC; parser==0 -> 0x17088 (free buffer, close, return -1)")
check("S4.free_and_destroy", u32(upd, 0x171BC) == 0xE1A00005 and u32(upd, 0x171C0) == 0xE59F30A4
      and u32(upd, 0x171C4) == 0xE12FFF33 and u32(upd, 0x171DC) == 0xE1A00007
      and dec_branch(u32(upd, 0x171E0), 0x400171E0)[2] == 0x40016718,
      "free(buffer) call at 0x171C4; destroy parser at 0x171E0")
check("S5.literal_engine", u32_orig(UPD_ORIG_BASE + 0x17250) == 0x4007AC04
      and u32_orig(UPD_ORIG_BASE + 0x17274) == 0x4004073C
      and u32_orig(UPD_ORIG_BASE + 0x17278) == 0x400406FC,
      "printf/read/close literals")

# ---------------------------------------------------------- parser magic
strs = lambda a: upd[a:upd.index(b"\x00", a)].decode("latin1")
check("P1.magics", strs(0x944FC) == "SUNP BURN FILE" and strs(0x9450B) == "ICAT BURN FILE"
      and strs(0x9451A) == "SUNP BURN HDR 1" and strs(0x9452A) == "SUNP BURN HDR 2"
      and strs(0x9458B) == "ICAT BURN HDR 3",
      "SUNP/ICAT BURN FILE + HDR1/2/3 strings")
check("P2.lits", u32_orig(UPD_ORIG_BASE + 0x16BFC) == 0x400944FC
      and u32_orig(UPD_ORIG_BASE + 0x16C00) == 0x40088324
      and u32_orig(UPD_ORIG_BASE + 0x16C08) == 0x4009451A
      and u32_orig(UPD_ORIG_BASE + 0x16C30) == 0x4009458B,
      "parser magic literals at 0x16BFC/0x16C08/0x16C30; strcmp-shaped 0x40088324")
check("P3.header_copy", u32(upd, 0x167A4) == 0xE2840F9A and u32(upd, 0x167A8) == 0xE12FFF35
      and u32(upd, 0x167B0) == 0xE3A02C02,
      "memcpy(object+0x268, descriptor, 0x18), then memcpy(object, buffer, 0x200)")

# ------------------------------------------ engine checksum and write guards
check("E1.checksum_helper", u32_orig(UPD_ORIG_BASE + 0x19310) == 0x4006B130
      and u32(upd, 0x6B150) == 0xE49C5004 and u32(upd, 0x6B154) == 0xE0800005,
      "literal 0x4006B130; body ldr r5,[ip],#4; add r0,r0,r5 (additive word sum)")
check("E2.checksum_backedge", u32(upd, 0x183F8) == 0xE3570000 and u32(upd, 0x183FC) == 0x1AFFFFD0
      and dec_branch(u32(upd, 0x183FC), 0x400183FC)[2] == 0x40018344,
      "0x183F8 is cmp r7,#0; the backedge bne 0x18344 is at 0x183FC (report text says 0x183F8)")
check("E3.checksum_valid", u32(upd, 0x18400) == 0xE3580000 and u32(upd, 0x18404) == 0x0A000768
      and dec_branch(u32(upd, 0x18404), 0x40018404)[2] == 0x4001A1AC,
      "cmp r8,#0; beq 0x1A1AC (sum==0 path leads to the update stage at 0x18420/0x18428)")
check("E4.fw1_guard", u32(upd, 0x18AE0) == 0xE594501C and u32(upd, 0x18AE8) == 0xE3550000
      and u32(upd, 0x18AF4) == 0x0A00000C and dec_branch(u32(upd, 0x18AF4), 0x40018AF4)[2] == 0x40018B2C
      and strs(0x94982).startswith("[CardUpdate]keep original Firmware1"),
      "Firmware1 update only if parser+0x1C != 0; else 'keep original Firmware1'")
check("E5.fw2_guard", u32(upd, 0x18B38) == 0xE5945234 and u32(upd, 0x18B40) == 0xE3550001
      and u32(upd, 0x18B44) == 0x1A00000C and dec_branch(u32(upd, 0x18B44), 0x40018B44)[2] == 0x40018B7C
      and strs(0x949C7).startswith("[CardUpdate]keep original Firmware2"),
      "Firmware2 update only if parser+0x234 == 1; else 'keep original Firmware2'")
check("E6.disk_optional", u32(upd, 0x1976C) == 0xE5943020 and u32(upd, 0x19774) == 0x0A000104
      and dec_branch(u32(upd, 0x19774), 0x40019774)[2] == 0x40019B8C,
      "disk-image stage skipped when parser+0x20 == 0")
check("E7.res_count", u32(upd, 0x19740) == 0xE594325C and u32(upd, 0x1974C) == 0x3AFFFD14,
      "resource-file loop bounded by parser+0x25C (count from container)")
check("E8.worker_calls", u32(upd, 0x18B10) == 0xEBFFFAED and u32(upd, 0x18B60) == 0xEBFFFAD9
      and dec_branch(u32(upd, 0x18B10), 0x40018B10)[2] == 0x400176CC
      and dec_branch(u32(upd, 0x18B60), 0x40018B60)[2] == 0x400176CC,
      "Firmware1/2 workers BL 0x400176CC")
check("E9.write_source", u32(upd, 0x18328) == 0xE58D0048 and u32(upd, 0x1839C) == 0xE59DC048
      and u32(upd, 0x183A8) == 0xE08CB00B and u32(upd, 0x18DB4) == 0xE1A0000B,
      "engine saves arg0 (buffer) at [sp+0x48]; fp=buffer+(offset); r0=fp passed to sector call")
check("E10.sector_call", u32_orig(UPD_ORIG_BASE + 0x193E0) == 0x400433BC
      and u32(upd, 0x18DB8) == 0xE59FC620 and u32(upd, 0x18DC0) == 0xE12FFF3C
      and u32(upd, 0x18DC8) == 0xE1A0148C and u32(upd, 0x18DCC) == 0xE1500001
      and u32(upd, 0x18DD4) == 0xE59F0608 and u32(upd, 0x18DE4) == 0xE3A0A012,
      "blx 0x400433BC(handle,src,sectors,offset); cmp r0,sectors<<9; mismatch -> 'write image err', code 0x12")
check("E11.sector_is_wrapper", u32(upd, 0x43480) == 0xE1A00004
      and u32(upd, 0x43484) == 0xEBFFFE2F and u32(upd, 0x43490) == 0xEBFFFE52
      and u32(upd, 0x4349C) == 0xEBFFFE73 and u32(upd, 0x434A0) == 0xE59F31FC
      and u32(upd, 0x434D8) == 0xE12FFF3C,
      "0x433BC calls 0x42D48/0x42DE0/0x42E70 then blx ip=[sp+0x14]; actual target unresolved")
check("E12.fs_wrapper_pair", u32_orig(UPD_ORIG_BASE + 0x19434) == 0x40040798
      and u32(upd, 0x407A0) == 0xEB002B3D and u32(upd, 0x407D0) == 0xE1500005
      and u32_orig(UPD_ORIG_BASE + 0x19440) == 0x4004073C and u32(upd, 0x40740) == 0xEB002B13,
      "0x40798/0x4073C are structurally paired stat-wrapped I/O helpers (0x4B49C/0x4B394); direction contextual")
check("E13.engine_ldr_pc", u32(upd, 0x18494) == 0x979FF105 and u32(upd, 0x18464) == 0xE5945214
      and u32(upd, 0x18490) == 0xE3550006,
      "engine contains ldrls pc,[pc,r5,lsl#2] at 0x18494; index r5=[parser+0x214], guarded by cmp r5,#6")
table = [u32(upd, 0x1849C + 4 * i) for i in range(7)]
ok_table = all(0x400184B8 <= t <= 0x4001851C for t in table)
check("E14.switch_targets", ok_table and u32(upd, 0x18498) == 0xEA000719,
      "switch table: " + ", ".join(f"0x{t:08X}" for t in table)
      + "; default at 0x18498 = b 0x1A104 (tail branch)")
check("E15.engine_objcall", u32(upd, 0x1846C) == 0xE59F3EB8 and u32(upd, 0x18474) == 0xE5830000
      and u32(upd, 0x1847C) == 0xE590605C and u32(upd, 0x18488) == 0xE12FFF36,
      "engine stores 0x1A874(1) result in global 0x400A39B4 and calls [obj+0x5C] (unresolved method)")

# ----------------------------------------- indirect-call audit in 0x16F3C
# Linear last-definition tracker (bounded; ignores branch flow).  It is an aid,
# not a proof of all paths: each indirect call's register origin is printed.
REGS = ["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "sb", "sl", "fp", "ip", "sp", "lr", "pc"]


def track_indirect(lo, hi):
    state = {}
    out = []

    def label(reg):
        return state.get(reg, "UNRESOLVED")

    for f in range(lo, hi, 4):
        w = u32(upd, f)
        b = dec_branch(w, BASE + f)
        if b:
            continue
        s = dec_sdt_imm(w)
        if s:
            rd, rn, imm = s["rd"], s["rn"], s["imm12"]
            if s["load"] and rn == 15:
                lf = (BASE + f + 8 + imm) - BASE
                state[rd] = f"lit 0x{u32(upd, lf):08X}@f=0x{lf:X}" if 0 <= lf <= len(upd) - 4 else "OOB"
            elif s["load"]:
                state[rd] = f"field[{REGS[rn]}+0x{imm:X}]"
            else:
                state[rd] = "written"
            continue
        mv = dec_mov_imm(w)
        if mv:
            state[mv[0]] = f"imm 0x{mv[1]:X}"
            continue
        if (w & 0x0FE00000) == 0x01A00000 and (w & 0x00000F00) == 0 and (w & 0xF) != 15:
            state[(w >> 12) & 0xF] = label(w & 0xF)  # inherit source label
            continue
        r = dec_blx_reg(w)
        if r is not None and r != 14:
            out.append((f, "blx", REGS[r], label(r)))
        r = dec_bx_reg(w)
        if r is not None and r != 14:
            out.append((f, "bx", REGS[r], label(r)))
    return out


ind = track_indirect(0x16F3C, 0x17250)
KNOWN_CALLS = {0x4007AC04, 0x40088230, 0x4004061C, 0x4004151C, 0x4007F6DC,
               0x4004073C, 0x400406FC, 0x4007F830, 0x4001A20C, 0x400415E8,
               0x4004169C, 0x4001A21C, 0x400881B4, 0x4004241C, 0x4001831C}
bad_ind = []
for f, m, reg, lab in ind:
    if lab.startswith("lit 0x"):
        tgt = int(lab.split("@")[0].split()[1], 16)
        if tgt not in KNOWN_CALLS:
            bad_ind.append(f"0x{f:X}:{m} {reg} -> 0x{tgt:08X} not in known call set")
    else:
        bad_ind.append(f"0x{f:X}:{m} {reg} origin {lab}")
check("N1.indirect_map", not bad_ind,
      "; ".join(f"0x{f:X} {m} {r} <- {lab}" for f, m, r, lab in ind) +
      ("" if not bad_ind else "  || BAD: " + "; ".join(bad_ind)))
check("N2.no_ldr_pc_16f3c",
      [f for f in range(0x16F3C, 0x17250, 4) if ldr_rd(u32(upd, f)) == 15] == [],
      "no ldr pc (any base register, immediate or register offset) within 0x16F3C")
pops = [f for f in range(0x16F3C, 0x17250, 4)
        if u32(upd, f) & 0x0FFF0000 == 0x08BD0000 and (u32(upd, f) & 0x8000)]
check("N3.only_epilogue_pop_pc", pops == [0x1724C],
      f"ldm/pop with pc: {[hex(x) for x in pops]}")

# ------------------------------- bounded absence scans in parser and engine
def pc_transfers(lo, hi):
    out = []
    for f in range(lo, hi, 4):
        w = u32(upd, f)
        if ldr_rd(w) == 15:
            out.append((f, "ldr*", "pc"))
        if w & 0x0FFF0000 == 0x08BD0000 and (w & 0x8000):
            out.append((f, "ldm/pop", "pc"))
        r = dec_blx_reg(w)
        if r is not None and r != 14:
            out.append((f, "blx", f"r{r}"))
        r = dec_bx_reg(w)
        if r is not None and r != 14:
            out.append((f, "bx", f"r{r}"))
    return out


eng = pc_transfers(0x1831C, 0x1A20C)
check("N4.engine_pc_transfers", any(f == 0x18494 for f, _, _ in eng),
      "engine pc/indirect transfers: " + "; ".join(f"0x{f:X} {m} {r}" for f, m, r in eng))
par = pc_transfers(0x16758, 0x16BF0)
# pc_transfers emits kind "ldr*" for any LDR whose destination is pc.
par_ldr_pc = [x for x in par if x[1] == "ldr*"]
par_other_pc = [x for x in par if x[1] == "ldm/pop" and x[0] != 0x16BEC]
check("N5.parser_ldr_pc", par_ldr_pc == [],
      "parser has no ldr pc; indirect calls: "
      + "; ".join(f"0x{f:X} {m} {r}" for f, m, r in par if m == "blx"))
check("N5b.parser_only_epilogue_pop_pc", par_other_pc == [],
      f"ldm/pop-pc outside 0x16BEC: {par_other_pc}")
# Independent Capstone operand check, with a known positive and negative control.
try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
    from capstone.arm import ARM_OP_REG
    _md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    _md.detail = True

    def cs_ldr_pc(lo, hi):
        out = []
        for ins in _md.disasm(upd[lo:hi], BASE + lo):
            if ins.mnemonic.startswith("ldr") and ins.operands:
                op0 = ins.operands[0]
                if op0.type == ARM_OP_REG and ins.reg_name(op0.reg) == "pc":
                    out.append((ins.address - BASE, ins.mnemonic, ins.op_str))
        return out

    cs_par = cs_ldr_pc(0x16758, 0x16BF0)
    cs_pos = cs_ldr_pc(0x18494, 0x18498)
    cs_neg = cs_ldr_pc(0x16FA0, 0x16FA4)
    check("N5c.capstone_parser_ldr_pc", cs_par == [],
          "Capstone linear operand check over parser: hits=" + repr(cs_par))
    check("N5d.capstone_controls", bool(cs_pos) and cs_neg == [],
          "positive 0x18494=" + repr(cs_pos) + "; negative 0x16FA0=" + repr(cs_neg))
except ImportError:
    check("N5c.capstone_parser_ldr_pc", False, "Capstone unavailable")
    check("N5d.capstone_controls", False, "Capstone unavailable")

# ------------------------------------------------------------- strings
check("T1.update_strings", all([
    strs(0x94963).startswith("[CardUpdate]update Firmware1"),
    strs(0x949A8).startswith("[CardUpdate]update Firmware2"),
    strs(0x949ED).startswith("[CardUpdate]update res files"),
    strs(0x94AB4).startswith("[CardUpdate]write image err"),
    strs(0x94B16).startswith("[CardUpdate]write %c completed"),
    strs(0x94B37).startswith("[CardUpdate]verify disk image"),
    strs(0x9487F).startswith("[CardUpdate]create backup dir failed"),
    strs(0x93E58).startswith("FLASH_NAND") and strs(0x93E6B).startswith("FLASH_eMMC")
    and strs(0x93E7E).startswith("FLASH_eSD") and strs(0x93E90).startswith("FLASH_SPI")]),
    "update/write/backup/storage strings present at claimed addresses")

# ---------------------------------------------------------------- summary
nfail = sum(1 for _, ok, _ in checks if not ok)
print(f"\n{len(checks)-nfail}/{len(checks)} checks passed; {nfail} failed")
sys.exit(0 if nfail == 0 else 1)
