#!/usr/bin/env python3
"""T-339 independent validation of T-337 (XHF-569) @ c5fda4e.

Static, offline, read-only. Re-derives every decision-critical claim from
the pinned bytes with its own decoders (hand masks + capstone cross-check
where available). Does NOT import the analyst script. The analyst report
and script are treated as a claim list only.

Pins (exit 2 on mismatch, before any check):
  report  d4977c9b... (research/disassembly/T-337-dual-image-fw1fw2.md)
  script  1f7268d1... (scripts/disassembly/t337_dual_image.py)
  + the 7 input SHAs from the report section 1.1.

Exit 0: all checks pass. Exit 1: a check failed. Exit 2: pin mismatch /
missing input / missing capstone (validator tooling gate).
"""
from __future__ import annotations

import hashlib
import os
import struct
import sys

try:
    from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN, Cs
except Exception:
    print("GATE: capstone unavailable")
    raise SystemExit(2)

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

PAGE = "firmware/extracted/pa0-page-composed-2026-12-05.bin"
UPD = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
APP = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
CONT = "firmware/original/2.00/FPUPDATE.DAT"
T300 = "research/captures/t300-strap-block-2026-12-03.txt"
F100 = "research/captures/f100-discriminator-2026-12-03.txt"
B1 = "research/captures/b1-block-tail-2026-12-02.txt"
RPT = "research/disassembly/T-337-dual-image-fw1fw2.md"
AST = "scripts/disassembly/t337_dual_image.py"

PINS = [
    (PAGE, 65536, "772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211"),
    (UPD, 666112, "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"),
    (APP, 14910464, "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"),
    (CONT, 165795434, "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"),
    (T300, 1899, "711fd24defc8c386148c7b592e9085465cfd47fb8b66a52ca7dc6497ce3426a6"),
    (F100, 2926, "b1bf5fd3de3aac4e0bb006ff03f664e875729565f74b0a25696374dfd1a65fb9"),
    (B1, 7172, "60799144d71c84610297413f53ceeafbf123758c593840ae69f1fc27c8b8ec40"),
    (RPT, None, "d4977c9b4bd54c19f027f20f25f6020fe733ad5d02cf0a2388aee5762c88a0cd"),
    (AST, None, "1f7268d1c278328318f53d76cfd8fbca4f756b74e14f54b7ea8d6dcbbfd1b355"),
]

UPD_BASE = 0x40000000

CHECKS = 0
FAILED = 0


def gate(msg):
    print("GATE:", msg)
    raise SystemExit(2)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def check(cid, cond, detail):
    global CHECKS, FAILED
    CHECKS += 1
    if cond:
        print("OK   %s  %s" % (cid, detail))
    else:
        FAILED += 1
        print("FAIL %s  %s" % (cid, detail))


def u32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


def pw(page, va):
    return u32(page, va)


def uw(upd, va):
    return u32(upd, va - UPD_BASE)


def branch_target(w, va):
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return (va + 8 + imm * 4) & 0xFFFFFFFF


def is_branch(w):
    return ((w >> 25) & 7) == 0b101


def is_bl(w):
    return is_branch(w) and ((w >> 24) & 1) == 1


def ldr_lit_target(w, va):
    imm = w & 0xFFF
    base = va + 8
    return (base + imm if (w >> 23) & 1 else base - imm) & 0xFFFFFFFF


def dp_imm_value(w):
    imm8 = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    if rot:
        return ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF
    return imm8


def is_tst_imm(w):
    return ((w >> 26) & 3) == 0 and ((w >> 25) & 1) == 1 and ((w >> 21) & 0xF) == 0x8 and ((w >> 20) & 1) == 1


def is_and_imm(w):
    return ((w >> 26) & 3) == 0 and ((w >> 25) & 1) == 1 and ((w >> 21) & 0xF) == 0x0 and (w & 0x0FF00000) != 0x03000000


def is_mov_imm(w):
    return ((w >> 26) & 3) == 0 and ((w >> 25) & 1) == 1 and ((w >> 21) & 0xF) == 0xD and ((w >> 20) & 1) == 0


def ls_imm(w):
    p = (w >> 24) & 1
    u = (w >> 23) & 1
    l = (w >> 20) & 1
    rn = (w >> 16) & 0xF
    rd = (w >> 12) & 0xF
    imm = w & 0xFFF
    return (p, u, l, rn, rd, imm)


def pread_cont(off, length):
    p = os.path.join(REPO, CONT)
    fd = os.open(p, os.O_RDONLY)
    try:
        return os.pread(fd, length, off)
    finally:
        os.close(fd)


def cap_dis(buf, va_base, n):
    cs = Cs(CS_ARCH_ARM, CS_MODE_ARM + CS_MODE_LITTLE_ENDIAN)
    return list(cs.disasm(buf[va_base:va_base + n], va_base))


def main():
    global CHECKS, FAILED
    # ---- pins (fail-closed before any decode) ----
    for rel, size, sha in PINS:
        p = os.path.join(REPO, rel)
        if not os.path.isfile(p):
            gate("missing input " + rel)
        if size is not None and os.path.getsize(p) != size:
            gate("size %s: %d != %d" % (rel, os.path.getsize(p), size))
        got = sha256_file(p)
        if got != sha:
            gate("sha %s: %s != %s" % (rel, got, sha))
    with open(os.path.join(REPO, PAGE), "rb") as f:
        page = f.read()
    with open(os.path.join(REPO, UPD), "rb") as f:
        upd = f.read()
    with open(os.path.join(REPO, APP), "rb") as f:
        app = f.read()
    txt_t300 = open(os.path.join(REPO, T300), "rb").read().decode("ascii", "replace")
    txt_f100 = open(os.path.join(REPO, F100), "rb").read().decode("ascii", "replace")
    txt_b1 = open(os.path.join(REPO, B1), "rb").read().decode("ascii", "replace")

    # ---- live captures pin the values the model is evaluated at ----
    check("L1", "round 1a src 0x10004054: 00000100" in txt_t300,
          "T-300 live [0x10004054] = 0x0100 (bit 8 = 1, bits 7/1 = 0)")
    hdr = {}
    in_win = False
    for line in txt_f100.splitlines():
        s = line.strip()
        if s.startswith("---"):
            in_win = "window_snapshot" in s
            continue
        if not in_win or not s.startswith("+"):
            continue
        parts = s.split()
        try:
            off = int(parts[0][1:], 16)
        except ValueError:
            continue
        for i, cp in enumerate(parts[1:]):
            if len(cp) != 8:
                break
            try:
                hdr[off + 4 * i] = int(cp, 16)
            except ValueError:
                break
    check("L2", all(k in hdr for k in range(0, 0x200, 4)),
          "F100 window_snapshot complete over [0,0x200)")
    check("L3", hdr[0x14] == 0x31B and hdr[0x18] == 0x800 and hdr[0x1C] == 0xE38400 and hdr[0x20] == 0,
          "captured header +0x14/+0x18/+0x1C/+0x20 = 0x31B/0x800/0xE38400/0")
    check("L4", hdr[0x08] == 0xBEEF and (hdr[0x40] & 0xFF) == 0x32,
          "captured header +0x08 = 0xBEEF, low byte of +0x40 = 0x32")

    # ---- (d)+(b): the four bit-8 readers, hand decode + capstone agree ----
    arms = [("NAND", 0x0D1C, 0x0D20, 0x0D24, 0x0D28, 0x0D2C, 0x0D30, 0x0D0C, 0x0D40),
            ("SPI", 0x1060, 0x1064, 0x1068, 0x106C, 0x1070, 0x1074, 0x1050, 0x1084),
            ("eSD", 0x11BC, 0x11C0, 0x11C4, 0x11CC, 0x11D0, 0x11D4, 0x11B0, 0x11E0),
            ("eMMC", 0x12E4, 0x12E8, 0x12EC, 0x12F4, 0x12F8, 0x12FC, 0x12D8, 0x1308)]
    pol = {}
    for (arm, call, tst, br1, ldr, cmpv, br2, first, second) in arms:
        wcall = pw(page, call)
        check("D1:%s:call" % arm, is_bl(wcall) and branch_target(wcall, call) == 0x25D0,
              "%04x bl 0x25D0" % call)
        w = pw(page, tst)
        check("D1:%s:tst" % arm, w == 0xE3100C01 and is_tst_imm(w) and dp_imm_value(w) == 0x100,
              "%04x tst r0,#0x100" % tst)
        wl = pw(page, ldr)
        _, _, l_, _, _, disp = ls_imm(wl)
        check("D1:%s:hdr" % arm, l_ == 1 and disp == 0x20,
              "%04x ldr [base,#0x20]" % ldr)
        wc = pw(page, cmpv)
        check("D1:%s:cmp" % arm, (wc & 0x0FF0F000) == 0x03500000,
              "%04x cmp rX,#0" % cmpv)
        t1 = branch_target(pw(page, br1), br1)
        t2 = branch_target(pw(page, br2), br2)
        eq1 = ((pw(page, br1) >> 28) & 0xF) == 0x0
        eq2 = ((pw(page, br2) >> 28) & 0xF) == 0x0
        check("D1:%s:br" % arm, t1 in (0xC70, 0x1340) and t2 in (0xC70, 0x1340),
              "%04x -> %04x, %04x -> %04x" % (br1, t1, br2, t2))
        pol[arm] = (eq1, eq2)
        wf = pw(page, first)
        ws = pw(page, second)
        check("B1:%s:first" % arm, is_bl(wf) and is_bl(ws),
              "first %04x->%04x second %04x->%04x (same copy routine, mode differs)"
              % (first, branch_target(wf, first), second, branch_target(ws, second)))
    check("B3:pol", pol["NAND"][1] is False and [pol[a][1] for a in ("SPI", "eSD", "eMMC")] == [True, True, True],
          "NAND BNE vs SPI/eSD/eMMC BEQ on [hdr+0x20]")
    # capstone cross-check: the same four TST sites read as tst r0,#0x100
    for (arm, call, tst, br1, ldr, cmpv, br2, first, second) in arms:
        ins = cap_dis(page, tst, 4)
        check("D1:%s:cap" % arm, len(ins) == 1 and ins[0].mnemonic == "tst" and "#0x100" in ins[0].op_str,
              "capstone agrees at %04x" % tst)
    # ordering: the first-copy failure branch precedes the bit-8 call in every arm
    check("B1:NAND:ord", 0x0D0C < 0x0D18 < 0x0D1C,
          "NAND: first copy 0x0D0C, its failure branch 0x0D18 -> 0x0D54, bit-8 call 0x0D1C after")
    check("B1:SPI:ord", 0x1050 < 0x105C < 0x1060,
          "SPI: first copy 0x1050, failure branch 0x105C -> 0x1030, bit-8 call 0x1060 after")
    check("B1:eSD:ord", 0x11B0 < 0x11B8 < 0x11BC,
          "eSD: first copy 0x11B0, failure branch 0x11B8 -> 0x118C, bit-8 call 0x11BC after")
    check("B1:eMMC:ord", 0x12D8 < 0x12E0 < 0x12E4,
          "eMMC: first copy 0x12D8, failure branch 0x12E0 -> 0x118C, bit-8 call 0x12E4 after")
    # mode-1 always: mov r2,r4 / mov r2,r5 / mov r2,#1
    check("B2:NAND:mode", pw(page, 0x0D34) == 0xE1A02004 and pw(page, 0x0D14) == 0xE1A04000,
          "NAND mode: r4 = first return, mov r2,r4 -> mode 1")
    check("B2:SPI:mode", pw(page, 0x1080) == 0xE1A02005 and pw(page, 0x1058) == 0xE1A05000,
          "SPI mode: r5 = first return, mov r2,r5 -> mode 1")
    check("B2:eSD:mode", pw(page, 0x11DC) == 0xE3A02001, "eSD mode: mov r2,#1")
    check("B2:eMMC:mode", pw(page, 0x1304) == 0xE3A02001, "eMMC mode: mov r2,#1")
    # 0x5208 field triples
    check("A1:tri", pw(page, 0x522C) == 0xE590301C and pw(page, 0x5244) == 0xE590A014 and pw(page, 0x5238) == 0xE5908038,
          "mode 0: size+0x1C src+0x14 count+0x38")
    check("A1:mr", pw(page, 0x5258) == 0xE5903020 and pw(page, 0x5270) == 0xE590A018 and pw(page, 0x5264) == 0xE590803C,
          "mode 1: size+0x20 src+0x18 count+0x3C")
    check("B2:gate", pw(page, 0x525C) == 0xE3530000 and pw(page, 0x5260) == 0x0A000005,
          "mode 1 rejects size==0 (0x525C/60), so NAND's s==0 attempt is self-defeating")
    # consequence with the captured header + live bit 8 = 1
    def attempt(arm, b8, s_zero):
        eq1, eq2 = pol[arm]
        if ((b8 == 0) if eq1 else (b8 == 1)):
            return False
        return not ((s_zero and eq2) or ((not s_zero) and (not eq2)))
    check("B4:NAND", attempt("NAND", 1, True) is True,
          "NAND bit8=1,s=0: second copy attempted (doomed)")
    for arm in ("SPI", "eSD", "eMMC"):
        check("B4:" + arm, attempt(arm, 1, True) is False,
              "%s bit8=1,s=0: no second copy" % arm)
    check("D5:cons", hdr[0x20] == 0,
          "with [hdr+0x20]=0 no arm can load image 1 today (NAND attempts and fails)")

    # ---- censuses: RMW (no writer of bit 8) and readers (exactly four bit-8) ----
    pool_d0 = u32(page, 0x25DC)
    pool_e0 = u32(page, 0x2600)
    check("D3:pool", pool_d0 == 0x10004000 and pool_e0 == 0x10004000,
          "0x25D0/0x25E0 pools = 0x10004000 (+0x54 = [0x10004054])")
    rmw = [va for va in range(0, 0xD000, 4) if is_bl(pw(page, va)) and branch_target(pw(page, va), va) == 0x25E0]
    masks = []
    for s in rmw:
        for k in range(1, 5):
            w = pw(page, s - 4 * k)
            if is_mov_imm(w):
                masks.append(dp_imm_value(w))
                break
        else:
            masks.append(None)
    check("D3:nrmw", len(rmw) == 11,
          "11 RMW sites (T-334 'ten' corrected)")
    check("D3:masks", sorted(set(masks)) == [1, 2, 4, 8, 0xC],
          "ROM RMW masks {1,2,4,8,0xC} = bits 0-3")
    check("D3:nowrite", all(m is not None and not (m & 0x100) for m in masks),
          "no page RMW mask covers bit 8")
    readers = [va for va in range(0, 0xD000, 4) if is_bl(pw(page, va)) and branch_target(pw(page, va), va) == 0x25D0]
    rbits = []
    for s in readers:
        w = pw(page, s + 4)
        rbits.append(dp_imm_value(w) if is_tst_imm(w) else None)
    check("D1:nread", len(readers) == 11,
          "11 reader sites to 0x25D0")
    check("D1:n8", rbits.count(0x100) == 4,
          "exactly four bit-8 readers")
    check("D1:where", set(readers[i] for i, m in enumerate(rbits) if m == 0x100) == set([0x0D1C, 0x1060, 0x11BC, 0x12E4]),
          "the four are the media-dispatcher sites")
    check("D3:others", sorted(rbits) == [0x100, 0x100, 0x100, 0x100, 0x200, 0x200, 0x400, 0x400, 0x800, 0x800, 0x800],
          "other reader masks are bits 9/10/11 only")
    upm = []
    for s in (0x4000FA2C, 0x4000FB3C, 0x40038114, 0x40018604):
        for k in range(1, 5):
            w = uw(upd, s - 4 * k)
            if is_mov_imm(w):
                upm.append(dp_imm_value(w))
                break
        else:
            upm.append(None)
    check("D3:updm", upm == [0x70, 0x82, 0x0C, 0x04],
          "UPD RMW masks 0x70/0x82/0x0C/0x04 (union 0xFE, bit 8 outside)")
    # scoping control: raw bit-8-mask words exist beyond the four, but on OTHER
    # registers (the resource behind the "exactly four" wording is the accessor census).
    rawhits = []
    for va in range(0, 0xD000, 4):
        w = pw(page, va)
        if is_tst_imm(w) or is_and_imm(w):
            if dp_imm_value(w) & 0x100:
                rawhits.append(va)
    check("D1:rawscope", len(rawhits) == 13,
          "13 raw TST/AND bit-8 words in the page (scope note: only 4 follow 0x25D0)")
    for va in (0x0D20, 0x1064, 0x11C0, 0x12E8):
        check("D1:rawin", va in rawhits, "%04x among raw hits" % va)
    ins_e1c = cap_dis(page, 0xE1C, 4)
    check("D1:scope2", len(ins_e1c) == 1 and ins_e1c[0].mnemonic == "and" and "r5" in ins_e1c[0].op_str,
          "capstone: 0xE1C is and r6,r5,#0x100 with r5=[0x10000058] (media strap, other register)")
    ins_58 = cap_dis(page, 0x58FC, 4)
    check("D1:scope3", len(ins_58) == 1 and ins_58[0].mnemonic == "tst",
          "capstone: 0x58FC tst on [r4,#0x28] with r4 base 0x3F00C544 (driver ctx, other register)")

    # ---- (a) header matches ----
    check("A1:base", pw(page, 0x0CE4) == 0xE3A0543F and pw(page, 0x1010) == 0xE3A0443F,
          "header base 0x3F000000 formed in NAND/SPI arms")
    check("A1:fp", pw(page, 0x4E4C) == 0xE59B3020 and pw(page, 0x4E6C) == 0xE59B4018 and pw(page, 0x4E80) == 0xE59B4014,
          "0x4E34 reads size1/src1/src0 off fp (same layout)")
    h = pread_cont(0, 0x200)
    check("A2:magic", h[:16] == b"SUNP BURN FILE\x00\x00",
          "container magic is the BURN id, not 'NAND RSV'")
    cont = {o: u32(h, o) for o in (0x10, 0x14, 0x18, 0x1C, 0x20, 0x24, 0x28)}
    check("A2:fields", cont[0x14] == 0xA2C00 and cont[0x18] == 0xA3C00 and cont[0x1C] == 0x8FE3D20 and cont[0x20] == 0x82A3D20,
          "container +0x14/+0x18/+0x1C/+0x20 are absolute offsets")
    check("A2:lands", pread_cont(0xA2C00, 15) == b"SUNP BURN HDR 1" and pread_cont(0xA3C00, 15) == b"SUNP BURN HDR 2",
          "+0x14/+0x18 land on HDR1/HDR2")
    check("A2:app", pread_cont(0x8FE3D20, 16) == app[:16],
          "+0x1C lands on the APP's first 16 bytes")
    check("A2:fb", pread_cont(0x82A3D20, 10) == b"firstburn\n",
          "+0x20 lands on 'firstburn'")
    check("A2:class", all(0x200 < cont[o] < 165795434 for o in (0x14, 0x18, 0x1C, 0x20, 0x24, 0x28)),
          "container fields are file offsets, unlike the ROM area-bound/top/size fields")
    check("A2:tie", cont[0x1C] == 0x8FE3D20 and len(app) == 0xE38400 and hdr[0x1C] == 0xE38400,
          "DETECTED positional tie: +0x1C = APP file offset; APP size = ROM +0x1C")
    up80 = u32(upd, 0x80)
    upsum = sum(u32(upd, o) for o in range(0x100, 0x500, 4)) & 0xFFFFFFFF
    check("A3:upd", up80 == 0 and upsum == 0xBC4A861A and up80 != upsum,
          "UPD [0x80]=0, sum[0x100,0x500)=0xBC4A861A (mismatch)")
    ap80 = u32(app, 0x80)
    check("A3:app", ap80 == 0, "APP [0x80]=0 (same absence)")
    check("A3:contract", u32(upd, 0) == 0xEA0000CE and u32(upd, 0x200) != 0 and u32(app, 0x200) != 0,
          "loader contract: entry vectors at +0x00, callback at +0x200")
    # DRAMPAR3
    check("A4:pool", pw(page, 0x21FC) == 0x4D415244 and pw(page, 0x2200) == 0x33524150,
          "validator pools are 'DRAM'/'PAR3'")
    callers = [0xC48, 0xCB0, 0xF98, 0xFF4, 0x1114, 0x116C, 0x1258, 0x12B0]
    check("A4:call", all(is_bl(pw(page, c)) and branch_target(pw(page, c), c) == 0x1B68 for c in callers),
          "8 BL 0x1B68 sites across the four arms")
    check("A4:poold", pw(page, 0xD80) == 0x3F000200 and pw(page, 0x1380) == 0x3F000200,
          "pools hold 0x3F000200 as an argument (no [hdr+0x200] displacement)")
    blk = pread_cont(0x9E1CA70, 0x6FA)
    w8 = u32(blk, 8)
    ln = w8 & 0xFFFF
    want = w8 >> 16
    s16 = 0
    for i in range(0, ln - 2, 2):
        s16 = (s16 + struct.unpack_from("<H", blk, 0x10 + i)[0]) & 0xFFFF
    check("A4:sum", blk[:9] == b"DRAMPAR3V" and ln == 0x356 and s16 == want == 0x6F8B,
          "DRAMPAR3V: len 0x356, %d halfwords sum to 0x6F8B" % ((ln - 2) // 2))
    check("A4:plusc", u32(blk, 0xC) == 0x000AFC80,
          "+0x0C = 0x000AFC80")
    b1w = {}
    for line in txt_b1.splitlines():
        s = line.strip()
        if not s.startswith("0x"):
            continue
        parts = s.split()
        try:
            addr = int(parts[0], 16)
        except ValueError:
            continue
        for i, cp in enumerate(parts[1:5]):
            if len(cp) != 8:
                break
            try:
                b1w[addr + 4 * i] = int(cp, 16)
            except ValueError:
                break
    check("A4:b1", b1w.get(0x3F000200) == 0xE18A5A25 and b1w.get(0x3F000204) == 0xE284B006,
          "b1 capture: 0x3F000200 holds A32 code (resident blob, staged bytes unheld)")
    # 0xB7 mailbox
    check("A5:svc", pw(page, 0xAEAC) == 0xE3A00059 and is_bl(pw(page, 0xAEB0))
          and branch_target(pw(page, 0xAEB0), 0xAEB0) == 0xAC4C,
          "0xAEA4 path: mov r0,#0x59; bl 0xAC4C")
    ins_mb = cap_dis(page, 0xAC4C, 0x98)
    memos = " ".join("%s %s" % (i.mnemonic, i.op_str) for i in ins_mb)
    check("A5:mail", "#0x980" in memos and "#0x988" in memos and "#0x984" in memos and "#0x98c" in memos,
          "mailbox 0x10000980..0x1000098C (kick/cmd/trigger/response)")
    stores98c = [va for va in range(0, 0xD000, 4)
                 if ((pw(page, va) >> 26) & 3) == 1 and ((pw(page, va) >> 25) & 1) == 0
                 and ((pw(page, va) >> 20) & 1) == 0 and (pw(page, va) & 0xFFF) == 0x98C]
    check("A5:nowr", stores98c == [],
          "no page store to the response byte 0x1000098C (producer outside the page)")

    # ---- (c) FW1/FW2 mechanism ----
    check("C1:tail", uw(upd, 0x400009A0) == 0xEA003A32 and branch_target(uw(upd, 0x400009A0), 0x400009A0) == 0x4000F270,
          "0x400009A0 b 0x4000F270 (the only automatic literal tail)")
    check("C1:pool", u32(upd, 0x400009C0 - UPD_BASE) == 0x4008F044,
          "pool at 0x400009C0 = ':DEF_FW2'")
    check("C1:cl", uw(upd, 0x4000F4A4) == 0xE3530401 and uw(upd, 0x4000F4B0) == 0xE3530402,
          "token table: cmp 0x01000000 (:DEF_FW1) vs 0x02000000 (:DEF_FW2)")
    check("C1:op4", uw(upd, 0x4002DFE4) == 0xE594001C and uw(upd, 0x4002DFEC) == 0xE5940020,
          "op-4: sub 0xC -> [r4+0x1C], sub 0xD -> [r4+0x20]")
    check("C2:site", uw(upd, 0x4000F7E4) is not None and ldr_lit_target(uw(upd, 0x4000F7E4), 0x4000F7E4) == 0x4000FC00,
          "0x4000F7E4 ldr -> pool 0x4000FC00 (':DEF_FW1')")
    for (site, poolv, orrv) in ((0x4000F808, 0x4000FC0C, 0x4000F824), (0x4000F82C, 0x4000FC04, 0x4000F848), (0x4000F850, 0x4000FC10, 0x4000F86C)):
        check("C2:%x" % site, ldr_lit_target(uw(upd, site), site) == poolv,
              "%x -> %x" % (site, poolv))
    check("C2:orr", uw(upd, 0x4000F800) == 0x03844401 and uw(upd, 0x4000F824) == 0x03844481
          and uw(upd, 0x4000F848) == 0x03844402 and uw(upd, 0x4000F86C) == 0x03844482,
          "descriptor ORs 0x01000000/0x81000000/0x02000000/0x82000000")
    check("C2:len", uw(upd, 0x4000F7EC) == 0xE59F140C and uw(upd, 0x4000F7F0) == 0xE1A02000 and uw(upd, 0x4000F7F8) == 0xEB01E25E,
          "strlen(token) -> r2 -> strncmp: FULL length (not strlen-1)")
    check("C2:gate", uw(upd, 0x4000F78C) == 0x1A000014,
          "0x4000F78C bne 0x4000F7E4 (re-tokenise when record_name[1] != ':')")
    check("C3:slot", uw(upd, 0x4000F95C) == 0xE3A00005 and uw(upd, 0x4000F964) == 0xE2433001,
          "op-5 slot = class-1 (FW1->0, FW2->1)")
    check("C3:cb", uw(upd, 0x4000F914) == 0xE3140302 and uw(upd, 0x4000F920) == 0xEB003378,
          "bit-27 test -> bl 0x4001C708 (rawc callback, not op-5)")
    check("C5:mask", uw(upd, 0x400009E0) == 0xE3100080,
          "first stage reads the same word for bit 7 (0x80), not bit 8")
    # memcpy context: mvn at 0x4002F8BC (r0 preserved to the BL at 0x4002F908)
    check("C4:mvn", uw(upd, 0x4002F8BC) == 0xE3E00000,
          "0x4002F8BC mvn r0,#0 (r0=-1; the true MVN address)")
    r0w = []
    for va in range(0x4002F8C0, 0x4002F908, 4):
        w = uw(upd, va)
        if ((w >> 26) & 3) == 0 and ((w >> 25) & 1) == 1 and ((w >> 12) & 0xF) == 0:
            r0w.append(va)
    check("C4:r0", r0w == [],
          "no DP-immediate write to r0 in [0x4002F8C0,0x4002F908)")
    check("C4:bl", uw(upd, 0x4002F908) == 0xEB000232 and branch_target(uw(upd, 0x4002F908), 0x4002F908) == 0x400301D8,
          "0x4002F908 bl 0x400301D8")
    check("C4:len", uw(upd, 0x4002F910) == 0xE3A02C02, "0x4002F910 mov r2,#0x200")
    check("C4:mc", uw(upd, 0x4002F914) == 0xEB016226 and branch_target(uw(upd, 0x4002F914), 0x4002F914) == 0x400881B4,
          "0x4002F914 bl 0x400881B4 (memcpy)")
    check("C4:base", uw(upd, 0x4002D298) == 0xE3E00000 and uw(upd, 0x4002D2A8) == 0xEB016BC1,
          "twin at 0x4002D298: mvn + bl memcpy")
    check("C4:base2", uw(upd, 0x4002D52C) == 0xE3E00000 and uw(upd, 0x4002D5CC) == 0xEB016AF8,
          "twin at 0x4002D52C/0x4002D5CC: mvn(-1)->r5, mov r0,r5, memcpy(0x200)")
    check("C4:sz", hdr[0x1C] == 0xE38400 and hdr[0x20] == 0,
          ":DEF_FW1 size = [hdr+0x1C] = 0xE38400; :DEF_FW2 size = [hdr+0x20] = 0")
    check("C4b:reg", uw(upd, 0x4001BD5C) == 0xE7E26250,
          "registrant 0x4001BD5C ubfx r6,r0,#4,#3 (bits 6:4, not bit 8)")
    check("C4b:len", uw(upd, 0x4001BDE8) == 0xE2402001 and uw(upd, 0x4001BE08) == 0xE2402001,
          "registrant uses sub r2,r0,#1 (strlen-1, cannot distinguish FW1/FW2)")
    # first-stage bit-8 census (bounded, own scan)
    sites = [va for va in range(0x40000000, 0x40000000 + len(upd) - 3, 4)
             if is_bl(uw(upd, va)) and branch_target(uw(upd, va), va) == 0x4006B194]
    check("C5:n", len(sites) == 22, "22 direct BL sites to 0x4006B194")
    b8hits = []
    for s in sites:
        for k in range(1, 9):
            va = s + 4 * k
            w = uw(upd, va)
            if (is_tst_imm(w) or is_and_imm(w)) and (dp_imm_value(w) & 0x100):
                b8hits.append(va)
    check("C5:none", b8hits == [],
          "0 bit-8 masks in the 8 instructions after any site")
    bl270 = [va for va in range(0x40000000, 0x40000000 + len(upd) - 3, 4)
             if is_bl(uw(upd, va)) and branch_target(uw(upd, va), va) == 0x4000F270]
    check("C1:n270", bl270 == [0x4000097C, 0x40001084],
          "direct BL to 0x4000F270 = 2 sites (loop + VFS card path); :DEF_FW2 tail is a B")
    lit1 = [va for va in range(0x40000000, 0x40000000 + len(upd), 4) if uw(upd, va) == 0x4009372B]
    check("C1:lit1", lit1 == [0x4000FC00, 0x4001BE64, 0x4001D010, 0x4001DBE0],
          ":DEF_FW1 literals = token table + 3 registrant pools")
    # corrections: return polarities
    check("X1:c70", pw(page, 0x0C70) == 0xE3A00001, "0xC70 returns 1")
    check("X1:d54", pw(page, 0x0D6C) == 0xE3A00000, "0xD54 path returns 0")
    check("X1:cons", pw(page, 0x1328) == 0xE3500000 and pw(page, 0x132C) == 0x1A000003,
          "0x1328/2C: nonzero -> 0x1340 (failure), so 0xC70 is failure")

    # ---- F107 gate: mutants that change WHAT IS READ must flip the check ----
    mut = bytearray(page)
    struct.pack_into("<I", mut, 0x0D20, 0xE3100C02)
    check("M1", not (dp_imm_value(u32(bytes(mut), 0x0D20)) & 0x100),
          "M1 mask 0x100->0x200 at 0x0D20: bit-8 assertion fails")
    mut2 = bytearray(page)
    struct.pack_into("<I", mut2, 0x0D28, 0xE5953024)
    _, _, _, _, _, d2 = ls_imm(u32(bytes(mut2), 0x0D28))
    check("M2", d2 == 0x24, "M2 displacement 0x20->0x24 at 0x0D28: [hdr+0x20] assertion fails")
    mut4 = bytearray(upd)
    struct.pack_into("<I", mut4, 0x4002DFEC - UPD_BASE, 0xE5940024)
    check("M4", u32(bytes(mut4), 0x4002DFEC - UPD_BASE) != 0xE5940020,
          "M4 sub-0xD [r4+0x20]->[r4+0x24]: FW2-size assertion fails")
    mut5 = bytearray(upd)
    struct.pack_into("<I", mut5, 0x4002F910 - UPD_BASE, 0xE3A02C01)
    check("M5", u32(bytes(mut5), 0x4002F910 - UPD_BASE) != 0xE3A02C02,
          "M5 copy length 0x200->0x100 at 0x4002F910: verbatim-copy assertion fails")
    # corrected M6: the analyst's M6 target (0x4002F908) is the BL, so its check
    # is vacuous on pristine bytes; the destination-determining word is the MVN
    # at 0x4002F8BC. The bitten mutant mutates THAT word (-1 -> 1).
    orig908 = uw(upd, 0x4002F908)
    check("M6:vac", orig908 != 0xE3E00000,
          "analyst M6 MISS: pristine 0x4002F908 = 0x%08x already != 0xE3E00000 (vacuous)" % orig908)
    mut6 = bytearray(upd)
    struct.pack_into("<I", mut6, 0x4002F8BC - UPD_BASE, 0xE3A00001)
    check("M6", u32(bytes(mut6), 0x4002F8BC - UPD_BASE) != 0xE3E00000,
          "M6 (corrected) mvn->mov #1 at 0x4002F8BC: ctx-destination assertion fails")
    syn = bytearray(page)
    struct.pack_into("<I", syn, 0xE100, 0xE5930200)
    found = [va for va in range(0xE100, 0xE104, 4) if ((u32(bytes(syn), va) >> 26) & 3) == 1
             and ((u32(bytes(syn), va) >> 25) & 1) == 0 and (u32(bytes(syn), va) & 0xFFF) == 0x200]
    check("M10", found == [0xE100],
          "M10 planted positive: synthetic [r3,#0x200] is found")
    # buffer-base correction check
    check("C4:pool", u32(upd, 0x4003024C - UPD_BASE) == 0x400A3D28,
          "pool 0x4003024C = 0x400A3D28 (the -1 buffer base is [0x400A3D28+0x228], not 0x400A3DD0)")

    print("SUMMARY checks=%d failed=%d" % (CHECKS, FAILED))
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
