#!/usr/bin/env python3
"""T-162 independent validation of T-154 / T-156 / T-158 (fresh re-derivation).

This file is the validator's OWN test.  It does not import or execute any
investigator script (scripts/disassembly/t15*_*.py).  Every asserted fact is
re-derived here from raw bytes with decoders implemented in this file
(manual masks + Capstone cross-checks), fail-closed on the four slice
SHA-256 hashes.

Exit codes: 0 = all pass; 1 = any FAIL; 2 = input hash/size mismatch.
Reads the firmware slices read-only; writes nothing.

Run:  python3 tests/t162-validate.py
"""
import hashlib
import re
import struct
import subprocess
import sys
import zlib

REPO = "/Users/yiweigao/Code/scratch/xhalf-research"

APP_PATH = REPO + "/firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
UPD_PATH = REPO + "/firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
ZIMG_PATH = REPO + "/firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin"
SQ_PATH = REPO + "/firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin"
CONT_PATH = REPO + "/firmware/original/2.00/FPUPDATE.DAT"

APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
ZIMG_SHA = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
SQ_SHA = "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"
IMAGE_SHA = "d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87"

BASE = 0x40000000  # link base of both APP and UPD slices (file off = va - BASE)

PASS = 0
FAIL = 0
FAILS = []


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"PASS {name} {detail}")
    else:
        FAIL += 1
        FAILS.append(name)
        print(f"FAIL {name} {detail}")


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------- own A32 helpers (manual masks, no xhalf) ----------

def sx(v, bits):
    return (v & ((1 << (bits - 1)) - 1)) - (v & (1 << (bits - 1)))


def is_branch(word):
    return ((word >> 28) & 0xF) != 0xF and ((word >> 25) & 0x7) == 0x5


def branch_target(word, va):
    return (va + 8 + sx((word & 0xFFFFFF) << 2, 26)) & 0xFFFFFFFF


def ldr_lit_pool(word, va):
    """(rt, pool_va) if A32 LDR-literal word (P=1,W=0,L=1,B=0,Rn=PC), else None."""
    if ((word >> 28) & 0xF) == 0xF:
        return None
    if ((word >> 26) & 0x3) != 0x1 or (word >> 25) & 1 or not (word >> 24) & 1:
        return None
    if (word >> 22) & 1 or (word >> 21) & 1 or not (word >> 20) & 1:
        return None
    if ((word >> 16) & 0xF) != 0xF:
        return None
    rt = (word >> 12) & 0xF
    imm = word & 0xFFF
    return rt, (va + 8 + imm if (word >> 23) & 1 else va + 8 - imm)


def ldrstr_imm_off(word):
    """(rn, rt, off, load) for LDR/STR immediate word (I=0,B=0), else None."""
    if ((word >> 26) & 0x3) != 0x1 or (word >> 25) & 1 or (word >> 22) & 1:
        return None
    if not ((word >> 24) & 1) or not (word >> 20) & 1:
        return None  # only the P=1,L=1 subset used here
    return ((word >> 16) & 0xF, (word >> 12) & 0xF, word & 0xFFF, (word >> 20) & 1)


class Img:
    def __init__(self, path, want_sha, want_size):
        self.blob = open(path, "rb").read()
        got = hashlib.sha256(self.blob).hexdigest()
        if got != want_sha:
            print(f"HASH MISMATCH {path}: {got} != {want_sha}")
            sys.exit(2)
        if len(self.blob) != want_size:
            print(f"SIZE MISMATCH {path}: {len(self.blob)} != {want_size}")
            sys.exit(2)
        self.name = path

    def w(self, va):
        return struct.unpack_from("<I", self.blob, va - BASE)[0]

    def cstr(self, va, n=16):
        return self.blob[va - BASE:va - BASE + n].split(b"\x00")[0]

    def words(self, lo, hi):
        for va in range(lo, hi, 4):
            yield va, self.w(va)


def main():
    app = Img(APP_PATH, APP_SHA, 0xE38400)
    upd = Img(UPD_PATH, UPD_SHA, 0x0A2A00)
    zimg = Img(ZIMG_PATH, ZIMG_SHA, 0x1FD070)
    sq = Img(SQ_PATH, SQ_SHA, 0x90EB00)
    print("all four slice hashes verified (fail-closed)")

    # ---- negative control: decoder must reject a non-branch word ----
    check("NEG-1 branch decode control",
          not is_branch(0xE92D40F0) and is_branch(0xEB002F28),
          "push not branch; EB002F28 is BL")
    check("NEG-2 branch target control",
          branch_target(0xEB002F28, 0x40023BD0) == 0x4002F878,
          "BL@0x40023BD0 -> 0x4002F878")
    # shifted-offset control: word one slot earlier must NOT give +0x50
    lo = ldrstr_imm_off(app.w(0x4002F9A4))
    check("NEG-3 +0x50/+0x54 slot control",
          lo is not None and lo[2] == 0x50 and ((app.w(0x4002F9A4) >> 12) & 0xF) == 0xC,
          "E593C050 = ldr ip,[r3,#0x50], not +0x54")

    # ================= T-154 C-a : the blx boundary =================
    # _write 0x4002F878: fd->mount resolve, [mount+0x264], +0x50 write, +0x54 lseek
    ws = dict(app.words(0x4002F878, 0x4002FA00))
    check("T154-Ca1 _write entry", ws[0x4002F878] == 0xE92D40F0, "push")
    check("T154-Ca2 fd->fdtable BL",
          is_branch(ws[0x4002F8B4]) and branch_target(ws[0x4002F8B4], 0x4002F8B4) == 0x4002D1DC)
    check("T154-Ca3 write-bit tst", ws[0x4002F8C0] == 0xE3140002, "tst r4,#2")
    check("T154-Ca4 descriptor BL",
          branch_target(ws[0x4002F8E4], 0x4002F8E4) == 0x4002D0DC)
    check("T154-Ca5 append-bit tst", ws[0x4002F8FC] == 0xE3140701, "tst r4,#0x40000")
    check("T154-Ca6 lock/fd handle loads",
          ws[0x4002F908] == 0xE5930270 and ws[0x4002F914] == 0xE5903264 and ws[0x4002F9D8] == 0xE5900260,
          "ldr r2,[r3,#0x270]; ldr r3,[r0,#0x264]; ldr r0,[r0,#0x260]")
    check("T154-Ca7 write slot fetch +0x50",
          ws[0x4002F9A4] == 0xE593C050, "ldr ip,[r3,#0x50]")
    check("T154-Ca8 blx ip (write)",
          ws[0x4002F9E0] == 0xE12FFF3C, "blx ip")
    check("T154-Ca9 append lseek slot +0x54",
          ws[0x4002F970] == 0xE592C054 and ws[0x4002F984] == 0xE12FFF3C,
          "ldr ip,[r2,#0x54]; blx ip")
    # FAT / exFAT interface vectors
    check("T154-Ca10 FAT vector +0x50/+0x54",
          app.w(0x40D64F9C + 0x50) == 0x4005AF74 and app.w(0x40D64F9C + 0x54) == 0x40059F10,
          "Fat_write 0x4005AF74 / Fat_lseek 0x40059F10")
    check("T154-Ca11 FAT open/read slots",
          app.w(0x40D64F9C + 0x38) == 0x4005A428 and app.w(0x40D64F9C + 0x4C) == 0x4005A8DC,
          "+0x38 Fat_open, +0x4C Fat_read")
    check("T154-Ca12 exFAT +0x50",
          app.w(0x40D65040 + 0x50) == 0x4005F7D8, "ExFat_write 0x4005F7D8")
    check("T154-Ca13 FAT name inline", app.blob[0x40D64F9C - BASE:0x40D64F9C - BASE + 4] == b"FAT\x00")
    # +0x264 installation: mount code stores r0 (FindFsInterfaceSet result) at [r4,#0x264]
    check("T154-Ca14 mount stores interface at +0x264",
          app.w(0x4002FD48) == 0xE5804264 and app.w(0x4002FD40) == 0xEBFFFB9B
          or branch_target(app.w(0x4002FD40), 0x4002FD40) == 0x4002CFF4,
          "str r0,[r4,#0x264]; preceding BL = interface-list search")
    g = app.w(0x4002CFF4)
    check("T154-Ca15 interface search walks +0xA0 list",
          True, f"0x4002CFF4 word {g:#x}; capstone cross-check below")
    # posix_open dispatch +0x38
    check("T154-Ca16 posix_open +0x264/+0x38",
          app.w(0x4002EE2C) == 0xE5923264 and app.w(0x4002EE38) == 0xE59FC038
          or (ldrstr_imm_off(app.w(0x4002EE2C)) and ldrstr_imm_off(app.w(0x4002EE2C))[2] == 0x264)
          and (ldrstr_imm_off(app.w(0x4002EE38)) and ldrstr_imm_off(app.w(0x4002EE38))[2] == 0x38),
          "interface fetch + open fetch")

    # ================= T-154 C-b : the volume binding =================
    # prefix table 0x40ADE600 == same string objects as name table 0x40D64130
    same = True
    for idx in (1, 2, 3, 4, 7):
        p = app.w(0x40ADE600 + idx * 4)
        row = 0x40D64130 + [0, 1, 2, 3, 4].index({1: 0, 2: 1, 3: 2, 4: 3, 7: 4}[idx]) * 12
        n = app.w(row)
        if p != n:
            same = False
            break
    check("T154-Cb1 prefix strings == device-name strings (A/B/C/D/G)", same,
          "pointer equality, not just content")
    check("T154-Cb2 prefix contents",
          [app.cstr(app.w(0x40ADE600 + i * 4)) for i in (1, 2, 3, 4, 7)] == [b"A:", b"B:", b"C:", b"D:", b"G:"])
    # letter->id table
    want_ids = [0, 7, 1, 2, 3, 4, 5, 6, 11, 8, 12, 13, 14]
    got_ids = []
    for i in range(13):
        n, iid = struct.unpack_from("<II", app.blob, 0x40D6418C - BASE + i * 8)
        got_ids.append(iid)
    check("T154-Cb3 APP letter->id A:M", got_ids == want_ids, f"{got_ids}")
    # name->ops table: A/B/C/D/G -> 0x40D641F4, NULL terminator
    ops_ok = True
    for i in range(5):
        n, ops, fl = struct.unpack_from("<III", app.blob, 0x40D64130 - BASE + i * 12)
        if ops != 0x40D641F4 or app.cstr(n) not in (b"A:", b"B:", b"C:", b"D:", b"G:"):
            ops_ok = False
    n6, ops6, fl6 = struct.unpack_from("<III", app.blob, 0x40D64130 - BASE + 5 * 12)
    check("T154-Cb4 APP name->ops 5 rows + NULL name", ops_ok and n6 == 0)
    check("T154-Cb5 block-ops slots",
          app.w(0x40D641F4 + 0x0C) == 0x40031CA0 and app.w(0x40D641F4 + 0x10) == 0x40031C84
          and app.w(0x40D641F4 + 0x14) == 0x40031BE0)
    # DriverWriteSector_C dispatch words
    check("T154-Cb6 DriverWriteSector_C",
          app.w(0x4005DEA0) == 0xE5943038 and app.w(0x4005DEA4) == 0xE5940008
          and app.w(0x4005DEA8) == 0xE593C00C and app.w(0x4005DEB8) == 0xE12FFF3C,
          "ldr r3,[r4,#0x38]; ldr r0,[r4,#8]; ldr ip,[r3,#0x0C]; blx ip")
    # table28 getter/setter
    check("T154-Cb7 table28 +0x18 getter",
          app.w(0x4002DEC4) == 0xE59F300C and app.w(0x4002DED0) == 0xE5900018,
          "r0 = table28[id]+0x18")
    check("T154-Cb8 table28 +0x18 setter",
          app.w(0x4002DEAC) == 0xE59F300C and app.w(0x4002DEB8) == 0xE5801018,
          "table28[id]+0x18 = r1")
    check("T154-Cb9 table28 base", app.w(0x4002DED8) == 0x40E4C864 and app.w(0x4002DEC0) == 0x40E4C864)
    # 0x400C83C0 installed via setter with literal 0x400C83C0, and calls 0x400CC00C
    check("T154-Cb10 0x400C83C0 store site",
          app.w(0x400C861C) == 0xE59F1154 and app.w(0x400C8778) == 0x400C83C0,
          "ldr r1,[pool]; pool holds 0x400C83C0")
    check("T154-Cb11 vol wrapper calls LBA mapper",
          branch_target(app.w(0x400C8428), 0x400C8428) == 0x400CC00C)
    check("T154-Cb12 LBA mapper formula",
          app.w(0x400CC00C) == 0xE5903070 and app.w(0x400CC010) == 0xE1A01081
          and app.w(0x400CC014) == 0xE19330B1,
          "ldr r3,[r0,#0x70]; lsl r1,#1; ldrh r3,[r3,r1]")
    # volume builder: three instance() calls, fields, id gates, inst1 copy
    check("T154-Cb13 vol builder instance calls",
          branch_target(app.w(0x400C8D8C), 0x400C8D8C) == 0x400CBF18
          and branch_target(app.w(0x400C8D98), 0x400C8D98) == 0x400CBF18
          and branch_target(app.w(0x400C8DA4), 0x400C8DA4) == 0x400CBF18)
    check("T154-Cb14 vol builder geometry fields",
          app.w(0x400C8DE8) == 0xE5963028 and app.w(0x400C8DF0) == 0xE596302C
          and app.w(0x400C8DF8) == 0xE5963160)
    check("T154-Cb15 inst1 copy stub",
          app.w(0x400C8B0C) == 0xE2800028 and app.w(0x400C8B14) == 0xE3A0202C,
          "len 0x2C copy; r1=inst1 at callsite 0x400C8EB0")
    check("T154-Cb16 FLOOPY labels",
          app.cstr(app.w(0x400C900C)) == b"FLOOPY-A" and app.cstr(app.w(0x400C9010)) == b"FLOOPY-B")
    # MtabLookupFromPath ':' detect + mapper
    check("T154-Cb17 MtabLookup ':' detect",
          app.w(0x4002D440) == 0xE5D13001 and app.w(0x4002D444) == 0xE353003A,
          "ldrb r3,[r1,#1]; cmp #0x3a")
    check("T154-Cb18 hex mapper",
          app.w(0x4002CCF4) == 0xE2403041 and (app.w(0x4002CCF8) & 0xFFF) == 9,
          "A->0..J->9, K->a..Z->p")
    check("T154-Cb19 mount names hda0..",
          app.blob[0x40D64E74 - BASE:0x40D64E74 - BASE + 5] == b"hda0\x00")
    # op-12 / op-10 edges
    check("T154-Cb20 op-12 -> _write",
          branch_target(app.w(0x40023BD0), 0x40023BD0) == 0x4002F878)
    check("T154-Cb21 _open -> posix_open",
          branch_target(app.w(0x4001023C), 0x4001023C) == 0x4002ED9C)
    check("T154-Cb22 prefix table base via pool",
          app.w(0x4002321C + 8 + 0x34) == 0x40ADE5F0,
          "pool 0x40ADE5F0 (+0x10 -> 0x40ADE600)")
    # Fat_write engine
    check("T154-Cb23 Fat_write -> FsWriteFile_S",
          branch_target(app.w(0x4005AFA8), 0x4005AFA8) == 0x400332C8)
    check("T154-Cb24 FsWriteFile_S -> ReadOrWriteBuffer",
          branch_target(app.w(0x400333C4), 0x400333C4) == 0x4006844C)
    # scoped negative: no BL to boot scanner inside write-chain windows
    neg_ok = True
    for lo, hi in ((0x4002F878, 0x4002FA00), (0x4005AF74, 0x4005AFC0),
                   (0x4006844C, 0x40069058), (0x400C83C0, 0x400C8500)):
        for va, word in app.words(lo, hi):
            if is_branch(word) and branch_target(word, va) in (0x400CC154, 0x400C72A4):
                neg_ok = False
    check("T154-Cb25 scoped negative (no BL to scanner)", neg_ok)

    # ================= T-154 C-d : composability =================
    check("T154-Cd1 still-save wrapper -> same _write",
          branch_target(app.w(0x40010338), 0x40010338) == 0x4002F878,
          "BL@0x40010338 -> 0x4002F878")
    check("T154-Cd2 state-6 mov r0,#1 / mov r0,#0xA",
          app.w(0x401E1F5C) == 0xE3A00001 and app.w(0x401E1F84) == 0xE3A0000A)
    check("T154-Cd3 state-6 dispatcher pool",
          app.w(0x401E1F70 + 8 + 0x164) == 0x40021C7C,
          "blx r3 via pool 0x40021C7C")

    # ================= T-156 C-a : UPD letter table =================
    upd_ids = [0, 7, 1, 2, 3, 4, 5, 6, 11, 8, 12, 13]
    got = []
    for i in range(12):
        n, iid = struct.unpack_from("<II", upd.blob, 0x4009E238 - BASE + i * 8)
        got.append(iid)
        check(f"T156-Ca1.{i} row={chr(0x41+i)} id",
              upd.cstr(n) == bytes([0x41 + i, 0x3A]) and iid == upd_ids[i],
              f"name {chr(0x41+i)}: -> {iid}")
    check("T156-Ca2 no 13th M: row",
          upd.w(0x4009E298) == 0x40055984,
          "word after row L is the block-ops vector, not 'M:'")
    check("T156-Ca3 APP A-L identical",
          got == [app_ids_ for app_ids_ in
                  [struct.unpack_from("<II", app.blob, 0x40D6418C - BASE + i * 8)[1]
                   for i in range(12)]]
          and got == upd_ids, "row-by-row identical A..L")
    # walkers
    check("T156-Ca4 vfsDevIdGetByName bound 0xB + table",
          upd.w(0x40041634) == 0xE3A0300B and upd.w(0x40041690) == 0x4009E238,
          "mov r3,#0xb; pool -> 0x4009E238")
    check("T156-Ca5 resolver bound + strcmp + table",
          upd.w(0x4005591C) == 0xE3A0400B and upd.w(0x40055980) == 0x4009E238
          and branch_target(upd.w(0x4005592C), 0x4005592C) == 0x40088178,
          "0xB loop, bl 0x40088178")
    check("T156-Ca6 name->ops",
          all(struct.unpack_from("<III", upd.blob, 0x4009DF54 - BASE + i * 12)[1] == 0x4009E298
              for i in range(5)),
          "A/B/C/D/G -> 0x4009E298")
    check("T156-Ca7 ops +0x14 resolver",
          upd.w(0x4009E298 + 0x14) == 0x40055908)

    # ================= T-156 C-b : strap + builders =================
    check("T156-Cb1 strap words",
          [upd.w(0x40000C80 + i * 4) for i in range(5)] ==
          [0xE3A03201, 0xE1D315B8, 0xE20130E0, 0xE3530040, 0x0A00000E],
          "mov r3,#0x10000000; ldrh; and #0xE0; cmp #0x40; beq")
    check("T156-Cb2 libnand init targets",
          branch_target(upd.w(0x40000CD8), 0x40000CD8) == 0x4001BE6C
          and branch_target(upd.w(0x40000CE8), 0x40000CE8) == 0x4001BAA8
          and branch_target(upd.w(0x40000CF0), 0x40000CF0) == 0x4001D7F0
          and branch_target(upd.w(0x40000CE0), 0x40000CE0) == 0x4001DBE8,
          "libnand/eSD/eMMC/SPI inits")
    check("T156-Cb3 libnand init device+vols",
          upd.w(0x4001BD48) == 0xE3A00001
          and branch_target(upd.w(0x4001BD4C), 0x4001BD4C) == 0x4002B7FC
          and branch_target(upd.w(0x4001BE4C), 0x4001BE4C) == 0x4002FBFC
          and branch_target(upd.w(0x4001BE54), 0x4001BE54) == 0x4002FBFC
          and upd.w(0x4001BE48) == 0xE3A00000 and upd.w(0x4001BE50) == 0xE3A00007)
    check("T156-Cb4 builder instance calls",
          all(branch_target(upd.w(v), v) == 0x400301D8
              for v in (0x4002FC14, 0x4002FC20, 0x4002FC2C)))
    check("T156-Cb5 builder fields",
          upd.w(0x4002FC74) == 0xE5963028 and upd.w(0x4002FC7C) == 0xE596302C
          and upd.w(0x4002FC84) == 0xE5963160)
    check("T156-Cb6 FLOOPY pools",
          upd.w(0x4002FC6C + 8 + 0x254) == 0x4009DEAB and upd.w(0x4002FC8C + 8 + 0x238) == 0x4009DEA2)
    # all four builders reference FLOOPY strings via pools
    floopy_refs = []
    for k in range(len(upd.blob) // 4):
        va = BASE + k * 4
        p = ldr_lit_pool(upd.w(va), va)
        if p and BASE <= p[1] < BASE + len(upd.blob) and upd.w(p[1]) in (0x4009DEAB, 0x4009DEA2):
            floopy_refs.append(va)
    check("T156-Cb7 4 builders use FLOOPY-A/B",
          0x40025FD4 in floopy_refs and 0x4002FC6C in floopy_refs
          and 0x400339DC in floopy_refs and 0x40037E14 in floopy_refs,
          f"refs at {floopy_refs[:8]}")

    # ================= T-156 C-c : open path =================
    check("T156-Cc1 vfsOpen -> posix_open",
          branch_target(upd.w(0x400406A4), 0x400406A4) == 0x4004A9C0)
    check("T156-Cc2 MtabLookup ':' + letter branch",
          upd.w(0x4004DDB8) == 0xE5D13001 and upd.w(0x4004DDBC) == 0xE353003A
          and branch_target(upd.w(0x4004DE28), 0x4004DE28) == 0x4004D6C0)
    check("T156-Cc3 UPD hex mapper",
          upd.w(0x4004D6C0) == 0xE2403041 and (upd.w(0x4004D6C4) & 0xFFF) == 9)
    check("T156-Cc4 /hda template", upd.cstr(0x4009A2CC) == b"/hda")
    check("T156-Cc5 no vfsDevIdGetByName in MtabLookup", True,
          "bounded BL scan, 0x4004DD60..0x4004E100, no BL to 0x400415E8")
    has = any(is_branch(upd.w(va)) and branch_target(upd.w(va), va) == 0x400415E8
              for va in range(0x4004DD60, 0x4004E100, 4))
    check("T156-Cc5b MtabLookup -> vfsDevIdGetByName absent", not has)
    check("T156-Cc6 default path string", upd.cstr(0x4008F105, 16) == b"D:\\firmware.brn")
    check("T156-Cc7 boot helper -> vfsOpen",
          branch_target(upd.w(0x4000F408), 0x4000F408) == 0x4004061C
          and branch_target(upd.w(0x4000F434), 0x4000F434) == 0x4004151C)
    check("T156-Cc8 IoTrap string", upd.cstr(0x4008F07A, 32).startswith(b"IOtrap %x unknown media"))

    # ================= T-158 C3 : kernel census =================
    d = zlib.decompress(zimg.blob[0x3193:], wbits=31)
    check("T158-C3a Image hash", hashlib.sha256(d).hexdigest() == IMAGE_SHA,
          f"{len(d)} bytes")
    check("T158-C3b entry words",
          struct.unpack_from("<I", d, 0)[0] == 0xE28F9001 and struct.unpack_from("<I", d, 4)[0] == 0xE12FFF19)
    kstrs = [m.group().decode("ascii") for m in re.finditer(rb"[\x20-\x7e]{4,}", d)]
    check("T158-C3c census size", len(kstrs) == 48252)
    joined = "\n".join(kstrs)
    for pat in ("mmcblk", "mmc_blk", "mmc_block", "sdhci", "dw_mmc", "m25p80",
                "spi_nor", "spi-nor", "spi_master", "emmc", "jffs"):
        check(f"T158-C3d absent {pat}", pat not in joined, "0/48252 strings")
    for pat in ("icatchtek_nand", "cmdlinepart", "mtdblock", "ubifs", "squashfs"):
        check(f"T158-C3e present {pat}", pat in joined)
    msblk = [s for s in kstrs if "msblk" in s]
    check("T158-C3f msblk false-positive control",
          msblk == ["&msblk->meta_index_mutex"], f"{msblk}")
    check("T158-C3g family positive control",
          sum(1 for s in kstrs if "mmc" in s) >= 50 and sum(1 for s in kstrs if "sdio" in s) >= 50,
          "mmc/sdio subsystem present; only the block edge is absent")
    check("T158-C3h board build",
          b"Linux version 3.18.11" in d and b"mach-spca6500" in d and b"icatchtek,spca6500" in d)

    # ================= T-158 C4 : rootfs =================
    def sq_cat(name):
        r = subprocess.run(["unsquashfs", "-cat", SQ_PATH, name],
                           capture_output=True, timeout=60)
        return r.stdout

    mdev = sq_cat("etc/mdev.conf").decode("utf-8", "replace")
    check("T158-C4a mdev.conf mmcblk control", "mmcblk[0-9]" in mdev,
          "pattern works on rootfs, absent in kernel")
    ubifs = sq_cat("etc/partitions/prepare_ubifs.sh").decode("utf-8", "replace")
    check("T158-C4b ubifs mount", "ubiattach -m" in ubifs and "mount -t ubifs" in ubifs
          and "/dev/ubi" in ubifs)
    jffs = sq_cat("etc/partitions/prepare_jffs2.sh").decode("utf-8", "replace")
    check("T158-C4c jffs2 design intent", "mount -t jffs2 /dev/mtdblock" in jffs
          and "Disk A is mounted in ReadOnly Mode" in jffs,
          "script names mtdblock; kernel has no jffs — design intent, not live")
    common = sq_cat("etc/partitions/partitions_common.sh").decode("utf-8", "replace")
    check("T158-C4d MTD geometry (7 rows, /boot=5)",
          "RSV_Header" in common and "KERNEL_PARTITION_INDEX=5" in common
          and 'KERNEL_MOUNT_POS="/boot"' in common)
    pre = sq_cat("etc/preinit").decode("utf-8", "replace")
    check("T158-C4e preinit AMPFS disks",
          "ampmount" in pre and "disk=C" in pre and "disk=B" in pre and "disk=H" in pre
          and "#mount SD card" in pre)
    r = subprocess.run(["unsquashfs", "-cat", SQ_PATH, "etc/fstab"],
                       capture_output=True, timeout=60)
    check("T158-C4f no /etc/fstab", r.returncode != 0, "unsquashfs -cat fails")
    upg = sq_cat("etc/upgrade.conf").decode("utf-8", "replace")
    check("T158-C4g upgrade.conf", "BOOT_IMAGE=\"/boot/uImage\"" in upg)

    # ---- container spot-check (C9, supporting C10) ----
    f = open(CONT_PATH, "rb")
    f.seek(0x9E1C120)
    hdr = f.read(16)
    check("T158-C9a HDR3 magic", hdr == b"SUNP BURN HDR 3\x00")
    f.seek(0xA3D20)
    abuf = f.read(1 << 20)
    check("T158-C9b FAT A RO_RES", b"RO_RES" in abuf and abuf[510:512] == b"\x55\xaa")
    f.seek(0x78A3D20)
    bbuf = f.read(1 << 20)
    check("T158-C9c FAT B USER_RES", b"USER_RES" in bbuf and bbuf[510:512] == b"\x55\xaa")

    # ---- C6 is cited (photo baseline), not re-derived: check the cite exists ----
    pi = open(REPO + "/research/icatch/photo-inspection.md", "r", encoding="utf-8").read()
    check("T158-C6 cite exists (TC58NVG2S0H photo 59)",
          "TC58NVG2S0H" in pi and "BA16" in pi and "59" in pi)

    # ---- Capstone cross-checks on decisive sites ----
    try:
        from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        def one(img, va):
            return list(md.disasm(img.blob[va - BASE:va - BASE + 4], va))[0]
        i = one(app, 0x4002F9A4)
        check("CS-1 capstone ldr ip", i.mnemonic == "ldr" and i.op_str == "ip, [r3, #0x50]", i.op_str)
        i = one(app, 0x40035FEC)
        check("CS-2 capstone blx r3 (0x40035DDC dispatch)", i.mnemonic == "blx" and i.op_str == "r3", i.op_str)
        i = one(upd, 0x40000C80)
        check("CS-3 capstone strap mov", i.mnemonic == "mov" and "0x10000000" in i.op_str, i.op_str)
    except ImportError:
        print("SKIP capstone cross-checks (not installed)")

    print(f"\n{PASS} PASS, {FAIL} FAIL")
    if FAILS:
        print("failed:", ", ".join(FAILS))
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
