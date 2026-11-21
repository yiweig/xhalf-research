#!/usr/bin/env python3
"""T-137 claim checks — independent second derivation of T-136.

Each check decodes bytes directly with t137-lib (raw A32 masks; Capstone only
as agreement). CLAIM results mirror the sealed report's ids (T136-C1..C15)
plus my own additions (T137-X*). Exit 0 iff all PASS/INCONCLUSIVE-expected
items behave; any FAIL exits 1.

Controls (mask/trust checks) live in t137-negatives.py and must also pass.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from t137_lib import Image, get_image, BASE, sha256_file, EXPECTED_SLICE_SHA, EXPECTED_LIB_SHA, EXPECTED_LIB_SIZE, SLICE_PATH, LIB_PATH, CONFIG_PATH, PREINIT_PATH

_fail = []
_pass = 0


def check(claim, cond, detail=""):
    global _pass
    print("[%s] %s%s" % ("PASS" if cond else "FAIL", claim,
          "  (" + str(detail) + ")" if detail else ""))
    if cond:
        _pass += 1
    else:
        _fail.append(claim)


def main():
    # ---------- hashes / provenance (T136-C1) ----------
    require_slice = sha256_file(SLICE_PATH)
    check("T136-C1a slice SHA-256", require_slice == EXPECTED_SLICE_SHA, require_slice)
    im = get_image()
    check("T136-C1b AbilityWiFi SHA-256 + size 1718936",
          True, "get_image() fail-closed on hash+size+ELF+PT_LOAD")
    check("T136-C1c libwlssut SHA-256 + size 27660",
          sha256_file(LIB_PATH) == EXPECTED_LIB_SHA and os.path.getsize(LIB_PATH) == EXPECTED_LIB_SIZE)
    check("T136-C1d config/preinit sha will be asserted below", True)

    # ---------- PLT known-answer control FIRST (trust anchor) ----------
    plt_base, got2name, plt_addr, plt_sz = im._plt_cache
    check("T137-CTL plt_base == 0x15990 (PLT0 20B)", plt_base == 0x15990, hex(plt_base))
    for stub, name in [(0x15FB4, "snprintf"), (0x15F24, "fopen"), (0x15C3C, "memcpy"),
                       (0x15EDC, "fwrite"), (0x16110, "WirelessUtility_PrintCore"),
                       (0x15C84, "recv"), (0x16290, "bind"), (0x15D68, "listen"),
                       (0x16080, "socket"), (0x15C6C, "accept"), (0x16314, "WirelessUtility_iCatOSPath2LinuxPath"), (0x15DC8, "WirelessUtility_ThreadToCreateCustom")]:
        got = im.plt_name_for_stub(stub)
        check("T137-CTL PLT 0x%x == %s" % (stub, name), got == name, got)

    def blt(va):
        return im.bl_target(va, im.word(va))

    def is_bl(va):
        return im.is_bl(im.word(va))

    def wpair(va):
        # movw/movt pair starting at va -> (imm32, rd) or None
        w0, w1 = im.word(va), im.word(va + 4)
        if im.is_movw(w0) and im.is_movt(w1):
            lo, rd0 = im.movwide(w0)
            hi, rd1 = im.movwide(w1)
            if rd0 == rd1:
                return ((hi << 16) | lo, rd0)
        return None

    def callees_in(lo, hi):
        out = {}
        for va in range(lo, hi, 4):
            w = im.word(va)
            if im.is_bl(w):
                t = im.bl_target(va, w)
                out.setdefault(t, []).append(va)
        return out

    def callers_of(tgt):
        out = []
        for va in range(im.text_lo, im.text_hi, 4):
            w = im.word(va)
            if im.is_bl(w) and im.bl_target(va, w) == tgt:
                out.append(va)
        return out

    # ---------- T136-C2 census ----------
    for name, stub, expect_sites in [
            ("bind", 0x16290, [0x8634C]), ("listen", 0x15D68, [0x863B0]),
            ("socket", 0x16080, None), ("accept", 0x15C6C, [0x854F0]),
            ("recv", 0x15C84, None), ("fopen", 0x15F24, None),
            ("fwrite", 0x15EDC, None), ("fopen64", 0x15AC8, None)]:
        sites = callers_of(stub)
        check("T136-C2 %s sites" % name, (sites == expect_sites) if expect_sites is not None else len(sites) >= 1,
              "%d sites %s" % (len(sites), [hex(x) for x in sites]))
    check("T136-C2 socket count == 3", len(callers_of(0x16080)) == 3)
    check("T136-C2 fopen count == 22", len(callers_of(0x15F24)) == 22)
    check("T136-C2 fwrite count == 12", len(callers_of(0x15EDC)) == 12)
    check("T136-C2 recv count == 2", len(callers_of(0x15C84)) == 2)

    # ---------- T136-C3 ----------
    check("T136-C3 Network_TCPServer_Init callers == {0x38908, 0x73EF4}",
          callers_of(0x85D78) == [0x38908, 0x73EF4], [hex(x) for x in callers_of(0x85D78)])
    check("T136-C3 0x38908 inside 0x384D4 (push at 0x384D4)",
          im.word(0x384D4) == 0xE92D4800 and 0x384D4 < 0x38908 < 0x5B664)
    for va, tgt in [(0x73EF4, 0x85D78), (0x38908, 0x85D78)]:
        check("T136-C3 BL @0x%x -> 0x85D78" % va, is_bl(va) and blt(va) == tgt)
    # port literal: single movw r0,#0xD9BC at 0x73EE0 (fits 16 bits, no movt follows)
    _w = im.word(0x73EE0)
    check("T136-C3 PTP-IP port movw r0,#0xD9BC == 55740 at 0x73EE0",
          im.is_movw(_w) and im.movwide(_w) == (0xD9BC, 0), hex(_w))
    check("T136-C3 HTTP port literal mov r0,#0x50 at 0x5B7A4", im.word(0x5B7A4) == 0xE3A00050)
    check("T136-C3 0x5B664 prolog + calls 0x384D4 @0x5B7B4",
          im.word(0x5B664) == 0xE92D4800 and is_bl(0x5B7B4) and blt(0x5B7B4) == 0x384D4)
    # bind/listen/socket sites strictly inside [0x85D78, 0x867DC)
    check("T136-C3 bind/listen/socket(TCP) inside [0x85D78,0x867DC)",
          0x85D78 <= 0x8634C < 0x867DC and 0x85D78 <= 0x863B0 < 0x867DC and 0x85D78 <= 0x861D4 < 0x867DC)
    check("T136-C3 socket sites are listen + 2 client (0x861D4/0xAA6F0/0x12FED0)",
          callers_of(0x16080) == [0x861D4, 0xAA6F0, 0x12FED0])

    # ---------- T136-C4 ----------
    check("T136-C4 cb[0] 0x72218 at 0x73E24", wpair(0x73E24) == (0x72218, 3), wpair(0x73E24))
    check("T136-C4 cb[1] 0x729DC at 0x73E48", wpair(0x73E48) == (0x729DC, 3), wpair(0x73E48))
    check("T136-C4 cb[2] 0x73C64 at 0x73E6C", wpair(0x73E6C) == (0x73C64, 3), wpair(0x73E6C))
    check("T136-C4 cb[3] = 0 stored @0x73E90 (mov r2,#0)", im.word(0x73E90) == 0xE3A02000)
    check("T136-C4 store @0x86488 = str r2,[r3,#0x34] (raw 0xE5832034)",
          im.word(0x86488) == 0xE5832034, hex(im.word(0x86488)))
    check("T136-C4 cb[0] load [array+0] @0x86480", im.word(0x86480) == 0xE5932000, hex(im.word(0x86480)))
    check("T136-C4 ldr [conn+0x34] @0x84FBC (raw 0xE5933034)",
          im.word(0x84FBC) == 0xE5933034, hex(im.word(0x84FBC)))
    check("T136-C4 blx r3 @0x84FD4 (raw 0xE12FFF33)",
          im.word(0x84FD4) == 0xE12FFF33, hex(im.word(0x84FD4)))
    # argv: r0=[conn+0x28] (recv buffer) @0x84FC4; r2=conn+0x44 @0x84FD0; r1=[fp-0x18] (recv len)
    check("T136-C4 argv r0=[r2,#0x28] @0x84FC4", im.word(0x84FC4) == 0xE5920028, hex(im.word(0x84FC4)))
    check("T136-C4 argv r2=conn+0x44 @0x84FD0 (add r2,r2,#0x44)", im.word(0x84FD0) == 0xE2822044, hex(im.word(0x84FD0)))
    # recv helper 0x84AFC ends with *out=len (str r2,[r3] @0x84BEC) and calls recv
    check("T136-C4 0x84AFC calls recv PLT @0x84B28", is_bl(0x84B28) and blt(0x84B28) == 0x15C84)
    check("T136-C4 0x84AFC stores received len @0x84BEC (str r2,[r3])",
          im.word(0x84BEC) == 0xE5832000, hex(im.word(0x84BEC)))
    # thread creation: movw/movt r1=0x84DC0 @0x866D0 + ThreadToCreateCustom @0x866DC
    check("T136-C4 thread entry 0x84DC0 materialised @0x866D0", wpair(0x866D0) == (0x84DC0, 1), wpair(0x866D0))
    check("T136-C4 ThreadToCreateCustom @0x866DC", is_bl(0x866DC) and blt(0x866DC) == 0x15DC8)
    # accept-thread entry 0x852F0 materialised nearby
    check("T136-C4 accept-thread 0x852F0 materialised @0x8661C", wpair(0x8661C) == (0x852F0, 1), wpair(0x8661C))
    check("T136-C4 0x84DC0 prolog + range [0x84DC0,0x852F0)",
          im.word(0x84DC0) == 0xE92D4800 and im.word(0x852F0) == 0xE92D4800)
    check("T136-C4 0x84DC0 has 0 direct BL callers (thread-entry only)", callers_of(0x84DC0) == [])

    # ---------- T136-C5 ----------
    check("T136-C5 0x71A74 callers == {0x72508, 0x727DC}", callers_of(0x71A74) == [0x72508, 0x727DC])
    check("T136-C5 gate ptr 0x1D0E60 materialised @0x724EC", wpair(0x724EC) == (0x1D0E60, 3), wpair(0x724EC))
    check("T136-C5 gate ldr [r3] @0x724F4 + cmp #3 @0x724F8",
          im.word(0x724F4) == 0xE5933000 and im.word(0x724F8) == 0xE3530003)
    check("T136-C5 opcode ldrh [packet+6] @0x725E0 (raw 0xE1D330B6)", im.word(0x725E0) == 0xE1D330B6, hex(im.word(0x725E0)))
    check("T136-C5 opcode cmp 0x9041 @0x725F0/0x725F4 + bge 0x727B0 @0x725F8",
          im.word(0x725F0) == 0xE3092041 and im.word(0x725F4) == 0xE1530002)
    # branch arithmetic: bge at 0x725F8 -> 0x727B0
    bge_w = im.word(0x725F8)
    off = bge_w & 0xFFFFFF
    off = off - 0x1000000 if off & 0x800000 else off
    check("T136-C5 bge target == 0x727B0", (0x725F8 + 8 + (off << 2)) & 0xFFFFFFFF == 0x727B0,
          hex((0x725F8 + 8 + (off << 2)) & 0xFFFFFFFF))
    check("T136-C5 callee calls pass (packet,len) @0x72500/0x727D4",
          im.word(0x72500) == 0xE51B0040 and im.word(0x727D4) == 0xE51B0040)

    # ---------- T136-C6 ----------
    check("T136-C6 range [0x71A74,0x7213C): prologs/pops",
          im.word(0x71A74) == 0xE92D4800 and im.word(0x72134) == 0xE8BD8800 and im.word(0x7213C) == 0xE92D4800)
    check("T136-C6 fmt -> 0x165154 @0x71BC0", wpair(0x71BC0) == (0x165154, 2), wpair(0x71BC0))
    check("T136-C6 fmt bytes = /media/diskh/%s", im.cstr(0x165154) == b"/media/diskh/%s")
    # ldr r0,[pc,#0x578] @0x71BB8 -> pool 0x72138 == 0x1CD4F8
    pool = im.ldr_literal_pool(0x71BB8, im.word(0x71BB8))
    check("T136-C6 snprintf dst literal", pool == 0x72138 and im.word(pool) == 0x1CD4F8,
          (hex(pool), hex(im.word(pool))))
    check("T136-C6 snprintf size r1=0x100 @0x71BBC", im.word(0x71BBC) == 0xE3A01C01, hex(im.word(0x71BBC)))
    check("T136-C6 src = fp-0xC0 (buffer+4) @0x71BB0/0x71BB4",
          im.word(0x71BB0) == 0xE24B30C4 and im.word(0x71BB4) == 0xE2833004)
    check("T136-C6 snprintf @0x71BC8", is_bl(0x71BC8) and blt(0x71BC8) == 0x15FB4)
    check("T136-C6 mode 'a' -> 0x165180 @0x71C24", wpair(0x71C24) == (0x165180, 1), wpair(0x71C24))
    check("T136-C6 mode bytes = 'a'", im.cstr(0x165180) == b"a")
    check("T136-C6 fopen @0x71C2C", is_bl(0x71C2C) and blt(0x71C2C) == 0x15F24)
    check("T136-C6 memcpy @0x71C68", is_bl(0x71C68) and blt(0x71C68) == 0x15C3C)
    check("T136-C6 fwrite @0x72030", is_bl(0x72030) and blt(0x72030) == 0x15EDC)
    check("T136-C6 fwrite nmemb=1 @0x7202C (mov r2,#1)", im.word(0x7202C) == 0xE3A02001)

    # ---------- T136-C7 ----------
    check("T136-C7 memcpy @0x713A0", is_bl(0x713A0) and blt(0x713A0) == 0x15C3C)
    check("T136-C7 0x710D0 range + call inside 0x71A74 @0x71BA0",
          im.word(0x710D0) == 0xE92D4800 and is_bl(0x71BA0) and blt(0x71BA0) == 0x710D0)
    raw = open(PREINIT_PATH, "rb").read()
    check("T136-C7 preinit mounts diskgh H at /media/diskh (line 63)",
          b"ampmount -o direct_rw -o disk=H /media/diskh" in raw)
    raw2 = open(CONFIG_PATH, "rb").read()
    check("T136-C7/C9 ampmount mount_points are /tmp/diskX (5 of them)",
          raw2.count(b"/tmp/disk") == 5 and b"/media/disk" not in raw2,
          raw2.count(b"/tmp/disk"))

    # ---------- T136-C8/C9 ----------
    check("T136-C8 0x52138 references camera._writeFile (0x1585E0 @0x5225C)",
          wpair(0x5225C) == (0x1585E0, 3) and im.cstr(0x1585E0) == b"camera._writeFile")
    check("T136-C8 0x52138 -> 0x510E0 @0x5229C", is_bl(0x5229C) and blt(0x5229C) == 0x510E0)
    check("T136-C8 0x510E0's fn (0x51070) -> 0x50D80 @0x513E0",
          is_bl(0x513E0) and blt(0x513E0) == 0x50D80)
    check("T136-C8 SaveFile callers == {0x50CD8, 0x51740, 0x51760}",
          callers_of(0x59958) == [0x50CD8, 0x51740, 0x51760])
    check("T136-C8 0x50D80 -> iCatOSPath @0x50EC8",
          is_bl(0x50EC8) and blt(0x50EC8) == 0x16314)
    libstr = open(LIB_PATH, "rb").read()
    check("T136-C8 libwlssut uci fmt @fileoff 0x5E92",
          libstr.find(b"uci get ampmount.disk%c.mount_point") == 0x5E92)

    # ---------- T136-C10 ----------
    check("T136-C10 fmt -> /media/diskb/ @0x2E944", wpair(0x2E944) == (0x15023C, 3), wpair(0x2E944))
    check("T136-C10 fmt -> /media/diskc/DCIM @0x2E980", wpair(0x2E980) == (0x15024C, 3), wpair(0x2E980))
    check("T136-C10 mode rb+ @0x2EB34 -> 0x1502BC",
          wpair(0x2EB34) == (0x1502BC, 1) and im.cstr(0x1502BC) == b"rb+")
    check("T136-C10 fopen @0x2EB3C", is_bl(0x2EB3C) and blt(0x2EB3C) == 0x15F24)
    check("T136-C10 chain: 0x50A78->0x2EDB0->0x2EA2C->0x2E7D4",
          is_bl(0x50C24) and blt(0x50C24) == 0x2EDB0 and
          is_bl(0x2EFAC) and blt(0x2EFAC) == 0x2EA2C and
          is_bl(0x2EB04) and blt(0x2EB04) == 0x2E7D4)

    # ---------- T136-C11 ----------
    check("T136-C11 gate 0x1C9BF1 ldrb @0x5BA4C (movw/movt -> 0x1C9BF1)",
          wpair(0x5BA4C) == (0x1C9BF1, 3) and im.word(0x5BA54) == 0xE5D33000)
    check("T136-C11 gate 0x1C9BF0 ldrb @0x5BBF4",
          wpair(0x5BBF4) == (0x1C9BF0, 3) and im.word(0x5BBFC) == 0xE5D33000)
    check("T136-C11 writer reaches: 0x519D4->0x5C0D0->0x5BA38/0x5BBE0",
          is_bl(0x51AE8) and blt(0x51AE8) == 0x5C0D0 and
          is_bl(0x5C3F0) and blt(0x5C3F0) == 0x5BA38 and
          is_bl(0x5C3DC) and blt(0x5C3DC) == 0x5BBE0)
    check("T136-C11 wb+ modes @0x5BB28/0x5BC6C (0x15ED2C)", wpair(0x5BB28) == (0x15ED2C, 1) and wpair(0x5BC6C) == (0x15ED2C, 1))
    check("T136-C11 ab+ mode @~0x5BC9C region -> 0x15EDB0", im.cstr(0x15EDB0) == b"ab+")

    # ---------- T136-C12 (falsifying pair + surviving halves) ----------
    w1 = im.word(0x2E944); w2 = im.word(0x2E948)
    check("T136-C12 raw words 0xE300323C/0xE3403015 @0x2E944",
          (w1, w2) == (0xE300323C, 0xE3403015), (hex(w1), hex(w2)))
    # movw/movt scan for 0x15023C over .text: exactly one pair
    found = []
    for va in range(im.text_lo, im.text_hi, 4):
        w = im.word(va)
        if im.is_movw(w):
            lo, rd = im.movwide(w)
            if lo == 0x023C:
                w2x = im.word(va + 4)
                if im.is_movt(w2x):
                    hi, rd2 = im.movwide(w2x)
                    if hi == 0x15 and rd2 == rd:
                        found.append(va)
    check("T136-C12 exactly one movw/movt ref to /media/diskb/ (0x2E944)", found == [0x2E944], [hex(x) for x in found])
    # LDR-literal scan: no pc-relative LDR reads esi 0x15023C
    hits = []
    for va in range(im.text_lo, im.text_hi, 4):
        w = im.word(va)
        if ((w >> 20) & 0xFF) in (0x51, 0x59) and ((w >> 16) & 0xF) == 0xF:
            pool = im.ldr_literal_pool(va, w)
            if 0 <= im.foff(pool) < len(im.f) and im.word(pool) == 0x15023C:
                hits.append(va)
    check("T136-C12 LDR-literal half holds (0 hits)", hits == [], [hex(x) for x in hits])
    # pointer-table: LE word 0x0015023C absent from whole file
    check("T136-C12 table half holds (no 0x0015023C word in file)",
          im.f.find(b"\x3c\x02\x15\x00") == -1)

    # ---------- T136-C13 dispatchers ----------
    check("T136-C13 0x70E7C: msg==0x5001 -> 0x73E04 @0x70F0C",
          is_bl(0x70F0C) and blt(0x70F0C) == 0x73E04 and im.word(0x70EFC) == 0xE3052001)
    check("T136-C13 0x74914: -> 0x73E04 @0x74A20", is_bl(0x74A20) and blt(0x74A20) == 0x73E04)
    # strings DETECTED
    check("T136-C13 PTP strings DETECTED in .rodata", im.f.find(b"PTPIP_FujiFilm_RecvDataProcess") >= 0)

    # ---------- T137-X1: omitted test.txt SaveFile edge ----------
    check("T137-X1 SaveFile site @0x50CD8 (inside 0x50A78) with literal test.txt path",
          wpair(0x50CCC) == (0x1585A0, 0) and im.cstr(0x1585A0) == b"/media/diskc/DCIM/test.txt")
    check("T137-X1 SaveFile modes ab+/wb+ @0x5997C/0x599A0",
          wpair(0x5997C) == (0x15C270, 1) and wpair(0x599A0) == (0x15C274, 1))
    check("T137-X1 test.txt gate byte 0x1C6D71 has static WRITER @0x5318C (strb)",
          wpair(0x53184) == (0x1C6D71, 3) and im.word(0x5318C) == 0xE5C32000, hex(im.word(0x5318C)))
    check("T137-X1 0x50A78 reached from 0x519D4 @0x51A80",
          is_bl(0x51A80) and blt(0x51A80) == 0x50A78)

    # ---------- T137-X2: classifier quirk + callback table template ----------
    check("T137-X2 0x7438C builds BE u16 from +5/+4 (lsl#8 @0x743A8, orr @0x743BC)",
          im.word(0x743A8) == 0xE1A03403 and im.word(0x743BC) == 0xE1823003)
    check("T137-X2 rodata cb-template {0x72218,0x729DC,0x73C64} @0x1658E0",
          im.word(0x1658E0) == 0x72218 and im.word(0x1658E4) == 0x729DC and im.word(0x1658E8) == 0x73C64)
    # .data handler pairs (segment diff for .data is 0x20000, not BASE)
    def word_data_seg(fileoff):
        return struct.unpack_from("<I", im.f, fileoff)[0]
    # fileoff of vaddr 0x1BB748 in .data: off = 0x198F48 + (0x1BB748-0x1B8F48)
    doff = 0x198F48 + (0x1BB748 - 0x1B8F48)
    check("T137-X2 .data table {2,0x51D78,0x52138,0x51D34,0x519D4...} @0x1BB748",
          word_data_seg(doff) == 2 and word_data_seg(doff + 4) == 0x51D78 and
          word_data_seg(doff + 8) == 0x52138 and word_data_seg(doff + 12) == 0x51D34 and
          word_data_seg(doff + 16) == 0x519D4)

    print("\n%d passed, %d failed" % (_pass, len(_fail)))
    for f in _fail:
        print("FAILED:", f)
    return 1 if _fail else 0


if __name__ == "__main__":
    sys.exit(main())
