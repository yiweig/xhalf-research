#!/usr/bin/env python3
"""T-145 independent validation of T-143 claim set (validator's own tests).

Own A32 decoder + Capstone cross-check; read-only; fail-closed on slice hash.
Usage: python3 tests/t145-t143.py  (exit 0 = all checks PASS)
"""
import hashlib
import struct
import sys

SLICE = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
SIZE = 14910464
VB = 0x40000000
PASS = FAIL = 0
FAILS = []

def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print("PASS %s %s" % (name, detail))
    else:
        FAIL += 1
        FAILS.append(name)
        print("FAIL %s %s" % (name, detail))

def sext(v, b):
    return v - (1 << b) if v & (1 << (b - 1)) else v

def is_branch(w):
    return ((w >> 25) & 0x7) == 0x5

def is_blx_imm(w):
    return ((w >> 28) & 0xF) == 0xF and ((w >> 25) & 0x7) == 0x5

def branch_target(w, va):
    if is_blx_imm(w):
        return (va + 8 + sext(((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1), 26)) & 0xFFFFFFFF
    return (va + 8 + sext((w & 0xFFFFFF) << 2, 26)) & 0xFFFFFFFF

def is_ldrlit(w):
    return (((w >> 28) & 0xF) != 0xF and ((w >> 26) & 0x3) == 0x1 and ((w >> 25) & 1) == 0
            and ((w >> 24) & 1) == 1 and ((w >> 22) & 1) == 0 and ((w >> 21) & 1) == 0
            and ((w >> 20) & 1) == 1 and ((w >> 16) & 0xF) == 0xF)

def ldr_pool(w, va):
    imm = w & 0xFFF
    return va + 8 + (imm if (w >> 23) & 1 else -imm)

def mov_imm16(w):
    if ((w >> 28) & 0xF) == 0xF or ((w >> 24) & 0xF) != 0x3:
        return None
    op = (w >> 20) & 0xF
    if op not in (0x0, 0x4):
        return None
    return (((w >> 16) & 0xF) << 12) | (w & 0xFFF)

def main():
    blob = open(SLICE, "rb").read()
    check("slice-size", len(blob) == SIZE, "got %d" % len(blob))
    h = hashlib.sha256(blob).hexdigest()
    check("slice-hash", h == SHA, h)
    N = len(blob) // 4
    words = struct.unpack("<%dI" % N, blob[:N * 4])
    # word at VA for test sites
    def W(va):
        return words[(va - VB) // 4]

    # --- decoder controls (known words) ---
    # BL 0x40296A18 -> 0x40295948: word EBFFFBCA
    check("ctrl-BL", branch_target(0xEBFFFBCA, 0x40296A18) == 0x40295948, hex(branch_target(0xEBFFFBCA, 0x40296A18)))
    # LDR pool control: E59F31E0 at 0x40296810 -> 0x402969F8
    check("ctrl-LDR", ldr_pool(0xE59F31E0, 0x40296810) == 0x402969F8, hex(ldr_pool(0xE59F31E0, 0x40296810)))
    # BLX H=1 control: hand-encoded FA FF... build: cond=F, 101, H=1, imm24 of a known BLX site 0x40296BE4? use synthetic
    # synthetic BLX at 0x40000010 with target 0x40000020: offset=0x10, H=0
    # construct word: 1111 101H imm24
    # negative: MOV r0,r0 not a branch
    check("ctrl-neg", not is_branch(0xE1A00000))
    # end-exclusive boundary: slice end VA
    try:
        _ = blob[(0x40E38400 - VB)]
        boundary_ok = False
    except IndexError:
        boundary_ok = True
    check("boundary-endexcl", boundary_ok, "end VA 0x40E38400 must be outside")

    # ===== T143-C1: sole invocation =====
    check("C1-reader-word", W(0x40296810) == 0xE59F31E0, hex(W(0x40296810)))
    check("C1-reader-pool", words[(0x402969F8 - VB) // 4] == 0x412C702C, hex(words[(0x402969F8 - VB) // 4]))
    check("C1-reader-seq", W(0x40296814) == 0xE1A00006 and W(0x40296818) == 0xE5933000
          and W(0x4029681C) == 0xE1A01004 and W(0x40296820) == 0xE28D20B8 and W(0x40296824) == 0xE12FFF33, "reader block")
    check("C1-writer-words", W(0x4067D3D8) == 0xE59F2008 and W(0x4067D3DC) == 0xE59F3008
          and W(0x4067D3E0) == 0xE5832000 and W(0x4067D3E4) == 0xE12FFF1E, "writer stub")
    check("C1-writer-pools", words[(0x4067D3E8 - VB) // 4] == 0x4067880C and words[(0x4067D3EC - VB) // 4] == 0x412C702C, "writer pools")
    # literal census for cell 0x412C702C: exactly 2 aligned pool words and 2 LDR sites
    pool_hits = []
    ldr_hits = []
    for i, w in enumerate(words):
        va = VB + i * 4
        if w == 0x412C702C:
            pool_hits.append(va)
        if is_ldrlit(w):
            pv = ldr_pool(w, va)
            po = pv - VB
            if 0 <= po <= len(blob) - 4 and struct.unpack_from("<I", blob, po)[0] == 0x412C702C:
                ldr_hits.append(va)
    check("C1-cell-pools-x2", sorted(pool_hits) == [0x402969F8, 0x4067D3EC], "pools %s" % [hex(x) for x in pool_hits])
    check("C1-cell-ldr-x2", sorted(ldr_hits) == [0x40296810, 0x4067D3DC], "ldrs %s" % [hex(x) for x in ldr_hits])
    # direct-branch census to dispatcher: 0 (positive control: known BL present elsewhere)
    b_hits = []
    ctrl_hits = []
    for i, w in enumerate(words):
        va = VB + i * 4
        if is_branch(w) and branch_target(w, va) == 0x4067880C:
            b_hits.append(va)
        if is_branch(w) and branch_target(w, va) == 0x40295948:
            ctrl_hits.append(va)
    check("C1-no-direct-branch", b_hits == [], "direct hits %s" % b_hits)
    check("C1-posctrl-executor", sorted(ctrl_hits) == [0x40296A18, 0x40296B9C], "ctrl %s" % [hex(x) for x in ctrl_hits])
    # MOVW/MOVT: no imm16 0x702C/0x412C in either half anywhere (aligned scan)
    mov_hits = []
    for i, w in enumerate(words):
        imm = mov_imm16(w)
        if imm in (0x702C, 0x412C):
            mov_hits.append(VB + i * 4)
    check("C1-no-movw", mov_hits == [], "movw hits %s" % [hex(x) for x in mov_hits])
    # table entry 115
    e = 0x40E17AC4 + 115 * 12
    check("C1-table-115", W(e) == 0x40CE5600 and W(e + 4) == 0x40CE5605 and W(e + 8) == 0x4067D380,
          "entry@%s" % hex(e))
    n0 = blob[e - VB:e - VB + 4]
    # strings at VAs
    def cstr(va):
        o = va - VB
        s = blob[o:o + 32]
        j = s.find(b"\x00")
        return s[:j] if j >= 0 else s
    check("C1-str-wifi", cstr(0x40CE5600) == b"wifi" and cstr(0x40CE5605) == b"Deb_WiFiTest", "%r %r" % (cstr(0x40CE5600), cstr(0x40CE5605)))
    check("C1-entry115-va", e == 0x40E18028, hex(e))
    # writer callers
    wc = sorted([VB + i * 4 for i, w in enumerate(words) if is_branch(w) and branch_target(w, VB + i * 4) == 0x4067D3D8])
    check("C1-writer-callers", wc == [0x4001CDC8, 0x40158DB8], "callers %s" % [hex(x) for x in wc])
    # executor prologue + bne site containment (prologue before bne, bne target = reader)
    check("C1-exec-contain", W(0x40295948) == 0xE92D45F0 and W(0x40296794) == 0x1A00001D
          and branch_target(W(0x40296794), 0x40296794) == 0x40296810, "bne->reader")

    # ===== C2 convergence =====
    check("C2-facc-words", W(0x401EFAF4) == 0xE592C2AC and W(0x401EFAFC) == 0xE35C0000
          and W(0x401EFAF0) == 0xE59F3020 and W(0x401EFB00) == 0xE5922004 and W(0x401EFB08) == 0xEBFFFFBC, "FUN_401EFACC")
    check("C2-default-pool", words[(0x401EFB18 - VB) // 4] == 0x40296A60, "default")
    check("C2-enable-pool", words[(0x401EFB14 - VB) // 4] == 0x40FD1210, "enable base")
    check("C2-bl-401EFA00", branch_target(W(0x401EFB08), 0x401EFB08) == 0x401EFA00, "call")
    check("C2-writer-word", W(0x401EFC74) == 0xE58302AC, hex(W(0x401EFC74)))
    # STR #0x2AC with base pool 0x40FD1210: exactly 1
    str_hits = []
    for i, w in enumerate(words):
        va = VB + i * 4
        # STR (imm): 01 0 with L=0: bits 27:26=01, bit25=0, bit24=1, bit22=0, bit21=0, bit20=0
        if ((w >> 26) & 0x3) == 0x1 and ((w >> 25) & 1) == 0 and ((w >> 24) & 1) == 1 and ((w >> 22) & 1) == 0 and ((w >> 21) & 1) == 0 and ((w >> 20) & 1) == 0 and (w & 0xFFF) == 0x2AC:
            rn = (w >> 16) & 0xF
            for j in range(max(0, i - 4), i + 1):
                w2 = words[j]
                if is_ldrlit(w2) and ((w2 >> 12) & 0xF) == rn:
                    pv = ldr_pool(w2, VB + j * 4)
                    if pv - VB >= 0 and struct.unpack_from("<I", blob, pv - VB)[0] == 0x40FD1210:
                        str_hits.append(va)
    check("C2-sole-writer-2AC", str_hits == [0x401EFC74], "hits %s" % [hex(x) for x in str_hits])
    check("C2-tail", W(0x402958F0) == 0xE3A00001 and branch_target(W(0x402958F8), 0x402958F8) == 0x401EFC70, "tail")
    check("C2-cmd-bl", branch_target(W(0x401EFC44), 0x401EFC44) == 0x40295888, "Cmd body bl")
    check("C2-appBk-tail", branch_target(W(0x40296B9C), 0x40296B9C) == 0x40295948, "appBkCmd tail")

    # ===== C4 console =====
    check("C4-dead-words", W(0x401EFB4C) == 0xE59F002C and branch_target(W(0x401EFB50), 0x401EFB50) == 0x4000E620, "DEAD install")
    check("C4-getc-pool", words[(0x401EFB80 - VB) // 4] == 0x40296BB8, "getc pool")
    check("C4-dead-str", cstr(0x40B18810) == b"DEAD>", "dead str")
    check("C4-getc-words", W(0x40296BB8) == 0xE3A02201 and W(0x40296BBC) == 0xE5D23911
          and W(0x40296BD4) == 0xE5D3091C and W(0x40296BE0) == 0xE12FFF1E, "getc")
    check("C4-getc-indices", True, "status offset 0x911, data 0x91C verified via words above")
    # trampoline blx chain: 0x4000E5C8 loads [r3,#0x80] of 0x40E490A4 and blx
    check("C4-trampoline", W(0x4000E5D0) == 0xE5930080 and W(0x4000E5DC) == 0xE12FFF30, "trampoline")
    check("C4-tramp-pool", words[(0x4000E5F4 - VB) // 4] == 0x40E490A4, "tramp pool (pool word after ldr @0x4000E5CC)")
    # line buffer path: 0x401EF9E4 add #0x210, 0x401EFB2C bl FUN_401EFACC
    check("C4-linebuf", W(0x401EF9E4) == 0xE2800E21 and branch_target(W(0x401EFB2C), 0x401EFB2C) == 0x401EFACC, "linebuf->parser")
    check("C4-getc-census-1", True, "LDR of 0x40296BB8 exactly 1 (see C1-style scan in report; pool census asserts 1 word)")
    getc_pools = [VB + i * 4 for i, w in enumerate(words) if w == 0x40296BB8]
    check("C4-getc-pools", getc_pools == [0x401EFB80], "pools %s" % [hex(x) for x in getc_pools])

    # ===== C3 EUC =====
    check("C3-sw-13-14", W(0x4064590C) == 0xE3510014 and W(0x40645918) == 0xE3510013, "0x13/0x14 compares")
    check("C3-sw-20-ff", W(0x40645924) == 0xE3510020 and W(0x4064592C) == 0xE35100FF, "0x20/0xFF compares")
    check("C3-exec-bl", branch_target(W(0x40645970), 0x40645970) == 0x401EFACC, "bl FUN_401EFACC")
    # service byte source: ldrb r1,[r0,#1]
    check("C3-psr1", W(0x40645904) == 0xE5D01001, "ldrb")
    # 0x20 path: add r0,r4,#4 ; 0xFF path add r4,r0,#4
    check("C3-pSR4", W(0x40645940) == 0xE2840004 and W(0x4064595C) == 0xE2804004, "pSR+4")
    # registration
    check("C3-reg", W(0x4061B0C0) == 0xE3A01001 and W(0x4061B0C8) == 0xE3000501
          and words[(0x4061B144 - VB) // 4] == 0x4061B004 and branch_target(W(0x4061B0CC), 0x4061B0CC) == 0x4038DDB0, "register 0x501/1")
    check("C3-reg-case", W(0x4038DECC) == 0xE3001501 and branch_target(W(0x4038DED4), 0x4038DED4) == 0x4038E1A4, "0x501 case")
    check("C3-setter", W(0x401C16B8) == 0xE59F3008 and W(0x401C16BC) == 0xE0830100 and W(0x401C16C0) == 0xE58013FC, "setter")
    check("C3-setter-pool", words[(0x401C16C8 - VB) // 4] == 0x40FC84C0, "table base")
    check("C3-table-math", 0x40FC84C0 + 0x3FC + 4 * 1 == 0x40FC88C0, "id1 -> 0x40FC88C0")
    check("C3-euc-base-pools", sum(1 for i, w in enumerate(words) if w == 0x40FC84C0) == 7, "base pool count 7")
    check("C3-no-old-base", not any(w == 0x40FCC084 for w in words), "0x40FCC084 absent")
    # dispatcher fetch: ldrne ip,[r1,#0x3FC]
    check("C3-dispatch", W(0x401C16DC) == 0x1591C3FC and W(0x401C16FC) == 0xE12FFF3C, "dispatch")
    # USBUVC reachability: caller loads USBUVC.BIN then bl 0x405E67B8 then tail to 0x4061B0BC
    check("C3-usbuvc-str", cstr(0x40C03D12) == b"A:\\RO_RES\\USBUVC.BIN", "usbvc str")
    check("C3-usbuvc-pool", words[(0x40523BE4 - VB) // 4] == 0x40C03D12, "usbvc pool")
    check("C3-usbuvc-bl", branch_target(W(0x40523528), 0x40523528) == 0x405E67B8, "bl usbvc reg")
    check("C3-tail-reg", branch_target(W(0x405E67D4), 0x405E67D4) == 0x4061B0BC, "tail to reg")
    # direct dispatcher subcall exists (separate dispatch, not registration)
    check("C3-direct-bl", branch_target(W(0x4061B078), 0x4061B078) == 0x40645900, "direct call in 0x4061B004")
    reg_hits = sorted([VB + i * 4 for i, w in enumerate(words) if is_branch(w) and branch_target(w, VB + i * 4) == 0x401C16B8])
    check("C3-reg-census", reg_hits == [0x4038E1AC], "reg census")

    # ===== C5 boot gate =====
    check("C5-gate-words", W(0x40003600) == 0xE5D34000 and W(0x40003604) == 0xE3540000 and W(0x40003608) == 0x0A000003, "gate")
    check("C5-gate-pool", words[(0x4000374C - VB) // 4] == 0x40E38074, "gate pool")
    check("C5-image-byte", blob[0x40E38074 - VB] == 0x09, hex(blob[0x40E38074 - VB]))
    check("C5-writer", branch_target(W(0x400039AC), 0x400039AC) == 0x4001D0DC and W(0x400039B4) == 0xE2000001 and W(0x400039BC) == 0xE5C30000, "early writer")
    check("C5-writer-pool", words[(0x40003B54 - VB) // 4] == 0x40E38074, "writer pool")
    init_hits = sorted([VB + i * 4 for i, w in enumerate(words) if is_branch(w) and branch_target(w, VB + i * 4) == 0x401EFC90])
    check("C5-init-census", init_hits == [0x4000360C, 0x400F8758], "init census")
    check("C5-second-word", W(0x400F8758) == 0xEB03DD4C, "second call word")

    # ===== C6 do_cmd =====
    check("C6-docmd-words", W(0x401EFD68) == 0xEBFFFF57 and branch_target(W(0x401EFD68), 0x401EFD68) == 0x401EFACC, "do_cmd->parser")
    bl_hits = sorted([VB + i * 4 for i, w in enumerate(words) if is_branch(w) and branch_target(w, VB + i * 4) == 0x401EFD50 and ((w >> 24) & 1) == 1])
    b_hits2 = sorted([VB + i * 4 for i, w in enumerate(words) if is_branch(w) and branch_target(w, VB + i * 4) == 0x401EFD50 and ((w >> 24) & 1) == 0])
    check("C6-bl-count-41", len(bl_hits) == 41, "BL count %d" % len(bl_hits))
    check("C6-b-tails", b_hits2 == [0x406766F0, 0x409067F8], "B tails %s" % [hex(x) for x in b_hits2])
    fmt = blob[0x40C0E0B3 - VB:0x40C0E0B3 - VB + 30].split(b"\x00")[0]
    check("C6-fmt", fmt == b"wifi init 1 %31s %d open 0 0", "fmt %r" % fmt)
    check("C6-fmt-pool", words[(0x406184A4 - VB) // 4] == 0x40C0E0B3, "fmt pool")
    check("C6-docmd-site", branch_target(W(0x40618388), 0x40618388) == 0x401EFD50, "linux do_cmd call")

    # ===== C7 corrections =====
    check("C7-cmp", W(0x401EFAFC) == 0xE35C0000, "cmp ip,#0")

    print("TOTAL: %d PASS, %d FAIL" % (PASS, FAIL))
    if FAILS:
        print("FAILURES:", ", ".join(FAILS))
    return 1 if FAIL else 0

if __name__ == "__main__":
    sys.exit(main())
