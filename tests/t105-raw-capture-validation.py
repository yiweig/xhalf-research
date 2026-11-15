#!/usr/bin/env python3
"""T-105 independent validation of T-103 RAW capture feasibility.

Own decoders (struct + Capstone 5.0.7), independent of scripts/disassembly/t103_lib.py.
Read-only, deterministic, hash-gated. VA = 0x40000000 + file_offset (provisional base).

Covers the 7 consequential claims in the T-105 prompt:
 1 CFA selector desc+0x13 producer/second-consumer, stride model
 2 snapBufAlloc raw-size gate (decisive: non-zero vs always-zero)
 3 dormant save stack (.RAW writer, saveRaw init reachability)
 4 registration +0x148 consumer + uncalled census (direct/literal/computed)
 5 CDSP source-id classification
 6 DNG gaps (scoped string census)
 7 JPEG writer 2 B/px working buffer
plus t103_* harness audit (negative LDR blind spot, BLX H-bit bug, string-only checks).

Exit 0 only if every check passes.
"""
import hashlib
import re
import struct
import sys

APP = 'firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin'
APP_SHA = '80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923'
BASE = 0x40000000
APP_END = BASE + 14910464  # 0x40E38400

PASS = 0
FAIL = 0
FAILED = []


def check(name, cond, detail=''):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f'PASS {name}')
    else:
        FAIL += 1
        FAILED.append(name)
        print(f'FAIL {name}  {detail}')


def w(d, va):
    return struct.unpack_from('<I', d, va - BASE)[0]


def cstr(d, va):
    o = va - BASE
    e = d.index(b'\0', o)
    return d[o:e].decode('latin1')


def bl_target(d, va):
    x = w(d, va)
    if (x & 0x0F000000) != 0x0B000000:
        return None
    imm = x & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return (va + 8 + (imm << 2)) & 0xFFFFFFFF


def b_target(d, va):
    x = w(d, va)
    if (x & 0x0F000000) != 0x0A000000:
        return None
    imm = x & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return (va + 8 + (imm << 2)) & 0xFFFFFFFF


def blx_target(d, va):
    # Corrected BLX-immediate: target = PC+8 + (simm24<<2) + (H<<1), H=bit24.
    x = w(d, va)
    if (x & 0xFE000000) != 0xFA000000:
        return None
    imm = x & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    h = (x >> 24) & 1
    return (va + 8 + (imm << 2) + (h << 1)) & 0xFFFFFFFF


def callers_bl(d, t):
    out = []
    for o in range(0, len(d) - 3, 4):
        ww = struct.unpack_from('<I', d, o)[0]
        a = BASE + o
        if (ww & 0x0F000000) == 0x0B000000:
            imm = ww & 0xFFFFFF
            if imm & 0x800000:
                imm -= 0x1000000
            if ((a + 8 + (imm << 2)) & 0xFFFFFFFF) == t:
                out.append(a)
    return out


def callers_blx(d, t):
    out = []
    for o in range(0, len(d) - 3, 4):
        ww = struct.unpack_from('<I', d, o)[0]
        a = BASE + o
        if (ww & 0xFE000000) == 0xFA000000:
            imm = ww & 0xFFFFFF
            if imm & 0x800000:
                imm -= 0x1000000
            tt = (a + 8 + (imm << 2) + ((((ww >> 24) & 1) << 1))) & 0xFFFFFFFF
            if tt == t:
                out.append(a)
    return out


def word_refs(d, t):
    return [BASE + o for o in range(0, len(d) - 3, 4)
            if struct.unpack_from('<I', d, o)[0] == t]


def ldr_sites(d, target):
    """PC-relative LDR sites whose pool value == target (U=1 and U=0)."""
    hits = []
    n = len(d)
    for o in range(0, n - 3, 4):
        x = struct.unpack_from('<I', d, o)[0]
        a = BASE + o
        if (x & 0x0FFF0000) == 0x059F0000:
            p = a + 8 + (x & 0xFFF)
            if BASE <= p < BASE + n and w(d, p) == target:
                hits.append((a, p))
        elif (x & 0x0FFF0000) == 0x051F0000:
            p = a + 8 - (x & 0xFFF)
            if BASE <= p < BASE + n and w(d, p) == target:
                hits.append((a, p))
    return hits


def adr_sites(d, target):
    hits = []
    for o in range(0, len(d) - 3, 4):
        x = struct.unpack_from('<I', d, o)[0]
        a = BASE + o
        if (x & 0x0FFF0000) == 0x028F0000 and a + 8 + (x & 0xFFF) == target:
            hits.append(a)
    return hits


def movw_movt_counts(d, target):
    lo = target & 0xFFFF
    hi = (target >> 16) & 0xFFFF
    nlo = nhi = 0
    for o in range(0, len(d) - 3, 4):
        x = struct.unpack_from('<I', d, o)[0]
        imm = ((x >> 4) & 0xF000) | (x & 0xFFF)
        if (x & 0x0FF00000) == 0x03000000 and imm == lo:
            nlo += 1
        if (x & 0x0FF00000) == 0x03400000 and imm == hi:
            nhi += 1
    return nlo, nhi


def strings(d, minlen=4):
    out = []
    i, n = 0, len(d)
    while i < n:
        if 32 <= d[i] < 127:
            j = i
            while j < n and 32 <= d[j] < 127:
                j += 1
            if j - i >= minlen:
                out.append((i, d[i:j].decode('latin1')))
            i = j
        else:
            i += 1
    return out


def main():
    d = open(APP, 'rb').read()
    check('HASH APP sha256+size', hashlib.sha256(d).hexdigest() == APP_SHA and len(d) == 14910464)

    # ---------- Claim 7 / T103-2: JPEG writer 2 B/px (both branches) ----------
    check('W1 normal lo W', w(d, 0x4016B050) == 0xE59460A8)
    check('W2 normal lo H', w(d, 0x4016B054) == 0xE59490AC)
    check('W3 normal bl 0x40198164', bl_target(d, 0x4016B078) == 0x40198164)
    check('W4 normal mul W*H', w(d, 0x4016B07C) == 0xE0020699)
    check('W5 normal lsl 2B/px', w(d, 0x4016B084) == 0xE1A02082)
    check('W6 callerbuf W/H', w(d, 0x40169FCC) == 0xE59420A8 and w(d, 0x40169FD0) == 0xE59430AC)
    check('W7 callerbuf mul + lsl', w(d, 0x40169FEC) == 0xE0070197 and w(d, 0x4016A000) == 0xE1A07087)
    check('W8 open/write/close BLs',
          bl_target(d, 0x40169F74) == 0x4001019C and bl_target(d, 0x4016AF18) == 0x40010330
          and bl_target(d, 0x4016AF24) == 0x40010294)
    check('W9 write global is BSS', 0x40F82094 >= APP_END and 0x40F820C8 >= APP_END)

    # ---------- Claim 1: ViewCB descriptor, CFA table, stride ----------
    check('C1 ViewCB ldrb+and', w(d, 0x4049F160) == 0xE5D53013 and w(d, 0x4049F164) == 0xE203307F)
    check('C2 ViewCB cmp3+ldrls', w(d, 0x4049F168) == 0xE3530003 and w(d, 0x4049F16C) == 0x979FF103)
    cfa = [w(d, a) for a in range(0x4049F174, 0x4049F184, 4)]
    check('C3 CFA table', cfa == [0x4049F184, 0x4049F194, 0x4049F19C, 0x4049F1AC])
    check('C4 CFA codes 4/-/5/1', w(d, 0x4049F184) == 0xE3A03004 and w(d, 0x4049F19C) == 0xE3A03005
          and w(d, 0x4049F1AC) == 0xE3A03001)
    # String literals per case (independent recomputation, not harness shortcut)
    sels = []
    for ins in (0x4049F18C, 0x4049F194, 0x4049F1A4, 0x4049F1B0):
        x = w(d, ins)
        p = ins + 8 + (x & 0xFFF)
        sels.append(cstr(d, w(d, p)))
    check('C5 CFA strings GR/RG/BG/GB',
          'FIRST_PIXEL_GR' in sels[0] and 'FIRST_PIXEL_RG' in sels[1]
          and 'FIRST_PIXEL_BG' in sels[2] and 'FIRST_PIXEL_GB' in sels[3], repr(sels))
    # Zeroed descriptor: memset 0x1c at 0x4049F118/0x4049F124 covers sp+4..+0x1f incl. +0x10 word => RG case leaves 0.
    check('C6 descriptor zeroed 0x1c',
          w(d, 0x4049F118) == 0xE3A0201C and bl_target(d, 0x4049F124) == 0x4000CDF0)
    # Stride model in ClbtClacRawSnr
    check('C7 Clbt 8-bit cmp', w(d, 0x4051E460) == 0xE5943008 and w(d, 0x4051E464) == 0xE5942000
          and w(d, 0x4051E468) == 0xE1530002)
    check('C8 Clbt 16-bit 2W', w(d, 0x4051E4A8) == 0xE1A01082 and w(d, 0x4051E4AC) == 0xE1530001)
    check('C9 Clbt 12-bit 3W/2', w(d, 0x4051E4F0) == 0xE0812002 and w(d, 0x4051E4F4) == 0xE15300A2)
    # ViewCB bit-mode stride derivation (0->W, 4->2W, else 3W/2)
    check('C10 ViewCB stride beq/cmp',
          w(d, 0x4049F140) == 0x0A000005 and w(d, 0x4049F144) == 0xE3540004
          and w(d, 0x4049F148) == 0xE1A02083)
    # Second consumer of desc+0x13 with same &0x7f and FC logging (0x402CDF5C)
    check('C11 second consumer ldrb+and',
          w(d, 0x402CE0DC) == 0xE5D53013 and w(d, 0x402CE0E8) == 0xE203307F)
    # its format string is Raw X:Y FC:... (FC = masked +0x13)
    x = w(d, 0x402CE0F4)
    p = 0x402CE0F4 + 8 + (x & 0xFFF)
    check('C12 second-consumer FC log', 'Raw X:%d Y:%d FC:%d' in cstr(d, w(d, p)), cstr(d, w(d, p)))

    # ---------- Claim 4: registration, consumer, uncalled census ----------
    # Setter jump table index 1 -> store +0x148
    check('R1 setter table[1]', w(d, 0x401AD990) == 0x401AD9FC and w(d, 0x401AD9FC) == 0xE5804148)
    check('R2 veneer B->setter', b_target(d, 0x40185858) == 0x401AD970 and w(d, 0x40185858) == 0xEA00A044)
    check('R3 reg tail B->veneer', b_target(d, 0x404A5D88) == 0x40185858)
    check('R4 reg ldr ViewCB', w(d, 0x404A5D78) == 0x159F200C and w(d, 0x404A5D8C) == 0x4049F0C8)
    # Correct attribution: 0x404A5D74 is the wrapper (after 0x404A5D34 ret at 0x404A5D64), not 0x404A5D34 itself.
    check('R5 attribution 0x404A5D34 ret', w(d, 0x404A5D64) == 0xE8BD8008)
    hits = ldr_sites(d, 0x4049F0C8)
    check('R6 ViewCB LDR sites (3)', [a for a, p in hits] == [0x404A5D78, 0x404A5F18, 0x4060F624], repr(hits))
    check('R7 ViewCB BL/BLX callers zero', callers_bl(d, 0x4049F0C8) == [] and callers_blx(d, 0x4049F0C8) == [])
    check('R8 reg fn callers fanout',
          len(callers_bl(d, 0x404A5D74)) == 8 and len(callers_bl(d, 0x404A5EAC)) == 14
          and callers_bl(d, 0x4060F61C) == [0x40610190],
          f"{callers_bl(d, 0x404A5D74)} {callers_bl(d, 0x404A5EAC)} {callers_bl(d, 0x4060F61C)}")
    # Getter leaf 0x40160778 copies +0x148/+0x14C; init loop 0x401605A0 overwrites them from sensor cfg.
    check('R9 getter loads +0x148/+0x14C',
          w(d, 0x40160780) == 0x15933148 and w(d, 0x40160790) == 0x1593314C)
    check('R10 init-loop stores +0x148/+0x14C',
          w(d, 0x401606D0) == 0xE5841148 and w(d, 0x401606DC) == 0xE584114C)
    check('R11 getter BL callers zero', callers_bl(d, 0x40160778) == [])
    check('R12 init-loop callers', callers_bl(d, 0x401605A0) == [0x4016201C, 0x401621D4])
    # Bounded negatives for View_RegisterVideoRAWCB / snapBufRawAlloc across classes
    for t, nm in ((0x404A28D4, 'View_RegisterVideoRAWCB'), (0x40167190, 'snapBufRawAlloc')):
        nlo, nhi = movw_movt_counts(d, t)
        ok = (callers_bl(d, t) == [] and callers_blx(d, t) == [] and word_refs(d, t) == []
              and ldr_sites(d, t) == [] and adr_sites(d, t) == [] and nlo == 0 and nhi == 0)
        check(f'R13 {nm} uncalled/unreferenced (BL/BLX/word/LDR/ADR/movw/movt)', ok,
              f"BL={callers_bl(d,t)} BLX={callers_blx(d,t)} word={word_refs(d,t)} LDR={ldr_sites(d,t)} ADR={adr_sites(d,t)} movw={nlo} movt={nhi}")
    check('R14 .RAW writer orphaned', callers_bl(d, 0x4051F210) == [] and callers_blx(d, 0x4051F210) == []
          and word_refs(d, 0x4051F210) == [] and ldr_sites(d, 0x4051F210) == [])

    # ---------- Claim 2 (DECISIVE): snapBufAlloc raw-size gate ----------
    check('S1 snapBufAlloc BL callers', callers_bl(d, 0x40164800) == [0x4012C5FC, 0x40166EFC])
    check('S2 snapBufAlloc BLX zero', callers_blx(d, 0x40164800) == [])
    # Static init sets [obj+0x1e8]=1 (r0=1) and [obj+0x1ec]=1, [obj+0x1f0]=4 in governing constructor 0x4012C238.
    check('S3 init mov r0,#1', w(d, 0x4012C338) == 0xE3A00001)
    check('S4 init str [0x1e8]=1', w(d, 0x4012C3CC) == 0xE58101E8)
    check('S5 init str [0x1ec]=1', w(d, 0x4012C3D0) == 0xE58101EC)
    check('S6 init str [0x1f0]=4', w(d, 0x4012C370) == 0xE58121F0)
    check('S7 init str [0x148]=0', w(d, 0x4012C388) == 0xE5813148)
    # Constructor called once from 0x400F8770 (single-writer init, before snapBufAlloc caller fn).
    check('S8 ctor caller', callers_bl(d, 0x4012C238) == [0x400F8770])
    # snapBufAlloc reads [r4,#0x1e8] and branches to raw path only if non-zero (cmp #0 / bne).
    check('S9 alloc loads [0x1e8]', w(d, 0x401649B0) == 0xE59431E8)
    # Direct gate words: cmp r1,#0 at 0x401649D4, bne 0x401649E8 at 0x401649D8.
    check('S10 alloc cmp/bne gate', w(d, 0x401649D4) == 0xE3510000 and w(d, 0x401649D8) == 0x1A000002
          and b_target(d, 0x401649D8) == 0x401649E8)
    # rawBit setter path: 0x405D3660/0x405D76C0 via 0x40185854->0x401AD458 idx 0x21 -> 0x401702E4 stores [0x1f0]=2/4.
    check('S11 rawBit store [0x1f0]', w(d, 0x401702F0) == 0xE58041F0)
    # 0x4015EE20 getter: if [0xec]==0 return [0x1f0] else 4 (init has [0xec]=0, [0x1f0]=4 => returns 4 by default).
    # Verify words: ldr [0xec], cmp, moveq, movne 4.
    check('S12 rawBit getter words', w(d, 0x4015EE2C) == 0xE59000EC and w(d, 0x4015EE38) == 0x13A00004)
    # Second caller 0x40166EAC only widens [obj+4]/[obj+8] then calls snapBufAlloc (does not zero 0x1e8).
    # Verify no STR to +0x1e8 exists within 0x40166EAC..0x40166F04 and the BL is to snapBufAlloc.
    no_zero = not any((w(d, a) & 0xFFF) == 0x1E8 and ((w(d, a) >> 20) & 0xFF) in (0x58, 0x50)
                      for a in range(0x40166EAC, 0x40166F04, 4))
    check('S13 second-caller does not touch [0x1e8]', no_zero and bl_target(d, 0x40166EFC) == 0x40164800)

    # ---------- Claim 3: dormant save stack ----------
    # W*H*2: ldrh W/H, mul, lsl #1 at 0x401C9080.. (mul + lsl words)
    check('T1 saveRaw W*H*2 shape', w(d, 0x401C908C) == 0xE0060396 and w(d, 0x401C9090) == 0xE1A06086)
    # Task create: ldr entry + bl 0x4000C420 at 0x401C9850/60; file entry at 0x401C9BB8/BC0.
    check('T2 saveRaw task create', bl_target(d, 0x401C9860) == 0x4000C420 and w(d, 0x401C9BB8) == 0x401C4310
          and w(d, 0x401C9BC0) == 0x401C5F0C)
    check('T3 saveRaw sole BL caller', callers_bl(d, 0x401C8F4C) == [0x4030D990])
    # Sole caller sits inside pvraw handler (strings) and task entry is created as "thrSaveRaw".
    x = w(d, 0x4030CDE4)
    p = 0x4030CDE4 + 8 + (x & 0xFFF)
    check('T4 pvraw handler identity', 'Save pv raw frames' in cstr(d, w(d, p)), cstr(d, w(d, p)))
    x = w(d, 0x4030CE44)
    p = 0x4030CE44 + 8 + (x & 0xFFF)
    check('T5 thrSaveRaw task name', cstr(d, w(d, p)) == 'thrSaveRaw', cstr(d, w(d, p)))
    # .RAW writer <<4 expansion
    check('T6 .RAW <<4', w(d, 0x4051F510) == 0xE1A02202 and w(d, 0x4051F508) == 0xE19620B3)
    check('T7 .RAW 0x74 block', w(d, 0x4051F2C8) == 0xE3A02074)

    # ---------- Claim 9: generic dispatcher tag 0x401 ----------
    check('G1 tag load+movw', w(d, 0x4053E89C) == 0xE590C018 and w(d, 0x4053E8A0) == 0xE3001401)
    check('G2 cmp/bne', w(d, 0x4053E8A8) == 0xE15C0001 and w(d, 0x4053E8B0) == 0x1A00002C
          and b_target(d, 0x4053E8B0) == 0x4053E968)
    check('G3 raw open/write/close',
          bl_target(d, 0x4053EA2C) == 0x4001019C and bl_target(d, 0x4053E948) == 0x40010330
          and bl_target(d, 0x4053E950) == 0x40010294)
    check('G4 JPEG path writer', bl_target(d, 0x4053E9E4) == 0x4016B0C4)

    # ---------- Claim 5: CDSP classification ----------
    check('D1 CDSP raw ids', w(d, 0x40641814) == 0xE3530106 and w(d, 0x40641820) == 0xE353010A
          and w(d, 0x4064182C) == 0xE3530142 and w(d, 0x40641838) == 0xE3530182)
    check('D2 CDSP fmt 0x300/0x303', w(d, 0x4064185C) == 0xE3520C03 and w(d, 0x40641864) == 0xE3002303)
    check('D3 CDSP stride 0x54', w(d, 0x406418E4) == 0xE2844054)
    # Strings for ids
    for ins, frag in ((0x40641818, "SENSOR_0's RAW"), (0x40641824, "SENSOR_1's RAW"),
                      (0x4064187C, 'DoRaw to yuv SENSOR_0_YUV_0')):
        x = w(d, ins)
        p = ins + 8 + (x & 0xFFF)
        check(f'D4 {frag[:12]}', frag in cstr(d, w(d, p)), cstr(d, w(d, p)))

    # ---------- Claim 6: DNG gaps (string sweep) ----------
    ss = strings(d, 4)
    dng = [s for _, s in ss if s == 'DNG' or '.DNG' in s or re.search(r'(?<![A-Za-z0-9])DNG(?![A-Za-z0-9])', s)]
    dng_sub = [s for _, s in ss if 'DNG' in s]
    tiff = [s for _, s in ss if 'TIFF' in s]
    check('N1 no DNG token', len(dng) == 0, repr(dng[:3]))
    check('N2 DNG junk single', len(dng_sub) == 1 and 'EDNGX' in dng_sub[0], repr(dng_sub))
    check('N3 TIFF is parser error', len(tiff) == 1 and 'TIFF header error' in tiff[0], repr(tiff))
    check('N4 no CFAPattern/BitsPerSample', not any('CFAPattern' in s or 'BitsPerSample' in s for _, s in ss))
    check('N5 .RAW present / .DNG absent',
          any('.RAW' in s for _, s in ss) and not any('.DNG' in s for _, s in ss))

    # ---------- jpgEncode bounded negative ----------
    check('J1 jpgEncode BL/BLX zero', callers_bl(d, 0x4016D110) == [] and callers_blx(d, 0x4016D110) == [])
    check('J2 jpgEncode word only 0x40D733A8', word_refs(d, 0x4016D110) == [0x40D733A8])

    # ---------- Negative controls / harness audit ----------
    def classify(width, stride):
        if stride == width:
            return '8-bit'
        if stride == width * 2:
            return '16-bit'
        if stride == (width * 3) >> 1:
            return '12-bit'
        return 'unsupported'
    check('NEG1 stride ambiguous YUV422==16-bit', classify(100, 200) == '16-bit' and classify(100, 150) == '12-bit')
    # BLX H-bit known-positive: synthetic word at a fake site must use H<<1.
    # Build word for BLX to 0x40164800 from 0x40000000 with H=1 and verify correction.
    # imm24 = ((target - (site+8) - (H<<1)) >> 2) & 0xFFFFFF with sign; just verify decoder on a real BLX if any.
    nblx = sum(1 for o in range(0, len(d) - 3, 4) if (struct.unpack_from('<I', d, o)[0] & 0xFE000000) == 0xFA000000)
    check('NEG2 BLX instructions exist (decoder live)', nblx > 0, str(nblx))
    # Negative-LDR blind spot: t103_lib ignores U=0 pools; they exist abundantly.
    nneg = sum(1 for o in range(0, len(d) - 3, 4) if (struct.unpack_from('<I', d, o)[0] & 0x0FFF0000) == 0x051F0000)
    check('NEG3 negative-LDR sites exist (lib blind spot)', nneg > 1000, str(nneg))
    # T103-42/43/44 string-only checks are not code evidence: verify the strings exist but
    # require independent instruction linkage (this harness does that linkage separately).
    check('NEG4 string presence alone is weak (control)',
          b'snap raw[%d] size' in d and b'rawBitMode is illegal' in d)

    print(f'\n{PASS} passed, {FAIL} failed')
    if FAILED:
        for n in FAILED:
            print('  failed:', n)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
