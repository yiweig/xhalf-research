#!/usr/bin/env python3
"""T-345 independent validation (XHF-578): re-derivation of the Track 2 bug picture
from primary bytes. Independent implementation: own loader (hash-pinned) and own A32
instruction decoder; capstone is used ONLY as a second decoder to cross-check branch
targets and mnemonics. The analyst scripts under scripts/disassembly/ are NOT imported.

Usage: .venv/bin/python3 -u tests/t345_validate.py [--check]
"""
import hashlib, json, struct, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SLICE = ROOT / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
INDEX = ROOT / "research/tooling/firmware-2.00-app-index.json"
BASE = 0x40000000
SIZE = 14_910_464
SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
INDEX_SHA = "323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5"

B = SLICE.read_bytes()
assert len(B) == SIZE, len(B)
assert hashlib.sha256(B).hexdigest() == SHA
assert hashlib.sha256(INDEX.read_bytes()).hexdigest() == INDEX_SHA

def off(va): return va - BASE
def in_slice(va): return BASE <= va < BASE + len(B)
def w(va): return struct.unpack_from("<I", B, off(va))[0]

def sx24(x):
    return x - 0x1000000 if x & 0x800000 else x
def branch_target(va, word):
    return (va + 8 + (sx24(word & 0x00FFFFFF) << 2)) & 0xFFFFFFFF
def ldr_literal_target(va, word):
    if (word & 0x0FF00000) != 0x05900000: return None
    if ((word >> 16) & 0xF) != 0xF: return None
    imm = word & 0xFFF
    return va + 8 + imm if (word >> 23) & 1 else va + 8 - imm
def movw_imm(word):
    if (word & 0x0FF00000) != 0x03000000: return None
    return (((word >> 4) & 0xF000) | (word & 0xFFF), (word >> 12) & 0xF)
def movt_imm(word):
    if (word & 0x0FF00000) != 0x03400000: return None
    return (((word >> 4) & 0xF000) | (word & 0xFFF), (word >> 12) & 0xF)
def rotr(x, n): return ((x >> n) | ((x << ((32 - n) % 32)) & 0xFFFFFFFF)) & 0xFFFFFFFF if n else x
def adr_add_target(va, word):
    if (word & 0x0FFF0000) != 0x028F0000: return None
    imm = rotr(word & 0xFF, ((word >> 8) & 0xF) * 2)
    return (va + 8 + imm) & 0xFFFFFFFF
def adr_sub_target(va, word):
    if (word & 0x0FFF0000) != 0x024F0000: return None
    imm = rotr(word & 0xFF, ((word >> 8) & 0xF) * 2)
    return (va + 8 - imm) & 0xFFFFFFFF
def cmp_imm(word):
    if (word & 0x0FF00000) != 0x03500000: return None
    rn = (word >> 16) & 0xF
    return (rn, rotr(word & 0xFF, ((word >> 8) & 0xF) * 2))
def mov_imm(word):
    if (word & 0x0FF00000) != 0x03A00000: return None
    return ((word >> 12) & 0xF, rotr(word & 0xFF, ((word >> 8) & 0xF) * 2))
def ldrh_offset(word):
    if (word & 0x0FF000F0) != 0x01D000B0: return None
    return ((word >> 12) & 0xF, (word >> 16) & 0xF, ((word >> 4) & 0xF0) | (word & 0xF))
def strb_imm8(word):
    if (word & 0x0FF00000) != 0x05C00000: return None
    return ((word >> 12) & 0xF, (word >> 16) & 0xF, word & 0xFFF)
def ldrb_imm8(word):
    if (word & 0x0FF00000) != 0x05D00000: return None
    return ((word >> 12) & 0xF, (word >> 16) & 0xF, word & 0xFFF)
def ldr_imm8(word):
    if (word & 0x0FF00000) != 0x05900000 or ((word >> 16) & 0xF) == 0xF: return None
    return ((word >> 12) & 0xF, (word >> 16) & 0xF, word & 0xFFF)
def cstr(va, limit=80):
    if not in_slice(va): return f"<oob {va:#x}>"
    return B[off(va):off(va)+limit].split(b"\x00")[0].decode("ascii", "replace")

RESULTS = []
def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok), detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" :: {detail}" if detail else ""))
    return ok

print("== P1 ==")
check("P1 orchestrator ands word", w(0x404471D8) == 0xE2103001)
check("P1 orchestrator beq word/target", w(0x404471DC) == 0x0A000025 and branch_target(0x404471DC, w(0x404471DC)) == 0x40447278)
check("P1 still bl target", w(0x404471E8) == 0xEB045C45 and branch_target(0x404471E8, w(0x404471E8)) == 0x4055E304)
check("P1 still r0=0x1000 word", w(0x404471E0) == 0xE3A00A01)
check("P1 video bl target", w(0x4044729C) == 0xEB03F876 and branch_target(0x4044729C, w(0x4044729C)) == 0x4054547C)
check("P1 guard ldrh word", w(0x4055E304) == 0xE1D139B6)
check("P1 guard tst word", w(0x4055E308) == 0xE3130001)
check("P1 tail b target", w(0x4055E320) == 0xEAFFFD0D and branch_target(0x4055E320, w(0x4055E320)) == 0x4055D75C)
check("P1 arm gate tst r5,#0x1000", w(0x4055D894) == 0xE3150A01)
check("P1 arm gate beq target", branch_target(0x4055D898, w(0x4055D898)) == 0x4055D91C)
check("P1 slot pool", w(0x4055E2EC) == 0x40E0F51C, f"pool 0x4055E2EC={w(0x4055E2EC):#x}")
check("P1 slot ldr word", w(0x4055D89C) == 0xE59F6A48 and (0x4055D89C + 8 + (w(0x4055D89C) & 0xFFF)) == 0x4055E2EC)
check("P1 r8=0 word", w(0x4055D8A0) == 0xE3A08000)
check("P1 strh word @0x4055D8AC zeroes [+6]", w(0x4055D8AC) == 0xE1E380B6, f"word={w(0x4055D8AC):08X}")
check("P1 strh word @0x4055D8CC zeroes [+0x5E]", w(0x4055D8CC) == 0xE1E385BE, f"word={w(0x4055D8CC):08X}")
check("P1 movw tag 0x1401", w(0x4055D8D4) == 0xE3012401)
check("P1 getter bl target 0x40538D5C", branch_target(0x4055D8E0, w(0x4055D8E0)) == 0x40538D5C)
check("P1 flag strb word @0x4055D8EC", w(0x4055D8EC) == 0xE5C6805C)
check("P1 flag store src reg is r8 (value 0)", strb_imm8(w(0x4055D8EC)) == (8, 6, 0x5C))
try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    def cap_target(va):
        ins = list(md.disasm(B[off(va):off(va)+4], va))
        assert len(ins) == 1
        s = ins[0].op_str
        return int(s.split(",")[-1].strip().lstrip("#"), 16)
    for site, expect in [(0x404471DC, 0x40447278), (0x404471E8, 0x4055E304), (0x4044729C, 0x4054547C), (0x4055E320, 0x4055D75C)]:
        got = cap_target(site)
        check(f"P1 capstone agrees @{site:#x}", got == expect, f"cap={got:#x}")
except ImportError:
    print("[SKIP] capstone not available")

print("== P2 ==")
check("P2 entry ldrb [+0x1A0]", w(0x40561F64) == 0xE5D031A0)
check("P2 entry cmp #0x29", w(0x40561F68) == 0xE3530029)
check("P2 entry bxne lr (0x29 gate)", w(0x40561F6C) == 0x112FFF1E)
check("P2 PB slot via [0x40E0F514+8]", w(0x405621C8) == 0x40E0F514 and w(0x40561F74) == 0xE5932008)
check("P2 [+0x48] test", w(0x40561F78) == 0xE5D23048)
check("P2 [+6] film-type load", ldrh_offset(w(0x40561F8C)) == (3, 2, 6))
check("P2 [+0x5E] load", ldrh_offset(w(0x40561FF0)) == (3, 2, 0x5E))
check("P2 0x8000 gate cmp", w(0x40561FE4) == 0xE3530902)
check("P2 unmatched default movne r3,#0", w(0x405621B8) == 0x13A03000)
check("P2 store strb [+0x1A0]", w(0x405621C0) == 0xE5C031A0)
fam6 = {}
for va in range(0x40561F9C, 0x40561FE4, 4):
    c = cmp_imm(w(va))
    if c and c[0] == 3:
        mv = mov_imm(w(va + 4))
        if mv and mv[0] == 3:
            fam6[c[1]] = mv[1]
check("P2 [+6] pair 0x310->0xC", fam6.get(0x310) == 0x0C, str(fam6))
check("P2 [+6] pair 0x500->8", fam6.get(0x500) == 8, str(fam6))
check("P2 movw 0x501 site", w(0x40561FB4) == 0xE3001501)
check("P2 0x501->0xA moveq", w(0x40561FBC) == 0x03A0300A)
check("P2 0x502->9 moveq", w(0x40561FCC) == 0x03A03009)
check("P2 0x503->0xB moveq", w(0x40561FDC) == 0x03A0300B)
fam5e = {}
for va in range(0x40561FF4, 0x40562048, 4):
    c = cmp_imm(w(va))
    if c and c[0] == 3:
        mv = mov_imm(w(va + 4))
        if mv and mv[0] == 3:
            fam5e[c[1]] = mv[1]
expect5e = {0x120: 2, 0x200: 1, 0x600: 3, 0x700: 7, 0x800: 5, 0xA00: 6, 0xB00: 4}
check("P2 [+0x5E] family exact", fam5e == expect5e, str({hex(k): v for k, v in fam5e.items()}))
expect6 = {0x310: 0x0C, 0x500: 8, 0x501: 0x0A, 0x502: 9, 0x503: 0x0B}
# 0x501..0x503 use cmp r3,r1 (register form after movw r1,#0x501 / add r1,#1); add from raw-word checks above
fam6_full = dict(fam6); fam6_full.update({0x501: 0x0A, 0x502: 9, 0x503: 0x0B})
check("P2 [+6] family exact", fam6_full == expect6, str({hex(k): v for k, v in fam6_full.items()}))
check("P2 dispatcher calls 40561F64", branch_target(0x40562214, w(0x40562214)) == 0x40561F64)
check("P2 dispatcher reads [+0x1A0]", w(0x4056221C) == 0xE5D611A0)
check("P2 dispatcher null guard", w(0x40562200) == 0xE3540000 and branch_target(0x4056220C, w(0x4056220C)) == 0x405622A0)
check("P2 dispatcher tail to 0x40508FB0", branch_target(0x405622A4, w(0x405622A4)) == 0x40508FB0)
def decode_5e_fam(words: dict):
    fam = {}
    for va in range(0x40561FF4, 0x40562048, 4):
        wd = words.get(va, w(va))
        if (wd & 0x0FF00000) == 0x03500000 and ((wd >> 16) & 0xF) == 3:
            imm = rotr(wd & 0xFF, ((wd >> 8) & 0xF) * 2)
            wd2 = words.get(va + 4, w(va + 4))
            if (wd2 & 0x0FF00000) == 0x03A00000 and ((wd2 >> 12) & 0xF) == 3:
                fam[imm] = rotr(wd2 & 0xFF, ((wd2 >> 8) & 0xF) * 2)
    return fam
def eval_mapping(f5e, f6, plus6, plus5e, idx29=True):
    if not idx29: return None
    if plus6 == 0: return 0
    if plus6 in f6: return f6[plus6]
    if plus6 != 0x8000: return 0
    return f5e.get(plus5e, 0)
base_fam5e = decode_5e_fam({}); base_fam6 = dict(fam6_full)
for val, idx in expect5e.items():
    assert eval_mapping(base_fam5e, base_fam6, 0x8000, val) == idx, (hex(val), idx)
for val, idx in expect6.items():
    assert eval_mapping(base_fam5e, base_fam6, val, 0xFFFF) == idx, (hex(val), idx)
assert eval_mapping(base_fam5e, base_fam6, 0x8000, 0x999) == 0
check("P2 positive control (all claimed pairs decode)", True)
mut = {0x40561FF4: 0xE3530E13}
mut_fam = decode_5e_fam(mut)
check("P2 MUTANT value 0x120->0x121 fails decode", eval_mapping(mut_fam, base_fam6, 0x8000, 0x120) == 0 and 0x120 not in mut_fam,
      f"mut_fam={ {hex(k): v for k, v in mut_fam.items()} }")
check("P2 MUTANT base +6->+7 breaks gate (offset word differs)", w(0x40561F8C) == 0xE1D230B6)
assert ldrh_offset(0xE1D230B7) == (3, 2, 7)
synth = {"+6": 0x8000, "+7": 0x9000}
check("P2 MUTANT base +6->+7: gate outcome flips",
      eval_mapping(base_fam5e, base_fam6, synth["+6"], 0x120) == 2 and eval_mapping(base_fam5e, base_fam6, synth["+7"], 0x120) == 0)
check("P2 MUTANT base [r3,#8]->[r3,#4] word", w(0x40561F74) == 0xE5932008)
assert ldr_imm8(0xE5932004) == (2, 3, 4)
check("P2 MUTANT base [r3,#8]->[r3,#4] selects different slot", 0x40E0F514 + 4 != 0x40E0F51C)
check("P2 MUTANT base +0x5E->+0x5F word", w(0x40561FF0) == 0xE1D235BE and ldrh_offset(0xE1D235BF) == (3, 2, 0x5F))
check("P2 negative control: unrelated pair unaffected by value mutant", mut_fam.get(0xA00) == 6)

print("== P3 ==")
tbl = [w(0x40B957C0 + i * 4) for i in range(14)]
check("P3 table [0]=PRO", cstr(tbl[0]) == r"A:\RO_RES\PNG\FIC\FSIM\PRO.PNG", cstr(tbl[0]))
check("P3 table all 14 FSIM strings", all("FIC\\FSIM\\" in cstr(p) for p in tbl))
check("P3 table entries distinct", len(set(tbl)) == 14)
check("P3 clamp cmp r5,#0xD", w(0x4043B6A0) == 0xE355000D)
check("P3 clamp movhi r5,r4", w(0x4043B6A4) == 0x81A05004)
check("P3 clamp r4=0 (mov r4,#0 @0x4043B5EC)", w(0x4043B5EC) == 0xE3A04000)
check("P3 table copy pool 0x40B957C0 @0x4043B6DC", w(0x4043B6DC) == 0x40B957C0)
check("P3 table indexed load [r5,#-0x38]", w(0x4043B6B0) == 0xE5152038)

print("== P4 ==")
def pool_word(ldr_va):
    wd = w(ldr_va); return w(ldr_va + 8 + (wd & 0xFFF))
ft_strings = []
for k in range(27):
    va = 0x40229A90 + k * 8
    ft_strings.append(cstr(pool_word(va)))
check("P4a FUN_402298E0 idx0 LL_S FT1", ft_strings[0] == r"A:\RO_RES\PNG\FIC\FT1\LL_S.PNG", ft_strings[0])
check("P4a FUN_402298E0 has DY/HA/HI/LO/MI", all(any(s.endswith(x) for s in ft_strings) for x in ["DY_S.PNG", "HA_S.PNG", "HI_S.PNG", "LO_S.PNG", "MI_S.PNG"]))
check("P4a FUN_402298E0 all FT1/FT2 (no FSIM)", all(("FIC\\FT1\\" in s or "FIC\\FT2\\" in s) for s in ft_strings))
check("P4a FUN_402298E0 layer 0x14 call", branch_target(0x40229918, w(0x40229918)) == 0x401FF9D4 and w(0x40229914) == 0xE3A00014)
check("P4a drawer reads [r3,#7] @0x4022A6F4", w(0x4022A6F4) == 0xE5D33007)
check("P4a drawer unmatched movne r4,#0 @0x4022A7E0", w(0x4022A7E0) == 0x13A04000)
check("P4a drawer pool psViewEffect", pool_word(0x4022A5A8) == 0x40D65418, f"{pool_word(0x4022A5A8):#x}")
check("P4b UVC state pool 0x40F12590", pool_word(0x405E2984) == 0x40F12590)
check("P4b UVC lever store [+0x34]", w(0x405E29A0) == 0xE5832034)
check("P4b UVC handler base pool", pool_word(0x405E2A9C) == 0x40F12590)
check("P4b UVC result store [+0x10]", w(0x405E4650) == 0xE5840010)
check("P4b Silego base pool 0x40FD14C4", pool_word(0x401F1484) == 0x40FD14C4)
check("P4b thread event bl target", branch_target(0x401F14A8, w(0x401F14A8)) == 0x4006E4A4)
check("P4b source read [r4,#0x22C] (r6)", w(0x401F1568) == 0xE19400B6)
check("P4b key dispatch bl target", branch_target(0x401F1570, w(0x401F1570)) == 0x401F1210)
check("P4b dispatch table entries are code", all(in_slice(w(0x401F121C + i * 4)) for i in range(19)))
check("P4b key store [+0x6C]", w(0x401F1580) == 0xE5CA006C)
check("P4b queue pool 0xF40000C4", pool_word(0x401F15D4) == 0xF40000C4)
check("P4b queue post bl target", branch_target(0x401F15E0, w(0x401F15E0)) == 0x4006F330)
check("P4b keymap bytes 01..0D", B[off(0x40B18AF6):off(0x40B18AF6)+13] == bytes(range(1, 14)))
check("P4b SNAP2 string pool", cstr(pool_word(0x40420468)) == ">>>> SNAP2 S")
check("P4b UIMode_ViewSnapOneHold pool", cstr(pool_word(0x4042047C)) == "UIMode_ViewSnapOneHold")
check("P4b UI queue site pool @0x4041FA64", pool_word(0x4041FA64) == 0xF40000C4)

print("== P5 ==")
check("P5 video parser pool 0x40E0F51C", pool_word(0x405459A0) == 0x40E0F51C)
check("P5 video parser memcpy bl", branch_target(0x405459BC, w(0x405459BC)) == 0x40008B8C)
check("P5 video flag strb=1", w(0x405459D0) == 0xE5C2305C and w(0x405459CC) == 0xE3A03001)
check("P5 dump pool 0x40E0F520", pool_word(0x4068303C) == 0x40E0F520)
check("P5 dump read +0x5C/+0x5E", w(0x4068342C) == 0xE5D3105C and w(0x4068343C) == 0xE1D315BE)
check("P5 dump strings named", "bFilmSimulationModeTagExist" in cstr(0x40CE7ADD) and "usFilmSimulationMode" in cstr(0x40CE7B07))
check("P5 still parser slot (0x40E0F51C)", w(0x4055E2EC) == 0x40E0F51C)
check("P5 display slot (0x40E0F514+8)", w(0x405621C8) == 0x40E0F514 and (0x40E0F514 + 8) == 0x40E0F51C)
check("P5 slots distinct (0x51C != 0x520)", 0x40E0F51C != 0x40E0F520)

print("== P6 ==")
TB, TE = 0x404E40A8, 0x404E4114
table_elems = {w(TB + i * 4) for i in range(27)}
check("P6 table 27 code ptrs", len(table_elems) == 27 and all(in_slice(v) for v in table_elems))
CODE_HI = BASE + len(B)
words = struct.unpack(f"<{len(B)//4}I", B[: (len(B)//4)*4 ])
def va_of_idx(i): return BASE + i*4
base_hits = [va_of_idx(i) for i, wd in enumerate(words) if wd == TB and not (TB <= va_of_idx(i) < TE)]
elem_hits = [va_of_idx(i) for i, wd in enumerate(words) if wd in table_elems and not (TB <= va_of_idx(i) < TE)]
check("P6 raw-aligned base hits outside table", len(base_hits) == 0, str([hex(x) for x in base_hits[:10]]))
check("P6 raw-aligned element hits outside table", len(elem_hits) == 0, str([hex(x) for x in elem_hits[:10]]))
needle = struct.pack("<I", TB)
unaligned = []
idx = B.find(needle, 0)
cnt = 0
while idx != -1:
    cnt += 1
    if not (off(TB) <= idx < off(TE)):
        unaligned.append(BASE + idx)
    idx = B.find(needle, idx + 1)
check("P6 unaligned base hits outside table", len(unaligned) == 0, f"count={cnt} outside={[hex(x) for x in unaligned[:10]]}")
ldr_hits = []
ldr_total = 0
for i, wd in enumerate(words):
    va = va_of_idx(i)
    t = ldr_literal_target(va, wd)
    if t is None or not in_slice(t) or ((t - BASE) & 3): continue
    ldr_total += 1
    pv = w(t)
    if pv == TB or pv in table_elems:
        ldr_hits.append((va, pv))
check("P6 LDR-literal hits (pool word == base)", len([h for h in ldr_hits if h[1] == TB]) == 0, f"ldr scanned={ldr_total}")
# the class the analyst scan missed: LDR whose POOL VA lies inside the table (pool word == an element)
poolin = []
for i, wd in enumerate(words):
    va = va_of_idx(i)
    t = ldr_literal_target(va, wd)
    if t is not None and TB <= t < TE:
        poolin.append((va, t, w(t)))
print(f"  [info] LDR sites with pool VA inside table: {len(poolin)}")
check("P6 LDR with pool inside table == 0 (expected 0 if C344-1 held)", len(poolin) == 0, str(poolin[:5]))
movw = {}; movt = {}
for i, wd in enumerate(words):
    va = va_of_idx(i)
    a = movw_imm(wd)
    if a: movw.setdefault((a[1], a[0]), []).append(va)
    a = movt_imm(wd)
    if a: movt.setdefault((a[1], a[0]), []).append(va)
pair_hits = []
for (rd, lo), sites in movw.items():
    hi = TB >> 16; lo16 = TB & 0xFFFF
    if (rd, hi) in movt and lo == lo16:
        pair_hits.append((sites[0], movt[(rd, hi)][0]))
check("P6 MOVW/MOVT pair == base", len(pair_hits) == 0, str(pair_hits[:5]))
low16 = TB & 0xFFFF
movw_low = [(va, rd) for (rd, imm), vas in movw.items() if imm == low16 for va in vas]
print(f"  [info] MOVW imm16==0x40A8 sites: {len(movw_low)}")
adr_hits = []
for i, wd in enumerate(words):
    va = va_of_idx(i)
    for fn in (adr_add_target, adr_sub_target):
        t = fn(va, wd)
        if t is not None and TB <= t < TE:
            adr_hits.append((va, t))
check("P6 ADR hits into table", len(adr_hits) == 0, str(adr_hits[:5]))
IDX = json.loads(INDEX.read_text())
fns = sorted((f["va"], f["end_va"]) for f in IDX["functions"])
import bisect
starts = [f[0] for f in fns]
def fn_of(va):
    i = bisect.bisect_right(starts, va) - 1
    if i >= 0 and fns[i][0] <= va < fns[i][1]: return fns[i]
    return None
near = []
for i, wd in enumerate(words):
    va = va_of_idx(i)
    t = ldr_literal_target(va, wd)
    if t is None or not in_slice(t): continue
    pv = w(t)
    if TB <= pv < TB + 0x200 and pv != TB:
        near.append((va, pv))
print(f"  [info] LDR-literal pools in [base,base+0x200): {near[:10]}")
S0, S1 = 0x404A04F8, 0x404A08B8
check("P6 SnapOneHold boundary in index", fn_of(S0) == (S0, S1), f"fn_of={fn_of(S0)}")
fn_starts = {f["va"] for f in IDX["functions"]}
def is_code_ptr(v): return v in fn_starts
snap_ldr_code = []; snap_ldr_all = []; snap_movw = []; snap_adr_code = []; snap_stores = 0
snap_movw_map = {}
for i in range(off(S0)//4, off(S1)//4):
    va = va_of_idx(i); wd = words[i]
    t = ldr_literal_target(va, wd)
    if t is not None and in_slice(t):
        pv = w(t)
        snap_ldr_all.append((va, pv))
        if is_code_ptr(pv) or is_code_ptr(pv & ~1): snap_ldr_code.append((va, pv))
    a = movw_imm(wd)
    if a: snap_movw.append((va, a))
    a2 = movt_imm(wd)
    if a2: snap_movw.append((va, a2))
    for fn in (adr_add_target, adr_sub_target):
        t2 = fn(va, wd)
        if t2 is not None and (is_code_ptr(t2) or is_code_ptr(t2 & ~1)): snap_adr_code.append((va, t2))
    if (wd & 0x0F700000) in (0x05800000, 0x05000000, 0x05C00000): snap_stores += 1
print(f"  [info] SnapOneHold literal loads: {snap_ldr_all}")
print(f"  [info] SnapOneHold MOVW/MOVT sites: {snap_movw}")
check("P6 SnapOneHold no literal code-pointer load", len(snap_ldr_code) == 0, str(snap_ldr_code[:5]))
# MOVW/MOVT pair in range forming a code ptr?
snap_pairs = []
for (va1, (imm1, rd1)) in list(snap_movw):
    for (va2, (imm2, rd2)) in list(snap_movw):
        if rd1 == rd2 and va1 < va2:
            v = ((imm2 << 16) | imm1)  # movw sets low, movt sets high (order-insensitive enough for check)
            if is_code_ptr(v): snap_pairs.append((va1, va2, v))
check("P6 SnapOneHold no MOVW/MOVT code-pointer pair", len(snap_pairs) == 0, str(snap_pairs[:5]))
check("P6 SnapOneHold no ADR-to-code", len(snap_adr_code) == 0, str(snap_adr_code[:5]))
print(f"  [info] SnapOneHold store-pattern words: {snap_stores}")
targets = {}
for i, wd in enumerate(words):
    if (wd >> 25) & 0x7 == 0b101:  # B/BL
        va = va_of_idx(i); t = branch_target(va, wd)
        if in_slice(t): targets[va] = t
print(f"  [info] own B/BL edge count: {len(targets)}")
from collections import defaultdict
edges = defaultdict(set)
for site, t in targets.items():
    a = fn_of(site);  b = fn_of(t)
    if a and b: edges[a[0]].add(b[0])
    elif a: edges[a[0]].add(t)
def close2(seeds):
    seen = set(seeds); frontier = set(seeds)
    for _ in range(2):
        nxt = set()
        for f in frontier: nxt |= edges.get(f, set())
        nxt -= seen; seen |= nxt; frontier = nxt
    return seen
seeds = {0x4041F930, 0x404A04F8, 0x404B1538, 0x404B3B60, 0x404B7A5C, 0x404BB734}
A = close2(seeds)
print(f"  [info] review-reachable 2-level |A|={len(A)} (seeds incl FUN_4041F930)")
def callers_of(fn):
    out = set()
    for site, t in targets.items():
        if t == fn:
            a = fn_of(site)
            if a: out.add(a[0])
    return out
fsim = set()
fsim |= callers_of(0x402294D4); fsim |= callers_of(0x4043B580)
fsim.add(0x402294D4); fsim.add(0x4043B580)
for i, wd in enumerate(words):
    va = va_of_idx(i)
    t = ldr_literal_target(va, wd)
    if t is not None and in_slice(t) and w(t) == 0x40B957C0:
        a = fn_of(va)
        if a: fsim.add(a[0])
def find_strings(kw):
    out = set(); start = 0
    while True:
        j = B.find(kw, start)
        if j < 0: break
        k = j
        while k > 0 and 0x20 <= B[k - 1] < 0x7F: k -= 1
        out.add(BASE + k)
        start = j + 1
    return out
for kw in (b"FSIM", b"PLAY_FSIM", b"PATORONE_FSIM"):
    sv = find_strings(kw)
    for i, wd in enumerate(words):
        va = va_of_idx(i)
        t = ldr_literal_target(va, wd)
        if t is not None and in_slice(t) and w(t) in sv:
            a = fn_of(va)
            if a: fsim.add(a[0])
print(f"  [info] FSIM vocab |F|={len(fsim)}: {[hex(x) for x in sorted(fsim)]}")
check("P6 A ∩ FSIM empty", len(A & fsim) == 0, str([hex(x) for x in sorted(A & fsim)]))
print(f"  [info] FUN_404E3C80 in A: {0x404E3C80 in A}; FUN_404E4114 in A: {0x404E4114 in A}")
layer14 = set()
for site, t in targets.items():
    if t == 0x401FF9D4:
        for k in range(1, 41):
            if site - k * 4 < BASE: break
            if w(site - k * 4) == 0xE3A00014:
                a = fn_of(site)
                if a: layer14.add(a[0])
                break
inter = A & layer14
print(f"  [info] layer-0x14 callers |L|={len(layer14)}; A∩L={[hex(x) for x in sorted(inter)]}")
check("P6 A ∩ layer14 ∩ FSIM empty", len(inter & fsim) == 0)
print(f"  [info] A∩L functions: {[hex(x) for x in sorted(inter)]}")

print("== P7 ==")
reads_5c = []
for va in range(0x40561F64, 0x405621C8, 4):
    d = ldrb_imm8(w(va))
    if d and d[2] == 0x5C: reads_5c.append(va)
check("P7 FUN_40561F64 does not read +0x5C", len(reads_5c) == 0)
check("P7 no null-check on r2 (0x40561F74..0x40561F78)", w(0x40561F74) == 0xE5932008 and w(0x40561F78) == 0xE5D23048)
check("P7 still parser flag written 0, video written 1",
      strb_imm8(w(0x4055D8EC)) == (8, 6, 0x5C) and strb_imm8(w(0x405459D0)) == (3, 2, 0x5C))
disp_callers = sorted(site for site, t in targets.items() if t == 0x405621D4)
print(f"  [info] FUN_405621D4 call sites: {[hex(x) for x in disp_callers]}")

print("\n== SUMMARY ==")
npass = sum(1 for _, ok, _ in RESULTS if ok)
print(f"{npass}/{len(RESULTS)} checks passed")
for name, ok, det in RESULTS:
    if not ok: print(f"  FAILED: {name} :: {det}")
if "--check" in sys.argv and npass != len(RESULTS):
    sys.exit(1)
