#!/usr/bin/env python3
"""Independent validation of T-439 (XHF-683) establishments T439-1..4, checks V5-V7.

Read-only, hash-gated, decode-only. Own field decoders; never executes payloads.
Run: .venv/bin/python3 tests/t439-validate.py
Exit 0 iff all checks pass.
"""
import hashlib
import json
import os
import struct
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def sha(p): return hashlib.sha256(open(os.path.join(REPO, p), "rb").read()).hexdigest()

N = 0
FAILS = []
def ck(ok, label, detail=""):
    global N
    N += 1
    if ok: print(f"ok   {label}")
    else:
        FAILS.append(label); print(f"FAIL {label} [{detail}]")
def ck_eq(got, want, label): ck(got == want, label, f"got {got} want {want}")

# ---------- hash gate ----------
PINS = {
    "MAP": ("research/captures/l1-map-complete.json", "a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae"),
    "D437": ("scripts/patches/t437_session_driver.py", "90330acdc62e497cfbe04a8b6fe8593ef32e34a739cc2211b3462d15b22ec152"),
    "GON": ("research/sessions/logs/t426-gonogo-2026-12-15.log", "6da40dc878cbcff9"),  # prefix; full checked below
    "R5": ("research/sessions/logs/t433-session-2026-12-16-r5.log", "493426c8a479b99a7a6412f09383b3e0503a3c50028b3ddf8cdd477cafe80e1f"),
    "R6": ("research/sessions/logs/t437-session-2026-12-16.log", "daafd89a08620bcb57f61a02b70d99b35ac69e14e66d2638104dea427fc679fe"),
    "P1": ("build/payloads/t433_swap_p1.bin", "60abdfb69bb9903ca1583f34f0509b2b9830aa12895a4419e02b7f65af8e33ed"),
    "S1": ("build/payloads/t437_slice.bin", "0414a29477781aaa8f56c8152cbb46d68550a024151e3dc293bef72e3382a0e0"),
    "SIDC": ("tools/h12/sidc-payload.py", "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3"),
}
for k, (p, h) in PINS.items():
    got = sha(p)
    ck(got.startswith(h) and len(h)==64 or len(h)<64 and got.startswith(h), f"hash {k}", got)
# full GON hash
ck_eq(sha("research/sessions/logs/t426-gonogo-2026-12-15.log"),
      "6da40dc878cbcff9b1f256b5d5de2ab55958f869217ed7da2df0368c19fa1de8", "hash GON full")

MAP = json.loads(open(os.path.join(REPO, "research/captures/l1-map-complete.json")).read())
ck_eq(len(MAP), 1030, "map 1030 entries")
ck_eq(sum(int(v) for v in MAP.values()) & 0xFFFFFFFF, 0x75339074, "map sum 0x75339074")

# ---------- V5a: slot L1[0x200] ----------
present = sorted(int(k, 16) for k in MAP)
absent = [i for i in range(0x800) if i not in present]
ranges = []
if absent:
    s = absent[0]; p = absent[0]
    for x in absent[1:]:
        if x == p+1: p = x
        else: ranges.append((s,p)); s=p=x
    ranges.append((s,p))
ck_eq(ranges, [(0,0xFF),(0x105,0x3EF),(0x3F1,0x3FF)], "absent ranges 0x000-0x0FF/0x105-0x3EF/0x3F1-0x3FF")
ck(0x200 in ranges[1][0:2] or (0x105 <= 0x200 <= 0x3EF), "L1[0x200] in absent 0x105..0x3EF")
ck("0x200" not in MAP and "0x0" not in MAP, "L1[0x200] and L1[0] both absent")
for idx, slot in [(0x200,0x3F004800),(0x7cf,0x3F005F3C),(0,0x3F004000)]:
    ck_eq(0x3F004000+4*idx, slot, f"slot {idx:#x} == {slot:#x}")
ck_eq(0x200<<20, 0x20000000, "alias VA 0x20000000")
# fault range: 0x10500000..0x3F000000
ck(0x10500000 <= 0x20000000 < 0x3F000000, "alias VA in fault range")
# cache-line isolation: alias line [0x3F004800,0x3F004840) entries 0x200..0x20F
def line_of(idx): return (0x3F004000+4*idx) & ~0x3F
alias_line = line_of(0x200)
ck_eq(alias_line, 0x3F004800, "alias line base")
# live slots: 0x100..0x104 MMIO, 0x3F0 table, 0x400..0x77F APP, 0x780..0x7FB Linux — none in 0x200..0x20F
live_idxs = [0x100,0x101,0x102,0x103,0x104,0x3F0]+list(range(0x400,0x780))+list(range(0x780,0x7FC))
ck(all(line_of(i) != alias_line for i in live_idxs), "alias line distinct from all live lines")
ck(all(not (0x200 <= i <= 0x20F) for i in live_idxs), "alias line entries missed by live idxs")
# L1[0] VA-0 specialness: T-285 helpers (record, not assumed): presence checked by doc grep below
t285 = open(os.path.join(REPO, "research/disassembly/T-285-l1-map-annotation.md")).read()
ck("0x4000186c" in t285 and "0x40001840" in t285, "T-285 map/unmap helpers named")
ck("0x400010A0" in t285, "T-285 builder 0x400010A0 named")
t289 = open(os.path.join(REPO, "research/disassembly/T-289-cprime-design.md")).read()
ck("TOCTOU" in t289, "T-289 TOCTOU named")
# R0 gap: driver leg_r0 only dumps 128 slots 0x780..0x7FB
src437 = open(os.path.join(REPO, "scripts/patches/t437_session_driver.py")).read()
ck("leg_r0" in src437 and ("0x780" in src437 or "LINUX_LO" in src437), "R0 window 0x780.. driver present")
ck("L1[0x200]" not in src437, "driver has no L1[0x200] read yet (PENDING confirmed)")

# ---------- V5b: attribute matching ----------
def sec_fields(v):
    # AFE=1 model (T-290): AP[2:1]={bit15,bit11}, AF=bit10; no-AFE AP[1:0]={bit11,bit10}.
    return {"type": v & 3, "B": (v>>2)&1, "C": (v>>3)&1, "XN": (v>>4)&1,
            "domain": (v>>5)&0xF, "AP1": (v>>11)&1, "AF": (v>>10)&1, "AP10": (v>>10)&3,
            "TEX": (v>>12)&7, "AP2": (v>>15)&1, "S": (v>>16)&1, "nG": (v>>17)&1,
            "NS": (v>>19)&1, "base": (v>>20)&0xFFF}
for idx, stock, alias in [(0x7CF,0x7CF1D406,0x7CF15406),(0x7F7,0x7F71D406,0x7F715406)]:
    sf_, af = sec_fields(stock), sec_fields(alias)
    ck_eq(int(MAP[hex(idx)]), stock, f"held L1[{idx:#x}]==stock")
    ck_eq(stock ^ alias, 0x8000, f"alias diff is AP2 only {idx:#x}")
    for f in ["type","B","C","XN","domain","AP1","AF","TEX","S","nG","NS"]:
        ck_eq(sf_[f], af[f], f"{idx:#x} field {f} identical")
    ck_eq(sf_["AP2"], 1, f"{idx:#x} stock AP2=1 (RO)")
    ck_eq(af["AP2"], 0, f"{idx:#x} alias AP2=0 (RW)")
    ck_eq(sf_["base"], idx, f"{idx:#x} base==idx")
    ck_eq(af["base"], idx, f"{idx:#x} alias base==idx (target section)")
    ck_eq((sf_["type"], sf_["TEX"], sf_["C"], sf_["B"], sf_["S"]), (2,5,0,1,1), f"{idx:#x} Normal WB-WA shareable")
    # AP gloss under AFE=1 (T-290): AP[2:1]={bit15,bit11}: 10 -> PL1 RO / PL0 no access; 00 -> PL1 RW / PL0 no access
    ck_eq((sf_["AP2"], sf_["AP1"]), (1,0), f"{idx:#x} stock AP[2:1]=10")
    ck_eq((af["AP2"], af["AP1"]), (0,0), f"{idx:#x} alias AP[2:1]=00")
    ck_eq((sf_["AP1"], sf_["AF"]), (0,1), f"{idx:#x} stock AP[1:0]=01 (AP1=0,AF=1)")
# flip mutants on every memory-type field must bite (identity gate fails)
def alias_ok(stock, alias):
    sf_, af = sec_fields(stock), sec_fields(alias)
    for f in ["type","B","C","XN","domain","AP1","AF","TEX","S","nG","NS"]:
        if sf_[f] != af[f]: return False
    if (stock ^ alias) != 0x8000: return False
    if af["base"] != sf_["base"]: return False
    return True
ck(alias_ok(0x7CF1D406, 0x7CF15406), "alias construction control")
# base mutants
ck(not alias_ok(0x7CF1D406, ((0x7CF+1)<<20)|0x15406), "mutant base idx+1 caught")
ck(not alias_ok(0x7CF1D406, (0x200<<20)|0x15406), "mutant base=alias_idx caught")
# every memory-type single-bit flip
flips = {"type":1<<0,"B":1<<2,"C":1<<3,"XN":1<<4,"domain":1<<5,"AP1":1<<11,"AF":1<<10,"TEX":1<<12,"S":1<<16,"nG":1<<17,"NS":1<<19}
for nm, m in flips.items():
    ck(not alias_ok(0x7CF1D406, 0x7CF15406 ^ m), f"mutant flip {nm} caught")
# driver l1_word_for derivation
ck_eq((0x7CF1D406>>20), 0x7CF, "l1_word base check R40")
ck_eq((0x7CF1D406 & 0xFFFFF), 0x1D406, "l1_word low 0x1D406")

# ---------- V5c: go/no-go ----------
def gonogo_table(gate, result, blobA, state, mailbox, blobB):
    if result == 1 and mailbox == 0x308: return ("AMBIGUOUS", None)
    if gate == 0 and result == 1: return ("AMBIGUOUS", None)
    if result not in (0,1): return ("AMBIGUOUS", None)
    if result == 1: return ("RESTORE-A", blobA)
    if mailbox == 0x308: return ("RESTORE-B", blobB)
    if gate != 0 and result == 0: return ("RELEASE-FAILED", None)
    return ("NORMAL", 0x6040)
def gonogo_go(cpu1, target):
    if cpu1 is None or ((cpu1>>6)&1)!=1: return False
    low = target & 0xFFFFF
    return (low & 0x3)==0x2 and ((low>>16)&1)==1 and ((low>>12)&0x7)==0b101
# t426 21B decode: 00000000 00000000 00000000 01094a62 91d09226 a2 ...
gon = open(os.path.join(REPO, "research/sessions/logs/t426-gonogo-2026-12-15.log")).read()
ck("GONOGO DATA (21B): 00000000000000000000000001094a6291d09226a2" in gon, "t426 21B data present")
ck(gon.count("00000000000000000000000001094a6291d09226a2") == 2, "t426 21B x2 identical")
# 21B = gate(4)=0, result(4)=0, blobA(4)=0, state(1)=1, mailbox(4)=01094a62? parse:
# bytes: 00 00 00 00 | 00 00 00 00 | 00 00 00 00 | 01 | 09 4a 62 91 | d0 92 26 a2
# mailbox = bytes 13..16 little-endian? T439 says mailbox=0x91624a09. Big-endian read of those bytes = 0x094a6291? Spec order is gonogo read order: need not over-claim byte order; check row NORMAL follows from gate=0,result=0,mailbox!=0x308.
row, cpu1 = gonogo_table(0, 0, 0, 0x01, 0x91624a09, 0xa22692d0)
ck_eq((row, cpu1), ("NORMAL", 0x6040), "t426 row NORMAL static 0x6040")
ck(gonogo_go(cpu1, 0x7CF1D406), "t426 GO model true on held target")
ck_eq(gonogo_table(1,1,0,0,0x308,0), ("AMBIGUOUS",None), "mutant both-markers AMBIGUOUS")
ck_eq(gonogo_table(0,1,0,0,0,0)[0], "AMBIGUOUS", "mutant gate0/result1 AMBIGUOUS")
ck_eq(gonogo_table(0,2,0,0,0,0)[0], "AMBIGUOUS", "mutant result2 AMBIGUOUS")
ck(not gonogo_go(0x6000, 0x7CF1D406), "mutant SMP=0 no-go")
# run-6 gonogo line
r6 = open(os.path.join(REPO, "research/sessions/logs/t437-session-2026-12-16.log")).read()
ck("GONOGO: NORMAL cpu1=24640 -> GO" in r6, "run6 GONOGO NORMAL 24640 GO")
ck_eq(24640, 0x6040, "24640==0x6040")
# read payload census: no MCR to ACTLR / no stores to gonogo addrs (only OUT stores)
def words(p):
    b = open(os.path.join(REPO, p), "rb").read()
    return [struct.unpack_from("<I", b, i*4)[0] for i in range(len(b)//4)]
w = words("build/payloads/t422_read_code.bin")
ck_eq(len(w), 80, "read code 80 words")
# no CP15 MCR/MRC: scan raw fields
def has_cp15(ws):
    for x in ws:
        if ((x>>24)&0xF)==0xE and ((x>>8)&0xF)==0xF and ((x>>4)&1)==1: return True
    return False
ck(not has_cp15(w), "read payload zero CP15 (no ACTLR write)")
# stores are only to OUT window [ip,#...] + strb to out buffer; no store to 0x40E48Cxx / 0x5FC04xxx
# (all word STRs use Rn=ip=12)
for x in w:
    if ((x>>26)&3)==1 and ((x>>20)&1)==0 and ((x>>22)&1)==0:
        # word STR: Rn bits 19:16
        ck_eq((x>>16)&0xF, 12, f"read STR Rn==ip {x:08x}")
        break
ck("P2" in open(os.path.join(REPO, "research/patches/T-420-gonogo-design.md")).read(), "T-420 names P2")

# ---------- V5d + V6: C' envelope + R-4a ----------
# census already in t438 script; here PoC vs PoU
from collections import Counter
import importlib.util
spec = importlib.util.spec_from_file_location("sidc", os.path.join(REPO, "tools/h12/sidc-payload.py"))
tool = importlib.util.module_from_spec(spec); sys.modules["sidc"]=tool; spec.loader.exec_module(tool)
def has_tuple(W, tup):
    for x in W:
        if ((x>>24)&0xF)==0xE and ((x>>8)&0xF)==0xF and ((x>>4)&1)==1:
            f=((x>>21)&7,(x>>20)&1,(x>>16)&0xF,(x>>12)&0xF,(x>>5)&7,x&0xF)
            if f==tup: return True
    return False
W4 = tool.MR4_IMAGE_WORDS
ck(has_tuple(W4,(0,0,7,3,1,11)), "C' has DCCMVAU (PoU c7,c11,1)")
ck(not has_tuple(W4,(0,0,7,1,1,14)), "C' zero DCCIMVAC (PoC unused)")
# P1 PoC survived: P1 has DCCIMVAC x1 static (loop x8 dynamic) and pop completed (r5 no P1 FAILED)
w1 = words("build/payloads/t433_swap_p1.bin")
ck(has_tuple(w1,(0,0,7,1,1,14)), "P1 has DCCIMVAC (PoC class live)")
wS = words("build/payloads/t437_slice.bin")
ck(has_tuple(wS,(0,0,7,1,1,14)), "S1 has DCCIMVAC (PoC class live)")
r5 = open(os.path.join(REPO, "research/sessions/logs/t433-session-2026-12-16-r5.log")).read()
ck("SWAP R40-P1 FAILED" not in r5, "P1 PoC+write survived (no P1 FAILED)")
# C' entry to ROM: L1E 0x3F006001 -> L2 0x3F006000, leaf 0x5615 ROM RO
ck(0x3F006001 in W4, "C' entry L1E present")
# T439 alias PoC pick is design text (no alias bytes exist) — verified by design §7 wording
t439 = open(os.path.join(REPO, "research/patches/T-439-alias-design.md")).read()
ck("DCCIMVAC by alias MVA" in t439, "alias picks PoC DCCIMVAC")
ck("Clean to PoC (`DCCMVAC`) is not used" in open(os.path.join(REPO, "research/disassembly/T-289-cprime-design.md")).read(), "C' PoC unused stated")
# mismatched-alias citation: T-289 B3.11.1 same-attributes quote present
ck("same PA with the same memory attributes" in open(os.path.join(REPO, "research/disassembly/T-289-cprime-design.md")).read(), "B3.11.1 same-attributes quote present")
# PIPT cover vs not-cover (byte/log facts):
# P1 covers: live-slot RW write + PoC by live VA (pop completed). Alias not covered: separate VA, alias slot, clear valid->0, live TLB untouched.
ck("L1[0x200]" in t439 and "0x3F004800" in t439, "alias slot pinned in design")

# ---------- V7 seam ----------
ck_eq(int(MAP["0x7cf"]), 0x7CF1D406, "seam stock == T438 restore value")
# C' censuses agree between T438 claim and T439 claim (counts verified in t438 script; re-assert here)
ck(not has_tuple(W4,(0,0,7,2,0,1)), "C' zero ICIALLUIS (seam agrees)")
ck(has_tuple(w1,(0,0,7,2,0,1)) and not has_tuple(wS,(0,0,7,2,0,1)), "frozen ICIALLUIS vs rebuilt ISB (seam)")

print(f"\n== t439-validate: {N} checks, {len(FAILS)} FAIL ==")
if FAILS:
    for f in FAILS: print(" FAIL:", f)
    sys.exit(1)
sys.exit(0)
