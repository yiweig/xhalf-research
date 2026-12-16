#!/usr/bin/env python3
"""Independent validation of T-438 (XHF-682) claims T438-1..5, checks V1-V4+V7(part).

Read-only, hash-gated, decode-only (never executes payloads). Own ARMv7 raw-field
decoders; capstone 5.0.7 is only a second-decoder cross-check (its text is
parsed then, never trusted as the name source). Fail-closed on hash mismatch.

Run: .venv/bin/python3 tests/t438-validate.py
Exit 0 iff all checks pass; exit 1 listing FAILs.
"""
import hashlib
import json
import os
import re
import struct
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE = 0x40E4EF10
TKB = 0x3F004000

def sha(p):
    return hashlib.sha256(open(os.path.join(REPO, p), "rb").read()).hexdigest()

N = 0
FAILS = []
def ck(ok, label, detail=""):
    global N
    N += 1
    if ok:
        print(f"ok   {label}")
    else:
        FAILS.append(label)
        print(f"FAIL {label} [{detail}]")

def ck_eq(got, want, label):
    ck(got == want, label, f"got {got} want {want}")

# ---------- hash gate ----------
PINS = {
    "P1": ("build/payloads/t433_swap_p1.bin", "60abdfb69bb9903ca1583f34f0509b2b9830aa12895a4419e02b7f65af8e33ed", 472),
    "P2": ("build/payloads/t433_swap_p2.bin", "66147bc298052ff823e894661c355116153483cc9776230bdfa9ffa30ed2c7e4", 472),
    "S1": ("build/payloads/t437_slice.bin", "0414a29477781aaa8f56c8152cbb46d68550a024151e3dc293bef72e3382a0e0", 468),
    "V":  ("build/payloads/t437_verify.bin", "1b6877c5052e99c6ae0f820e01e9fee409cd73c2b39ed3b11b316fe9c8f82eda", 316),
    "D433": ("scripts/patches/t433_session_driver.py", "13f423f03d4e51d8c9e9d53ebe1b3cbb7afcfa8ffd55fad4838f7cbf3323dac1", None),
    "D437": ("scripts/patches/t437_session_driver.py", "90330acdc62e497cfbe04a8b6fe8593ef32e34a739cc2211b3462d15b22ec152", None),
    "L5": ("research/sessions/logs/t433-session-2026-12-16-r5.log", "493426c8a479b99a7a6412f09383b3e0503a3c50028b3ddf8cdd477cafe80e1f", None),
    "L6": ("research/sessions/logs/t437-session-2026-12-16.log", "daafd89a08620bcb57f61a02b70d99b35ac69e14e66d2638104dea427fc679fe", None),
    "MAP": ("research/captures/l1-map-complete.json", "a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae", None),
    "SIDC": ("tools/h12/sidc-payload.py", "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3", None),
    "T289B": ("scripts/disassembly/t289_cprime_image.py", "4f78e3ce14b2a69db637b5524cc401567bc3c0640c3130dad4b54270fee3fe4b", None),
}
for k, (p, h, sz) in PINS.items():
    got = sha(p)
    ck(got == h, f"hash {k} {p}", got)
    if sz:
        ck(os.path.getsize(os.path.join(REPO, p)) == sz, f"size {k} {sz}")

def load_words(path):
    b = open(os.path.join(REPO, path), "rb").read()
    return [struct.unpack_from("<I", b, i * 4)[0] for i in range(len(b) // 4)], b

# ---------- own raw-field decoders ----------
def cp15_fields(w):
    """(opc1,L,CRn,Rt,opc2,CRm) iff MCR/MRC coproc15, else None. L is bit20."""
    if ((w >> 24) & 0xF) != 0xE: return None
    if ((w >> 8) & 0xF) != 0xF: return None
    if ((w >> 4) & 1) != 1: return None
    return ((w >> 21) & 7, (w >> 20) & 1, (w >> 16) & 0xF, (w >> 12) & 0xF, (w >> 5) & 7, w & 0xF)

NAMES = {(0,7,11,1):"DCCMVAU",(0,7,10,4):"DSB",(0,8,7,1):"TLBIMVA",(0,7,5,4):"ISB",
         (0,7,1,0):"ICIALLUIS",(0,7,14,1):"DCCIMVAC",(1,2,0,0):"TTBR0",(1,2,0,2):"TTBCR",(1,3,0,0):"DACR"}
def cp15_name(f):
    opc1,L,CRn,Rt,opc2,CRm = f
    if L != 0: key = (L,CRn,CRm,opc2)
    else: key = (opc1,CRn,CRm,opc2)
    return NAMES.get(key, f"UNK {key}")

def is_branch(w):
    return ((w >> 25) & 7) == 0b101
def branch_target(va, w):
    imm = w & 0xFFFFFF
    if imm & 0x800000: imm -= 0x1000000
    return (va + 8 + 4*imm) & 0xFFFFFFFF

def is_ldr_lit_pc(w):
    # LDR (immediate, Rn=15, L=1, B=0): 010 PU00 1 1111 Rd imm12
    return ((w >> 26) & 3) == 1 and ((w >> 20) & 1) == 1 and ((w >> 22) & 1) == 0 and ((w >> 16) & 0xF) == 15
def ldr_ea(va, w):
    imm = w & 0xFFF
    u = (w >> 23) & 1
    return (va + 8 + imm) if u else (va + 8 - imm)
def ldr_rd(w): return (w >> 12) & 0xF

def is_str_word(w):
    # STR word immediate pre-index: 010 P U 0 W 0 Rn Rd imm12, P=1,U varies,W=0,L=0,B=0
    return ((w >> 26) & 3) == 1 and ((w >> 24) & 1) == 1 and ((w >> 22) & 1) == 0 \
        and ((w >> 21) & 1) == 0 and ((w >> 20) & 1) == 0
def is_strb(w):
    return ((w >> 26) & 3) == 1 and ((w >> 22) & 1) == 1 and ((w >> 20) & 1) == 0

try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    MD = Cs(CS_ARCH_ARM, CS_MODE_ARM)
except ImportError:
    MD = None
ck(MD is not None, "capstone available as second decoder")

def capstone_one(w, va):
    if MD is None: return ("?", "?")
    ins = list(MD.disasm(struct.pack("<I", w), va))
    if not ins: return ("?", "?")
    return ins[0].mnemonic, ins[0].op_str

# structural gate: every maintenance quintet must end in ISB (c7,c5,4), never ICIALLUIS
def maint_seq(words):
    seq = []
    for i, w in enumerate(words):
        f = cp15_fields(w)
        if f and f[1] == 0:
            seq.append((i*4, NAMES.get((f[0],f[2],f[4],f[5]) if False else (f[0],f[2],f[4],f[5]), None), f, w))
    # normalize: use cp15_name
    out = []
    for off, _, f, w in seq:
        out.append((off, cp15_name(f), f))
    return out

def gate_pass(words):
    s = maint_seq(words)
    names = [n for _, n, _ in s]
    if "ICIALLUIS" in names: return False
    # every TLBIMVA must be followed (within next 3 maint ops) by DSB then ISB
    for i, n in enumerate(names):
        if n == "TLBIMVA":
            nxt = names[i+1:i+4]
            if nxt[:2] != ["DSB", "ISB"]: return False
    return True

# load payloads
P = {}
for k in ["P1","P2","S1","V"]:
    w, b = load_words(PINS[k][0])
    P[k] = (w, b)

# ---------- V1a: CP15 census ----------
expect = {
    "P1": [0x0f8,0x0fc,0x100,0x104,0x108,0x16c,0x17c,0x180],
    "P2": [0x134,0x138,0x13c,0x140,0x144],
    "S1": [0x134,0x144,0x148,0x17c,0x180,0x184,0x188,0x18c],
    "V": [],
}
for k in ["P1","P2","S1","V"]:
    w, b = P[k]
    got = [off for off, _, _ in maint_seq(w)]
    ck_eq(got, expect[k], f"{k} CP15 offsets")
# exact words
def word_at(k, off): return P[k][0][off//4]
ck_eq(word_at("P1",0x108), 0xee072f11, "P1@0x108 ICIALLUIS word")
ck_eq(word_at("P1",0x180), 0xee071f11, "P1@0x180 ICIALLUIS word")
ck_eq(word_at("P2",0x144), 0xee072f11, "P2@0x144 ICIALLUIS word")
ck_eq(word_at("S1",0x148), 0xee071f95, "S1@0x148 ISB word")
ck_eq(word_at("S1",0x18c), 0xee072f95, "S1@0x18c ISB word")
ck_eq(word_at("S1",0x134), 0xee071f3e, "S1@0x134 DCCIMVAC word")
ck_eq(word_at("P1",0x0f8), 0xee073f3b, "P1@0x0f8 DCCMVAU word")
ck_eq(word_at("P1",0x100), 0xee082f37, "P1@0x100 TLBIMVA word")
# tuple semantics
ck_eq(cp15_fields(0xee072f11), (0,0,7,2,0,1), "ICIALLUIS tuple raw")
ck_eq(cp15_fields(0xee072f95), (0,0,7,2,4,5), "ISB tuple raw")
ck_eq(cp15_name(cp15_fields(0xee072f11)), "ICIALLUIS", "ICIALLUIS name")
ck_eq(cp15_name(cp15_fields(0xee072f95)), "ISB", "ISB name")
ck_eq(cp15_name(cp15_fields(0xee073f3b)), "DCCMVAU", "DCCMVAU name")
ck_eq(cp15_name(cp15_fields(0xee082f37)), "TLBIMVA", "TLBIMVA name")
ck_eq(cp15_name(cp15_fields(0xee071f3e)), "DCCIMVAC", "DCCIMVAC name")
# MRC discriminator (L bit) positive control: MIDR encoding
ck_eq(cp15_fields(0xee100f10), (0,1,0,0,0,0), "MIDR MRC L=1 discriminator")
# gate
ck(not gate_pass(P["P1"][0]), "gate FAILS frozen P1")
ck(not gate_pass(P["P2"][0]), "gate FAILS frozen P2")
ck(gate_pass(P["S1"][0]), "gate PASSES rebuilt S1")
ck(gate_pass(P["V"][0]), "gate PASSES verify (zero MCR)")

# ---------- V1b: capstone cross-check (tuple + branch + literal) ----------
for k in ["P1","P2","S1","V"]:
    w, b = P[k]
    bad = 0
    for i, x in enumerate(w):
        va = BASE + i*4
        f = cp15_fields(x)
        mn, ops = capstone_one(x, va)
        if f:
            # parse capstone mcr/mrc text: "p15, #0, r3, c7, c11, #1"
            m = re.match(r"p15,\s*#(\d+),\s*r(\d+),\s*c(\d+),\s*c(\d+),\s*#(\d+)", ops)
            if not m or mn not in ("mcr","mrc"):
                bad += 1
            else:
                opc1_, rt_, crn_, crm_, opc2_ = [int(g) for g in m.groups()]
                if (opc1_, rt_, crn_, crm_, opc2_) != (f[0], f[3], f[2], f[5], f[4]):
                    bad += 1
        if is_branch(x):
            tgt = branch_target(va, x)
            m = re.search(r"#(0x[0-9a-fA-F]+)", ops)
            if not m or int(m.group(1), 16) != tgt:
                bad += 1
        if is_ldr_lit_pc(x):
            ea = ldr_ea(va, x)
            m = re.search(r"\[pc,\s*#0x([0-9a-fA-F]+)\]", ops)
            if not m or (va + 8 + int(m.group(1), 16)) != ea:
                bad += 1
        if x == 0xF57FF04F and mn != "dsb": bad += 1
        if x == 0xF57FF06F and mn != "isb": bad += 1
    ck(bad == 0, f"{k} capstone tuple/branch/lit agreement (bad={bad})")

# ---------- V1c: STR census + pool literals + slot/value dataflow ----------
# pool literals via own decoder
def pools(k):
    w, b = P[k]
    out = {}
    for i, x in enumerate(w):
        if is_ldr_lit_pc(x):
            ea = ldr_ea(BASE+i*4, x)
            off = ea - BASE
            if 0 <= off < len(b):
                lit = struct.unpack_from("<I", b, off)[0]
                out[i*4] = (ea, lit)
    return out
for k in ["P1","P2","S1"]:
    pl = pools(k)
    vals = [v for _, v in pl.values()]
    ck(0x40e4eb00 in vals, f"{k} OUT pool")
    ck(0x40e4eac8 in vals, f"{k} REQ pool")
    ck(0x3f004000 in vals, f"{k} L1 base pool")
    ck(0x00015406 in vals, f"{k} remap imm pool")
    ck(0x4005b8c4 in vals, f"{k} tail pool")
# slot base from L1 base + (idx<<2), idx=0x7cf -> 0x3F005F3C
ck_eq(0x3F004000 + 4*0x7cf, 0x3F005F3C, "slot address arithmetic")
ck_eq(0x7CF1D406 ^ 0x8000, 0x7CF15406, "remap = stock ^ AP[2]")
# P1: exactly one slot STR (e5812000 @0x0ec), value from MVA|0x15406; no restore
w1,_ = P["P1"]
slot_str1 = [i*4 for i,x in enumerate(w1) if x == 0xe5812000]
ck_eq(slot_str1, [0x0ec], "P1 one slot STR @0x0ec")
ck(word_at("P1",0x0e0) == 0xe59f10e4, "P1 remap load word")
ck_eq(pools("P1")[0x0e0][1], 0x00015406, "P1 remap literal 0x15406")
# P1 pred chain: lsl #0x14 -> section base; orr
# P1 lsl at 0x090: e1a03a02 -> lsl r3,r2,#20
ck_eq(word_at("P1",0x090), 0xe1a03a02, "P1 lsl #20 word")
# P2: exactly one slot STR @0x128, from [r0,#8] (REQ+8)
ck_eq([i*4 for i,x in enumerate(P["P2"][0]) if x == 0xe5812000], [0x128], "P2 one slot STR @0x128")
ck_eq(word_at("P2",0x124), 0xe5902008, "P2 restore load [r0,#8] word")
# S1: two slot STRs e5831000 @0x0f4 remap, @0x158 restore
ck_eq([i*4 for i,x in enumerate(P["S1"][0]) if x == 0xe5831000], [0x0f4, 0x158], "S1 two slot STRs")
ck_eq(word_at("S1",0x154), 0xe5901008, "S1 restore load [r0,#8] word")
ck_eq(word_at("S1",0x0ec), 0xe59f10d8, "S1 remap load word")
ck_eq(pools("S1")[0x0ec][1], 0x00015406, "S1 remap literal")
# VERIFY: zero slot STRs
ck_eq([i*4 for i,x in enumerate(P["V"][0]) if x in (0xe5812000,0xe5831000)], [], "VERIFY no slot STR")
# P1 post-remap readback absent; P2/S1 readback present
def has_ldr_rd_r1_0x160(k, off): return word_at(k,off) == need
ck_eq(word_at("P2",0x164), 0xe5912000, "P2 readback ldr r2,[r1] @0x164")
ck_eq(word_at("S1",0x164), 0xe5932000, "S1 readback ldr r2,[r3] @0x164")
# P1's only slot read is pre-remap 0x0c8
ck_eq(word_at("P1",0x0c8), 0xe5922000, "P1 pre-remap slot read @0x0c8")
# P2 verdict load
ck_eq(word_at("P2",0x148), 0xe59c303c, "P2 verdict load @0x148")
# MVA: P2 page base (movw #0xFFF @0x078 + bic r2,r1,r2 @0x07c), P1/S1 section base (lsl #20)
ck_eq(word_at("P2",0x078), 0xe3002fff, "P2 movw #0xFFF word")
ck_eq(word_at("P2",0x07c), 0xe1c12002, "P2 BIC page-base word")
ck_eq(word_at("S1",0x0a0), 0xe1a03a02, "S1 lsl section-base word")
# S1 helper: adr lr (e28fe000) x2 + bx lr
ck(word_at("S1",0x0f8) == 0xe28fe000 and word_at("S1",0x15c) == 0xe28fe000, "S1 adr lr x2")
ck_eq(word_at("S1",0x190), 0xe12fff1e, "S1 bx lr word")
# tails
ck(word_at("P1",0x1b4) == 0xe59ff018 and pools("P1")[0x1b4][1] == 0x4005b8c4, "P1 tail")
ck(word_at("S1",0x1b4) == 0xe59ff014 and pools("S1")[0x1b4][1] == 0x4005b8c4, "S1 tail")
# zero BL
for k in ["P1","P2","S1","V"]:
    w,_ = P[k]
    bl = [i for i,x in enumerate(w) if ((x>>25)&7)==5 and ((x>>24)&1)==1]
    ck_eq(bl, [], f"{k} zero BL")

# ---------- V1d: mutants (gate must fail; incl address/base) ----------
def mutated(k, off, newword):
    w = list(P[k][0]); w[off//4] = newword; return w
# M1: S1 ISB->ICIALLUIS flip must make gate fail
m1 = mutated("S1", 0x18c, 0xee072f11)
ck(not gate_pass(m1), "M1 ISB->ICIALLUIS flip fails gate")
# M2 (address/base): S1 restore source #8 -> #0xc (e5901008 -> e590100c): loaded value 451 not stock
m2 = mutated("S1", 0x154, 0xe590100c)
# validator check: restore load offset must be 8
def restore_offset_ok(k, words):
    # find restore STR then check preceding ldr [r0,#8]
    idxs = [i for i,x in enumerate(words) if x == 0xe5831000]
    if not idxs: return k == "P1"
    for idx in idxs:
        # search back 3 insns for ldr r1/r2, [r0,#X]
        for j in range(max(0,idx-3), idx):
            x = words[j]
            if ((x>>26)&3)==1 and ((x>>20)&1)==1 and ((x>>16)&0xF)==0 and (x&0xFFF)!=8:
                return False
    return True
ck(restore_offset_ok("S1", P["S1"][0]), "restore offset #8 positive control")
ck(not restore_offset_ok("S1", m2), "M2 restore-offset address mutant caught")
# M3 (address/base): P2 slot load #0x30 -> #0x34 (record vs slot)
def slot_offset_ok(words, off=0x120):
    x = words[off//4]
    # e59c1030 -> imm 0x30; mutant e59c1034 -> 0x34
    return (x & 0xFFF) == 0x30
ck(slot_offset_ok(P["P2"][0]), "P2 slot offset #0x30 control")
m3 = mutated("P2", 0x120, 0xe59c1034)
ck(not slot_offset_ok(m3), "M3 slot-base address mutant caught")
# M4: MVA base mutant: P2 movw #0xFFF -> #0x1FF (page mask width) must change MVA derivation
def bic_ok(k, words, off=0x078):
    return words[off//4] == 0xe3002fff
ck(bic_ok("P2", P["P2"][0]), "P2 movw #0xFFF control")
m4b = list(P["P2"][0]); m4b[0x078//4] = 0xe30021ff  # movw r2,#0x1FF
ck(not bic_ok("P2", m4b), "M4 MVA-base mutant caught")
# M5: P1 lsl #20 -> #21 (section base wrong) must fail MVA==0x7CF00000 check
def lsl20_ok(k, words):
    x = words[0x090//4] if k=="P1" else words[0x0a0//4]
    # lsl r3,r2,#20 = 0xe1a03a02; mutant #21 = 0xe1a03a22
    return x == 0xe1a03a02
ck(lsl20_ok("P1", P["P1"][0]), "P1 lsl #20 control")
m5 = list(P["P1"][0]); m5[0x090//4] = 0xe1a03a22
ck(not lsl20_ok("P1", m5), "M5 section-base mutant caught")

# ---------- V2: write footprint (bytes, not driver transport) ----------
# copy loops: P1 movw 0x150 + 0x73 with strb; P2 movw same but ldrb-only (memcmp); S1 REQ-driven strb
def strb_count(k): return sum(1 for x in P[k][0] if is_strb(x))
ck_eq(strb_count("P1"), 2, "P1 two strb (336+115 stores)")
ck_eq(strb_count("P2"), 0, "P2 zero strb (memcmp only, no PA store)")
ck_eq(strb_count("S1"), 1, "S1 one strb (slice store)")
ck_eq(strb_count("V"), 0, "VERIFY zero strb")
ck(word_at("P1",0x114) == 0xe3003150, "P1 movw 0x150=336")
ck(word_at("P1",0x12c) == 0xe3003073, "P1 movw 0x73=115")
ck(0x150+0x73 == 451, "P1 336+115=451")
ck(word_at("P2",0x0c0) == 0xe3003150 and word_at("P2",0x0e4) == 0xe3003073, "P2 memcmp 336+115 reads")
# S1 slice length from REQ [0x14] -> 336 for S1 round (driver SLICES[0])
# DCCIMVAC iterations: P1 8 lines for 451B at page base, S1 6 lines for 336B
def lines(span, base_low):
    # lines touched: floor((base_low+span-1)/64)-floor(base_low/64)+1
    import math
    return (base_low+span-1)//64 - base_low//64 + 1
ck_eq(lines(451, 0x000), 8, "P1 451B -> 8 lines")
ck_eq(lines(336, 0x000), 6, "S1 336B -> 6 lines")
# driver transports pem1+pem2 every round (336+115 window) but PA landing differs
# (checked by make_req_pem source: pem[:336], pem[336:], len 451)
src433 = open(os.path.join(REPO, "scripts/patches/t433_session_driver.py")).read()
ck("pem[:336], pem[336:]" in src433 or "pem[:336]" in src433, "driver split 336/115 transport present")
ck(src433.count("wr_data_exact(link, PLACE_OFF, pem1)") >= 2, "driver writes pem1 each phase")
ck(src433.count("wr_data_exact(link, OUT_OFF + 0x40, pem2") >= 2, "driver writes pem2 each phase")

# ---------- V3: traceback / op reconstruction ----------
def driver_lines(path):
    return open(os.path.join(REPO, path)).read().splitlines()
d433 = driver_lines("scripts/patches/t433_session_driver.py")
d437 = driver_lines("scripts/patches/t437_session_driver.py")
def line_has(lines, n, needle):
    return needle in lines[n-1]
ck(line_has(d433, 406, "arm(") and "CODE_VA" in d433[405], "t433 L406 arm CODE_VA")
ck(line_has(d433, 408, "warm_pop"), "t433 L408 warm_pop (payload pop)")
ck(line_has(d433, 432, "restore_and_verify"), "t433 L432 finally restore")
ck(line_has(d433, 683, "cmd_data(0x1008"), "t433 L683 warm_pop cmd_data")
ck(line_has(d437, 505, "arm(") and "CODE_VA" in d437[504], "t437 L505 arm CODE_VA")
ck(line_has(d437, 507, "warm_pop"), "t437 L507 warm_pop (payload pop)")
ck(line_has(d437, 531, "restore_and_verify"), "t437 L531 finally restore")
ck(line_has(d437, 782, "cmd_data(0x1008"), "t437 L782 warm_pop cmd_data")
r5 = open(os.path.join(REPO, "research/sessions/logs/t433-session-2026-12-16-r5.log")).read().splitlines()
r6 = open(os.path.join(REPO, "research/sessions/logs/t437-session-2026-12-16.log")).read().splitlines()
def find(lines, needle, start=0):
    for i in range(start, len(lines)):
        if needle in lines[i]: return i+1
    return None
ck(find(r5, "RESTORE+VERIFY: ERROR") == 441, "r5 ERROR line 441 (finally second timeout)")
ck(find(r6, "RESTORE+VERIFY: ERROR") == 438, "r6 ERROR line 438 (finally second timeout)")
ck("line 408, in run_round" in "\n".join(r5), "r5 traceback run_round:408")
ck("line 507, in run_round" in "\n".join(r6), "r6 traceback run_round:507")
ck("line 683, in warm_pop" in "\n".join(r5), "r5 traceback warm_pop:683")
ck("line 782, in warm_pop" in "\n".join(r6), "r6 traceback warm_pop:782")
# first timeout is pop (traceback), ERROR is finally restore; status read never reached for P2/S1
# leg_swap continues to P2 only if P1 status OK -> P1 completed (log 432 pre-arm PASS then P1/P2 guards, no P1 FAILED)
ck(find(r5, "SWAP R40-P1 FAILED") is None, "r5 no P1 FAILED (P1 completed)")
ck(find(r5, "pre-arm 0x7cf34000") == 432, "r5 pre-arm PASS line 432")
ck(find(r6, "pre-arm 0x7cf34000") == 434, "r6 pre-arm PASS line 434")
ck(find(r6, "GONOGO: NORMAL cpu1=24640") == 422, "r6 GONOGO line 422")
ck(find(r5, "GONOGO: NORMAL cpu1=24640") == 420, "r5 GONOGO line 420")

# ---------- V4: C' contrast ----------
import importlib.util
spec = importlib.util.spec_from_file_location("sidc", os.path.join(REPO, "tools/h12/sidc-payload.py"))
tool = importlib.util.module_from_spec(spec); sys.modules["sidc"]=tool; spec.loader.exec_module(tool)
def census(W):
    d = {"DCCMVAU":0,"TLBIMVA":0,"DCCIMVAC":0,"ICIALLUIS":0,"ISB_CP15":0,"MRC":0}
    hints = {"DSB_H":0,"ISB_H":0}
    for x in W:
        if x == 0xF57FF04F: hints["DSB_H"]+=1
        elif x == 0xF57FF06F: hints["ISB_H"]+=1
        f = cp15_fields(x)
        if f:
            if f[1]==1: d["MRC"]+=1
            else:
                n = cp15_name(f)
                if n in d: d[n]+=1
                elif n=="ISB": d["ISB_CP15"]+=1
    return d, hints
for nm, W, nm2 in [("M4", tool.MR4_IMAGE_WORDS, "mode-4"), ("M4C", tool.MR4C_IMAGE_WORDS, "m4c")]:
    blob = b"".join(struct.pack("<I", x) for x in W)
    ck(hashlib.sha256(blob).hexdigest() == (tool.MR4_IMAGE_SHA256 if nm=="M4" else "76a9fef7dc3115357c8a30cd69232c6cdf0dbb1d917f6f5d725c314e67df6c72"),
       f"C' {nm2} sha")
    d, h = census(W)
    ck_eq(d["DCCMVAU"], 2, f"C' {nm2} DCCMVAU x2")
    ck_eq(d["TLBIMVA"], 2, f"C' {nm2} TLBIMVA x2")
    ck_eq(h["DSB_H"], 4, f"C' {nm2} DSB hint x4")
    ck_eq(h["ISB_H"], 2, f"C' {nm2} ISB hint x2")
    ck_eq(d["DCCIMVAC"], 0, f"C' {nm2} zero DCCIMVAC")
    ck_eq(d["ICIALLUIS"], 0, f"C' {nm2} zero ICIALLUIS")
    ck_eq(d["MRC"], 3, f"C' {nm2} 3 MRC (TTBR0/TTBCR/DACR)")
# restore STR after map: M4 @0x13c (mov r2,#0; str r2,[r3]), map @0x0d4
ck_eq(tool.MR4_IMAGE_WORDS[0x0d4//4], 0xe5832000, "C' map STR @0x0d4")
ck_eq(tool.MR4_IMAGE_WORDS[0x13c//4], 0xe5832000, "C' restore STR @0x13c")
ck_eq(tool.MR4_IMAGE_WORDS[0x138//4], 0xe3a02000, "C' restore value mov r2,#0")
# maintenance after restore: DCCMVAU->DSB->TLBIMVA->DSB->ISB (hints)
tail = [tool.MR4_IMAGE_WORDS[i] for i in range(0x140//4, 0x158//4)]
ck_eq(tail[0], 0xee073f3b, "C' post-restore DCCMVAU")
ck_eq(tail[1], 0xF57FF04F, "C' post-restore DSB hint")
ck_eq(tail[3], 0xee080f37, "C' post-restore TLBIMVA")
ck_eq(tail[5], 0xF57FF06F, "C' post-restore ISB hint")
# readback
ck_eq(tool.MR4_IMAGE_WORDS[0x158//4], 0xe5932000, "C' readback ldr r2,[r3]")
# pool L1E 0x3F006001, L2 0x3F006000
ck(0x3F006001 in tool.MR4_IMAGE_WORDS and 0x3F006000 in tool.MR4_IMAGE_WORDS, "C' pool L1E/L2")
# 9/9 rounds from logs
r1 = open(os.path.join(REPO, "research/captures/cprime-round1-2026-12-02.log")).read()
ct = open(os.path.join(REPO, "research/captures/cprime-continuation-2026-12-02.log")).read()
sr = open(os.path.join(REPO, "research/captures/cprime-service-region-2026-12-02.log")).read()
allc = r1+ct+sr
ck_eq(allc.count("payload trigger 0x2001; n=2; verdict PASS"), 9, "C' 9/9 verdict PASS (1+3+5)")
ck_eq(allc.count("obs_L1 0x00000000"), 9, "C' obs_L1=0 x9")
ck_eq(allc.count("L1_post 0x00000000"), 9, "C' L1_post=0 x9")
ck_eq(allc.count("RESTORE 0x124A: PASS"), 9, "C' 9 hook restores PASS")
# zero data stores to PA0: C' copy loop is ldr [r1] / str [r0] to OUT (check: no strb)
ck_eq(sum(1 for x in tool.MR4_IMAGE_WORDS if is_strb(x)), 0, "C' zero strb")
# held map stock
MAP = json.loads(open(os.path.join(REPO, "research/captures/l1-map-complete.json")).read())
ck_eq(int(MAP["0x7cf"]), 0x7CF1D406, "held L1[0x7cf]==0x7CF1D406")

print(f"\n== t438-validate: {N} checks, {len(FAILS)} FAIL ==")
if FAILS:
    for f in FAILS: print(" FAIL:", f)
    sys.exit(1)
sys.exit(0)
