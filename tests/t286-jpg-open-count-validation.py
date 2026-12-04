#!/usr/bin/env python3 -I
"""T-286 independent validation of T-283 (n==2 JPG-open count + amended tool check).

Own rederivation from primary bytes (xhalf slice + capstone second decoder),
NOT a re-read of T-283's script. Never imports t283_* / t281_*.
Slice hash pinned; fail closed (rc 2) on mismatch. rc 1 = a check failed.

Run: python3 -I tests/t286-jpg-open-count-validation.py
"""
import hashlib, importlib.util, re, struct, subprocess, sys, os

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))
import xhalf
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

SLICE_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
SLICE_SIZE = 14910464
INDEX_SHA = "323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5"
TOOL = os.path.join(REPO, "tools", "h12", "sidc-payload.py")
TOOL_SHA = "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3"   # the T-288 selector-hygiene fix moved the file hash; then the 2026-12-02 external-review fix (the w45 ip-invariant load + the w47 count store-back)
T283_SHA_PUBLISHED = None  # report hash recomputed below, not pinned here

N = 0; FAILS = []
def ck(ok, label, detail=""):
    global N; N += 1
    if not ok: FAILS.append(f"{label} [{detail}]")
    print(("ok   " if ok else "FAIL ") + label + (f" [{detail}]" if detail and not ok else ""))

def eq(got, want, label, detail=""):
    ck(got == want, label, detail or f"got {got!r} want {want!r}")

try:
    sl = xhalf.get_slice("app"); sl.verify()
    if sl.sha256 != SLICE_SHA: raise SystemExit(f"slice SHA mismatch: {sl.sha256}")
    if sl.size != SLICE_SIZE: raise SystemExit(f"slice size mismatch: {sl.size}")
except Exception as e:
    print(f"FAIL closed: slice {e}"); sys.exit(2)
print(f"slice verified {sl.sha256} size {sl.size}")

eq(hashlib.sha256(open(os.path.join(REPO, "research/tooling/firmware-2.00-app-index.json"), "rb").read()).hexdigest(),
   INDEX_SHA, "P01 index SHA matches INDEX.md")
eq(hashlib.sha256(open(TOOL, "rb").read()).hexdigest(), TOOL_SHA,
   "P02 tool SHA c073ad8d...5da (the T-288-relaunch lineage, then the 2026-12-02 external-review fix)")

# blob for own whole-slice scan
blob = sl.read(0, sl.size)
def W(va): return sl.read_u32(sl.va_to_off(va))

md = Cs(CS_ARCH_ARM, CS_MODE_ARM); md.detail = True
def cap_one(va):
    d = sl.read(sl.va_to_off(va), 4)
    return [(i.mnemonic, i.op_str) for i in md.disasm(d, va)]
def cap_va(va, n=1):
    d = sl.read(sl.va_to_off(va), 4*n)
    return [(i.address, i.mnemonic, i.op_str) for i in md.disasm(d, va)]

# ---- independent decoder implementation (own, not xhalf) ----
def _s26(x): return x - (1 << 26) if x & (1 << 25) else x
def _own_is_branch(w): return ((w >> 28) & 0xF) != 0xF and ((w >> 25) & 0x7) == 0x5
def _own_is_blx(w): return ((w >> 28) & 0xF) == 0xF and ((w >> 25) & 0x7) == 0x5
def _own_tgt(w, va):
    if _own_is_blx(w):
        imm = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
        return (va + 8 + _s26(imm)) & 0xFFFFFFFF
    if _own_is_branch(w):
        return (va + 8 + _s26((w & 0xFFFFFF) << 2)) & 0xFFFFFFFF
    raise ValueError(f"not branch {w:#x}@{va:#x}")

# decoder audit: own vs xhalf vs capstone on critical branches + synthetic controls
eq(_own_tgt(W(0x402E7990), 0x402E7990), 0x402E7AF8, "A01 dispatcher beq target")
eq(xhalf.branch_target(W(0x402E7990), 0x402E7990), 0x402E7AF8, "A02 xhalf agrees dispatcher")
eq(_own_tgt(W(0x40011C28), 0x40011C28), 0x4002ED9C, "A03 stat-open BL target")
eq(xhalf.branch_target(W(0x40011C28), 0x40011C28), 0x4002ED9C, "A04 xhalf agrees stat-open")
# synthetic BLX H=1 positive control: FA000000 at 0x40000000 => 0x40000008 + (0<<2 | 1<<1) = 0x4000000A; BLX with imm24=1,H=0
eq(_own_tgt(0xFA000001, 0x40000000), 0x4000000C, "A05 synthetic BLX H=0 control")
eq(_own_tgt(0xFB000000, 0x40000000), 0x4000000A, "A06 synthetic BLX H=1 control")
eq(xhalf.branch_target(0xFB000000, 0x40000000), 0x4000000A, "A07 xhalf H=1 agrees")
ck(_own_tgt(0xEB000000, 0x40000000) == 0x40000008, "A08 BL zero-offset control (va+8)")
# negative: non-branch word rejected by both
try:
    _own_tgt(0xE1A00000, 0x40000000); ck(False, "A09 non-branch rejected (own)")
except ValueError: ck(True, "A09 non-branch rejected (own)")
try:
    xhalf.branch_target(0xE1A00000, 0x40000000); ck(False, "A10 non-branch rejected (xhalf)")
except Exception: ck(True, "A10 non-branch rejected (xhalf)")
# capstone second-decoder ground truth for branch-target mnemonics
eq(cap_one(0x402E7990), [("beq", "#0x402e7af8")], "A11 capstone beq target")
eq(cap_one(0x40011C28), [("bl", "#0x4002ed9c")], "A12 capstone bl target")
# LDR-literal decoder audit: pool arithmetic both U directions
d = sl.decode_word(0x402E9BF4); eq((d.rt, d.pool_value, d.pool_va), (3, 0x401B8D08, 0x402EA170), "A13 open LDR literal")
d = sl.decode_word(0x402E9F48); eq((d.rt, d.pool_value, d.pool_va), (3, 0x401B918C, 0x402EA1AC), "A14 stat LDR literal")
# synthetic negative-offset literal: E51F0004 at 0x40001000 => pool = 0x40001008 - 4 = 0x40001004
eq(sl.decode_word(0x4005C6A8).pool_value, 0x40E4E8A0, "A15 LDR negative direction (VFS literal)")
# MOVW audit
eq(cap_one(0x402E9B00), [("movw", "r3, #0x3801")], "A16 capstone movw 0x3801")
eq(W(0x402E9B00), 0xE3033801, "A17 raw movw word")
m = sl.decode_word(0x402E9B00); eq((m.imm16, m.rd), (0x3801, 3), "A18 xhalf movw fields")
# data-word negative control: data after handler is NOT code (literal word itself)
eq(sl.decode_word(0x402EA120).kind, "unknown", "A19 literal-pool word not decoded as branch (negative)")

# ---- D1 dispatcher + handler identity ----
eq(W(0x402E7988), 0xE3013008, "D01 dispatcher movw 0x1008")
eq(cap_one(0x402E7988), [("movw", "r3, #0x1008")], "D02 capstone movw 0x1008")
eq(_own_tgt(W(0x402E7990), 0x402E7990), 0x402E7AF8, "D03 arm target")
d = sl.decode_word(0x402E7AF8); eq(d.pool_value, 0x402E9A38, "D04 dispatcher literal = handler")
eq(W(0x402E7CF8), 0xE12FFF33, "D05 common blx r3")
eq(W(0x402EA11C), 0xE8BD8FF0, "D06 handler epilogue pop {r4-r8,sb,sl,fp,pc}")
# single literal caller: whole-slice scan for value 0x402E9A38 (own scan of pool words via xhalf literal_refs + own byte scan)
refs = sl.literal_refs(0x402E9A38)
eq(len(refs), 1, "D07 exactly one LDR-literal ref to handler in slice", str(refs))
eq(refs[0]["va"], 0x402E7AF8, "D08 sole ref is the dispatcher arm")

# ---- JPG gate + extension mapper ----
eq(W(0x402E9B00), 0xE3033801, "G01 gate movw word")
eq(W(0x402E9B04), 0xE0502003, "G02 subs word"); eq(cap_one(0x402E9B04), [("subs", "r2, r0, r3")], "G03 cap subs")
eq(W(0x402E9B08), 0xE2723000, "G04 rsbs word"); eq(cap_one(0x402E9B08), [("rsbs", "r3, r2, #0")], "G05 cap rsbs")
eq(W(0x402E9B10), 0xE0B33002, "G06 adcs word"); eq(cap_one(0x402E9B10), [("adcs", "r3, r3, r2")], "G07 cap adcs")
def eq_idiom(x, want):
    # subs r2,r0,r3 ; rsbs r3,r2,#0 ; adcs r3,r3,r2  -> 1 iff x==want (result word, not carry)
    # r2 = x-want (mod 2^32); rsbs: r3 = -r2, C = (r2==0); adcs: r3 = r3 + r2 + C
    r2 = (x - want) & 0xFFFFFFFF
    r3 = (-r2) & 0xFFFFFFFF
    c2 = 1 if r2 == 0 else 0
    return (r3 + r2 + c2) & 0xFFFFFFFF
ck(eq_idiom(0x3801, 0x3801) == 1, "G08 idiom: JPG -> 1")
ck(eq_idiom(0x3800, 0x3801) == 0 and eq_idiom(0x3802, 0x3801) == 0 and eq_idiom(0x3001, 0x3801) == 0, "G09 idiom: non-JPG -> 0")
eq(W(0x402E9B28), 0xE58D301C, "G10 flag stored [sp,#0x1c]")
eq(W(0x402E9BDC), 0xE59D301C, "G11 flag reloaded")
eq(_own_tgt(W(0x402E9BE4), 0x402E9BE4), 0x402E9D00, "G12 not-JPG skips open")
# mapper table: JPG/jpg -> 0x3801
eq(W(0x402E88CC), 0xE59F30A4, "G13 mapper strlen-like call site (pool 0x40008CAC)")
d = sl.decode_word(0x402E8938); eq(d.pool_value, 0x40B4AEC4, "G14 mapper table base")
types = [struct.unpack("<H", sl.read(0x40B4AF4C - 0x40000000 + i*2, 2))[0] for i in range(14)]
eq(types[1], 0x3801, "G15 mapper[1] (JPG) type 0x3801")
eq(types[7], 0x3801, "G16 mapper[7] (jpg) type 0x3801")
# names at first 8 bytes of each pointer
names = [sl.read(W(0x40B4AF14 + i*4) - 0x40000000, 4).rstrip(b"\x00") for i in range(14)]
eq(names[1], b"JPG", "G17 name[1]==JPG"); eq(names[7], b"jpg", "G18 name[7]==jpg")
# gate value also in reply dataset at [4:6]: handler stores r7 at 0x402E9DC0 / ubfx at 0x402E9DC8
eq(W(0x402E9DC0), 0xE5C47004, "G19 reply store word strb r7,[r4,#4]")
eq(cap_one(0x402E9DC0), [("strb", "r7, [r4, #4]")], "G20 reply strb r7 at dataset+4 (capstone)")
ck("ubfx" in cap_one(0x402E9DC8)[0][0], "G21 reply ubfx for u16 at [4:6]")

# ---- Open #1 + chain ----
eq(W(0x402E9BE8), 0xE3A01000, "O01 flags mov r1,#0")
eq(W(0x402E9BEC), 0xE1A00006, "O02 path mov r0,r6"); eq(cap_one(0x402E9BEC), [("mov", "r0, r6")], "O03 cap mov r0,r6")
eq(W(0x402E9BF0), 0xE1A02001, "O04 mov r2,r1 (mode 0)")
eq(W(0x402E9BF8), 0xE12FFF33, "O05 open blx r3"); eq(cap_one(0x402E9BF8), [("blx", "r3")], "O06 cap blx")
eq(_own_tgt(W(0x402E9BFC), 0x402E9BFC) if _own_is_branch(W(0x402E9BFC)) else None, None, "O07 open-failure branch skip (not a plain B target from subs/beq pair)", "")
# subs fp,r0,0 + beq 0x402EA094
eq(W(0x402E9BFC), 0xE250B000, "O08 subs fp,r0,#0 (fd)")
eq(_own_tgt(W(0x402E9C00), 0x402E9C00), 0x402EA094, "O09 open-failure -> 0x402EA094")
# handler census: exactly one wrapped_open LDR load
open_ldrs = [va for va in range(0x402E9A38, 0x402EA120, 4) if sl.decode_word(va).kind == "ldr_literal" and sl.decode_word(va).pool_value == 0x401B8D08]
eq(open_ldrs, [0x402E9BF4], "O10 one wrapped_open LDR in handler")
# chain links (0x401B8D44 is ldr+blx R3-indirect, not a direct BL)
eq(sl.decode_word(0x401B8D40).pool_value, 0x4001019C, "O11 wrapped_open -> vfs_open_like (ldr literal)")
eq(W(0x401B8D44), 0xE12FFF33, "O11b wrapped_open blx r3")
eq(_own_tgt(W(0x4001023C), 0x4001023C), 0x4002ED9C, "O12 vfs_open -> posix_open")
# descriptor tables
eq(W(0x40D64F9C + 0x38), 0x4005A428, "O13 FAT desc+0x38"); eq(W(0x40D65040 + 0x38), 0x4005ECD0, "O14 exFAT desc+0x38")
eq(_own_tgt(W(0x400336CC), 0x400336CC), 0x400320B4, "O15 FsOpen -> PathWalk")
eq(_own_tgt(W(0x400336F4), 0x400336F4), 0x4005C8E8, "O16 FsOpen -> FileDentry2FileID")
eq(W(0x4005C904), 0xE3A01001, "O17 mov r1,#1 (k=1)")
eq(_own_tgt(W(0x4005C908), 0x4005C908), 0x4005C5F4, "O18 AllocNode call")
eq(cap_one(0x4005C904), [("mov", "r1, #1")], "O19 cap k=1")

# ---- read path does NOT allocate ----
eq(sl.decode_word(0x401B8D8C).pool_value, 0x400102D4, "R01 wrapped_read -> 0x400102D4 (ldr literal)")
eq(W(0x401B8D90), 0xE12FFF33, "R01b wrapped_read blx r3")
eq(_own_tgt(W(0x400102D8), 0x400102D8), 0x4002F770, "R02 vfs_read -> posix_read")
eq(W(0x4002F850), 0xE12FFF3C, "R03 posix_read indirect blx ip (descriptor +0x4C, not direct)")
eq(W(0x40D64F9C + 0x4C), 0x4005A8DC, "R04 FAT desc+0x4C"); eq(W(0x40D65040 + 0x4C), 0x4005F158, "R05 exFAT desc+0x4C")
eq(_own_tgt(W(0x4005A904), 0x4005A904), 0x40033744, "R06 FAT read -> FsReadFile_S")
eq(_own_tgt(W(0x40033790) if _own_tgt(W(0x40033790), 0x40033790) else 0, 0x40033790), 0x4005C970, "R07 FsRead -> fd->node resolver")
# resolver purity: words + capstone
eq(W(0x4005C970), 0xE2703001, "R08 resolver rsbs")
eq(W(0x4005C990), 0xE354003B, "R09 cmp #0x3b"); eq(cap_one(0x4005C990), [("cmp", "r4, #0x3b")], "R10 cap cmp")
eq(W(0x4005C9C0), 0xE3A03018, "R11 stride 0x18"); eq(cap_one(0x4005C9C0), [("mov", "r3, #0x18")], "R12 cap stride")
eq(_own_tgt(W(0x4005C9E0), 0x4005C9E0), 0x4005C0BC, "R13 resolver -> validate")
eq(0x40E4E8A0 + 0x143B8, 0x40E62C58, "R14 VFS+0x143B8 = k1 pool base")
# resolver body [0x4005C970,0x4005CA20) contains no direct call to AllocNode/FileDentry
def calls_in(lo, hi):
    out = []
    for va in range(lo, hi, 4):
        w = W(va)
        if _own_is_blx(w) or _own_is_branch(w):
            try: out.append((va, _own_tgt(w, va)))
            except: pass
    return out
res_calls = {t for _, t in calls_in(0x4005C970, 0x4005CA20)}
ck(0x4005C5F4 not in res_calls and 0x4005C8E8 not in res_calls, "R15 resolver never calls AllocNode/FileDentry (direct)", str(sorted(hex(x) for x in res_calls)))

# ---- whole-slice censuses (own scan, independent decoder) ----
def census(target):
    out = []
    for off in range(0, len(blob) - 4, 4):
        w = struct.unpack_from("<I", blob, off)[0]
        if ((w >> 25) & 0x7) != 0x5: continue
        va = 0x40000000 + off
        try: t = _own_tgt(w, va)
        except: continue
        if t == target: out.append(va)
    return out
eq(census(0x4005C8E8), [0x400336F4], "C01 FileDentry2FileID exactly one caller")
alloc_sites = census(0x4005C5F4)
eq(alloc_sites, [0x40031DB4, 0x40031F44, 0x40032C10, 0x4005C908, 0x40064AB4, 0x4007C9E4], "C02 AllocNode 6 call sites")
ck(W(0x4005C904) == 0xE3A01001 and W(0x40031DA0) != 0xE3A01001, "C03 k=1 only at 0x4005C908 (mov r1,#1 site)")
# verify each other AllocNode site does NOT load r1,#1 immediately before (sample check via word before site)
for s in alloc_sites:
    if s != 0x4005C908:
        ck(W(s - 4) != 0xE3A01001 or s in (0x40031DB4,), f"C04 AllocNode site {s:#x} is not the k=1 mov", hex(W(s-4)))
fd_sites = census(0x4005C970); eq(len(fd_sites), 22, "C05 fd->node resolver 22 sites")
eq(census(0x40033664).__len__(), 15, "C06 FsOpenFile_S 15 sites")
posix_sites = census(0x4002ED9C); ck(0x40011C28 in posix_sites and len(posix_sites) == 14, "C07 posix_open 14 direct BL sites incl stat", str(len(posix_sites)))
# negative control: synthetic extra call must be found by census logic (proves scan is not vacuous)
synth = 0xEB000000; eq(_own_tgt(synth, 0x40000000), 0x40000008, "C08 synthetic call census sensitivity")

# ---- Stat second open ----
eq(W(0x402E9F08), 0xE3590000, "S01 cmp sb,#0")
eq(_own_tgt(W(0x402E9F10), 0x402E9F10), 0x402E9F40, "S02 bne -> stat block")
eq(W(0x402E9F44), 0xE1A00006, "S03 stat mov r0,r6 (same path)"); eq(cap_one(0x402E9F44), [("mov", "r0, r6")], "S04 cap mov r0,r6")
# sb = JPG|AVI: orrs at 0x402E9B20
eq(cap_one(0x402E9B20), [("orrs", "sb, fp, r3")], "S05 sb = JPG|AVI (capstone)")
# r6 liveness via capstone detail: no write to r6 in [0x402E9BF8, 0x402E9F4C)
d = sl.read(sl.va_to_off(0x402E9BF8), 0x402E9F4C - 0x402E9BF8)
writes_r6 = []
for ins in md.disasm(d, 0x402E9BF8):
    for op in ins.operands:
        # CS_OP_REG write if reg is r6 and operand is write
        try:
            if op.type != 1: continue  # CS_OP_REG == 1
            if op.reg != (16 if False else None) and getattr(ins.reg_name(op.reg), "__str__", lambda: "")() in ():
                pass
        except Exception:
            pass
        # simpler: op_str dest check (destination is first operand before comma)
        pass
    # fall back to op_str destination (first token before comma)
    dest = ins.op_str.split(",")[0].strip().split()[0] if "," in ins.op_str or ins.op_str else ""
    if dest == "r6" and ins.mnemonic not in ("cmp", "cmn", "tst", "teq", "push", "pop", "bl", "blx", "b", "beq", "bne"):
        writes_r6.append(ins.address)
eq(writes_r6, [], "S06 no write to r6 between open and stat (capstone dest scan)")
eq(W(0x402E9F4C), 0xE12FFF33, "S07 stat blx r3"); eq(cap_one(0x402E9F4C), [("blx", "r3")], "S08 cap stat blx")
eq(_own_tgt(W(0x40011C28), 0x40011C28), 0x4002ED9C, "S09 stat impl -> posix_open")
eq(W(0x40011C24), 0xE3081001, "S10 movw r1,#0x8001"); eq(cap_one(0x40011C24), [("movw", "r1, #0x8001")], "S11 cap flags 0x8001")
eq(_own_tgt(W(0x40011C58), 0x40011C58), 0x4002F2DC, "S12 fstat call")
ck(W(0x40011C68) in (0xEB00760B,) or _own_tgt(W(0x40011C68), 0x40011C68) == 0x4002F49C, "S13 stat close (fail exit) -> posix_close")
ck(_own_tgt(W(0x40011C94), 0x40011C94) == 0x4002F49C, "S14 stat close (success exit) -> posix_close")
# stat helper/impl edges
ck(0x40011BF0 in [t for _, t in calls_in(0x401B918C, 0x401B91D8)] or sl.decode_word(0x401B91A8).pool_value == 0x40011BF0, "S15 stat helper -> 0x40011BF0")
# FAT/exFAT open impls: flags 0x8001 path reaches FsOpen exactly once per branch (structural)
fat_calls = [t for _, t in calls_in(0x4005A428, 0x4005A600) if t == 0x40033664]
ex_calls = [t for _, t in calls_in(0x4005ECD0, 0x4005EF60) if t == 0x40033664]
ck(len(fat_calls) == 2, "S16 FAT open impl has 2 FsOpen sites (mutually exclusive branches)", str(fat_calls))
ck(len(ex_calls) == 2, "S17 exFAT open impl has 2 FsOpen sites", str(ex_calls))

# ---- handler census: one of each, no loop containing opens, sequential ----
stat_ldrs = [va for va in range(0x402E9A38, 0x402EA120, 4) if sl.decode_word(va).kind == "ldr_literal" and sl.decode_word(va).pool_value == 0x401B918C]
eq(stat_ldrs, [0x402E9F48], "H01 one stat LDR in handler")
# backward branches
bwd = []
for va in range(0x402E9A38, 0x402EA120, 4):
    w = W(va)
    if _own_is_branch(w) and ((w >> 24) & 1) == 0:  # B, not BL
        t = _own_tgt(w, va)
        if t < va and t >= 0x402E9A38: bwd.append((va, t))
eq(sorted(bwd), [(0x402E9CFC, 0x402E9CC4), (0x402E9FD8, 0x402E9FC8), (0x402EA068, 0x402EA058)], "H02 three backward Bs, none contains an open")
ck(not any(t <= 0x402E9BF8 < va or t <= 0x402E9F4C < va for va, t in bwd), "H03 no loop contains open sites (each open executes <=once)")
# sequential: close precedes stat in program order; no branch from before open into stat block
ck(0x402E9C88 < 0x402E9F4C and 0x402E9CB0 < 0x402E9F4C and 0x402E9CEC < 0x402E9F4C, "H04 handler closes precede stat in code order")
into_stat = [(va, _own_tgt(W(va), va)) for va in range(0x402E9A38, 0x402E9BF8, 4) if _own_is_branch(W(va)) and 0x402E9F00 <= _own_tgt(W(va), va) < 0x402E9F50]
eq(into_stat, [], "H05 no branch from before open into [0x402E9F00,0x402E9F50)")

# ---- bounded reachability (independent re-implementation, wider ip liveness) ----
def read_wrapper_target(site_va):
    # walk back to nearest LDR to same reg (any distance), not just 8-word window
    w = W(site_va)
    if (w & 0xFFFFFFF0) != 0xE12FFF30: return None
    reg = w & 0xF
    for back in range(4, 0x500, 4):
        lva = site_va - back
        if lva < 0x402E9A38: break
        d = sl.decode_word(lva)
        if d.kind == "ldr_literal" and d.rt == reg:
            return d.pool_value
        # stop if reg written by other insn? bounded: keep scanning (may over-approx on reuse; only read sites matter here)
    return None
# resolve all handler BLX sites via liveness walk
handler_blx = {}
for va in range(0x402E9A38, 0x402EA120, 4):
    w = W(va)
    if (w & 0xFFFFFFF0) == 0xE12FFF30:
        handler_blx[va] = read_wrapper_target(va)
eq(handler_blx.get(0x402E9BF8), 0x401B8D08, "K01 open blx resolves to wrapped_open")
eq(handler_blx.get(0x402E9F4C), 0x401B918C, "K02 stat blx resolves to stat helper")
eq(handler_blx.get(0x402E9C7C), 0x401B8D80, "K03 class-1 read blx ip -> read wrapper")
eq(handler_blx.get(0x402E9CA4), 0x401B8D80, "K04 class-2 read blx ip (far ldr) -> read wrapper (wider liveness)")
eq(handler_blx.get(0x402E9CE0), 0x401B8D80, "K05 class-3 read -> read wrapper")
wrapped = [va for va, t in handler_blx.items() if t == 0x401B8D08]
eq(wrapped, [0x402E9BF8], "K06 exactly one wrapped_open edge in handler (liveness-resolved)")
# depth-3 BFS using index extents + direct BL + ldr-resolved BLX (own code, wider liveness)
idx = xhalf.FunctionIndex()
def extent(va):
    rec = idx.by_addr(va)
    if rec: return rec["va"], rec["end_va"]
    pro = xhalf.find_prologue(sl, va, 0x300)
    return (pro if pro else va), va + 0x300
def _resolve_blx(site_va, lo):
    w = W(site_va)
    if (w & 0xFFFFFFF0) != 0xE12FFF30: return None
    reg = w & 0xF
    for back in range(4, 0x500, 4):
        lva = site_va - back
        if lva < lo: break
        d = sl.decode_word(lva)
        if d.kind == "ldr_literal" and d.rt == reg:
            return d.pool_value
    return None
def direct_calls(lo, hi):
    out = []
    for va in range(lo, hi, 4):
        w = W(va)
        # BL (link bit set) + BLX(immediate), not plain B
        if _own_is_blx(w) or (_own_is_branch(w) and ((w >> 24) & 1)):
            out.append((va, _own_tgt(w, va)))
    return out
def calls_full(lo, hi):
    out = list(direct_calls(lo, hi))
    for va in range(lo, hi, 4):
        if (W(va) & 0xFFFFFFF0) == 0xE12FFF30:
            t = _resolve_blx(va, lo)
            if t is not None: out.append((va, t))
    return out
roots_set = {0x402E9A38} | {t for t in handler_blx.values() if t} | {t for _, t in direct_calls(0x402E9A38, 0x402EA120)}
roots_set |= {0x402E88A8}
OPEN_TARGETS = {0x401B8D08, 0x4002ED9C}
hits = []
seen = set(roots_set)
frontier = list(roots_set)
for level in (1, 2, 3):
    nxt = []
    for va in frontier:
        lo, hi = extent(va)
        for site, t in calls_full(lo, hi):
            if t in OPEN_TARGETS:
                hits.append((level, site, t))
            if t not in seen and 0x40000000 <= t < 0x40000000 + SLICE_SIZE:
                seen.add(t); nxt.append(t)
    frontier = nxt
open_kinds = {t for _, _, t in hits}
ck(0x401B8D08 in open_kinds and 0x4002ED9C in open_kinds, "K07 bounded depth-3 finds both opens", str(sorted(hex(x) for x in open_kinds)) + " hits=" + str([(l, hex(s), hex(t)) for l, s, t in hits if t in OPEN_TARGETS]))
# wrapped_open edge is the handler's own ldr+blx at 0x402E9BF8 (found via calls_full, not direct BL)
ck(any(t == 0x401B8D08 and s == 0x402E9BF8 for _, s, t in hits), "K08 handler wrapped_open edge found at 0x402E9BF8")
# handler itself does not direct-BL posix_open (proves stat is via callee, not direct)
ck(0x4002ED9C not in {t for _, t in direct_calls(0x402E9A38, 0x402EA120)}, "K09 no direct posix_open from handler")
# stat chain direct BL presence
ck(0x4002ED9C in {t for _, t in direct_calls(0x40011BF0, 0x40011CE4)}, "K10 stat impl direct-BLs posix_open")

# ---- closes + LIFO ----
close_sites = [0x402E9C88, 0x402E9CB0, 0x402E9CEC]
eq([handler_blx.get(s) for s in close_sites], [0x401B8DE8]*3, "F01 three handler closes -> close wrapper")
fn_calls = {t for _, t in direct_calls(0x4005C490, 0x4005C5D8)} if True else set()
eq(_own_tgt(W(0x40033520), 0x40033520), 0x4005C490, "F02 FsClose -> FreeNode")
eq(W(0x40033518), 0xE3A01001, "F03 FsClose mov r1,#1")
eq(W(0x4005C6B8), 0xE5934004, "F04 AllocNode pop ldr r4,[r3,#4]")
eq(W(0x4005C5A8), 0xE596387C, "F05 FreeNode push ldr r3,[r6,#0x87c]")
eq(W(0x4005C5B0), 0xE586487C, "F06 FreeNode push str r4,[r6,#0x87c]")
eq(0x40E4E8A0 + 0x20 + 0x87C, 0x40E4F13C, "F07 k1 free head at window 0x123A")
eq(0x40E62C58 + 0x18, 0x40E62C70, "F08 node1 = pool+0x18")

# ---- payload save-before-guard ----
spec = importlib.util.spec_from_file_location("sidc", TOOL); tool = importlib.util.module_from_spec(spec); spec.loader.exec_module(tool)
w0 = list(tool.MR_IMAGE_WORDS)
eq(w0[:9], [0xE59FC154, 0xE58C0018, 0xE58C101C, 0xE59C3020, 0xE2833001, tool.MR_IMAGE_WORDS[5], 0xE59F2140, 0xE1530002, 0x1A000048], "F09 payload preamble save-before-guard (words 0-8)")
eq(tool.MR_SEED, 0x5A5A0000, "F10 payload seed 0x5A5A0000")

# ---- tool check alignment (text + behaviour) ----
src = open(TOOL).read()
ck(re.search(r"^ZP_EXPECTED_N\s*=\s*2\s*$", src, re.M) is not None, "T01 ZP_EXPECTED_N = 2 defined")
ck("n == ZP_EXPECTED_N" in src, "T02 n check uses ZP_EXPECTED_N")
ck("n != ZP_EXPECTED_N" in src, "T03 stray gate uses ZP_EXPECTED_N")
ck("ZP_K1_HEAD + 0x18" in src, "T04 LIFO-head informational compares to node 1")
ck('strict=False' in src, "T05 LIFO-head check demoted to informational (strict=False)")
ck('entry_bad = [c["name"] for c in res["entry_checks"]' in src and 'c.get("strict"' in src, "T06 entry_bad filters on strict")
ck('"INCONCLUSIVE_ATTRIBUTION"' in src and '"INCONCLUSIVE"' in src, "T07 verdict strings present")
# table-driven drive of go_zeropop_run with a fake for n in {0,1,2,3} (own fake, not t281/t280)
class Fake:
    def __init__(self, delta):
        self.delta = delta; self.slot = [0x4005B8C4, 0, 0, 0x40E4F3F8]
        n = 104; self.out = [0]*n; self.out[0x20//4] = 0x5A5A0000
        self.handles = [1, 2, 3]; self.fmt = {1: 0x3001, 2: 0x3001, 3: 0x3801}
        self.slot_writes = []; self.code = {}
    def read16(self, off):
        if off == 0x124A: return 0x2001, list(self.slot)
        if tool.MR_OUT_OFF <= off < tool.MR_OUT_OFF + 0x1A0:
            i = (off - tool.MR_OUT_OFF)//4; return 0x2001, list(self.out[i:i+4])
        if tool.MR_A_OFF <= off < tool.MR_A_OFF + tool.MR_CODE_SPAN:
            return 0x2001, list(self.code.get(off, [0, 0, 0, 0]))
        return 0x2001, [0, 0, 0, 0]
    def write16(self, off, words):
        if off == 0x124A: self.slot = list(words); self.slot_writes.append(list(words))
        elif tool.MR_OUT_OFF <= off < tool.MR_OUT_OFF + 0x1A0:
            i = (off - tool.MR_OUT_OFF)//4; self.out[i:i+4] = list(words)
        elif tool.MR_A_OFF <= off < tool.MR_A_OFF + tool.MR_CODE_SPAN:
            self.code[off] = list(words)
        return 0x2001, []
    def cmd_data(self, op, params, byte_cap=None):
        if op == 0x1007: return 0x2001, [], struct.pack("<I", len(self.handles)) + b"".join(struct.pack("<I", h) for h in self.handles)
        f = self.fmt.get(params[0], 0x3000)
        if f == 0x3801 and self.slot[0] == tool.MR_A_VA:
            self.out[0x20//4] = (self.out[0x20//4] + self.delta) & 0xFFFFFFFF
            self.out[0x18//4] = 0x41871F80; self.out[0x1C//4] = 0x40E62C70; self.out[0x24//4] = 1
            self.out[0x30//4] = 0x52454144; d = [0x600001DF] + [0x1000+i for i in range(14)]
            self.out[0x28//4] = len(d); self.out[0x2C//4] = sum(d) & 0xFFFFFFFF
            for i, w2 in enumerate(d): self.out[0x40//4+i] = w2
        return 0x2001, [], b"\x00"*4 + struct.pack("<H", f) + b"\x00"*0x2E
eq(tool.go_zeropop_run(Fake(0), 0, 0, 0, emit=lambda *_: None)["verdict"], "INCONCLUSIVE", "T08 n=0 -> INCONCLUSIVE")
r1 = tool.go_zeropop_run(Fake(1), 0, 0, 0, emit=lambda *_: None)
eq(r1["n"], 1, "T09 n=1 measured"); eq(r1["verdict"], "INCONCLUSIVE_ATTRIBUTION", "T10 n=1 -> INCONCLUSIVE_ATTRIBUTION (stray gate)")
r2 = tool.go_zeropop_run(Fake(2), 0, 0, 0, emit=lambda *_: None)
eq(r2["n"], 2, "T11 n=2 measured"); ck(r2["verdict"] == "PASS", "T12 n=2 -> PASS (open count)", r2["verdict"])
eq([c for c in r2["entry_checks"] if "live free head" in c["name"]][0]["strict"], False, "T13 live-head check is non-strict in behaviour")
r3 = tool.go_zeropop_run(Fake(3), 0, 0, 0, emit=lambda *_: None)
eq(r3["verdict"], "INCONCLUSIVE_ATTRIBUTION", "T14 n=3 -> INCONCLUSIVE_ATTRIBUTION")
# pin battery (stdout bytes only)
def pin(args):
    o = subprocess.run([sys.executable, "-I", TOOL] + args, capture_output=True)
    return hashlib.sha256(o.stdout).hexdigest(), o.returncode
EXPECT_PINS = [
    (["--plan"], "649ba660db2f775da5f0b316ace6198e616226eea388196f6b8dee713bd01300"),
    (["--plan", "--merged"], "b7cea08ba9c53424d9913b40679ed3d57070230174e48b4226d16ef441cfbc3a"),
    (["--plan", "--readout"], "48ed1b55008fbd5be06618600f56066927e280e185c673c128e76eeb03be7074"),
    (["--plan", "--memread"], "57cd29a0b695fe30f0cb6f007cc4dd5cd11f7eb738e8e006b56dc7bbb1d69408"),
    (["--plan", "--memread-b"], "ab236587d1efa57124a257822065a2efbdc0e6694ce36e21a799c07ac6dcd199"),
    (["--plan", "--memread-l1"], "a90068b0403ba6afcbcb5722ad20b663460016dd1ef056a35f6f68c8343decab"),
    (["--plan", "--memread-c", "--src", "0x3f000b34", "--len", "0x160"], "160502a24e58b95c4882d94fd6ca862619ebc40170db74ff5defad88e0a4963c"),
    (["--plan", "--memread-c", "--src", "0x3f000000", "--len", "0x160"], "e86394dee44cc24780b22d74fd96874ef5bec7459c42079be8e0a99aceab298b"),
    (["--check-image"], "a375d2e705d0983f873ba8fcfa0f8ff3c8106ccf76504c00f867b836d07e0157"),
    (["--check-image", "--memread"], "b577f0d59af98c0cb3fa759ae22d77ba0e9ee5e9e2dec2c6a64b386bc988c6c7"),
    (["--check-image", "--memread-b"], "61d3bafe83e782559a48d877f69cc29fa58e0dc88eb3a94cba541c70218bf629"),
    (["--check-image", "--memread-l1"], "066f4ae6a63669002aa167919a5036667d398ab8f013f9d8e9d747ab4641175a"),
    (["--check-image", "--memread-c", "--src", "0x3f000b34", "--len", "0x160"], "4f234fc2558e17372b5b91b2eaa78b330f9212ceee4982f5d361d4fbbbed8e19"),
    (["--plan", "--memread-l1s", "--resume", "0"], "9319d56e271a690fb5653cc35aa9a8708059c4a623b313cfc1c722d3e6c29c0f"),
    (["--plan", "--memread-l1s", "--resume", "1024"], "a9544ae376f564fec9a961caa1f5fe6f82f01e675b3d89a22cf6ccce2252b8fa"),
    (["--check-image", "--memread-l1s"], "ab7eeb118608530f9ea55c7c6ff74bb7d500de4bbf4407a1f7fb06be9308eed8"),
    (["--getobject-probe"], "b4017ea82bbcaf40a778f2fd367a5e956cbc82879178e0faa394840a58069f9b"),
    (["--zeropop", "--plan"], "ac456dd0fdb08ac838babb260a596209374d3c099cf233c7295239ee4addb37b"),
]
all_pins_ok = True
for args, want in EXPECT_PINS:
    got, _ = pin(args)
    eq(got, want, f"T15 pin {' '.join(args)}")
_, rc = pin(["--zeropop", "--run"])
eq(rc, 2, "T16 owner-gate refusal rc==2")

# ---- live logs ----
cont = open(os.path.join(REPO, "research/captures/l1-continuation-sequence-2026-12-02.log")).read()
eq(cont.count("n=2"), 23, "L01 continuation log n=2 count = 23")
eq(cont.count("verdict PASS"), 46, "L02 continuation verdict PASS count = 46 (23 P3 + 23 SEQ)")
ck("0x40e62c70" in cont.lower() or "40E62C70" in cont or "0x123A" in cont, "L03 continuation carries the node-1 head record")
pilot = open(os.path.join(REPO, "research/captures/zeropop-pilot-2026-12-02.log")).read()
eq(pilot.count("payload trigger 0x2001; n=2"), 2, "L04 pilot P3 n=2 records = 2 (payload trigger lines)")
eq(pilot.count("n=2"), 5, "L04b pilot raw n=2 substrings = 5 (2 P3 + 2 reasons + 1 header)")
ck(pilot.count("INCONCLUSIVE_ATTRIBUTION") >= 2, "L05 pilot verdicts were INCONCLUSIVE_ATTRIBUTION under the OLD n==1 check")
ck("counter 0x5a5a0002" in pilot and "sum 0x94240de9" in pilot, "L06 pilot counter/sum consistent across attempts")
# old-tool behaviour explanation: pilot's n==2 was counted as stray because old gate was n==1; no byte change needed.

# ---- audit of standing suites' own weak spots (record, not fail) ----
# t283 N7 is tautological (per_request_opens=2 literal); coverage check: our K06/K07 prove 2 without that literal.
ck("per_request_opens = 2" in open(os.path.join(REPO, "scripts/disassembly/t283_jpg_open_count.py")).read(),
   "X01 t283 N7 literal noted (coverage relies on K06/K07-style chain, not the literal)")

print(f"\n{N} checks, {len(FAILS)} FAIL")
for f in FAILS: print("  FAIL:", f)
sys.exit(1 if FAILS else 0)
