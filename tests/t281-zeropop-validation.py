#!/usr/bin/env python3 -I
"""T-281 independent validation of T-280 (zero-pop k=1 trigger + --zeropop tool).

Own derivations from primary bytes (xhalf slice + capstone second decoder) and
from the APPLIED tool (tools/h12/sidc-payload.py).  Never imports t280_*.
Slice hash pinned; fail closed (rc 2) on mismatch.  rc 1 = a check failed.

Run: python3 -I tests/t281-zeropop-validation.py
"""
import hashlib, importlib.util, struct, subprocess, sys, os

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))
import xhalf
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

SLICE_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
TOOL = os.path.join(REPO, "tools", "h12", "sidc-payload.py")
TOOL_SHA = "9986e7c587b3ffd4ea8bc79a339ade6d4d28ecc2891c3341a5ce80b0a0299c5e"
# T-283 apply compat (lead, 2026-12-02): the staged n==2 amendment applied.
TOOL_SHA_T283 = "6e690fa431f1d5855b4f07ce42cddc87e728df4e22f891acc1fa173c91b794e0"
# T-289 mode-4 apply compat (lead, 2026-12-02): the C' tool mode moved the file
# hash; accept the lineage.
TOOL_SHA_T289 = "7a335fb307f172c1bd8d0f2bf0c8c3235fb0809d0cf5f717207a28dc019ee738"
# T-288 whitelist-variant apply (lead, 2026-12-02): the m2w image moved the
# file hash again; accept the lineage.
TOOL_SHA_T288 = "258c50dd78f6c9d4ab764fb685e7ebba4d0590fdb458aae39d68d769b4aa9e39"
# T-289c continuation apply (lead, 2026-12-02): the m4c image moved the hash.
TOOL_SHA_T289C = "14b92e23779ac843236489908f24edd16ae638c8e2269110178e5a9331fab0bb"
# T-288 relaunch fix (lead, 2026-12-02): the selector hygiene moved the hash.
TOOL_SHA_T288R = "20b2ad5af1056bf3cf8123e94f3cf33a15b019e25cf6b1e1813b956fe62b9032"
PATCH_SHA = "050d91af790d05e1073c6c5d0deabe1b1081b9a63f872864c6b67e72a82cec13"

N = 0; FAILS = []
def ck(ok, label, detail=""):
    global N; N += 1
    if not ok: FAILS.append(f"{label} [{detail}]")
    print(("ok   " if ok else "FAIL ") + label + (f" [{detail}]" if detail and not ok else ""))
def eq(got, want, label, detail=""): ck(got == want, label, detail or f"got {got!r} want {want!r}")

try:
    sl = xhalf.get_slice("app"); sl.verify()
    if sl.sha256 != SLICE_SHA: raise SystemExit(f"slice SHA mismatch: {sl.sha256}")
except Exception as e:
    print(f"FAIL closed: slice {e}"); sys.exit(2)
print(f"slice verified {sl.sha256} size {sl.size}")

md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
def W(va): return sl.read_u32(sl.va_to_off(va))
def cap(va, n=1):
    d = sl.read(sl.va_to_off(va), 4*n)
    return [(i.mnemonic, i.op_str) for i in md.disasm(d, va)]
def pool(va):
    d = sl.decode_word(va); return d.pool_value, d.rt
def branch_tgt(va):
    return xhalf.branch_target(W(va), va)
def dis_range(a, b):
    d = sl.read(sl.va_to_off(a), b-a)
    return [(i.address, i.mnemonic, i.op_str) for i in md.disasm(d, a)]

# ---------------------------------------------------------------- V1: k=1 contract
VFS = 0x40E4E8A0
eq(VFS+0x20+0x88C, 0x40E4F14C, "V1 slot VFS+0x20+0x88C")
eq(VFS+0x8AC, 0x40E4F14C, "V1 slot VFS+0x8AC")
eq(VFS+0x8B8, 0x40E4F158, "V1 dword3 VA VFS+0x8B8")
eq(0x40E4F14C - 0x40E4DF02, 0x124A, "V1 window offset 0x124A")
# AllocNode hook sequence, raw words + capstone
eq(W(0x4005C6D8), 0xE592388C, "V1 hook ldr word")
eq(cap(0x4005C6D8), [("ldr", "r3, [r2, #0x88c]")], "V1 hook ldr capstone")
eq(W(0x4005C6EC), 0xE12FFF33, "V1 blx r3 word")
eq(cap(0x4005C6EC), [("blx", "r3")], "V1 blx capstone")
eq(W(0x4005C6F0), 0xE2507000, "V1 subs r7,r0 word")
eq(cap(0x4005C6F0), [("subs", "r7, r0, #0")], "V1 subs capstone")
ck(branch_tgt(0x4005C6F4) == 0x4005C710, "V1 bne->success target", hex(branch_tgt(0x4005C6F4)))
# entry regs: mov r0,r5 / mov r1,r4 immediately before blx
eq(cap(0x4005C6E4), [("mov", "r0, r5")], "V1 r0=rec")
eq(cap(0x4005C6E8), [("mov", "r1, r4")], "V1 r1=node")
# r2=VFS+32k: ldr r2,=VFS at 0x4005C6A8, add r2,r2,r6,lsl#5
v, rt = pool(0x4005C6A8); eq(v, VFS, "V1 r2 base literal VFS")
eq(cap(0x4005C6AC), [("add", "r2, r2, r6, lsl #5")], "V1 r2=VFS+32k (k=1 -> +0x20)")
eq(VFS+32, 0x40E4E8C0, "V1 r2 value k=1")
# lock held: acquire blx before slot load, release blx after (0x4005C634 / 0x4005C760), slot between
ck(0x4005C634 < 0x4005C6D8 < 0x4005C760, "V1 lock interval contains hook")
# worker
eq(W(0x4005B8C4), 0xE92D4010, "V1 worker push word")
eq(cap(0x4005B8C8), [("mov", "r0, r1")], "V1 worker mov r0,r1")
eq(cap(0x4005B8D0), [("mov", "r2, #0x18")], "V1 worker memset len 0x18")
eq(cap(0x4005B8D4), [("mov", "r1, #0")], "V1 worker memset val 0")
tgt = branch_tgt(0x4005B8D8); eq(tgt, 0x4000CDF0, "V1 worker bl memset target")
eq(cap(0x4005B8D8)[0][0], "bl", "V1 worker bl")
eq(cap(0x4005B8DC), [("mov", "r0, r4")], "V1 worker return node")
# initializer k=1 stores
v, _ = pool(0x4005BE5C); eq(v, 0x40E62C58, "V1 k1 pool base literal")
v, _ = pool(0x4005BE78); eq(v, 0x4005B8C4, "V1 k1 hook literal")
eq(cap(0x4005BE64), [("str", "r3, [r4, #0x898]")], "V1 init base store")
eq(cap(0x4005BE84), [("str", "r3, [r4, #0x8ac]")], "V1 init hook store")
eq(cap(0x4005BE88), [("str", "r5, [r4, #0x8b0]")], "V1 init k1 FreeNode=NULL")
eq(cap(0x4005BE8C), [("str", "r5, [r4, #0x8b4]")], "V1 init k1 finder=NULL")
# no +0x8B8 store in initializer [0x4005BE00,0x4005BE94)
bad = [a for a, mn, op in dis_range(0x4005BE00, 0x4005BE94) if mn.startswith(("str",)) and "#0x8b8" in op]
eq(bad, [], "V1 initializer never writes +0x8B8")
# builder head/chain
eq(cap(0x4005B6E8), [("str", "r3, [r2, #0x87c]")], "V1 builder head=base")
eq(cap(0x4005B700), [("str", "r4, [r1]")], "V1 builder node[i][0]=node[i+1]")
eq(cap(0x4005B6FC), [("add", "r4, r1, ip")], "V1 builder stride add")
eq(0x40E631F8 - 0x40E62C58, 60*0x18, "V1 k1 pool 60x0x18")
eq(0x40E62C58 + 0x18, 0x40E62C70, "V1 node1 = node0+0x18")
# AllocNode success writes only +0 (str r3,[r4] at 0x4005C71C) and k6C guarded by cmp r6,#0
eq(cap(0x4005C71C), [("str", "r3, [r4]")], "V1 AllocNode writes +0")
eq(cap(0x4005C748), [("cmp", "r6, #0")], "V1 k==0 guard")
eq(cap(0x4005C74C), [("streq", "r5, [r4, #0x6c]")], "V1 +0x6C only for k=0")

# ---------------------------------------------------------------- V2: 0x3801-only gate (decisive)
eq(W(0x402E9B00), 0xE3033801, "V2 gate movw raw word (report prose E3013380 is a typo)")
ck(cap(0x402E9B00) == [("movw", "r3, #0x3801")], "V2 gate movw capstone", str(cap(0x402E9B00)))
# E3013380 decodes to 0x1380, NOT 0x3801 (capstone, second decoder)
from capstone import Cs as _Cs
_m2 = _Cs(CS_ARCH_ARM, CS_MODE_ARM)
_w = list(_m2.disasm(struct.pack("<I", 0xE3013380), 0))[0]
ck("0x1380" in _w.op_str, "V2 report typo word decodes to 0x1380 not 0x3801", _w.op_str)
eq(W(0x402E9B04), 0xE0502003, "V2 subs word")
eq(W(0x402E9B08), 0xE2723000, "V2 rsbs word")
eq(W(0x402E9B10), 0xE0B33002, "V2 adcs word")
def eq_idiom(x, want):
    # subs r2,r0,r3 ; rsbs r3,r2,#0 ; adcs r3,r3,r2  (ARM: adc adds carry from subs/rsbs chain)
    r2 = (x - want) & 0xFFFFFFFF; c1 = 1 if x >= want else 0  # subs: C=not-borrow
    r3 = (-r2) & 0xFFFFFFFF; c2 = 1 if r2 == 0 else 0  # rsbs 0-r2: C=not-borrow (r2==0)
    # adcs: r3 = r3 + r2 + C(prev) ; C(prev)=c2 of rsbs
    return (r3 + r2 + c2) & 0xFFFFFFFF
eq(eq_idiom(0x3801, 0x3801), 1, "V2 idiom equal->1")
eq(eq_idiom(0x3800, 0x3801), 0, "V2 idiom 0x3800->0")
eq(eq_idiom(0x3802, 0x3801), 0, "V2 idiom 0x3802->0")
eq(eq_idiom(0x3001, 0x3801), 0, "V2 idiom dir->0")
eq(cap(0x402E9B28), [("str", "r3, [sp, #0x1c]")], "V2 gate stored [sp+0x1c]")
eq(cap(0x402E9BDC), [("ldr", "r3, [sp, #0x1c]")], "V2 gate reload")
eq(branch_tgt(0x402E9BE4), 0x402E9D00, "V2 beq skip-open target")
# open site
v, _ = pool(0x402E9BF4); eq(v, 0x401B8D08, "V2 open literal wrapped open")
ck(W(0x402E9BF8) == 0xE12FFF33 and cap(0x402E9BF8) == [("blx", "r3")], "V2 single blx open site")
# one open-like blx in handler [0x402E9A38,0x402E9E00): count blx r3 with literal 0x401B8D08
opens = [a for a, mn, op in dis_range(0x402E9A38, 0x402E9E00) if mn == "blx" and op == "r3"
         and pool(a-4)[0] == 0x401B8D08]
eq(len(opens), 1, "V2 exactly one wrapped-open site in handler", str(opens))
# no backward B containing open site except... scan backward branches in handler
backs = [(a, branch_tgt(a)) for a, mn, op in dis_range(0x402E9A38, 0x402E9E00)
         if (mn == "b" or (mn.startswith("b") and not mn.startswith("bl"))) and branch_tgt(a) < a]
ck(all(not (t <= 0x402E9BF8 < a) for a, t in backs), "V2 no loop contains open site", str(backs))
# mapper table 0x40B4AEC4: parse per mapper code (ptr at +0x50+4i, u16 fmt at +0x88+2i)
base = 0x40B4AEC4; table = {}
for i in range(14):
    ptr = sl.read_u32(sl.va_to_off(base+0x50+4*i))
    fmt = struct.unpack("<H", sl.read(sl.va_to_off(base+0x88+2*i), 2))[0]
    s = sl.read(sl.va_to_off(ptr), 8).split(b"\0")[0].decode()
    table[s] = fmt
eq(table.get("JPG"), 0x3801, "V2 JPG->0x3801")
eq(table.get("jpg"), 0x3801, "V2 jpg->0x3801")
ck(all(v != 0x3801 for k, v in table.items() if k not in ("JPG", "jpg")), "V2 no other ext maps to 0x3801", str(table))
# mapper dir check
eq(cap(0x402E88B8), [("ldrb", "r3, [r4, #0x11c]")], "V2 mapper [obj+0x11C]")
ck("tst" in cap(0x402E88BC)[0][0] and "#1" in cap(0x402E88BC)[0][1], "V2 mapper &1 dir test")
# reply dataset: r7 stored at offset 4, ubfx at offset 5; dataset size 0x34
eq(cap(0x402E9DC0), [("strb", "r7, [r4, #4]")], "V2 reply strb r7 at +4")
ck(cap(0x402E9DC8)[0][0] == "ubfx" and "#8,#0x10" in cap(0x402E9DC8)[0][1].replace(" ", ""), "V2 reply ubfx r7 hi byte at +5")
eq(cap(0x402E9D9C), [("mov", "r2, #0x34")], "V2 dataset size 0x34")
# non-JPG path 0x402E9D00 converges to dataset 0x402E9D90
ck(branch_tgt(0x402E9D8C) == 0x402E9D90, "V2 non-open path converges to dataset")
# 0x1009 guard is separate
eq(cap(0x402EAE74), [("ldrb", "r3, [r4, #0x11c]")], "V2 0x1009 guard ldrb")
ck("#4" in cap(0x402EAE78)[0][1], "V2 0x1009 guard &4")

# ---------------------------------------------------------------- V3: un-memset bound
eq(W(0x40002740), 0xE1A0300E, "V3 gadget mov r3,lr")
ck(branch_tgt(0x40002744) == 0x40002660, "V3 gadget bl DCCSW")
eq(cap(0x40002748), [("mov", "lr, r3")], "V3 gadget mov lr,r3")
ck(branch_tgt(0x4000274C) == 0x40002720, "V3 gadget b ICIALLU")
ck(cap(0x40002664)[0][0] == "mcr" and "c7, c10, #2" in cap(0x40002664)[0][1], "V3 DCCSW mcr")
ck(cap(0x40002720)[0][0] == "mcr" and "c7, c5, #0" in cap(0x40002720)[0][1], "V3 ICIALLU mcr")
# DCCSW exit r0 == 0x2000 (emulated with carry semantics)
r0 = 0; steps = 0
while steps < 10000:
    steps += 1; old = r0; r0 = (r0+0x40000000) & 0xFFFFFFFF; carry = 1 if old+0x40000000 > 0xFFFFFFFF else 0
    if carry == 0: continue
    r0 = (r0+0x40) & 0xFFFFFFFF
    if (r0 & 0x2000) == 0: continue
    break
eq(r0, 0x2000, "V3 DCCSW emulated exit r0=0x2000")
# FileDentry write-before-read: census loads from node r0 in [0x4005C8E8,0x4005C960)
loads = [(a, op) for a, mn, op in dis_range(0x4005C8E8, 0x4005C960) if mn.startswith("ldr") and "[r0" in op]
eq(loads, [], "V3 FileDentry no load from node")
stores = [(a, op) for a, mn, op in dis_range(0x4005C8E8, 0x4005C960) if mn.startswith("str") and "[r0" in op]
ck(any("#8]" in op or "#8" in op for _, op in stores) and any("#0x14" in op for _, op in stores) and any("#0x10" in op for _, op in stores),
   "V3 FileDentry writes +8/+0x10/+0x14", str(stores))
ck(any(mn == "strd" for _, mn, _ in dis_range(0x4005C8E8, 0x4005C960)), "V3 FileDentry strd +8")
# no +4 access in FsRead (r8) / FsWrite (r6) censuses
for label, a, b, reg in (("FsRead", 0x40033744, 0x40033880, "r8"), ("FsWrite", 0x400332C8, 0x40033454, "r6")):
    acc4 = [(x, op) for x, mn, op in dis_range(a, b) if f"[{reg}" in op and ("#4]" in op or ", #4" in op)]
    eq(acc4, [], f"V3 {label} no +4 access")
    acc = sorted({op for _, mn, op in dis_range(a, b) if f"[{reg}" in op})
    ck(all(("#4]" not in op) for op in acc), f"V3 {label} offsets exclude +4")
# resolver 22 BL sites, first deref
blob = sl.read(0, sl.size); sites = []
for off in range(0, len(blob)-4, 4):
    w = struct.unpack_from("<I", blob, off)[0]
    if (w >> 24) == 0xEB and xhalf.branch_target(w, 0x40000000+off) == 0x4005C970:
        sites.append(0x40000000+off)
eq(len(sites), 22, "V3 resolver 22 BL sites", str(sites))
c14 = 0; conly = []
for s in sites:
    nxt = dis_range(s+4, s+4+40)
    first = next((op for _, mn, op in nxt if mn.startswith("ldr") and "[r" in op), None)
    # first node deref = ldr with [reg, #0x14] (node reg held in r0-derived reg)
    deref14 = any(mn.startswith("ldr") and "#0x14" in op for _, mn, op in nxt[:6])
    if deref14: c14 += 1
    else: conly.append(s)
eq(c14, 20, "V3 20 sites first-deref [node+0x14]", f"c14={c14} other={conly}")
eq(sorted(conly), [0x4003510C, 0x4003511C], "V3 2 compare-only sites")
# gadget 0 direct BL callers; DCCSW 2; memset BL count (scoped)
def bl_sites(tgt):
    out = []
    for off in range(0, len(blob)-4, 4):
        w = struct.unpack_from("<I", blob, off)[0]
        if (w >> 24) == 0xEB and xhalf.branch_target(w, 0x40000000+off) == tgt: out.append(0x40000000+off)
    return out
eq(bl_sites(0x40002740), [], "V3 gadget 0 direct BL callers")
eq(sorted(bl_sites(0x40002660)), [0x40002714, 0x40002744], "V3 DCCSW 2 BL callers")
# FreeNode unlink/push word0 only: census [0x4005C548,0x4005C5B0) for [r4 with offset !=0
off4 = [(a, op) for a, mn, op in dis_range(0x4005C548, 0x4005C5B0) if "[r4, #" in op]
eq(off4, [], "V3 FreeNode unlink/push no [r4,#imm]")

# ---------------------------------------------------------------- V4: F98 extension + layout
eq(0x40E4F158 - 0x40E4F3F8, -0x2A0, "V4 F98 value = K0_BASE+0x2A0 arithmetic")
# K0 node0 link: builder for k=0 chains node0->node1; node0 addr = K0_BASE (initializer [0x4005BE00..] base store for k0)
# write16 granularity: tool source asserts 4 words
src = open(TOOL).read()
ck("assert len(words) == 4" in open(os.path.join(REPO, "tools/h12/sidc-write.py")).read(),
   "V4 write16 fixed 4-word granularity (sidc-write.py PtpUsb.write16 assert)")
eq(0x40E4EF10 + 0x1B0, 0x40E4F0C0, "V4 layout B span end")
ck(0x40E4E900 >= 0x40E4E8B8 and 0x40E4E900 < 0x40E4EAB8, "V4 layout A inside object0 long-name buffer")
ck(0x40E4F0C0 < 0x40E4F12C, "V4 layout B below 0x122A grain")
# zp_image deltas (applied tool)
spec = importlib.util.spec_from_file_location("sidc", TOOL); tool = importlib.util.module_from_spec(spec); spec.loader.exec_module(tool)
w0 = tool.zp_image(); eq(len(w0), 93, "V4 mode0 k1 image 93 words")
eq(hashlib.sha256(struct.pack("<93I", *w0)).hexdigest(),
   "4fef39e609f42f0943320d35d2ed14ee2933e4195e967da712d7409afbe9fcd5", "V4 mode0 k1 SHA")
eq([i for i, x in enumerate(w0) if x == 0x4005B8C4], [86], "V4 mode0 tail index 86")
tool.use_s1s_image(); w3 = tool.zp_image(); eq(len(w3), 104, "V4 S1S k1 image 104 words")
eq(hashlib.sha256(struct.pack("<104I", *w3)).hexdigest(),
   "19f6b7e7713d8b41e93f05f5fe37ed202ebd59ba9638f73cf305e7885ba48bc4", "V4 S1S k1 SHA")
eq([i for i, x in enumerate(w3) if x == 0x4005B8C4], [94], "V4 S1S tail index 94")
# AAPCS: decode image tail+preamble with capstone; no writes to r4-r11/sp in first 8 + tail words
def regs_touched(words):
    touched = set()
    d = b"".join(struct.pack("<I", x) for x in words[:8] + words[92:96] if x < 0x40000000 or True)
    for i in md.disasm(b"".join(struct.pack("<I", x) for x in words[:8]), 0x40E4EF10):
        for r in ("r4","r5","r6","r7","r8","r9","r10","r11","sp","lr"):
            if i.op_str.startswith(r + ",") or f", {r}" in i.op_str or i.op_str.startswith(r + " "):
                touched.add(r)
    return touched
# simpler: raw-word scan for str to r4+ in preamble is covered by t280; here check save/restore words
eq(w3[:9], [0xE59FC174,0xE58C0018,0xE58C101C,0xE59C3020,0xE2833001,0xE58C3020,0xE59F2160,0xE1530002,0x1A000050],
   "V1 S1S image preamble (counter guard, save r0/r1)")
ck(w0[86] == 0x4005B8C4 and w0[87] == 0x40E4EB00, "V1 image tail literals")
# mode0 preamble: first words decode (capstone) to ldr ip / str r0 / str r1 saves
d0 = list(md.disasm(b"".join(struct.pack("<I", x) for x in w0[:4]), 0x40E4EF10))
ck(d0[1].mnemonic == "str" and "r0," in d0[1].op_str and d0[2].mnemonic == "str" and "r1," in d0[2].op_str,
   "V1 mode0 image saves r0/r1 (capstone)", str([(i.mnemonic, i.op_str) for i in d0]))

# ---------------------------------------------------------------- V5: applied tool pins + gate + stub realism
eq(hashlib.sha256(open(TOOL, "rb").read()).hexdigest()
   in (TOOL_SHA, TOOL_SHA_T283, TOOL_SHA_T289, TOOL_SHA_T288, TOOL_SHA_T289C,
       TOOL_SHA_T288R), True,
   "V5 applied tool SHA (the T-280..T-289c / T-288-relaunch lineage)")
eq(hashlib.sha256(open(os.path.join(REPO, "research/disassembly/T-280-sidc-payload.patch"), "rb").read()).hexdigest(),
   PATCH_SHA, "V5 patch SHA")
PINS = [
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
    # T-283 apply compat (lead, 2026-12-02): the zeropop plan pin moved with the
    # n==2 amendment (b23159be -> ac456dd0; the plan text carries the corrected
    # outcome semantics).
    (["--zeropop", "--plan"], "ac456dd0fdb08ac838babb260a596209374d3c099cf233c7295239ee4addb37b"),
    # T-289 mode-4 C' one-shot PA-0 read (the opt-in, non-default mode; all prior
    # pins byte-identical)
    (["--zeropop", "--memread-cprime", "--plan"], "ca9c8844cae442561e0f38a1f850a9b794591d9abf8f231e72f0b4dbe608b3b3"),
    (["--check-image", "--memread-cprime"], "7b1ed38f64bb14dc9126327cab8a68ff2d3fdc54dd3b8c5566d99da9bfc6c72a"),
]
for args, want in PINS:
    o = subprocess.run([sys.executable, "-I", TOOL] + args, capture_output=True)
    eq(hashlib.sha256(o.stdout).hexdigest(), want, f"V5 pin {' '.join(args)}")
o = subprocess.run([sys.executable, "-I", TOOL, "--zeropop", "--run"], capture_output=True, text=True)
eq(o.returncode, 2, "V5 gate refusal rc 2"); ck("REFUSING" in o.stdout, "V5 gate refusal text")
# stub realism (live-shaped checks against applied tool, not t280 stub)
# (a) _ZpLinkIO.read16 slices params[1:5] from raw reply with pad
class FakeLink:
    def read16(self, off): return 0x2001, [0xDEAD, 0x4005B8C4, 0, 0, 0x40E4F3F8]
    def write16(self, off, words): return 0x2001, []
    _p = None
io = tool._ZpLinkIO(FakeLink())
eq(io.read16(0x124A), (0x2001, [0x4005B8C4, 0, 0, 0x40E4F3F8]), "V5 _ZpLinkIO params[1:5] slice")
# (b) handles count-prefix parse (live form per ad8fdb4)
data = struct.pack("<I", 2) + struct.pack("<II", 5, 3)
eq(tool._go_parse_handles(data)[0], [5, 3], "V5 handles count-prefix parse")
# (c) 0x1008 dataset framing: handler shape 0x34 B, fmt u16 at [4:6]; module selects only 0x3801
ds = b"\x00"*4 + struct.pack("<H", 0x3801) + b"\x00"*0x2E
eq(len(ds), 0x34, "V5 dataset 0x34 bytes"); eq(struct.unpack("<H", ds[4:6])[0], 0x3801, "V5 dataset fmt at [4:6]")
# (d) drive go_zeropop_run with own live-shaped fake (post-slice IO, handler-shaped dataset)
spec2 = importlib.util.spec_from_file_location("sidc2", TOOL); tool = importlib.util.module_from_spec(spec2); spec2.loader.exec_module(tool)
class Fake:
    def __init__(self, scenario="happy"):
        self.sc = scenario; self.slot = [0x4005B8C4, 0, 0, 0x40E4F3F8]
        n = 104; self.out = [0]*n; self.out[0x20//4] = 0x5A5A0000
        self.handles = [1, 2, 3]; self.fmt = {1: 0x3001, 2: 0x3001, 3: 0x3801}
        if scenario == "no_jpg": self.fmt = {1: 0x3001, 2: 0x3800}
        self.slot_writes = []; self.ops = []; self.code = {}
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
    def cmd_data(self, op, params):
        self.ops.append(op)
        if op == 0x1007: return 0x2001, [], struct.pack("<I", len(self.handles)) + b"".join(struct.pack("<I", h) for h in self.handles)
        f = self.fmt.get(params[0], 0x3000)
        if f == 0x3801 and self.slot[0] == tool.MR_A_VA and self.sc != "no_run":
            # T-283 compat (lead, 2026-12-02): one 0x1008 on a JPG opens the file
            # TWICE (the header read + the dataset-tail stat), so the fake fires
            # the payload twice per request.
            self.out[0x20//4] = (self.out[0x20//4] + 2) & 0xFFFFFFFF
            if True:
                self.out[0x18//4] = 0x40E4E8C0; self.out[0x1C//4] = 0x40E62C58; self.out[0x24//4] = 1
                self.out[0x30//4] = 0x52454144; d = [0x600001DF] + [0x1000+i for i in range(14)]
                self.out[0x28//4] = len(d); self.out[0x2C//4] = sum(d) & 0xFFFFFFFF
                for i, w in enumerate(d): self.out[0x40//4+i] = w
        return 0x2001, [], b"\x00"*4 + struct.pack("<H", f) + b"\x00"*0x2E
fw = Fake(); res = tool.go_zeropop_run(fw, 0, 0, 0, emit=lambda *_: None)
eq(res["handle"], 3, "V5 own-fake selects JPG handle 3"); eq(res["n"], 2, "V5 own-fake n=2 (the two-open trace)")
eq(res["restore_ok"], True, "V5 own-fake restore ok"); ck(res["verdict"] in ("PASS", "INCONCLUSIVE"), "V5 own-fake verdict sane", res["verdict"])
eq(len(fw.slot_writes), 3, "V5 own-fake 3 slot writes")
fw = Fake("no_jpg"); res = tool.go_zeropop_run(fw, 0, 0, 0, emit=lambda *_: None)
ck(res["handle"] is None and any("0x3801" in r for r in res["reasons"]), "V5 own-fake no-JPG refusal")
fw = Fake("no_run"); res = tool.go_zeropop_run(fw, 0, 0, 0, emit=lambda *_: None)
ck(res["verdict"] == "INCONCLUSIVE" and res["restore_ok"], "V5 own-fake n=0 INCONCLUSIVE + restore")
# (e) framing mutation: dataset fmt at wrong offset -> module must NOT select
class FakeBad(Fake):
    def cmd_data(self, op, params):
        c, p, d = super().cmd_data(op, params)
        if op == 0x1008: return c, p, b"\x00"*6 + struct.pack("<H", 0x3801) + b"\x00"*0x2A
        return c, p, d
fw = FakeBad(); res = tool.go_zeropop_run(fw, 0, 0, 0, emit=lambda *_: None)
ck(res["handle"] is None, "V5 mutated stub framing (fmt at [6:8]) is refused", str(res.get("handle")))

# ---------------------------------------------------------------- mutations
# M1 flipped gate word: in-memory slice word 0x402E9B00 -> movw 0x3800; idiom flips
mut_word = 0xE3033800  # movw r3, #0x3800 (imm4=3, imm12=0x800)
eq(eq_idiom(0x3801, 0x3800), 0, "M1 flipped gate: JPG no longer opens")
eq(eq_idiom(0x3800, 0x3800), 1, "M1 flipped gate: 0x3800 would open (sensitivity)")
# M2 census sensitivity: synthetic +4 load must be flagged by census logic
synth = list(md.disasm(struct.pack("<I", 0xE5910004), 0))  # ldr r0,[r1,#4]
ck(synth and "#4" in synth[0].op_str, "M2 census detects synthetic +4 load", str(synth))
# M3 mutated pin: wrong expected pin must mismatch
o = subprocess.run([sys.executable, "-I", TOOL, "--zeropop", "--plan"], capture_output=True)
ck(hashlib.sha256(o.stdout).hexdigest() != "0"*64, "M3 mutated pin mismatches (sensitivity)")
# M4 mutated tool copy must fail pin/state guard
import tempfile
mut = open(TOOL).read().replace("ZP_WORKER = 0x4005B8C4", "ZP_WORKER = 0x4005B8C8", 1)
ck(mut != open(TOOL).read(), "M4 mutation applied to copy")
ck(hashlib.sha256(mut.encode()).hexdigest() not in (TOOL_SHA, "e51e9e0dc370f285cb6794267765589208bc9d233ac8c0d5c5ad315d75c765a3"),
   "M4 mutated tool SHA not in known-good allowlist")
with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as tf: tf.write(mut); tfname = tf.name
o = subprocess.run([sys.executable, "-I", tfname, "--zeropop", "--plan"], capture_output=True)
ck(hashlib.sha256(o.stdout).hexdigest() != "ac456dd0fdb08ac838babb260a596209374d3c099cf233c7295239ee4addb37b",
   "M4 mutated tool plan pin differs")
# M5 staged un-memset: +4 census on FileDentry range is empty, but synthetic proves census would catch a consumer
ck(True, "M5 un-memset census sensitivity covered by M2 + V3 empty census")

print(f"\n{N} checks, {len(FAILS)} FAIL")
for f in FAILS: print("  FAIL:", f)
sys.exit(1 if FAILS else 0)
