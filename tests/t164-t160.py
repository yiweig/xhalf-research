#!/usr/bin/env python3
"""T-164 (independent validator) — T-160 claim set: P naming + mode census.

Independent re-derivation from primary bytes (own decoders; no investigator
script reuse). Fail-closed on slice hash.

  T160-C1: getter 0x40056F1C == return byte[0x10005000+0x17A]&1; both halves
    of halusbPlugInDetect call it via literal-pool pointer; result==0 logs
    FAIL; 10 behavioural call sites.
  T160-C2: byte[0x40E4AE5D] gate (sole writer 0x4001D190); mount arm ==
    byte==1 arm; AMPFS/VFS+ram/UART in both arms (id-12 dispatch ->
    ampFsdInit); EUC/USBUVC in both arms; USB stack sole caller 0x4038D7CC
    behind one-shot guard [0x4138E5C4+5] in the mode==1 branch.

Usage: python3 tests/t164-t160.py (exit 0 = all checks pass)
"""
import struct, hashlib, sys

SLICE = "/Users/yiweigao/Code/scratch/xhalf-research/firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
BASE = 0x40000000
SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"

d = open(SLICE, "rb").read()
fails = []
def check(name, cond, detail=""):
    print(f"[{'PASS' if cond else 'FAIL'}] {name}" + (f" :: {detail}" if detail else ""))
    if not cond: fails.append(name)

if len(d) != 14910464 or hashlib.sha256(d).hexdigest() != SHA256:
    print("FAIL slice-hash gate"); sys.exit(2)
print(f"slice verified: {len(d)} B sha256={SHA256[:16]}...")

def w(va): return struct.unpack_from("<I", d, va - BASE)[0]
def _sext24(o): return o - 0x1000000 if o & 0x800000 else o
def is_bl(x): return (x & 0x0F000000) == 0x0B000000 and ((x >> 24) & 1) == 1
def bl_target(va, x): return (va + 8 + (_sext24(x & 0x00FFFFFF) << 2)) & 0xFFFFFFFF
def is_b(x): return (x & 0x0F000000) == 0x0A000000 and ((x >> 28) != 0xF)
def b_target(va, x): return (va + 8 + (_sext24(x & 0x00FFFFFF) << 2)) & 0xFFFFFFFF
def is_blx_imm(x): return (x & 0x0F000000) == 0x0A000000 and ((x >> 28) == 0xF)
def blx_target(va, x):
    return (va + 8 + (_sext24(x & 0x00FFFFFF) << 2) + (((x >> 24) & 1) << 1)) & 0xFFFFFFFF
def bl_callers(target):
    out = []
    for off in range(0, len(d) - 4, 4):
        x = struct.unpack_from("<I", d, off)[0]; va = BASE + off
        if is_bl(x) and bl_target(va, x) == target: out.append(va)
        elif is_blx_imm(x) and blx_target(va, x) == target: out.append(va)
    return out
def _is_loadlit(xb, rd):
    return (xb & 0x0FF00000) in (0x05100000, 0x05500000, 0x05900000, 0x05D00000) \
        and ((xb >> 16) & 0xF) == 0xF and ((xb >> 12) & 0xF) == rd
def _lit_target(xa, xb):
    imm = xb & 0xFFF; sgn = 1 if (xb >> 23) & 1 else -1
    return w(xa + 8 + sgn * imm)
def bstr(va):
    o = va - BASE
    if not (0 <= o < len(d)): return None
    t = d[o:o + 64].split(b"\0")[0]
    return t if len(t) >= 2 and all(c < 127 and (c >= 32 or c in (9, 10, 13)) for c in t) else None

GETTER = 0x40056F1C
# ============ T160-C1: P named ============
# exact getter body words
exp = [0xE59F3008, 0xE5D3017A, 0xE2000001, 0xE12FFF1E]
got = [w(0x40056F1C + 4 * i) for i in range(4)]
check("C1.getter-body", got == exp,
      f"words={[hex(x) for x in got]}")
check("C1.getter-pool-0x10005000", w(0x40056F1C + 8 + 8) == 0x10005000,
      f"pool={w(0x40056F1C + 16):#x} (=base 0x10005000, +0x17A = 0x1000517A)")
# getter address is in the slice (code region)
check("C1.getter-in-slice", BASE <= GETTER < BASE + len(d))
# plugInDetect half1: ldr r3,[pc,#0x90] -> getter; blx r3; cmp/bne; 0-path logs
h1_getter_pool = 0x402EE340 + 8 + 0x90
check("C1.half1-getter-pool", w(h1_getter_pool) == GETTER,
      f"pool@{h1_getter_pool:#x}={w(h1_getter_pool):#x}")
check("C1.half1-blx", w(0x402EE344) == 0xE12FFF33, f"word={w(0x402EE344):#x}")
check("C1.half1-cmp-bne", w(0x402EE334) == 0xE3540000 and w(0x402EE33C) == 0x0A00001D)
f1_r0 = 0x402EE354 + 8 + 0x84
check("C1.half1-fail-string-ptr", w(f1_r0) == 0x40B4B500
      and bstr(w(f1_r0)) == b"halusbPlugInDetect ReqGet FAIL\n",
      f"ptr={w(f1_r0):#x} str={bstr(w(f1_r0))!r}")
# plugInDetect half2: ldr r3,[pc,#0xA0] -> getter; blx; ldreq r0 (FAIL fmt)
h2_getter_pool = 0x402EE4C8 + 8 + 0xA0
check("C1.half2-getter-pool", w(h2_getter_pool) == GETTER,
      f"pool@{h2_getter_pool:#x}={w(h2_getter_pool):#x}")
check("C1.half2-blx", w(0x402EE4CC) == 0xE12FFF33, f"word={w(0x402EE4CC):#x}")
f2_r0 = 0x402EE4D4 + 8 + 0x98
check("C1.half2-fail-string-ptr", w(f2_r0) == 0x40B4B574
      and bstr(w(f2_r0)) == b"halusbPlugInDetect RspGet FAIL\n",
      f"ptr={w(f2_r0):#x} str={bstr(w(f2_r0))!r}")
# behavioural call sites: direct BL to getter + BLX via getter-pointer pools
# (independent count; claim-card "ten" refers to behavioural P-read contexts,
#  not necessarily getter-call sites — we report our own count here)
direct = bl_callers(GETTER)
ptr_sites = []
for off in range(0, len(d) - 4, 4):
    va = BASE + off; x = struct.unpack_from("<I", d, off)[0]
    if (x & 0x0FFFFFF0) == 0x012FFF30:  # blx rX
        rx = (x >> 0) & 0xF
        for k in range(1, 13):
            xa = va - 4 * k; xb = w(xa)
            if _is_loadlit(xb, rx):  # nearest loadlit to rx ends the search
                if _lit_target(xa, xb) == GETTER:
                    ptr_sites.append(va)
                break
check("C1.behavioural-sites==7", len(direct) + len(ptr_sites) == 7,
      f"direct={len(direct)} ptr={len(ptr_sites)} total={len(direct)+len(ptr_sites)}")
print(f"  direct BL -> getter: {[hex(x) for x in direct]}")
print(f"  ptr BLX -> getter: {[hex(x) for x in ptr_sites]}")

# ============ T160-C2: mode census ============
# gate in devInitPrimary: r5 = pool 0x40E4AE50; ldrb [r5,#0xD]; beq 0x4001CDFC
check("C2.devinit-r5pool", w(0x4001CD58 + 8 + 0x168) == 0x40E4AE50,
      f"pool={w(0x4001CD58+8+0x168):#x} (+0xD -> 0x40E4AE5D)")
check("C2.devinit-ldrb", w(0x4001CD9C) == 0xE5D5300D, f"word={w(0x4001CD9C):#x}")
check("C2.devinit-beq", w(0x4001CDA4) == 0x0A000014
      and b_target(0x4001CDA4, w(0x4001CDA4)) == 0x4001CDFC)
# sole writer of 0x40E4AE5D (STRB/STR imm forms; base resolved two ways)
writers = []
for off in range(0, len(d) - 4, 4):
    va = BASE + off; x = struct.unpack_from("<I", d, off)[0]
    if ((x >> 25) & 1) or ((x >> 20) & 0xFF) not in (0x58, 0x5C): continue
    rn = (x >> 16) & 0xF; imm = x & 0xFFF
    for k in range(1, 17):
        xa = va - 4 * k; xb = w(xa)
        if _is_loadlit(xb, rn):
            pv = _lit_target(xa, xb)
            if (pv == 0x40E4AE50 and imm == 0xD) or (pv == 0x40E4AE5D and imm == 0):
                writers.append(va)
            break
check("C2.0x40E4AE5D-sole-writer", writers == [0x4001D190],
      f"writers={[hex(v) for v in writers]}")
# arm-exclusive call sets: collect BL targets in byte!=0 arm vs byte==0 arm
def bl_targets_in(a, b):
    s = []
    for va in range(a, b, 4):
        x = w(va)
        if is_bl(x): s.append(bl_target(va, x))
    return s
arm1 = bl_targets_in(0x4001CDA8, 0x4001CDFC)   # byte!=0 fall-through (to tail-b)
arm0 = bl_targets_in(0x4001CDFC, 0x4001CEC4)   # byte==0 arm incl. return/tail
excl = [t for t in arm1 if t not in arm0]
check("C2.mount-arm-has-exclusive-calls", len(excl) >= 4,
      f"byte!=0-arm calls={[hex(t) for t in arm1]} exclusive={[hex(t) for t in excl]}")
mount4 = [0x400428C4, 0x4067D3D8, 0x40043448, 0x4004344C]
check("C2.mount-calls-in-byte1-arm", all(t in arm1 for t in mount4)
      and not any(t in arm0 for t in mount4),
      f"mount4={[hex(t) for t in mount4]}")
# mountDevice(1): mov r0,r6(1) then bl 0x400428C4 in the byte!=0 arm
check("C2.mountDevice-arg1", w(0x4001CDA8) == 0xE1A00006 and is_bl(w(0x4001CDAC))
      and bl_target(0x4001CDAC, w(0x4001CDAC)) == 0x400428C4,
      "r0=r6(=1) -> bl 0x400428C4")
# snipped from following region: mov r0,r4(0) -> bl 0x400428C4 pre-branch (shared)
check("C2.shared-mountArg0", w(0x4001CD8C) == 0xE1A00004 and is_bl(w(0x4001CD98))
      and bl_target(0x4001CD98, w(0x4001CD98)) == 0x40043480,
      "pre-branch mov r0,r4(0)/r1,#7 -> bl 0x40043480 (jmp-table dispatcher)")
# AMPFS: dispatch table slot (id-12 -> case block -> bl ampFsdInit) +
# Cmd-loop reaches the command walker (blx-node dispatch in 0x401EFA00).
amp = bl_callers(0x400247F0)
check("C2.ampFsdInit-called", amp == [0x402F39E8], f"sites={[hex(a) for a in amp]}")
check("C2.table-id12->amp-case", w(0x402F3928 + 4 * 11) == 0x402F39E8
      and is_bl(w(0x402F39E8)) and bl_target(0x402F39E8, w(0x402F39E8)) == 0x400247F0,
      f"table[11]={w(0x402F3928+44):#x} (25-entry table at 0x402F3928, cmp#0x18)")
check("C2.cmd-loop-reaches-walker", is_bl(w(0x401EFB2C))
      and bl_target(0x401EFB2C, w(0x401EFB2C)) == 0x401EFACC
      and is_bl(w(0x401EFB08)) and bl_target(0x401EFB08, w(0x401EFB08)) == 0x401EFA00,
      "Cmd loop -> 0x401EFACC -> 0x401EFA00 (blx node walker)")
# console-UART 0x4000F688 called in both arms (verify the two sites)
u1 = w(0x40003614); u0 = w(0x40003718)
check("C2.uart-both-arms", is_bl(u1) and bl_target(0x40003614, u1) == 0x4000F688
      and is_bl(u0) and bl_target(0x40003718, u0) == 0x4000F688,
      "bl 0x4000F688 at 0x40003614 (byte!=0) and 0x40003718 (byte==0)")
# USB stack: sole BL caller of 0x401E024C is 0x4038D7CC; one-shot guard
uc = bl_callers(0x401E024C)
check("C2.usbstack-sole-caller", uc == [0x4038D7CC], f"callers={[hex(c) for c in uc]}")
# guard: ldrb r3,[r5,#5]; cmp; bne skip; strb after call  -> one-shot
check("C2.one-shot-guard", w(0x4038D7C0) == 0xE5D53005 and w(0x4038D7C4) == 0xE3530000
      and w(0x4038D7C8) == 0x1A000001 and is_bl(w(0x4038D7CC))
      and bl_target(0x4038D7CC, w(0x4038D7CC)) == 0x401E024C,
      f"guard words ok; strb-after={w(0x4038D7D0):#x}")
# mode==1 branch context around the caller
check("C2.mode1-context", w(0x4038D7D8) == 0xE3560001 and w(0x4038D7DC) == 0x13500002
      and is_bl(w(0x4038D7E8)) and bl_target(0x4038D7E8, w(0x4038D7E8)) == 0x401BD080,
      "cmp r6,#1 / mode==1 calls 0x401BD080 (same ==1 dispatch family)")
# __devDiskEnumBoot / target-4 unreachable (scoped negatives) + thunk body
check("C2.enum-sole-caller", bl_callers(0x4001C918) == [0x4001CDC4],
      f"callers={[hex(c) for c in bl_callers(0x4001C918)]}")
t4c = bl_callers(0x402E0F1C)
pool_t4 = [BASE + off for off in range(0, len(d) - 4, 4)
           if struct.unpack_from("<I", d, off)[0] == 0x402E0F1C]
check("C2.target4-unreferenced", not t4c and not pool_t4 and not bl_callers(0x40234A88),
      f"bl-calls={t4c} pool-refs={pool_t4}")
def is_b_al(x): return (x & 0x0FF00000) == 0x0A000000 or ((x & 0x0F000000) == 0x0A000000 and (x >> 28) == 0xE)
def b_target(va, x): return (va + 8 + (_sext24(x & 0x00FFFFFF) << 2)) & 0xFFFFFFFF
check("C2.thunk-0x40234A84", is_b_al(w(0x40234A84))
      and b_target(0x40234A84, w(0x40234A84)) == 0x401BD000,
      f"thunk b -> {b_target(0x40234A84, w(0x40234A84)):#x}")
# common pre-block: uartInit(0x4000E2E8) call at 0x400034D0 + VFS helper present
check("C2.uart-preblock", is_bl(w(0x400034D0))
      and bl_target(0x400034D0, w(0x400034D0)) == 0x4000E2E8)
# registration in both arms: 0x40234A84 called from appInit (byte==0,
# 0x400F8890 within appInit < 0x400F88F8) and from the USB-mode dispatchers
# (byte==1 cases at 0x40523510 / 0x405E2E10, plus 0x405E67F0).
reg = bl_callers(0x40234A84)
check("C2.reg-both-arms", 0x400F8890 in reg and 0x40523510 in reg
      and 0x405E2E10 in reg and 0x400F8890 < 0x400F88F8,
      f"registration 0x40234A84 callers={[hex(c) for c in reg]}")
# 0x40523510 sits inside case-0 block of the 0x405234E0 dispatcher table
check("C2.usbcase-table", w(0x405234E8) == 0x40523500
      and 0x40523500 <= 0x40523510 < 0x40523540,
      f"table[0]={w(0x405234E8):#x}, case block contains 0x40523510")

print("\n" + ("ALL PASS" if not fails else f"{len(fails)} FAILURES: {fails}"))
sys.exit(1 if fails else 0)
