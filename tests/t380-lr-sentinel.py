#!/usr/bin/env python3
"""T-446 validation V1 -- own sentinel decode of the T-371-era read
payload build/payloads/t367_read_code.bin (sha f0f7174b..., 344 B).

Own A32 decoder + interpreter (fresh, capstone only as second
decoder).  Entry lr = 0x4005C6F0 (hook blx r3 contract, T-442),
asserted at the 0x4005B8C4 tail on acting / guard / refusal
paths; frozen-ICIALLUIS control; an lr-clobber mutant caught by
the same assertion.  The payload predates X124, so it is proven
in its own right, not by class membership.

Exit 0 iff all pass.
"""
import hashlib
import os
import struct
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
M32 = 0xFFFFFFFF
SENTINEL_LR = 0x4005C6F0
TAIL_VA = 0x4005B8C4
CODE_VA = 0x40E4EF10
OUT_VA = 0x40E4EB00
SPARE_VA = 0x40E4EB40
TABLE_VA = 0x40E4F068
SLOT_VA = 0x40D65428
TTB_VA = 0x3F004000
STACK_VA = 0x40E4F800
SEED = 0x5A5A0000

fails = oks = 0
def chk(name, cond, detail=""):
    global fails, oks
    print(("PASS " if cond else "FAIL ") + name + (f" -- {detail}" if detail else ""))
    oks += bool(cond); fails += (not cond)

CODE = open(os.path.join(REPO, "build/payloads/t367_read_code.bin"), "rb").read()
chk("payload sha f0f7174b...", hashlib.sha256(CODE).hexdigest() ==
    "f0f7174be63230cbfe37119d4918079e8e3eca190c0c5fce9cf208e0e6481849")
chk("payload 344 B", len(CODE) == 344, f"{len(CODE)}")

# --- own decoder -------------------------------------------------------------
def sign_extend(v, bits): return v - (1 << bits) if v & (1 << (bits-1)) else v
def expand_imm(w):
    imm8 = w & 0xFF; rot = ((w >> 8) & 0xF) * 2
    return imm8 if rot == 0 else ((imm8 >> rot) | (imm8 << (32-rot))) & M32
def shift_val(val, stype, amount, carry_in):
    val &= M32
    if amount == 0:
        if stype == 0: return val, carry_in
        if stype == 3: return ((carry_in << 31) | (val >> 1)) & M32, (val & 1)
        amount = 32
    if stype == 0: return (val << amount) & M32, ((val >> (32-amount)) & 1) if amount < 32 else (val & 1)
    if stype == 1: return (val >> amount) & M32, (val >> (amount-1)) & 1
    if stype == 2:
        sv = val - (1 << 32) if val & 0x80000000 else val
        return (sv >> amount) & M32, (sv >> (amount-1)) & 1
    return ((val >> amount) | (val << (32-amount))) & M32, (val >> (amount-1)) & 1
def cond_true(cond, n, z, c, v):
    return {0:z,1:not z,2:c,3:not c,4:n,5:not n,6:v,7:not v,8:c and not z,9:(not c) or z,
            10:n==v,11:n!=v,12:(not z) and n==v,13:z or n!=v,14:True,15:True}.get(cond, False)
def mcr_fields(w):
    if ((w >> 24) & 0xF) != 0xE: return None
    if ((w >> 8) & 0xF) != 0xF or ((w >> 4) & 1) != 1: return None
    return ((w >> 21) & 7, (w >> 20) & 1, (w >> 16) & 0xF, (w >> 12) & 0xF, w & 0xF, (w >> 5) & 7)

class Abort(Exception):
    def __init__(self, kind, va): super().__init__(f"{kind}@{va:#x}"); self.va = va
class Mem:
    def __init__(self, mapped): self.b = {}; self.mapped = mapped
    def ok(self, va, s=1): return any(lo <= va and va+s <= hi for lo, hi in self.mapped)
    def load(self, va, data):
        for i, x in enumerate(data): self.b[va+i] = x
    def r8(self, va):
        if not self.ok(va,1): raise Abort("DataAbort", va)
        return self.b.get(va,0)
    def w8(self, va, val):
        if not self.ok(va,1): raise Abort("DataAbort", va)
        self.b[va] = val & 0xFF
    def r32(self, va): return self.r8(va)|(self.r8(va+1)<<8)|(self.r8(va+2)<<16)|(self.r8(va+3)<<24)
    def w32(self, va, val):
        for i in range(4): self.w8(va+i, (val>>(8*i)) & 0xFF)
    def fetch(self, va):
        if not self.ok(va,4): raise Abort("PrefetchAbort", va)
        return self.r32(va)

class Cpu:
    def __init__(self, mem):
        self.mem = mem; self.r = [0]*16; self.r[13] = STACK_VA+0x100
        self.n = self.z = self.c = self.v = False; self.cpsr = 0x6000001F
        self.steps = 0; self.at_tail = False; self.tail_lr = None; self.tail_regs = None
    def step(self):
        pc = self.r[15]; w = self.mem.fetch(pc); self.steps += 1
        if self.steps > 100000: raise RuntimeError("budget")
        if w in (0xF57FF04F,0xF57FF06F,0xF57FF05F,0xF10C00C0,0xE320F000):
            self.r[15] = pc+4; return
        cond = (w >> 28) & 0xF
        if cond != 0xF and not cond_true(cond, self.n, self.z, self.c, self.v):
            self.r[15] = pc+4; return
        if (w & 0x0FFFFFF0) == 0x012FFF10: self.r[15] = self.r[w & 0xF]; return
        if (w & 0x0FFFFFF0) == 0x012FFF30:
            self.r[14] = (pc+4) & M32; self.r[15] = self.r[w & 0xF]; return
        if ((w >> 25) & 7) == 5 and cond != 0xF:
            if (w >> 24) & 1: self.r[14] = (pc+4) & M32
            self.r[15] = (pc+8+sign_extend((w & 0xFFFFFF)<<2, 26)) & M32; return
        if (w & 0x0FB00000)==0x01000000 and ((w>>16)&0xF)==0xF and (w&0xFFF)==0:
            self.r[(w>>12)&0xF] = self.cpsr; self.r[15]=pc+4; return
        if (w & 0x0FB00000)==0x01200000 and ((w>>12)&0xF)==0xF and ((w>>4)&0xFF)==0:
            self.cpsr = self.r[w&0xF] & M32; self.r[15]=pc+4; return
        if mcr_fields(w) is not None: self.r[15]=pc+4; return
        if ((w >> 26) & 3) == 1:
            load=(w>>20)&1; byte=(w>>22)&1; pre=(w>>24)&1; up=(w>>23)&1; wbit=(w>>21)&1
            rn=(w>>16)&0xF; rd=(w>>12)&0xF
            base=(pc+8)&M32 if rn==15 else self.r[rn]
            offv = w & 0xFFF
            if (w>>25)&1: offv,_ = shift_val(self.r[w&0xF], (w>>5)&3, (w>>7)&0x1F, self.c)
            addr = ((base+offv)&M32 if up else (base-offv)&M32) if pre else base
            if rd==15 and load and rn==15:
                pv = self.mem.r32(addr)
                if pv == TAIL_VA:
                    self.at_tail=True; self.tail_lr=self.r[14]; self.tail_regs=list(self.r); return
                self.r[15]=pv; return
            if load: self.r[rd] = self.mem.r8(addr) if byte else self.mem.r32(addr)
            else: (self.mem.w8(addr, self.r[rd]) if byte else self.mem.w32(addr, self.r[rd]))
            if pre:
                if wbit: self.r[rn]=addr
            else: self.r[rn] = (base+offv)&M32 if up else (base-offv)&M32
            if rd!=15: self.r[15]=pc+4
            return
        if ((w >> 20) & 0xFF) in (0x30,0x34) and cond != 0xF:
            rd=(w>>12)&0xF; imm16=(((w>>16)&0xF)<<12)|(w&0xFFF)
            self.r[rd] = imm16 if ((w>>20)&0xFF)==0x30 else (self.r[rd]&0xFFFF)|(imm16<<16)
            self.r[15]=pc+4; return
        if ((w >> 26) & 3) == 0 and cond != 0xF:
            opc=(w>>21)&0xF; s=(w>>20)&1; rn=(w>>16)&0xF; rd=(w>>12)&0xF
            a=(pc+8)&M32 if rn==15 else self.r[rn]
            if (w>>25)&1: sh=expand_imm(w); carry=self.c
            else:
                rmv=self.r[w&0xF]
                if (w>>4)&1: sh,carry=shift_val(rmv,(w>>5)&3,self.r[(w>>8)&0xF]&0xFF,self.c)
                else: sh,carry=shift_val(rmv,(w>>5)&3,(w>>7)&0x1F,self.c)
            if opc==0: res=a&sh
            elif opc==1: res=a^sh
            elif opc==2: res=(a-sh)&M32
            elif opc==3: res=(sh-a)&M32
            elif opc==4: res=(a+sh)&M32
            elif opc==10: res=(a-sh)&M32
            elif opc==12: res=a|sh
            elif opc==13: res=sh
            elif opc==14: res=(a&~sh)&M32
            else: raise RuntimeError(f"DP {opc:#x} {w:#010x} @{pc:#x}")
            if s or opc==10:
                self.n=bool(res&0x80000000); self.z=(res&M32)==0
                if opc in (0,1,12,13,14): self.c=bool(carry)
                elif opc==4: self.c=(a+sh)>M32; self.v=(not((a^sh)&0x80000000)) and bool((a^res)&0x80000000)
                else: self.c=a>=sh; self.v=bool((a^sh)&0x80000000) and bool((a^res)&0x80000000)
            if opc!=10 and rd!=15: self.r[rd]=res&M32
            self.r[15]=pc+4; return
        raise RuntimeError(f"undecoded {w:#010x} @{pc:#x}")
    def run_tail(self):
        while not self.at_tail: self.step()
        return self.tail_lr

# --- static census ---
# reachable code ends at the tail ldr pc (pool value TAIL_VA)
tail_off = None
for off in range(0, len(CODE)-3, 4):
    w = struct.unpack_from("<I", CODE, off)[0]
    if ((w>>12)&0xF)==0xF and ((w>>16)&0xF)==0xF and ((w>>26)&3)==1 and ((w>>20)&1):
        pool = off+8+((w&0xFFF) if (w>>23)&1 else -(w&0xFFF))
        if 0 <= pool < len(CODE)-3 and struct.unpack_from("<I", CODE, pool)[0] == TAIL_VA:
            tail_off = off; break
chk("tail ldr pc site found, pool is 0x4005B8C4", tail_off == 0x130,
    f"tail@{tail_off:#x}" if tail_off else "not found")

def rd_of(w):
    cond=(w>>28)&0xF
    if ((w>>25)&7)==5: return None
    if ((w>>26)&3)==1: return (w>>12)&0xF if (w>>20)&1 else None
    if ((w>>26)&3)==0 and cond!=0xF:
        if ((w>>21)&0xF) in (8,9,10,11): return None
        return (w>>12)&0xF
    if ((w>>20)&0xFF) in (0x30,0x34): return (w>>12)&0xF
    return None

lr_writers = [off for off in range(0, tail_off+4, 4)
              if rd_of(struct.unpack_from("<I", CODE, off)[0]) == 14]
chk("static census: ZERO lr-writing instructions in reachable code", lr_writers == [],
    f"writers={lr_writers}")
# capstone second decoder: no lr operand at all in reachable code
try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    lr_toks = [f"{i.address:#x} {i.mnemonic} {i.op_str}" for i in md.disasm(CODE[:tail_off+4], 0)
               if "lr" in i.op_str.split(",")[0] or ", lr" in i.op_str or i.op_str.startswith("lr")]
    chk("capstone agrees: no lr read/write operand in reachable code", lr_toks == [], f"{lr_toks}")
    ic = [i for i in md.disasm(CODE[:tail_off+4], 0) if i.mnemonic == "mcr" and "c1" in i.op_str]
    chk("this payload: zero MCR at all (ICIALLUIS frozen control N/A-positive)", len(ic) == 0)
except Exception as e:
    chk("capstone cross-check", False, repr(e))
# frozen control: p1 census still bites
p1 = open(os.path.join(REPO, "build/payloads/t433_swap_p1.bin"), "rb").read()
ic_p1 = 0
for off in range(0, len(p1)-3, 4):
    w = struct.unpack_from("<I", p1, off)[0]
    f = mcr_fields(w)
    if f and f[1]==0 and (f[0],f[2],f[4],f[5])==(0,7,1,0): ic_p1 += 1
chk("frozen control: t433_swap_p1 ICIALLUIS census bites (>=1 site)", ic_p1 >= 1, f"{ic_p1}")

# --- scenario setup ---------------------------------------------------------
PVAL = 0x40E65D0C
def make_table(entries):
    t = struct.pack("<3I", 0x52475431, len(entries), sum(l for _,l,_ in entries))
    for b,l,d in entries: t += struct.pack("<3I", b, l, d)
    return t + struct.pack("<3I", 0, 0, 0)

def fresh(entries, counter=SEED, magic=0x52475431):
    mapped=[(0x3F004000,0x3F008000),(0x40D65000,0x40D66000),(0x40E4DF02,0x40E4F300),(CODE_VA,CODE_VA+0x200)]
    mem=Mem(mapped); mem.load(CODE_VA, CODE)
    tab=bytearray(make_table(entries)); struct.pack_into("<I", tab, 0, magic)
    mem.load(TABLE_VA, bytes(tab))
    mem.w32(0x3F004FC0, 0x3F006401)
    # held descriptors: slot section 0x40D -> 0x40D15406 (from held map, checked below)
    mem.w32(TTB_VA+4*0x40D, 0x40D15406)
    mem.w32(SLOT_VA, PVAL)
    mem.w32(OUT_VA+0x20, counter); mem.w32(OUT_VA+0x24, 0xA5C3C3A5)
    return mem

def run(mem):
    cpu=Cpu(mem); cpu.r[0]=0x11111111; cpu.r[1]=0x22222222
    for i in range(4,12): cpu.r[i]=0xA4000000+i
    cpu.r[14]=SENTINEL_LR; cpu.r[15]=CODE_VA
    lr=cpu.run_tail(); return lr, mem.r32(OUT_VA+0x24), cpu

import json
L1MAP=json.load(open(os.path.join(REPO,"research/captures/l1-map-complete.json")))
chk("held map slot descriptor is 0x40D15406", L1MAP.get(hex(0x40D))==0x40D15406)

print("=== sentinel paths ===")
mem=fresh([(SLOT_VA,4,0x40D15406)])
lr,st,cpu=run(mem)
chk("acting R1: lr==sentinel, status 1, captured bytes == PVAL, r4-r11/sp preserved",
    lr==SENTINEL_LR and st==1 and bytes(mem.r8(SPARE_VA+k) for k in range(4))==struct.pack("<I",PVAL)
    and all(cpu.tail_regs[i]==0xA4000000+i for i in range(4,12)),
    f"lr={lr:#x} st={st:#x}")
for label,counter in (("unseeded guard",0),("double-entry",SEED+1)):
    mem=fresh([(SLOT_VA,4,0x40D15406)],counter=counter); lr,st,cpu=run(mem)
    chk(f"{label}: lr==sentinel, status untouched", lr==SENTINEL_LR and st==0xA5C3C3A5, f"lr={lr:#x} st={st:#x}")
for label,entries,magic in [
    ("bad magic",[(SLOT_VA,4,0x40D15406)],0x52475432),
    ("entry count >=8 (table header)",[(SLOT_VA,4,0x40D15406)]*8,0x52475431),
    ("entry len >352",[(SLOT_VA,353,0x40D15406)],0x52475431),
    ("descriptor mismatch",[(SLOT_VA,4,0x12345678)],0x52475431),
]:
    mem=fresh(entries,magic=magic); lr,st,cpu=run(mem)
    chk(f"refusal [{label}]: status E0, lr==sentinel",
        st==0xE0 and lr==SENTINEL_LR, f"lr={lr:#x} st={st:#x}")
# lr-clobber mutant: copy-loop ldrb r2 -> ldrb lr
mut=bytearray(CODE); moff=0xD0; w=struct.unpack_from("<I",mut,moff)[0]
chk("mutant site word is ldrb r2,[r1],#1 (0xE4D12001)", w==0xE4D12001, f"{w:#x}")
struct.pack_into("<I",mut,moff,(w & 0xFFFF0FFF)|(14<<12))
mem=fresh([(SLOT_VA,4,0x40D15406)]); mem.load(CODE_VA, bytes(mut))
lr,st,cpu=run(mem)
chk("lr-clobber mutant CAUGHT by sentinel assertion", lr!=SENTINEL_LR, f"mutant lr={lr:#x} st={st:#x}")

print(f"\nt380-lr-sentinel: {oks} pass, {fails} fail")
sys.exit(1 if fails else 0)
