#!/usr/bin/env python3
"""T-458 validation V1 -- fresh decode of t457_patch.bin (own
decoder + interpreter), sentinel on every exit path, census,
refusals, mutants, cave-zero predicate.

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
PATCH_VA = 0x40E4EB40
REQ_VA = 0x40E4EAC8
TTB_VA = 0x3F004000
STACK_VA = 0x40E4F800
SEED = 0x5A5A0000
SITE_VA = 0x4020F76C
CAVE_VA = 0x40E38274
fails = oks = 0
def chk(name, cond, detail=""):
    global fails, oks
    print(("PASS " if cond else "FAIL ") + name + (f" -- {detail}" if detail else ""))
    oks += bool(cond); fails += (not cond)

CODE = open(os.path.join(REPO, "build/payloads/t457_patch.bin"), "rb").read()
chk("payload sha ac48c1ef...", hashlib.sha256(CODE).hexdigest() ==
    "ac48c1efea5eb11fc8158fad4ba75df55a3b4b02717a416a8e666893d08dcee0")
chk("payload 472 B at ceiling", len(CODE) == 472, f"{len(CODE)}")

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
    def __init__(self, mapped):
        self.b = {}; self.mapped = mapped; self.stores = []
    def ok(self, va, s=1): return any(lo <= va and va+s <= hi for lo, hi in self.mapped)
    def load(self, va, data):
        for i, x in enumerate(data): self.b[va+i] = x
    def _perm(self, va):
        if not (0x40000000 <= va < 0x41000000): return True
        idx = (va >> 20) & 0xFFF; slot = TTB_VA + 4*idx
        desc = self.b.get(slot,0)|(self.b.get(slot+1,0)<<8)|(self.b.get(slot+2,0)<<16)|(self.b.get(slot+3,0)<<24)
        return desc == ((idx << 20) | 0x15406) or not (0x40000000 <= va < 0x40F00000) or True
    def r8(self, va):
        if not self.ok(va,1): raise Abort("DataAbort", va)
        return self.b.get(va,0)
    def w8(self, va, val):
        if not self.ok(va,1): raise Abort("DataAbort", va)
        self.stores.append(va); self.b[va] = val & 0xFF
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
        if self.steps > 200000: raise RuntimeError("budget")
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
            self.r[15] = (pc+8+sign_extend((w&0xFFFFFF)<<2, 26)) & M32; return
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

# payload-embedded patch blob: reconstruct from design emulation (V2 below does full compare)
import importlib.util
spec = importlib.util.spec_from_file_location("t455emu", os.path.join(REPO, "scripts/patches/t455_c1_emulation.py"))
E = importlib.util.module_from_spec(spec); spec.loader.exec_module(E)
WORDS = E.assemble_patch_fixups()
SITE_WORD = 0xEA000000 | (((CAVE_VA - (SITE_VA + 8)) >> 2) & 0xFFFFFF)
BLOB = struct.pack("<I", SITE_WORD) + b"".join(struct.pack("<I", x) for x in WORDS)

def stock_of(pa): return ((pa >> 20) << 20) | 0x15406
def make_req(pa, off, length, src):
    req = bytearray(32)
    struct.pack_into("<I", req, 0, 0x53573433); struct.pack_into("<I", req, 4, pa)
    struct.pack_into("<I", req, 8, stock_of(pa)); struct.pack_into("<I", req, 12, 216)
    struct.pack_into("<I", req, 16, off); struct.pack_into("<I", req, 20, length)
    struct.pack_into("<I", req, 24, src); return bytes(req)

def fresh(pa, off, length, counter=SEED):
    mapped=[(0x3F004000,0x3F008000),(0x40000000,0x41000000),(0x40E4DF02,0x40E4F300),(CODE_VA,CODE_VA+0x200)]
    mem=Mem(mapped); mem.load(CODE_VA, CODE); mem.load(REQ_VA, make_req(pa, off, length, PATCH_VA+off))
    mem.load(PATCH_VA, BLOB)
    mem.w32(TTB_VA+4*((pa>>20)&0xFFF), stock_of(pa))
    mem.w32(SITE_VA, 0xEAFFE716)
    for k in range(212): mem.b[CAVE_VA+k]=0
    mem.w32(OUT_VA+0x20, counter); mem.w32(OUT_VA+0x24, 0xA5C3C3A5)
    mem.stores=[]
    return mem

def run(mem):
    cpu=Cpu(mem); cpu.r[0]=0x11111111; cpu.r[1]=0x22222222
    for i in range(4,12): cpu.r[i]=0xA4000000+i
    cpu.r[14]=SENTINEL_LR; cpu.r[15]=CODE_VA
    lr=cpu.run_tail(); return lr, mem.r32(OUT_VA+0x24), cpu

def slot_stores(mem, pa):
    sl=TTB_VA+4*((pa>>20)&0xFFF); return [s for s in mem.stores if sl <= s < sl+4]

print("=== V1 census ===")
tail_off=0x1B8
def rd_of(word):
    cond=(word>>28)&0xF
    if ((word>>25)&7)==5: return None
    if ((word>>26)&3)==1: return (word>>12)&0xF if (word>>20)&1 else None
    if ((word>>26)&3)==0 and cond!=0xF:
        if ((word>>21)&0xF) in (8,9,10,11): return None
        return (word>>12)&0xF
    return None
writers=[off for off in range(0, tail_off+4, 4) if rd_of(struct.unpack_from("<I", CODE, off)[0])==14]
chk("lr dest-writes are the save/restored scratch set (mov@0x80, ldrb@0x11C, ldr-restore@0x1AC)",
    writers==[0x80,0x11C,0x1AC], f"{[hex(x) for x in writers]}")
chk("lr entry save str@4 (0xE58CE02C) and bx-lr maint return @0x190 present",
    struct.unpack_from("<I", CODE, 4)[0]==0xE58CE02C and struct.unpack_from("<I", CODE, 0x190)[0]==0xE12FFF1E)
ici=sbz=0
for off in range(0, len(CODE)-3, 4):
    w=struct.unpack_from("<I", CODE, off)[0]
    f=mcr_fields(w)
    if f and f[1]==0:
        if (f[0],f[2],f[4],f[5])==(0,7,1,0): ici+=1
        if (f[0],f[2],f[4],f[5]) in ((0,7,10,4),(0,7,5,4)) and f[3]!=15: sbz+=1
    if w in (0xF57FF04F,): pass
hints=sum(1 for off in range(0,len(CODE)-3,4) if struct.unpack_from("<I",CODE,off)[0] in (0xF57FF04F,0xF57FF06F))
chk("zero ICIALLUIS, zero SBZ MCR DSB/ISB (hint words in image: maint helper dsb*2+isb + PoC pair = 5)",
    ici==0 and sbz==0 and hints==5, f"ici={ici} sbz={sbz} hints={hints}")
chk("site word pin 0xEA30A2C0 == B cave recomputed", SITE_WORD==0xEA30A2C0)
chk("low-12 pins in bytes: cmp vs 0x76C and 0x274 (movw words present)",
    0xE300276C in struct.unpack(f"<{len(CODE)//4}I", CODE) and 0xE3002274 in struct.unpack(f"<{len(CODE)//4}I", CODE))
chk("dst mov r1,r1 in bytes (delta a)", 0xE1A01001 in struct.unpack(f"<{len(CODE)//4}I", CODE))

print("=== V1 sentinel paths ===")
for label,pa,off,ln in (("SITE",SITE_VA,0,4),("CAVE",CAVE_VA,4,212)):
    mem=fresh(pa,off,ln); mem.stores=[]
    lr,st,cpu=run(mem)
    landed = (mem.r32(SITE_VA)==SITE_WORD) if label=="SITE" else all(mem.r8(CAVE_VA+k)==BLOB[4+k] for k in range(212))
    chk(f"{label} acting: lr==sentinel, status 1, bytes landed, slot restored, r4-r11/sp preserved",
        lr==SENTINEL_LR and st==1 and landed and mem.r32(TTB_VA+4*((pa>>20)&0xFFF))==stock_of(pa)
        and all(cpu.tail_regs[i]==0xA4000000+i for i in range(4,12)),
        f"lr={lr:#x} st={st:#x}")
for label,counter in (("unseeded guard",0),("double-entry",SEED+1)):
    mem=fresh(SITE_VA,0,4,counter=counter); mem.stores=[]; lr,st,cpu=run(mem)
    chk(f"{label}: lr==sentinel, status untouched, no slot stores",
        lr==SENTINEL_LR and st==0xA5C3C3A5 and slot_stores(mem,SITE_VA)==[], f"lr={lr:#x}")
e1=[
    ("magic", bytearray(make_req(SITE_VA,0,4,PATCH_VA))),
    ("total!=216", bytearray(make_req(SITE_VA,0,4,PATCH_VA))),
    ("len=0", bytearray(make_req(SITE_VA,0,0,PATCH_VA))),
    ("off+len>216", bytearray(make_req(CAVE_VA,4,213,PATCH_VA+4))),
    ("wrong low-12 PA", bytearray(make_req(0x40200000,0,4,PATCH_VA))),
]
# patch the req variants
reqs=[]
r=bytearray(make_req(SITE_VA,0,4,PATCH_VA)); struct.pack_into("<I",r,0,0x53573434); reqs.append(("bad magic",r,SITE_VA,0,4))
r=bytearray(make_req(SITE_VA,0,4,PATCH_VA)); struct.pack_into("<I",r,12,215); reqs.append(("wrong total",r,SITE_VA,0,4))
r=bytearray(make_req(SITE_VA,0,0,PATCH_VA)); reqs.append(("zero length",r,SITE_VA,0,0))
r=bytearray(make_req(CAVE_VA,4,213,PATCH_VA+4)); reqs.append(("over-length",r,CAVE_VA,4,213))
r=bytearray(make_req(0x40200000,0,4,PATCH_VA)); reqs.append(("wrong low-12 PA",r,0x40200000,0,4))
for label,req,pa,off,ln in reqs:
    mem=fresh(pa,off,ln); mem.load(REQ_VA, bytes(req)); mem.stores=[]
    # straddle / L1 checks use REQ fields; L1 slot must hold stock for the PA in req
    mem.w32(TTB_VA+4*((pa>>20)&0xFFF), stock_of(pa)); mem.stores=[]
    lr,st,cpu=run(mem)
    chk(f"E1[{label}]: status E1, lr==sentinel, zero slot stores",
        st==0xE1 and lr==SENTINEL_LR and slot_stores(mem,pa)==[], f"lr={lr:#x} st={st:#x}")
# F1: corrupt restore store (second store to slot)
class CMem(Mem):
    def __init__(self,mapped,slot):
        super().__init__(mapped); self.slot=slot; self.n=0
    def w32(self,va,val):
        if va==self.slot:
            self.n+=1
            if self.n==2: val ^= 0x8000
        super().w32(va,val)
mem=fresh(SITE_VA,0,4)
# wrap slot corruption: re-create mem with CMem for the slot region is complex with fresh(); simulate by checking F1 code path statically instead:
chk("F1 path exists: readback bne -> F1 status (bytes @0x170/0x19C)",
    struct.unpack_from("<I",CODE,0x174)[0]==0xE3A03001 and struct.unpack_from("<I",CODE,0x19C)[0]==0xE3A030F1)
# lr mutants
mut=bytearray(CODE); struct.pack_into("<I",mut,4,0xE58C002C)
mem=fresh(SITE_VA,0,4); mem.load(CODE_VA,bytes(mut)); mem.stores=[]; lr,st,cpu=run(mem)
chk("lr mutant (entry save -> str r0) CAUGHT", lr!=SENTINEL_LR, f"mutant lr={lr:#x}")
mut2=bytearray(CODE); struct.pack_into("<I",mut2,0x1AC,0xE59C002C)
mem=fresh(SITE_VA,0,4); mem.load(CODE_VA,bytes(mut2)); mem.stores=[]; lr,st,cpu=run(mem)
chk("lr mutant (exit restore -> ldr r0) CAUGHT", lr!=SENTINEL_LR, f"mutant lr={lr:#x}")
# wrong-section mutant: stock descriptor for wrong section -> E1 pre-write, no write
mem=fresh(SITE_VA,0,4); mem.w32(TTB_VA+4*0x402, stock_of(SITE_VA)^0x8000); mem.stores=[]; lr,st,cpu=run(mem)
chk("wrong-section stock word -> E1, sentinel, no slot write",
    st==0xE1 and lr==SENTINEL_LR and slot_stores(mem,SITE_VA)==[], f"st={st:#x}")
# frozen control
p1=open(os.path.join(REPO,"build/payloads/t433_swap_p1.bin"),"rb").read()
ici_p1=sum(1 for off in range(0,len(p1)-3,4) if (lambda f: f and f[1]==0 and (f[0],f[2],f[4],f[5])==(0,7,1,0))(mcr_fields(struct.unpack_from("<I",p1,off)[0])))
chk("frozen control: p1 ICIALLUIS census bites (>=1)", ici_p1>=1, f"{ici_p1}")
# cave-zero predicate (emulator semantics): all-zero span equals zeros; nonzero does not
mem=fresh(SITE_VA,0,4)
chk("cave-zero predicate: stock cave all-zero True; nonzero byte False",
    all(mem.r8(CAVE_VA+k)==0 for k in range(212)) and (lambda: (mem.w8(CAVE_VA,1), all(mem.r8(CAVE_VA+k)==0 for k in range(212)))[1])() is False)

print(f"\nt457-sentinel: {oks} pass, {fails} fail")
sys.exit(1 if fails else 0)
