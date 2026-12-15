#!/usr/bin/env python3
"""T-426 sweep gates (proven class, writer-safe relocation + distinct E-codes):
byte-proof (NO CPSR), write-set, S4 emulation (planted PEM/DER/B64 hits,
cursor/resume/count, sentinel, canary, COLDDATA), E1/E2/E3 + address/base
mutants, old-span clobber fail vs new-span+rewrite pass, declared numbers.
Exit non-zero on any failure. Deterministic."""
import sys, os, json, struct, hashlib, subprocess
sys.path.insert(0,'scripts/analysis')
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
PASS=0; FAIL=0; FAILS=[]
def check(ok, msg):
    global PASS, FAIL
    if ok: PASS+=1; print(f"  PASS {msg}")
    else: FAIL+=1; FAILS.append(msg); print(f"  FAIL {msg}")
def sha(b): return hashlib.sha256(b).hexdigest()
man=json.loads(open('build/payloads/t424_manifest.json').read())
CODE=bytes(open('build/payloads/t424_sweep_code.bin','rb').read())
HDRB=bytes(open('build/payloads/t424_example_hdr.bin','rb').read())
DERB=bytes(open('build/payloads/t424_example_der.bin','rb').read())
B64B=bytes(open('build/payloads/t424_example_b64.bin','rb').read())
assert sha(CODE)==man['code_sha'] and sha(HDRB)==man['hdr_sha'], 'manifest sha code/hdr'
assert sha(DERB)==man['der_sha'] and sha(B64B)==man['b64_sha'], 'manifest sha der/b64'
print(f"artifacts sha ok code {man['code_sha'][:12]} hdr {man['hdr_sha'][:12]}")
subprocess.run([sys.executable,'scripts/patches/t424_build.py'],check=True,capture_output=True)
man2=json.loads(open('build/payloads/t424_manifest.json').read())
check(man2['code_sha']==man['code_sha'] and man2['hdr_sha']==man['hdr_sha'], 'builder deterministic (two runs identical)')
md=Cs(CS_ARCH_ARM,CS_MODE_ARM)
def decode_all(data, base):
    words=list(struct.unpack(f'<{len(data)//4}I',data))
    bad=[]; dis=[]
    for i,w in enumerate(words):
        va=base+4*i
        got=list(md.disasm(struct.pack('<I',w),va))
        if not got: bad.append((va,w))
        else: dis.append(got[0].mnemonic+' '+got[0].op_str)
    return words,bad,dis
KNOWN=man['code_end_off']
POOL_WORDS=[0x40E4EB00,0x5A5A0001,0x40E4EAC8,0x31505753,0x3F004000,0x0001D406,0x40E4ECA0,0x40E4EC70,0x52454144,0x4005B8C4]
POOL_LEN=len(POOL_WORDS)*4
check(list(struct.unpack(f'<{len(POOL_WORDS)}I',CODE[KNOWN-POOL_LEN:]))==POOL_WORDS, "literal pool exact (10 words: OUT/seed/HDR/magic/table/1D406/DER/B64/marker/worker)")
ONLY=KNOWN-POOL_LEN
words,bad,dis=decode_all(CODE[:ONLY],0x40E4EF10)
check(not bad, f"capstone decodes every code word ({len(words)} words, bad={bad[:3]})")
raw_words=list(struct.unpack(f'<{ONLY//4}I',CODE[:ONLY]))
print("== M1 byte-proof: unmasked prescription ==")
check(0xF10C00C0 not in raw_words, "M1 no 0xF10C00C0 (cpsid if) word")
mrs_hits=[w for w in raw_words if (w & 0x0FF00000)==0x01000000 and ((w>>16)&0xF)==0xF]
msr_hits=[w for w in raw_words if (w & 0x0FF0F0F0)==0x0120F000]
check(not mrs_hits and not msr_hits, f"M1 no MRS/MSR cpsr words (hits={[hex(w) for w in mrs_hits+msr_hits]})")
check(not [d for d in dis if 'cps' in d.lower() or d.startswith('mrs ') or d.startswith('msr ')], "M1 capstone: NO cpsid/cpsie/mrs/msr")
full_words=list(struct.unpack(f'<{len(CODE)//4}I',CODE))
check(0xF10C00C0 not in full_words, "M1 full-code (incl. pool) has no cpsid word")
def branch_tgt(w,va):
    imm=w&0xFFFFFF
    if imm&0x800000: imm-=0x1000000
    return va+8+(imm<<2)
ok=True
for i,w in enumerate(words):
    va=0x40E4EF10+4*i
    if ((w>>28)&0xF)!=0xF and ((w>>25)&7)==5:
        t=branch_tgt(w,va)
        if not (0x40E4EF10<=t<0x40E4EF10+KNOWN or t==0x4005B8C4):
            ok=False; print(f"    branch {va:#x} -> {t:#x} outside")
check(ok, "all B/Bcc targets in code span or worker 0x4005B8C4")
# layout containment (end-exclusive)
check(0x40E4EF10+KNOWN <= 0x40E4F0E8, f"code end {hex(0x40E4EF10+KNOWN)} <= 0x11E6 end-exclusive 0x40E4F0E8")
check(0x40E4EAC8+40 <= 0x40E4EB00, "HDR 40B in OBJ0 front gap (ends at OUT)")
check(0x40E4ECA0+24 == 0x40E4ECB8, "DER 24B fills OBJ0 back gap exactly")
check(0x40E4EC70+32 <= 0x40E4ECB8, "B64 32B in OUT spare within OBJ0 middle")
check(not (0x40E4EF10+KNOWN > 0x40E4F0E8), "no code byte in OBJ1 metadata [0x11E6,0x1212)")
def dest_regs(w):
    out=[]
    if ((w>>26)&3)==0 and ((w>>25)&1)==0:
        if ((w>>21)&0xF) in (0xA,0xB,0x8,0x9,0xC,0xD,0xE,0xF): pass
        else: out.append((w>>12)&0xF)
    if ((w>>26)&3)==0 and ((w>>25)&1)==1:
        if ((w>>21)&0xF) in (0xA,0xB,0x8,0x9): pass
        else: out.append((w>>12)&0xF)
    return out
bad=set()
for w in words:
    for r in dest_regs(w):
        if r in (4,5,6,7,8,9,10,11,13): bad.add(r)
check(not bad, f"write-set: no data-proc dest r4-r11/sp (bad {bad})")
check(HDRB[12:12+26]==b'-----BEGIN PUBLIC KEY-----', "literals: PEM@HDR+12 (26B) exact")
check(DERB==bytes([0x30,0x82,0x01,0x22,0x30,0x0D,0x06,0x09,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x01,0x05,0x00,0x03,0x82,0x01,0x0F,0x00]), "literals: DER 24B exact")
check(B64B==b"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A", "literals: B64 32B exact")
check(struct.unpack_from('<I',HDRB,0)[0]==0x31505753 and struct.unpack_from('<I',HDRB,8)[0]==0x200000, "literals: HDR magic/len exact")
# E-code immediates present in pool-less code (mov r3,#0xE1/2/3)
r3_movs=[w for w in raw_words if (w & 0x0FFF0000)==0x03A00000 and ((w>>12)&0xF)==3]
r3_vals=[w&0xFF for w in r3_movs]
check(0xE1 in r3_vals and 0xE2 in r3_vals and 0xE3 in r3_vals, f"E-codes: distinct 0xE1/0xE2/0xE3 present ({[hex(v) for v in r3_vals]})")
check(0xE0 not in r3_vals, "E-codes: unified 0xE0 absent (distinct per-branch)")
# --- S4 emulation ---
class Mem:
    def __init__(self): self.d={}; self.stores=[]; self.guard=set()
    def load(self, base, data):
        for i in range(0,len(data),4): self.d[base+i]=struct.unpack_from('<I',data,i)[0]
    def w(self,a):
        if a in self.guard: raise RuntimeError(f"guard read {a:#x}")
        return self.d.get(a,0)
    def set(self,a,v,phase=''):
        if a in self.guard: raise RuntimeError(f"guard write {a:#x} phase={phase}")
        self.d[a]=v&0xFFFFFFFF; self.stores.append((a,v&0xFFFFFFFF,phase))
    def wb(self,a,v):
        for i in range(4): self.d[a+i]=(v>>(8*i))&0xFF
    def rb(self,a): return self.d.get(a,0)&0xFF
    def rh(self,a): return self.d.get(a,0)|((self.d.get(a+1,0)<<8)&0xFFFF)
class Cpu:
    def __init__(self,mem):
        self.r=[0]*16; self.r[13]=0x40F00000; self.pc=0; self.N=self.Z=self.C=self.V=0; self.cpsr=0x6000001F
        self.mem=mem; self.time=0x10000000
    def step(self):
        pc=self.pc; w=self.mem.w(pc); cond=w>>28
        def cond_ok():
            if cond==0xE: return True
            if cond==0xF: return False
            m={0:(self.Z==1),1:(self.Z==0),2:(self.C==1),3:(self.C==0),4:(self.N==1),5:(self.N==0),6:(self.V==1),7:(self.V==0),8:(self.C==1 and self.Z==0),9:(self.C==0 or self.Z==1),10:(self.N==self.V),11:(self.N!=self.V),12:(self.Z==0 and self.N==self.V),13:(self.Z==1 or self.N!=self.V)}
            return m.get(cond,True)
        if cond!=0xE and cond!=0xF and not cond_ok():
            self.pc=pc+4; return
        npc=pc+4
        if w in (0xF57FF04F,0xF57FF06F,0xF57FF05F,0xE320F000):
            self.pc=npc; return
        if w==0xF10C00C0: raise RuntimeError("CPSID executed (M1 violation)")
        if (w&0x0FF00000)==0x01000000 and ((w>>16)&0xF)==0xF: raise RuntimeError("MRS cpsr executed (M1 violation)")
        if (w&0x0FF0F0F0)==0x0120F000: raise RuntimeError("MSR cpsr executed (M1 violation)")
        if (w&0x0FE00000)==0x0C400000:
            rt=(w>>12)&0xF; rt2=(w>>16)&0xF
            if (w>>20)&1:
                self.time=(self.time+0x1000)&0xFFFFFFFFFFFF
                self.r[rt]=self.time&0xFFFFFFFF; self.r[rt2]=(self.time>>32)&0xFFFFFFFF
            self.pc=npc; return
        if (w&0x0FF00010)==0x0E000010: self.pc=npc; return
        if (w&0x0FFFFFF0)==0x012FFF10: self.pc=self.r[w&0xF]; return
        if ((w>>25)&7)==4:
            P=(w>>24)&1; U=(w>>23)&1; S=(w>>22)&1; Wb=(w>>21)&1; L=(w>>20)&1; rn=(w>>16)&0xF
            regs=[i for i in range(16) if (w>>i)&1]
            base=self.r[rn]
            if L:
                if U:
                    vals=[self.mem.w(base+4*i) for i in range(len(regs))]
                    for reg,v in zip(regs,vals):
                        if reg==15: npc=v&~1
                        else: self.r[reg]=v
                    if Wb: self.r[rn]=(base+4*len(regs))&0xFFFFFFFF
                else:
                    for i,reg in enumerate(regs):
                        v=self.mem.w(base-4*(len(regs)-1-i))
                        if reg==15: npc=v&~1
                        else: self.r[reg]=v
                    if Wb: self.r[rn]=(base-4*len(regs))&0xFFFFFFFF
            else:
                if U:
                    for i,reg in enumerate(regs): self.mem.set(base+4*i,self.r[reg],'stm')
                    if Wb: self.r[rn]=(base+4*len(regs))&0xFFFFFFFF
                else:
                    newbase=(base-4*len(regs))&0xFFFFFFFF
                    for i,reg in enumerate(regs): self.mem.set(newbase+4*i,self.r[reg],'push')
                    if Wb: self.r[rn]=newbase
            self.pc=npc; return
        if ((w>>25)&7)==5 and ((w>>28)&0xF)!=0xF:
            if cond_ok():
                imm=w&0xFFFFFF
                if imm&0x800000: imm-=0x1000000
                tgt=pc+8+(imm<<2)
                if (w>>24)&1: self.r[14]=(pc+4)&0xFFFFFFFF
                self.pc=tgt
            else: self.pc=npc
            return
        if ((w>>26)&3)==1:
            I=(w>>25)&1; P=(w>>24)&1; U=(w>>23)&1; B=(w>>22)&1; Wb=(w>>21)&1; L=(w>>20)&1; rn=(w>>16)&0xF; rt=(w>>12)&0xF
            base=(pc+8) if rn==15 else self.r[rn]
            if I==0:
                off=w&0xFFF; off=off if U else -off
                addr=(base+off)&0xFFFFFFFF if P else base
            else:
                rm=w&0xF; sh=((w>>5)&0x1F); sht=(w>>5)&3
                rv=self.r[rm]
                if sht==0: rv=(rv<<sh)&0xFFFFFFFF
                elif sht==1: rv=(rv>>sh)&0xFFFFFFFF
                elif sht==2: rv=((rv>>sh)|((rv<<(32-sh))&0xFFFFFFFF))&0xFFFFFFFF if sh else rv
                off=rv if U else (-rv)&0xFFFFFFFF
                addr=(base+off)&0xFFFFFFFF if P else base
            if L:
                if B: v=self.mem.rb(addr)
                else: v=self.mem.w(addr)
                if rt==15: npc=v&~1
                else: self.r[rt]=v
            else:
                if B: self.mem.wb(addr,self.r[rt])
                else: self.mem.set(addr,self.r[rt],'str')
            if not P:
                self.r[rn]=(base+ (off if I==0 else off))&0xFFFFFFFF
            elif Wb and rn!=15:
                self.r[rn]=addr & 0xFFFFFFFF if False else self.r[rn]
                self.r[rn]=addr
            self.pc=npc; return
        if ((w>>25)&7)==0 and ((w>>7)&1)==1 and ((w>>4)&1)==1 and ((w>>20)&1)==1:
            P=(w>>24)&1; U=(w>>23)&1; I=(w>>22)&1; Wb=(w>>21)&1; L=(w>>20)&1; rn=(w>>16)&0xF; rt=(w>>12)&0xF
            sh=(w>>5)&3
            if I: off=(((w>>8)&0xF)<<4)|(w&0xF)
            else: off=self.r[w&0xF]
            if not U: off=-off
            addr=(self.r[rn]+off)&0xFFFFFFFF if P else self.r[rn]
            if L:
                if sh==1: v=self.mem.rh(addr)
                elif sh==2: v=self.mem.rb(addr)
                elif sh==3:
                    v=self.mem.rb(addr)|((self.mem.rb(addr+1)<<8))
                    if v&0x8000: v|=0xFFFF0000
                else: v=self.mem.w(addr)
                self.r[rt]=v&0xFFFFFFFF
            else:
                if sh==1: self.mem.wb(addr,self.r[rt]&0xFFFF)
                elif sh==2: self.mem.wb(addr,self.r[rt]&0xFF)
                else: self.mem.set(addr,self.r[rt],'strh')
            if Wb: self.r[rn]=addr
            self.pc=npc; return
        if ((w>>26)&3)==0:
            I=(w>>25)&1; opc=(w>>21)&0xF; S=(w>>20)&1; rn=(w>>16)&0xF; rd=(w>>12)&0xF
            if I:
                imm=w&0xFF; rot=((w>>8)&0xF)*2
                op2=((imm>>rot)|((imm<<(32-rot))&0xFFFFFFFF))&0xFFFFFFFF if rot else imm
            else:
                rm=w&0xF; sh=(w>>7)&0x1F; sht=(w>>5)&3
                op2=self.r[rm]
                if sht==0: op2=(op2<<sh)&0xFFFFFFFF
                elif sht==1: op2=(op2>>sh) if sh else op2
                elif sht==2: op2=((op2>>sh)|((op2<<(32-sh))&0xFFFFFFFF))&0xFFFFFFFF if sh else op2
                elif sht==3: op2=(op2>>sh) if sh else (op2>>31)
            a=self.r[rn]
            if opc==0x0: res=a&op2
            elif opc==0x1: res=a^op2
            elif opc==0x2: res=(a-op2)&0xFFFFFFFF
            elif opc==0x3: res=(op2-a)&0xFFFFFFFF
            elif opc==0x4: res=(a+op2)&0xFFFFFFFF
            elif opc==0xC: res=a|op2
            elif opc==0xD: res=op2
            elif opc==0xE: res=a&(~op2&0xFFFFFFFF)
            elif opc==0xF: res=(~op2)&0xFFFFFFFF
            if opc in (0x8,0x9,0xA,0xB):
                is_sub=opc in (0x8,0xA)
                res=(a-op2)&0xFFFFFFFF if is_sub else (a+op2)&0xFFFFFFFF
                self.N=(res>>31)&1; self.Z=1 if res==0 else 0
                self.C=(1 if a>=op2 else 0) if is_sub else (1 if (a+op2)>0xFFFFFFFF else 0)
                self.V=0
                self.pc=npc; return
            if S:
                self.N=(res>>31)&1; self.Z=1 if res==0 else 0
                self.C=(1 if a>=op2 else 0) if opc==0x2 else (1 if (a+op2)>0xFFFFFFFF else 0)
            self.r[rd]=res&0xFFFFFFFF; self.pc=npc; return
        raise RuntimeError(f"unsupported word {w:08X} at {pc:#x}")
def run_until(cpu, stop_pc, max_steps=300000):
    n=0
    while cpu.pc!=stop_pc and n<max_steps:
        cpu.step(); n+=1
    if cpu.pc!=stop_pc: raise RuntimeError(f"did not reach {stop_pc:#x}, pc={cpu.pc:#x} steps={n}")
    return n
HDR_VA=int(man['hdr_va'],16); DER_VA=int(man['der_va'],16); B64_VA=int(man['b64_va'],16)
OUT=0x40E4EB00
PEM=b"-----BEGIN PUBLIC KEY-----"
DER=bytes([0x30,0x82,0x01,0x22,0x30,0x0D,0x06,0x09,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x01,0x05,0x00,0x03,0x82,0x01,0x0F,0x00])
B64=b"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"
def write_hdr(mem, base=0x78000000, chunk=man['chunk']):
    blob=bytearray(HDRB)
    struct.pack_into('<I',blob,0,0x31505753); struct.pack_into('<I',blob,4,base); struct.pack_into('<I',blob,8,chunk)
    for i in range(0,40,4): mem.d[HDR_VA+i]=struct.unpack_from('<I',blob,i)[0]
    for pat_off, pat, va in ((12,PEM,HDR_VA),(0,DER,DER_VA),(0,B64,B64_VA)):
        for i,b in enumerate(pat): mem.d[va+pat_off+i]=b
def setup_sweep(base=0x78000000, chunk=man['chunk'], data_overrides=None):
    mem=Mem()
    mem.load(0x40E4EF10, CODE)
    write_hdr(mem, base, chunk)
    mem.d[OUT+0x20]=0x5A5A0000
    _L1=json.loads(open('research/captures/l1-map-complete.json').read())
    for k,v in _L1.items(): mem.d[0x3F004000+int(k,16)*4]=int(v)
    for a in range(base, base+chunk):
        mem.d[a]=0x78
    if data_overrides:
        for va, data in data_overrides.items():
            for i, b in enumerate(data): mem.d[va+i]=b
    for a in range(0x40E4E900,0x40E4E900+80,4): mem.d[a]=0xCAFE0000
    for a in range(0x40E4ECA0,0x40E4ECB8,4): pass  # DER area must not be prefilled (patterns there)
    for a in range(0x40F00000,0x40F00100,4): mem.d[a]=0x11111111
    cpu=Cpu(mem); cpu.r=[0x1111,0x2222,0x3333,0x4444,0xB4,0xB5,0xB6,0xB7,0xB8,0xB9,0xBA,0xBB,0xCC,0x40F00000,0x40412345,0]
    cpu.pc=0x40E4EF10; cpu.cpsr=0x6000001F
    return mem,cpu
print("== S4 sweep emulation (2 MiB full chunk, byte-loop) ==")
mem,cpu=setup_sweep(base=0x78000000, chunk=0x200000, data_overrides={0x78001000:PEM, 0x78002000:DER, 0x78003000:B64})
try:
    steps=run_until(cpu,0x4005B8C4, max_steps=30000000)
    check(mem.w(OUT+0x24)==1, f"S4 sweep status==1 (steps={steps})")
    cnt=mem.w(OUT+0x28)
    hits=[mem.w(OUT+0x40+4*i) for i in range(min(cnt,72))]
    check(cnt==3, f"S4 sweep count==3 planted (got {cnt})")
    check(hits==[0x78001000,0x78002000,0x78003000], f"S4 sweep hit PAs exact (got {[hex(h) for h in hits]})")
    check(mem.w(OUT+0x2C)==0x78200000, "S4 sweep resume==base+len (0x78200000)")
    check(cpu.cpsr==0x6000001F, "S4 unmasked: CPSR untouched")
    canary_ok=all(mem.w(a)==0xCAFE0000 for a in range(0x40E4E900,0x40E4E900+80,4))
    check(canary_ok, "canary: placement canaries intact")
    check(not [a for a,v,ph in mem.stores if a < 0x40E4DF02+0x400], "COLDDATA untouched")
    # stores confined to OUT/OUT-spare/scratch + OUT hits + status
    allowed=lambda a: (OUT<=a<OUT+0x200) or (0x40E4EF10<=a<0x40E4EF10+KNOWN)
    check(not [a for a,v,ph in mem.stores if not allowed(a)], "stores confined to OUT+code (no HDR/DER/B64 writes)")
except RuntimeError as e:
    check(False, f"S4 sweep emulation failed: {e}")
# --- E-code mutants (each must flip to its distinct code) ---
def sweep_status_and_count(overrides=None, hdr_patch=None, l1_patch=None):
    m,c=setup_sweep(base=0x78000000, chunk=0x200000, data_overrides=overrides or {})
    if hdr_patch is not None:
        va, w = hdr_patch; m.d[va]=w
    if l1_patch is not None:
        va, w = l1_patch; m.d[va]=w
    run_until(c,0x4005B8C4, max_steps=30000000)
    return m.w(OUT+0x24), m.w(OUT+0x28)
st,_ = sweep_status_and_count(hdr_patch=(HDR_VA+0, 0x31505799))
check(st==0xE1, "mutant REQ magic SWP1->SWP9 -> 0xE1 (magic mutant bites, distinct E1)")
st,_ = sweep_status_and_count(hdr_patch=(HDR_VA+8, 0x100000))
check(st==0xE2, "mutant chunk len 2MiB->1MiB -> 0xE2 (len mutant bites, distinct E2)")
st,_ = sweep_status_and_count(l1_patch=(0x3F004000+0x780*4, 0x7801D407))
check(st==0xE3, "mutant L1 idx 0x780 low-bit -> 0xE3 (base mutant bites, distinct E3)")
st,_ = sweep_status_and_count(l1_patch=(0x3F004000+0x781*4, 0x7811D406))
check(st==1, "control: mutate second section's descriptor (payload checks base section only; driver covers the pair host-side) -> still 1")
st, cnt = sweep_status_and_count(overrides={0x78001000:PEM, 0x78002000:bytes([0x30,0x82,0x01,0x22,0x30,0xFF]+list(bytes([0x30,0x82,0x01,0x22,0x30,0x0D,0x06,0x09,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x01,0x05,0x00,0x03,0x82,0x01,0x0F,0x00])[6:])), 0x78003000:B64})
check(st==1 and cnt==2, f"mutant DER plant byte-5 corrupted -> count 3->2 (corruption mutant bites, got {cnt})")
# --- old-span clobber fail vs new-span+rewrite pass ---
def clobber_obj0_428(mem):
    # FUN_40034D48 OBJ0+0x428 store: zero-extended byte 0..255 at 0x40E4ECE0 (old REQ magic)
    mem.d[0x40E4ECE0]=0x000000AB
print("== clobber-model split: old span without rewrite must fail ==")
m,c=setup_sweep(base=0x78000000, chunk=0x200000, data_overrides={0x78001000:PEM})
# BAD design: HDR magic word physically at old clobber address, no rewrite.
# Model: payload reads HDR_VA but the driver put magic at 0x40E4ECE0; apply writer after write.
m.d[HDR_VA]=0x000000AB  # equivalent of old-span magic clobber reaching the payload's magic word
run_until(c,0x4005B8C4, max_steps=30000000)
check(m.w(OUT+0x24)==0xE1 and m.w(OUT+0x28)==0, "BAD design (clobbered magic, no rewrite) fails -> 0xE1 count 0")
print("== GOOD design: new writer-safe span + rewrite discipline must pass ==")
m2,c2=setup_sweep(base=0x78000000, chunk=0x200000, data_overrides={0x78001000:PEM, 0x78002000:DER, 0x78003000:B64})
clobber_obj0_428(m2)  # warm-up writer fires (OBJ0+0x428); new HDR at 0xEAC8 NOT in writer fields
check(m2.d[HDR_VA]==0x31505753, "GOOD: writer field 0x40E4ECE0 does not touch HDR magic at 0x40E4EAC8")
# rewrite-and-reread discipline: re-write HDR/DER/B64 after warm-up (driver wr_blocks + readback)
write_hdr(m2, 0x78000000, 0x200000)
check(m2.d[HDR_VA]==0x31505753, "GOOD: post-warm-up rewrite restores magic (readback PASS precondition)")
run_until(c2,0x4005B8C4, max_steps=30000000)
check(m2.w(OUT+0x24)==1 and m2.w(OUT+0x28)==3, "GOOD design (writer-safe span + rewrite) passes -> status 1 count 3")
# both-object writer model: OBJ0+0x428 byte + OBJ1 long-name copy + OBJ1 metadata fields
m3,c3=setup_sweep(base=0x78000000, chunk=0x200000, data_overrides={0x78001000:PEM, 0x78002000:DER, 0x78003000:B64})
clobber_obj0_428(m3)
for i,b in enumerate(b"USBSTR.TXT\x00"): m3.d[0x40E4ECE8+i]=b  # OBJ1 long-name buffer
for i in range(0x2C//4): m3.d[0x40E4F0E8+i*4]=0  # OBJ1 metadata fields [0x11E6,0x1212)
check(m3.d[HDR_VA]==0x31505753 and m3.w(0x40E4EF10)==m2.w(0x40E4EF10), "both-object writers leave HDR magic + code image intact (writer-safe spans)")
write_hdr(m3, 0x78000000, 0x200000)
run_until(c3,0x4005B8C4, max_steps=30000000)
check(m3.w(OUT+0x24)==1 and m3.w(OUT+0x28)==3, "GOOD + both-object writers + rewrite passes -> status 1 count 3")
# X123 write16 contract (gates-enforced): driver wr_data against a 4-word-asserting fake
print("== X123 write16 contract (gates-enforced) ==")
import importlib.util as _ilu
_drv_spec = _ilu.spec_from_file_location("t424drv", "scripts/patches/t424_session_driver.py")
_t_drv = _ilu.module_from_spec(_drv_spec); _drv_spec.loader.exec_module(_t_drv)
class _Strict:
    def __init__(self): self.mem = {}; self.nw = 0
    def read16(self, off): return 0x2001, [0] + [self.mem.get(off+4*i, 0) for i in range(4)]
    def write16(self, off, words):
        assert len(words) == 4, f"write16 contract: {len(words)} words"
        self.nw += 1
        for i, w in enumerate(words): self.mem[off+4*i] = w & 0xFFFFFFFF
        return 0x2001, None
_s = _Strict()
_hdr, _der, _b64 = _t_drv.make_sweep_reqs(0x78000000, HDRB, DERB, B64B)
check(_t_drv.rewrite_req(_s, _hdr, _der, _b64) is True and _s.nw == 7, f"X123: rewrite_req emits only 4-word write16 (nw={_s.nw}, expect 3+2+2=7)")
check(_t_drv.rd_data(_s, _t_drv.HDR_OFF, 40) == _hdr and _t_drv.rd_data(_s, _t_drv.DER_OFF, 24) == _der, "X123: rd_data re-read exact after overlap writes")
try:
    _s.write16(HDR_VA, [1, 2]); check(False, "X123: strict fake rejects 2-word write16")
except AssertionError:
    check(True, "X123: strict fake rejects 2-word write16 (old tail would fail offline)")
try:
    _t_drv.wr(_Strict(), HDR_VA, [1, 2]); check(False, "X123: wr() refuses sub-4-word write")
except RuntimeError:
    check(True, "X123: wr() refuses sub-4-word write (driver fail-closed)")
# sentinel / NOTHING-COPIED: refused round must leave count 0, never fake a hit
check(m.w(OUT+0x40)==0 and m2.w(OUT+0x40)==0x78001000, "sentinel discipline: refused count 0/hit-empty vs good hit-present")
# declared numbers
check(man['chunk']==0x200000 and (0x7FC00000-0x78000000)==124*1024*1024 and (124*1024*1024)//0x200000==62, "declared numbers: 2MiB chunk, 124MiB window, 62 rounds exact")
check(abs(man['chunk']-0x200000)==0 and KNOWN<=472, f"declared numbers: code {KNOWN}B <=472 budget")
print(f"T424 gates PASS={PASS} FAIL={FAIL} fails={FAILS}")
sys.exit(1 if FAIL else 0)
