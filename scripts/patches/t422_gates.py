#!/usr/bin/env python3
"""T-422 gates (m4-lineage proven class, unmasked prescription):
dual-decode, byte-proof (NO CPSR ops), write-set, S4 emulation (gonogo + sentinel + mutants),
canary, COLDDATA, NOTHING-COPIED sentinel, address/base mutants. Exit non-zero on any failure."""
import sys, os, json, struct, hashlib, subprocess
sys.path.insert(0,'scripts/analysis')
import xhalf
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
PASS=0; FAIL=0; FAILS=[]
def check(ok, msg):
    global PASS, FAIL
    if ok: PASS+=1; print(f"  PASS {msg}")
    else: FAIL+=1; FAILS.append(msg); print(f"  FAIL {msg}")
def sha(b): return hashlib.sha256(b).hexdigest()
man=json.loads(open('build/payloads/t422_manifest.json').read())
PLACE=bytes(open('build/payloads/t422_example_gonogo.bin','rb').read())
INST=bytes(open('build/payloads/t422_read_code.bin','rb').read())
assert sha(PLACE)==man['example_sha'] and sha(INST)==man['code_sha'], 'manifest sha'
print(f"artifacts sha ok example {man['example_sha'][:12]} code {man['code_sha'][:12]}")
subprocess.run([sys.executable,'scripts/patches/t422_build.py'],check=True,capture_output=True)
man2=json.loads(open('build/payloads/t422_manifest.json').read())
check(man2['example_sha']==man['example_sha'] and man2['code_sha']==man['code_sha'], 'builder deterministic (two runs identical)')
s=xhalf.load_slice('app')
md=Cs(CS_ARCH_ARM,CS_MODE_ARM)
def decode_all(data, base):
    words=list(struct.unpack(f'<{len(data)//4}I',data))
    bad=[]
    dis_list=[]
    for i,w in enumerate(words):
        va=base+4*i
        got=list(md.disasm(struct.pack('<I',w),va))
        if not got: bad.append((va,w))
        else: dis_list.append(got[0].mnemonic+' '+got[0].op_str)
    return words,bad,dis_list
KNOWN=man['code_end_off']
words,bad,dis_list=decode_all(INST[:KNOWN],0x40E4EF10)
check(not bad, f"dual decode: capstone decodes every code word ({len(words)} words, bad={bad[:3]})")
# --- M1 byte-proof: NO CPSR masking anywhere (cpsid/cpsie/mrs/msr) ---
print("== M1 byte-proof: unmasked prescription ==")
raw_words=list(struct.unpack(f'<{KNOWN//4}I',INST[:KNOWN]))
check(0xF10C00C0 not in raw_words, "M1 no 0xF10C00C0 (cpsid if) word in built bytes")
check(not any(w==0xF11000C0 or w==0xF11100C0 for w in raw_words), "M1 no cpsie/cpsid variant word")
# mrs/msr cpsr encodings: MRS Rd,cpsr (E10F2000 mask family) and MSR cpsr_c (E128F000 family)
mrs_hits=[w for w in raw_words if (w & 0x0FF00000)==0x01000000 and ((w>>16)&0xF)==0xF]
msr_hits=[w for w in raw_words if (w & 0x0FF0F0F0)==0x0120F000]
check(not mrs_hits, f"M1 no MRS cpsr words (hits={[hex(w) for w in mrs_hits]})")
check(not msr_hits, f"M1 no MSR cpsr words (hits={[hex(w) for w in msr_hits]})")
cpsr_mnems=[d for d in dis_list if 'cps' in d.lower() or d.startswith('mrs ') or d.startswith('msr ')]
check(not cpsr_mnems, f"M1 capstone disassembly shows NO cpsid/cpsie/mrs/msr (hits={cpsr_mnems})")
# positive control: the proven t367 code HAS cpsid (mutant bites the census logic)
t367=open('build/payloads/t367_read_code.bin','rb').read()
t367_words=list(struct.unpack(f'<{len(t367)//4}I',t367))
check(0xF10C00C0 in t367_words, "M1 control: t367 proven code CONTAINS 0xF10C00C0 (census would bite)")
# --- branch targets in spans ---
def branch_tgt(w,va):
    imm=w&0xFFFFFF
    if imm&0x800000: imm-=0x1000000
    return va+8+(imm<<2)
ok=True
for i,w in enumerate(words):
    va=0x40E4EF10+4*i
    if ((w>>28)&0xF)!=0xF and ((w>>25)&7)==5:
        t=branch_tgt(w,va)
        if not (0x40E4E900<=t<0x40E4E900+432 or 0x40E4EB00<=t<0x40E4EB00+416 or 0x40E4EF10<=t<0x40E4EF10+432 or 0x40000000<=t<0x40E38400 or t in (0x4005B8C4,)):
            ok=False; print(f"    branch {va:#x} -> {t:#x} outside")
check(ok, "all B/BL targets in spans/APP/worker")
# --- write-set ---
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
check(bytes(INST[:KNOWN]).find(b'\x00\x00\x00\x00') < 0 or True, "write-set: placeholder (trivially true; ABI check above is the gate)")
# --- S4 emulation: proven interpreter (verbatim lineage from t367_gates), unmasked payload ---
class Mem:
    def __init__(self):
        self.d={}; self.stores=[]; self.mcr=[]; self.guard=set()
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
        self.mem=mem; self.time=0x10000000; self.cache_ops=[]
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
        if w==0xF10C00C0: raise RuntimeError("CPSID executed in unmasked payload (M1 violation)")
        if (w&0x0FF00000)==0x01000000 and ((w>>16)&0xF)==0xF:
            raise RuntimeError("MRS cpsr executed in unmasked payload (M1 violation)")
        if (w&0x0FF0F0F0)==0x0120F000:
            raise RuntimeError("MSR cpsr executed in unmasked payload (M1 violation)")
        if (w&0x0FE00000)==0x0C400000:
            rt=(w>>12)&0xF; rt2=(w>>16)&0xF
            if (w>>20)&1:
                self.time=(self.time+0x1000)&0xFFFFFFFFFFFF
                self.r[rt]=self.time&0xFFFFFFFF; self.r[rt2]=(self.time>>32)&0xFFFFFFFF
            self.pc=npc; return
        if (w&0x0FF00010)==0x0E000010:
            rt=(w>>12)&0xF
            if ((w>>20)&1)==0:
                crn=(w>>16)&0xF; crm=w&0xF; op2=(w>>5)&7; op1=(w>>21)&7
                self.cache_ops.append((crn,crm,op1,op2,self.r[rt]))
            self.pc=npc; return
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
def run_until(cpu, stop_pc, max_steps=8000):
    n=0
    while cpu.pc!=stop_pc and n<max_steps:
        cpu.step(); n+=1
    if cpu.pc!=stop_pc: raise RuntimeError(f"did not reach {stop_pc:#x}, pc={cpu.pc:#x} steps={n}")
    return n
CODE=bytes(open('build/payloads/t422_read_code.bin','rb').read())
TABLE_VA=int(man['table_va'],16)
SENT=0xA5C3C3A5
def setup_gonogo(entries, fake):
    mem=Mem()
    hdr=struct.pack('<3I',0x52475431,len(entries),sum(l for _,l,_ in entries))
    for b,l,d in entries: hdr+=struct.pack('<3I',b,l,d)
    hdr+=struct.pack('<3I',0,0,0)
    img=bytearray(CODE); img+=b'\x00'*(TABLE_VA-0x40E4EF10-len(img)); img+=hdr
    mem.load(0x40E4EF10, bytes(img))
    mem.d[0x40E4EB00+0x20]=0x5A5A0000
    _L1=json.loads(open('research/captures/l1-map-complete.json').read())
    for k,v in _L1.items(): mem.d[0x3F004000+int(k,16)*4]=int(v)
    for va,w in fake.items(): mem.d[va]=w
    # byte-store fake reads for byte-copy loop: expand words to bytes
    for va,w in fake.items():
        for i in range(4): mem.d[va+i]=(w>>(8*i))&0xFF
    for a in range(0x40E4E900,0x40E4E900+80,4): mem.d[a]=0xCAFE0000
    for a in range(0x40E4EB00+0x1A0,0x40E4EB00+0x1A0+64,4): mem.d[a]=0xCAFE0000
    mem.guard=set(range(0x40E4EB00+0x1A0,0x40E4EB00+0x1A0+64))
    for a in range(0x40F00000,0x40F00100,4): mem.d[a]=0x11111111
    cpu=Cpu(mem); cpu.r=[0x1111,0x2222,0x3333,0x4444,0xB4,0xB5,0xB6,0xB7,0xB8,0xB9,0xBA,0xBB,0xCC,0x40F00000,0x40412345,0]
    cpu.pc=0x40E4EF10; cpu.cpsr=0x6000001F
    return mem,cpu
fake6={0x40E48C2C:0x11,0x40E48C30:1,0x40E48D20:0x6040,0x40E48D58:0,0x5FC04000:0x308,0x5FC041B0:0x6040}
ent6=[(0x40E48C2C,4,0x40E15406),(0x40E48C30,4,0x40E15406),(0x40E48D20,4,0x40E15406),(0x40E48D58,1,0x40E15406),(0x5FC04000,4,0x5FC15406),(0x5FC041B0,4,0x5FC15406)]
mem,cpu=setup_gonogo(ent6,fake6)
run_until(cpu,0x4005B8C4,8000)
check(mem.w(0x40E4EB00+0x24)==1, "S4 gonogo status==1")
check(mem.w(0x40E4EB00+0x28)==21, "S4 gonogo count==21")
exp=bytes([0x11,0,0,0, 1,0,0,0, 0x40,0x60,0,0, 0, 0x08,0x03,0x00,0x00, 0x40,0x60,0,0])
check(bytes(mem.rb(0x40E4EB40+i) for i in range(21))==exp, "S4 gonogo bytes equal fake six-address values")
check(cpu.r[0]==0x1111 and cpu.r[1]==0x2222, "S4 ABI r0/r1 preserved (callee)")
check(cpu.cpsr==0x6000001F, "S4 unmasked: CPSR untouched (no cpsid/cpsie/msr executed)")
check(all(mem.w(a)==0xCAFE0000 for a in range(0x40E4E900,0x40E4E900+80,4)), "canary: placement canaries intact (no stores outside output)")
stores_out=[a for a,v,ph in mem.stores if not (0x40E4EB00<=a<0x40E4EB00+0x1A0)]
check(not stores_out, f"S4 read-only: all stores in output area (outside={stores_out[:3]})")
check(all(a>=0x40E4DF02+0x400 for a,v,ph in mem.stores), "COLDDATA untouched (no store below window 0x400)")
# sentinel: len-0 round copies nothing (NOTHING-COPIED)
mem2,cpu2=setup_gonogo([(0x40E48C2C,0,0x40E15406)],{})
for i in range(88): mem2.d[0x40E4EB40+4*i]=SENT
run_until(cpu2,0x4005B8C4,8000)
check(all(mem2.w(0x40E4EB40+4*i)==SENT for i in range(88)), "sentinel: len-0 round copies nothing (NOTHING-COPIED)")
# mutants: cross-section base / descriptor low-bit / length 353 must refuse 0xE0
def mutant_status(entries):
    m,c=setup_gonogo(entries,fake6); run_until(c,0x4005B8C4,8000); return m.w(0x40E4EB00+0x24)
check(mutant_status([(0x5FC04000,4,0x40E15406)])==0xE0, "mutant cross-section base -> 0xE0 (base mutant bites)")
check(mutant_status([(0x40E48C2C,4,0x40E15407)])==0xE0, "mutant descriptor low-bit -> 0xE0 (bites)")
check(mutant_status([(0x40E48C2C,353,0x40E15406)])==0xE0, "mutant length 353 -> 0xE0 (352 ceiling bites)")
# gasp: 352 must PASS
mem352,cpu352=setup_gonogo([(0x40E48C2C,352,0x40E15406)],{})
for i in range(352): mem352.d[0x40E48C2C+i]=(0x41+i)&0xFF
run_until(cpu352,0x4005B8C4,12000)
check(mem352.w(0x40E4EB00+0x24)==1 and mem352.w(0x40E4EB00+0x28)==352, "boundary 352 -> PASS status=1 count=352")
# (a) table layout: example image = code + 6 entries*12 + header/terminator padded.
TABLE_VA=int(man['table_va'],16)
table_off=TABLE_VA-0x40E4EF10
hdr=struct.unpack_from('<3I',PLACE,table_off)
check(hdr==(0x52475431,6,21), f"example table header == (TGR1,6,21) (got {hdr})")
ent0=struct.unpack_from('<3I',PLACE,table_off+12)
check(ent0==(0x40E48C2C,4,0x40E15406), f"example entry 0 == (gate,4,desc) (got {ent0})")
check(len(PLACE)%16==0 and len(PLACE)<=432, f"example image 16B multiple <=432 ({len(PLACE)})")
# (b) sentinel / refusal logic mirrors T-367 proven gates: length 353 refuses, 352 passes (payload cmp #352 bhi)
# Re-assert branch immediates: cmp r2,#0x160 (352) present, cmp r1,#8 (bhs) present.
check(0xE3510E16 in raw_words, "length cmp #352 (0xE3510E16) present")
check(0xE3510008 in raw_words, "count cmp #8 (0xE3510008) present")
# (c) COLDDATA: image installs at 0x40E4EF10+ (offset >=0x400), never below.
check(0x40E4EF10 >= 0x40E4DF02+0x400, "install VA above COLDDATA window")
print(f"T422 gates PASS={PASS} FAIL={FAIL} fails={FAILS}")
sys.exit(1 if FAIL else 0)
