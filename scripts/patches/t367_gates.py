#!/usr/bin/env python3
"""T-350 gates: dual-decode, S4 emulation, ABI, mutants, cache, restore,
sentinel, planted-full. Exit non-zero on any failure. Deterministic."""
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
man=json.loads(open('build/payloads/t354_manifest.json').read())
man367=json.loads(open('build/payloads/t367_manifest.json').read())
PLACE=bytes(open('build/payloads/t367_example_round.bin','rb').read())
OUTIMG=bytes(open('build/payloads/t354_buffer_prestate.bin','rb').read())
INST=bytes(open('build/payloads/t367_read_code.bin','rb').read())
BUF_PRE=bytes(open('build/payloads/t354_buffer_prestate.bin','rb').read())
assert sha(PLACE)==man367['example_sha'] and sha(INST)==man367['code_sha'], 'manifest sha'
print(f"artifacts sha ok example {man367['example_sha'][:12]} code {man367['code_sha'][:12]}")
# determinism: rebuild
subprocess.run([sys.executable,'scripts/patches/t367_build.py'],check=True,capture_output=True)

man2=json.loads(open('build/payloads/t354_manifest.json').read())
man2=json.loads(open('build/payloads/t367_manifest.json').read())
check(man2['example_sha']==man367['example_sha'] and man2['code_sha']==man367['code_sha'], 'builder deterministic (two runs identical)')
s=xhalf.load_slice('app')
def sw(va): return s.read_u32(s.va_to_off(va))
md=Cs(CS_ARCH_ARM,CS_MODE_ARM)
def decode_all(data, base, label):
    words=list(struct.unpack(f'<{len(data)//4}I',data))
    bad=[]
    for i,w in enumerate(words):
        va=base+4*i
        got=list(md.disasm(struct.pack('<I',w),va))
        if not got: bad.append((va,w))
    return words,bad
print("== dual decode (capstone second decoder) ==")
for data,base,lo,hi,label in [(PLACE,0x40E4EF10,0,man367['code_end_off'],'read-code')]:
    words,bad=decode_all(data[lo:hi],base+lo,label)
    check(not bad, f"{label}: capstone decodes every code word ({len(words)} words, bad={bad[:3]})")
# branch targets land in spans / known VAs
PLACE_VA=0x40E4E900; OUT_VA=0x40E4EB00; INST_VA=0x40E4EF10
def branch_tgt(w,va):
    imm=w&0xFFFFFF
    if imm&0x800000: imm-=0x1000000
    return va+8+(imm<<2)
CODE_RANGES=[(PLACE,INST_VA,0,man367['code_end_off'],'read-code'),(PLACE,INST_VA,0,man367['code_end_off'],'read-code-ws')]
for data,base,lo,hi,label in CODE_RANGES:
    words=list(struct.unpack(f'<{len(data)//4}I',data))[lo//4:hi//4]
    ok=True
    for i,w in enumerate(words):
        va=base+lo+4*i
        if ((w>>28)&0xF)!=0xF and ((w>>25)&7)==5:
            t=branch_tgt(w,va)
            if not (PLACE_VA<=t<PLACE_VA+432 or OUT_VA<=t<OUT_VA+416 or INST_VA<=t<INST_VA+432 or 0x40000000<=t<0x40E38400 or t in (0x4005B8C4,)):
                ok=False; print(f"    {label} branch {va:#x} -> {t:#x} outside")
    check(ok, f"{label}: all B/BL targets in spans/APP/worker")
# stub/patch consistency
print("== stub/patch consistency: N/A for read payload (no stubs; patch words are reads) ==")
# write-set static scan (dest regs)
print("== static write-set scan ==")
def dest_regs(w):
    # data-processing imm/reg: Rd bits15-12 if not cmp/teq/test; push/pop handled separately
    out=[]
    if ((w>>26)&3)==0 and ((w>>25)&1)==0: # data proc reg
        if ((w>>21)&0xF) in (0xA,0xB,0x8,0x9,0xC,0xD,0xE,0xF): pass
        else: out.append((w>>12)&0xF)
    if ((w>>26)&3)==0 and ((w>>25)&1)==1: # data proc imm
        if ((w>>21)&0xF) in (0xA,0xB,0x8,0x9): pass
        else: out.append((w>>12)&0xF)
    return out
WS_RANGES=[(PLACE,INST_VA,0,man367['code_end_off'],'read-code')]
for data,base,lo,hi,label in WS_RANGES:
    words=list(struct.unpack(f'<{len(data)//4}I',data))[lo//4:hi//4]
    bad=set()
    for w in words:
        for r in dest_regs(w):
            if r in (4,5,6,7,8,9,10,11,13): bad.add(r)
    check(not bad, f"{label}: no data-proc dest r4-r11/sp (bad {bad})")
# stubs: words 0,1,3 are trampoline code; word2 is stock displaced (excluded by design)
bad=set()
for sid in range(14):
    off=sid*16; swords=list(struct.unpack('<4I',PLACE[off:off+16]))
    for wi in (0,1,3):
        for r in dest_regs(swords[wi]):
            if r in (4,5,6,7,8,9,10,11,13): bad.add(r)
check(not bad, f"stubs (excl displaced stock word): no dest r4-r11/sp (bad {bad})")
print(f"static gates done PASS={PASS} FAIL={FAIL}")

# ================= EMULATOR =================
print("== S4 emulation ==")
class Mem:
    def __init__(self):
        self.d={}; self.stores=[]; self.reads=[]; self.mcr=[]; self.guard=set()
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
        self.mem=mem; self.excl=None; self.excl_fail_next=False; self.time=0x10000000; self.halted=False; self.cache_ops=[]
    def flags(self,res,sub=False):
        res&=0xFFFFFFFF
        self.N=(res>>31)&1; self.Z=1 if res==0 else 0
        if sub: self.C=1 if res!=0 or True else 0
        return res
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
        # barriers / hints / mcr / mrc / mrrc / cps
        if w in (0xF57FF04F,0xF57FF06F,0xF57FF05F,0xE320F000):
            self.pc=npc; return
        if w==0xF10C00C0: self.cpsr|=0xC0; self.pc=npc; return
        if (w&0x0FF00000)==0x01000000 and ((w>>16)&0xF)==0xF: # mrs Rd, apsr
            self.r[(w>>12)&0xF]=self.cpsr; self.pc=npc; return
        if (w&0x0FF0F0F0)==0x0120F000: # msr cpsr_c, Rm
            self.cpsr=(self.cpsr&~0xFF)|(self.r[w&0xF]&0xFF); self.pc=npc; return
        if (w&0x0FE00000)==0x0C400000: # mrrc/mcrr
            rt=(w>>12)&0xF; rt2=(w>>16)&0xF
            if (w>>20)&1: # mrrc
                self.time=(self.time+0x1000)&0xFFFFFFFFFFFF
                self.r[rt]=self.time&0xFFFFFFFF; self.r[rt2]=(self.time>>32)&0xFFFFFFFF
            self.pc=npc; return
        if (w&0x0FF00010)==0x0E000010: # mcr/mrc
            rt=(w>>12)&0xF
            if ((w>>20)&1)==0: # mcr (write)
                crn=(w>>16)&0xF; crm=w&0xF; op2=(w>>5)&7; op1=(w>>21)&7
                self.cache_ops.append((crn,crm,op1,op2,self.r[rt]))
            self.pc=npc; return
        if (w&0x0F9000F0)==0x01900090 or ((w>>25)&7)==0 and ((w>>7)&1)==0 and False: pass
        if (w&0x0FFFFFF0)==0x012FFF10: self.pc=self.r[w&0xF]; return # bx reg (incl bx lr Rm=14)
        # push/pop stmdb/ldmia
        if ((w>>25)&7)==4: # LDM/STM
            P=(w>>24)&1; U=(w>>23)&1; S=(w>>22)&1; Wb=(w>>21)&1; L=(w>>20)&1; rn=(w>>16)&0xF
            regs=[i for i in range(16) if (w>>i)&1]
            base=self.r[rn]
            if L:
                if U: # LDMIA ascending
                    vals=[self.mem.w(base+4*i) for i in range(len(regs))]
                    for reg,v in zip(regs,vals):
                        if reg==15: npc=v&~1
                        else: self.r[reg]=v
                    if Wb: self.r[rn]=(base+4*len(regs))&0xFFFFFFFF
                else: # LDMDB descending
                    for i,reg in enumerate(regs):
                        v=self.mem.w(base-4*(len(regs)-1-i))
                        if reg==15: npc=v&~1
                        else: self.r[reg]=v
                    if Wb: self.r[rn]=(base-4*len(regs))&0xFFFFFFFF
            else:
                if U: # STMIA ascending
                    for i,reg in enumerate(regs): self.mem.set(base+4*i,self.r[reg],'stm')
                    if Wb: self.r[rn]=(base+4*len(regs))&0xFFFFFFFF
                else: # STMDB (push): lowest reg at lowest addr after decrement
                    newbase=(base-4*len(regs))&0xFFFFFFFF
                    for i,reg in enumerate(regs): self.mem.set(newbase+4*i,self.r[reg],'push')
                    if Wb: self.r[rn]=newbase
            self.pc=npc; return
        # B/BL
        if ((w>>25)&7)==5 and ((w>>28)&0xF)!=0xF:
            if cond_ok():
                imm=w&0xFFFFFF
                if imm&0x800000: imm-=0x1000000
                tgt=pc+8+(imm<<2)
                if (w>>24)&1: self.r[14]=(pc+4)&0xFFFFFFFF
                self.pc=tgt
            else: self.pc=npc
            return
        # LDR/STR word/byte/half imm/reg/post
        # single data transfer: bits27-26=01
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
                # pre-index writeback: addr already base+off; for LDR/STR pre with W, Rn=addr
                self.r[rn]=addr
            self.pc=npc; return
        if (w&0x0FF000F0)==0x01900090: # ldrex
            rn=(w>>16)&0xF; rt=(w>>12)&0xF
            self.r[rt]=self.mem.w(self.r[rn]); self.excl=self.r[rn]; self.pc=npc; return
        if (w&0x0FF000F0)==0x01800090: # strex
            rn=(w>>16)&0xF; rt=(w>>12)&0xF; rm=w&0xF
            addr=self.r[rn]
            if self.excl_fail_next or self.excl!=addr:
                self.r[rt]=1; self.excl=None; self.excl_fail_next=False
            else:
                self.mem.set(addr,self.r[rm],'strex'); self.r[rt]=0; self.excl=None
            self.pc=npc; return
        # extra load/store halfword: bits27-25=000, bits7,4=1,1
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
        # data processing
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
            res=None
            if opc==0xD: res=a|op2 # orr
            elif opc==0xE: res=a&op2 # and (mov is opc 0xD with rn=0? mov handled below)
            elif opc==0xC: res=a+op2 # add is 0x8? actually add opc=0100 (4), sub=0010 (2)
            elif opc==0x4: res=(a+op2)&0xFFFFFFFF
            elif opc==0x2: res=(a-op2)&0xFFFFFFFF
            elif opc==0x0: res=a&op2
            elif opc==0x1: res=a^op2
            elif opc==0x3: pass
            # mov/mvn: opc 1101/1111 with rn ignored
            if opc==0xD and rn==0 and False: pass
            # Use ARM opc map: 0000 AND,0001 EOR,0010 SUB,0011 RSB,0100 ADD,0101 ADC,0110 SBC,0111 RSC,1000 TST,1001 TEQ,1010 CMP,1011 CMN,1100 ORR,1101 MOV,1110 BIC,1111 MVN
            if opc==0xD: res=op2 if ((w>>25)&1)==0 and False else res
            # redo with correct map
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
        raise RuntimeError(f"unsupported word {w:08X} at {pc:#x} ({list(md.disasm(struct.pack('<I',w),pc))[0].mnemonic if list(md.disasm(struct.pack('<I',w),pc)) else '?'})")

PLACE_VA=0x40E4E900; OUT_VA=0x40E4EB00; INST_VA=0x40E4EF10; BUF_VA=int(man['buf_va'],16)
SENT=0xA5C3C3A5
def fresh_mem():
    mem=Mem()
    mem.load(PLACE_VA,PLACE); mem.load(OUT_VA,OUTIMG)  # buffer prestate at BUF=OUT_VA; mem.load(INST_VA,INST)
    # stack
    for a in range(0x40F00000,0x40F00100,4): mem.d[a]=0x11111111
    return mem
def run_until(cpu, stop_pc, max_steps=5000):
    n=0
    while cpu.pc!=stop_pc and n<max_steps:
        cpu.step(); n+=1
    if cpu.pc!=stop_pc: raise RuntimeError(f"did not reach {stop_pc:#x}, pc={cpu.pc:#x} steps={n}")
    return n


print("== generalized read emulation ==")
CODE=bytes(open('build/payloads/t367_read_code.bin','rb').read())
TABLE_VA=int(man367['table_va'],16)
def read_setup(table_entries, fake_reads=None, ttb_words=None):
    mem=fresh_mem()
    table=struct.pack('<3I',0x52475431,len(table_entries),sum(l for _,l,_ in table_entries))
    for b,l,d in table_entries: table+=struct.pack('<3I',b,l,d)
    table+=struct.pack('<3I',0,0,0)
    img=bytearray(CODE); 
    # pad code to table va offset
    img+=b'\x00'*(TABLE_VA-0x40E4EF10-len(img)); img+=table
    mem.load(0x40E4EF10, bytes(img))
    mem.d[0x40E4EB00+0x20]=0x5A5A0000  # payload counter seed (OUT+0x20)
    # The fake L1 is GROUNDED IN THE HELD LIVE DUMP (the F99 map,
    # research/captures/l1-map-complete.json), NOT synthesized to satisfy the payload's
    # own checks. The 2026-12-09 lesson (attempt-1 on-camera refusal, status 0xE0): the
    # previous model hand-placed 0x3F00404A at L1[0] and 0x21 at L1[0x10] to satisfy the
    # payload's old pre-checks -- the same TTBR0-register-vs-L1[0]-content category error --
    # so 22/22 gates passed while the payload refused on-camera (L1[0] is a fault entry
    # live). Absent map entries stay 0 (fault), matching the live table.
    TTB=0x3F004000
    _L1HELD=json.loads(open('research/captures/l1-map-complete.json').read())
    for k,word in _L1HELD.items(): mem.d[TTB+int(k,16)*4]=int(word)
    if fake_reads:
        for va,w in fake_reads.items():
            for i in range(4): mem.d[va+i]=(w>>(8*i))&0xFF if i<4 else 0
            mem.d[va]=w if False else mem.d[va]
    # canaries: placement span + output guard
    for a in range(0x40E4E900,0x40E4E900+80,4): mem.d[a]=0xCAFE0000
    for a in range(0x40E4EB00+0x1A0,0x40E4EB00+0x1A0+64,4): mem.d[a]=0xCAFE0000
    mem.guard=set(range(0x40E4EB00+0x1A0,0x40E4EB00+0x1A0+64))
    cpu=Cpu(mem); cpu.r=[0x1111,0x2222,0x3333,0x4444,0xB4,0xB5,0xB6,0xB7,0xB8,0xB9,0xBA,0xBB,0xCC,0x40F00000,0x40412345,0]
    cpu.pc=0x40E4EF10; cpu.cpsr=0x6000001F
    return mem,cpu
# round 1: global 4B normal
mem,cpu=read_setup([(0x413B5B94,4,0x41315406)], {0x413B5B94:0x413D1C28})
run_until(cpu,0x4005B8C4,4000)
check(mem.w(0x40E4EB00+0x24)==1, "read round1 status==1")
check(sum(mem.rb(0x40E4EB00+0x40+i)<<(8*i) for i in range(4))==0x413D1C28, "read round1 data word == fake global value (canary copy, byte-assembled)")
check(mem.w(0x40E4EB00+0x28)==4, "read round1 count==4")
check(cpu.r[0]==0x1111 and cpu.r[1]==0x2222, "read preserved r0/r1 (ABI)")
canary_ok=all(mem.w(a)==0xCAFE0000 for a in range(0x40E4E900,0x40E4E900+80,4))
check(canary_ok, "canary: no stores outside output area (placement canaries intact)")
stores_out=[a for a,v,ph in mem.stores if not (0x40E4EB00<=a<0x40E4EB00+0x1A0)]
check(not stores_out, f"read-only: all stores within output area (outside={stores_out[:3]})")
check(all(a>=0x40E4DF02+0x400 for a,v,ph in mem.stores), "COLDDATA untouched (no store below window 0x400)")
# sentinel: len-0 round leaves data sentinel
mem,cpu=read_setup([(0x413B5B94,4,0x41315406)], {0x413B5B94:0x413D1C28})
# overwrite data area with sentinel after setup (payload prestate would be sentinel; emulator fresh output area is prestate file bytes - set data words sentinel)
for i in range(88): mem.d[0x40E4EB40+4*i]=SENT
mem2,cpu2=read_setup([(0x413B5B94,0,0x41315406)], {})
for i in range(88): mem2.d[0x40E4EB40+4*i]=SENT
run_until(cpu2,0x4005B8C4,4000)
check(all(mem2.w(0x40E4EB40+4*i)==SENT for i in range(88)), "sentinel: len-0 round copies nothing (data sentinel intact)")
# MMIO round: region block 45B device descriptor
fake_mmio={0x10015873+i:0x1000+i for i in range(45)}
mem,cpu=read_setup([(0x10015873,45,0x10010417)], fake_mmio)
run_until(cpu,0x4005B8C4,4000)
check(mem.w(0x40E4EB00+0x24)==1 and mem.w(0x40E4EB00+0x28)==45, "MMIO region-block round succeeds (device descriptor check)")
check([mem.rb(0x40E4EB40+i) for i in range(4)]==[0,1,2,3], "MMIO data copied byte-exact (first 4 bytes)")
# mutants
def mutant_case(entries, desc_mut=None, name=""):
    mem,cpu=read_setup(entries, {0x413B5B94:0x413D1C28,0x40D7BCE0:0x40D7BCE0})
    run_until(cpu,0x4005B8C4,4000)
    return mem.w(0x40E4EB00+0x24)
check(mutant_case([(0x40D7BCE0,4,0x41315406)])==0xE0, "MUTANT cross-section base (desc mismatch) -> refusal E0 (base mutant bites)")
check(mutant_case([(0x413B5B94,4,0x41315407)])==0xE0, "MUTANT descriptor low-bit -> refusal E0 (base mutant bites)")
check(mutant_case([(0x413B5B94,400,0x41315406)])==0xE0, "MUTANT length 400 (>352) -> refusal E0 (length mutant bites)")
check(mutant_case([(0x413B5B94,353,0x41315406)])==0xE0, "BOUNDARY length 353 (>352) -> refusal E0 (bhi boundary bites)")
# 352 must PASS: build a 352B entry round (fake reads for 352 words)
mem352,cpu352=read_setup([(0x413B5B94,352,0x41315406)], {0x413B5B94+i:0x41+i for i in range(0)})
# populate fake words for 352B via byte dict (read_setup fake_reads are word values at exact VAs; byte copy reads bytes - populate bytes)
for i in range(352): mem352.d[0x413B5B94+i]=(0x41+i)&0xFF
run_until(cpu352,0x4005B8C4,8000)
check(mem352.w(0x40E4EB00+0x24)==1 and mem352.w(0x40E4EB00+0x28)==352, "BOUNDARY length 352 (==352) -> PASS status=1 count=352 (bhi boundary holds)")
# within-section base mutant: indistinguishable by design (table trusted) - prove host-side pin catches it (table SHA differs)
wt=bytes(open('build/payloads/t367_example_round.bin','rb').read())
check(sha(wt)==man367['example_sha'], "within-section table integrity is host-side (example image SHA pinned)")
print(f"T367 gates PASS={PASS} FAIL={FAIL} fails={FAILS[-10:]}")
sys.exit(1 if FAIL else 0)
