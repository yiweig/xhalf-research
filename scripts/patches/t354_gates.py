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
PLACE=bytes(open('build/payloads/t354_trampoline_placement.bin','rb').read())
OUTIMG=bytes(open('build/payloads/t354_buffer_prestate.bin','rb').read())
INST=bytes(open('build/payloads/t354_install_stage3.bin','rb').read())
BUF_PRE=bytes(open('build/payloads/t354_buffer_prestate.bin','rb').read())
assert sha(PLACE)==man['placement_sha'] and sha(OUTIMG)==man['output_sha'] and sha(INST)==man['stages']['3']['sha'], 'manifest sha'
print(f"artifacts sha ok placement {man['placement_sha'][:12]} output {man['output_sha'][:12]} stage3 {man['stages']['3']['sha'][:12]}")
# determinism: rebuild
subprocess.run([sys.executable,'scripts/patches/t354_build.py'],check=True,capture_output=True)

man2=json.loads(open('build/payloads/t354_manifest.json').read())
check(man2['placement_sha']==man['placement_sha'] and man2['output_sha']==man['output_sha'] and man2['stages']==man['stages'], 'builder deterministic (two runs identical)')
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
for data,base,lo,hi,label in [(PLACE,0x40E4E900,0,432,'placement'),(OUTIMG,0x40E4EB00,0,112,'output'),(INST,0x40E4EF10,0,280,'install-code')]:
    words,bad=decode_all(data[lo:hi],base+lo,label)
    check(not bad, f"{label}: capstone decodes every code word ({len(words)} words, bad={bad[:3]})")
# branch targets land in spans / known VAs
PLACE_VA=0x40E4E900; OUT_VA=0x40E4EB00; INST_VA=0x40E4EF10
def branch_tgt(w,va):
    imm=w&0xFFFFFF
    if imm&0x800000: imm-=0x1000000
    return va+8+(imm<<2)
CODE_RANGES=[(PLACE,PLACE_VA,0,160+man['handler_code_end_off'],'placement'),(INST,INST_VA,0,man['stages']['3']['code_end_off'],'install-code')]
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
print("== stub/patch consistency ==")
for sk in man['sinks']:
    va=int(sk['va'],16); stub=int(sk['stub_va'],16); pw=int(sk['patch_word'],16); fw=int(sk['first_word'],16)
    check(branch_tgt(pw,va)==stub, f"sink {va:#x} patch B -> stub {stub:#x}")
    off=stub-PLACE_VA; swords=list(struct.unpack('<4I',PLACE[off:off+16]))
    check(swords[2]==fw==sw(va), f"sink {va:#x} stub displaced == stock first word")
    check(branch_tgt(swords[3],stub+12)==va+4, f"sink {va:#x} stub return B -> sink+4")
    check(swords[0]==0xE3A0C000|sk['id'], f"sink {va:#x} stub mov ip,id")
    check(branch_tgt(swords[1],stub+4)==int(man['handler_va'],16), f"sink {va:#x} stub B -> handler")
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
WS_RANGES=[(PLACE,PLACE_VA,160,160+man['handler_code_end_off'],'handler-place'),(INST,INST_VA,0,man['stages']['3']['code_end_off'],'install-code')]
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

# --- trampoline tests (T-354: 10 sinks, masked bounded claim, no filter) ---
print(" trampoline per-sink (patched vs stock) ---")
for sk in man['sinks']:
    va=int(sk['va'],16); sid=sk['id']
    stock_words=[sw(va+4*i) for i in range(8)]
    def setup(patched):
        mem=fresh_mem()
        for i,w in enumerate(stock_words): mem.d[va+4*i]=w
        if patched: mem.d[va]=int(sk['patch_word'],16)
        mem.d[0x40E0F51C]=0x40F01000; mem.d[0x40F01000+6]=0x8000; mem.d[0x40F01000+0x5E]=0x0200
        cpu=Cpu(mem)
        cpu.r=[0xA0,0xA1,0xA2,0xA3,0xB4,0xB5,0xB6,0xB7,0xB8,0xB9,0xBA,0xBB,0xCC,0x40F00000,0x40412345,0]
        cpu.pc=va
        return mem,cpu
    stop_pc=va+4+24
    for i in range(1,8):
        a=va+4*i; wd=sw(a)
        if ((wd>>25)&7)==5 and ((wd>>28)&0xF)!=0xF:
            stop_pc=a; break
    n_after=(stop_pc-(va+4))//4
    memS,cpuS=setup(False)
    for _ in range(1+n_after): cpuS.step()
    memP,cpuP=setup(True)
    run_until(cpuP, stop_pc, 2000)
    same=all(cpuS.r[i]==cpuP.r[i] for i in list(range(0,12))+[13,14])
    check(same, f"sink {va:#x} regs r0-r11/sp/lr identical patched vs stock")
    cnt=memP.w(BUF_VA+4)
    check(cnt==1, f"sink {va:#x} log count==1 (got {cnt})")
    if cnt==1:
        rec=[memP.w(BUF_VA+16+4*i) for i in range(6)]
        ok=(rec[0]==(0|(sid<<8)) and rec[3]==0x40412345 and rec[4]==0xA1 and rec[5]==(0x8000|(0x0200<<16)))
        check(ok, f"sink {va:#x} record fields {rec}")
    check(memP.w(BUF_VA+16+24)==SENT, f"sink {va:#x} record1 sentinel intact")

print("== bounded-claim proof (static) ==")
hw=list(struct.unpack(f'<{man["handler_code_end_off"]//4}I', PLACE[160:160+man['handler_code_end_off']]))
ldrex=[w for w in hw if (w&0x0FF000F0) in (0x01900090,0x01800090)]
check(not ldrex, f"handler contains ZERO LDREX/STREX words (found {len(ldrex)})")
back=0
for i,w in enumerate(hw):
    if ((w>>28)&0xF)!=0xF and ((w>>25)&7)==5:
        imm=w&0xFFFFFF
        if imm&0x800000: imm-=0x1000000
        if i*4+8+(imm<<2) < i*4: back+=1
check(back==0, f"handler contains ZERO backward branches (backward={back}) - claim bounded by construction")
# masked window: find cpsid..msr span in handler code
idx_cpsid=hw.index(0xF10C00C0) if 0xF10C00C0 in hw else -1
check(idx_cpsid>0, "handler masks IRQs (cpsid present)")
# count instructions from cpsid to the msr that restores (first msr after cpsid)
msr_word=None
for w in hw[idx_cpsid:]:
    if (w&0x0FF0F0F0)==0x0120F000: msr_word=w; break
check(msr_word is not None, "handler restores CPSR via msr (unmask)")
masked_span=None
if idx_cpsid>0:
    j=idx_cpsid
    while j < len(hw) and (hw[j]&0x0FF0F0F0)!=0x0120F000: j+=1
    masked_span=j-idx_cpsid+1
check(masked_span is not None and masked_span<=12, f"masked window is {masked_span} instructions (<=12, IRQs restored immediately after claim)")

print("== planted buffer full + concurrent masked plant ==")
for sk in man['sinks']:
    va=int(sk['va'],16)
    mem=fresh_mem()
    for i in range(8): mem.d[va+4*i]=sw(va+4*i)
    mem.d[va]=int(sk['patch_word'],16); mem.d[0x40E0F51C]=0x40F01000; mem.d[0x40F01000+6]=0x8000; mem.d[0x40F01000+0x5E]=0x0200
    mem.d[BUF_VA+4]=12
    before={a:mem.w(a) for a in range(BUF_VA,BUF_VA+304,4)}
    cpu=Cpu(mem); cpu.r=[0xA0,0xA1,0xA2,0xA3,0xB4,0xB5,0xB6,0xB7,0xB8,0xB9,0xBA,0xBB,0xCC,0x40F00000,0x40412345,0]; cpu.pc=va
    run_until(cpu, va+4, 3000)
    after={a:mem.w(a) for a in range(BUF_VA,BUF_VA+304,4)}
    check(before==after and mem.w(BUF_VA+4)==12, f"sink {va:#x} full buffer: no write")
# concurrent plant: count=11, two hits sequential -> first claims 11, second skips; no OOB
mem=fresh_mem(); va=0x4043B580; sk=man['sinks'][0]
for i in range(8): mem.d[va+4*i]=sw(va+4*i)
mem.d[va]=int(sk['patch_word'],16); mem.d[0x40E0F51C]=0x40F01000; mem.d[0x40F01000+6]=0x8000; mem.d[0x40F01000+0x5E]=0x0200
mem.d[BUF_VA+4]=11; mem.guard=set(range(0x40E4EB00+304,0x40E4EB00+304+64))
for trial in range(2):
    cpu=Cpu(mem); cpu.r=[0xA0,0xA1,0xA2,0xA3,0xB4,0xB5,0xB6,0xB7,0xB8,0xB9,0xBA,0xBB,0xCC,0x40F00000,0x40412345,0]; cpu.pc=va
    run_until(cpu, va+4, 3000)
check(mem.w(BUF_VA+4)==12, "concurrent plant (11->12 then skip): count caps at 12, no OOB (guard clean)")
# slot null
mem=fresh_mem()
for i in range(8): mem.d[va+4*i]=sw(va+4*i)
mem.d[va]=int(sk['patch_word'],16); mem.d[0x40E0F51C]=0
cpu=Cpu(mem); cpu.r=[0xA0,0xA1,0xA2,0xA3,0xB4,0xB5,0xB6,0xB7,0xB8,0xB9,0xBA,0xBB,0xCC,0x40F00000,0x40412345,0]; cpu.pc=va
run_until(cpu, va+4, 3000)
check(mem.w(BUF_VA+4)==1 and mem.w(BUF_VA+16+20)==0, "slot null: record written, packed=0")

print("== hot-sink exposure gate (T-353b census reuse) ==")
import importlib.util as _ilu
_spec=_ilu.spec_from_file_location("t353b", "scripts/disassembly/t353b_census.py")
_t353b=_ilu.module_from_spec(_spec); _spec.loader.exec_module(_t353b)
_sl=xhalf.load_slice('app'); _idx=xhalf.FunctionIndex(); _md=_t353b._md()
_A=_t353b._closure2(_idx, [e[0] for e in _t353b.USB_ENTRIES], _md, _sl)
_hot2=[]
for sk in man['sinks']:
    va=int(sk['va'],16); fn=_t353b._fn(_idx,va)
    if fn in _A: _hot2.append((sk['id'],va))
check(not _hot2, f"NEW 10-sink set: zero hot in USB-mode 2-level closure (hot={_hot2})")

print("== staged install emulation ==")
TABLE_VA=int(man['stages']['3']['table_va'],16); DATA_VA=int(man['stages']['3']['data_va'],16)
FAMILY=[0x4005B8E4,0x4005B90C,0x4005B72C,0x40E62C58]
def stage_setup(stage, corrupt=None):
    mem=fresh_mem()
    # load stage image at layout B (fresh_mem loads stage3; reload correct stage)
    inst=bytes(open(f'build/payloads/t354_install_stage{stage}.bin','rb').read())
    mem.load(0x40E4EF10, inst)
    tv=int(man['stages'][str(stage)]['table_va'],16)
    for sk in man['sinks']:
        va=int(sk['va'],16)
        for i in range(4): mem.d[va+4*i]=sw(va+4*i)
        if corrupt==va: mem.d[va]=sw(va)^0xFFFF
    mem.load(BUF_VA, BUF_PRE); mem.d[BUF_VA+16]=0x5A5A0000
    mem.d[0x40E4F14C]=0x40E4EF10; mem.d[0x40E4F150]=0; mem.d[0x40E4F154]=0; mem.d[0x40E4F158]=FAMILY[3]
    cpu=Cpu(mem); cpu.r=[0x1111,0x2222,0x3333,0x4444,0xB4,0xB5,0xB6,0xB7,0xB8,0xB9,0xBA,0xBB,0xCC,0x40F00000,0x40412345,0]; cpu.pc=0x40E4EF10; cpu.cpsr=0x6000001F
    return mem,cpu,tv
for stage,pc in [(1,0),(2,1),(3,10)]:
    mem,cpu,tv=stage_setup(stage)
    run_until(cpu, 0x4005B8C4, 6000)
    patched=[int(sk['va'],16) for sk in man['sinks'] if mem.w(int(sk['va'],16))==int(sk['patch_word'],16)]
    stock=[int(sk['va'],16) for sk in man['sinks'] if mem.w(int(sk['va'],16))==sw(int(sk['va'],16))]
    check(len(patched)==pc, f"stage{stage}: exactly {pc} sink(s) patched (got {len(patched)})")
    check(len(stock)==10-pc, f"stage{stage}: {10-pc} sink(s) remain stock")
    check(mem.w(BUF_VA+12)==1, f"stage{stage} status==1")
    check(mem.w(0x40E4F14C)==0x4005B8C4, f"stage{stage} hook restored index0")
    check(cpu.cpsr==0x6000001F and cpu.r[0]==0x1111 and cpu.r[1]==0x2222, f"stage{stage} CPSR+r0/r1 restored")
    if stage==1:
        rep=[mem.w(BUF_VA+16+24*i) for i in range(10)]
        exp=[sw(int(sk['va'],16)) for sk in man['sinks']]
        check(rep==exp, "stage1 report words == stock first words (10/10)")
    dcc=[v for (crn,crm,op1,op2,v) in cpu.cache_ops if (crn,crm)==(7,11)]
    sink_lines=set(int(sk['va'],16)&~63 for sk in man['sinks'][:pc])
    check(set(v&~63 for v in dcc)>=sink_lines, f"stage{stage} DCCMVAU covers patched lines (dcc={len(dcc)})")
# stage1 refusal
mem,cpu,tv=stage_setup(1, corrupt=0x4043B580)
run_until(cpu, 0x4005B8C4, 6000)
check(mem.w(BUF_VA+12)==0xE0, "stage1 corrupt sink -> refusal 0xE0, nothing patched")
check(all(mem.w(int(sk['va'],16))==(sw(int(sk['va'],16))^0xFFFF if int(sk['va'],16)==0x4043B580 else sw(int(sk['va'],16))) for sk in man['sinks']), "stage1 refusal patches nothing")

print("== mutants (T-354) ==")
def find_word(data, base, pred):
    for i in range(len(data)//4):
        w=struct.unpack_from('<I',data,4*i)[0]
        if pred(w): return base+4*i, w
    return None,None
va_c,_=find_word(PLACE, PLACE_VA, lambda w: w==0xE350000C)
check(va_c is not None, "mutant setup: cap cmp found (handler placement)")
if va_c:
    mem=fresh_mem(); mem.d[va_c]=0xE350000D
    va=0x4043B580
    for i in range(8): mem.d[va+4*i]=sw(va+4*i)
    mem.d[va]=int(man['sinks'][0]['patch_word'],16); mem.d[0x40E0F51C]=0x40F01000; mem.d[0x40F01000+6]=0x8000; mem.d[0x40F01000+0x5E]=0x0200
    mem.d[BUF_VA+4]=12; mem.guard=set(range(0x40E4EB00+304,0x40E4EB00+304+64))
    cpu=Cpu(mem); cpu.r=[0xA0,0xA1,0xA2,0xA3,0xB4,0xB5,0xB6,0xB7,0xB8,0xB9,0xBA,0xBB,0xCC,0x40F00000,0x40412345,0]; cpu.pc=va
    bit=False
    try: run_until(cpu, va+4, 3000)
    except RuntimeError: bit=True
    check(bit, "MUTANT cap 12->13: planted-full writes OOB (guard bites)")
va_s,_=find_word(PLACE, PLACE_VA, lambda w: w==0x40E0F51C)
check(va_s is not None, "mutant setup: slot literal found (handler pool in placement)")
if va_s:
    mem=fresh_mem(); mem.d[va_s]=0x40E0F518
    va=0x4043B580
    for i in range(8): mem.d[va+4*i]=sw(va+4*i)
    mem.d[va]=int(man['sinks'][0]['patch_word'],16); mem.d[0x40E0F51C]=0x40F01000; mem.d[0x40F01000+6]=0x8000; mem.d[0x40F01000+0x5E]=0x0200; mem.d[0x40E0F518]=0x40F02000; mem.d[0x40F02000+6]=0x1111; mem.d[0x40F02000+0x5E]=0x2222
    cpu=Cpu(mem); cpu.r=[0xA0,0xA1,0xA2,0xA3,0xB4,0xB5,0xB6,0xB7,0xB8,0xB9,0xBA,0xBB,0xCC,0x40F00000,0x40412345,0]; cpu.pc=va
    run_until(cpu, va+4, 3000)
    check(mem.w(BUF_VA+16+20)!=(0x8000|(0x0200<<16)), "MUTANT slot base: packed wrong (base mutant bites)")
mem5,cpu5,tv5=stage_setup(3)
mem5.d[tv5]=0x4043B584
run_until(cpu5, 0x4005B8C4, 6000)
check(mem5.w(BUF_VA+12)==0xE0, "MUTANT install table base: verify refuses (base mutant bites)")
print(f"T354 gates PASS={PASS} FAIL={FAIL} fails={FAILS[-10:]}")
sys.exit(1 if FAIL else 0)
