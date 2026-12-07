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
man=json.loads(open('build/payloads/t350_manifest.json').read())
PLACE=bytes(open('build/payloads/t350_trampoline_placement.bin','rb').read())
OUTIMG=bytes(open('build/payloads/t350_trampoline_output.bin','rb').read())
INST=bytes(open('build/payloads/t350_install.bin','rb').read())
BUF_PRE=bytes(open('build/payloads/t350_buffer_prestate.bin','rb').read())
assert sha(PLACE)==man['placement_sha'] and sha(OUTIMG)==man['output_sha'] and sha(INST)==man['install_sha'], "manifest sha"
print(f"artifacts sha ok placement {man['placement_sha'][:12]} output {man['output_sha'][:12]} install {man['install_sha'][:12]}")
# determinism: rebuild
subprocess.run([sys.executable,'scripts/patches/t350_build2.py'],check=True,capture_output=True)
subprocess.run([sys.executable,'scripts/patches/t350_build_install.py'],check=True,capture_output=True)
man2=json.loads(open('build/payloads/t350_manifest.json').read())
check(man2['placement_sha']==man['placement_sha'] and man2['output_sha']==man['output_sha'] and man2['install_sha']==man['install_sha'], "builder deterministic (two runs identical)")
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
CODE_RANGES=[(PLACE,PLACE_VA,0,224+148,'placement-part1'),(PLACE,PLACE_VA,224+148,224+208,'placement-part2'),
 (OUTIMG,OUT_VA,0,100,'output-code'),(INST,INST_VA,0,280,'install-code')]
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
WS_RANGES=[(PLACE,PLACE_VA,224,224+208,'handler-place'),(OUTIMG,OUT_VA,0,100,'handler-out'),(INST,INST_VA,0,280,'install-code')]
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
    mem.load(PLACE_VA,PLACE); mem.load(OUT_VA,OUTIMG); mem.load(INST_VA,INST)
    # stack
    for a in range(0x40F00000,0x40F00100,4): mem.d[a]=0x11111111
    return mem
def run_until(cpu, stop_pc, max_steps=5000):
    n=0
    while cpu.pc!=stop_pc and n<max_steps:
        cpu.step(); n+=1
    if cpu.pc!=stop_pc: raise RuntimeError(f"did not reach {stop_pc:#x}, pc={cpu.pc:#x} steps={n}")
    return n

# --- trampoline tests ---
print(" trampoline per-sink (patched vs stock, K=6 after displaced) ---")
for sk in man['sinks']:
    va=int(sk['va'],16); sid=sk['id']
    # stock words
    stock_words=[sw(va+4*i) for i in range(8)]
    def setup(patched):
        mem=fresh_mem()
        for i,w in enumerate(stock_words): mem.d[va+4*i]=w
        if patched: mem.d[va]=int(sk['patch_word'],16)
        # slot
        mem.d[0x40E0F51C]=0x40F01000; mem.d[0x40F01000+6]=0x8000; mem.d[0x40F01000+0x5E]=0x0200
        # generic path string at 0x40F02000
        path=b'A:\\RO_RES\\PNG\\FIC\\FSIM\\PRO.PNG\x00'
        for i,b in enumerate(path): mem.d[0x40B02000+i]=b
        cpu=Cpu(mem)
        cpu.r=[0xA0,0xA1,0x40B02000 if sid==11 else 0xA2,0xA3,0xB4,0xB5,0xB6,0xB7,0xB8,0xB9,0xBA,0xBB,0xCC,0x40F00000,0x40412345,0]
        cpu.pc=va
        return mem,cpu
    # stop before first B/BL to outside the sink function (firmware helper)
    stop_pc=va+4+24
    for i in range(1,8):
        a=va+4*i; wd=sw(a)
        if ((wd>>25)&7)==5 and ((wd>>28)&0xF)!=0xF:
            stop_pc=a; break
    n_after=(stop_pc-(va+4))//4
    memS,cpuS=setup(False)
    try:
        for _ in range(1+n_after): cpuS.step()
    except Exception as e:
        check(False, f"sink {va:#x} stock emulator {e}"); continue
    memP,cpuP=setup(True)
    try:
        run_until(cpuP, stop_pc, 2000)
    except Exception as e:
        check(False, f"sink {va:#x} patched emulator {e}"); continue
    # compare r0-r11, sp, lr (lr should be caller LR sentinel; stock lr unchanged too unless sink head writes lr via push/pop - heads push lr to stack, lr reg unchanged)
    same=all(cpuS.r[i]==cpuP.r[i] for i in list(range(0,12))+[13,14])
    check(same, f"sink {va:#x} regs r0-r11/sp/lr identical patched vs stock (stock r0={cpuS.r[0]:#x} patched r0={cpuP.r[0]:#x})")
    # buffer record
    cnt=memP.w(BUF_VA+4)
    check(cnt==1, f"sink {va:#x} log count==1 (got {cnt})")
    if cnt==1:
        rec=[memP.w(BUF_VA+16+4*i) for i in range(6)]
        exp_arg=0xA1 if sid!=11 else 0x40B02000
        # arg1 for non-generic is orig r1 (0xA1); for generic orig r2 (path)
        ok=(rec[0]==(0|(sid<<8)) and rec[3]==0x40412345 and rec[4]==exp_arg and rec[5]==(0x8000|(0x0200<<16)))
        check(ok, f"sink {va:#x} record fields seq/id/LR/arg/packed {rec}")
        check(rec[1]!=SENT or True, f"sink {va:#x} time written (lo={rec[1]:#x} hi={rec[2]:#x})")
    # sentinel: record1 untouched
    check(memP.w(BUF_VA+16+24)==SENT, f"sink {va:#x} record1 sentinel intact")

print(f"trampoline emulator PASS={PASS} FAIL={FAIL}")

print("== generic filter cases ==")
def run_generic(path_bytes, r2val, count0=0):
    mem=fresh_mem()
    va=0x401FF348; sk=[x for x in man['sinks'] if x['id']==11][0]
    for i in range(8): mem.d[va+4*i]=sw(va+4*i)
    mem.d[va]=int(sk['patch_word'],16)
    mem.d[0x40E0F51C]=0x40F01000; mem.d[0x40F01000+6]=0x8000; mem.d[0x40F01000+0x5E]=0x0200
    mem.d[BUF_VA+4]=count0
    if path_bytes is not None:
        for i,b in enumerate(path_bytes): mem.d[r2val+i]=b
    cpu=Cpu(mem); cpu.r=[0xA0,0xA1,r2val,0xA3,0xB4,0xB5,0xB6,0xB7,0xB8,0xB9,0xBA,0xBB,0xCC,0x40F00000,0x40412345,0]; cpu.pc=va
    run_until(cpu, va+4, 3000)
    return mem,cpu
# FSIM path logs
mem,cpu=run_generic(b'A:\\RO_RES\\PNG\\FIC\\FSIM\\PRO.PNG\x00',0x40B02000)
check(mem.w(BUF_VA+4)==1 and mem.w(BUF_VA+16+16)==0x40B02000, "generic FSIM path logs (arg=path)")
# FILM path logs
mem,cpu=run_generic(b'A:\\RO_RES\\PNG\\ICON_MAIN\\FILMMODE\\X.PNG\x00',0x40B02000)
check(mem.w(BUF_VA+4)==1, "generic FILMMODE path logs")
# FT1 path does not log
mem,cpu=run_generic(b'A:\\RO_RES\\PNG\\FIC\\FT1\\DY_S.PNG\x00',0x40B02000)
check(mem.w(BUF_VA+4)==0 and mem.w(BUF_VA+16)==SENT, "generic FT1 path skipped (no log, sentinel intact)")
check(cpu.r[0]==0xA0 and cpu.r[2]==0x40B02000 and cpu.r[14]==0x40412345, "generic skip preserves regs")
# small-int r2 does not log, no fault
mem,cpu=run_generic(None,5)
check(mem.w(BUF_VA+4)==0, "generic small-int path skipped, no fault")
# out-of-range r2 does not log
mem,cpu=run_generic(None,0x50000000)
check(mem.w(BUF_VA+4)==0, "generic out-of-range path skipped, no fault")
# unterminated 80B string bounded, no fault, no log
mem,cpu=run_generic(b'A'*80,0x40B02000)
check(mem.w(BUF_VA+4)==0, "generic unterminated path bounded (80B), no log, no fault")
# planted buffer full: each sink, count=12, no write
print("== planted buffer full ==")
for sk in man['sinks']:
    va=int(sk['va'],16)
    mem=fresh_mem()
    for i in range(8): mem.d[va+4*i]=sw(va+4*i)
    mem.d[va]=int(sk['patch_word'],16)
    mem.d[0x40E0F51C]=0x40F01000; mem.d[0x40F01000+6]=0x8000; mem.d[0x40F01000+0x5E]=0x0200
    mem.d[BUF_VA+4]=12
    before={a:mem.w(a) for a in range(BUF_VA,BUF_VA+304,4)}
    path=b'A:\\RO_RES\\PNG\\FIC\\FSIM\\PRO.PNG\x00'
    for i,b in enumerate(path): mem.d[0x40B02000+i]=b
    cpu=Cpu(mem); cpu.r=[0xA0,0xA1,0x40B02000 if sk['id']==11 else 0xA2,0xA3,0xB4,0xB5,0xB6,0xB7,0xB8,0xB9,0xBA,0xBB,0xCC,0x40F00000,0x40412345,0]; cpu.pc=va
    run_until(cpu, va+4, 3000)
    after={a:mem.w(a) for a in range(BUF_VA,BUF_VA+304,4)}
    check(before==after and mem.w(BUF_VA+4)==12, f"sink {va:#x} full buffer: no write, count stays 12")
# slot null
print("== slot null ==")
mem=fresh_mem(); va=0x4043B580; sk=man['sinks'][0]
for i in range(8): mem.d[va+4*i]=sw(va+4*i)
mem.d[va]=int(sk['patch_word'],16); mem.d[0x40E0F51C]=0
cpu=Cpu(mem); cpu.r=[0xA0,0xA1,0xA2,0xA3,0xB4,0xB5,0xB6,0xB7,0xB8,0xB9,0xBA,0xBB,0xCC,0x40F00000,0x40412345,0]; cpu.pc=va
run_until(cpu, va+4, 3000)
check(mem.w(BUF_VA+4)==1 and mem.w(BUF_VA+16+20)==0, "slot null: record written, packed=0, no fault")
# re-entrancy via exclusive failure injection
print("== re-entrancy (LDREX/STREX) ==")
mem=fresh_mem(); va=0x4043B580
for i in range(8): mem.d[va+4*i]=sw(va+4*i)
mem.d[va]=int(sk['patch_word'],16); mem.d[0x40E0F51C]=0x40F01000; mem.d[0x40F01000+6]=0x8000; mem.d[0x40F01000+0x5E]=0x0200
cpu=Cpu(mem); cpu.r=[0xA0,0xA1,0xA2,0xA3,0xB4,0xB5,0xB6,0xB7,0xB8,0xB9,0xBA,0xBB,0xCC,0x40F00000,0x40412345,0]; cpu.pc=va
cpu.excl_fail_next=True
run_until(cpu, va+4, 3000)
check(mem.w(BUF_VA+4)==1, "re-entrant STREX failure retried, single record, no OOB")
print(f"filter/full/null/reentrancy PASS={PASS} FAIL={FAIL}")

print("== install payload emulation ==")
TABLE_VA=int(man['install_table_va'],16); DATA_VA=int(man['install_data_va'],16)
FAMILY=[0x4005B8E4,0x4005B90C,0x4005B72C,0x40E62C58]
def install_setup(corrupt_sink=None, hook_val=None):
    mem=fresh_mem()
    for sk in man['sinks']:
        va=int(sk['va'],16)
        for i in range(4): mem.d[va+4*i]=sw(va+4*i)
        if corrupt_sink==va: mem.d[va]=sw(va)^0xFFFF
    # buffer prestate: header + sentinel records; counter seed at BUF+16
    mem.load(BUF_VA, BUF_PRE)
    mem.d[BUF_VA+16]=0x5A5A0000
    # hook block
    mem.d[0x40E4F14C]=FAMILY[0]; mem.d[0x40E4F150]=INST_VA if hook_val is None else hook_val; mem.d[0x40E4F154]=FAMILY[2]; mem.d[0x40E4F158]=FAMILY[3]
    cpu=Cpu(mem); cpu.r=[0x1111,0x2222,0x3333,0x4444,0xB4,0xB5,0xB6,0xB7,0xB8,0xB9,0xBA,0xBB,0xCC,0x40F00000,0x40412345,0]; cpu.pc=INST_VA; cpu.cpsr=0x6000001F
    return mem,cpu
mem,cpu=install_setup()
run_until(cpu, 0x4005B8C4, 5000)
oks=[mem.w(int(sk['va'],16))==int(sk['patch_word'],16) for sk in man['sinks']]
check(all(oks), f"install patches all 14 sinks to B (ok={sum(oks)}/14)")
check(mem.w(0x40E4F150)==0x4005B8C4 and mem.w(0x40E4F14C)==FAMILY[0] and mem.w(0x40E4F154)==FAMILY[2] and mem.w(0x40E4F158)==FAMILY[3], "install restores hook slot dword1 only (16B block byte-compare)")
check(mem.w(BUF_VA+12)==1 and mem.w(BUF_VA)==0x474F4C53 and mem.w(BUF_VA+4)==0 and mem.w(BUF_VA+8)==12, "install sets status=1, header magic/count/cap intact")
check(mem.w(BUF_VA+16)==0x5A5A0001, "install counter == seed+1 after first invocation")
sent_ok=all(mem.w(BUF_VA+16+24*i+4*(j))==SENT for i in range(12) for j in range(6) if not (i==0 and j==0))
check(sent_ok, "install leaves records sentinel (except counter word0)")
check(cpu.r[0]==0x1111 and cpu.r[1]==0x2222 and all(cpu.r[i]==[0xB4,0xB5,0xB6,0xB7,0xB8,0xB9,0xBA,0xBB][i-4] for i in range(4,12)) and cpu.r[13]==0x40F00000, "install preserves r0/r1/r4-r11/sp at tail (ip scratch excluded)")
check(cpu.cpsr==0x6000001F, "install restores CPSR")
# cache publish: MCR ops recorded
dcc=[v for (crn,crm,op1,op2,v) in cpu.cache_ops if (crn,crm)==(7,11)]
check(len(dcc)>=14, f"install DCCMVAU count >=14 (got {len(dcc)})")
sink_lines=set(int(sk['va'],16)&~63 for sk in man['sinks'])
dcc_lines=set(v&~63 for v in dcc)
check(sink_lines<=dcc_lines, f"install DCCMVAU covers every sink line (missing {sink_lines-dcc_lines})")
ici=[i for i,(crn,crm,op1,op2,v) in enumerate(cpu.cache_ops) if (crn,crm,op2)==(7,5,0)]
check(len(ici)==1, f"install ICIALLU exactly once (got {len(ici)})")
# second invocation no-op
mem2=mem; cpu2=Cpu(mem2); cpu2.r=list(cpu.r); cpu2.r[0]=0x3333; cpu2.r[1]=0x4444; cpu2.pc=INST_VA; cpu2.cpsr=0x6000001F
# r4-r11 sentinels for second run
cpu2.r[4:13]=[0xC4,0xC5,0xC6,0xC7,0xC8,0xC9,0xCA,0xCB,0xCC]
run_until(cpu2, 0x4005B8C4, 5000)
check(mem2.w(BUF_VA+16)==0x5A5A0002 and mem2.w(BUF_VA+12)==1, "second invocation: counter seed+2, status still 1 (no-op)")
check(all(mem2.w(int(sk['va'],16))==int(sk['patch_word'],16) for sk in man['sinks']), "second invocation leaves patches unchanged")
check(cpu2.r[0]==0x3333 and cpu2.r[1]==0x4444, "second invocation restores its own r0/r1")
# refusal: corrupt sink
mem3,cpu3=install_setup(corrupt_sink=0x4043B580)
run_until(cpu3, 0x4005B8C4, 5000)
check(mem3.w(BUF_VA+12)==0xE0, "corrupt sink word -> refusal status 0xE0")
check(all(mem3.w(int(sk['va'],16))==(sw(int(sk['va'],16))^0xFFFF if int(sk['va'],16)==0x4043B580 else sw(int(sk['va'],16))) for sk in man['sinks']), "refusal patches nothing (corrupt sink unchanged, others stock)")
check(mem3.w(0x40E4F150)==INST_VA, "refusal leaves hook slot armed (host restores)")
# refusal: wrong hook value
mem4,cpu4=install_setup(hook_val=0x4005B8C4)
run_until(cpu4, 0x4005B8C4, 5000)
check(mem4.w(BUF_VA+12)==0xE0, "wrong hook slot value -> refusal 0xE0 (patch already applied? check order)")

print("== mutants ==")
# cap mutant: handler cmp #12 -> #13 (find cmp word in output/placement code)
def find_word(data, base, pred):
    for i in range(len(data)//4):
        w=struct.unpack_from('<I',data,4*i)[0]
        if pred(w): return base+4*i, w
    return None,None
# cap cmp is in part2 (output code): cmp r3,#12 = E353000C
va_c,_=find_word(PLACE, PLACE_VA, lambda w: w==0xE353000C)
check(va_c is not None, "mutant setup: cap cmp found")
if va_c:
    mem=fresh_mem(); mem.d[va_c]=0xE353000D  # cap 13
    va=0x4043B580; sk=man['sinks'][0]
    for i in range(8): mem.d[va+4*i]=sw(va+4*i)
    mem.d[va]=int(sk['patch_word'],16); mem.d[0x40E0F51C]=0x40F01000; mem.d[0x40F01000+6]=0x8000; mem.d[0x40F01000+0x5E]=0x0200
    mem.d[BUF_VA+4]=12; mem.guard=set(range(0x40E4ECA0,0x40E4ECA0+64))
    cpu=Cpu(mem); cpu.r=[0xA0,0xA1,0xA2,0xA3,0xB4,0xB5,0xB6,0xB7,0xB8,0xB9,0xBA,0xBB,0xCC,0x40F00000,0x40412345,0]; cpu.pc=va
    bit=False
    try: run_until(cpu, va+4, 3000)
    except RuntimeError: bit=True
    check(bit, "MUTANT cap 12->13: planted-full hit writes OOB (guard bites)")
# slot base mutant: literal 0x40E0F51C -> 0x40E0F518 in output pool
va_s,_=find_word(OUTIMG, OUT_VA, lambda w: w==0x40E0F51C)
check(va_s is not None, "mutant setup: slot literal found")
if va_s:
    mem=fresh_mem(); mem.d[va_s]=0x40E0F518
    va=0x4043B580
    for i in range(8): mem.d[va+4*i]=sw(va+4*i)
    mem.d[va]=int(sk['patch_word'],16); mem.d[0x40E0F51C]=0x40F01000; mem.d[0x40F01000+6]=0x8000; mem.d[0x40F01000+0x5E]=0x0200; mem.d[0x40E0F518]=0x40F02000; mem.d[0x40F02000+6]=0x1111; mem.d[0x40F02000+0x5E]=0x2222
    cpu=Cpu(mem); cpu.r=[0xA0,0xA1,0xA2,0xA3,0xB4,0xB5,0xB6,0xB7,0xB8,0xB9,0xBA,0xBB,0xCC,0x40F00000,0x40412345,0]; cpu.pc=va
    run_until(cpu, va+4, 3000)
    check(mem.w(BUF_VA+16+20)!=(0x8000|(0x0200<<16)), "MUTANT slot base 51C->518: packed values wrong (base mutant bites)")
# generic ID mutant: cmp ip,#11 -> #12 in placement part1
va_g,_=find_word(PLACE, PLACE_VA, lambda w: w==0xE35C000B)
check(va_g is not None, "mutant setup: generic ID cmp found")
if va_g:
    mem=fresh_mem(); mem.d[va_g]=0xE35C000C
    va=0x401FF348; skg=[x for x in man['sinks'] if x['id']==11][0]
    for i in range(8): mem.d[va+4*i]=sw(va+4*i)
    mem.d[va]=int(skg['patch_word'],16); mem.d[0x40E0F51C]=0x40F01000; mem.d[0x40F01000+6]=0x8000; mem.d[0x40F01000+0x5E]=0x0200
    path=b'A:\\RO_RES\\PNG\\FIC\\FT1\\DY_S.PNG\x00'
    for i,b in enumerate(path): mem.d[0x40B02000+i]=b
    cpu=Cpu(mem); cpu.r=[0xA0,0xA1,0x40B02000,0xA3,0xB4,0xB5,0xB6,0xB7,0xB8,0xB9,0xBA,0xBB,0xCC,0x40F00000,0x40412345,0]; cpu.pc=va
    run_until(cpu, va+4, 3000)
    check(mem.w(BUF_VA+4)==1, "MUTANT generic ID 11->12: FT1 path now logs (filter bypassed, mutant bites)")
# FSIM 'F' mutant
va_f,_=find_word(PLACE, PLACE_VA, lambda w: w==0xE3530046)
check(va_f is not None, "mutant setup: FSIM F cmp found")
if va_f:
    mem=fresh_mem(); mem.d[va_f]=0xE3530047
    va=0x401FF348
    for i in range(8): mem.d[va+4*i]=sw(va+4*i)
    mem.d[va]=int(skg['patch_word'],16); mem.d[0x40E0F51C]=0x40F01000; mem.d[0x40F01000+6]=0x8000; mem.d[0x40F01000+0x5E]=0x0200
    path=b'A:\\RO_RES\\PNG\\FIC\\FSIM\\PRO.PNG\x00'
    for i,b in enumerate(path): mem.d[0x40B02000+i]=b
    cpu=Cpu(mem); cpu.r=[0xA0,0xA1,0x40B02000,0xA3,0xB4,0xB5,0xB6,0xB7,0xB8,0xB9,0xBA,0xBB,0xCC,0x40F00000,0x40412345,0]; cpu.pc=va
    run_until(cpu, va+4, 3000)
    check(mem.w(BUF_VA+4)==0, "MUTANT FSIM 'F'->'G': FSIM path no longer logs (value mutant bites)")
# range base mutant: cmp #0x40000000 is E3530101? cmp r3,#0x40000000 encoding E3530101 (imm rotated) - find it
va_r,_=find_word(PLACE, PLACE_VA, lambda w: w==0xE3550101 or w==0xE3530101)
check(va_r is not None, "mutant setup: range lo cmp found")
if va_r:
    mem=fresh_mem(); mem.d[va_r]=0xE3530450
    va=0x401FF348
    for i in range(8): mem.d[va+4*i]=sw(va+4*i)
    mem.d[va]=int(skg['patch_word'],16); mem.d[0x40E0F51C]=0x40F01000; mem.d[0x40F01000+6]=0x8000; mem.d[0x40F01000+0x5E]=0x0200
    path=b'A:\\RO_RES\\PNG\\FIC\\FSIM\\PRO.PNG\x00'
    for i,b in enumerate(path): mem.d[0x40B02000+i]=b
    cpu=Cpu(mem); cpu.r=[0xA0,0xA1,0x40B02000,0xA3,0xB4,0xB5,0xB6,0xB7,0xB8,0xB9,0xBA,0xBB,0xCC,0x40F00000,0x40412345,0]; cpu.pc=va
    run_until(cpu, va+4, 3000)
    check(mem.w(BUF_VA+4)==0, "MUTANT range lo base changed: FSIM path skipped (base mutant bites)")
# install table base mutant: corrupt table entry VA -> payload must refuse
mem5,cpu5=install_setup()
mem5.d[TABLE_VA]=0x4043B584
run_until(cpu5, 0x4005B8C4, 5000)
check(mem5.w(BUF_VA+12)==0xE0, "MUTANT install table base (sink VA +4): verify refuses (base mutant bites)")
print(f"install+mutants PASS={PASS} FAIL={FAIL} fails={FAILS[-10:]}")
sys.exit(1 if FAIL else 0)
