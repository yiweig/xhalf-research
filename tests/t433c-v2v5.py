#!/usr/bin/env python3
"""T-433c V2+V5 emulation with independent interpreter (raw-word branch/literal).
Covers P1 R40/R60, P2, tamper probe, refusals, mutants, boundaries.
"""
import os, struct, sys
import capstone
REPO=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CODE_VA=0x40E4EF10

fails=0; oks=0
def chk(name, cond, note=""):
    global fails, oks
    print(f"{'PASS' if cond else 'FAIL'} {name} {note}")
    if cond: oks+=1
    else: fails+=1

def parse_ops(s):
    out=[]; depth=0; cur=""
    for ch in s:
        if ch=="[": depth+=1
        elif ch=="]": depth-=1
        if ch=="," and depth==0:
            out.append(cur.strip()); cur=""
        else: cur+=ch
    if cur.strip(): out.append(cur.strip())
    return out
def regnum(tok):
    t=tok.strip().lower()
    if t.startswith("r"): return int(t[1:])
    return {"ip":12,"sp":13,"lr":14,"pc":15}[t]

class Emu:
    def __init__(self, code, ram):
        self.code=code; self.ram=ram
        self.R=[0]*13; self.lr=0; self.sp=0; self.pc=CODE_VA
        self.N=self.Z=self.C=self.V=0; self.halted=False
        self.stores=[]; self.mcr_trace=[]; self.steps=0
        self.md=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_ARM)
        self.idx={i.address:i for i in self.md.disasm(code,CODE_VA)}
        for k,b in enumerate(code):
            ram[CODE_VA+k]=b
        self.maxsteps=300000
    def rd8(self,a): return self.ram.get(a,0)
    def rd32(self,a): return self.rd8(a)|self.rd8(a+1)<<8|self.rd8(a+2)<<16|self.rd8(a+3)<<24
    def wr8(self,a,v):
        self.ram[a]=v&0xFF; self.stores.append((a,1,v&0xFF))
    def wr32(self,a,v):
        for k in range(4): self.wr8(a+k,(v>>(8*k))&0xFF)
    def reg(self,n):
        if n==15: return self.pc
        if n==13: return self.sp
        if n==14: return self.lr
        return self.R[n]
    def setreg(self,n,v):
        v&=0xFFFFFFFF
        if n==15:
            self.pc=v; self.halted=True
        elif n==13: self.sp=v
        elif n==14: self.lr=v
        else: self.R[n]=v
    def setflags_sub(self,a,b,res):
        self.Z=1 if res==0 else 0; self.N=(res>>31)&1; self.C=1 if (a&0xFFFFFFFF)>=(b&0xFFFFFFFF) else 0
    def setflags_add(self,a,b,res):
        # correct carry for add; payload's flag use is Z/C for subs/cmp only, but implement correctly
        self.Z=1 if res==0 else 0; self.N=(res>>31)&1; self.C=1 if (a+b)>0xFFFFFFFF else 0
    def cond_ok(self,cc):
        return {"eq":self.Z==1,"ne":self.Z==0,"hs":self.C==1,"lo":self.C==0,"hi":self.C==1 and self.Z==0,"ls":self.C==0 or self.Z==1,"al":True}.get(cc, True)
    def manual_branch_target(self, addr):
        # raw word at addr
        idx=(addr-CODE_VA)//4
        w=struct.unpack_from("<I",self.code,idx*4)[0]
        assert ((w>>25)&0x7)==0x5, f"not branch {w:#x}"
        imm24=w&0xFFFFFF
        if imm24&0x800000: imm24-=0x1000000
        return (addr+8+(imm24<<2))&0xFFFFFFFF
    def manual_literal(self, addr):
        idx=(addr-CODE_VA)//4
        w=struct.unpack_from("<I",self.code,idx*4)[0]
        # ldr literal: bits 27:25==010? Actually LDR imm: 010 P U B W L; offset imm12 bits 11:0
        # For [pc,#off]: find off via capstone op_str, but verify raw offset bits
        # raw offset = w & 0xFFF ; U = bit23
        u=(w>>23)&1; off12=w&0xFFF
        ins=self.idx[addr]
        # capstone off
        off=int(ins.op_str.split("[pc")[1].split("]")[0].split(",")[1].strip().lstrip("#"),0)
        # manual pool VA = pc+8 +/- off12
        pool=(addr+8+off12) if u==1 else (addr+8-off12)
        cap_pool=addr+8+off
        if pool!=cap_pool:
            raise RuntimeError(f"literal mismatch addr {addr:#x} manual {pool:#x} cap {cap_pool:#x} word {w:#x}")
        return self.rd32(pool)
    def run(self):
        while not self.halted and self.steps<self.maxsteps:
            self.steps+=1
            ins=self.idx.get(self.pc)
            if ins is None:
                raise RuntimeError(f"no ins at {self.pc:#x}")
            mn, op = ins.mnemonic, ins.op_str
            nxt=self.pc+4
            parts=parse_ops(op)
            def R(tok):
                t=tok.strip()
                if t.startswith("#"): return int(t[1:],0)
                if t.lower().startswith("r") or t.lower() in ("ip","sp","lr","pc"):
                    return self.reg(regnum(t))
                return int(t,0)
            if mn in ("b","beq","bne","bhs","blo","bhi","bls"):
                cc=mn[1:]
                if self.cond_ok(cc):
                    nxt=self.manual_branch_target(self.pc)
            elif mn=="ldr":
                mem=parts[1].strip()
                if mem.startswith("[pc"):
                    v=self.manual_literal(self.pc)
                elif mem.startswith("["):
                    segs=[s.strip() for s in mem[1:].split("]")[0].split(",")]
                    base=self.reg(regnum(segs[0]))
                    off=R(segs[1]) if len(segs)>1 else 0
                    v=self.rd32(base+off)
                else:
                    v=self.rd32(R(mem))
                self.setreg(regnum(parts[0].strip()), v)
            elif mn=="str":
                src=R(parts[0].strip())
                mem=parts[1].strip()
                segs=[s.strip() for s in mem[1:].split("]")[0].split(",")]
                base=self.reg(regnum(segs[0]))
                off=R(segs[1]) if len(segs)>1 else 0
                self.wr32(base+off, src)
            elif mn in ("ldrb","strb"):
                mem=parts[1].strip()
                segs=[s.strip() for s in mem[1:].split("]")[0].split(",")]
                base=self.reg(regnum(segs[0]))
                off=R(segs[1]) if len(segs)>1 else 0
                post=len(parts)>2
                incr=R(parts[2].strip()) if post else 0
                if mn=="ldrb":
                    v=self.rd8(base+off)
                    if post: self.setreg(regnum(segs[0]), base+off+incr)
                    self.setreg(regnum(parts[0].strip()), v)
                else:
                    self.wr8(base+off, R(parts[0].strip()))
                    if post: self.setreg(regnum(segs[0]), base+off+incr)
            elif mn in ("add","adds"):
                if len(parts)==3:
                    a=R(parts[1].strip()); b=R(parts[2].strip()); res=(a+b)&0xFFFFFFFF
                    self.setflags_add(a,b,res); self.setreg(regnum(parts[0].strip()), res)
                else:
                    a=R(parts[0].strip()); b=R(parts[1].strip()); res=(a+b)&0xFFFFFFFF
                    self.setflags_add(a,b,res); self.setreg(regnum(parts[0].strip()), res)
            elif mn=="subs":
                a=R(parts[1].strip()); b=R(parts[2].strip()); res=(a-b)&0xFFFFFFFF
                self.setflags_sub(a,b,res); self.setreg(regnum(parts[0].strip()), res)
            elif mn=="cmp":
                a=R(parts[0].strip()); b=R(parts[1].strip()); self.setflags_sub(a,b,(a-b)&0xFFFFFFFF)
            elif mn in ("mov","movw","movt"):
                self.setreg(regnum(parts[0].strip()), R(parts[1].strip()))
            elif mn=="and":
                self.setreg(regnum(parts[0].strip()), R(parts[1].strip())&R(parts[2].strip()))
            elif mn=="bic":
                self.setreg(regnum(parts[0].strip()), R(parts[1].strip()) & ~R(parts[2].strip()) & 0xFFFFFFFF)
            elif mn=="orr":
                self.setreg(regnum(parts[0].strip()), R(parts[1].strip())|R(parts[2].strip()))
            elif mn=="lsl":
                self.setreg(regnum(parts[0].strip()), (R(parts[1].strip())<<R(parts[2].strip()))&0xFFFFFFFF)
            elif mn=="lsr":
                self.setreg(regnum(parts[0].strip()), R(parts[1].strip())>>R(parts[2].strip()))
            elif mn=="mrs":
                self.setreg(regnum(parts[0].strip()), 0)
            elif mn=="msr":
                pass
            elif mn=="mcr":
                # record Rt value for PoC/maintenance trace
                # op_str like 'p15, #0, r3, c7, c11, #1'
                try:
                    segs=[s.strip() for s in op.split(",")]
                    rt_tok=segs[2]
                    rv=self.reg(regnum(rt_tok))
                    self.mcr_trace.append((self.pc, op, rt_tok, rv))
                except: pass
                pass
            elif mn=="bx":
                self.pc=self.reg(regnum(parts[0].strip())); continue
            else:
                raise RuntimeError(f"unmodeled {mn} {op} at {self.pc:#x}")
            # Fix validator-side halt clobber: ldr pc set pc+halted via setreg; do not overwrite with nxt
            if self.halted:
                break
            self.pc=nxt
        return self

def load(p): return open(os.path.join(REPO,p),"rb").read()
p1=load("build/payloads/t433_swap_p1.bin"); p2=load("build/payloads/t433_swap_p2.bin")
import json as J
L1MAP=J.loads(open(os.path.join(REPO,"research/captures/l1-map-complete.json")).read())
def base_ram(pa, pem, counter=0x5A5A0000, slot_stock=None, span_init=None, req_override=None):
    ram={}
    req=bytearray(32)
    struct.pack_into("<I",req,0,0x53573433); struct.pack_into("<I",req,4,pa)
    idx=(pa>>20)&0xFFF
    struct.pack_into("<I",req,8,(idx<<20)|0x1D406); struct.pack_into("<I",req,12,451)
    if req_override:
        for k,v in req_override.items(): struct.pack_into("<I",req,k,v)
    for k,b in enumerate(req): ram[0x40E4EAC8+k]=b
    for k,b in enumerate(pem[:336]): ram[0x40E4E900+k]=b
    for k,b in enumerate(pem[336:]): ram[0x40E4EB40+k]=b
    for hx,w in L1MAP.items():
        base=0x3F004000+4*int(hx,16)
        for k in range(4): ram[base+k]=(w>>(8*k))&0xFF
    if slot_stock is not None:
        slot=0x3F004000+4*idx
        for k in range(4): ram[slot+k]=(slot_stock>>(8*k))&0xFF
    init = span_init if span_init is not None else b"\xAA"*451
    for k,b in enumerate(init): ram[pa+k]=b
    for k,b in enumerate(counter.to_bytes(4,"little")): ram[0x40E4EB20+k]=b
    # sentinel status
    for k,b in enumerate((0xA5C3C3A5).to_bytes(4,"little")): ram[0x40E4EB24+k]=b
    return ram
def rd32(ram,a): return ram.get(a,0)|ram.get(a+1,0)<<8|ram.get(a+2,0)<<16|ram.get(a+3,0)<<24
def wr32(ram,a,v):
    for k in range(4): ram[a+k]=(v>>(8*k))&0xFF

PEM=bytes((i*7+11)&0xFF for i in range(451))
# P1 R40
for PA, tag in [(0x7CE00000,"R40"),(0x7F60033E,"R60")]:
    idx=(PA>>20)&0xFFF; slot=0x3F004000+4*idx; stock=(idx<<20)|0x1D406
    ram=base_ram(PA,PEM)
    m=Emu(p1,dict(ram)).run()
    st=rd32(m.ram,0x40E4EB24); sl=rd32(m.ram,slot); sp=bytes(m.rd8(PA+k) for k in range(451)); rec=rd32(m.ram,0x40E4EB34)
    xmm=[rv for pc,op,rt,rv in m.mcr_trace if "c14" in op]
    if tag=="R40":
        exp=[PA+64*k for k in range(8)]
        chk("P1 R40 status 1", st==1, f"{st:#x}")
        chk("P1 R40 remap live", sl==((PA>>20)<<20)|0x15406, f"{sl:#x}")
        chk("P1 R40 span==PEM", sp==PEM)
        chk("P1 R40 recorded==stock", rec==stock, f"{rec:#x} vs {stock:#x}")
        chk("P1 R40 DCCIMVAC 8 lines", xmm==exp, f"{[hex(x) for x in xmm]}")
        chk("P1 R40 halted tail", m.halted and m.pc==0x4005B8C4, f"{m.pc:#x}")
    else:
        exp=[(PA&~0xFFF)+0x300+64*k for k in range(9)]
        chk("P1 R60 status 1", st==1, f"{st:#x}")
        chk("P1 R60 remap live", sl==((PA>>20)<<20)|0x15406)
        chk("P1 R60 span==PEM", sp==PEM)
        chk("P1 R60 DCCIMVAC 9 lines", xmm==exp, f"{[hex(x) for x in xmm]}")
# double-entry
ram=base_ram(0x7CE00000,PEM,counter=0x5A5A0001)
m=Emu(p1,dict(ram)).run()
chk("P1 double-entry no-op status sentinel", rd32(m.ram,0x40E4EB24)==0xA5C3C3A5, f"{rd32(m.ram,0x40E4EB24):#x}")
chk("P1 double-entry slot untouched", rd32(m.ram,0x3F004000+4*0x7CE)==0x7CE1D406)
chk("P1 double-entry span untouched", bytes(m.rd8(0x7CE00000+k) for k in range(451))==b"\xAA"*451)
chk("P1 double-entry counter inc", rd32(m.ram,0x40E4EB20)==0x5A5A0002, f"{rd32(m.ram,0x40E4EB20):#x}")
# refusals (P1)
def expect_p1_e1(name, ram):
    m=Emu(p1,dict(ram)).run()
    st=rd32(m.ram,0x40E4EB24)
    has_span=any(0x7CE00000<=a<0x7CE00000+451 for a,sz,v in m.stores)
    has_slot=any(a==0x3F004000+4*0x7CE for a,sz,v in m.stores)
    ass_span = bytes(m.rd8(0x7CE00000+k) for k in range(451))==b"\xAA"*451 if name!="low12-33D" else True
    chk(f"P1 refusal {name} E1 no-write", st==0xE1 and not has_span and not has_slot, f"st={st:#x} span={has_span} slot={has_slot}")
# magic+1
ram=base_ram(0x7CE00000,PEM,req_override={0:0x53573434}); expect_p1_e1("magic+1",ram)
ram=base_ram(0x7CE00000,PEM,req_override={12:450}); expect_p1_e1("len450",ram)
ram=base_ram(0x7CE00000,PEM,req_override={8:0x7CE1D407}); expect_p1_e1("stale-expected",ram)
# low-12 variants: need PA with low 0x33D/0x001 but REQ PA same (payload low check must refuse)
ram=base_ram(0x7CE033D,PEM,req_override={4:0x7CE033D}); 
# for low test, PA low 0x33D: slot idx still 0x7CE, but base_ram PA differs; span check irrelevant
m=Emu(p1,dict(ram)).run(); chk("P1 refusal low12-33D E1", rd32(m.ram,0x40E4EB24)==0xE1, f"{rd32(m.ram,0x40E4EB24):#x}")
ram=base_ram(0x7CE00001,PEM); m=Emu(p1,dict(ram)).run(); chk("P1 refusal low12-001 E1", rd32(m.ram,0x40E4EB24)==0xE1)
# idx bounds: 0x783 below, 0x7FC above
for pa_bad, tag in [(0x78300000,"idx783"),(0x7FC00000,"idx7FC")]:
    ram=base_ram(pa_bad,PEM)
    # ensure low-12 valid (0x000) so idx is isolated
    m=Emu(p1,dict(ram)).run()
    chk(f"P1 refusal {tag} E1", rd32(m.ram,0x40E4EB24)==0xE1, f"{rd32(m.ram,0x40E4EB24):#x}")
# P2 after P1 (shared RAM, reseed only)
for PA, tag in [(0x7CE00000,"R40"),(0x7F60033E,"R60")]:
    idx=(PA>>20)&0xFFF; slot=0x3F004000+4*idx; stock=(idx<<20)|0x1D406
    ram=base_ram(PA,PEM)
    m1=Emu(p1,dict(ram)).run()
    # reseed counter, preserve record/slot/span
    for k,b in enumerate((0x5A5A0000).to_bytes(4,"little")): m1.ram[0x40E4EB20+k]=b
    m2=Emu(p2,m1.ram).run()
    chk(f"P2 {tag} status1 restored span", rd32(m2.ram,0x40E4EB24)==1 and rd32(m2.ram,slot)==stock and bytes(m2.rd8(PA+k) for k in range(451))==PEM)
# P2 not-live
ram=base_ram(0x7CE00000,PEM)
m=Emu(p2,dict(ram)).run()
chk("P2 not-live E1 no-write", rd32(m.ram,0x40E4EB24)==0xE1 and rd32(m.ram,0x3F004000+4*0x7CE)==0x7CE1D406 and not any(0x7CE00000<=a<0x7CE00000+451 for a,sz,v in m.stores), f"{rd32(m.ram,0x40E4EB24):#x}")
# P2 F0 order
ram=base_ram(0x7CE00000,PEM)
m1=Emu(p1,dict(ram)).run()
m1.ram[0x7CE00000+100]^=0xFF
for k,b in enumerate((0x5A5A0000).to_bytes(4,"little")): m1.ram[0x40E4EB20+k]=b
m2=Emu(p2,m1.ram).run()
chk("P2 F0 status", rd32(m2.ram,0x40E4EB24)==0xF0, f"{rd32(m2.ram,0x40E4EB24):#x}")
# restore precedes status: find first slot store idx vs first status store after live check? Use trace order
slot_addrs=[i for i,(a,sz,v) in enumerate(m2.stores) if a==0x3F004000+4*0x7CE]
stat_addrs=[i for i,(a,sz,v) in enumerate(m2.stores) if a==0x40E4EB24]
chk("P2 F0 restore precedes status", slot_addrs and stat_addrs and slot_addrs[0]<stat_addrs[-1], f"slot={slot_addrs} stat={stat_addrs}")
chk("P2 F0 slot restored", rd32(m2.ram,0x3F004000+4*0x7CE)==0x7CE1D406)
# TAMPER probe NEW P2
for tamper, tag in [(0xDEADBEEF,"DEADBEEF"),(0x00000000,"zero-record")]:
    ram=base_ram(0x7CE00000,PEM)
    m1=Emu(p1,dict(ram)).run()
    wr32(m1.ram,0x40E4EB34,tamper)
    for k,b in enumerate((0x5A5A0000).to_bytes(4,"little")): m1.ram[0x40E4EB20+k]=b
    m2=Emu(p2,m1.ram).run()
    chk(f"P2 tamper {tag} restores-stock+F0 never1", rd32(m2.ram,0x40E4EB24)==0xF0 and rd32(m2.ram,0x3F004000+4*0x7CE)==0x7CE1D406, f"st={rd32(m2.ram,0x40E4EB24):#x} slot={rd32(m2.ram,0x3F004000+4*0x7CE):#x}")
# tamper with span corrupt + record tamper still F0+stock (combined)
ram=base_ram(0x7CE00000,PEM); m1=Emu(p1,dict(ram)).run(); wr32(m1.ram,0x40E4EB34,0xDEADBEEF); m1.ram[0x7CE00000+5]^=0xFF
for k,b in enumerate((0x5A5A0000).to_bytes(4,"little")): m1.ram[0x40E4EB20+k]=b
m2=Emu(p2,m1.ram).run(); chk("P2 tamper+corrupt F0+stock", rd32(m2.ram,0x40E4EB24)==0xF0 and rd32(m2.ram,0x3F004000+4*0x7CE)==0x7CE1D406)
# --- mutants (patched binary literals) ---
def pat_pool(codebytearr, val, delta=1):
    for k in range(0,len(codebytearr)-3,4):
        if struct.unpack_from("<I",codebytearr,k)[0]==val:
            struct.pack_into("<I",codebytearr,k,val+delta); return True
    return False
def run_p1_mut(mut):
    ram=base_ram(0x7CE00000,PEM)
    m=Emu(mut,dict(ram)).run()
    return m
# L1-base+4 in P1
c=bytearray(p1); assert pat_pool(c,0x3F004000,4); m=run_p1_mut(bytes(c)); chk("mut L1-base+4 bites P1 (never 1)", rd32(m.ram,0x40E4EB24)!=1, f"{rd32(m.ram,0x40E4EB24):#x}")
# magic+1 in P1
c=bytearray(p1); assert pat_pool(c,0x53573433,1); m=run_p1_mut(bytes(c)); chk("mut magic+1 bites P1 E1", rd32(m.ram,0x40E4EB24)==0xE1)
# counter+1 in P1 (seed 0x5A5A0000 vs expect 0x5A5A0001 -> 0x5A5A0002 => no-op)
c=bytearray(p1); assert pat_pool(c,0x5A5A0001,1); m=run_p1_mut(bytes(c)); chk("mut counter+1 bites P1 no-op", rd32(m.ram,0x40E4EB24)==0xA5C3C3A5 and rd32(m.ram,0x3F004000+4*0x7CE)==0x7CE1D406, f"{rd32(m.ram,0x40E4EB24):#x}")
# REQ-base+4 in P1 (HDR 0x40E4EAC8 -> +4, so REQ reads shifted => E1)
c=bytearray(p1); assert pat_pool(c,0x40E4EAC8,4); m=run_p1_mut(bytes(c)); chk("mut REQ-base+4 bites P1 E1", rd32(m.ram,0x40E4EB24)==0xE1, f"{rd32(m.ram,0x40E4EB24):#x}")
# remap-word+1 in P1 (0x15406 -> +1, slot live word wrong; P1 itself doesn't check remap word, but P2 will catch - test two-phase)
ram=base_ram(0x7CE00000,PEM)
c=bytearray(p1); pat_pool(c,0x15406,1)
m1=Emu(bytes(c),dict(ram)).run()
p1_snap_st=rd32(m1.ram,0x40E4EB24); p1_snap_slot=rd32(m1.ram,0x3F004000+4*0x7CE)
# P1 will still report 1 (it writes wrong remap), but P2 must refuse E1 vs live slot
for k,b in enumerate((0x5A5A0000).to_bytes(4,"little")): m1.ram[0x40E4EB20+k]=b
m2=Emu(p2,m1.ram).run()
chk("mut remap-word+1 P1-writes/P2-catches E1", p1_snap_st==1 and p1_snap_slot==0x7CE15407 and rd32(m2.ram,0x40E4EB24)==0xE1, f"p1={p1_snap_st:#x} slot={p1_snap_slot:#x} p2={rd32(m2.ram,0x40E4EB24):#x}")
# REQ-base+4 in P2
ram=base_ram(0x7CE00000,PEM); m1=Emu(p1,dict(ram)).run()
for k,b in enumerate((0x5A5A0000).to_bytes(4,"little")): m1.ram[0x40E4EB20+k]=b
c=bytearray(p2); assert pat_pool(c,0x40E4EAC8,4); m2=Emu(bytes(c),m1.ram).run()
chk("mut REQ-base+4 bites P2 E1", rd32(m2.ram,0x40E4EB24)==0xE1, f"{rd32(m2.ram,0x40E4EB24):#x}")
# record-address mutant in P2: patch [ip,#0x34] offset to [ip,#0x38] (wrong record) -> must not silently pass tampered? 
# raw patch: find word for ldr r1,[ip,#0x34] and change imm to 0x38
# emulate by tampering RAM record but patching code offset: locate ins via capstone then patch word imm12
import capstone as CS
md=CS.Cs(CS.CS_ARCH_ARM,CS.CS_MODE_ARM); ins=list(md.disasm(p2,CODE_VA))
target=None
for ii in ins:
    if ii.mnemonic=="ldr" and "[ip, #0x34]" in ii.op_str:
        target=ii.address; break
assert target is not None
ram=base_ram(0x7CE00000,PEM); m1=Emu(p1,dict(ram)).run()
for k,b in enumerate((0x5A5A0000).to_bytes(4,"little")): m1.ram[0x40E4EB20+k]=b
c=bytearray(p2); pos=(target-CODE_VA); w=struct.unpack_from("<I",c,pos)[0]; w2=(w & ~0xFFF)|0x38; struct.pack_into("<I",c,pos,w2)  # imm12 0x34->0x38
m2=Emu(bytes(c),m1.ram).run()
# with wrong record read (MVA 0x...), compare vs REQ+8 fails => F0+restore stock (still sound, not 1)
chk("mut record-addr +4 bites P2 (F0+stock, never 1)", rd32(m2.ram,0x40E4EB24)==0xF0 and rd32(m2.ram,0x3F004000+4*0x7CE)==0x7CE1D406, f"{rd32(m2.ram,0x40E4EB24):#x}")
# expected-addr mutant: patch one [r0,#8] to [r0,#12] (first occurrence: compare) -> must bite
target2=None
for ii in ins:
    if ii.mnemonic=="ldr" and "[r0, #8]" in ii.op_str and ii.address < 0x40E4EFF0:
        target2=ii.address; break
assert target2 is not None
ram=base_ram(0x7CE00000,PEM); m1=Emu(p1,dict(ram)).run()
for k,b in enumerate((0x5A5A0000).to_bytes(4,"little")): m1.ram[0x40E4EB20+k]=b
c=bytearray(p2); pos=(target2-CODE_VA); w=struct.unpack_from("<I",c,pos)[0]; w2=(w & ~0xFFF)|12; struct.pack_into("<I",c,pos,w2)
m2=Emu(bytes(c),m1.ram).run()
chk("mut expected-addr +4 bites P2 (never 1)", rd32(m2.ram,0x40E4EB24)!=1, f"{rd32(m2.ram,0x40E4EB24):#x}")
# idx/low stale: REQ PA vs expected low-12 mismatch (PA in REQ is R40 but RAM slot is R60 etc.) -> already covered by low-12 mutants; test stale REQ+8 vs slot
ram=base_ram(0x7CE00000,PEM,req_override={8:0x7CF1D406}); m=Emu(p1,dict(ram)).run(); chk("stale REQ+8 bites P1 E1", rd32(m.ram,0x40E4EB24)==0xE1)
# known-positive control: unmutated two-phase passes (already), known-negative: unmutated with unmapped low mem completes (no fault) - Emu defaults 0 for missing, so not strong; check that abandoned [r0,#4] reload would fault? skip (document blind spot)
print(f"\nV2/V5: {oks} PASS, {fails} FAIL")
sys.exit(0 if fails==0 else 1)
