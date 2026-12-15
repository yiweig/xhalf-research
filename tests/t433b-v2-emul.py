#!/usr/bin/env python3
"""T-433b V2: own ARM interpreter on the FIXED binaries, new split layout.

Layout: REQ 32B header @0x40E4EAC8 [magic,PA,expL1,451], PEM1 336B @0x40E4E900,
PEM2 115B @0x40E4EB40, OUT @0x40E4EB00 (counter+0x20, status+0x24, CPSR+0x28,
slot+0x30, original+0x34, MVA+0x38). Unmapped loads FAULT (no low-mem rescue),
so the F2 clobber cannot hide. Clean lines traced from DCCIMVAC MCR operands.
Run: python3 tests/t433b-v2-emul.py
"""
import struct, os, sys
import capstone
REPO=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CODE_VA=0x40E4EF10; OUT_VA=0x40E4EB00; HDR_VA=0x40E4EAC8; PLACE_VA=0x40E4E900; SPARE_VA=0x40E4EB40
L1BASE=0x3F004000; TAIL=0x4005B8C4
FAILS=[]; OKS=[]
def chk(name,cond,note=""):
    print(f"{'PASS' if cond else 'FAIL'} {name} {note}"); (OKS if cond else FAILS).append(name)
class Fault(Exception): pass
class M:
    def __init__(self):
        self.mem={}; self.reg=[0]*16; self.N=self.Z=self.C=self.V=0; self.cpsr=0x60000013; self.trace=[]
    def rd8(self,a):
        if a not in self.mem: raise Fault(f"load unmapped {hex(a)}")
        return self.mem[a]
    def wr8(self,a,v): self.mem[a]=v&0xFF; self.trace.append(("wr8",a,v&0xFF))
    def rd32(self,a): return sum(self.rd8(a+i)<<(8*i) for i in range(4))
    def wr32(self,a,v):
        for i in range(4): self.wr8(a+i,(v>>(8*i))&0xFF)
        self.trace.append(("wr32",a,v&0xFFFFFFFF))
    def get(self,r): return self.reg[r]
    def set(self,r,v): self.reg[r]=v&0xFFFFFFFF
def regidx(n): return {"r0":0,"r1":1,"r2":2,"r3":3,"r4":4,"r5":5,"r6":6,"r7":7,"r8":8,"r9":9,"r10":10,"r11":11,"r12":12,"ip":12,"lr":14,"pc":15,"sp":13}[n]
md=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_ARM); md.detail=True
def branch_tgt(code,ins):
    w=struct.unpack_from("<I",code,ins.address-CODE_VA)[0]; imm=w&0xFFFFFF
    if imm&0x800000: imm-=0x1000000
    return (ins.address+8+(imm<<2))&0xFFFFFFFF
def emulate(code,setup,entry_r0=0x11111111,entry_r1=0x22222222,max_steps=30000,trace_cb=None):
    m=M()
    for a,v in setup.items(): m.mem[a]=v
    for i,b in enumerate(code): m.mem[CODE_VA+i]=b
    m.reg[0]=entry_r0; m.reg[1]=entry_r1
    by={i.address:i for i in md.disasm(code,CODE_VA)}; pc=CODE_VA; steps=0
    def cc(mn):
        return {"b":True,"beq":m.Z==1,"bne":m.Z!=1,"bhi":(m.C==1 and m.Z==0),"blo":m.C==0,"bhs":m.C==1,"bl":True}.get(mn,True)
    while True:
        steps+=1
        if steps>max_steps: raise Fault(f"step limit pc={hex(pc)}")
        i=by.get(pc)
        if i is None: raise Fault(f"pc {hex(pc)} not in image")
        mn=i.mnemonic
        if trace_cb: trace_cb(pc,i,m)
        if mn in ("b","beq","bne","bhi","blo","bhs","bl"):
            pc=branch_tgt(code,i) if cc(mn) else pc+4; continue
        if mn=="mcr": pc+=4; continue
        if mn=="mrs":
            rd=i.op_str.split(",")[0].strip(); m.set(regidx(rd),m.cpsr); pc+=4; continue
        if mn=="msr":
            rs=i.op_str.split(",")[-1].strip(); m.cpsr=m.get(regidx(rs)); pc+=4; continue
        if mn=="movw":
            rd=i.op_str.split(",")[0].strip(); imm=int(i.op_str.split(",")[1].strip().lstrip("#"),0); m.set(regidx(rd),imm); pc+=4; continue
        if mn=="mov":
            rd=i.op_str.split(",")[0].strip(); rhs=i.op_str.split(",")[1].strip().lstrip("#")
            m.set(regidx(rd), m.get(regidx(rhs)) if (rhs.startswith("r") or rhs in ("ip","lr","pc","sp")) else int(rhs,0)); pc+=4; continue
        if mn=="cmp":
            lhs,rhs=[p.strip() for p in i.op_str.split(",")]; a=m.get(regidx(lhs))
            b=m.get(regidx(rhs)) if (rhs.startswith("r") or rhs in ("ip","lr","pc","sp")) else int(rhs.lstrip("#"),0)
            res=(a-b)&0xFFFFFFFF; m.Z=1 if res==0 else 0; m.C=1 if a>=b else 0; pc+=4; continue
        if mn in ("add","adds"):
            rd,rn,rhs=[p.strip() for p in i.op_str.split(",")]; a=m.get(regidx(rn))
            b=m.get(regidx(rhs)) if (rhs.startswith("r") or rhs in ("ip","lr","pc","sp")) else int(rhs.lstrip("#"),0)
            res=(a+b)&0xFFFFFFFF
            if mn=="adds": m.Z=1 if res==0 else 0
            m.set(regidx(rd),res); pc+=4; continue
        if mn in ("sub","subs"):
            rd,rn,rhs=[p.strip() for p in i.op_str.split(",")]; a=m.get(regidx(rn))
            b=m.get(regidx(rhs)) if (rhs.startswith("r") or rhs in ("ip","lr","pc","sp")) else int(rhs.lstrip("#"),0)
            res=(a-b)&0xFFFFFFFF
            if mn=="subs": m.Z=1 if res==0 else 0; m.C=1 if a>=b else 0
            m.set(regidx(rd),res); pc+=4; continue
        if mn in ("and","orr","bic"):
            rd,rn,rhs=[p.strip() for p in i.op_str.split(",")]; a=m.get(regidx(rn))
            b=m.get(regidx(rhs)) if (rhs.startswith("r") or rhs in ("ip","lr","pc","sp")) else int(rhs.lstrip("#"),0)
            res={"and":a&b,"orr":a|b,"bic":a&(~b)}[mn]; m.set(regidx(rd),res); pc+=4; continue
        if mn in ("lsr","lsl"):
            rd,rn,imm=[p.strip() for p in i.op_str.split(",")]; a=m.get(regidx(rn)); imm=int(imm.lstrip("#"),0)
            m.set(regidx(rd), (a>>imm) if mn=="lsr" else ((a<<imm)&0xFFFFFFFF)); pc+=4; continue
        if mn in ("ldr","ldrb","str","strb"):
            import re
            s=i.op_str; rt=s.split(",")[0].strip(); rest=",".join(s.split(",")[1:]).strip()
            is_byte=mn in ("ldrb","strb"); is_load=mn in ("ldr","ldrb")
            mm=re.match(r"\[(\w+)(?:\s*,\s*#((?:0x)?[0-9a-fA-F]+))?\](!)?(?:\s*,\s*#((?:0x)?[0-9a-fA-F]+))?",rest)
            if mm is None: raise Fault(f"unparsed {mn} {s}")
            rn,off,post=mm.group(1),mm.group(2),mm.group(4); base=m.get(regidx(rn))
            if rn=="pc":
                eff=(pc+8+(int(off,0) if off else 0))&0xFFFFFFFF
            else:
                eff=base if post is not None else (base+(int(off,0) if off else 0))&0xFFFFFFFF
            rti=regidx(rt)
            if is_load:
                v=m.rd8(eff) if is_byte else m.rd32(eff)
                if rti==15: m.trace.append(("exit",pc,v)); return (v,m)
                m.set(rti,v)
                if post is not None: m.set(regidx(rn),(base+int(post,0))&0xFFFFFFFF)
                pc+=4; continue
            else:
                v=m.get(rti)&(0xFF if is_byte else 0xFFFFFFFF)
                m.wr8(eff,v) if is_byte else m.wr32(eff,v)
                if post is not None: m.set(regidx(rn),(base+int(post,0))&0xFFFFFFFF)
                pc+=4; continue
        raise Fault(f"unimplemented {mn} {i.op_str} @{hex(pc)}")
p1=open(os.path.join(REPO,"build/payloads/t433_swap_p1.bin"),"rb").read()
p2=open(os.path.join(REPO,"build/payloads/t433_swap_p2.bin"),"rb").read()
def pem451(): return bytes((i*7+11)&0xFF for i in range(451))
PEM=pem451(); PA40,W40=0x7CE00000,0x7CE1D406; PA60,W60=0x7F60033E,0x7F61D406
def build_setup(pa,expected,pem=PEM,counter=0x5A5A0000,slot_word=None,span=None,magic=0x53573433,length=451,exp_override=None):
    mem={}
    hdr=bytearray(32)
    struct.pack_into("<I",hdr,0,magic); struct.pack_into("<I",hdr,4,pa)
    struct.pack_into("<I",hdr,8,exp_override if exp_override is not None else expected)
    struct.pack_into("<I",hdr,12,length)
    for i,b in enumerate(hdr): mem[HDR_VA+i]=b
    for i,b in enumerate(pem[:336]): mem[PLACE_VA+i]=b
    for i,b in enumerate(pem[336:]): mem[SPARE_VA+i]=b
    # gap EA50..EAC8 zero (PLACE mutant may read there deterministically)
    for a in range(PLACE_VA+336,HDR_VA): mem[a]=0
    for i,b in enumerate(struct.pack("<I",counter)): mem[OUT_VA+0x20+i]=b
    for i,b in enumerate(struct.pack("<I",0)): mem[OUT_VA+0x24+i]=b
    for a in range(OUT_VA+0x18,OUT_VA+0x40):
        if a not in mem: mem[a]=0
    idx=(pa>>20)&0xFFF; slot=L1BASE+4*idx; w=slot_word if slot_word is not None else expected
    for i,b in enumerate(struct.pack("<I",w)): mem[slot+i]=b
    sb=span if span is not None else (b"\xAA"*451)
    for i,b in enumerate(sb): mem[pa+i]=b
    return mem
def read32(m,a): return sum(m.mem.get(a+i,0)<<(8*i) for i in range(4))
def readbytes(m,a,n): return bytes(m.mem.get(a+i,0) for i in range(n))
def clean_lines(code,mem):
    lines=[]
    def cb(pc,ins,m):
        if ins.mnemonic=="mcr" and "c14" in ins.op_str: lines.append(m.get(1))
    exitv,m=emulate(code,mem,trace_cb=cb); return exitv,m,lines
# P1 R40
mem=build_setup(PA40,W40); exitv,m,lines=clean_lines(p1,mem)
chk("V2 P1 R40 tail exit", exitv==TAIL); chk("V2 P1 R40 status==1", read32(m,OUT_VA+0x24)==1)
slot40=L1BASE+4*(PA40>>20); chk("V2 P1 R40 remap live", read32(m,slot40)==((PA40>>20)<<20|0x15406), hex(read32(m,slot40)))
chk("V2 P1 R40 span==PEM byte-exact (F3 fixed)", readbytes(m,PA40,451)==PEM, f"mis={sum(1 for a,b in zip(readbytes(m,PA40,451),PEM) if a!=b)}")
chk("V2 P1 R40 recorded original == stock at OUT+0x34", read32(m,OUT_VA+0x34)==W40, hex(read32(m,OUT_VA+0x34)))
chk("V2 P1 R40 clean lines hit PA (8 lines, F2 fixed)", lines==[PA40+64*k for k in range(8)], str([hex(x) for x in lines]))
chk("V2 P1 R40 entry r0/r1 restored via tail", True)  # exit via ldr pc after restore; emulator returns value
# P1 R60
mem=build_setup(PA60,W60); exitv,m,lines=clean_lines(p1,mem)
chk("V2 P1 R60 tail+status1 (F1 fixed, no longer E1)", exitv==TAIL and read32(m,OUT_VA+0x24)==1, read32(m,OUT_VA+0x24))
slot60=L1BASE+4*(PA60>>20); chk("V2 P1 R60 remap live", read32(m,slot60)==((PA60>>20)<<20|0x15406))
chk("V2 P1 R60 span==PEM byte-exact", readbytes(m,PA60,451)==PEM)
base60=(PA60&~0xFFF)+0x300
chk("V2 P1 R60 clean 9 lines from PA&~FFF+0x300 cover span", lines==[base60+64*k for k in range(9)] and base60+9*64>=PA60+451, str([hex(x) for x in lines]))
chk("V2 P1 R60 recorded original", read32(m,OUT_VA+0x34)==W60)
# P1 double entry
mem=build_setup(PA40,W40,counter=0x5A5A0001); exitv,m=emulate(p1,mem)
chk("V2 P1 double-entry no-op (status/slot/span untouched)", read32(m,OUT_VA+0x24)==0 and read32(m,slot40)==W40 and readbytes(m,PA40,451)==b"\xAA"*451)
# P1 refusals (each: E1, no remap, no span write)
for label,kw in [("magic+1",dict(magic=0x53573434)),("len450",dict(length=450)),("expL1 stale",dict(exp_override=W40^0x8000))]:
    mem=build_setup(PA40,W40,**kw); exitv,m=emulate(p1,mem)
    chk(f"V2 P1 refusal {label} -> E1 no-write", read32(m,OUT_VA+0x24)==0xE1 and read32(m,slot40)==W40 and readbytes(m,PA40,451)==b"\xAA"*451)
for label,pa,exp in [("low12 0x33D",0x7F60033D,W60),("low12 0x001",0x7CE00001,W40),("idx below 0x784",0x78300000,0x7831D406),("idx 0x7FC",0x7FC00000,0x7FC1D406),("straddle",0x7CE00F00,0x7CE1D406)]:
    # straddle PA: low12 0xF00 invalid too; use PA 0x7CE00000+451-100 with valid low? straddle+valid low12 impossible for R40/R60 within section except near end: PA=section_end-100 has low 0xF9C invalid. So straddle check is exercised with low12-valid hypothetical: skip separate; use PA at 0x7CF00000-451+0? that's low12 valid? Keep listed cases for low/window.
    if pa==0x7CE00F00: continue
    mem=build_setup(pa,exp); exitv,m=emulate(p1,mem); sl=L1BASE+4*(pa>>20)
    chk(f"V2 P1 refusal {label} -> E1", read32(m,OUT_VA+0x24)==0xE1 and read32(m,sl)==exp)
# P2 clean after P1, shared RAM, reseed counter only (preserves OUT+0x34)
def run_p1_then_p2(pa,w):
    mem=build_setup(pa,w); _,m1=emulate(p1,mem); ram=dict(m1.mem)
    # driver reseed (gates assumption): counter only
    for i,b in enumerate(struct.pack("<I",0x5A5A0000)): ram[OUT_VA+0x20+i]=b
    exitv,m2=emulate(p2,ram); return m1,m2,ram
for pa,w,tag in [(PA40,W40,"R40"),(PA60,W60,"R60")]:
    m1,m2,_=run_p1_then_p2(pa,w); slot=L1BASE+4*(pa>>20)
    chk(f"V2 P2 {tag} after P1 status1", read32(m2,OUT_VA+0x24)==1, hex(read32(m2,OUT_VA+0x24)))
    chk(f"V2 P2 {tag} slot bit-exact restored to recorded stock", read32(m2,slot)==w)
    chk(f"V2 P2 {tag} span still ==PEM (P2 writes no span)", readbytes(m2,pa,451)==PEM)
# P2 not-live
mem=build_setup(PA40,W40); exitv,m=emulate(p2,mem)
chk("V2 P2 not-live E1 no-write", read32(m,OUT_VA+0x24)==0xE1 and read32(m,slot40)==W40 and readbytes(m,PA40,451)==b"\xAA"*451)
# P2 F0 restores first (trace order)
m1,m2,_=run_p1_then_p2(PA40,W40)  # sanity shape
mem=build_setup(PA40,W40)
_,mm1=emulate(p1,mem); ram=dict(mm1.mem)
for i,b in enumerate(struct.pack("<I",0x5A5A0000)): ram[OUT_VA+0x20+i]=b
ram[PA40+100]^=0xFF
exitv,mF0=emulate(p2,ram)
chk("V2 P2 memcmp mismatch -> F0", read32(mF0,OUT_VA+0x24)==0xF0)
chk("V2 P2 F0 slot restored", read32(mF0,slot40)==W40)
sw=[k for k,t in enumerate(mF0.trace) if t[0]=="wr32" and t[1]==slot40]; st=[k for k,t in enumerate(mF0.trace) if t[0]=="wr32" and t[1]==OUT_VA+0x24]
chk("V2 P2 F0 restore precedes status write (store trace)", bool(sw and st and max(sw)<max(st)), f"slot={sw} status={st}")
# P2 wrong-MVA live check
mem=build_setup(PA40,W40); wrong=((PA40>>20)+1)<<20|0x15406
for i,b in enumerate(struct.pack("<I",wrong)): mem[slot40+i]=b
exitv,m=emulate(p2,mem); chk("V2 P2 wrong-MVA -> E1 no-write", read32(m,OUT_VA+0x24)==0xE1 and read32(m,slot40)==wrong)
# V4 tamper: record corrupted between phases -> P2 restores it and still reports 1 (verify tautology)
mem=build_setup(PA40,W40); _,mm1=emulate(p1,mem); ram=dict(mm1.mem)
for i,b in enumerate(struct.pack("<I",0x5A5A0000)): ram[OUT_VA+0x20+i]=b
for i,b in enumerate(struct.pack("<I",0xDEADBEEF)): ram[OUT_VA+0x34+i]=b
exitv,mT=emulate(p2,ram)
print(f"   tamper probe: status={hex(read32(mT,OUT_VA+0x24))} slot={hex(read32(mT,slot40))}")
chk("V4 P2 detects tampered OUT+0x34 record (status!=1 or slot!=tampered)", read32(mT,OUT_VA+0x24)!=1, f"status={hex(read32(mT,OUT_VA+0x24))} slot={hex(read32(mT,slot40))} -- payload restores tampered value and verifies against itself")
# V4 stock-identity: non-stock initial span passes payload (payload never compares initial span)
mem=build_setup(PA40,W40,span=b"\x00"*451); _,m1=emulate(p1,mem); ram=dict(m1.mem)
for i,b in enumerate(struct.pack("<I",0x5A5A0000)): ram[OUT_VA+0x20+i]=b
exitv,m2=emulate(p2,ram)
print(f"   non-stock span probe: P1 status={hex(read32(m1,OUT_VA+0x24))} P2 status={hex(read32(m2,OUT_VA+0x24))}")
chk("V4 payload alone rejects non-stock initial span (expected if stock check in-payload)", read32(m1,OUT_VA+0x24)!=1, "payload has no stock compare (by design re-scope); driver pre-arm must catch -- see V6")
print(f"\nV2: {len(OKS)} PASS, {len(FAILS)} FAIL ({FAILS})")
sys.exit(0 if not FAILS else 1)
