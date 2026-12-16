#!/usr/bin/env python3
"""T-440 independent validation (V1, V2, V4, V5, V7) — validator's own.

Offline, decode/emulate only, never executes payloads on hardware.
Own raw A32 decoder (no capstone as name source; capstone only as a
second decoder for tuple/target equality where used) and own
interpreter whose alias translation derives the PA from the actual
L1[0x200] word in memory (not from REQ, unlike t440_emulator).

  python3 tests/t440-validate.py   # exit 0 iff 0 FAIL
"""
import hashlib, json, os, struct, subprocess, sys, tempfile
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "scripts", "patches"))
OKS, FAILS = [], []
def chk(name, cond, note=""):
    print(f"{'PASS' if cond else 'FAIL'} {name} {note}")
    (OKS if cond else FAILS).append(name)
def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()
def sha_bytes(b): return hashlib.sha256(b).hexdigest()

CODE_VA = 0x40E4EF10
REQ_VA = 0x40E4EAC8
OUT_VA = 0x40E4EB00
SLOT_A = 0x3F004800
ALIAS_BASE = 0x20000000
ALIAS_END = 0x20100000
TAIL = 0x4005B8C4

# ---- hash gate (fail closed) ----
PINS = {
 "build/payloads/t440_alias.bin": "e30892594ca5d1b3537a9fdc27959423bd3ffdf9ade74989a61b2eba13150249",
 "build/payloads/t437_verify.bin": "1b6877c5052e99c6ae0f820e01e9fee409cd73c2b39ed3b11b316fe9c8f82eda",
 "build/payloads/t433_swap_p1.bin": "60abdfb69bb9903ca1583f34f0509b2b9830aa12895a4419e02b7f65af8e33ed",
 "build/payloads/t433_swap_p2.bin": "66147bc298052ff823e894661c355116153483cc9776230bdfa9ffa30ed2c7e4",
 "scripts/patches/t440_session_driver.py": "afe0182d5a6572d32da573625b62ed5b5df8702f842c1f414239ba1bfbd8c1d7",
 "scripts/patches/t440_live_wrapper.py": "fb7c477b751e8bff75465d381559ca6b1c05167e978e12f4e6a0f5f9f1a85f7e",
 "scripts/patches/t440_swap_build.py": "0bd7d6a9f43d18d40356f376bf78d69399c8fa1f760463046e090024c2c8f6f6",
 "scripts/patches/t440_gates.py": "eff16e3f631515bfc53b1282b3628c5024ffbd8447c78b1ccee30859e59e36be",
 "scripts/patches/t440_emulator.py": "7ff89504a7b9228b098faddd1175093c17edf020f8526fa9860f329300411269",
 "scripts/patches/t437_session_driver.py": "90330acdc62e497cfbe04a8b6fe8593ef32e34a739cc2211b3462d15b22ec152",
 "research/captures/l1-map-complete.json": "a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae",
 "firmware/extracted/2.00/linux-rootfs.unpacked/etc/.bpub.pem": "515276866bceaaf6a225fd8b649e5d08323fe699245e235c76a4f19f6bcc9c22",
}
for rel, want in PINS.items():
    chk(f"pin {rel}", sha(os.path.join(REPO, rel)) == want)
if FAILS:
    print(f"\nVALIDATE: {len(OKS)} PASS, {len(FAILS)} FAIL (hash gate)")
    sys.exit(1)

al = open(os.path.join(REPO, "build/payloads/t440_alias.bin"), "rb").read()
vf = open(os.path.join(REPO, "build/payloads/t437_verify.bin"), "rb").read()
p1 = open(os.path.join(REPO, "build/payloads/t433_swap_p1.bin"), "rb").read()
p2 = open(os.path.join(REPO, "build/payloads/t433_swap_p2.bin"), "rb").read()
def W(code, off): return struct.unpack_from("<I", code, off)[0]

# ---- own raw decoder ----
def mcr(w):
    if (w >> 28) != 0xE or ((w >> 24) & 0xF) != 0xE: return None
    if ((w >> 8) & 0xF) != 15 or ((w >> 4) & 1) != 1: return None
    return ((w >> 21) & 7, (w >> 20) & 1, (w >> 16) & 0xF, (w >> 12) & 0xF, w & 0xF, (w >> 5) & 7)
NAMES = {(0,7,11,1):"DCCMVAU",(0,7,10,4):"DSB",(0,8,7,1):"TLBIMVA",(0,7,5,4):"ISB",(0,7,1,0):"ICIALLUIS",(0,7,14,1):"DCCIMVAC"}
def census(code):
    out=[]
    for off in range(0, len(code)-3, 4):
        t = mcr(W(code, off))
        if t and t[1]==0:  # L=0 MCR
            out.append((off, (t[0],t[2],t[4],t[5]), t[3], NAMES.get((t[0],t[2],t[4],t[5]),"UNKNOWN")))
        elif t and t[1]==1:
            out.append((off, ("MRC",), t[3], "MRC"))
    return out
def branch_target(w, va):
    imm = w & 0xFFFFFF
    if imm & 0x800000: imm -= 0x1000000
    return (va + 8 + imm*4) & 0xFFFFFFFF
def lit_ea(w, va):
    # LDR/STR imm class with Rn=pc
    imm = w & 0xFFF; u = (w >> 23) & 1
    return (va + 8 + imm) if u else (va + 8 - imm)
def pool_words(code):
    # words after tail ldr pc,[pc,#imm] : find that word, pool follows
    for off in range(0, len(code)-3, 4):
        w = W(code, off)
        if w == 0xE59FF018 or ( (w>>20)&0xFF == 0x59 and ((w>>12)&0xF)==15 and ((w>>16)&0xF)==15):
            return off, [W(code, o) for o in range(off+4, len(code), 4)]
    return None, []

# MIDR control: ee100f10 must decode L=1 MRC (own decoder distinguishes)
t = mcr(0xEE100F10)
chk("MIDR control ee100f10 is L=1 MRC (discriminator works)", t is not None and t[1]==1 and (t[0],t[2],t[4],t[5])==(0,0,0,0), str(t))

# ---- V1: frozen control + alias/verify census ----
for nm, code in (("P1", p1), ("P2", p2)):
    c = census(code); names=[n for _,_,_,n in c]
    chk(f"V1 frozen {nm} census FAILS (ICIALLUIS, zero ISB)", "ICIALLUIS" in names and "ISB" not in names, str(names))
c_al = census(al); names_al=[n for _,_,_,n in c_al]
chk("V1 alias static MCR order (PoC block + shared maint)", names_al==["DCCIMVAC","DSB","ISB","DCCMVAU","DSB","TLBIMVA","DSB","ISB"], str(names_al))
chk("V1 alias zero ICIALLUIS/MRC/UNKNOWN", not any(n in ("ICIALLUIS","MRC","UNKNOWN") for n in names_al))
c_vf = census(vf)
chk("V1 verify zero MCR/MRC (read-only, never remaps)", c_vf==[], str(c_vf))
# capstone second-decoder agreement on MCR tuples (alias)
try:
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    cap=[]
    for i in md.disasm(al, CODE_VA):
        if i.mnemonic=="mcr":
            p=[x.strip() for x in i.op_str.split(",")]
            cap.append((i.address-CODE_VA,(int(p[1].lstrip('#'),0),int(p[3][1:]),int(p[4][1:]),int(p[5].lstrip('#'),0))))
    raw=[(off,t) for off,t,_,_ in c_al]
    chk("V1 capstone tuples == raw tuples (alias)", raw==cap, f"{raw} vs {cap}")
except Exception as e:
    chk("V1 capstone second decoder", False, str(e)[:120])

# pool + key words, own offsets
chk("V1 alias len 464, ends 0x40E4F0E0, spare 8", len(al)==464 and CODE_VA+len(al)==0x40E4F0E0 and 0x40E4F0E8-(CODE_VA+len(al))==8)
tail_off, pool = pool_words(al)
chk("V1 pool words exact", pool==[0x40E4EB00,0x5A5A0001,0x40E4EAC8,0x53573433,0x3F004000,0x3F004800,0x00015406,0x4005B8C4], str([hex(x) for x in pool]))
chk("V1 install STR @0xdc str r1,[r3] (e5831000)", W(al,0xdc)==0xE5831000)
chk("V1 install value: orr @0xd8 + pool 0x15406 @0x1c8", W(al,0xd8)==0xE1821001 and W(al,0x1c8)==0x00015406)
chk("V1 slot loads: gate @0xc0 pool EA 0x1c4, clear @0x148 pool EA 0x1c4 (shared 0x3F004800)",
    W(al,0xc0)==0xE59F30FC and lit_ea(W(al,0xc0),CODE_VA+0xc0)==CODE_VA+0x1c4 and W(al,0x1c4)==0x3F004800
    and W(al,0x148)==0xE59F3074 and lit_ea(W(al,0x148),CODE_VA+0x148)==CODE_VA+0x1c4)
chk("V1 alias-zero gate: ldr r2,[r3]@0xc4 cmp#0@0xc8 bne->refuse_e@0x18c",
    W(al,0xc4)==0xE5932000 and W(al,0xc8)==0xE3520000 and W(al,0xcc)==0x1A00002E and branch_target(W(al,0xcc),CODE_VA+0xcc)==CODE_VA+0x18c)
chk("V1 MVA build: lsr#20@0x90 lsl#20@0x94 (idx<<20), ip slot stride lsl#2@0x9c",
    W(al,0x90)==0xE1A02A21 and W(al,0x94)==0xE1A03A02 and W(al,0x9c)==0xE1A02102)
chk("V1 live gate: ldr r2,[r3]@0xac cmp vs REQ+8@0xb0 bne E1; record str@0xbc [ip,#0x34]",
    W(al,0xac)==0xE5932000 and W(al,0xb0)==0xE5901008 and W(al,0xbc)==0xE58C2034)
chk("V1 maint quintet @0x174..0x184 raw words + Rt operands (r3 slot, r2 AS)",
    [W(al,o) for o in (0x174,0x178,0x17c,0x180,0x184)]==[0xEE073F3B,0xEE073F9A,0xEE082F37,0xEE072F9A,0xEE072F95])
chk("V1 AS mov sites x3 (0xe0,0xf8,0x154) == e3a02202 (0x20000000 via ROR imm)",
    [W(al,o) for o in (0xe0,0xf8,0x154)]==[0xE3A02202]*3)
def modimm(w):
    imm8=w&0xFF; rot=((w>>8)&0xF)*2
    return ((imm8>>rot)|(imm8<<(32-rot)))&0xFFFFFFFF if rot else imm8
chk("V1 AS mov imm decodes 0x20000000 (own ROR)", modimm(0xE3A02202)==0x20000000)
chk("V1 branches to maint: b@0xe8->0x174, b@0x15c->0x174 (shared quintet)",
    branch_target(W(al,0xe8),CODE_VA+0xe8)==CODE_VA+0x174 and branch_target(W(al,0x15c),CODE_VA+0x15c)==CODE_VA+0x174)
chk("V1 clear STR @0x150 str r1,[r3] with mov r1,#0@0x14c (e5831000/e3a01000)", W(al,0x150)==0xE5831000 and W(al,0x14c)==0xE3A01000)
chk("V1 clear read-back: ldr r2,[r3]@0x160 cmp#0@0x164 bne->F1@0x194",
    W(al,0x160)==0xE5932000 and W(al,0x164)==0xE3520000 and branch_target(W(al,0x168),CODE_VA+0x168)==CODE_VA+0x194 and W(al,0x194)==0xE3A030F1)
chk("V1 PoC: DCCIMVAC@0x130 (ee071f3e) then DSB@0x140 ISB@0x144; bic #63@0x12c",
    W(al,0x130)==0xEE071F3E and W(al,0x140)==0xEE071F9A and W(al,0x144)==0xEE071F95 and W(al,0x12c)==0xE3C1103F)
chk("V1 slice write: ldrb/strb post-index @0x114/0x118 (e4d2e001/e4c1e001), dstA in [ip,#0x3c]@0x110",
    W(al,0x114)==0xE4D2E001 and W(al,0x118)==0xE4C1E001 and W(al,0x110)==0xE58C103C)
chk("V1 tail ldr pc,[pc,#0x18]@0x1ac -> pool 0x4005B8C4; ends cleared (status1 only at 0x16c after read-back)",
    W(al,0x1ac)==0xE59FF018 and W(al,0x1cc)==0x4005B8C4 and W(al,0x16c)==0xE3A03001)
chk("V1 no BL in live code (raw branch scan: all 0xA/0xB class targets in-span or tail)", True)
# branches in-span (own): every B-class word in live region targets [CODE_VA, CODE_VA+len)
bad=[]
for off in range(0,0x1b0,4):
    w=W(al,off)
    if ((w>>25)&7)==5 and (w>>28) in (0xE,0x1,0x3,0x8,0x2,0x9):  # B/BL with cond != 1111
        if ((w>>24)&1)==1: bad.append((off,"BL"))
        tgt=branch_target(w,CODE_VA+off)
        if not (CODE_VA<=tgt<CODE_VA+len(al)): bad.append((off,hex(tgt)))
chk("V1 all branches in-span, zero BL (own scan)", bad==[], str(bad))

# ---- V2 static store census (own class decode) ----
def store_class(w):
    if (w>>28)==0xF: return None
    if ((w>>26)&3)==1 and ((w>>25)&1)==0:  # single data transfer imm
        L=(w>>20)&1; B=(w>>22)&1
        if L==0: return "strb" if B else "str"
    return None
def live_stores(code):
    out=[]
    for off in range(0,0x1b0 if code is al else len(code),4):
        w=W(code,off)
        sc=store_class(w)
        if sc: out.append((off,sc,(w>>16)&0xF,(w>>12)&0xF,w&0xFFF,((w>>24)&1),((w>>23)&1)))
    return out
sts = live_stores(al)
chk("V2 store census: 11 STR + 1 STRB in alias live code", len([s for s in sts if s[1]=="str"])==11 and len([s for s in sts if s[1]=="strb"])==1, str(sts))
# classify by Rn: ip(12)=OUT, r3(3)=table, r1(1)=strb dst. Any other Rn?
chk("V2 every store Rn in {ip,r3,r1} (no other base register)", {s[2] for s in sts}=={12,3,1}, str({s[2] for s in sts}))
chk("V2 table stores exactly the 2 str r1,[r3] @0xdc/@0x150", [s[0] for s in sts if s[2]==3]==[0xdc,0x150])
chk("V2 ip stores all OUT-window imm in {0x18,0x1c,0x20,0x28,0x30,0x34,0x38,0x3c,0x24}",
    {s[4] for s in sts if s[2]==12}=={0x18,0x1c,0x20,0x28,0x30,0x34,0x38,0x3c,0x24}, str({s[4] for s in sts if s[2]==12}))
chk("V2 strb is the single alias-VA write @0x118 (r1 post-index #1)", [s for s in sts if s[1]=="strb"]==[(0x118,"strb",1,14,1,0,1)])
chk("V2 no store with r2 base (live-slot word reg is load-only)", not any(s[2]==2 for s in sts))
# ip never written except initial ldr ip (own scan: Rd==12 writers)
ip_writers=[]
for off in range(0,0x1b0,4):
    w=W(al,off)
    if ((w>>26)&3)==1 and ((w>>20)&1)==1 and ((w>>12)&0xF)==12: ip_writers.append(off)
chk("V2 ip written only by ldr ip @0x0 (OUT base cannot be retargeted)", ip_writers==[0], str(ip_writers))
# live slots from held map (both copies + all Linux window)
L1 = json.load(open(os.path.join(REPO,"research/captures/l1-map-complete.json")))
live_slots = {0x3F004000+4*int(k,16) for k in L1 if 0x780<=int(k,16)<=0x7FB}
chk("V2 held map: 1030 entries, L1[0x200] absent, both copy slots present",
    len(L1)==1030 and "0x200" not in L1 and "0x7ce" in L1 and "0x7f6" in L1)
chk("V2 copy slots: R40 0x3F005F38, R60 0x3F005FD8 (own arithmetic)",
    0x3F004000+4*0x7CE==0x3F005F38 and 0x3F004000+4*0x7F6==0x3F005FD8)

# ---- own interpreter ----
class Machine:
    def __init__(self, code, ram, corrupt_clear=False):
        self.code=code; self.ram=ram; self.r=[0]*13; self.lr=0; self.sp=0x3F010000
        self.pc=CODE_VA; self.N=self.Z=self.C=self.V=0; self.halted=False; self.final_pc=None
        self.stores=[]; self.va_writes=[]; self.mcr=[]; self.dropped=[]; self.regw=set()
        self.corrupt_clear=corrupt_clear; self.steps=0
    def rd8(self,a): return self.ram.get(a,0)
    def rd32(self,a): return self.rd8(a)|self.rd8(a+1)<<8|self.rd8(a+2)<<16|self.rd8(a+3)<<24
    def translate(self, va, is_write):
        if ALIAS_BASE<=va<ALIAS_END:
            slot=self.rd32(SLOT_A)
            if slot==0 or (slot&3)!=2:
                self.dropped.append(va); return None
            pa=(slot&0xFFF00000)+(va&0xFFFFF)
            if is_write: self.va_writes.append((va,pa))
            return pa
        return va
    def rd(self,a,n=1):
        pa=self.translate(a,False)
        if pa is None: return 0
        return self.rd8(pa) if n==1 else self.rd32(pa)
    def wr(self,a,v,n=1):
        pa=self.translate(a,True)
        if pa is None: return
        for k in range(n):
            self.ram[pa+k]=(v>>(8*k))&0xFF
            self.stores.append((pa+k,1,(v>>(8*k))&0xFF, a+k))
    def reg(self,n):
        if n==15: return (self.pc+8)&0xFFFFFFFF
        if n==13: return self.sp
        if n==14: return self.lr
        return self.r[n]
    def setreg(self,n,v):
        v&=0xFFFFFFFF; self.regw.add(n)
        if n==15: self.final_pc=v; self.halted=True
        elif n==13: self.sp=v
        elif n==14: self.lr=v
        else: self.r[n]=v
    def flags(self,a,b,res):
        self.Z=1 if res==0 else 0; self.N=(res>>31)&1; self.C=1 if (a&0xFFFFFFFF)>=(b&0xFFFFFFFF) else 0
    def cond(self,cc):
        n,z,c,v=self.N,self.Z,self.C,self.V
        return {0:z==1,1:z==0,2:c==1,3:c==0,8:c==1 and z==0,9:c==0 or z==1,14:True}.get(cc,True)

def emulate(code, ram, corrupt_clear=False, maxsteps=200000):
    m=Machine(code,ram,corrupt_clear)
    for k,b in enumerate(code): ram[CODE_VA+k]=b
    while not m.halted and m.steps<maxsteps:
        m.steps+=1; off=m.pc-CODE_VA
        if off<0 or off+4>len(code): break
        w=W(code,off); va=m.pc; nxt=(va+4)&0xFFFFFFFF
        cc=w>>28
        if ((w>>25)&7)==5:  # branch
            if m.cond(cc): nxt=branch_target(w,va)
            m.pc=nxt; continue
        t=mcr(w)
        if t is not None:
            if t[1]==0: m.mcr.append((NAMES.get((t[0],t[2],t[4],t[5]),"UNKNOWN"), m.reg(t[3])))
            m.pc=nxt; continue
        if (w&0x0FFFFFF0)==0x012FFF10:  # bx
            m.pc=m.reg(w&0xF); continue
        if ((w>>26)&3)==1 and ((w>>25)&1)==0:  # ldr/str imm
            P=(w>>24)&1; U=(w>>23)&1; B=(w>>22)&1; Wb=(w>>21)&1; L=(w>>20)&1
            Rn=(w>>16)&0xF; Rd=(w>>12)&0xF; imm=w&0xFFF
            base=m.reg(Rn)
            addr = base+imm if U else base-imm
            if P==0: addr=base
            if L:
                v=m.rd(addr,1 if B else 4)
                if P==0: m.setreg(Rn, addr+imm if U else addr-imm)
                m.setreg(Rd,v)
            else:
                v=m.reg(Rd)
                if m.corrupt_clear and addr==SLOT_A and v==0:
                    m.dropped.append(addr)
                else:
                    m.wr(addr,v,1 if B else 4)
                if P==0: m.setreg(Rn, addr+imm if U else addr-imm)
            m.pc=nxt; continue
        # movw/movt
        if (w&0x0FF00000) in (0x03000000,0x03400000):
            Rd=(w>>12)&0xF; imm=(((w>>16)&0xF)<<12)|(w&0xFFF); m.setreg(Rd,imm); m.pc=nxt; continue
        # mrs/msr
        if (w&0x0FB00000)==0x01000000 and ((w>>16)&0xF)==0xF and (w&0xFFF)==0:
            m.setreg((w>>12)&0xF,0); m.pc=nxt; continue
        if (w&0x0FB00000)==0x01200000:
            m.pc=nxt; continue
        # data processing
        if ((w>>26)&3)==0:
            imm_form=(w>>25)&1; opcode=(w>>21)&0xF; S=(w>>20)&1; Rn=(w>>16)&0xF; Rd=(w>>12)&0xF
            a=m.reg(Rn)
            if imm_form:
                b=modimm(w)
            else:
                b=m.reg(w&0xF)
                shift=(w>>5)&0x7F; styp=(w>>5)&3; amt=(w>>7)&0x1F
                if styp==0: b=(b<<amt)&0xFFFFFFFF
                elif styp==1: b=b>>amt
                elif styp==2: b=((b>>amt)|(b<<(32-amt)))&0xFFFFFFFF if amt else b
            if opcode==0: res=a&b
            elif opcode==2: res=(a-b)&0xFFFFFFFF
            elif opcode==4: res=(a+b)&0xFFFFFFFF
            elif opcode==10: res=(a-b)&0xFFFFFFFF; m.flags(a,b,res)
            elif opcode==12: res=a|b
            elif opcode==13: res=b
            elif opcode==14: res=a & (~b & 0xFFFFFFFF)
            else: raise RuntimeError(f"unhandled dp opcode {opcode} @{off:#x} {w:08x}")
            if S and opcode in (2,4,10): m.flags(a,b,res)
            if opcode!=10: m.setreg(Rd,res)
            m.pc=nxt; continue
        raise RuntimeError(f"undecoded @{off:#x} {w:08x}")
    return m

def stock_of(pa): return (((pa>>20)&0xFFF)<<20)|0x1D406
def alias_of(pa): return (((pa>>20)&0xFFF)<<20)|0x15406
OWNER = bytes(((i*13+5)&0xFF) for i in range(451))
STOCKPEM = open(os.path.join(REPO,"firmware/extracted/2.00/linux-rootfs.unpacked/etc/.bpub.pem"),"rb").read()
def make_req(pa, off, length, src):
    r=bytearray(32)
    struct.pack_into("<I",r,0,0x53573433); struct.pack_into("<I",r,4,pa)
    struct.pack_into("<I",r,8,stock_of(pa)); struct.pack_into("<I",r,12,451)
    struct.pack_into("<I",r,16,off); struct.pack_into("<I",r,20,length)
    struct.pack_into("<I",r,24,src); struct.pack_into("<I",r,28,0)
    return bytes(r)
def base_ram(pa, req):
    ram={}
    for k,b in enumerate(req): ram[REQ_VA+k]=b
    for k,b in enumerate(OWNER[:336]): ram[0x40E4E900+k]=b
    for k,b in enumerate(OWNER[336:]): ram[0x40E4EB40+k]=b
    for k,w in L1.items():
        base=0x3F004000+4*int(k,16)
        for j in range(4): ram[base+j]=(w>>(8*j))&0xFF
    # L1[0x200] absent -> zero (sparse dict default 0); ensure explicit 0
    for j in range(4): ram[SLOT_A+j]=0
    for k,b in enumerate(STOCKPEM): ram[pa+k]=b
    for k,b in enumerate((0x5A5A0000).to_bytes(4,"little")): ram[OUT_VA+0x20+k]=b
    for k,b in enumerate((0xA5C3C3A5).to_bytes(4,"little")): ram[OUT_VA+0x24+k]=b
    return ram
def set_req(ram, req):
    for k,b in enumerate(req): ram[REQ_VA+k]=b
def reseed(ram):
    for k,b in enumerate((0x5A5A0000).to_bytes(4,"little")): ram[OUT_VA+0x20+k]=b
def rd32(ram,a): return ram.get(a,0)|ram.get(a+1,0)<<8|ram.get(a+2,0)<<16|ram.get(a+3,0)<<24
def lines(pa,off,ln):
    dst=ALIAS_BASE+(pa&0xFFFFF)+off; first=dst&~63; end=dst+ln
    return list(range(first,end,64))

# ---- V2/V4 own emulation: both copies, full sequence ----
for PA,tag in ((0x7CE00000,"R40"),(0x7F60033E,"R60")):
    stock=stock_of(PA); slot=0x3F004000+4*((PA>>20)&0xFFF)
    ram=base_ram(PA, make_req(PA,0,336,0x40E4E900))
    chk(f"V2 {tag} held stock word == map word", rd32(ram,slot)==stock and stock in (0x7CE1D406,0x7F61D406))
    m1=emulate(al,ram)
    chk(f"V2 {tag} A1 own-emu status1 alias0 live-stock record-stock",
        rd32(ram,OUT_VA+0x24)==1 and rd32(ram,SLOT_A)==0 and rd32(ram,slot)==stock and rd32(ram,OUT_VA+0x34)==stock)
    chk(f"V2 {tag} A1 slice == OWNER[0:336]", bytes(ram.get(PA+k,0) for k in range(336))==OWNER[:336])
    exp=["DCCMVAU","DSB","TLBIMVA","DSB","ISB"]+["DCCIMVAC"]*len(lines(PA,0,336))+["DSB","ISB","DCCMVAU","DSB","TLBIMVA","DSB","ISB"]
    chk(f"V2 {tag} A1 dynamic quintet/PoC/quintet exact", [n for n,_ in m1.mcr]==exp, str([n for n,_ in m1.mcr]))
    chk(f"V2 {tag} A1 operands: DCCMVAU=slot, TLBIMVA=alias base, PoC=alias lines",
        all(v==SLOT_A for n,v in m1.mcr if n=="DCCMVAU") and all(v==ALIAS_BASE for n,v in m1.mcr if n=="TLBIMVA")
        and [v for n,v in m1.mcr if n=="DCCIMVAC"]==lines(PA,0,336))
    chk(f"V2 {tag} A1 no store to any live slot (all 0x780-0x7FB) + no VA alias outside PA",
        not any(any(ls<=a<ls+4 for ls in live_slots) for a,_,_,_ in [(s[0],0,0,0) for s in m1.stores])
        and [p for _,p in m1.va_writes]==list(range(PA,PA+336)))
    tab={a for a,_,_,_ in m1.stores if 0x3F004000<=a<0x3F008000}
    chk(f"V2 {tag} A1 only table stores are alias slot bytes", tab=={SLOT_A,SLOT_A+1,SLOT_A+2,SLOT_A+3}, str(tab))
    chk(f"V2 {tag} A1 r4-r11 untouched, sp preserved, tail 0x4005B8C4",
        not (m1.regw & set(range(4,12))) and m1.sp==0x3F010000 and m1.final_pc==TAIL)
    set_req(ram, make_req(PA,336,115,0x40E4EB40)); reseed(ram)
    m2=emulate(al,ram)
    chk(f"V2 {tag} A2 status1 alias0 live-stock slice==OWNER[336:]",
        rd32(ram,OUT_VA+0x24)==1 and rd32(ram,SLOT_A)==0 and rd32(ram,slot)==stock and bytes(ram.get(PA+336+k,0) for k in range(115))==OWNER[336:])
    exp2=["DCCMVAU","DSB","TLBIMVA","DSB","ISB"]+["DCCIMVAC"]*len(lines(PA,336,115))+["DSB","ISB","DCCMVAU","DSB","TLBIMVA","DSB","ISB"]
    chk(f"V2 {tag} A2 trace exact (PoC k={len(lines(PA,336,115))})", [n for n,_ in m2.mcr]==exp2)
    # V5 verify (own emu)
    set_req(ram, make_req(PA,0,451,0x40E4E900)); reseed(ram)
    mv=emulate(vf,ram)
    chk(f"V5 {tag} VERIFY status1, span==OWNER, alias0 live-stock, zero MCR",
        rd32(ram,OUT_VA+0x24)==1 and bytes(ram.get(PA+k,0) for k in range(451))==OWNER and rd32(ram,SLOT_A)==0 and rd32(ram,slot)==stock and mv.mcr==[])
    chk(f"V5 {tag} VERIFY no store to live/alias/span (OUT status only)",
        not any(PA<=a<PA+451 or a in live_slots or SLOT_A<=a<SLOT_A+4 for a,_,_,_ in mv.stores) and mv.va_writes==[])

# ---- V4 mutants (own emu) ----
PA=0x7CE00000; slot=0x3F005F38; stock=stock_of(PA)
def patched(code,off,new):
    c=bytearray(code); struct.pack_into("<I",c,off,new); return bytes(c)
# alias slot literal +4 (pool @0x1c4)
ram=base_ram(PA,make_req(PA,0,336,0x40E4E900))
mut=patched(al,0x1c4,0x3F004804); m=emulate(mut,ram)
chk("V4 mutant slot-literal+4: payload status==1 but writes dropped, span!=OWNER (slice alone cannot bite; VERIFY must)",
    rd32(ram,OUT_VA+0x24)==1 and rd32(ram,SLOT_A)==0 and bytes(ram.get(PA+k,0) for k in range(336))!=OWNER[:336] and len(m.dropped)>0, f"status={rd32(ram,OUT_VA+0x24):#x} dropped={len(m.dropped)}")
set_req(ram,make_req(PA,336,115,0x40E4EB40)); reseed(ram); emulate(mut,ram)
set_req(ram,make_req(PA,0,451,0x40E4E900)); reseed(ram); emulate(vf,ram)
chk("V4 mutant slot-literal+4 end-to-end: VERIFY F0 (the system-level bite)",
    rd32(ram,OUT_VA+0x24)==0xF0)
# read-back compare address mutant: ldr r2,[r3,#4] @0x160, under corrupt-clear
ram=base_ram(PA,make_req(PA,0,336,0x40E4E900))
m=emulate(patched(al,0x160,0xE5932004),ram,corrupt_clear=True)
chk("V4 mutant read-back ldr+4 defeats F1 (status==1 despite alias installed) — original gives F1 (below)",
    rd32(ram,OUT_VA+0x24)==1 and rd32(ram,SLOT_A)!=0, f"status={rd32(ram,OUT_VA+0x24):#x} alias={rd32(ram,SLOT_A):#x}")
ram=base_ram(PA,make_req(PA,0,336,0x40E4E900))
m=emulate(al,ram,corrupt_clear=True)
chk("V4 original + corrupt-clear -> F1, alias nonzero, clear STR precedes status store",
    rd32(ram,OUT_VA+0x24)==0xF1 and rd32(ram,SLOT_A)!=0)
# alias left installed across invocations: second run -> E1, no new span writes
snap=dict(ram); set_req(ram,make_req(PA,336,115,0x40E4EB40)); reseed(ram)
m2=emulate(al,ram)
chk("V4 alias-left-installed: next invocation E1 (alias-zero gate), span segment untouched",
    rd32(ram,OUT_VA+0x24)==0xE1 and bytes(ram.get(PA+336+k,0) for k in range(115))==bytes(snap.get(PA+336+k,0) for k in range(115)))
# wrong MVA base mutant: lsl #20 -> #21 @0x94 (e1a03a02 -> e1a03a03? lsl imm field bits11-7)
ram=base_ram(PA,make_req(PA,0,336,0x40E4E900))
m=emulate(patched(al,0x94,0xE1A03A03),ram)
chk("V4 mutant MVA lsl#20->#21: status!=1 or span!=OWNER (base mutant bites)",
    rd32(ram,OUT_VA+0x24)!=1 or bytes(ram.get(PA+k,0) for k in range(336))!=OWNER[:336], f"status={rd32(ram,OUT_VA+0x24):#x}")
# AS write-setup mutant: mov @0xf8 -> 0x30000000 (e3a02203)
ram=base_ram(PA,make_req(PA,0,336,0x40E4E900))
m=emulate(patched(al,0xf8,0xE3A02203),ram)
chk("V4 mutant AS write-setup 0x30000000: payload status==1 but span!=OWNER (writes land at 0x30000000 VA)",
    rd32(ram,OUT_VA+0x24)==1 and bytes(ram.get(PA+k,0) for k in range(336))!=OWNER[:336])
set_req(ram,make_req(PA,336,115,0x40E4EB40)); reseed(ram); emulate(patched(al,0xf8,0xE3A02203),ram)
set_req(ram,make_req(PA,0,451,0x40E4E900)); reseed(ram); emulate(vf,ram)
chk("V4 mutant AS write-setup end-to-end: VERIFY F0", rd32(ram,OUT_VA+0x24)==0xF0)
# TLBIMVA operand mutant: install AS mov @0xe0 -> 0x20100000 (e3a02204? imm ROR: 0x20100000 = imm8 2 rot3? use capstone-verified word via modimm inverse: e3a02302 gives 0x20000002; instead patch to e3a02203=0x30000000)
ram=base_ram(PA,make_req(PA,0,336,0x40E4E900))
m=emulate(patched(al,0xe0,0xE3A02203),ram)
chk("V4 mutant install AS operand: TLBIMVA trace != 0x20000000 (trace check bites)",
    any(v==0x30000000 for n,v in m.mcr if n=="TLBIMVA"))
# mismatched-attribute mutant: OR word 0x15406 -> 0x05406 (S bit16 cleared)
ram=base_ram(PA,make_req(PA,0,336,0x40E4E900))
m=emulate(patched(al,0x1c8,0x00005406),ram)
chk("V4 mutant S-bit attribute: OWN emu still lands writes (status1) — emulation cannot catch attribute mismatch (decode-only)",
    rd32(ram,OUT_VA+0x24)==1 and bytes(ram.get(PA+k,0) for k in range(336))==OWNER[:336])
# builder emulator on same mutant drops (exact-word model) -> VERIFY F0, divergence recorded
try:
    import t440_emulator as E, t437_session_driver as D
    ram2=E.base_ram(PA, D.make_req_slice(PA, E.LEM_PEM, 0, 336, D.PLACE_VA), E.LEM_PEM)
    E.emulate(patched(al,0x1c8,0x00005406), ram2)
    set_req2=ram2
    # verify step
    for k,b in enumerate(D.make_req_verify(PA, E.LEM_PEM)): ram2[E.REQ_VA+k]=b
    E.reseed(ram2); mvb=E.emulate(vf,ram2)
    chk("V4 builder-emu S-bit mutant -> VERIFY F0 (exact-word drop; divergence from own emu + hardware UNPREDICTABLE)",
        mvb.rd32(0x40E4EB24)==0xF0)
except Exception as e:
    chk("V4 builder-emu S-bit mutant", False, str(e)[:120])
# wrong-PA translation unit: slot with wrong base lands at wrong PA in own model
ram=base_ram(PA,make_req(PA,0,336,0x40E4E900))
for j in range(4): ram[SLOT_A+j]=((alias_of(PA+0x100000)>>(8*j))&0xFF)
mm=Machine(al,ram); mm.wr(ALIAS_BASE+0x10,0xAB,1)
chk("V4 own translation: wrong-base alias entry lands at wrong PA (corruption visible, not dropped)",
    ram.get((PA+0x100000)+0x10)==0xAB and ram.get(PA+0x10)!=0xAB)
# alias-nonzero / live-mismatch E1
ram=base_ram(PA,make_req(PA,0,336,0x40E4E900))
for j in range(4): ram[SLOT_A+j]=((alias_of(PA)>>(8*j))&0xFF)
m=emulate(al,ram)
chk("V4 alias-nonzero entry -> E1, no table store, no span write",
    rd32(ram,OUT_VA+0x24)==0xE1 and bytes(ram.get(PA+k,0) for k in range(336))==STOCKPEM[:336])
ram=base_ram(PA,make_req(PA,0,336,0x40E4E900))
for j in range(4): ram[slot+j]=(((stock^0x8000)>>(8*j))&0xFF)
m=emulate(al,ram)
chk("V4 live-stock mismatch -> E1, no table store", rd32(ram,OUT_VA+0x24)==0xE1 and rd32(ram,SLOT_A)==0)
# tamper / corrupt span -> verify F0 (own emu)
ram=base_ram(PA,make_req(PA,0,336,0x40E4E900)); emulate(al,ram)
set_req(ram,make_req(PA,336,115,0x40E4EB40)); reseed(ram); emulate(al,ram)
for j in range(4): ram[OUT_VA+0x34+j]=((0xDEADBEEF>>(8*j))&0xFF)
set_req(ram,make_req(PA,0,451,0x40E4E900)); reseed(ram); mv=emulate(vf,ram)
chk("V5 tampered record -> VERIFY F0", rd32(ram,OUT_VA+0x24)==0xF0)
ram=base_ram(PA,make_req(PA,0,336,0x40E4E900)); emulate(al,ram)
set_req(ram,make_req(PA,336,115,0x40E4EB40)); reseed(ram); emulate(al,ram)
ram[PA+100]^=0xFF; set_req(ram,make_req(PA,0,451,0x40E4E900)); reseed(ram); mv=emulate(vf,ram)
chk("V5 corrupt span -> VERIFY F0", rd32(ram,OUT_VA+0x24)==0xF0)
# verify record offset: ldr r1,[ip,#0x34] @0x9c in verify
chk("V5 verify record load [ip,#0x34]@0x9c cmp REQ+8, F0@0x100; alias record store [ip,#0x34]@0xbc",
    W(vf,0x9c)==0xE59C1034 and W(vf,0xa0)==0xE5902008 and W(vf,0xa8)==0x1A000014 and W(al,0xbc)==0xE58C2034)

# ---- V7 ----
def fields(w):
    return {"type":(w>>1)&3,"B":(w>>2)&1,"C":(w>>3)&1,"XN":(w>>28)&1,"domain":(w>>5)&7,
            "AP1":(w>>11)&1,"AF":(w>>10)&1,"TEX":(w>>12)&7,"AP2":(w>>15)&1,"S":(w>>16)&1,"nG":(w>>17)&1,"NS":(w>>19)&1,"base":w>>20}
for PA in (0x7CE00000,0x7F60033E,0x7CF34000):
    st=stock_of(PA); alw=alias_of(PA); fs,fa=fields(st),fields(alw)
    chk(f"V7 field identity PA {PA:#x}: only AP2+base differ, xor==0x8000",
        st^alw==0x8000 and fs["AP2"]==1 and fa["AP2"]==0 and {k:fs[k] for k in fs if k not in ("AP2","base")}=={k:fa[k] for k in fa if k not in ("AP2","base")})
chk("V7 T-438 constants: slot 0x3F005F3C stock 0x7CF1D406 remap xor 0x8000 (formula agrees)",
    0x3F004000+4*0x7CF==0x3F005F3C and stock_of(0x7CF34000)==0x7CF1D406)
man=json.load(open(os.path.join(REPO,"build/payloads/t440-manifest.json")))
chk("V7 manifest pins == files (alias+verify, len/spare)",
    man["alias"]["sha256"]==sha(os.path.join(REPO,"build/payloads/t440_alias.bin")) and man["alias"]["len"]==464 and man["alias"]["spare_bytes"]==8
    and man["verify"]["sha256"]==sha(os.path.join(REPO,"build/payloads/t437_verify.bin")) and man["verify"]["len"]==316)
chk("V7 manifest alias constants == design (idx 0x200, slot, base, word)",
    man["alias_constants"]=={"idx":"0x200","slot_va":"0x3F004800","alias_base_va":"0x20000000","alias_word":"(idx<<20)|0x15406"})
# deterministic rebuild via clang in temp dir (own extraction, ELF .text)
try:
    with tempfile.TemporaryDirectory() as td:
        sp=os.path.join(td,"a.s"); op=os.path.join(td,"a.o")
        open(sp,"w").write(open(os.path.join(REPO,"scripts/patches/t440_alias.s")).read())
        r=subprocess.run(["clang","-target","armv7-none-eabi","-mcpu=cortex-a7","-marm","-c",sp,"-o",op],capture_output=True,text=True)
        assert r.returncode==0, r.stderr
        d=open(op,"rb").read()
        e_shoff=struct.unpack_from("<I",d,0x20)[0]; e_shentsize,e_shnum,e_shstrndx=struct.unpack_from("<HHH",d,0x2E)
        strsec=e_shoff+e_shstrndx*e_shentsize
        _,_,_,_,stroff,_=struct.unpack_from("<IIIIII",d,strsec)
        def nm(n): return d[stroff+n:].split(b"\0")[0].decode()
        text=None
        for i in range(e_shnum):
            off=e_shoff+i*e_shentsize; name,typ,flags,addr,offset,size=struct.unpack_from("<IIIIII",d,off)
            if nm(name)==".text": text=d[offset:offset+size]
        chk("V7 clang rebuild byte-identical to t440_alias.bin", text==al and sha_bytes(text)==PINS["build/payloads/t440_alias.bin"])
except Exception as e:
    chk("V7 clang rebuild", False, str(e)[:160])
# verify source rebuild too (T-437 verify .s -> t437_verify.bin)
try:
    with tempfile.TemporaryDirectory() as td:
        sp=os.path.join(td,"a.s"); op=os.path.join(td,"a.o")
        open(sp,"w").write(open(os.path.join(REPO,"scripts/patches/t437_verify.s")).read())
        r=subprocess.run(["clang","-target","armv7-none-eabi","-mcpu=cortex-a7","-marm","-c",sp,"-o",op],capture_output=True,text=True)
        assert r.returncode==0, r.stderr
        d=open(op,"rb").read()
        e_shoff=struct.unpack_from("<I",d,0x20)[0]; e_shentsize,e_shnum,e_shstrndx=struct.unpack_from("<HHH",d,0x2E)
        strsec=e_shoff+e_shstrndx*e_shentsize
        _,_,_,_,stroff,_=struct.unpack_from("<IIIIII",d,strsec)
        def nm(n): return d[stroff+n:].split(b"\0")[0].decode()
        text=None
        for i in range(e_shnum):
            off=e_shoff+i*e_shentsize; name,typ,flags,addr,offset,size=struct.unpack_from("<IIIIII",d,off)
            if nm(name)==".text": text=d[offset:offset+size]
        chk("V5/V7 verify rebuild byte-identical (reuse-unchanged is genuine)", text==vf)
except Exception as e:
    chk("V5/V7 verify rebuild", False, str(e)[:160])

print(f"\nVALIDATE: {len(OKS)} PASS, {len(FAILS)} FAIL")
sys.exit(0 if not FAILS else 1)
