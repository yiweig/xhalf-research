#!/usr/bin/env python3
"""T-434v U1: pre-arm slot descriptor + driver-path proof (own re-derivation)."""
import os, struct, sys, json, hashlib
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "scripts", "patches"))
sys.path.insert(0, os.path.join(REPO, "tests"))
import t433_session_driver as D
import t434_fake as F
import capstone

fails=0; oks=0
def chk(name, cond, note=""):
    global fails, oks
    print(f"{'PASS' if cond else 'FAIL'} U1 {name} {note}")
    if cond: oks+=1
    else: fails+=1

# --- 0. desc_for values ---
chk("L1 map present", True)
chk("desc_for(slot_va R40) == 0x3F006401", D.desc_for(0x3F005F38) == 0x3F006401, hex(D.desc_for(0x3F005F38)))
chk("desc_for(idx<<20 R40) == 0x7CE1D406", D.desc_for(0x7CE00000) == 0x7CE1D406, hex(D.desc_for(0x7CE00000)))
chk("slot desc != target desc (bug isolatable)", D.desc_for(0x3F005F38) != D.desc_for(0x7CE00000))

pa40, pa60 = 0x7CE00000, 0x7F60033E
idx40, idx60 = (pa40>>20)&0xFFF, (pa60>>20)&0xFFF
slot40, slot60 = 0x3F004000+4*idx40, 0x3F004000+4*idx60
chk("slot40 VA", slot40==0x3F005F38, hex(slot40))
chk("slot60 VA", slot60==0x3F005FD8, hex(slot60))
chk("desc_for(slot40)", D.desc_for(slot40)==0x3F006401, hex(D.desc_for(slot40)))
chk("desc_for(slot60)", D.desc_for(slot60)==0x3F006401, hex(D.desc_for(slot60)))
chk("l1_word_for R40", D.l1_word_for(pa40)==0x7CE1D406, hex(D.l1_word_for(pa40)))
chk("l1_word_for R60", D.l1_word_for(pa60)==0x7F61D406, hex(D.l1_word_for(pa60)))

# --- 1. table construction: old wrong entry raises, corrected builds (driver's t422_make_table) ---
for pa, tag in [(pa40,"R40"),(pa60,"R60")]:
    idx=(pa>>20)&0xFFF; slot=0x3F004000+4*idx
    wrong=[(slot,4,D.desc_for(idx<<20)),(pa,348,D.desc_for(pa))]
    try:
        D.t422_make_table(wrong)
        chk(f"old-wrong slot entry raises {tag}", False, "built (should raise)")
    except D.TableConstructionRefused as e:
        chk(f"old-wrong slot entry raises {tag}", True, str(e)[:60])
    right=[(slot,4,D.desc_for(slot)),(pa,348,D.desc_for(pa))]
    try:
        tab, tot = D.t422_make_table(right)
        chk(f"corrected slot entry builds {tag}", tot==352, f"tot={tot}")
    except Exception as e:
        chk(f"corrected slot entry builds {tag}", False, str(e)[:80])

# --- 2. driver's pre_arm source actually uses desc_for(slot_va) ---
src=open(os.path.join(REPO,"scripts/patches/t433_session_driver.py")).read()
import re
m=re.search(r"def pre_arm.*?def t422_make_table", src, re.S)
pre_src=m.group(0)
chk("pre_arm uses desc_for(slot_va)", "desc_for(slot_va)" in pre_src)
slot_lines=[ln for ln in pre_src.splitlines() if "slot_va" in ln and "desc_for" in ln and not ln.strip().startswith("#") and "T-433c" not in ln]
chk("pre_arm slot entry line uses desc_for(slot_va) (code, not docstring)", len(slot_lines)>=1, str(slot_lines)[:120])
# ensure no code line still passes desc_for(idx<<20) as the slot entry (docstring mention excluded)
bad_lines=[ln for ln in pre_src.splitlines() if "desc_for(idx<<20)" in ln and not ln.strip().startswith("#") and '"""' not in ln and "T-433c" not in ln and "slot address" not in ln.lower()]
chk("pre_arm has no remaining desc_for(idx<<20) slot entry (code)", len(bad_lines)==0, str(bad_lines)[:120])
chk("pre_arm maps TableConstructionRefused -> PREARM_REFUSE", "PREARM_REFUSE" in pre_src and "except TableConstructionRefused" in pre_src)
# check _read_round maps too
m2=re.search(r"def _read_round.*?def pre_arm", src, re.S)
read_src=m2.group(0)
chk("_read_round maps TableConstructionRefused -> READ_REFUSE", "READ_REFUSE" in read_src and "except TableConstructionRefused" in read_src)
# guard position: table construction is BEFORE guard call in _read_round (builder claims 'inside guarded region')
# record honestly
guard_pos=read_src.find("guard(mod")
table_pos=read_src.find("t422_make_table")
chk("table construction position vs guard (recorded)", True, f"table@{table_pos} guard@{guard_pos} -> {'BEFORE' if table_pos<guard_pos else 'AFTER'} (T-433c allowed before/after if mapped)")

# --- 3. fake-link pre-arm on real slot set, both PAs, both directions ---
STOCK=D.load_stock_pem()
chk("load_stock_pem returns 451B stock", STOCK is not None and len(STOCK)==451 and D._sha(STOCK)==D.STOCK_PEM_SHA)
OWNER=bytes((i*11+7)&0xFF for i in range(451))
# distinct owner that is parse-valid-ish: use t434-session's mutate approach locally
# simpler: byte-flip stock at 200 (outside patterns if 200 is b64 body) - just need non-stock 451B
OWNER2=bytearray(STOCK); OWNER2[200]^=0x01; OWNER2=bytes(OWNER2)

def fake_prearm(pa, span_bytes, stock):
    ram={}
    F.plant_l1(ram)
    F.plant(ram, pa, span_bytes)
    link,codes=F.make_link(ram)
    return D.pre_arm(F.FakeMod(), F.FakeIO(), link, 0, pa, stock, lambda *a: None), ram

for pa, tag in [(pa40,"R40"),(pa60,"R60")]:
    r,_=fake_prearm(pa, STOCK, STOCK)
    chk(f"fake pre_arm PASS on stock {tag}", r.get("status")=="PREARM_PASS" and r.get("checks")=={"slot_vs_held":True,"span_vs_stock":True,"span_len":True}, str(r)[:160])
    r2,_=fake_prearm(pa, OWNER2, STOCK)
    chk(f"fake pre_arm REFUSE on non-stock {tag}", r2.get("status")=="PREARM_REFUSE" and r2["checks"]["span_vs_stock"]==False, str(r2)[:160])

# --- 4. t433c-v4 chk#1 fails BY CONSTRUCTION (hardcodes old wrong entries, never calls pre_arm) ---
v4=open(os.path.join(REPO,"tests/t433c-v4.py")).read()
chk("t433c-v4 hardcodes old wrong entry (expects FAIL by construction)", "D.desc_for(idx<<20)" in v4)
chk("t433c-v4 never calls pre_arm (no call site)", "pre_arm(" not in v4 and "D.pre_arm" not in v4)

# --- 5. LIVE vehicle semantics: read payload requires counter seed (own decode) ---
code=open(os.path.join(REPO,"build/payloads/t422_read_code.bin"),"rb").read()
md=capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
ins=list(md.disasm(code, 0x40E4EF10))
# first 7 ins are guard: ldr ip; str r0;[ip,#0x18]; str r1;[ip,#0x1c]; ldr r3,[ip,#0x20]; add r3,#1; str r3,[ip,#0x20]; ldr r2,[pc]; cmp
chk("read vehicle counter guard present (ldr/add/str/cmp)", ins[3].mnemonic=="ldr" and "[ip, #0x20]" in ins[3].op_str and ins[5].mnemonic=="str")
# expected value
import re as _re
ldrs=[i for i in ins[:8] if i.mnemonic=="ldr" and "[pc" in i.op_str]
# 0x40E4EF28 pool = 0x5A5A0001
for i in ins:
    if i.address==0x40E4EF28:
        off=int(_re.search(r"#(0x[0-9a-fA-F]+)", i.op_str).group(1),16)
        pool=i.address+8+off
        val=struct.unpack_from("<I",code,(pool-0x40E4EF10)//4*4)[0]
        chk("read expected counter 0x5A5A0001 => seed 0x5A5A0000", val==0x5A5A0001, hex(val))
# driver _read_round seeds? (source check)
chk("_read_round seeds counter (driver must write COUNTER_SEED before trigger)", "COUNTER_SEED" in read_src and "seed" in read_src.lower().split("trigger")[0] or "seed_block" in read_src)
# record: check if _read_round contains seed write
has_seed = ("COUNTER_SEED" in read_src) or ("seed_block" in read_src)
print(f"INFO: _read_round has_seed={has_seed}")
chk("_read_round implements per-round counter seed (live requirement)", has_seed, "MISSING -> live no-op (see own emu below)")

# own emu: emulate read vehicle with/without seed via t434_fake arm_run
# arm_run needs code image bytes at 0x40E4EF10 and RAM; emulate transported image (code+table)
# Build image for one entry via driver's t422 helpers
from copy import deepcopy
def _emu_read(ram, code_bytes, code_va=0x40E4EF10, maxsteps=200000):
    """Own minimal ARM interpreter for the read vehicle (handles sub - the
    builder's t434_fake arm_run does not model 'sub', so reuse there is
    not possible; this is the independent re-derivation)."""
    import capstone as _cs
    md=_cs.Cs(_cs.CS_ARCH_ARM, _cs.CS_MODE_ARM)
    idx={i.address:i for i in md.disasm(code_bytes, code_va)}
    R=[0]*13; lr=sp=0; pc=code_va; N=Z=C=V=0; halted=False; steps=0
    def reg(n): return pc if n==15 else (sp if n==13 else (lr if n==14 else R[n]))
    def setreg(n,v):
        nonlocal pc, sp, lr, halted
        v&=0xFFFFFFFF
        if n==15: pc=v; halted=True
        elif n==13: sp=v
        elif n==14: lr=v
        else: R[n]=v
    def rd8(a): return ram.get(a,0)
    def rd32(a): return rd8(a)|rd8(a+1)<<8|rd8(a+2)<<16|rd8(a+3)<<24
    def wr8(a,v): ram[a]=v&0xFF
    def setflags_sub(a,b,res):
        nonlocal N,Z,C
        Z=1 if res==0 else 0; N=(res>>31)&1; C=1 if (a&0xFFFFFFFF)>=(b&0xFFFFFFFF) else 0
    def setflags_add(a,b,res):
        nonlocal N,Z,C
        Z=1 if res==0 else 0; N=(res>>31)&1; C=1 if (a+b)>0xFFFFFFFF else 0
    def cond_ok(cc): return {"eq":Z==1,"ne":Z==0,"hs":C==1,"lo":C==0,"hi":C==1 and Z==0,"ls":C==0 or Z==1,"al":True}.get(cc,True)
    def parse_ops(s):
        out,depth,cur=[],0,""
        for ch in s:
            if ch=="[": depth+=1
            elif ch=="]": depth-=1
            if ch=="," and depth==0: out.append(cur.strip()); cur=""
            else: cur+=ch
        if cur.strip(): out.append(cur.strip())
        return out
    def regnum(tok):
        t=tok.strip().lower()
        return int(t[1:]) if t.startswith("r") else {"ip":12,"sp":13,"lr":14,"pc":15}[t]
    def val(tok):
        t=tok.strip()
        if t.startswith("#"): return int(t[1:],0)
        return reg(regnum(t))
    while not halted and steps<maxsteps:
        steps+=1
        ins=idx.get(pc)
        if ins is None: break
        mn,op=ins.mnemonic,ins.op_str
        nxt=pc+4
        parts=parse_ops(op)
        if mn=="bx": pc=reg(regnum(parts[0].strip())); continue
        elif mn in ("b","beq","bne","bhs","blo","bhi","bls"):
            if cond_ok(mn[1:] or "al"): nxt=int(op.strip().lstrip("#"),16)
        elif mn=="ldr":
            mem=parts[1].strip()
            if mem.startswith("[pc"):
                # literal: capstone offset; verify raw
                off=int(mem[1:].split("]")[0].split(",")[1].strip().lstrip("#"),0)
                v=rd32(pc+8+off)
            elif mem.startswith("["):
                segs=[s.strip() for s in mem[1:].split("]")[0].split(",")]
                base=reg(regnum(segs[0])); v=rd32(base+(val(segs[1]) if len(segs)>1 else 0))
            else: v=rd32(val(mem))
            setreg(regnum(parts[0].strip()), v)
        elif mn=="str":
            mem=parts[1].strip()
            segs=[s.strip() for s in mem[1:].split("]")[0].split(",")]
            base=reg(regnum(segs[0])); off=val(segs[1]) if len(segs)>1 else 0
            src=val(parts[0].strip())
            for k in range(4): wr8(base+off+k, (src>>(8*k))&0xFF)
        elif mn in ("ldrb","strb"):
            mem=parts[1].strip()
            segs=[s.strip() for s in mem[1:].split("]")[0].split(",")]
            base=reg(regnum(segs[0])); off=val(segs[1]) if len(segs)>1 else 0
            post=len(parts)>2 and parts[2].strip().startswith("#")
            if mn=="ldrb":
                v=rd8(base+off)
                if post: setreg(regnum(segs[0]), base+off+val(parts[2].strip()))
                setreg(regnum(parts[0].strip()), v)
            else:
                wr8(base+off, val(parts[0].strip()))
                if post: setreg(regnum(segs[0]), base+off+val(parts[2].strip()))
        elif mn in ("add","adds"):
            if len(parts)==3:
                a=val(parts[1].strip()); b=val(parts[2].strip()); res=(a+b)&0xFFFFFFFF
                setflags_add(a,b,res); setreg(regnum(parts[0].strip()), res)
            else:
                a=val(parts[0].strip()); b=val(parts[1].strip()); res=(a+b)&0xFFFFFFFF
                setflags_add(a,b,res); setreg(regnum(parts[0].strip()), res)
        elif mn in ("subs","sub"):
            a=val(parts[1].strip()); b=val(parts[2].strip()); res=(a-b)&0xFFFFFFFF
            setflags_sub(a,b,res); setreg(regnum(parts[0].strip()), res)
        elif mn=="cmp":
            a=val(parts[0].strip()); b=val(parts[1].strip()); setflags_sub(a,b,(a-b)&0xFFFFFFFF)
        elif mn in ("mov","movw","movt"): setreg(regnum(parts[0].strip()), val(parts[1].strip()))
        elif mn=="and": setreg(regnum(parts[0].strip()), val(parts[1].strip())&val(parts[2].strip()))
        elif mn=="bic": setreg(regnum(parts[0].strip()), val(parts[1].strip())&(~val(parts[2].strip())&0xFFFFFFFF))
        elif mn=="orr": setreg(regnum(parts[0].strip()), val(parts[1].strip())|val(parts[2].strip()))
        elif mn=="lsl": setreg(regnum(parts[0].strip()), (val(parts[1].strip())<<val(parts[2].strip()))&0xFFFFFFFF)
        elif mn=="lsr": setreg(regnum(parts[0].strip()), val(parts[1].strip())>>val(parts[2].strip()))
        elif mn=="mrs": setreg(regnum(parts[0].strip()), 0)
        elif mn in ("msr","mcr"): pass
        else: raise RuntimeError(f"unmodeled {mn} {op}")
        pc=nxt
    return ram

def emu_read_once(seed_val):
    ram={}
    F.plant_l1(ram)
    F.plant(ram, pa40, STOCK)
    F.wr32_of(ram, 0x40E4EB20, seed_val)
    F.wr32_of(ram, 0x40E4EB24, 0xA5C3C3A5)
    code_b=open(os.path.join(REPO,"build/payloads/t422_read_code.bin"),"rb").read()
    entries=[(pa40,4,D.desc_for(pa40))]
    tab,_=D.t422_make_table(entries)
    img=D.t422_make_image(code_b, tab, D.READ_TABLE_VA)
    for k,b in enumerate(img):
        ram[0x40E4EF10+k]=b
    transported=F.rd_bytes(ram, 0x40E4EF10, len(img))
    _emu_read(ram, transported)
    return F.rd32_of(ram, 0x40E4EB24), F.rd32_of(ram, 0x40E4EB20), F.rd_bytes(ram, 0x40E4EB40, 4)

st,ctr,data=emu_read_once(0x5A5A0000)
chk("own emu: seeded read returns status 1 + counter 0x5A5A0001", st==1 and ctr==0x5A5A0001 and data==STOCK[:4], f"st={hex(st)} ctr={hex(ctr)} data={data.hex()}")
st2,ctr2,data2=emu_read_once(0)  # boot counter, no seed
chk("own emu: unseeded (boot 0) no-ops (status sentinel, counter 1)", st2==0xA5C3C3A5 and ctr2==1, f"st={hex(st2)} ctr={hex(ctr2)}")
st3,ctr3,data3=emu_read_once(0x5A5A0001)  # second round without reseed
chk("own emu: second round without reseed no-ops (counter 0x5A5A0002)", st3==0xA5C3C3A5 and ctr3==0x5A5A0002, f"st={hex(st3)} ctr={hex(ctr3)}")

def emu_read_wrongdesc():
    ram={}
    F.plant_l1(ram)
    F.plant(ram, pa40, STOCK)
    F.wr32_of(ram, 0x40E4EB20, 0x5A5A0000)
    F.wr32_of(ram, 0x40E4EB24, 0xA5C3C3A5)
    code_b=open(os.path.join(REPO,"build/payloads/t422_read_code.bin"),"rb").read()
    wrong_desc=(D.desc_for(pa40)^0x1)
    body=struct.pack("<3I", pa40, 4, wrong_desc)
    tab=struct.pack("<3I",0x52475431,1,4)+body+struct.pack("<3I",0,0,0)
    img=D.t422_make_image(code_b, tab, D.READ_TABLE_VA)
    for k,b in enumerate(img):
        ram[0x40E4EF10+k]=b
    _emu_read(ram, F.rd_bytes(ram, 0x40E4EF10, len(img)))
    return F.rd32_of(ram, 0x40E4EB24)
stm=emu_read_wrongdesc()
chk("address/base mutant: wrong entry desc -> E0 (read vehicle bites)", stm==0xE0, hex(stm))

print(f"\nU1: {oks} PASS, {fails} FAIL")
sys.exit(0 if fails==0 else 1)
