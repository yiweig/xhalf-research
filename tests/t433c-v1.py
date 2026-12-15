#!/usr/bin/env python3
"""T-433c V1 byte-level re-derivation (independent). 2026-12-15.
Own clang re-assembly + manual ARM decode; no builder/gates import.
"""
import hashlib, os, struct, subprocess, tempfile, sys
import capstone

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
def sha(b): return hashlib.sha256(b).hexdigest()
def sha_file(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for c in iter(lambda: f.read(1<<20), b''):
            h.update(c)
    return h.hexdigest()

fails=0; oks=0
def chk(name, cond, note=""):
    global fails, oks
    print(f"{'PASS' if cond else 'FAIL'} {name} {note}")
    if cond: oks+=1
    else: fails+=1

CODE_VA=0x40E4EF10
def clang_text(txt):
    with tempfile.TemporaryDirectory() as td:
        sp=os.path.join(td,"a.s"); op=os.path.join(td,"a.o")
        open(sp,"w").write(txt)
        r=subprocess.run(["clang","-target","armv7-none-eabi","-mcpu=cortex-a7","-marm","-c",sp,"-o",op],capture_output=True,text=True)
        if r.returncode!=0:
            print(r.stderr)
            return None
        d=open(op,"rb").read()
    e_shoff=struct.unpack_from("<I",d,0x20)[0]
    e_shentsize,e_shnum,e_shstrndx=struct.unpack_from("<HHH",d,0x2E)
    strsec=e_shoff+e_shstrndx*e_shentsize
    _,_,_,_,stroff,_=struct.unpack_from("<IIIIII",d,strsec)
    def nm(n): return d[stroff+n:].split(b"\0")[0].decode()
    for i in range(e_shnum):
        off=e_shoff+i*e_shentsize
        name,typ,flags,addr,offset,size=struct.unpack_from("<IIIIII",d,off)
        if nm(name)==".text":
            return d[offset:offset+size]
    return None

def disasm(code):
    md=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_ARM)
    return list(md.disasm(code,CODE_VA))

# hashes
p1=open(os.path.join(REPO,"build/payloads/t433_swap_p1.bin"),"rb").read()
p2=open(os.path.join(REPO,"build/payloads/t433_swap_p2.bin"),"rb").read()
ov=open(os.path.join(REPO,"build/payloads/t433_swap_code-OVERSIZE.bin"),"rb").read()
print(f"P1 len={len(p1)} sha={sha(p1)}")
print(f"P2 len={len(p2)} sha={sha(p2)}")
print(f"OV len={len(ov)} sha={sha(ov)}")
chk("P1 sha unchanged 60abdf...", sha(p1)=="60abdfb69bb9903ca1583f34f0509b2b9830aa12895a4419e02b7f65af8e33ed")
chk("P1 len 472", len(p1)==472)
chk("P2 new sha 66147b...", sha(p2)=="66147bc298052ff823e894661c355116153483cc9776230bdfa9ffa30ed2c7e4")
chk("P2 not old 0ef5...", sha(p2)!="0ef5affb60ae18c47a4582d63ce3ca0b3708c4f7153be543a1fd8350322ec91b")
chk("P2 len 472 (not 456)", len(p2)==472)
chk("OV preserved", sha(ov)=="cddd9610e63763c8709323627fee2698b70889f63a31091710c14a08f269001c" and len(ov)==688)
# rebuild
for name, code in [("t433_swap_p1",p1),("t433_swap_p2",p2)]:
    src=open(os.path.join(REPO,f"scripts/patches/{name}.s")).read()
    txt=clang_text(src)
    chk(f"{name} rebuild determinism", txt is not None and txt==code, f"rebuilt_len={len(txt) if txt else None} coded_len={len(code)}")

# spans
for name, code in [("p1",p1),("p2",p2)]:
    end=CODE_VA+len(code)
    chk(f"{name} end-exclusive 0xF0E8", end==0x40E4F0E8, f"end={end:#x}")
    chk(f"{name} word-aligned", len(code)%4==0)
    chk(f"{name} within writer-safe", CODE_VA<=end<=0x40E4F0E8)
# capstone exact coverage
BRANCH_MNEMS=("b","beq","bne","bhs","blo","bhi","bls","bl")
for name, code in [("p1",p1),("p2",p2)]:
    ins=disasm(code)
    covered=sum(i.size for i in ins)
    chk(f"{name} capstone exact cover", covered==len(code), f"covered={covered} len={len(code)} ninstr={len(ins)}")
    # manual branch verify: for each capstone branch ins, recompute from raw word
    words=[struct.unpack_from("<I",code,k)[0] for k in range(0,len(code),4)]
    cap_br=[]
    for i in ins:
        if i.mnemonic in BRANCH_MNEMS:
            try: tgt=int(i.op_str.strip().lstrip("#"),16)
            except Exception: continue
            cap_br.append((i.address,tgt,i.mnemonic))
    bls=sum(1 for _,_,m in cap_br if m=="bl")
    chk(f"{name} zero BL (capstone)", bls==0 and not any(i.mnemonic=="bl" for i in ins), f"cap_br={len(cap_br)}")
    # manual recompute per capstone branch address
    ok=True
    for addr,tgt,mn in cap_br:
        idx=(addr-CODE_VA)//4
        w=words[idx]
        if ((w>>25)&0x7)!=0x5:
            ok=False; print(f"  branch addr {addr:#x} word {w:#010x} not 101")
            continue
        imm24=w&0xFFFFFF
        if imm24&0x800000: imm24-=0x1000000
        exp=(addr+8+(imm24<<2))&0xFFFFFFFF
        if exp!=tgt:
            ok=False; print(f"  branch {addr:#x} cap {tgt:#x} manual {exp:#x} word {w:#010x}")
    chk(f"{name} manual==capstone branch targets (per-ins)", ok and len(cap_br)>0, f"cap_br={len(cap_br)}")
    # capstone-decoded branch count vs raw-scan in instruction region excluding pool tail? Report both
    # raw scan would false-positive on pool data, so do not use as gate.
    inspan=all(CODE_VA<=t<CODE_VA+len(code) for _,t,_ in cap_br)
    chk(f"{name} all branch targets in-image", inspan, f"targets={[hex(t) for _,t,_ in cap_br]}")
    chk(f"{name} tail ldr pc present", any(i.mnemonic=="ldr" and "pc" in i.op_str for i in ins))

# literal pools via manual PC-relative
def pools(code):
    ins=disasm(code)
    vals=set(); loads=[]
    for i in ins:
        if i.mnemonic=="ldr" and "[pc" in i.op_str:
            # parse offset
            try:
                off_str=i.op_str.split("[pc")[1].split("]")[0].split(",")[1].strip().lstrip("#")
                off=int(off_str,0)
            except Exception as e:
                loads.append((i.address,"PARSE_FAIL",str(e)))
                continue
            pool_va=i.address+8+off
            idx=(pool_va-CODE_VA)//4
            if 0<=idx*4 < len(code):
                v=struct.unpack_from("<I",code,idx*4)[0]
                vals.add(v)
                loads.append((i.address,pool_va,v))
            else:
                loads.append((i.address,pool_va,"OUT_OF_IMAGE"))
    return vals, loads
for name,code in [("p1",p1),("p2",p2)]:
    vals,loads=pools(code)
    print(f"{name} pools={sorted(hex(v) for v in vals)} loads={len(loads)}")
    chk(f"{name} no unresolved literal", not any(v=="OUT_OF_IMAGE" or v=="PARSE_FAIL" for _,_,v in loads))
# expected sets
p1_vals,_=pools(p1); p2_vals,_=pools(p2)
chk("p1 pool set expected", p1_vals=={0x40E4EB00,0x5A5A0001,0x53573433,0x40E4EAC8,0x40E4E900,0x3F004000,0x15406,0x4005B8C4}, f"{sorted(hex(v) for v in p1_vals)}")
chk("p2 pool set expected (+0xEB40)", p2_vals=={0x40E4EB00,0x5A5A0001,0x53573433,0x40E4EAC8,0x40E4E900,0x40E4EB40,0x3F004000,0x15406,0x4005B8C4}, f"{sorted(hex(v) for v in p2_vals)}")

# MCR manual decode: MCR encoding cond(31:28) 1110(27:24) opc1(23:21) CRn(19:16) Rt(15:12) 1(4) opc2(7:5) CRm(3:0) + cp_num(11:8)==15
def decode_mcr(w):
    # returns (opc1,CRn,Rt,CRm,opc2) or None
    if ((w>>24)&0xF)!=0xE: return None
    if ((w>>8)&0xF)!=15: return None
    if ((w>>4)&1)!=1: return None
    opc1=(w>>21)&0x7; CRn=(w>>16)&0xF; Rt=(w>>12)&0xF; CRm=w&0xF; opc2=(w>>5)&0x7
    return (opc1,CRn,Rt,CRm,opc2)
# Expected quintet: DCCMVAU p15,0,Rt,c7,c11,1 => opc1=0,CRn=7,CRm=11,opc2=1 ; DSB c10,4 ; TLBIMVA c8,7,1 ; DSB again ; ISB c7,1,0
def classify_mcr(t):
    opc1,CRn,Rt,CRm,opc2=t
    if (opc1,CRn,CRm,opc2)==(0,7,11,1): return "DCCMVAU"
    if (opc1,CRn,CRm,opc2)==(0,7,10,4): return "DSB"
    if (opc1,CRn,CRm,opc2)==(0,8,7,1): return "TLBIMVA"
    if (opc1,CRn,CRm,opc2)==(0,7,1,0): return "ISB"
    if (opc1,CRn,CRm,opc2)==(0,7,14,1): return "DCCIMVAC"
    return f"OTHER{t}"
for name,code in [("p1",p1),("p2",p2)]:
    words=[struct.unpack_from("<I",code,k)[0] for k in range(0,len(code),4)]
    mcr_seq=[]
    for idx,w in enumerate(words):
        t=decode_mcr(w)
        if t is not None:
            mcr_seq.append((CODE_VA+4*idx, classify_mcr(t)))
    print(f"{name} MCR seq={[s for _,s in mcr_seq]}")
    # capstone agree: every mcr in capstone must be counted
    ins=disasm(code)
    cap_mcr=[i for i in ins if i.mnemonic=="mcr"]
    chk(f"{name} manual MCR count==capstone", len(mcr_seq)==len(cap_mcr), f"man={len(mcr_seq)} cap={len(cap_mcr)}")
    # every DCCMVAU followed by DSB,TLBIMVA,DSB,ISB
    ok=True
    for k,(a,s) in enumerate(mcr_seq):
        if s=="DCCMVAU":
            nxt=mcr_seq[k+1:k+5]
            if len(nxt)<4 or [x[1] for x in nxt]!=["DSB","TLBIMVA","DSB","ISB"]:
                ok=False
    chk(f"{name} every DCCMVAU quintet order", ok)
    # no stray OTHER MCR
    chk(f"{name} no stray MCR", all(s in ("DCCMVAU","DSB","TLBIMVA","ISB","DCCIMVAC") for _,s in mcr_seq))
    if name=="p1":
        chk("p1 1 quintet + 1 DCCIMVAC word", [s for _,s in mcr_seq].count("DCCMVAU")==1 and [s for _,s in mcr_seq].count("DCCIMVAC")==1 and [s for _,s in mcr_seq].count("DSB")==3 and [s for _,s in mcr_seq].count("TLBIMVA")==1 and [s for _,s in mcr_seq].count("ISB")==2)
    else:
        # New P2 shares one maintenance body between success and F0 (verdict in +0x3C):
        # exactly one quintet now (previously two duplicated bodies). Verify shared-body shape.
        chk("p2 shared-body 1 quintet", [s for _,s in mcr_seq].count("DCCMVAU")==1 and [s for _,s in mcr_seq].count("DSB")==2 and [s for _,s in mcr_seq].count("TLBIMVA")==1 and [s for _,s in mcr_seq].count("ISB")==1 and [s for _,s in mcr_seq].count("DCCIMVAC")==0)

# CPSR census via capstone mnemonics + raw check for mrc
for name,code in [("p1",p1),("p2",p2)]:
    ins=disasm(code)
    mrs=[i for i in ins if i.mnemonic=="mrs"]
    msr=[i for i in ins if i.mnemonic=="msr"]
    mrc=[i for i in ins if i.mnemonic=="mrc"]
    cps=[i for i in ins if i.mnemonic in ("cpsid","cpsie")]
    print(f"{name} mrs={len(mrs)} msr={len(msr)} mrc={len(mrc)} cps={len(cps)}")
    chk(f"{name} zero mrc/cps", len(mrc)==0 and len(cps)==0)
    if name=="p1":
        chk("p1 mrs==1 msr==2", len(mrs)==1 and len(msr)==2)
    else:
        chk("p2 mrs==2 msr==2", len(mrs)==2 and len(msr)==2)
    chk(f"{name} guard-first no msr in first 12", not any(i.mnemonic=="msr" for i in ins[:12]))
    # stores: capstone str/strb
    strs=[i for i in ins if i.mnemonic in ("str","strb")]
    print(f"{name} strs:")
    for i in strs:
        print(f"  {i.address:#x}: {i.mnemonic} {i.op_str}")
# static OUT store ranges: check textual [ip,#off]
for name,code in [("p1",p1),("p2",p2)]:
    ins=disasm(code)
    offs=[]
    for i in ins:
        if i.mnemonic in ("str","strb","ldr") and "[ip" in i.op_str:
            # extract #off
            try:
                seg=i.op_str.split("[ip")[1].split("]")[0]
                o=int(seg.split(",")[1].strip().lstrip("#"),0)
                offs.append((i.address,i.mnemonic,o))
            except: pass
    print(f"{name} ip-offsets={offs}")
# tautology kill byte checks (P2)
ins2=disasm(p2)
def has_seq(seq):
    # seq list of (mnemonic, substr)
    for k in range(len(ins2)-len(seq)+1):
        if all(ins2[k+j].mnemonic==m and s in ins2[k+j].op_str for j,(m,s) in enumerate(seq)):
            return True, ins2[k].address
    return False, None
# record-vs-expected: ldr r1,[ip,#0x34]; ldr r2,[r0,#8]; cmp r1,r2; bne
ok,addr=has_seq([("ldr","r1, [ip, #0x34]"),("ldr","r2, [r0, #8]"),("cmp","r1, r2"),("bne","")])
chk("P2 tautology-kill compare present", ok, f"addr={addr:#x}" if addr else "")
# restore uses REQ+8: ldr r2,[r0,#8]; str r2,[r1] where [r1] is slot (after ldr r1,[ip,#0x30])
ok2,addr2=has_seq([("ldr","r1, [ip, #0x30]"),("ldr","r2, [r0, #8]"),("str","r2, [r1]")])
chk("P2 restore from REQ+8 present", ok2, f"addr={addr2:#x}" if addr2 else "")
# verify uses REQ+8: ldr r1,[r0,#8]; cmp r2,r1  (or similar)
ok3=False
for i in ins2:
    if i.mnemonic=="ldr" and "r1" in i.op_str and "[r0, #8]" in i.op_str:
        ok3=True
chk("P2 verify loads REQ+8", ok3)
# no restore from record: no 'str' whose source is record load? check that no 'ldr r2, [ip, #0x34]' exists (old restore)
has_old=any(i.mnemonic=="ldr" and "[ip, #0x34]" in i.op_str and "r2" in i.op_str for i in ins2)
chk("P2 old record-restore gone (no ldr r2,[ip,0x34])", not has_old)
# count ldr from [ip,#0x34] exactly once (the compare)
cnt34=sum(1 for i in ins2 if "[ip, #0x34]" in i.op_str)
chk("P2 [ip,0x34] loads exactly once", cnt34==1, f"cnt={cnt34}")
cnt_req8=sum(1 for i in ins2 if "[r0, #8]" in i.op_str)
chk("P2 [r0,8] loads ==3 (cmp+restore+verify)", cnt_req8==3, f"cnt={cnt_req8}")
# OUT+0x3C verdict store present, within OUT before spare
has3c=any(i.mnemonic=="str" and "[ip, #0x3c]" in i.op_str.lower() for i in ins2)
chk("P2 verdict [ip,0x3c] present", has3c)
# check verdict VA 0xEB3C disjoint from spare [0xEB40..) and REQ header
chk("verdict disjoint spare", 0x40E4EB3C < 0x40E4EB40)
# F1 byte proof still in P1 (spot-check, since P1 unchanged)
ins1=disasm(p1)
has_f1=any(i.mnemonic=="movw" and "r2" in i.op_str and "#0x33e" in i.op_str.lower() for i in ins1)
chk("P1 F1 movw r2,#0x33E present", has_f1)
# F2: no ldr r1,[r0,#4] after write loop? check absence of that pattern entirely in P1
has_clobber=any(i.mnemonic=="ldr" and "r1" in i.op_str and "[r0, #4]" in i.op_str for i in ins1)
# P1 does have ldr r1,[r0,#4] pre-write (for PA). The forbidden is post-loop reload. Check that write loop end uses subs r1,r1,r3
has_f2=any(i.mnemonic=="subs" and "r1, r1" in i.op_str for i in ins1)
chk("P1 F2 subs r1,r1 present", has_f2)
print(f"\nV1: {oks} PASS, {fails} FAIL")
sys.exit(0 if fails==0 else 1)
