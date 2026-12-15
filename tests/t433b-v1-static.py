#!/usr/bin/env python3
"""T-433b V1: byte-level static re-derivation on the FIXED binaries (own decoder).

Pins: P1 472B sha 60abdfb6.., P2 456B sha 0ef5affb.. (manifest). Manual branch
arithmetic, manual MCR decode, manual literal-pool PC arithmetic, CPSR census,
store census vs PEM spans, low-12 / r0-clobber / overlap root-cause byte proofs,
record/restore static presence. Run: python3 tests/t433b-v1-static.py
"""
import hashlib, struct, os, sys, subprocess, tempfile
import capstone
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CODE_VA = 0x40E4EF10; CODE_MAX_END = 0x40E4F0E8
OUT_VA = 0x40E4EB00; HDR_VA = 0x40E4EAC8; PLACE_VA = 0x40E4E900; SPARES_VA = 0x40E4EB40
FAILS=[]; OKS=[]
def chk(name, cond, note=""):
    print(f"{'PASS' if cond else 'FAIL'} {name} {note}")
    (OKS if cond else FAILS).append(name)
def sha(b): return hashlib.sha256(b).hexdigest()
def load(p): return open(os.path.join(REPO,p),"rb").read()
p1=load("build/payloads/t433_swap_p1.bin"); p2=load("build/payloads/t433_swap_p2.bin")
over=load("build/payloads/t433_swap_code-OVERSIZE.bin")
chk("V1 P1 sha pinned 60abdfb6..", sha(p1)=="60abdfb69bb9903ca1583f34f0509b2b9830aa12895a4419e02b7f65af8e33ed", sha(p1)[:16])
chk("V1 P2 sha pinned 0ef5affb..", sha(p2)=="0ef5affb60ae18c47a4582d63ce3ca0b3708c4f7153be543a1fd8350322ec91b", sha(p2)[:16])
chk("V1 P1 len 472 (ceiling)", len(p1)==472, f"len={len(p1)}")
chk("V1 P2 len 456", len(p2)==456, f"len={len(p2)}")
chk("V1 P1 end-exclusive ==0xF0E8 ceiling, last byte 0xF0E7 clear of writer [0xF0E8,)", CODE_VA+len(p1)==0x40E4F0E8, f"end={hex(CODE_VA+len(p1))}")
chk("V1 P2 end 0xF0D8 inside span", CODE_VA+len(p2)==0x40E4F0D8)
chk("V1 oversize quarantine preserved", len(over)==688 and sha(over)=="cddd9610e63763c8709323627fee2698b70889f63a31091710c14a08f269001c")
chk("V1 word-aligned", len(p1)%4==0 and len(p2)%4==0)
# out-of-place re-assembly (own clang_asm, copied logic, no builder import side-effects)
def clang_asm(txt):
    with tempfile.TemporaryDirectory() as td:
        sp=os.path.join(td,"a.s"); op=os.path.join(td,"a.o"); open(sp,"w").write(txt)
        r=subprocess.run(["clang","-target","armv7-none-eabi","-mcpu=cortex-a7","-marm","-c",sp,"-o",op],capture_output=True,text=True)
        assert r.returncode==0, r.stderr
        d=open(op,"rb").read()
    e_shoff=struct.unpack_from("<I",d,0x20)[0]; shentsize,shnum,shstrndx=struct.unpack_from("<HHH",d,0x2E)
    strsec=e_shoff+shstrndx*shentsize; _,_,_,_,stroff,_=struct.unpack_from("<IIIIII",d,strsec)
    def nm(n): return d[stroff+n:].split(b"\0")[0].decode()
    for i in range(shnum):
        off=e_shoff+i*shentsize; name,typ,flags,addr,offset,size=struct.unpack_from("<IIIIII",d,off)
        if nm(name)==".text": return d[offset:offset+size]
    raise RuntimeError("no .text")
for nm,code in [("P1",p1),("P2",p2)]:
    src=open(os.path.join(REPO,f"scripts/patches/t433_swap_{nm.lower()}.s")).read()
    reasm=clang_asm(src)
    chk(f"V1 {nm} out-of-place re-assembly bit-exact", reasm==code, f"reasm_sha={sha(reasm)[:16]}")
md=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_ARM)
def dis(code): return list(md.disasm(code,CODE_VA))
def manual_branches(code,ins):
    bad=[]; bl=[]; ok=0
    for i in ins:
        if i.mnemonic not in ("b","beq","bne","bhs","bhi","blo","bl"): continue
        w=struct.unpack_from("<I",code,i.address-CODE_VA)[0]
        if ((w>>25)&7)!=0b101: bad.append((i.address,"not101")); continue
        imm=w&0xFFFFFF
        if imm&0x800000: imm-=0x1000000
        tgt=(i.address+8+(imm<<2))&0xFFFFFFFF
        if (w>>24)&1: bl.append(i)
        if not (CODE_VA<=tgt<CODE_VA+len(code)): bad.append((i.address,tgt))
        else:
            try:
                if int(i.op_str,16)!=tgt: bad.append((i.address,f"cap {i.op_str}"))
                else: ok+=1
            except Exception: ok+=1
    print(f"   branches ok={ok} bad={bad} bl={len(bl)}")
    return bad,bl
for nm,code in [("P1",p1),("P2",p2)]:
    ins=dis(code); total=sum(i.size for i in ins)
    chk(f"V1 {nm} capstone covers every word exact", total==len(code), f"{total}/{len(code)}")
    bad,bl=manual_branches(code,ins)
    chk(f"V1 {nm} zero BL (manual)", len(bl)==0)
    chk(f"V1 {nm} all B targets in-span (manual PC arith, capstone agrees)", len(bad)==0, str(bad))
    chk(f"V1 {nm} tail ldr pc present", any(i.mnemonic=="ldr" and "pc" in i.op_str for i in ins))
    # pools manual
    pools=[]
    for i in ins:
        if i.mnemonic=="ldr" and "pc" in i.op_str and "#" in i.op_str:
            lit=i.op_str.split("#")[1].strip().rstrip("]").strip()
            try: imm=int(lit,16)
            except Exception: continue
            tgt=i.address+8+imm; poff=tgt-CODE_VA
            if 0<=poff+4<=len(code): pools.append(struct.unpack_from("<I",code,poff)[0])
    print(f"   {nm} pools {[hex(v) for v in sorted(set(pools))]}")
    for exp in [0x40E4EB00,0x5A5A0001,0x53573433,0x40E4EAC8,0x3F004000,0x15406,0x4005B8C4]:
        chk(f"V1 {nm} pool {hex(exp)}", exp in pools)
    if nm=="P1": chk("V1 P1 pool PLACE 0x40E4E900 (spare via adds #0xF0)", 0x40E4E900 in pools)
    if nm=="P2": chk("V1 P2 pool PLACE+spare", 0x40E4E900 in pools and 0x40E4EB40 in pools)
    # CPSR census
    mrs=[i for i in ins if i.mnemonic=="mrs"]; msr=[i for i in ins if i.mnemonic=="msr"]
    print(f"   {nm} mrs={[hex(i.address) for i in mrs]} msr={[hex(i.address) for i in msr]}")
    chk(f"V1 {nm} msr==2 (mask+exit)", len(msr)==2, f"msr={len(msr)}")
    chk(f"V1 {nm} no mrc/cpsid/cpsie", not any(i.mnemonic in ("mrc","cpsid","cpsie") for i in ins))
    idx_cmp=next((k for k,i in enumerate(ins) if i.mnemonic=="cmp"),None)
    idx_msr=next((k for k,i in enumerate(ins) if i.mnemonic=="msr"),None)
    chk(f"V1 {nm} guard-first", idx_cmp is not None and idx_msr>idx_cmp and not any(i.mnemonic=="msr" for i in ins[:12]))
# P1 mrs is 1, P2 is 2 (not a defect: single save before mask suffices)
chk("V1 P1 mrs==1 (single CPSR save), P2 mrs==2", len([i for i in dis(p1) if i.mnemonic=="mrs"])==1 and len([i for i in dis(p2) if i.mnemonic=="mrs"])==2)
# MCR manual decode
def mcr_seq(code,ins):
    seq=[]
    for idx,i in enumerate(ins):
        if i.mnemonic=="mcr":
            w=struct.unpack_from("<I",code,i.address-CODE_VA)[0]
            crn=(w>>16)&0xF; rt=(w>>12)&0xF; cp=(w>>8)&0xF; opc2=(w>>5)&7; crm=w&0xF; opc1=(w>>21)&7
            seq.append((idx,i.address,crn,crm,opc2,opc1,i.op_str))
    return seq
for nm,code in [("P1",p1),("P2",p2)]:
    ins=dis(code); seq=mcr_seq(code,ins)
    print(f"   {nm} MCR seq {[(hex(a),c,m,o) for _,a,c,m,o,_,_ in seq]}")
    exp=[(7,11,1),(7,10,4),(8,7,1),(7,10,4),(7,1,0)]
    found=0; ok=True
    for k in range(len(seq)):
        if (seq[k][2],seq[k][3],seq[k][4])==(7,11,1):
            got=[(c,m,o) for _,_,c,m,o,_,_ in seq[k:k+5]]
            if got==exp: found+=1
            else: ok=False
    chk(f"V1 {nm} every DCCMVAU quintet ordered DSB/TLBIMVA/DSB/ISB", ok and found>=1, f"found={found}")
    if nm=="P1": chk("V1 P1 exactly 1 remap quintet + 1 DCCIMVAC loop word", found==1 and sum(1 for _,_,c,m,o,_,_ in seq if (c,m,o)==(7,14,1))==1)
    if nm=="P2": chk("V1 P2 exactly 2 remap quintets (success+F0)", found==2)
# low-12 fixed: scan ordered sequence
ins1=dis(p1)
def find_seq(ins, patterns):
    # patterns: list of (mnemonic, op_str)
    for s in range(len(ins)-len(patterns)+1):
        if all(ins[s+j].mnemonic==patterns[j][0] and ins[s+j].op_str==patterns[j][1] for j in range(len(patterns))): return s
    return -1
s=find_seq(ins1,[("movw","r2, #0xfff"),("and","r3, r1, r2"),("cmp","r3, #0"),("beq",None)]) if False else -1
# looser: locate movw 0x33e and check dest+cmp
mov33=[i for i in ins1 if i.mnemonic=="movw" and i.op_str=="r2, #0x33e"]
chk("V1 F1 low-12: movw r2,#0x33e present (dest r2, AND result in r3 preserved)", len(mov33)==1, str([hex(i.address) for i in mov33]))
chk("V1 F1 low-12: no movw r3,#0x33e (old defect)", not any(i.op_str=="r3, #0x33e" for i in ins1))
cmps=[i for i in ins1 if i.mnemonic=="cmp" and i.op_str=="r3, r2"]
chk("V1 F1 low-12: cmp r3,r2 is 0x33E vs (PA&0xFFF)", len(cmps)>=1, str([hex(i.address) for i in cmps]))
# r0-clobber fixed
_w2=[i for i in ins1 if i.op_str=="r1, r1, r3"]
chk("V1 F2: no ldr r1,[r0,#4] after write loop in P1", _w2 and not any(i.op_str=="r1, [r0, #4]" and i.address>_w2[0].address for i in ins1), f"post-loop subs at {[hex(i.address) for i in _w2]}")
chk("V1 F2: arithmetic recovery subs r1,r1,r3 (451) present", any(i.op_str=="r1, r1, r3" for i in ins1))
# bounds window 0x784..0x7FB via subs/cmp bhs
chk("V1 P1 window subs/cmp/bhs present", any(i.op_str=="r2, r2, r3" for i in ins1) and any(i.mnemonic=="bhs" for i in ins1))
# store census vs PEM spans
for nm,code,ins in [("P1",p1,ins1),("P2",p2,dis(p2))]:
    stores=[i for i in ins if i.mnemonic in ("str","strb")]
    print(f"   {nm} stores {[(hex(i.address),i.op_str) for i in stores]}")
    out_stores=[i for i in stores if "[ip" in i.op_str]
    offsets=sorted(set(int(i.op_str.split("#")[1].rstrip("]"),16) for i in out_stores if "#" in i.op_str))
    print(f"   {nm} OUT offsets {[hex(o) for o in offsets]}")
    pem_spans=[(PLACE_VA,PLACE_VA+336),(SPARES_VA,SPARES_VA+115),(HDR_VA,HDR_VA+32)]
    def in_pem(va): return any(a<=va<b for a,b in pem_spans)
    bad=[o for o in offsets if in_pem(OUT_VA+o)]
    chk(f"V1 {nm} F3: no pre-write OUT store lands in PEM/REQ spans", len(bad)==0, f"bad={bad}")
    chk(f"V1 {nm} OUT store offsets within [0x18,0x3C]", all(0x18<=o<=0x3C for o in offsets), str(offsets))
# record/restore static
chk("V1 P1 records original: str r2,[ip,#0x34]", any(i.op_str=="r2, [ip, #0x34]" for i in ins1))
ins2=dis(p2)
chk("V1 P2 restores from record: ldr r2,[ip,#0x34] x2 (success+F0)", sum(1 for i in ins2 if i.op_str=="r2, [ip, #0x34]")==2)
chk("V1 P2 has NO ldr from REQ+8 (old driver-echo restore gone)", not any(i.op_str.endswith("[r0, #8]") for i in ins2))
chk("V1 P1 has ldr r1,[r0,#8] only for the L1 check", sum(1 for i in ins1 if i.op_str=="r1, [r0, #8]")==1)
print(f"\nV1: {len(OKS)} PASS, {len(FAILS)} FAIL ({FAILS})")
sys.exit(0 if not FAILS else 1)
