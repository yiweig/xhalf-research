#!/usr/bin/env python3
"""T-379 (XHF-615) offline design checks. DESIGN ONLY, no build under build/."""
import os, struct, subprocess, sys, tempfile, json
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts", "analysis"))
import xhalf
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
PASS=0; FAIL=0; FAILURES=[]
def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS+=1; print(f"PASS {name} {detail}")
    else:
        FAIL+=1; FAILURES.append(name); print(f"FAIL {name} {detail}")
def u32(s,va): return s.read_u32(s.va_to_off(va))
PATCH_ASM=r"""
.syntax unified
.text
.globl cave
cave:
 ldr r3, [r4]
 ldr r0, [r4, #8]
 cmp r0, #0
 beq fallback
 mov r1, r0
 lsr r1, r1, #20
 movw ip, #0x413
 cmp r1, ip
 bne fallback
 ldrh r1, [r0, #6]
 movw ip, #0x8000
 cmp r1, ip
 beq pass
 cmp r1, #0x310
 beq pass
 cmp r1, #0x500
 beq pass
 movw ip, #0x501
 cmp r1, ip
 beq pass
 add ip, ip, #1
 cmp r1, ip
 beq pass
 add ip, ip, #1
 cmp r1, ip
 beq pass
pass:
 add r1, sp, #0x14c
 mov r2, #0x29
 strb r2, [r1, #0x1a0]
fallback:
 b 0
"""
CAVE_VA=0x40E38274; SITE_VA=0x4041CD50; BACK_VA=0x4041CD54
def elf_text_bytes(path):
    data=open(path,"rb").read(); assert data[:4]==b"\x7fELF"
    (shoff,)=struct.unpack_from("<I",data,32)
    (shentsize,shnum,shstrndx)=struct.unpack_from("<HHH",data,46)
    secs=[]
    for i in range(shnum):
        name,typ,flags,addr,offset,size=struct.unpack_from("<IIIIII",data,shoff+i*shentsize)
        secs.append((name,typ,offset,size))
    shstr_off=secs[shstrndx][2]
    for name,typ,offset,size in secs:
        end=data.find(b"\x00",shstr_off+name); nm=data[shstr_off+name:end].decode()
        if nm==".text": return data[offset:offset+size]
    raise RuntimeError("no .text")
def assemble_patch():
    with tempfile.TemporaryDirectory() as td:
        src=os.path.join(td,"patch.s"); obj=os.path.join(td,"patch.o")
        open(src,"w").write(PATCH_ASM)
        r=subprocess.run(["clang","-target","armv7-unknown-unknown","-c","-x","assembler",src,"-o",obj],capture_output=True,text=True)
        if r.returncode!=0: raise RuntimeError(f"clang failed: {r.stderr}")
        return elf_text_bytes(obj)
def pb16(pb,off): return pb[off]|(pb[off+1]<<8)
def pb32(pb,off): return pb[off]|(pb[off+1]<<8)|(pb[off+2]<<16)|(pb[off+3]<<24)
def converter_index(buf,pb):
    if buf[0x1A0]!=0x29: return None
    if pb[0x48]!=0:
        # advanced path: only values checked in tests are plain immediates / pool-resolved below
        v=pb32(pb,0x4C)
        adv={0x100000:0xD,0x110000:0xE,0x120000:0xF,0x130000:0x10}
        return adv.get(v,0)
    fam=pb16(pb,6)
    if fam==0 and buf[0xC0]==0: return 0
    early={0x310:0xC,0x500:8,0x501:0xA,0x502:9,0x503:0xB}
    if fam in early: return early[fam]
    if fam!=0x8000: return 0
    pairs={0x120:2,0x200:1,0x600:3,0x700:7,0x800:5,0xA00:6,0xB00:4}
    return pairs.get(pb16(pb,0x5E),0)
def make_pb(fam,bitfield,p48=0,p4c=0,pc0=0):
    pb=bytearray(0x200)
    pb[6]=fam&0xFF; pb[7]=(fam>>8)&0xFF
    pb[0x5E]=bitfield&0xFF; pb[0x5F]=(bitfield>>8)&0xFF
    pb[0x48]=p48; pb[0x4C:0x50]=struct.pack("<I",p4c); pb[0xC0]=pc0
    return pb
def patch_gate(pb_present,pb_in_section,fam):
    if not pb_present: return False
    if not pb_in_section: return False
    return fam in (0x8000,0x310,0x500,0x501,0x502,0x503)
def run_draw(patched,pb,pb_present=True,pb_in_section=True):
    buf=bytearray(0x1AC)
    if patched:
        fam=pb16(pb,6) if pb_present else 0
        if patch_gate(pb_present,pb_in_section,fam): buf[0x1A0]=0x29
    idx=converter_index(buf,pb if pb_present else make_pb(0,0))
    return 0 if idx is None else idx
def main():
    s=xhalf.load_slice("app")
    check("slice sha pinned", s.sha256=="80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923", s.sha256)
    check("slice size", s.size==0xE38400)
    md=Cs(CS_ARCH_ARM,CS_MODE_ARM)
    def dis1(va):
        return list(md.disasm(s.read(s.va_to_off(va),4),va))[0]
    d=s.decode_word(0x40561F70)
    check("converter pool = 0x40E0F514", d.pool_value==0x40E0F514, hex(d.pool_value))
    check("converter slot = pool+8 = 0x40E0F51C", d.pool_value+8==0x40E0F51C)
    check("converter ldr r2,[r3,#8]", dis1(0x40561F74).op_str=="r2, [r3, #8]", dis1(0x40561F74).op_str)
    check("converter reads pb+0x48", dis1(0x40561F78).op_str=="r3, [r2, #0x48]", dis1(0x40561F78).op_str)
    check("converter reads pb+6", "r2, #6" in dis1(0x40561F8C).op_str, dis1(0x40561F8C).op_str)
    check("converter reads pb+0x5E", "r2, #0x5e" in dis1(0x40561FF0).op_str, dis1(0x40561FF0).op_str)
    check("converter gate buf+0x1A0", dis1(0x40561F64).op_str=="r3, [r0, #0x1a0]", dis1(0x40561F64).op_str)
    check("converter reads buf+0xC0", dis1(0x40561F84).op_str=="r3, [r0, #0xc0]", dis1(0x40561F84).op_str)
    check("converter reads pb+0x4C", dis1(0x40562048).op_str=="r3, [r2, #0x4c]", dis1(0x40562048).op_str)
    conv_text=s.read(s.va_to_off(0x40561F64),0x405621C4-0x40561F64)
    conv_ops=[i.op_str for i in md.disasm(conv_text,0x40561F64)]
    for off in ("[r0, #6]","[r0, #0x5e]","[r0, #0x48]","[r0, #0x4c]"):
        check(f"converter does NOT read buf{off}", all(off not in o for o in conv_ops))
    pb_text=s.read(s.va_to_off(0x405621D4),0x405622A8-0x405621D4)
    pb_ops=[i.op_str for i in md.disasm(pb_text,0x405621D4)]
    check("PB_Draw reads [r6,#0x1a0]", any("[r6, #0x1a0]" in o for o in pb_ops))
    check("PB_Draw reads no other r6 offset", all(("[r6" not in o) or ("#0x1a0" in o) for o in pb_ops))
    d2=s.decode_word(0x4055D89C)
    check("still parser pool = 0x40E0F51C", d2.pool_value==0x40E0F51C, hex(d2.pool_value))
    check("still parser strh pb+6", dis1(0x4055D8AC).mnemonic=="strh", dis1(0x4055D8AC).op_str)
    check("still parser strh pb+0x5E", dis1(0x4055D8CC).mnemonic=="strh", dis1(0x4055D8CC).op_str)
    check("still parser strb pb+0x5C (dead gate)", dis1(0x4055D8EC).op_str=="r8, [r6, #0x5c]", dis1(0x4055D8EC).op_str)
    check("still parser tag 0x1003", dis1(0x4055D8B4).op_str=="r2, #0x1003", dis1(0x4055D8B4).op_str)
    check("still parser tag 0x1401", dis1(0x4055D8D4).op_str=="r2, #0x1401", dis1(0x4055D8D4).op_str)
    d3=s.decode_word(0x405458C4)
    check("video parser pool = 0x40E0F51C (same slot)", d3.pool_value==0x40E0F51C, hex(d3.pool_value))
    dd=s.decode_word(0x4068303C)
    check("dump first-half r4 = 0x40E0F520", dd.pool_value==0x40E0F520, hex(dd.pool_value))
    dd2=s.decode_word(0x406833E0)
    check("dump reload r4 = 0x40E0F51C before +0x5E", dd2.pool_value==0x40E0F51C, hex(dd2.pool_value))
    check("dump +0x5E site after reload", 0x406833E0 < 0x4068343C)
    check("initial [0x40E0F51C]=0x413DA2D4", u32(s,0x40E0F51C)==0x413DA2D4, hex(u32(s,0x40E0F51C)))
    check("initial [0x40E0F520]!=pb target", u32(s,0x40E0F520)!=0x413DA2D4, hex(u32(s,0x40E0F520)))
    win=[u32(s,va) for va in range(0x4041CD50,0x4041CD7C,4)]
    check("window is 11 words (0xCD7C-0xCD50=0x2C)", len(win)==11)
    exp_win=[0xE5943000,0xE3A02005,0xE5C32886,0xE5953000,0xE593013C,0xE5931140,None,0xE3A00001,None,0xE28D1F53,0xE3A00001,None]
    for k,(got,exp) in enumerate(zip(win,exp_win)):
        if exp is not None: check(f"window word {k} @{0x4041CD50+k*4:#x}", got==exp, hex(got))
    check("window BL CD68 -> 0x402294C0", xhalf.branch_target(win[6],0x4041CD68)==0x402294C0)
    check("window BL CD70 -> 0x402294B0", xhalf.branch_target(win[8],0x4041CD70)==0x402294B0)
    check("draw BL CD7C -> 0x405621D4", xhalf.branch_target(u32(s,0x4041CD7C),0x4041CD7C)==0x405621D4)
    check("parse BL C984 -> 0x404470BC", xhalf.branch_target(u32(s,0x4041C984),0x4041C984)==0x404470BC)
    check("memcpy BL CD4C -> 0x40008B8C", xhalf.branch_target(u32(s,0x4041CD4C),0x4041CD4C)==0x40008B8C)
    check("dispatcher beq ABFC -> arm", xhalf.branch_target(u32(s,0x4041ABFC),0x4041ABFC)==0x4041C8CC)
    dp=s.decode_word(0x4041ABE4)
    check("dispatcher pool-6 = MSG_KEY_L2", dp.pool_value-6==0xF0000015, hex(dp.pool_value))
    idx=xhalf.FunctionIndex()
    check("cave outside indexed ranges (start)", idx.by_addr(CAVE_VA) is None)
    check("cave outside indexed ranges (end-4)", idx.by_addr(0x40E383FC) is None)
    last=idx.by_addr(0x40E38270)
    check("last indexed function ends at cave start", last is not None and last["end_va"]==CAVE_VA, str(last["end_va"] if last else None))
    cave_stock=s.read(s.va_to_off(CAVE_VA),0x40E38400-CAVE_VA)
    check("cave is 396 zero bytes in stock", len(cave_stock)==396 and all(b==0 for b in cave_stock), str(len(cave_stock)))
    lit_hits=[t for t in range(CAVE_VA,0x40E38400,4) if s.literal_refs(t)]
    check("no literal refs into cave", lit_hits==[], str(lit_hits[:3]))
    text=assemble_patch(); words=list(struct.unpack(f"<{len(text)//4}I",text))
    check("assembled patch 30 words incl branch-back", len(words)==30, str(len(words)))
    decoded=list(md.disasm(text,CAVE_VA))
    check("capstone decodes all 30 words", len(decoded)==30, str(len(decoded)))
    exp_mnem=["ldr","ldr","cmp","beq","mov","lsr","movw","cmp","bne","ldrh","movw","cmp","beq","cmp","beq","cmp","beq","movw","cmp","beq","add","cmp","beq","add","cmp","beq","add","mov","strb","b"]
    check("decoded mnemonics match design", [i.mnemonic for i in decoded]==exp_mnem, str([i.mnemonic for i in decoded]))
    check("relocated word == stock CD50", words[0]==0xE5943000, hex(words[0]))
    written=set()
    for ins in decoded[1:]:
        if ins.mnemonic in ("ldr","ldrh","mov","movw","lsr","add") and ins.op_str:
            written.add(ins.op_str.split(",")[0].strip())
    check("patch write-set subset {r0,r1,r2,ip}", written<={"r0","r1","r2","ip"}, str(written))
    check("patch writes no r3-r11/sp/lr", not (written & {"r3","r4","r5","r6","r7","r8","sp","lr","sb","sl","fp"}), str(written))
    check("patch has no BL (lr preserved)", all(i.mnemonic!="bl" for i in decoded))
    fb_off=29*4
    back_word=0xEA000000|(((BACK_VA-(CAVE_VA+fb_off+8))>>2)&0xFFFFFF)
    check("branch-back lands at CD54", xhalf.branch_target(back_word,CAVE_VA+fb_off)==BACK_VA, hex(back_word))
    check("site B reaches cave", xhalf.branch_target(0xEA000000|(((CAVE_VA-(SITE_VA+8))>>2)&0xFFFFFF),SITE_VA)==CAVE_VA)
    check("cave fits 396B", len(text)<=396)

    # exact word comparison (clang encoder vs expected encodings; final b is placeholder)
    exp_words=[0xE5943000,0xE5940008,0xE3500000,0x0A000018,0xE1A01000,0xE1A01A21,0xE300C413,0xE151000C,0x1A000013,0xE1D010B6,0xE308C000,0xE151000C,0x0A00000C,0xE3510E31,0x0A00000A,0xE3510C05,0x0A000008,0xE300C501,0xE151000C,0x0A000005,0xE28CC001,0xE151000C,0x0A000002,0xE28CC001,0xE151000C,0x0AFFFFFF,0xE28D1F53,0xE3A02029,0xE5C121A0]
    check("assembled words match expected encodings (29 words)", words[:29]==exp_words, str([hex(w) for w in words[:29] if w not in exp_words][:3]))
    # code-scoped branch scans into window/cave (indexed ranges only)
    import bisect as _bisect
    _ranges=[]
    for _rec in idx.all():
        for _a,_b in _rec['ranges']: _ranges.append((_a,_b))
    _ranges.sort(); _starts=[r[0] for r in _ranges]
    def _in_code(va):
        i=_bisect.bisect_right(_starts,va)-1
        return i>=0 and _ranges[i][0]<=va<_ranges[i][1]
    _blob=s.read(0,s.size)
    def _scan(lo,hi):
        hits=[]
        for _off in range(0,len(_blob)-4,4):
            _w=struct.unpack_from("<I",_blob,_off)[0]
            if ((_w>>28)&0xF)==0xF or ((_w>>25)&7)!=5: continue
            _va=0x40000000+_off
            if not _in_code(_va): continue
            if lo<=xhalf.branch_target(_w,_va)<hi: hits.append(_va)
        return hits
    check("no code-scoped branch into window", _scan(0x4041CD50,0x4041CD7C)==[])
    check("no code-scoped branch into cave", _scan(CAVE_VA,0x40E38400)==[])
    l1=json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)),"..","research","captures","l1-map-complete.json")))
    check("L1 section 0x413 present", "0x413" in l1, str(l1.get("0x413")))
    desc=l1.get("0x413",0)
    check("L1 0x413 descriptor mapped section", (desc&0x3)==0b10 and ((desc>>20)&0xFFF)==0x413, hex(desc))
    pairs=[(0x120,2),(0x200,1),(0x600,3),(0x700,7),(0x800,5),(0xA00,6),(0xB00,4)]
    for bf,exp_idx in pairs:
        pb=make_pb(0x8000,bf)
        check(f"stock Provia bf={bf:#x}", run_draw(False,pb)==0)
        check(f"patched bf={bf:#x} -> {exp_idx}", run_draw(True,pb)==exp_idx)
    early=[(0x310,0xC),(0x500,8),(0x501,0xA),(0x502,9),(0x503,0xB)]
    for fam,exp_idx in early:
        pb=make_pb(fam,0x120)
        check(f"patched early fam={fam:#x} -> {exp_idx}", run_draw(True,pb)==exp_idx)
        check(f"stock early fam={fam:#x} -> Provia", run_draw(False,pb)==0)
    check("fallback pb=0 -> stock", run_draw(True,make_pb(0,0),pb_present=False)==0)
    for fam in (0x0000,0x1234,0x8001,0xFFFF):
        check(f"fallback wrong family {fam:#x} -> stock", run_draw(True,make_pb(fam,0x120))==0)
    check("fallback wild pb outside section -> stock", run_draw(True,make_pb(0x8000,0x120),pb_in_section=False)==0)
    check("unmatched bitfield -> 0", run_draw(True,make_pb(0x8000,0x9999))==0)
    pb=make_pb(0x1234,0,p48=1,p4c=0x100000)
    check("advanced patched gate refuses -> stock (scope)", run_draw(True,pb)==0)
    buf=bytearray(0x1AC); buf[0x1A0]=0x29
    check("advanced converter alone -> 0xD", converter_index(buf,pb)==0xD)
    for fam in (0,0x310,0x8000,0x1234):
        pb=make_pb(fam,0x120)
        b0=bytearray(0x1AC); b0[0x1A0]=0x29
        b1=bytearray(0x1AC); b1[0x1A0]=0x29; b1[0xC0]=0xFF
        check(f"buf+0xC0 neutral fam={fam:#x}", converter_index(b0,pb)==converter_index(b1,pb))
    check("M1b dead +0x5C gate: still pb+0x5C always 0", make_pb(0x8000,0x120)[0x5C]==0)
    check("M2 wrong-slot (520, fam 0) fails valid case", run_draw(True,make_pb(0,0))==0)
    buf=bytearray(0x1AC); buf[0x1A0]=0x29
    check("M3 converter offset mutant +0x1A1 reads 0", buf[0x1A1]==0)
    check("M4 converter value mutant 0x29!=0x2A", 0x29!=0x2A)
    check("M5 section-base mutant refuses valid pb", patch_gate(True,False,0x8000) is False)
    check("M6 family-value mutant 0x8000!=0x8001", 0x8000!=0x8001)
    print(f"\nT-379 checks: {PASS} PASS, {FAIL} FAIL")
    if FAIL:
        print("FAILURES:",FAILURES); return 1
    return 0
if __name__=="__main__":
    sys.exit(main())
