#!/usr/bin/env python3
"""T-341 (XHF-573) independent validation of T-339: parser field map + engine sites.

Own A32 LDR/STR/B decoder + Capstone 5.0.7 as second decoder. Reads the UPD slice
via scripts/analysis/xhalf.py Slice (hash-pinned) and the container header/HDR
words via direct read-only reads. Does NOT import t339_roundtrip.py.

Run with the repo venv:  .venv/bin/python3 tests/t341-parser.py
Exit 0 PASS, 1 FAIL, 2 STOP (pin/capstone missing).
"""
import os, struct, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT,"scripts","analysis"))
try:
    import xhalf
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
except Exception as e:
    print(f"STOP tooling gate: {e}"); sys.exit(2)

BASE=0x40000000
fails=[]
def check(cond,label,detail=""):
    if cond: print(f"PASS {label}" + (f" :: {detail}" if detail else ""))
    else: print(f"FAIL {label}" + (f" :: {detail}" if detail else "")); fails.append(label)
def expect_fail(label, fn):
    try: fn()
    except AssertionError as e: print(f"PASS mutant gate: {label} -> rejected ({e})"); return
    print(f"FAIL mutant gate: {label} -> NOT rejected"); fails.append(label)

# ---- own A32 decoders ----
def dec_ls_imm(w):
    """LDR/STR immediate (word): return dict or None. cond!=F, bits27-26=01, I=0."""
    if (w>>28)==0xF: return None
    if ((w>>26)&3)!=1: return None
    if (w>>25)&1: return None  # register offset, not immediate
    return dict(P=(w>>24)&1,U=(w>>23)&1,B=(w>>22)&1,W=(w>>21)&1,L=(w>>20)&1,
                Rn=(w>>16)&0xF,Rd=(w>>12)&0xF,imm=w&0xFFF,
                mnem="ldr" if ((w>>20)&1) else "str")
def sign_ext(v,bits):
    s=1<<(bits-1); return (v&(s-1))-(v&s)
def branch_target(w,va):
    if (w>>28)==0xF and ((w>>25)&7)==5:  # BLX imm
        imm26=((w&0xFFFFFF)<<2)|(((w>>24)&1)<<1); return (va+8+sign_ext(imm26,26))&0xFFFFFFFF
    if (w>>28)!=0xF and ((w>>25)&7)==5:
        return (va+8+sign_ext((w&0xFFFFFF)<<2,26))&0xFFFFFFFF
    raise ValueError("not B/BL/BLXimm")

# decoder self-tests (known positive/negative controls)
d=dec_ls_imm(0xE5948264); check(d==dict(P=1,U=1,B=0,W=0,L=1,Rn=4,Rd=8,imm=0x264,mnem="ldr"),
    "self-test LDR pos 0xE5948264 = ldr r8,[r4,#0x264]",str(d))
d=dec_ls_imm(0xE5840264); check(d and d["mnem"]=="str" and d["Rd"]==0 and d["imm"]==0x264,
    "self-test STR pos 0xE5840264 = str r0,[r4,#0x264]",str(d))
check(dec_ls_imm(0xE5948265)["imm"]==0x265, "self-test LDR imm 0x265 distinguished")
check(dec_ls_imm(0xE5955264)["Rn"]==5, "self-test LDR Rn=5 distinguished from Rn=4")
check(dec_ls_imm(0xE7948264) is None, "self-test register-offset form rejected (I=1)")
# BL control from T-119: bne at 0x40018404 word 0x0A000768 -> 0x4001A1AC
check(branch_target(0x0A000768,0x40018404)==0x4001A1AC,"self-test B target 0x0A000768 @0x40018404 -> 0x4001A1AC",
      f"{branch_target(0x0A000768,0x40018404):#x}")
# BLX-imm H=1 control: cond=F,101,H=1,imm24=0 -> va+8+2
bw=(0xF<<28)|(5<<25)|(1<<24)
check(branch_target(bw,0x40000000)==0x4000000A,"self-test BLXimm H=1 -> va+10",f"{branch_target(bw,0x40000000):#x}")
check(branch_target((0xF<<28)|(5<<25),0x40000000)==0x40000008,"self-test BLXimm H=0 -> va+8")

sl = xhalf.load_slice("upd")
upd = sl.read(0, sl.size)
IMAGE = open(os.path.join(ROOT,"firmware/original/2.00/FPUPDATE.DAT"),"rb")
def word_at(va): return struct.unpack_from("<I",upd,va-BASE)[0]
def cap(va):
    md=Cs(CS_ARCH_ARM,CS_MODE_ARM); md.detail=False
    ins=list(md.disasm(upd[va-BASE:va-BASE+4],va))
    assert len(ins)==1, f"capstone decode failed at {va:#x}"
    return ins[0]
def cap_expect(va, mnem, op):
    i=cap(va); check(i.mnemonic==mnem and i.op_str==op, f"capstone {va:#x} == {mnem} {op}", f"got {i.mnemonic} {i.op_str}")
def ldr_expect(va, rd, rn, imm, mnem="ldr"):
    w=word_at(va); d=dec_ls_imm(w)
    ok = d is not None and d["Rd"]==rd and d["Rn"]==rn and d["imm"]==imm and d["mnem"]==mnem and d["P"]==1 and d["U"]==1 and d["B"]==0 and d["W"]==0
    check(ok, f"owndecode {va:#x} == {mnem} r{rd},[r{rn},#{imm:#x}]", f"word={w:#010x} dec={d}")
    return d
def branch_expect(va, target):
    w=word_at(va); t=branch_target(w,va)
    check(t==target, f"branch target {va:#x} -> {target:#x}", f"word={w:#010x} -> {t:#x}")
    i=cap(va)
    check(f"#{target:#x}" in i.op_str, f"capstone branch {va:#x} target agrees", i.op_str)
    return t

def container_u32(off):
    IMAGE.seek(off); return struct.unpack("<I",IMAGE.read(4))[0]

# ---------- priority 4: parser field map ----------
cap_expect(0x400167B0,"mov","r2, #0x200"); cap_expect(0x400167B8,"mov","r0, r4")
cap_expect(0x400167BC,"blx","r5")
cap_expect(0x40016844,"add","r1, r5, #0x74"); cap_expect(0x4001684C,"add","r0, r4, #0x238")
cap_expect(0x40016848,"mov","r2, #0xc"); cap_expect(0x40016850,"blx","r7")
cap_expect(0x40016854,"add","r0, r4, #0x244"); cap_expect(0x40016858,"add","r1, r5, #0xa4")
cap_expect(0x4001685C,"mov","r2, #8"); cap_expect(0x40016860,"blx","r7")
cap_expect(0x40016814,"add","r5, r6, r5"); ldr_expect(0x400167D8,5,4,0x14)
cap_expect(0x40016864,"add","r8, r4, #0x210"); cap_expect(0x40016868,"add","sl, r4, #0x234")
cap_expect(0x40016870,"add","r5, r5, #0x10"); cap_expect(0x40016874,"mov","r0, r8")
cap_expect(0x40016878,"mov","r1, r5"); cap_expect(0x4001687C,"mov","r2, #4")
cap_expect(0x40016884,"add","r8, r8, #4"); cap_expect(0x40016888,"cmp","r8, sl")
branch_expect(0x4001688C,0x40016870)
hdr1=container_u32(0x14)
check(hdr1==0xA2C00,"HDR1 offset from header == 0xA2C00",f"{hdr1:#x}")
mapping=[]; r5v=hdr1; r8v=0x210  # r5 = filebuf+HDR1 at 0x40016814; loop body adds 0x10 first
while True:
    r5v+=0x10; mapping.append((r8v,r5v)); r8v+=4
    if r8v>0x234: break
check(len(mapping)==10 and mapping[0]==(0x210,hdr1+0x10) and mapping[-1]==(0x234,hdr1+0xA0),
      "loop mapping 10 words HDR1+0x10..0xA0 -> +0x210..0x234", str(mapping))
vals={dst:container_u32(src) for dst,src in mapping}
check(vals[0x214]==5,"[+0x214]=HDR1+0x20==5 (storage mode)",f"{vals[0x214]}")
check(vals[0x21C]==0xFFFFFFFF,"[+0x21C]=HDR1+0x40==0xFFFFFFFF",f"{vals[0x21C]:#x}")
check(vals[0x22C]==1,"[+0x22C]=HDR1+0x80==1 (read-back on)",f"{vals[0x22C]}")
check(vals[0x230]==0,"[+0x230]=HDR1+0x90==0",f"{vals[0x230]}")
check(vals[0x234]==0,"[+0x234]=HDR1+0xA0==0 (FW2 flag)",f"{vals[0x234]}")
check((container_u32(hdr1+0x74),container_u32(hdr1+0x78),container_u32(hdr1+0x7C))==(0x07800000,0x00A00000,0x04000000),
      "[+0x238/+0x23C/+0x240]=HDR1+0x74/0x78/0x7C", f"{container_u32(hdr1+0x74):#x}/{container_u32(hdr1+0x78):#x}/{container_u32(hdr1+0x7C):#x}")
check((container_u32(hdr1+0xA4),container_u32(hdr1+0xA8))==(0,0),
      "[+0x244/+0x248]=HDR1+0xA4/0xA8==0/0 (declared FW lens)", f"{container_u32(hdr1+0xA4)}/{container_u32(hdr1+0xA8)}")
cap_expect(0x40016894,"add","r7, r4, #0x24c"); cap_expect(0x40016898,"add","r5, r6, r5")
cap_expect(0x400168A0,"mov","r2, #0x10")
cap_expect(0x400168C8,"add","r1, r5, #0x10"); cap_expect(0x400168D0,"add","r0, r4, #0x25c")
cap_expect(0x400168CC,"mov","r2, #4")
ldr_expect(0x400168DC,0,4,0x25C); cap_expect(0x400168E4,"lsl","r0, r0, #7")
_ = ldr_expect(0x400168F0,0,4,0x260,"str")
ldr_expect(0x40016914,2,4,0x25C); cap_expect(0x40016918,"add","r1, r5, #0x20")
cap_expect(0x4001691C,"lsl","r2, r2, #7")
cap_expect(0x4001695C,"ldrb","r3, [r0]"); cap_expect(0x40016960,"eor","r3, r3, #0x7a")
cap_expect(0x40016964,"strb","r3, [r0], #1"); cap_expect(0x40016968,"cmp","r0, r2")
branch_expect(0x4001696C,0x4001695C)
hdr2=container_u32(0x18)
check(container_u32(hdr2+0x10)==2,"HDR2 count at +0x10 == 2 -> [+0x25C]",f"{container_u32(hdr2+0x10)}")
ldr_expect(0x40016A5C,8,6,0x10); ldr_expect(0x40016A60,2,4,0x24)
cap_expect(0x40016A64,"lsl","sl, r8, #7"); cap_expect(0x40016A68,"add","r7, sl, #0x20")
_ = ldr_expect(0x40016B24,0,4,0x264,"str"); ldr_expect(0x40016B4C,5,4,0x264)
cap_expect(0x40016B7C,"add","sl, r5, #0x70"); cap_expect(0x40016B84,"mov","r2, #0x70")
cap_expect(0x40016B90,"mov","r2, #0x10"); cap_expect(0x40016BB0,"add","r6, r6, #0x70")
cap_expect(0x40016BB4,"add","r5, r5, #0x80"); cap_expect(0x40016BB8,"add","r7, r7, #1")
cap_expect(0x40016BBC,"cmp","r7, r8"); branch_expect(0x40016BC0,0x40016B74)
hdr3=container_u32(0x24)
check(container_u32(hdr3+0x10)==21,"HDR3 count [r6+0x10] == 21",f"{container_u32(hdr3+0x10)}")
w=word_at(0x40016BA4); d=dec_ls_imm(w); pool=0x40016BA4+8+d["imm"]; sva=struct.unpack_from("<I",upd,pool-BASE)[0]
send=upd.find(b"\x00",sva-BASE); fmt=upd[sva-BASE:send]
check(fmt==b"%04x.BIN","HDR3 tail format string == %04x.BIN",f"{fmt!r} via pool {pool:#x} -> {sva:#x}")

# length fallbacks
ldr_expect(0x40017618,3,0,0x1C); cap_expect(0x4001761C,"cmp","r3, #0"); branch_expect(0x40017620,0x4001764C)
ldr_expect(0x40017624,2,0,0x24); cap_expect(0x40017628,"cmp","r2, #0"); branch_expect(0x4001762C,0x40017648)
ldr_expect(0x40017630,2,0,0x28); cap_expect(0x40017634,"cmp","r2, #0"); branch_expect(0x40017638,0x40017648)
ldr_expect(0x4001763C,2,0,0x2C); cap_expect(0x40017640,"cmp","r2, #0")
cap_expect(0x40017644,"ldreq","r2, [r0, #0x10]"); cap_expect(0x40017648,"rsb","r3, r3, r2")
cap_expect(0x40017650,"bx","lr")
# callers of 0x40017618 pass the parser object in r0 (worker: mov r0,r2 at 0x400176EC; stages: mov r0,r4)
callers=[]
for va in range(BASE,BASE+sl.size,4):
    try: t=branch_target(word_at(va),va)
    except ValueError: continue
    if t==0x40017618 and ((word_at(va)>>24)&1): callers.append(va)
check(callers==[0x400176F8,0x400188E8,0x40018A38],"BL callers of FW1 length helper == 3 sites",str([hex(c) for c in callers]))
cap_expect(0x400176EC,"mov","r0, r2")
check(container_u32(0x24)-container_u32(0x1C)==0xE38400,"FW1 fallback result HDR3-FW1==0xE38400",
      f"{container_u32(0x24):#x}-{container_u32(0x1C):#x}")
ldr_expect(0x400197A0,5,4,0x20); cap_expect(0x400197A4,"cmp","r5, #0"); branch_expect(0x400197A8,0x400197E0)
ldr_expect(0x400197AC,3,4,0x1C); cap_expect(0x400197B0,"cmp","r3, #0"); branch_expect(0x400197B4,0x400197DC)
ldr_expect(0x400197B8,3,4,0x24); cap_expect(0x400197BC,"cmp","r3, #0"); branch_expect(0x400197C0,0x400197DC)
ldr_expect(0x400197C4,3,4,0x28); cap_expect(0x400197C8,"cmp","r3, #0"); branch_expect(0x400197CC,0x400197DC)
ldr_expect(0x400197D0,3,4,0x2C); cap_expect(0x400197D4,"cmp","r3, #0")
cap_expect(0x400197D8,"ldreq","r3, [r4, #0x10]"); cap_expect(0x400197DC,"rsb","r5, r5, r3")
check(container_u32(0x1C)-container_u32(0x20)==0xD40000,"rawC fallback result FW1-firstburn==0xD40000",
      f"{container_u32(0x1C):#x}-{container_u32(0x20):#x}")

# guards
ldr_expect(0x40018B38,5,4,0x234); cap_expect(0x40018B40,"cmp","r5, #1"); branch_expect(0x40018B44,0x40018B7C)
ldr_expect(0x40018464,5,4,0x214); cap_expect(0x40018490,"cmp","r5, #6")
ldr_expect(0x40018AE0,5,4,0x1C); cap_expect(0x40018AE8,"cmp","r5, #0"); branch_expect(0x40018AF4,0x40018B2C)
def pool_string(va):
    w=word_at(va); d=dec_ls_imm(w); pool=va+8+d["imm"]; sva=struct.unpack_from("<I",upd,pool-BASE)[0]
    e=upd.find(b"\x00",sva-BASE); return upd[sva-BASE:e]
check(pool_string(0x40018B7C)==b"[CardUpdate]keep original Firmware2.\n","FW2-skip log string",f"{pool_string(0x40018B7C)!r}")
check(pool_string(0x40018AF8)==b"[CardUpdate]update Firmware1.\n","FW1 log string",f"{pool_string(0x40018AF8)!r}")

# [r4+0x264] census (own decoder, scoped)
def scan_264(lo,hi):
    out=[]
    for va in range(lo,hi,4):
        d=dec_ls_imm(word_at(va))
        if d and d["Rn"]==4 and d["imm"]==0x264 and d["P"]==1 and d["U"]==1 and d["B"]==0 and d["W"]==0:
            out.append((va,d["mnem"],d["Rd"]))
    return out
eng=scan_264(0x4001831C,0x4001A208)
check(eng==[(0x400186E0,"ldr",8),(0x40019E20,"ldr",10)],"engine [..,0x4001A208) [r4+0x264] loads exactly 0x186E0/0x19E20",str([(hex(a),m) for a,m,_ in eng]))
par=scan_264(0x40016758,0x40016BE8)
check(par==[(0x40016B24,"str",0),(0x40016B4C,"ldr",5)],"parser range [r4+0x264] = str@0x16B24 + ldr@0x16B4C (self-use, not an engine stage)",str([(hex(a),m) for a,m,_ in par]))
whole=scan_264(BASE,BASE+sl.size)
print(f"INFO whole-UPD [r4+0x264] lexical hits ({len(whole)}): {[(hex(a),m) for a,m,_ in whole]}")
print("INFO hits outside parser+engine are other functions where r4 is a different object (lexical encoding only; r4 provenance not tracked there)")

# ---------- priority 7: RO_RES loop / arms ----------
ldr_expect(0x40018B90,12,4,0x260)
cap_expect(0x40018B98,"str","ip, [sp, #0x20]")
ldr_expect(0x40019740,3,4,0x25C); cap_expect(0x40019748,"cmp","sl, r3"); branch_expect(0x4001974C,0x40018BA4)
cap_expect(0x40019710,"add","ip, ip, #0x80"); cap_expect(0x4001971C,"str","ip, [sp, #0x20]")
cap_expect(0x40018BBC,"ldr","sl, [ip, #0x74]"); cap_expect(0x40018BC0,"ldr","r5, [ip, #0x70]")
cap_expect(0x40018BA8,"bl","#0x40017b8c"); cap_expect(0x40018BAC,"cmp","r0, #0"); branch_expect(0x40018BB0,0x40018F88)
cap_expect(0x40018C14,"bl","#0x40017bd4"); cap_expect(0x40018C18,"cmp","r0, #0x41"); cap_expect(0x40018C20,"cmp","r0, #0x42")
cap_expect(0x40018F94,"ldr","r6, [sl, #0x74]"); cap_expect(0x40018F98,"ldr","r7, [sl, #0x70]")
for va,want in ((0x40019264,0x40040798),(0x40018DB8,0x400433BC)):
    d=dec_ls_imm(word_at(va)); pool=va+8+d["imm"]; pv=struct.unpack_from("<I",upd,pool-BASE)[0]
    check(pv==want,f"write-call pool {va:#x} -> {want:#x}",f"poolword={pv:#x}")
check(pool_string(0x40018700)==b"?:/IBACKUP","backup dir string ?: /IBACKUP",f"{pool_string(0x40018700)!r}")

IMAGE.close()

# ---------- address/base mutants (priority 6, instruction level) ----------
def assert_fw2_guard(buf):
    w=struct.unpack_from("<I",buf,0x40018B38-BASE)[0]; d=dec_ls_imm(w)
    assert d and d["Rd"]==5 and d["Rn"]==4 and d["imm"]==0x234 and d["mnem"]=="ldr", f"FW2 guard word {w:#010x} dec={d} (expected ldr r5,[r4,#0x234])"
def assert_storage(buf):
    w=struct.unpack_from("<I",buf,0x40018464-BASE)[0]; d=dec_ls_imm(w)
    assert d and d["Rd"]==5 and d["Rn"]==4 and d["imm"]==0x214, f"storage word {w:#010x} dec={d}"
def assert_xor(buf):
    i=list(Cs(CS_ARCH_ARM,CS_MODE_ARM).disasm(buf[0x40016960-BASE:0x40016960-BASE+4],0x40016960))[0]
    assert i.mnemonic=="eor" and i.op_str=="r3, r3, #0x7a", f"xor insn {i.mnemonic} {i.op_str}"
def assert_stride(buf):
    i=list(Cs(CS_ARCH_ARM,CS_MODE_ARM).disasm(buf[0x400168E4-BASE:0x400168E4-BASE+4],0x400168E4))[0]
    assert i.mnemonic=="lsl" and i.op_str=="r0, r0, #7", f"stride insn {i.mnemonic} {i.op_str}"
assert_fw2_guard(upd); assert_storage(upd); assert_xor(upd); assert_stride(upd)
print("PASS mutant positive controls: stock FW2/storage/XOR/stride extractions pass")

def mutated(va, new):
    b=bytearray(upd); struct.pack_into("<I",b,va-BASE,new); return bytes(b)
expect_fail("ADDRESS mutant FW2 guard +0x234->+0x238 (0xE5945234->0xE5945238)",
            lambda: assert_fw2_guard(mutated(0x40018B38,0xE5945238)))
expect_fail("BASE mutant FW2 guard Rn r4->r5 (0xE5945234->0xE5955234)",
            lambda: assert_fw2_guard(mutated(0x40018B38,0xE5955234)))
expect_fail("ADDRESS mutant storage +0x214->+0x218 (would read HDR1+0x30 sentinel, not mode 5)",
            lambda: assert_storage(mutated(0x40018464,0xE5945218)))
expect_fail("BASE mutant storage Rn r4->r6 (0xE5945214->0xE5965214)",
            lambda: assert_storage(mutated(0x40018464,0xE5965214)))
expect_fail("XOR key mutant #0x7a->#0x7b at 0x40016960",
            lambda: assert_xor(mutated(0x40016960,word_at(0x40016960)+1)))
expect_fail("STRIDE mutant lsl #7->#6 (0x80->0x40) at 0x400168E4",
            lambda: assert_stride(mutated(0x400168E4,0xE1A00300)))

print(f"\n{'PASS' if not fails else 'FAIL'} t341-parser: {len(fails)} failure(s): {fails}")
sys.exit(1 if fails else 0)
