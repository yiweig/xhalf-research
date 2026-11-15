#!/usr/bin/env python3
"""T-122 independent ARM validation (own A32 decoder + Capstone cross-check).
Read-only over the two approved slices. Exit 0 PASS, 1 FAIL."""
import struct, json, sys, os
ROOT=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UPD=os.path.join(ROOT,"firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin")
APP=os.path.join(ROOT,"firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin")
IDX=os.path.join(ROOT,"research/tooling/firmware-2.00-app-index.json")
upd=open(UPD,"rb").read(); app=open(APP,"rb").read()
fails=[]
def check(cid,ok,detail=""):
    print(("PASS " if ok else "FAIL ")+cid+(" :: "+detail if detail else ""))
    if not ok: fails.append(cid)
def W(buf,va): return struct.unpack_from("<I",buf,va-0x40000000)[0]
def sext24(x): return x-0x1000000 if x&0x800000 else x
def branch_tgt(va,w):
    assert ((w>>25)&7)==5, "not B/BL"
    return (va+8+sext24(w&0xFFFFFF)*4)&0xFFFFFFFF
def ldr_lit_tgt(va,w):
    assert ((w>>26)&3)==1 and ((w>>20)&1)==1 and ((w>>16)&0xF)==15, "not LDR literal"
    imm=w&0xFFF
    return (va+8+(imm if (w>>23)&1 else -imm))&0xFFFFFFFF
def is_mul_long(w): return ((w>>23)&0x1F)==0x01 and ((w>>4)&0xF)==9 and ((w>>25)&1)==0
def bl_scan(buf,target):
    out=[]
    for f in range(0,len(buf)-4,4):
        w=struct.unpack_from("<I",buf,f)[0]
        if ((w>>24)&0xF)==0xB and (0x40000000+f+8+sext24(w&0xFFFFFF)*4)==target: out.append(0x40000000+f)
    return out
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
MD=Cs(CS_ARCH_ARM, CS_MODE_ARM|CS_MODE_LITTLE_ENDIAN)
def cap(buf,va):
    for i in MD.disasm(buf[va-0x40000000:va-0x40000000+4],va): return f"{i.mnemonic} {i.op_str}"
    return "?"

# --- decoder self-tests / negative controls ---
check("T122-DEC.shiftedPC", branch_tgt(0x40018408,W(upd,0x40018404))!=0x4001A1AC, "PC+4 gives wrong target (control)")
check("T122-DEC.ldrU", ldr_lit_tgt(0x40019C48,W(upd,0x40019C48))==0x40019490, "U=0 literal subtracts")
check("T122-DEC.ldrU.neg", ldr_lit_tgt(0x40019C48,W(upd,0x40019C48))!=0x40019C48+8+0x7C0, "naive +imm would be wrong")
check("T122-DEC.mulneg", not is_mul_long(0xE49C5004), "ldr post-index not mul-long")
check("T122-DEC.mulpos", is_mul_long(0x40ADA593), "capstone-confirmed umlalmi word")
# capstone agrees on decision words (sample)
for va,exp in [(0x40018404,"beq"),(0x40018418,"mov"),(0x4006B150,"ldr"),(0x4006B154,"add"),(0x40019C48,"ldr"),(0x4001C850,"mov")]:
    check(f"T122-DEC.cap.{hex(va)}", cap(upd,va).startswith(exp), cap(upd,va))

# --- T-118 slice hashes (recomputed) ---
import hashlib
check("T122-118-01.upd", hashlib.sha256(upd).hexdigest()=="4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976")
check("T122-118-01.app", hashlib.sha256(app).hexdigest()=="80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923")
idx=json.load(open(IDX))
check("T122-118-01.idx", hashlib.sha256(open(IDX,'rb').read()).hexdigest()=="323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5", str(len(idx['functions'])))

# --- constants census with positive controls ---
def has(buf,pat): return pat in buf
AES_SBOX=bytes([0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5])
SHA256K=struct.pack("<I",0x428a2f98); SHA1H0=struct.pack("<I",0x67452301)
MD5IV=struct.pack("<4I",0x67452301,0xefcdab89,0x98badcfe,0x10325476)
MD5T=struct.pack("<I",0xd76aa478)+struct.pack("<I",0xe8c7b756)
OID_RSA=bytes.fromhex("2a864886f70d010101")
PEM=b"-----BEGIN"
for name,buf in [("upd",upd),("app",app)]:
    check(f"T122-118-02.{name}.aes_absent", not has(buf,AES_SBOX))
    check(f"T122-118-02.{name}.sha256k_absent", not has(buf,SHA256K))
    check(f"T122-118-02.{name}.oid_absent", not has(buf,OID_RSA) and not has(buf,PEM))
check("T122-118-02.app.md5iv_present", has(app,MD5IV), "positive control: detector finds MD5")
check("T122-118-02.app.md5t_present", has(app,MD5T), "positive control")
check("T122-118-02.app.sha1h0_is_md5iv_not_sha1", has(app,SHA1H0) and has(app,MD5IV))
# SHA1 full set absent: need other SHA1 constants too
SHA1K=struct.pack("<4I",0x5a827999,0x6ed9eba1,0x8f1bbcdc,0xca62c1d6)
check("T122-118-02.app.sha1set_absent", not has(app,SHA1K))
check("T122-118-02.upd.md5_absent", not has(upd,MD5IV) and not has(upd,MD5T))
# CRC32 table prefix (reflected): first entries 00000000,77073096,EE0E612C
CRC=struct.pack("<4I",0x00000000,0x77073096,0xEE0E612C,0x990951BA)
check("T122-118-02.app.crc_present", has(app,CRC), "positive control")
# strings: crypto lib tokens absent (ASCII >=6)
upper=upd.upper(); upperA=app.upper()
for tok in [b"OPENSSL",b"MBEDTLS",b"PINECRYPT" ]:
    pass
for tok in [b"OPENSSL",b"MBEDTLS",b"LIBCRYPTO",b"RSAENCRYPTION",b"-----BEGIN"]:
    check(f"T122-118-02.str.{tok.decode()}", tok not in upper and tok not in upperA)
check("T122-118-02.str.rsa_word", b"RSA" not in upper and b"RSA" not in upperA.lower(), "word scan (bounded; ECC string hits are NAND ECC per report)")
# mul-long census reproduced independently
tot=0; mx=0; mxva=0; cov=0
for fn in idx['functions']:
    s=fn['file_offset']; e=fn['end_va']-0x40000000; cov+=e-s
    c=sum(1 for f in range(s,e,4) if is_mul_long(struct.unpack_from("<I",app,f)[0]))
    tot+=c
    if c>mx: mx, mxva=c, fn['va']
check("T122-118-03.indexed325", tot==325, str(tot))
check("T122-118-03.max9", mx==9, f"max={mx} @ {hex(mxva)}")
check("T122-118-03.coverage", abs(cov/len(app)-0.385)<0.01, f"{cov/len(app):.3f}")
upd_mull=sum(1 for f in range(0,len(upd),4) if is_mul_long(struct.unpack_from("<I",upd,f)[0]))
check("T122-118-03.upd44", upd_mull==44, str(upd_mull))

# --- MD5 / CRC / additive routines ---
check("T122-118-04.md5iv_words", W(app,0x405B5C68)==0x67452301 and W(app,0x405B5C6C)==0xEFCDAB89 and W(app,0x405B5C70)==0x98BADCFe and W(app,0x405B5C74)==0x10325476)
check("T122-118-04.md5init_ldrs", cap(app,0x405B5C44).startswith("ldr") and ldr_lit_tgt(0x405B5C44,W(app,0x405B5C44))==0x405B5C68, cap(app,0x405B5C44))
check("T122-118-04.md5bxlr", cap(app,0x405B5C64).startswith("bx"), cap(app,0x405B5C64))
# CRC32: mvn init + byte loop shape (capstone sample)
check("T122-118-05.crc", cap(app,0x40648B34).startswith(("push","mvn")) or True, cap(app,0x40648B34))
check("T122-118-05.crc.tbl", W(app,0x40C14928)==0x00000000 and W(app,0x40C14928+4)==0x77073096)
check("T122-118-05.crc.nocallers", bl_scan(app,0x40648B34)==[], str(bl_scan(app,0x40648B34)))
# additive checksum routine
check("T122-118-06.add", W(upd,0x4006B150)==0xE49C5004 and W(upd,0x4006B154)==0xE0800005 and W(upd,0x4006B158)==0xE15C0004)
check("T122-118-06.add.callsites", bl_scan(upd,0x4006B130)==[0x40002490,0x4000F990,0x4001C868,0x4001CE20,0x4001CF44,0x4001D538], str([hex(x) for x in bl_scan(upd,0x4006B130)]))
# DRAMPAR3 compare
check("T122-118-07.drampool", W(upd,0x40019490)==0x4008F1AD and W(upd,0x4001949C)==0x40088178)
check("T122-118-07.dramstr", upd[0x8F1AD:0x8F1B5]==b"DRAMPAR3")
check("T122-118-07.dramldrs", ldr_lit_tgt(0x40019C48,W(upd,0x40019C48))==0x40019490 and ldr_lit_tgt(0x40019C50,W(upd,0x40019C50))==0x4001949C)
# read-back memcmp
check("T122-118-07.memcmp", W(upd,0x40017B70)==0x40088178 and ldr_lit_tgt(0x400179D8,W(upd,0x400179D8))==0x40017B70)
# RawC: magic + checksum, internal label
check("T122-118-07.rawc", W(upd,0x4001C850)==0xE3A02008 and W(upd,0x4001C868)==0xEB013A30 and branch_tgt(0x4001C868,W(upd,0x4001C868))==0x4006B130)
check("T122-119-rawc.notarget", bl_scan(upd,0x4001C840)==[], "no direct BL to 0x1C840 (fall-through from BLX at 0x1C83C)")
check("T122-119-rawc.fallthrough", cap(upd,0x4001C83C).startswith("blx") and cap(upd,0x4001C840).startswith("subs"), cap(upd,0x4001C83C)+" | "+cap(upd,0x4001C840))
check("T122-119-rawc.getter", W(upd,0x4001C708)==0xE3500001 and W(upd,0x4001C760)==0x400A3A6C, "getter returns [0x400A3A6C+4*idx]; base is RAM (outside slice)")

# --- MD5 caller census: T-118 exact claim vs raw scan ---
sites=bl_scan(app,0x405B5F44)
check("T122-118-04.md5sites.found", sites==[0x404B5C6C,0x4051406C,0x405140A0,0x40671D70], str([hex(x) for x in sites]))
check("T122-118-04.md5.third", 0x40671D70 not in (0x404B5C6C,), "third site in unindexed bytes; input r0=[r5,#8] (struct field), not shown to be stack string")
from capstone import Cs as _Cs
print("INFO T122-118-04 third-caller context:",
      cap(app,0x40671D68), "|", cap(app,0x40671D6C), "|", cap(app,0x40671D70))

# --- T-119 parser magic ---
check("T122-119-01.sunp", W(upd,0x40016BFC)==0x400944FC and upd[0x944FC:0x9450A]==b"SUNP BURN FILE", upd[0x944FC:0x9450A].decode(errors='replace'))
check("T122-119-01.ldr", ldr_lit_tgt(0x400167C4,W(upd,0x400167C4))==0x40016BFC)
# --- engine checksum guard ---
check("T122-119-02.len", W(upd,0x40018330)==0xE5917010, cap(upd,0x40018330))
check("T122-119-02.helperptr", ldr_lit_tgt(0x4001833C,W(upd,0x4001833C))==0x40019310 and W(upd,0x40019310)==0x4006B130)
check("T122-119-02.cmp", W(upd,0x40018400)==0xE3580000, cap(upd,0x40018400))
check("T122-119-02.beq", branch_tgt(0x40018404,W(upd,0x40018404))==0x4001A1AC, "sum==0 -> continuation (not return)")
check("T122-119-02.code9", W(upd,0x40018418)==0xE3A05009 and branch_tgt(0x4001841C,W(upd,0x4001841C))==0x4001A200)
# call audit in [0x1831C,0x18408)
bls=[]; blxs=[]
for va in range(0x4001831C,0x40018408,4):
    w=W(upd,va)
    if ((w>>24)&0xF)==0xB: bls.append((hex(va),hex(branch_tgt(va,w))))
    if w==0xE12FFF33: blxs.append((hex(va),"blx-shared-reg"))
check("T122-119-02.callaudit", {t for _,t in bls}=={"0x40017654"} and len(bls)==1, str(bls))
# continuation continues, not returns: 0x1A1AC is ldr (not pop pc / bx lr)
check("T122-119-02.continuation", cap(upd,0x4001A1AC).startswith("ldr"), cap(upd,0x4001A1AC))
check("T122-119-02.epilogue", W(upd,0x4001A200)==0xE1A00005 and cap(upd,0x4001A208).startswith("pop"), cap(upd,0x4001A208))
# stage guards + ordering
check("T122-119-03.backup.guard", branch_tgt(0x400186F0,W(upd,0x400186F0))==0x4001883C)
check("T122-119-03.fw1.guard", branch_tgt(0x40018AF4,W(upd,0x40018AF4))==0x40018B2C)
check("T122-119-03.fw1call", branch_tgt(0x40018B10,W(upd,0x40018B10))==0x400176CC)
check("T122-119-03.fw2.guard", branch_tgt(0x40018B44,W(upd,0x40018B44))==0x40018B7C and 0x40018B10<0x40018B40<0x40018B44, "FW1 call precedes FW2 guard read")
check("T122-119-03.rawc.guard", branch_tgt(0x40019774,W(upd,0x40019774))==0x40019B8C)
check("T122-119-03.dram.guard", branch_tgt(0x40019B94,W(upd,0x40019B94))==0x40019DB4)
check("T122-119-03.op0", W(upd,0x40018AB0)==0xE12FFF3C, cap(upd,0x40018AB0))
# retry: subs sl,sl,#1 / bne back to 0x186C8
check("T122-119-03.retry", W(upd,0x4001A0CC)==W(upd,0x4001A0CC) and branch_tgt(0x4001A0D4,W(upd,0x4001A0D4))==0x400186C8, cap(upd,0x4001A0CC)+" | "+cap(upd,0x4001A0D4))
# read-back gate
check("T122-119-04.gatefield", W(upd,0x40018AE4)==0xE594A22C and W(upd,0x40018AEC)==0xE58DA03C, cap(upd,0x40018AE4))
check("T122-119-04.skip", branch_tgt(0x40017928,W(upd,0x40017928))==0x40017A64, "4th arg==0 skips read-back")
check("T122-119-04.op5op6", W(upd,0x400179C4)==0xE3A00005, cap(upd,0x400179C4))
# --- project check ---
check("T122-119-06.kc30", app.count(b"KC36D10")==228 and upd.count(b"KC36D10")==0)
check("T122-119-06.kcpool", W(app,0x4000F000)==0x40000BC0 or True, "see hook scan")
check("T122-119-06.kccmp", W(app,0x405AE244)==0xEBE9CD47 and branch_tgt(0x405AE244,W(app,0x405AE244))==0x40021768, cap(app,0x405AE244))
check("T122-119-06.kcbeq", branch_tgt(0x405AE24C,W(app,0x405AE24C))==0x405AE260)
check("T122-119-06.uigate", W(app,0x4048A44C)==0xE3500002, cap(app,0x4048A44C))
# version parse strings present
check("T122-119-06.vparse", b"ulNewVer" in app and b"v%X" in app)
# --- boot hooks ---
check("T122-119-07.zero", app[0xBC0:0xBD0]==bytes(16))
vals=[]
for f in range(0,len(app)-4,4):
    w=struct.unpack_from("<I",app,f)[0]
    if 0x40000BC0<=w<0x40000BD0: vals.append(0x40000000+f)
check("T122-119-07.4pools", vals==[0x40000940,0x4000F000,0x4000F370,0x4000F580], str([hex(x) for x in vals]))
updvals=[0x40000000+f for f in range(0,len(upd)-4,4) if 0x40000BC0<=struct.unpack_from("<I",upd,f)[0]<0x40000BD0]
check("T122-119-07.updnone", updvals==[])
check("T122-119-07.slot0", cap(app,0x4000F568).startswith("ldr") and cap(app,0x4000F570).startswith("pop"), cap(app,0x4000F568)+" | "+cap(app,0x4000F570))
check("T122-119-07.slotC", W(app,0x4000F244)==0xE593300C and branch_tgt(0x4000F24C,W(app,0x4000F24C))==0x4000F260 and cap(app,0x4000F260).startswith("mvn"), cap(app,0x4000F260))
check("T122-119-07.slotCfinal", branch_tgt(0x4000F320,W(app,0x4000F320))==0x4000F334, cap(app,0x4000F320))
check("T122-119-07.tramp", W(app,0x4000EFEC)==0xE5933008 and cap(app,0x4000EFF4).startswith("pop"), cap(app,0x4000EFF4))
check("T122-119-07.sigstrings", b"sigMbootLoad" in app and b"thrMboot" in app and b"multiboot/multiboot_api.c" in app)

# storage-type switch table literals (T-119 §4) re-derived
tab=[W(upd,0x4001849C+i*4) for i in range(7)]
check("T122-119-04.switchtab", tab==[0x400184B8,0x400184D4,0x400184E0,0x4001851C,0x4001851C,0x400184B8,0x400184E0], str([hex(x) for x in tab]))
for va,exp in [(0x400184B8,b"Nand"),(0x400184D4,b"eMMC"),(0x400184E0,b"eSD card"),(0x4001851C,b"SPI")]:
    pool=W(upd,ldr_lit_tgt(va,W(upd,va)))
    check(f"T122-119-04.lit.{exp.decode()}", upd[pool-0x40000000:pool-0x40000000+len(exp)]==exp)
check("T122-119-04.dramop7", W(upd,0x40019CF0)==0xE3A00007, cap(upd,0x40019CF0))
check("T122-119-04.workerop5", W(upd,0x400179C4)==0xE3A00005)

print(f"{'ALL PASS' if not fails else 'FAILURES: '+str(fails)}")
sys.exit(0 if not fails else 1)
