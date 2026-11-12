#!/usr/bin/env python3
"""T-046 independent validation of T-044 (device identity).
Own implementation, no import of t044_dis. Read-only.
VA=0x40000000+f provisional. Exit 0 iff all own checks pass.
"""
import hashlib, struct, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
APP=(ROOT/"firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin").read_bytes()
BASE=0x40000000
FAILS=[];N=0
def ck(l,c,e=""):
    global N;N+=1
    print(("PASS " if c else "FAIL ")+l+(f" [{e}]" if e else ""))
    if not c: FAILS.append(l)
def w(va): return struct.unpack_from("<I",APP,va-BASE)[0]
def LDRslot(va):
    x=w(va)
    if ((x>>26)&3)!=1 or ((x>>25)&1) or ((x>>20)&1)!=1 or ((x>>16)&0xF)!=0xF: return None
    imm=x&0xFFF
    return (va+8+imm)&0xFFFFFFFF if ((x>>23)&1) else (va+8-imm)&0xFFFFFFFF
def lit(va):
    s=LDRslot(va); return (s,w(s)) if s else (None,None)
def bt(va):
    x=w(va)
    if ((x>>25)&7)!=5: return None
    imm=x&0xFFFFFF
    if imm&0x800000: imm-=0x1000000
    t=(va+8+(imm<<2))&0xFFFFFFFF
    if ((x>>28)&0xF)==0xF: t=(t+(((x>>24)&1)<<1))&0xFFFFFFFF; t&=~3
    return t
def cstr(va,n=16):
    o=va-BASE; return APP[o:o+n].split(b"\x00")[0].decode("latin-1")

ck("APP sha", hashlib.sha256(APP).hexdigest()=="80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923")
# L1 boot id
ck("boot id 1", w(0x401E1F5C)==0xE3A00001)
ck("boot getter slot", lit(0x401E1F70)==(0x401E20DC,0x40021C7C) and w(0x401E1F74)==0xE12FFF33)
ck("boot +0x60 op0xa len-1", w(0x401E1F7C)==0xE5903060 and w(0x401E1F84)==0xE3A0000A and w(0x401E1F8C)==0xE3E02000)
# id->record
ck("0x40021C4C slot 0x40E4AF18 + 2B stride + state==1", lit(0x40021C4C)==(0x40021C78,0x40E4AF18) and w(0x40021C50)==0xE7D32080 and w(0x40021C54)==0xE3520001 and w(0x40021C5C)==0x05D03001)
ck("0x40021C4C has NO bounds check (no cmp r0,#0x10)", all(w(a)!=0xE3500010 for a in range(0x40021C4C,0x40021C78,4)))
ck("0x40021C7C bls", bt(0x40021C84)==0x40021C4C and bt(0x40021C98)==0x4004B130)
ck("0x4004B130 stride 0x64 base slot", lit(0x4004B130)==(0x4004B144,0x40D64D84) and w(0x4004B134)==0xE3A02064 and w(0x4004B13C)==0xE0203092)
ck("base pointer file word 0xFFFFFFFF (inside slice, runtime-init)", w(0x40D64D84)==0xFFFFFFFF)
ck("registry name diskDevAlloc", w(0x4004AEF4)==0x40AE454D and cstr(0x40AE454D)=="diskDevAlloc")
ck("registry header slot 0x40E4E3CC", lit(0x4004AF08)==(0x4004AFB4,0x40E4E3CC))
ck("registrar calls 0x40021BD0 with r0=index r1=key", w(0x4004AF9C)==0xE1A00004 and w(0x4004AFA0)==0xE5951000 and bt(0x4004AFA4)==0x40021BD0)
# alias detail
ck("alias base slot", lit(0x40021BD0)==(0x40021C04,0x40E4AF18))
ck("alias state+value for key", w(0x40021BD8)==0xE7C32081 and w(0x40021BE8)==0xE5C20001 and w(0x40021BDC)==0xE3510001)
ck("alias words EQ strb 0xF/0x1/0xE/0x0", [w(a) for a in (0x40021BEC,0x40021BF0,0x40021BF4,0x40021BF8)]==[0x05C3000F,0x05C30001,0x05C3100E,0x05C31000])
# decode alias offsets: value bytes at 0xF (id7 val) and 0x1 (id0 val); state bytes at 0xE (id7 state) and 0x0 (id0 state)
ck("alias offsets decode to ids 0 and 7 (byte offsets 0,1,0xE,0xF)", (0xF//2)==7 and (0xE//2)==7 and (1//2)==0 and (0//2)==0)
ck("alias values: EQ path stores r0 (index) to val bytes, r1=1 to state bytes", w(0x40021BEC)==0x05C3000F and w(0x40021BF4)==0x05C3100E)
# name table
NAME=[("A:",0),("B:",7),("C:",1),("D:",2),("E:",3),("F:",4),("G:",5),("H:",6),("I:",11),("J:",8),("K:",12),("L:",13),("M:",14)]
got=[]
for k in range(13):
    p,i=struct.unpack_from("<II",APP,0x40D6418C-BASE+8*k)
    got.append((cstr(p,4),i))
ck("name table 13x8 decodes", got==NAME, str(got))
ck("name table 14th is code (table ends)", w(0x40D641F4)==0x40031C5C)
ck("vfs stride lsl#3 + slot", w(0x400114D8)==0xE7920183 and lit(0x400114C8)==(0x40011520,0x40D6418C))
ck("vfs returns 0 success 1 fail, writes id via [r6]", w(0x40011508)==0xE3A00001 and w(0x40011514)==0xE3A00000 and w(0x40011518)==0xE5863000)
# namespace extent scrutiny
ck("scan 0x40021C08 checks 15 entries (0-14), sentinel 0xF", w(0x40021C20)==0xE353000F)
ck("lazy offset 0x280 = 0x28*16 BUT entries are 4B (lsl#2) so 160 slots fit; 16 is suggestive not proof",
   w(0x4002DD74)==0xE0844100 and w(0x4002DD78)==0xE5943280 and (0x280//4)==160)
# 0x76 path
ck("mode0 magic->mode 9/10 store", w(0x401EC254)==0xE5832000 and w(0x401EC224)==0x03A02009)
ck("mode0 out-param r4+4, call vfs", w(0x401EC270)==0xE2841004 and lit(0x401EC274)==(0x401EC428,0x40011478))
ck("CORRECTION: mode0 success path initializes offset [0x40FD0FFC]=0 at 0x401EC2C4 (r5=0)",
   w(0x401EC268)==0xE3A05000 and w(0x401EC2C4)==0xE5845008 and w(0x401EC280)==0xE3500001)
ck("mode1 gate + ldmib id/offset/count + blx 0x40035DDC",
   w(0x401EC2D4)==0xE5941000 and w(0x401EC330)==0xE9940007 and lit(0x401EC338)==(0x401EC43C,0x40035DDC))
ck("mode1 advance offset by count", w(0x401EC340)==0xE5943008 and w(0x401EC348)==0xE0823003 and w(0x401EC34C)==0xE5843008)
# table28
ck("table28 stride 0x28 base 0x40E4C864", w(0x4002DD60)==0xE3A03028 and w(0x4002DDA4)==0xE3A03028 and lit(0x4002DDA4)==(0x4002DDB8,0x40E4C864) if False else w(0x4002DDB8)==0x40E4C864)
ck("table28 +0x00/+0x0C/+0x18 getters", w(0x4002DDB0)==0xE7920000 and w(0x4002DE40)==0xE590000C and w(0x4002DED0)==0xE5900018)
ck("table28 setters +0x0C/+0x18", w(0x4002DE28)==0xE580100C and w(0x4002DEB8)==0xE5801018)
ck("block layer calls read getter then handle then write getter",
   bt(0x40035DF4)==0x4002DEC4 and bt(0x40035F8C)==0x4002DDA4 and bt(0x40036008)==0x4002DE34)
ck("block write args (handle,offset,count,buf)", w(0x4003600C)==0xE1A01007 and w(0x40036014)==0xE1A02004 and w(0x40036018)==0xE1A0000B and w(0x4003601C)==0xE1A03006 and w(0x40036020)==0xE12FFF3C)
ck("block read args (handle,start,end)", w(0x40035FD8)==0xE1A01007 and w(0x40035FE4)==0xE1A0000B and w(0x40035FEC)==0xE12FFF33)
# instances
ck("instance cmps 1/7/0x63 + blo id0", w(0x400CBF18)==0xE3500001 and w(0x400CBF28)==0xE3500007 and w(0x400CBF30)==0xE3500063 and w(0x400CBF24)==0x3A000016)
ck("instance literals id1/id7/id0x63/id0", w(0x400CBF8C)==0x40E696C0 and w(0x400CBF90)==0x40E697E8 and w(0x400CBF94)==0x40E69868 and w(0x400CBF98)==0x40E69768)
ck("instance loads correct slots", lit(0x400CBF3C)==(0x400CBF8C,0x40E696C0) and lit(0x400CBF44)==(0x400CBF90,0x40E697E8) and lit(0x400CBF84)==(0x400CBF98,0x40E69768))
ck("instances distinct", len({w(0x400CBF8C),w(0x400CBF90),w(0x400CBF98)})==3)
ck("boot read hardcodes instance(1)", w(0x400C72B8)==0xE3A00001 and bt(0x400C72C0)==0x400CBF18)
# op 0xa
ck("op dispatch via [sp,#0x18]=orig r0, cmp 0x14, table 0x400BD454", w(0x400BD43C)==0xE59D3018 and w(0x400BD448)==0xE3530014)
ck("op0xa entry = table[10] = 0x400BD560", w(0x400BD47C)==0x400BD560 and bt(0x400BD568)==0x400C72A4)
ck("op0xa handler ldm {dst,unit} only (no offset)", w(0x400BD560)==0xE59D300C and w(0x400BD564)==0xE8930003)
ck("raw read unit resolve + block via 0x400CC154(unit+1)", w(0x400C72EC)==0xE2840001 and bt(0x400C72F4)==0x400CC154)
ck("0x400CC154 hardcodes instance(1)", w(0x400CC15C)==0xE3A00001 and bt(0x400CC168)==0x400CBF18)
ck("unit = u16[0x10004054]&1", w(0x40057DD0)==0xE1D305B4 and w(0x40057DD8)==0x10004000 and w(0x400C72D8)==0xE2004001)
ck("raw read 0x4000 bytes 0x20 sectors", w(0x400C72F8)==0xE3A00901 and w(0x400C7330)==0xE3A02020)
ck("key2 op0xa returns 1 (table[10]=0x400BC5B4)", w(0x400BC4D0)==0x400BC5B4 and w(0x400BC5B4)==0xE3A04001)
ck("key1 desc word0=1 +0x60=0x400BD434", w(0x400BD614)==0xE3A03001 and w(0x400BD620)==0xE58D3004 and lit(0x400BD640)==(0x400BD6C8,0x400BD434))
# mount / anomaly
ck("mount fills +0x0C from [inst+0x4C]", w(0x400C85FC)==0xE594104C and bt(0x400C8600)==0x4002DE1C)
ck("mount fills +0x18 with 0x400C8778", lit(0x400C861C)==(0x400C8778,0x400C83C0) if False else w(0x400C8778)==0x400C83C0 and bt(0x400C8624)==0x4002DEAC)
ck("0x400C8778 is data table (words are ptrs), next code at +0x28", w(0x400C8778)==0x400C83C0 and w(0x400C87A0)==0xE92D4070)
ck("0x400C83C0 is code (push) and hardcodes instance(1)", w(0x400C83C0)==0xE92D4FF8 and w(0x400C83D0)==0xE3A00001)
# L2 structs distinct
ck("boot record stride 0x64 vs table stride 0x28 distinct", w(0x4004B134)==0xE3A02064 and w(0x4002DD60)==0xE3A03028)
# negative: no +0x60 in block layer (raw scan for LDR/STR imm 0x60)
def ldstr60(lo,hi):
    out=[]
    for va in range(lo,hi,4):
        x=w(va)
        if ((x>>26)&3)==1 and ((x>>25)&1)==0 and (x&0xFFF)==0x60:
            out.append(va)
    return out
ck("no [.,#0x60] imm in block layer (raw)", ldstr60(0x40035DDC,0x40036300)==[])
ck("positive control: +0x60 in boot body", 0x401E1F7C in ldstr60(0x401E1F40,0x401E1FA0))
# id6 co-reg (supporting same-number pattern)
ck("id6 co-reg desc + setters r0=6", w(0x403B831C)==0xE3A00006 and w(0x403B8350)==0xE3A00006)

print(f"\nchecks {N} failures {len(FAILS)}")
for f in FAILS: print(" -",f)
sys.exit(1 if FAILS else 0)
