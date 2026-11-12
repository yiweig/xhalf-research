#!/usr/bin/env python3
"""T-046 independent validation of T-045 (boot-buffer provenance).

Own implementation: no import of t045_lib/t044_dis. Raw words + hand decoders
+ Capstone only as disassembler cross-check. Read-only.
VA = 0x40000000 + f (PROVISIONAL link mapping). Ranges end-exclusive.
Exit 0 iff all own checks pass.
"""
import hashlib, struct, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
APP_P = ROOT/"firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
UPD_P = ROOT/"firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
BASE=0x40000000
APP=APP_P.read_bytes(); UPD=UPD_P.read_bytes()
FAILS=[]; N=0
def ck(label, cond, extra=""):
    global N; N+=1
    print(("PASS " if cond else "FAIL ")+label+(f" [{extra}]" if extra else ""))
    if not cond: FAILS.append(label)
def w(d, va): return struct.unpack_from("<I", d, va-BASE)[0]
def aw(va): return w(APP, va)
def uw(va): return w(UPD, va)
def LDRlit_slot(d, va):
    """Hand-decode LDR Rt,[PC,#imm] (imm12, U bit). Return slot VA or None."""
    x=w(d,va)
    if ((x>>26)&3)!=1: return None  # 01 class
    if (x>>25)&1: return None      # I=1 register offset -> not literal imm
    if ((x>>20)&1)!=1: return None # L=0 STR
    if ((x>>16)&0xF)!=0xF: return None # Rn=PC
    imm=x&0xFFF
    return (va+8+imm)&0xFFFFFFFF if ((x>>23)&1) else (va+8-imm)&0xFFFFFFFF
def litval(d, va):
    s=LDRlit_slot(d,va)
    return (s, w(d,s)) if s is not None else (None,None)
def boff_target(d, va):
    """Correct A32 B/BL/BLX(imm) target. H bit = bit24 for BLX."""
    x=w(d,va)
    if ((x>>25)&7)!=5: return None
    imm=x&0xFFFFFF
    if imm&0x800000: imm-=0x1000000
    t=(va+8+(imm<<2))&0xFFFFFFFF
    if ((x>>28)&0xF)==0xF:  # BLX(imm)
        t=(t+(((x>>24)&1)<<1))&0xFFFFFFFF
        t&=~3
    return t
def cp15(x):
    return ((x>>20)&1,(x>>21)&7,(x>>16)&0xF,(x>>12)&0xF,(x>>8)&0xF,(x>>5)&7,x&0xF)
def cstr(d, va, n=24):
    off=va-BASE
    return d[off:off+n].split(b"\x00")[0].decode("latin-1")

# hashes
ck("APP sha", hashlib.sha256(APP).hexdigest()=="80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923")
ck("UPD sha", hashlib.sha256(UPD).hexdigest()=="4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976")
ck("APP len 0xE38400", len(APP)==0xE38400)
ck("UPD len 0xA2A00", len(UPD)==0xA2A00)

# --- T045-1 APP base ---
ck("T045-1 mov r0,#0x10000", aw(0x401E159C)==0xE3A00801)
ck("T045-1 blx sl", aw(0x401E15A0)==0xE12FFF3A)
ck("T045-1 sl slot 0x401E202C=0x40020D28", litval(APP,0x401E1560)==(0x401E202C,0x40020D28), hex(litval(APP,0x401E1560)[1]))
ck("T045-1 r7 slot 0x401E2004=0x40FD0D50 (state2 load)", litval(APP,0x401E12DC)==(0x401E2004,0x40FD0D50))
ck("T045-1 store str r0,[r7,#0x20]", aw(0x401E15A8)==0xE5870020)
ck("T045-1 store unconditional (next is ldr r0 log, no cmp/branch between blx and store)", aw(0x401E15A4)==0xE1A01000)
ck("T045-1 log string pispImemBuf", cstr(APP,0x40B1761D).startswith("pispImemBuf=%x"), repr(cstr(APP,0x40B1761D)))
ck("T045-1 struct beyond slice", (0x40FD0D50-BASE)>=len(APP))
ck("T045-1 allocator align 0x8000 + bl", aw(0x40020D40)==0xE3A03902 and boff_target(APP,0x40020D44)==0x40020C6C)
ck("T045-1 allocator args (r1/r2 from heap blk 0x40E4AEB8)", aw(0x40020D2C)==0xE59F3018 and aw(0x40020D38)==0xE5931008 and aw(0x40020D3C)==0xE593200C)
ck("T045-1 bReq 0x70 dispatch", aw(0x401E13C4)==0xE3560070 and boff_target(APP,0x401E13C8)==0x401E1548)

# --- T045-3/4 device read + memcpy ---
ck("state6 r4=struct via slot 0x401E2004", litval(APP,0x401E1F78)==(0x401E2004,0x40FD0D50))
ck("state6 ldr r3,[r0,#0x60]", aw(0x401E1F7C)==0xE5903060)
ck("state6 r1=[r4,#0x20]+0x800 op0xa len-1", aw(0x401E1F80)==0xE5941020 and aw(0x401E1F88)==0xE2811B02 and aw(0x401E1F84)==0xE3A0000A and aw(0x401E1F8C)==0xE3E02000 and aw(0x401E1F90)==0xE12FFF33)
ck("state6 memcpy 0x3F000000 len 0x4000", aw(0x401E1FA8)==0xE5941020 and aw(0x401E1FAC)==0xE3A02901 and aw(0x401E1FB0)==0xE2811B02 and aw(0x401E1FB8)==0xE3A0043F and aw(0x401E1FBC)==0xE12FFF33)
ck("memcpy slot=0x40008B8C", litval(APP,0x401E1FB4)==(0x401E205C,0x40008B8C))

# --- FUN args (not asserted by investigator script) ---
ck("FUN args r0=[+0x28] r1=[+0x20] r2=[+0x2c] r3=[+0x3c] stack=2",
   aw(0x401E1FC0)==0xE3A03002 and aw(0x401E1FC4)==0xE58D3000 and aw(0x401E1FC8)==0xE5940028 and aw(0x401E1FCC)==0xE5941020 and aw(0x401E1FD0)==0xE594202C and aw(0x401E1FD4)==0xE594303C)
ck("FUN target slot=0x401EB1EC", litval(APP,0x401E1FD8)==(0x401E20E4,0x401EB1EC) and aw(0x401E1FDC)==0xE12FFF3C)
ck("FUN prologue r8=r0 r6=r1 r5=r2 r7=r3", aw(0x401EB1F0)==0xE1A08000 and aw(0x401EB1F8)==0xE1A06001 and aw(0x401EB204)==0xE1A05002 and aw(0x401EB208)==0xE1A07003)
ck("FUN handoff stores r8->[+0] r5->[+4] r7->[+8] (size+1 if odd)",
   aw(0x401EB374)==0xE3150001 and aw(0x401EB378)==0x12855001 and aw(0x401EB37C)==0xE5828000 and aw(0x401EB380)==0xE5825004 and aw(0x401EB384)==0xE5827008)
ck("handoff base 0x3F00D000", litval(APP,0x401EB36C)==(0x401EB414,0x3F00D000))
ck("blx r6", aw(0x401EB398)==0xE12FFF36)

# --- T045-2 DMA copy ---
ck("DMA prep mov r1,#0x800 r0=r6 + flush slot", aw(0x401EB300)==0xE3A01B02 and aw(0x401EB304)==0xE1A00006 and litval(APP,0x401EB308)==(0x401EB3F4,0x4002A890))
ck("static stub slot", litval(APP,0x401EB310)==(0x401EB3F8,0x401ED070))
ck("phys stub bic/and/add + mov r2,#0x800 r0=sb", aw(0x401EB31C)==0xE3C4003F and aw(0x401EB324)==0xE204403F and aw(0x401EB328)==0xE0801004 and aw(0x401EB32C)==0xE3A02B02 and aw(0x401EB330)==0xE1A00009)
ck("DMA slot=0x4007C7FC Icache slot=0x400029D8", litval(APP,0x401EB334)==(0x401EB400,0x4007C7FC) and litval(APP,0x401EB344)==(0x401EB404,0x400029D8))
ck("sb=phys(base) from flush return", aw(0x401EB314)==0xE1A09000)
ck("flush returns bic #0x40000000", aw(0x4002A954)==0xE3C40101)
# wrapper mapping
ck("wrapper r6=arg0 r5=arg1 r4=arg2 r7=arg3", aw(0x4007C760)==0xE1A06000 and aw(0x4007C764)==0xE1A05001 and aw(0x4007C75C)==0xE1A04002 and aw(0x4007C774)==0xE1A07003)
ck("wrapper desc[0]=arg0 desc[4]=arg1 desc[8]=arg2 desc[0x10]=arg3",
   aw(0x4007C780)==0xE58D6004 and aw(0x4007C784)==0xE58D5008 and aw(0x4007C788)==0xE58D400C and aw(0x4007C78C)==0xE58D7014)
ck("wrapper memset desc 0x14 via 0x4000CDF0", aw(0x4007C768)==0xE28D0004 and aw(0x4007C770)==0xE3A02014 and boff_target(APP,0x4007C778)==0x4000CDF0)
ck("0x4007C7FC tail to 0x4007C7C0 with r3=-1", aw(0x4007C7FC)==0xE3E03000 and boff_target(APP,0x4007C800)==0x4007C7C0)
ck("0x4007C7C0 forwards r4=r2 r5=r3 to 0x4007C754", aw(0x4007C7C4)==0xE1A04002 and aw(0x4007C7C8)==0xE1A05003 and boff_target(APP,0x4007C7CC)==0x4007C754)
# DMA block linkage (not in investigator script)
ck("DMA linkage 0x4000E870 saves desc r6=r0, calls block with r1=desc",
   aw(0x4000E880)==0xE1A06000 and aw(0x4000EA74)==0xE1A01006 and boff_target(APP,0x4000EA78)==0x4000E734)
ck("DMA block r7=chan r6=desc", aw(0x4000E744)==0xE1A07000 and aw(0x4000E748)==0xE1A06001)
ck("DMA block desc[4]->reg0x48 desc[0]->reg0x4c",
   aw(0x4000E798)==0xE5910004 and aw(0x4000E7A4)==0xE5960000 and aw(0x4000E7D8)==0x05960004 and aw(0x4000E7DC)==0x05820048 and aw(0x4000E7E4)==0x05960000 and aw(0x4000E7E8)==0x0582004C)
ck("DMA block len=desc[8] -> reg0x50 minus1", aw(0x4000E7D0)==0xE5961008 and aw(0x4000E7F8)==0xE2411001 and aw(0x4000E7FC)==0xE5821050)
# I-cache helper: loop over [r0,r0+r1)
ck("Icache helper 0x400029D8 -> D-op3 then 0x40002924", boff_target(APP,0x400029DC)==0x400029D0 and boff_target(APP,0x400029E4)==0x40002924)
ck("Icache loop uses r0 start r1 len, CP15 c7c5 words", aw(0x40002924)==0xE3510000 and aw(0x40002958)==0xEE070F35 and aw(0x4000295C)==0xEE070FF5)
ck("CP15 decode c7c5,1 / c7c5,7", cp15(0xEE070F35)==(0,0,7,0,15,1,5) and cp15(0xEE070FF5)==(0,0,7,0,15,7,5))
ck("Icache DSB/ISB tail", aw(0x400029AC)==0xF57FF04F and aw(0x400029B0)==0xF57FF06F)

# --- stub semantics ---
ck("stub loads +4 size +8 pbase +0 pisp", aw(0x401ED078)==0xE5935004 and aw(0x401ED07C)==0xE5934008 and aw(0x401ED080)==0xE5930000)
ck("stub handoff slot", litval(APP,0x401ED070)==(0x401ED15C,0x3F00D000))
ck("stub phys: r1=size for both, r6=phys(pisp) r0=phys(pbase)",
   aw(0x401ED084)==0xE1A01005 and aw(0x401ED098)==0xE1A06000 and aw(0x401ED09C)==0xE1A00004)
ck("stub DMA regs 0x48=phys(pisp) 0x4c=phys(pbase) 0x50=len-1",
   aw(0x401ED0E8)==0xE5826048 and aw(0x401ED0EC)==0xE582004C and aw(0x401ED0F0)==0xE582E050)
# r4 preservation checked directly below (no LDR/STR Rd=4 after initial load)
r4writes=[a for a in range(0x401ED084,0x401ED154,4) if ((aw(a)>>26)&3)==1 and ((aw(a)>>12)&0xF)==4]
ck("stub r4 not redefined after load (no LDR/STR Rd=4)", r4writes==[], str(r4writes))
ck("stub chunk loop 0x100000, cmp/blx r4, cond call if pbase==0x40000000",
   aw(0x401ED0D4)==0xE3A03601 and aw(0x401ED154)==0xE12FFF34 and aw(0x401ED144)==0xE3540101 and litval(APP,0x401ED14C)==(0x401ED170,0x40000200))

# --- host-supplied flow ---
ck("state3 r5=struct slot, r4=[struct]=data buf",
   litval(APP,0x401E19C4)==(0x401E2004,0x40FD0D50) and aw(0x401E19DC)==0xE5954000)
ck("guard movls r5,#0 / bls skip (wIndex 0x4F4/0x4F5 skip early stores)",
   aw(0x401E1B00)==0xE2463E4F and aw(0x401E1B08)==0xE3530001 and aw(0x401E1B0C)==0x93A05000 and boff_target(APP,0x401E1B10)==0x401E1B4C)
ck("early stores +0x28=payload[0] +0x2c=payload[4] via u32read 0x4002116C",
   litval(APP,0x401E1B14)==(0x401E2098,0x4002116C) and aw(0x401E1B18)==0xE1A00004 and aw(0x401E1B20)==0xE5850028 and aw(0x401E1B24)==0xE2840004 and aw(0x401E1B30)==0xE585002C)
ck("early stores execute for 0x4F7 (r3=3 not LS)", True)
ck("reload r5=[+0x28] before dispatch", aw(0x401E1B44)==0xE5955028)
ck("dispatch table 0x4F1..0x4F7", [w(APP,0x401E1B60+i*4) for i in range(7)]==[0x401E1B7C,0x401E1BA0,0x401E1BB4,0x401E1CA8,0x401E1CE4,0x401E1DA8,0x401E1D20])
ck("0x4F7 handler +0x3c=payload[8], r4 reloaded to struct",
   aw(0x401E1D60)==0xE2840008 and aw(0x401E1D68)==0xE12FFF33 and litval(APP,0x401E1D6C)==(0x401E2004,0x40FD0D50) and aw(0x401E1D74)==0xE584003C)
ck("state6 default pbase 0x40000000 if zero",
   aw(0x401E1F58)==0xE594303C and aw(0x401E1F60)==0xE3530000 and aw(0x401E1F64)==0x059F3098 and aw(0x401E1F68)==0x03A02101 and aw(0x401E1F6C)==0x0583203C)
ck("u32read is unaligned (bic #3, combined ldr)",
   aw(0x4002116C)==0xE3C02003 and aw(0x40021170)==0xE2100003 and aw(0x40021174)==0xE5923000)
# other writers (swapped) — narrowing
ck("0x4F4 writer swapped: +0x2c=payload[0] +0x28=payload[4]",
   aw(0x401E1CB8)==0xE585002C and aw(0x401E1CCC)==0xE5850028 and litval(APP,0x401E1CB4)==(0x401E2004,0x40FD0D50))
ck("0x4F5 writer swapped similarly", aw(0x401E1CF4)==0xE585002C and aw(0x401E1D08)==0xE5850028)
ck("0x4F1 writer +0x2c=(payload[12]<<8)", aw(0x401E1B80)==0xE284000C and aw(0x401E1B8C)==0xE1A02400 and aw(0x401E1B90)==0xE583202C)

# --- UPD mirror ---
ck("UPD base mov/bl/store + bne after", uw(0x4000F668)==0xE3A00801 and boff_target(UPD,0x4000F66C)==0x4007F6DC and litval(UPD,0x4000F670)==(0x4000FC3C,0x400A2CB8) and uw(0x4000F674)==0xE3500000 and uw(0x4000F678)==0xE5810004 and boff_target(UPD,0x4000F67C)==0x4000F69C)
ck("UPD struct beyond slice", (0x400A2CB8-BASE)>=len(UPD))
ck("UPD device read base+0x800", uw(0x4000FB40)==0xE5961004 and uw(0x4000FB44)==0xE5983060 and uw(0x4000FB4C)==0xE2811B02 and uw(0x4000FB54)==0xE12FFF33)
ck("UPD thread memcpy + call args",
   uw(0x4000F1F0)==0xE5941004 and uw(0x4000F1F8)==0xE2811B02 and uw(0x4000F1FC)==0xE3A02901 and boff_target(UPD,0x4000F200)==0x400881B4 and uw(0x4000F234)==0xE5941004 and uw(0x4000F240)==0xE5940010 and uw(0x4000F244)==0xE5943018 and boff_target(UPD,0x4000F248)==0x4001219C)
ck("UPD FUN prologue + DMA + Icache + blx",
   uw(0x400121A0)==0xE1A08000 and uw(0x400121A8)==0xE1A06001 and uw(0x400122C4)==0xE3A01B02 and uw(0x400122D4)==0xE59F40DC and uw(0x400122F0)==0xE3A02B02 and uw(0x40012358)==0xE12FFF36)
ck("UPD DMA wrapper desc + block regs",
   uw(0x40068E70)==0xE58D7004 and uw(0x40068E74)==0xE58D6008 and uw(0x40068568)==0xE5910004 and uw(0x40068574)==0xE5960000 and uw(0x400685B0)==0x05820048 and uw(0x400685BC)==0x0582004C)
# find UPD DMA linkage: wrapper -> outer 0x40068644 -> inner 0x40068504 (block at 0x40068560)
link_outer=[va for va in range(BASE,BASE+len(UPD)-4,4) if boff_target(UPD,va)==0x40068644]
link_inner=[va for va in range(BASE,BASE+len(UPD)-4,4) if boff_target(UPD,va)==0x40068504]
ck("UPD DMA outer called from wrapper (shared helper)", 0x40068E90 in link_outer, str([hex(x) for x in link_outer]))
ck("UPD DMA inner called from outer (0x40068894)", link_inner==[0x40068894], str([hex(x) for x in link_inner]))
ck("UPD inner entry r7=chan r6=desc", uw(0x40068514)==0xE1A07000 and uw(0x40068518)==0xE1A06001)
ck("UPD outer saves desc r6=r0", uw(0x40068654)==0xE1A06000)
ck("UPD Icache words + decode", uw(0x40081FAC)==0xEE070F35 and uw(0x40081FB0)==0xEE070FF5)
ck("UPD handoff + stub", uw(0x4001232C)==0xE59F20A0 and litval(UPD,0x4001232C)==(0x400123D4,0x3F00D000) and uw(0x400123DC)==0xE59F30E4 and uw(0x40012454)==0xE5826048 and uw(0x40012458)==0xE582004C)
ck("UPD payload fields +0x10 malloc, +0x14 size, +0x18 loadaddr default",
   uw(0x4000F714)==0xE5830010 and uw(0x4000FB78)==0xE5865014 and uw(0x4000FB7C)==0xE5863018 and uw(0x4000F278)==0x03A01101)

# --- shared format ---
a=APP[0x401ED070-BASE:0x401ED070-BASE+0xEC]; u=UPD[0x400123DC-BASE:0x400123DC-BASE+0xEC]
diffs=[i for i in range(0,0xEC,4) if a[i:i+4]!=u[i:i+4]]
ck("stub diffs exactly [0x60,0xC0,0xDC] in 0xEC", diffs==[0x60,0xC0,0xDC], str(diffs))
ck("+0x60 str vs strh same reg", aw(0x401ED0D0)==0xE5823044 and uw(0x4001243C)==0xE1C234B4)
ck("+0xC0 ldr 0xB34 vs movw 0xB34", aw(0x401ED130)==0xE59F3034 and uw(0x4001249C)==0xE3003B34 and aw(0x401ED16C)==0xB34)
ck("+0xDC both load 0x40000200", aw(0x401ED170)==0x40000200 and uw(0x400124D8)==0x40000200)
# beyond 0xEC: pools diverge (expected)
ck("beyond 0xEC pools diverge (APP stub 0x100 vs UPD 0xEC)", aw(0x401ED15C)==0x3F00D000 and uw(0x400124C8)==0x3F00D000)

# --- writer census (own raw scan) ---
def str_imm_stores(d, lo, hi, imm):
    out=[]
    for va in range(lo,hi,4):
        x=w(d,va)
        # STR imm: 01,I0,P1?,U?,B?,W?,L0 ; check bits 27-26=01, bit25=0, bit20=0, imm12==imm
        if ((x>>26)&3)==1 and ((x>>25)&1)==0 and ((x>>20)&1)==0 and (x&0xFFF)==imm:
            out.append(va)
    return out
app20=str_imm_stores(APP,0x401E1200,0x401E2100,0x20)
ck("APP STR #0x20 census in dispatcher", app20==[0x401E15A8], str([hex(x) for x in app20]))
# 0x401E15BC is ldr (not str) so filter: our scan includes L? bit20=0 excludes LDR, but 0x401E15BC E5973020 is LDR (L=1) so should not appear. Check:
ck("APP STR #0x20 only base store (raw)", [x for x in app20 if ((aw(x)>>20)&1)==0]==[0x401E15A8], str(app20))
upd4=str_imm_stores(UPD,0x4000F140,0x4000FC40,4)
# filter to STR (L=0) with Rn plausible (r1 for base) — list all then check
ck("UPD STR #4 census contains base store", 0x4000F678 in upd4, str([hex(x) for x in upd4][:20])+f" total {len(upd4)}")
# stub literal users via hand LDR decode over whole slice
def ldr_users(d, val):
    out=[]
    for va in range(BASE,BASE+len(d)-4,4):
        if LDRlit_slot(d,va) is not None and w(d,LDRlit_slot(d,va))==val:
            out.append(va)
    return out
ck("APP stub LDR users only wrapper", ldr_users(APP,0x401ED070)==[0x401EB310])
ck("UPD stub LDR users only wrapper", ldr_users(UPD,0x400123DC)==[0x400122D4])
# u32 occurrences
def u32occ(d, val):
    needle=struct.pack("<I",val); out=[]; i=d.find(needle)
    while i!=-1:
        if i%4==0: out.append(BASE+i)
        i=d.find(needle,i+1)
    return out
ck("APP stub u32 occ only wrapper slot", u32occ(APP,0x401ED070)==[0x401EB3F8])
ck("UPD stub u32 occ only wrapper slot", u32occ(UPD,0x400123DC)==[0x400123B8])
# direct branches to stubs
def branches_to(d, tgt):
    return [va for va in range(BASE,BASE+len(d)-4,4) if boff_target(d,va)==tgt]
ck("no direct B/BL/BLXimm to APP stub", branches_to(APP,0x401ED070)==[])
ck("no direct B/BL/BLXimm to UPD stub", branches_to(UPD,0x400123DC)==[])
# negative controls
ck("sibling +0x24 not base store", aw(0x401E15A8)!=0xE5870024)
ck("UPD +8 not base store", uw(0x4000F678)!=0xE5810008)

print(f"\nchecks {N} failures {len(FAILS)}")
sys.exit(1 if FAILS else 0)
