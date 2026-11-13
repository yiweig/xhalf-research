#!/usr/bin/env python3
"""T-060 NON-BLIND reconciliation: primary-bytes tests for CARD5 vs items 34-35
and SCTLR TRE (CARD6b) vs item 36. Independent decoder (manual + Capstone
second decoder). Read-only. VA=0x40000000+f PROVISIONAL.
"""
import hashlib, pathlib, struct, sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
REPORT=[]
fails=0
passes=0
def chk(cond, msg):
    global fails, passes
    if cond:
        passes+=1
        REPORT.append(f"PASS {msg}")
    else:
        fails+=1
        REPORT.append(f"FAIL {msg}")
MAIN="firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
UPD="firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
d=pathlib.Path(MAIN).read_bytes()
base=0x40000000
def u32(va):
    return struct.unpack_from("<I", d, va-base)[0]
def sign24(imm):
    return imm-0x1000000 if imm & 0x800000 else imm
def b_tgt(va,w):
    return va+8+(sign24(w & 0xFFFFFF)<<2)
def ldr_tgt(va,w):
    U=(w>>23)&1
    imm=w&0xFFF
    return va+8+(imm if U else -imm)
# Capstone second decoder for one range
md=Cs(CS_ARCH_ARM, CS_MODE_ARM+CS_MODE_LITTLE_ENDIAN)
md.detail=False
def cap_dis(va):
    off=va-base
    ins=list(md.disasm(d[off:off+4], va))
    return ins[0] if ins else None
# ---- Provenance ----
chk(len(d)==14910464, f"P size {len(d)} == 14910464")
h=hashlib.sha256(d).hexdigest()
chk(h=="80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923", f"P sha256 {h}")
chk(base+0xC8D80-0x40000000==0xC8D80 and 0x8FE3D20+0xC8D80==0x90ACAA0, "P f/orig conversion 0x400C8D80 -> f 0xC8D80 orig 0x90ACAA0")
# ---- Resolver 0x400CBF18 ----
chk(u32(0x400CBF18)==0xE3500001, "R resolver CMP R0,#1 word")
# manual branch targets
chk(b_tgt(0x400CBF20,u32(0x400CBF20))==0x400CBF3C, "R BEQ id1 -> 0x400CBF3C")
chk(b_tgt(0x400CBF24,u32(0x400CBF24))==0x400CBF84, "R BLO id0 -> 0x400CBF84")
chk(b_tgt(0x400CBF2C,u32(0x400CBF2C))==0x400CBF44, "R BEQ id7 -> 0x400CBF44")
chk(u32(0x400CBF28)==0xE3500007, "R CMP #7 word")
# LDR literals: PC+8+imm
def lit(va):
    w=u32(va); return u32(ldr_tgt(va,w))
chk(ldr_tgt(0x400CBF3C,u32(0x400CBF3C))==0x400CBF8C and lit(0x400CBF3C)==0x40E696C0, "R id1 -> 0x40E696C0")
chk(ldr_tgt(0x400CBF44,u32(0x400CBF44))==0x400CBF90 and lit(0x400CBF44)==0x40E697E8, "R id7 -> 0x40E697E8")
chk(ldr_tgt(0x400CBF84,u32(0x400CBF84))==0x400CBF98 and lit(0x400CBF84)==0x40E69768, "R id0 -> 0x40E69768")
chk(ldr_tgt(0x400CBF4C,u32(0x400CBF4C))==0x400CBF94 and lit(0x400CBF4C)==0x40E69868, "R id0x63 -> 0x40E69868")
# heap fallthrough: LDR R4 base, LDR R5 [R4,#0x228]
chk(u32(0x400CBF54)==0xE59F4030 and lit(0x400CBF54)==0x40E696C0, "R heap base pool 0x40E696C0")
chk(u32(0x400CBF58)==0xE5945228, "R heap LDR [R4,#0x228] word")
# Capstone agreement for resolver first words
ins=cap_dis(0x400CBF18)
chk(ins is not None and ins.mnemonic=="cmp", "R Capstone cmp agreement")
ins2=cap_dis(0x400CBF3C)
chk(ins2 is not None and ins2.mnemonic=="ldr", "R Capstone ldr agreement")
# Negative control: shifted VA must not decode as CMP #1
chk(u32(0x400CBF18+4)!=0xE3500001, "R negative shifted word != CMP")
# Negative: wrong PC (PC not PC+8) gives wrong pool
chk(0x400CBF3C+0x48!=0x400CBF8C and 0x400CBF3C+8+0x48==0x400CBF8C, "R negative PC vs PC+8 pool arithmetic")
# ---- Init 0x400CE594 ----
chk(u32(0x400CE594)==0xE59F3018 and lit(0x400CE594)==0x400CE300, "I init LDR -> 0x400CE300")
chk(u32(0x400CE598)==0xE5803048, "I STR [R0,#0x48]")
chk(u32(0x400CE59C)==0xE59F3014 and lit(0x400CE59C)==0x400CDE5C, "I LDR -> 0x400CDE5C")
chk(u32(0x400CE5A0)==0xE580304C, "I STR [R0,#0x4C]")
chk(u32(0x400CE5A4)==0xE59F3010 and lit(0x400CE5A4)==0x400CD750, "I LDR -> 0x400CD750")
chk(u32(0x400CE5A8)==0xE5803050, "I STR [R0,#0x50]")
chk(u32(0x400C85D0)==0xEB0017EF and b_tgt(0x400C85D0,u32(0x400C85D0))==0x400CE594, "I sole BL caller 0x400C85D0 -> init")
# Prologues of pool values
chk(u32(0x400CE300)==0xE92D4FF0 and u32(0x400CDE5C)==0xE92D4FF0 and u32(0x400CD750)==0xE92D4FF0, "I pool targets are PUSH prologues")
# ---- Volume mount 0x400C8D80: resolver identities ----
chk(u32(0x400C8D84)==0xE1A05000, "V R5=id")
chk(u32(0x400C8D88)==0xE3E00000, "V MVN R0,#0 (-1)")
chk(b_tgt(0x400C8D8C,u32(0x400C8D8C))==0x400CBF18, "V BL resolver(-1)")
chk(u32(0x400C8D90)==0xE1A06000, "V R6=resolver(-1) heap")
chk(u32(0x400C8D94)==0xE3A00001, "V MOV R0,#1")
chk(b_tgt(0x400C8D98,u32(0x400C8D98))==0x400CBF18, "V BL resolver(1)")
chk(u32(0x400C8D9C)==0xE1A07000, "V R7=resolver(1)=inst1")
chk(u32(0x400C8DA0)==0xE1A00005, "V MOV R0,R5 (id)")
chk(b_tgt(0x400C8DA4,u32(0x400C8DA4))==0x400CBF18, "V BL resolver(id)")
chk(u32(0x400C8DB4)==0xE1A04000, "V R4=resolver(id)=volume")
chk(u32(0x400C8DB8)==0xE5805060, "V STR R5,[R0,#0x60] vol.id")
chk(u32(0x400C8DBC)==0xE580800C, "V STR R8,[R0,#0x0C] zero")
chk(b_tgt(0x400C8DC0,u32(0x400C8DC0))==0x400C8FFC, "V guard BEQ -> fail return 0x400C8FFC")
# Geometry copy id0 arm
chk(u32(0x400C8DE8)==0xE5963028 and u32(0x400C8DEC)==0xE5843054, "V geom id0 [R6+#0x28]->[R4+#0x54]")
chk(u32(0x400C8DF0)==0xE596302C and u32(0x400C8DF4)==0xE5843058, "V geom id0 [R6+#0x2C]->[R4+#0x58]")
chk(u32(0x400C8DF8)==0xE5963160, "V geom id0 [R6+#0x160] load")
chk(u32(0x400C8E24)==0xE584305C, "V geom [->R4+#0x5C]")
# Geometry copy id7 arm
chk(u32(0x400C8E04)==0xE596202C, "V geom id7 [R6+#0x2C] load")
chk(u32(0x400C8E0C)==0xE5963028 and u32(0x400C8E10)==0xE0823003 and u32(0x400C8E14)==0xE5843054, "V geom id7 sum->[R4+#0x54]")
chk(u32(0x400C8E18)==0xE5963030 and u32(0x400C8E1C)==0xE5843058, "V geom id7 [R6+#0x30]->[R4+#0x58]")
chk(u32(0x400C8E20)==0xE5963164, "V geom id7 [R6+#0x164] load")
# id dispatch branches
chk(b_tgt(0x400C8DD0,u32(0x400C8DD0))==0x400C8DE0, "V id==0 -> id0 arm")
chk(b_tgt(0x400C8DD8,u32(0x400C8DD8))==0x400C8E2C, "V id!=7 -> error arm")
chk(b_tgt(0x400C8DDC,u32(0x400C8DDC))==0x400C8E00, "V id==7 -> id7 arm")
chk(b_tgt(0x400C8DFC,u32(0x400C8DFC))==0x400C8E24, "V id0 arm -> +0x5C store join")
chk(b_tgt(0x400C8E28,u32(0x400C8E28))==0x400C8E44, "V geom join -> size calc")
# R6 overwritten after geom (so geom must precede)
chk(u32(0x400C8E54)==0xE3A06001, "V R6 overwritten to 1 after geom")
# Op-block copy
chk(u32(0x400C8EAC)==0xE1A00004, "V copy MOV R0,R4 (vol dst)")
chk(u32(0x400C8EB0)==0xE1A01007, "V copy MOV R1,R7 (inst1 src)")
chk(b_tgt(0x400C8EB8,u32(0x400C8EB8))==0x400C8B0C, "V BL copyhelper 0x400C8B0C")
chk(u32(0x400C8B0C)==0xE2800028 and u32(0x400C8B10)==0xE2811028 and u32(0x400C8B14)==0xE3A0202C, "V helper ADDs + MOV len 0x2C")
chk(b_tgt(0x400C8B18,u32(0x400C8B18))==0x40008B8C, "V helper B memcpy")
# copy range arithmetic end-exclusive: [0x28,0x54) covers +0x4C and +0x50;
# a 0x28-len copy [0x28,0x50) would cover +0x4C but NOT +0x50
chk(0x28+0x2C==0x54 and 0x28<=0x4C<0x54 and 0x28<=0x50<0x54 and not (0x28<=0x50<0x50), "V copy covers +0x4C/+0x50; 0x28-len control misses +0x50")
# R7 preservation: raw scan (0x400C8DA0,0x400C8EB8) for Rd=7 via Capstone detail
md2=Cs(CS_ARCH_ARM, CS_MODE_ARM+CS_MODE_LITTLE_ENDIAN); md2.detail=True
from capstone.arm import ARM_OP_REG, ARM_REG_R7
r7writes=[]
off0=0x400C8DA0-base; off1=0x400C8EB8-base
for ins in md2.disasm(d[off0:off1], 0x400C8DA0):
    if ins.operands and ins.operands[0].type==ARM_OP_REG and ins.operands[0].reg==ARM_REG_R7:
        # exclude instruction that is destination vs source? Capstone operand0 is dst for most
        # PUSH {..,r7,..} at start is not in range; range starts after R7 set, but check anyway
        r7writes.append((ins.address, ins.mnemonic, ins.op_str))
chk(len(r7writes)==0, f"V R7 preserved (0 writes) got {r7writes}")
# Registration contents vs address
chk(u32(0x400C8EE0)==0xE1A00005, "V reg MOV R0,R5 id")
chk(u32(0x400C8EE4)==0xE594104C, "V reg LDR R1,[R4,#0x4C] CONTENTS")
chk(b_tgt(0x400C8EE8,u32(0x400C8EE8))==0x4002DE1C, "V BL setter 0x4002DE1C")
chk(u32(0x4002DE1C)==0xE59F300C and lit(0x4002DE1C)==0x40E4C864, "S setter base table28 0x40E4C864")
chk(u32(0x4002DE20)==0xE3A02028 and u32(0x4002DE24)==0xE0203092 and u32(0x4002DE28)==0xE580100C, "S setter MLA stride 0x28 STR +0x0C")
# Getter
chk(u32(0x4002DE34)==0xE59F300C and u32(0x4002DE40)==0xE590000C, "S getter LDR [table28+0x0C]")
# Other registrations in same mount (pattern)
chk(u32(0x400C8ED8)==0xE5941048 and b_tgt(0x400C8EDC,u32(0x400C8EDC))==0x4002DDEC, "V reg +0x48 -> setter +0x08")
chk(u32(0x400C8EFC)==0xE5941050 and b_tgt(0x400C8F00,u32(0x400C8F00))==0x4002DE7C, "V reg +0x50 -> setter +0x14")
# Guards skipping copy+registration
chk(b_tgt(0x400C8E6C,u32(0x400C8E6C))==0x400C8E8C, "V guard size==0 -> unlock/return")
chk(b_tgt(0x400C8E78,u32(0x400C8E78))==0x400C8E94, "V guard [inst1+0x98]!=0 -> proceed")
# Mount order sites
chk(u32(0x400BD5CC)==0xE3A00001 and b_tgt(0x400BD5D0,u32(0x400BD5D0))==0x400C84BC, "M site1 mountDevice(1)")
chk(u32(0x400BD5F0)==0xE3A00000 and b_tgt(0x400BD5F4,u32(0x400BD5F4))==0x400C8D80, "M site1 mountVolume(0)")
chk(u32(0x400BD5F8)==0xE3A00007 and b_tgt(0x400BD5FC,u32(0x400BD5FC))==0x400C8D80, "M site1 mountVolume(7)")
chk(u32(0x400C991C)==0xE3A00001 and b_tgt(0x400C9920,u32(0x400C9920))==0x400C84BC, "M site2 mountDevice(1)")
chk(u32(0x400C9924)==0xE3A00000 and b_tgt(0x400C9928,u32(0x400C9928))==0x400C8D80, "M site2 mountVolume(0)")
chk(u32(0x400C992C)==0xE3A00007 and b_tgt(0x400C9930,u32(0x400C9930))==0x400C8D80, "M site2 mountVolume(7)")
# Census: copyhelper 3 callers, init 1, setter 8 (recomputed whole-image BL scan)
def bl_scan(tgt):
    out=[]
    for off in range(0,len(d)-3,4):
        w=struct.unpack_from("<I",d,off)[0]
        if ((w>>24)&0xFF)==0xEB:
            va=base+off
            if b_tgt(va,w)==tgt:
                out.append(va)
    return out
chk(set(bl_scan(0x400C8B0C))=={0x400C7E74,0x400C8CD0,0x400C8EB8}, "M copyhelper 3 callers census")
chk(bl_scan(0x400CE594)==[0x400C85D0], "M init sole BL caller census")
chk(len(bl_scan(0x400CBF18))==90, f"M resolver 90 BL callers got {len(bl_scan(0x400CBF18))}")
# ---- Write wrapper 0x400CDE5C ----
chk(u32(0x400CDE60)==0xE1A04000, "W MOV R4,R0 handle")
chk(u32(0x400CDE68)==0xE3A00001 and b_tgt(0x400CDE78,u32(0x400CDE78))==0x400CBF18, "W MOV #1 + BL resolver(1) geometry")
chk(u32(0x400CDE80)==0xE1A06000, "W R6=inst1 geometry")
chk(u32(0x400CDE7C)==0xE594C030, "W LDR IP,[R4,#0x30] handle write prim")
chk(u32(0x400CDE88)==0xE594C02C, "W LDR IP,[R4,#0x2C] handle read prim")
chk(u32(0x400CE000)==0xE1A00004 and u32(0x400CE010)==0xE59DC020 and u32(0x400CE014)==0xE12FFF3C, "W BLX [SP+#0x20]=+0x30 with R0=R4 handle")
# Geometry from R6 not handle
chk(u32(0x400CDF08)==0xE596508C, "W geometry LDR [R6,#0x8C] inst1")
# ---- Boot read 0x400C72A4 ----
chk(u32(0x400C72B8)==0xE3A00001 and b_tgt(0x400C72C0,u32(0x400C72C0))==0x400CBF18, "B MOV #1 + BL resolver(1)")
chk(u32(0x400C72CC)==0xE590702C, "B LDR R7,[R0,#0x2C] inst1 live")
chk(u32(0x400C733C)==0xE12FFF37, "B BLX R7")
chk(u32(0x400C7330)==0xE3A02020, "B 0x20 sectors")
# ---- Auditor 0x63 dispatchers distinct ----
chk(u32(0x400CE5C8)==0xE3A00063 and b_tgt(0x400CE5D4,u32(0x400CE5D4))==0x400CBF18, "D 0x400CE5C0 resolves 0x63 not volume")
chk(u32(0x400CE658)==0xE3A00063 and b_tgt(0x400CE65C,u32(0x400CE65C))==0x400CBF18, "D 0x400CE648 resolves 0x63 not volume")
chk(u32(0x400C8CD0)==0xEBFFFF13 or b_tgt(0x400C8CD0,u32(0x400C8CD0))==0x400C8B0C, "D obj63 copy site BL helper")
# device mount id1 registration
chk(u32(0x400C85FC)==0xE594104C and b_tgt(0x400C8600,u32(0x400C8600))==0x4002DE1C, "S id1 reg contents [R4+#0x4C] -> +0x0C")
# ---- SCTLR / TRE ----
# literals present
def find_word(arr, val):
    needle=struct.pack("<I",val)
    out=[]
    idx=0
    while True:
        j=arr.find(needle,idx)
        if j<0: break
        out.append(j); idx=j+1
    return out
chk(find_word(d,0x20C5187D)==[0x13AC,0x1478,0xE37C70], "T SCTLR literal APP offsets 0x13AC/0x1478 (+tail 0xE37C70)")
du=pathlib.Path(UPD).read_bytes()
chk(find_word(du,0x20C5187D)==[0x6B0,0x6F0], "T SCTLR literal UPD offsets 0x6B0/0x6F0")
# MCR encoding fields for EE013F10
w=0xEE013F10
chk(((w>>21)&0x7)==0 and ((w>>20)&1)==0 and ((w>>16)&0xF)==1 and ((w>>8)&0xF)==15 and ((w>>5)&0x7)==0 and (w&0xF)==0, "T MCR EE013F10 = c1,c0,0 SCTLR")
chk(u32(0x40001464)==0xE59F300C and u32(0x40001468)==0xEE013F10 and lit(0x40001464)==0x20C5187D, "T APP MMU-enable LDR+MCR SCTLR")
v=0x20C5187D
chk(((v>>29)&1)==1, "T TRE bit29=1 (correct position)")
chk(((v>>5)&1)==1, "T bit5=1 coincidence (auditor bit)")
chk(((v>>28)&1)==0, "T bit28 NMFI=0 (prior bit)")
chk(((v>>30)&1)==0 and ((v>>31)&1)==0, "T AFE30=0 TE31=0")
chk(((v>>0)&1)==1 and ((v>>2)&1)==1 and ((v>>12)&1)==1 and ((v>>1)&1)==0, "T M/C/I/A bits")
# Controls proving bit5/bit28 tests are invalid: synthetic values
chk((((0x00000020)>>5)&1)==1 and (((0x00000020)>>29)&1)==0, "T control bit5=1/TRE=0: auditor test would PASS incorrectly")
chk((((0x10000000)>>28)&1)==1 and (((0x10000000)>>29)&1)==0, "T control bit28=1/TRE=0: prior test would FAIL incorrectly")
chk((((0x20000000)>>29)&1)==1, "T control TRE alone")
# TEX decode
for desc in [0x3F015406,0x3F005415]:
    chk(((desc>>12)&0x7)==5 and ((desc>>3)&1)==0 and ((desc>>2)&1)==1, f"T TEX=101 C=0 B=1 for {desc:#x}")
chk(find_word(du,0x3F015406)==[0x6A8], "T UPD section literal 0x3F015406 at 0x6A8")
chk(find_word(d,0x3F015406)==[], "T APP has zero literal 0x3F015406 (computed)")
# PRRR/NMRR writes present in APP, absent UPD raw
def count_word(arr,val):
    c=0; idx=0
    needle=struct.pack("<I",val)
    while True:
        j=arr.find(needle,idx)
        if j<0: break
        c+=1; idx=j+1
    return c
chk(count_word(d,0xEE0A3F12)==2 and count_word(d,0xEE0A3F32)==2, "T APP 2x PRRR + 2x NMRR writes")
chk(count_word(du,0xEE0A3F12)==0 and count_word(du,0xEE0A3F32)==0, "T UPD zero PRRR/NMRR raw")
# BLX H=1 controls (decoder audit)
for va,exp in [(0x402A49D0,0x401A39D6),(0x4098EC58,0x40996FA2)]:
    w2=u32(va); imm=w2&0xFFFFFF
    if imm & 0x800000: imm-=0x1000000
    chk(va+8+(imm<<2)+2==exp, f"C BLX H=1 control {va:#x} -> {exp:#x}")
    chk(va+8+(imm<<2)!=exp, f"C BLX H=0 would be off-by-2 for {va:#x}")
# Negative: whole-function copy claim would fail if only geometry considered: show op fields distinct offsets
chk(not (0x28 <= 0x54 < 0x28+0x2C), "C control geometry +0x54 outside op copy [0x28,0x54)")
print("\n".join(REPORT))
print(f"\nRESULT passes={passes} fails={fails} total={passes+fails}")
sys.exit(0 if fails==0 else 1)
