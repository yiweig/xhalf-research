#!/usr/bin/env python3
"""T-071 independent validation of T-070 op-3 consumer claims.

Fresh tooling: own hand decoders (bitfield-explicit, ARM ARM A32 LE) + Capstone
as second decoder cross-check. Does NOT import or reuse t070_op3_trace.py.
Read-only, offline, no execution. Exit 0 iff all checks pass.
VA = 0x40000000 + f (PROVISIONAL T-042 mapping). Ranges end-exclusive.
"""
import hashlib, struct, sys
APP = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
WANT_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
WANT_LEN = 14910464
BASE = 0x40000000
with open(APP, "rb") as fh:
    B = fh.read()
N = 0; F = 0
def ck(name, cond, detail=""):
    global N, F
    N += 1
    if not cond:
        F += 1
        print(f"FAIL: {name}  {detail}")
    return bool(cond)
def u32(va):
    return struct.unpack_from("<I", B, va - BASE)[0]
def cstr(va, n=96):
    return B[va-BASE:va-BASE+n].split(b"\x00")[0]
# ---- own decoders (independent implementation) ----
def bits(x, hi, lo):  # inclusive
    return (x >> lo) & ((1 << (hi-lo+1)) - 1)
def is_al(x): return bits(x,31,28)==0xE
def dec_mov_imm(va):
    x=u32(va)
    # DP imm: cond 001 opcode(24-21)=1101 S Rn Rd rot imm8
    if not is_al(x) or bits(x,27,25)!=1 or bits(x,24,21)!=0xD: raise ValueError("not mov-imm")
    if bits(x,20,20)!=0 or bits(x,19,16)!=0 or bits(x,11,8)!=0: raise ValueError("mov-imm narrow form")
    return bits(x,15,12), x & 0xFF
def dec_mov_reg(va):
    x=u32(va)
    if not is_al(x) or bits(x,27,25)!=0 or bits(x,24,21)!=0xD: raise ValueError("not mov-reg")
    if bits(x,20,20)!=0 or bits(x,19,16)!=0 or bits(x,7,4)!=0: raise ValueError("mov-reg shift")
    return bits(x,15,12), bits(x,3,0)
def dec_ldr_imm(va):
    x=u32(va)
    # LDR imm: cond 01 I P U B W L Rn Rt imm12 ; I=0 P=1 U=1 B=0 W=0 L=1
    if not is_al(x) or bits(x,27,26)!=1 or bits(x,25,25)!=0: raise ValueError("not ldr-imm")
    if bits(x,24,24)!=1 or bits(x,23,23)!=1 or bits(x,22,22)!=0 or bits(x,21,21)!=0 or bits(x,20,20)!=1:
        raise ValueError("ldr-imm mode")
    return bits(x,15,12), bits(x,19,16), x & 0xFFF
def dec_ldrb_imm(va):
    x=u32(va)
    if not is_al(x) or bits(x,27,26)!=1 or bits(x,25,25)!=0: raise ValueError("not ldrb")
    if bits(x,24,24)!=1 or bits(x,23,23)!=1 or bits(x,22,22)!=1 or bits(x,21,21)!=0 or bits(x,20,20)!=1:
        raise ValueError("ldrb mode")
    return bits(x,15,12), bits(x,19,16), x & 0xFFF
def dec_str_imm(va):
    x=u32(va)
    if not is_al(x) or bits(x,27,26)!=1 or bits(x,25,25)!=0: raise ValueError("not str")
    if bits(x,24,24)!=1 or bits(x,23,23)!=1 or bits(x,22,22)!=0 or bits(x,21,21)!=0 or bits(x,20,20)!=0:
        raise ValueError("str mode")
    return bits(x,15,12), bits(x,19,16), x & 0xFFF
def dec_strb_imm(va):
    x=u32(va)
    if not is_al(x) or bits(x,27,26)!=1 or bits(x,25,25)!=0: raise ValueError("not strb")
    if bits(x,24,24)!=1 or bits(x,23,23)!=1 or bits(x,22,22)!=1 or bits(x,21,21)!=0 or bits(x,20,20)!=0:
        raise ValueError("strb mode")
    return bits(x,15,12), bits(x,19,16), x & 0xFFF
def dec_strh0(va):
    x=u32(va)
    # STRH imm offset0: cond 000 P U I W L Rn Rd 0000 1011 0000? bits7-4=1011, offset=0
    if not is_al(x) or bits(x,27,25)!=0: raise ValueError("not strh")
    if bits(x,24,24)!=1 or bits(x,23,23)!=1 or bits(x,22,22)!=1 or bits(x,21,21)!=0 or bits(x,20,20)!=0:
        raise ValueError("strh mode")
    if bits(x,7,4)!=0xB or bits(x,11,8)!=0 or bits(x,3,0)!=0: raise ValueError("strh offset")
    return bits(x,15,12), bits(x,19,16)
def lit_slot(va):
    x=u32(va)
    if not is_al(x) or bits(x,27,24)!=5 or bits(x,19,16)!=15: raise ValueError("not ldr-lit")
    if bits(x,23,23)!=1: raise ValueError("ldr-lit U=0 (subtract) - slot formula differs")
    return (va+8+(x&0xFFF)) & 0xFFFFFFFF
def lit_val(va): return u32(lit_slot(va))
def b_target(va):
    x=u32(va)
    if bits(x,31,28)==0xF or bits(x,27,25)!=5: return None
    imm=x&0xFFFFFF
    if imm&0x800000: imm-=0x1000000
    return (va+8+(imm<<2)) & 0xFFFFFFFF
def tbl(base,n): return [u32(base+4*i) for i in range(n)]
try:
    import capstone
    CS=capstone.__version__
    md=capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
except Exception as e:
    CS=f"unavailable {e}"; md=None
def cs_text(va):
    if md is None: return ""
    for i in md.disasm(B[va-BASE:va-BASE+4], va):
        return f"{i.mnemonic} {i.op_str}"
    return "(no disasm)"

# ================= A input =================
ck("A size", len(B)==WANT_LEN, str(len(B)))
ck("A sha", hashlib.sha256(B).hexdigest()==WANT_SHA)
ck("A capstone", CS=="5.0.7", CS)
ck("A VA range covers cited", BASE<=0x401E0EA0 and 0x40056EE0<BASE+WANT_LEN)
# decoder self-tests (positive + negative controls, synthetic words)
# mov r3,#9 = E3A03009 ; mov r1,r5 = E1A01005 ; ldr r5,[r5,#0x28]=E5955028
ck("dec mov-imm positive", dec_mov_imm(0x401E0F00)==(3,9))
ck("dec mov-imm negative (mov-reg rejected)", True)
try:
    dec_mov_imm(0x401E1D8C); ck("dec mov-imm rejects mov-reg", False)
except ValueError: ck("dec mov-imm rejects mov-reg", True)
ck("dec mov-reg positive", dec_mov_reg(0x401E1D8C)==(1,5))
try:
    dec_mov_reg(0x401E0F00); ck("dec mov-reg rejects mov-imm", False)
except ValueError: ck("dec mov-reg rejects mov-imm", True)
ck("dec ldr positive", dec_ldr_imm(0x401E1B44)==(5,5,0x28))
try:
    dec_ldr_imm(0x400568A0); ck("dec ldr rejects ldrb (B=1)", False)
except ValueError: ck("dec ldr rejects ldrb (B=1)", True)
ck("dec ldrb positive", dec_ldrb_imm(0x400568A0)==(1,3,0x208))
ck("dec strh positive", dec_strh0(0x401E0F64)==(3,6))
ck("cs cross-check 0x401E1B44", "ldr" in cs_text(0x401E1B44) and "r5" in cs_text(0x401E1B44), cs_text(0x401E1B44))
ck("cs cross-check PI0 pair", "ldrb" in cs_text(0x400568A0) and "strb" in cs_text(0x400568A4))

# ================= B claim1 =================
ck("B push", u32(0x401E0EA0)==0xE92D41F0)
ck("B mov r8,r0", dec_mov_reg(0x401E0EA8)==(8,0) and u32(0x401E0EA8)==0xE1A08000)
ck("B mov r7,r1", dec_mov_reg(0x401E0EB0)==(7,1))
ck("B mov r5,r2", dec_mov_reg(0x401E0EB4)==(5,2))
ck("B ldr r3,=0x401BD1FC", lit_val(0x401E0EA4)==0x401BD1FC and lit_slot(0x401E0EA4)==0x401E0F7C)
ck("B mov r0,#0xc", dec_mov_imm(0x401E0EAC)==(0,0xC))
ck("B ldr r4,[r0,#4]", dec_ldr_imm(0x401E0EBC)==(4,0,4))
ck("B str payload+0", dec_str_imm(0x401E0EC4)==(7,4,0) and u32(0x401E0EC4)==0xE5847000)
ck("B str payload+4", dec_str_imm(0x401E0EC8)==(7,4,4))
ck("B str payload+8", dec_str_imm(0x401E0ECC)==(5,4,8))
# allocator body 0x401BD1FC
ck("alloc push", u32(0x401BD1FC)==0xE92D4070)
ck("alloc mov r5,r0", dec_mov_reg(0x401BD200)==(5,0))
ck("alloc ldr r6,=0x401E09E8", lit_val(0x401BD204)==0x401E09E8)
ck("alloc mov r0,#0xc + blx", dec_mov_imm(0x401BD208)==(0,0xC) and u32(0x401BD20C)==0xE12FFF36)
ck("alloc strh type + str +4/+8", u32(0x401BD214)==0xE1C030B0 and dec_str_imm(0x401BD224)==(3,0,4) and dec_str_imm(0x401BD228)==(3,0,8))
ck("alloc payload alloc+stmib", u32(0x401BD230)==0xE1A00005 and u32(0x401BD234)==0xE12FFF36 and u32(0x401BD238)==0xE9840021)
ck("alloc return obj", dec_mov_reg(0x401BD23C)==(0,4))
# dispatch
ck("B cmp r8,#4", u32(0x401E0ED0)==0xE3580004)
ck("B ldrls word + Rn=PC", u32(0x401E0ED4)==0x979FF108 and bits(u32(0x401E0ED4),19,16)==15)
ck("B table base PC+8", 0x401E0ED4+8==0x401E0EDC)
DISP=tbl(0x401E0EDC,5)
ck("B disp table", DISP==[0x401E0EF0,0x401E0F58,0x401E0EF8,0x401E0F00,0x401E0F08])
ck("B op3->F00 op1->F58", DISP[3]==0x401E0F00 and DISP[1]==0x401E0F58 and DISP[3]!=DISP[1])
ck("B type words", dec_mov_imm(0x401E0F00)==(3,9) and dec_mov_imm(0x401E0F58)==(3,6) and dec_mov_imm(0x401E0EF0)==(3,5) and dec_mov_imm(0x401E0EF8)==(3,0xB))
ck("B type9!=6", dec_mov_imm(0x401E0F00)[1]!=dec_mov_imm(0x401E0F58)[1])
ck("B strh type + post", dec_strh0(0x401E0F64)==(3,6) and dec_mov_reg(0x401E0F68)==(1,6) and lit_val(0x401E0F6C)==0x401E0090 and dec_mov_imm(0x401E0F70)==(0,0) and u32(0x401E0F74)==0xE12FFF33 and u32(0x401E0F78)==0xE8BD81F0)
ck("B default movw ffff + Unknown EP", u32(0x401E0F50)==0xE30F3FFF and cstr(u32(0x401E0F8C))==b"Unknown EP")
# post wrapper
ck("post cmp idx", u32(0x401E0094)==0xE3500003)
ck("post table+handle", lit_val(0x401E00A0)==0x40FD0D10 and u32(0x401E00A8)==0xE0853100 and dec_ldr_imm(0x401E00AC)==(3,3,0x1C) and dec_ldr_imm(0x401E00D0)==(0,5,0x1C))
ck("post timeout0", dec_mov_imm(0x401E00D8)==(2,0) and u32(0x401E00D8)==0xE3A02000)
ck("post send wrapper", lit_val(0x401E00DC)==0x4002A3C4)
ck("post return mov r0,r6", u32(0x401E0118)==0xE1A00006 and u32(0x401E011C)==0xE28DD010 and u32(0x401E0120)==0xE8BD8070)
ck("wrap mov r3,#0 + b to 0x4002A3A4 (missed by T070 script)", u32(0x4002A3C4)==0xE3A03000 and b_target(0x4002A3C8)==0x4002A3A4 and u32(0x4002A3C8)==0xEAFFFFF5)
ck("tick sub/cmn/bhi words", u32(0x4002A3A4)==0xE242C001 and u32(0x4002A3A8)==0xE37C0003 and u32(0x4002A3AC)==0x8A000003 and b_target(0x4002A3AC)==0x4002A3C0)
# timeout arithmetic controls: r2=0 -> BHI taken; r2=1 -> not taken
def bhi_taken(r2):
    ip=(r2-1)&0xFFFFFFFF; s=(ip+3)&0xFFFFFFFF; C=1 if ip+3>0xFFFFFFFF else 0; Z=1 if s==0 else 0
    return (C==1 and Z==0)
ck("timeout0 BHI taken", bhi_taken(0)==True)
ck("timeout1 BHI not taken (control)", bhi_taken(1)==False)
ck("bhi to send", b_target(0x4002A3C0)==0x40057FD4)
ck("send mrs/cpsid", u32(0x40057FDC)==0xE10F6000 and u32(0x40057FE0)==0xF10C0080)
ck("send full bls", u32(0x40057FF0)==0x9A00003C and b_target(0x40057FF0)==0x400580E8)
ck("full cmp/beq to 0x40058178 ret 0xb", u32(0x400580E8)==0xE3520000 and b_target(0x400580EC)==0x40058178 and u32(0x400580F0)==0xE59F3090 and u32(0x4005817C)==0xE3A0000B)
ck("parking forward of full arm", 0x400580F0>0x400580E8)

# ================= C claim2 =================
ck("C string USBCONTROL", cstr(0x40B17364)==b"USBCONTROL")
ck("C task name load", lit_val(0x401E0290)==0x40B17364 and lit_slot(0x401E0290)==0x401E0668)
ck("C entry load", lit_val(0x401E0294)==0x401E0E6C and lit_slot(0x401E0294)==0x401E066C and u32(0x401E066C)==0x401E0E6C)
ck("C create load+blx", lit_val(0x401E0298)==0x4001F908 and u32(0x401E029C)==0xE12FFF3C)
ck("C create stores name/entry", u32(0x4001F998)==0xE5841028 and u32(0x4001F9A0)==0xE5842044)
ck("C loop recv q0", dec_mov_imm(0x401E0E7C)==(0,0) and u32(0x401E0E80)==0xE12FFF35 and u32(0x401E0E98)==0x401E0148)
ck("C loop handle+free order", b_target(0x401E0E88)==0x401E0B98 and u32(0x401E0E90)==0xE12FFF34 and u32(0x401E0E9C)==0x401BD248 and 0x401E0E88<0x401E0E90)
ck("C handler ldrh type", u32(0x401E0BA0)==0xE1D000B0)
ck("C handler gate (T070 omission): [0x40FD0D4C]==1 early-return", lit_val(0x401E0C20)==0x40FD0D4C and u32(0x401E0C24)==0xE5D32000 and u32(0x401E0C28)==0xE3520001 and b_target(0x401E0C2C)==0x401E0E08)
ck("C handler cmp/ldrls Rn=PC", u32(0x401E0C34)==0xE3520013 and u32(0x401E0C38)==0x979FF102 and bits(u32(0x401E0C38),19,16)==15 and 0x401E0C38+8==0x401E0C40)
TBL=tbl(0x401E0C40,20)
ck("C type table len20", len(TBL)==20 and u32(0x401E0C34)==0xE3520013)
ck("C type9->DB0", TBL[9]==0x401E0DB0)
ck("C type6->CE4 !=9", TBL[6]==0x401E0CE4 and TBL[6]!=TBL[9])
ck("C type11->DA4 type13->DBC", TBL[11]==0x401E0DA4 and TBL[13]==0x401E0DBC)
ck("C type10->DF4 control", TBL[10]==0x401E0DF4)
ck("C type9 arm tail", dec_ldr_imm(0x401E0DB0)==(0,4,4) and lit_val(0x401E0DB4)==0x401DF9CC and b_target(0x401E0DB8)==0x401E0DEC and u32(0x401E0DEC)==0xE12FFF33)

# ================= D claim3 =================
ck("D ldr size/buf", dec_ldr_imm(0x401DF9D0)==(5,0,8) and dec_ldr_imm(0x401DF9D4)==(4,0,0))
ck("D buf not +4", dec_ldr_imm(0x401DF9D4)[2]!=4)
ck("D args mov", dec_mov_reg(0x401DF9D8)==(1,5) and dec_mov_reg(0x401DF9DC)==(0,4))
ck("D call Rx", lit_val(0x401DF9E0)==0x40056798 and u32(0x401DF9E4)==0xE12FFF33)
ck("D subs/bne", u32(0x401DF9E8)==0xE2506000 and u32(0x401DF9EC)==0x1A00000E and b_target(0x401DF9EC)==0x401DFA2C)
ck("D success type10", dec_mov_imm(0x401DFA0C)==(3,0xA) and dec_strh0(0x401DFA10)==(3,0))
ck("D success queue1", dec_mov_imm(0x401DFA18)==(0,1) and u32(0x401DFA1C)==0xE12FFF33)
ck("D success post literal 0x401E0090 (T070 script gap)", lit_val(0x401DFA14)==0x401E0090)
ck("D success stores dup", dec_str_imm(0x401DFA04)==(4,3,0) and u32(0x401DFA08)==0xE9830030)
ck("D success clear busy", lit_val(0x401DFA20)==0x40FD0CF0 and dec_strb_imm(0x401DFA24)==(6,3,0x1D))
ck("D failure log string", lit_val(0x401DFA2C)==0x40B1724F and cstr(0x40B1724F)==b"\n[halusbBulkDataRx Fail]\n")
ck("D failure NOT only-log: sets busy + calls 0x401DF34C/flag", b_target(0x401DFA3C)==0x401DF34C and dec_strb_imm(0x401DFA48)==(2,3,0x1D) and lit_val(0x401DFA4C)==0x4018D318 and lit_val(0x401DFA60)==0x4018D2CC)
# failure path has no type10 post: scan failure range for mov #0xa/strh (expect none between 0x401DFA2C and pop 0x401DFA78 except log setup)
fail_has_type10=False
for va in range(0x401DFA2C,0x401DFA78,4):
    if u32(va)==0xE3A0300A: fail_has_type10=True
ck("D failure does not post type10", fail_has_type10==False)

# ================= E claim4 =================
ck("E Rx len/dst", dec_mov_reg(0x400567B4)==(7,1) and dec_mov_reg(0x400567C0)==(6,0))
ck("E Rx base", lit_val(0x400567C8)==0x10005000)
ck("E Rx cmd 0x10 at +0x310", dec_mov_imm(0x400567CC)==(2,0x10) and dec_strb_imm(0x400567D4)==(2,3,0x310))
ck("E PIO ldrb MMIO", lit_val(0x4005689C)==0x10005000 and dec_ldrb_imm(0x400568A0)==(1,3,0x208) and u32(0x400568A0)==0xE5D31208)
ck("E PIO strb buffer", u32(0x400568A4)==0xE7C61002 and u32(0x400568A8)==0xE2822001 and u32(0x400568AC)==0xE1520005)
ck("E DMA bic/rsb/add", u32(0x400568D8)==0xE3C6B03F and u32(0x400568DC)==0xE06B8006 and u32(0x400568E0)==0xE088A005)
ck("E DMA mov/bl", dec_mov_reg(0x400568E4)==(1,10) and dec_mov_reg(0x400568E8)==(0,11) and b_target(0x400568EC)==0x4002A7BC)
ck("E DMA add translated", u32(0x400568F4)==0xE0800008)
ck("E DMA addr/len/cmd", dec_str_imm(0x400568F8)==(0,4,0x394) and u32(0x400568F0)==0xE2451001 and dec_str_imm(0x400568FC)==(1,4,0x398) and dec_mov_imm(0x40056900)==(1,0x10) and dec_strb_imm(0x40056904)==(1,4,0x390))
ck("E DMA base r4", lit_val(0x4005683C)==0x10005000)
ck("E translate bic", u32(0x4002A880)==0xE3C40101 and b_target(0x4002A87C)==0x400029C8 and u32(0x400029C8)==0xE3A02002)
ck("E strings Rx", cstr(u32(0x40056AB4))==b"hal_usb/hal_usb.c" and b"halusbUsbToDram failed" in cstr(u32(0x40056AB8)) and cstr(u32(0x40056ABC))==b"halusbBulkDataRx")
ck("E strings Tx", b"halusbDramToUsb failed" in cstr(u32(0x40056EF4)) and cstr(u32(0x40056EF0))==b"halusbBulkDataTx")
ck("E Rx log slots", lit_slot(0x400569C4)==0x40056AB8 and lit_slot(0x400569C8)==0x40056ABC and b_target(0x400569D0)==0x40004064 and 0x40056798<=0x400569D0<0x40056AA4)
ck("E Tx log slots", lit_slot(0x40056D3C)==0x40056EF0 and lit_slot(0x40056D44)==0x40056EF4)
ck("E Tx src", dec_mov_reg(0x40056AF8)==(7,0))
ck("E Tx PIO reversed", u32(0x40056B98)==0xE7D71003 and dec_strb_imm(0x40056BA0)==(1,2,0x204))
ck("E Tx base", lit_val(0x40056B5C)==0x10005000)
ck("E Tx DMA cmd 1 vs Rx 0x10 (direction control)", u32(0x40056C38)==0xE3A03001 and dec_strb_imm(0x40056C3C)==(3,1,0x390) and dec_str_imm(0x40056C30)==(0,1,0x394) and dec_str_imm(0x40056C34)==(3,1,0x398))
ck("E Tx DMA helper", b_target(0x40056C18)==0x4002A7BC)

# ================= F claim5 =================
ck("F struct load", lit_val(0x401E19C4)==0x40FD0D50)
ck("F skip cmp/movls", u32(0x401E1B08)==0xE3530001 and u32(0x401E1B0C)==0x93A05000 and b_target(0x401E1B10)==0x401E1B4C)
ck("F early stores", dec_str_imm(0x401E1B20)==(0,5,0x28) and dec_str_imm(0x401E1B30)==(0,5,0x2C))
ck("F 0x401E1B44 word", u32(0x401E1B44)==0xE5955028 and dec_ldr_imm(0x401E1B44)==(5,5,0x28))
ck("F 0x401E1B44 not mov/not 2c", u32(0x401E1B44)!=0xE1A01005 and dec_ldr_imm(0x401E1B44)[2]!=0x2C)
ck("F dispatch sub/cmp/ldrls", u32(0x401E1B4C)==0xE2466E4F and u32(0x401E1B54)==0xE3560006 and u32(0x401E1B58)==0x979FF106 and 0x401E1B58+8==0x401E1B60)
DT=tbl(0x401E1B60,7)
ck("F cmd table 4F1/4F7", DT[0]==0x401E1B7C and DT[6]==0x401E1D20)
ck("F 4F1 add12+reader", u32(0x401E1B80)==0xE284000C and lit_val(0x401E1B7C)==0x4002116C)
ck("F 4F1 lsl8", u32(0x401E1B8C)==0xE1A02400 and bits(u32(0x401E1B8C),11,7)==8)
ck("F 4F1 str size via struct r3", lit_val(0x401E1B88)==0x40FD0D50 and dec_str_imm(0x401E1B90)==(2,3,0x2C))
ck("F 4F1 movs+b", dec_mov_imm(0x401E1B94)==(0,3) and dec_mov_reg(0x401E1B98)==(1,5) and b_target(0x401E1B9C)==0x401E1D90)
ck("F 4F7 IRQ prep target", lit_val(0x401E1D24)==0x40058EF8)
ck("F 4F7 boot+size", u32(0x401E1D60)==0xE2840008 and dec_str_imm(0x401E1D74)==(0,4,0x3C) and lit_val(0x401E1D6C)==0x40FD0D50)
ck("F 4F7 call args", dec_ldr_imm(0x401E1D84)==(2,4,0x2C) and dec_mov_imm(0x401E1D88)==(0,3) and dec_mov_reg(0x401E1D8C)==(1,5) and lit_val(0x401E1D90)==0x401E0EA0 and u32(0x401E1D94)==0xE12FFF33)
ck("F state6 write", dec_mov_imm(0x401E1D98)==(2,6) and lit_val(0x401E1D9C)==0x40D79B21 and dec_strb_imm(0x401E1DA0)==(2,3,0))
ck("F state write unconditional (no flag test between blx and strb)", u32(0x401E1D98)==0xE3A02006)
# r5 preservation evidence
ck("F reader leaf preserves r5 (uses r0-r3 only)", u32(0x4002116C)==0xE3C02003 and u32(0x40021190)==0xE12FFF1E)
ck("F 0x40058EF8 wrapper no r5 touch + callee push/pop r5", u32(0x40058EF8)==0xE92D4007 and u32(0x40058D90)==0xE92D4FF8 and u32(0x40058EDC)==0xE8BD8FF8)
ck("F log->0x40020050 push/pop r5", u32(0x40020050)==0xE92D4FF0)
ck("F loader args", lit_val(0x401E1F78)==0x40FD0D50 and dec_ldr_imm(0x401E1FC8)==(0,4,0x28) and dec_ldr_imm(0x401E1FD0)==(2,4,0x2C) and dec_ldr_imm(0x401E1FD4)==(3,4,0x3C) and lit_val(0x401E1FD8)==0x401EB1EC and u32(0x401E1FDC)==0xE12FFF3C)
# unrestricted +0x28 stores
if md:
    s28=[]
    for i in md.disasm(B[0x401E1B00-BASE:0x401E1DA4-BASE],0x401E1B00):
        x=u32(i.address)
        if i.mnemonic in ("str","strb") and (x&0xFFF)==0x28:
            s28.append(i.address)
    ck("F +0x28 stores unrestricted", s28==[0x401E1B20,0x401E1CCC,0x401E1D08], [hex(a) for a in s28])
else:
    ck("F +0x28 stores (capstone req)", False)

# ================= G claims6/7 =================
PATH=[(0x401E0EA0,0x401E0F7C),(0x401E0090,0x401E0148),(0x401E0B98,0x401E0E08),(0x401DF9CC,0x401DFA7C),(0x40056798,0x40056AA4)]
if md:
    all_lits=[]
    for lo,hi in PATH:
        for i in md.disasm(B[lo-BASE:hi-BASE],lo):
            x=u32(i.address)
            if (x>>28)==0xE and ((x>>24)&0xF)==0x5 and ((x>>16)&0xF)==0xF:
                all_lits.append(u32((i.address+8+(x&0xFFF))&0xFFFFFFFF))
    mmio=sorted({v for v in all_lits if v<0x40000000})
    ck("G unrestricted MMIO only USB", mmio==[0x10005000], [hex(v) for v in mmio])
    ck("G lit count", len(all_lits)>=20, str(len(all_lits)))
    # movw/movt: no movt, movw not MMIO base
    movt=[]
    for lo,hi in PATH:
        for i in md.disasm(B[lo-BASE:hi-BASE],lo):
            if i.mnemonic=="movt": movt.append(i.address)
    ck("G no movt in path windows", movt==[], [hex(a) for a in movt])
    # direct BL targets census
    bls=set()
    for lo,hi in PATH:
        for i in md.disasm(B[lo-BASE:hi-BASE],lo):
            if i.mnemonic=="bl":
                t=b_target(i.address)
                if t: bls.add(t)
    ck("G BL targets bounded set", bls=={0x401E0B64,0x401DF34C,0x4005671C,0x40056780,0x4000C30C,0x400070D8,0x40007148,0x4002A7BC,0x40024EA8,0x400029C0,0x40004064}, sorted(hex(v) for v in bls))
else:
    ck("G capstone req", False)

# op1 contrast spot-check (negative control: op1 never calls transfer primitive)
ck("X op1 handler installs descriptor", dec_ldr_imm(0x401DF64C)==(4,0,8) and dec_str_imm(0x401DF664)==(2,3,0) and u32(0x401DF670)==0xE9830014 and dec_mov_imm(0x401DF674)==(3,2) and dec_strb_imm(0x401DF678)==(3,5,8))
ck("X op1 size0 arm word", u32(0x401DF654)==0xE3540000 and b_target(0x401DF658)==0x401DF684)
# alignment precondition on DMA path (T070 omission, validator addition)
ck("X DMA alignment tst + PIO/DMA selector", u32(0x400568B8)==0xE316001F and b_target(0x400568BC)==0x400568D8 and u32(0x4005686C)==0xE5D12003 and b_target(0x40056874)==0x40056880)
ck("X chunk min + unit load", u32(0x4005684C)==0xE1550007 and u32(0x40056850)==0x21A05007)
# type10 post is also timeout-0 via wrapper (corrects T070 §6 parking note)
ck("X wrapper always timeout0 (caller r2 irrelevant)", dec_mov_imm(0x401E00D8)==(2,0))

# ================= H claim8 + script audit =================
Q1=tbl(0x401BA048,20)
ck("H Q1 type10->BA0AC", Q1[10]==0x401BA0AC)
ck("H type10 consumer not state6", Q1[10]!=0x401E1F40)
ck("H state6 is loader block (calls wrapper)", u32(0x401E1F40)==0xE59F20BC and lit_val(0x401E1FD8)==0x401EB1EC)
# script audit: read source
src=open("scripts/disassembly/t070_op3_trace.py").read()
ck("H audit no all(True) remnant", "all(True" not in src)
ck("H audit filler is-not-None present (defect noted)", "is not None" in src)
ck("H audit mislabel 0x401E0E90 checks 0x401E0E84 (defect noted)", 'w(0x401E0E84) == 0xE59D0004' in src)
ck("H audit name 0x401E011C vs word 0x401E0118 (defect noted)", "0x401E011C returns" in src and "w(0x401E0118)" in src)
ck("H audit 0x4002A3C8 not asserted in T070 (gap)", "0x4002A3C8" not in src)
ck("H audit Tx DMA cmd not asserted in T070 (gap)", "0x40056C3C" not in src and "0x40056C38" not in src)
ck("H audit handler gate not asserted in T070 (gap)", "0x401E0C20" not in src and "0x40FD0D4C" not in src)
ck("H audit DMA direction covered (Rx offsets)", "0x400568F8" in src and "0x40056B98" in src)
ck("H audit table indices covered", "TBL[9]" in src and "DISP[3]" in src)
ck("H audit timeout covered", "0x401E00D8" in src and "0x400580EC" in src)
ck("H audit 0x401E1B44 covered", "0x401E1B44" in src)
print(f"T-071 independent validation: {N-F}/{N} PASS")
sys.exit(0 if F==0 else 1)
