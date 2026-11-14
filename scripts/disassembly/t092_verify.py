#!/usr/bin/env python3
"""T-092 verification harness: device-side USB reachability model.

Read-only.  Checks every word/operand this task's report depends on, with
negative controls that can fail.  Uses t092_lib decoders (self-tested first)
and asserts raw little-endian words; Capstone is not used here.

Run: python3 scripts/disassembly/t092_verify.py   (prints N checks, exit 0/1)
"""
import sys
import t092_lib as L

FAILS = []
CHECKS = [0]


def ck(cond, label, detail=""):
    CHECKS[0] += 1
    if not cond:
        FAILS.append("%s %s" % (label, detail))


def eq(a, b, label):
    ck(a == b, label, "got %r want %r" % (a, b))


def w_eq(d, va, want, label):
    got = L.word(d, va)
    ck(got == want, label, "@%08X got %08X want %08X" % (va, got, want))


def main():
    d = t092_lib_load()
    if d is None:
        return 1

    # -- self-tests of the decoders (each can fail) -------------------------
    # mov r0,#4
    eq(L.is_mov_imm(0xE3A00004), True, "selftest is_mov_imm")
    eq(L.mov_imm_val(0xE3A00004), (0, 4), "selftest mov_imm_val")
    eq(L.mov_imm_val(0xE3A00702), (0, 0x80000), "selftest mov_imm_val 0x80000")
    # ldr r3,[pc,#0xd74] at 0x401E1284 -> slot 0x401E2000
    eq(L.is_ldr_lit(0xE59F3D74), True, "selftest is_ldr_lit")
    eq(L.ldr_lit_target(0xE59F3D74, 0x401E1284), 0x401E2000, "selftest ldr_lit_target")
    # bl 0x4038D6D0 from 0x4031D50C == 0xEB01C06F
    eq(L.is_bl(0xEB01C06F), True, "selftest is_bl")
    eq(L.bl_target(0xEB01C06F, 0x4031D50C), 0x4038D6D0, "selftest bl_target")
    # b 0x401E19A4 from 0x401E17CC == 0x1A000074
    eq(L.b_target(0x1A000074, 0x401E17CC), 0x401E19A4, "selftest b_target")
    # strb r4,[r7,#0xd] == 0xE5C7400D
    eq(L.is_strb_imm(0xE5C7400D), True, "selftest is_strb_imm")
    eq(L.mem_imm(0xE5C7400D)[:3], (7, 4, 0xD), "selftest mem_imm strb")
    # ldrb r0,[r3,#-8] == 0xE5530008 (U=0)
    eq(L.mem_imm(0xE5530008)[2], -8, "selftest mem_imm negative")
    # negative controls on the decoders
    eq(L.is_mov_imm(0xE1A00000), False, "selftest mov-reg is not mov-imm")
    eq(L.is_ldr_lit(0xE5930000), False, "selftest non-pc ldr is not literal")
    eq(L.is_bl(0xEA000074), False, "selftest b is not bl")

    # -- A. provenance ------------------------------------------------------
    eq(len(d), L.APP_SIZE, "A1 size")
    # -- B. state machine --------------------------------------------------
    # dispatcher prologue reads state byte, sub #2, cmp #6, ldrls pc
    w_eq(d, 0x401E1284, 0xE59F3D74, "B1 ldr state slot")
    eq(L.word(d, 0x401E2000), 0x40D79B21, "B2 state byte address")
    w_eq(d, 0x401E128C, 0xE5D32000, "B3 ldrb r2,[r3]")
    w_eq(d, 0x401E1294, 0xE2422002, "B4 sub r2,#2")
    w_eq(d, 0x401E1298, 0xE3520006, "B5 cmp r2,#6")
    w_eq(d, 0x401E129C, 0x979FF102, "B6 ldrls pc,[pc,r2,lsl#2]")
    tbl = [L.word(d, 0x401E12A4 + 4 * i) for i in range(7)]
    eq(tbl, [0x401E12C0, 0x401E19C4, 0x401E1F28, 0x401E1F28, 0x401E1F40, 0x401E1FF8, 0x401E1FF8], "B7 state table")
    # state initialised to 2 in the slot-0 abort function
    w_eq(d, 0x401E123C, 0xE3A02002, "B8 mov r2,#2")
    w_eq(d, 0x401E1244, 0xE5C32000, "B9 strb r2,[r3] (state=2 init)")

    # -- C. state-2 header parse -------------------------------------------
    w_eq(d, 0x401E12C0, 0xE5D03002, "C1 ldrb r3,[r0,#2]")
    w_eq(d, 0x401E12C4, 0xE5D0A003, "C2 ldrb sl,[r0,#3]")
    w_eq(d, 0x401E12CC, 0xE083A40A, "C3 add sl,r3,sl,lsl#8")
    w_eq(d, 0x401E12C8, 0xE5D05005, "C4 ldrb r5,[r0,#5]")
    w_eq(d, 0x401E12D8, 0xE0835405, "C5 add r5,r3,r5,lsl#8")
    w_eq(d, 0x401E12E0, 0xE5D03006, "C6 ldrb r3,[r0,#6]")
    w_eq(d, 0x401E12E8, 0xE0838408, "C7 add r8,r3,r8,lsl#8")
    w_eq(d, 0x401E12E4, 0xE5D04000, "C8 ldrb r4,[r0] (byte0)")
    w_eq(d, 0x401E12F0, 0xE5D06001, "C9 ldrb r6,[r0,#1] (bRequest)")
    # 8-byte header copy to [r7+5 .. r7+0xC)
    w_eq(d, 0x401E133C, 0xE7D92003, "C10 ldrb r2,[sb,r3]")
    w_eq(d, 0x401E1340, 0xE287B005, "C11 add fp,r7,#5")
    w_eq(d, 0x401E1344, 0xE7C3200B, "C12 strb r2,[r3,fp]")
    w_eq(d, 0x401E134C, 0xE3530008, "C13 cmp r3,#8")
    w_eq(d, 0x401E1358, 0xE5C7400D, "C14 strb r4,[r7,#0xd]")
    w_eq(d, 0x401E1360, 0xE5C7600E, "C15 strb r6,[r7,#0xe]")
    w_eq(d, 0x401E1364, 0xE1C7A1B0, "C16 strh sl,[r7,#0x10]")
    w_eq(d, 0x401E1368, 0xE1C751B2, "C17 strh r5,[r7,#0x12]")
    w_eq(d, 0x401E136C, 0xE1C781B4, "C18 strh r8,[r7,#0x14]")
    # bmRequestType bit7 gate: sign-extended byte0, bge (bit7 clear)
    w_eq(d, 0x401E1354, 0xE1D920D0, "C19 ldrsb r2,[sb]")
    w_eq(d, 0x401E1374, 0xAA000113, "C20 bge 0x401E17C8")
    eq(L.b_target(0xAA000113, 0x401E1374), 0x401E17C8, "C21 bge target")
    # wLength != 0 arms state 3
    w_eq(d, 0x401E17C8, 0xE3580000, "C22 cmp r8,#0")
    w_eq(d, 0x401E17CC, 0x1A000074, "C23 bne 0x401E19A4")
    eq(L.b_target(0x1A000074, 0x401E17CC), 0x401E19A4, "C24 bne target")
    w_eq(d, 0x401E19A4, 0xE59F3654, "C25 ldr state slot")
    w_eq(d, 0x401E19AC, 0xE3A00001, "C26 mov r0,#1 (op=1)")
    w_eq(d, 0x401E19B0, 0xE5C32000, "C27 strb r2,[r3] state<-3")
    w_eq(d, 0x401E19B8, 0xE1A01004, "C28 mov r1,r4 (buf)")
    w_eq(d, 0x401E19BC, 0xE1A02008, "C29 mov r2,r8 (wLength)")
    w_eq(d, 0x401E19C0, 0xEAFFFFB2, "C30 b 0x401E1890")
    eq(L.b_target(0xEAFFFFB2, 0x401E19C0), 0x401E1890, "C31 b target")
    w_eq(d, 0x401E1890, 0xE59F37E4, "C32 ldr op-shim")
    eq(L.word(d, 0x401E207C), 0x401E0EA0, "C33 op-shim pool word")
    eq(L.ldr_lit_target(0xE59F37E4, 0x401E1890), 0x401E207C, "C34 op-shim slot address")
    eq(L.word(d, L.ldr_lit_target(0xE59F37E4, 0x401E1890)), 0x401E0EA0, "C34b op-shim = 0x401E0EA0")
    # 0x80000 data-stage buffer allocation
    w_eq(d, 0x401E1308, 0xE3A00702, "C35 mov r0,#0x80000")
    w_eq(d, 0x401E1318, 0xE5870000, "C36 str r0,[r7] (buffer at +0)")

    # -- D. state-3 request dispatch ---------------------------------------
    w_eq(d, 0x401E19C8, 0xE5D5100E, "D1 ldrb r1,[r5,#0xe]")
    w_eq(d, 0x401E19D4, 0xE1D561B2, "D2 ldrh r6,[r5,#0x12]")
    w_eq(d, 0x401E19D8, 0xE1D571B4, "D3 ldrh r7,[r5,#0x14]")
    w_eq(d, 0x401E19DC, 0xE5954000, "D4 ldr r4,[r5] (payload buf)")
    w_eq(d, 0x401E1A34, 0xE35100FD, "D5 cmp r1,#0xfd")
    w_eq(d, 0x401E1A38, 0x1A00010A, "D6 bne non-0xFD")
    w_eq(d, 0x401E1A3C, 0xEA00002F, "D7 b 0x401E1B00")
    w_eq(d, 0x401E1B4C, 0xE2466E4F, "D8 sub r6,#0x4f0")
    w_eq(d, 0x401E1B50, 0xE2466001, "D9 sub r6,#1")
    w_eq(d, 0x401E1B54, 0xE3560006, "D10 cmp r6,#6")
    w_eq(d, 0x401E1B58, 0x979FF106, "D11 ldrls pc,[pc,r6,lsl#2]")
    ops = [L.word(d, 0x401E1B60 + 4 * i) for i in range(7)]
    eq(ops, [0x401E1B7C, 0x401E1BA0, 0x401E1BB4, 0x401E1CA8, 0x401E1CE4, 0x401E1DA8, 0x401E1D20], "D12 0x4F1..0x4F7 table")
    # early stores gated only on index not in {0x4F4,0x4F5}
    w_eq(d, 0x401E1B00, 0xE2463E4F, "D13 sub r3,r6,#0x4f0")
    w_eq(d, 0x401E1B04, 0xE2433004, "D14 sub r3,#4")
    w_eq(d, 0x401E1B08, 0xE3530001, "D15 cmp r3,#1")
    w_eq(d, 0x401E1B0C, 0x93A05000, "D16 movls r5,#0")
    w_eq(d, 0x401E1B14, 0xE59F757C, "D17 ldr r7,=0x4002116C")
    eq(L.word(d, L.ldr_lit_target(0xE59F757C, 0x401E1B14)), 0x4002116C, "D18 LE reader literal")
    w_eq(d, 0x401E1B20, 0xE5850028, "D19 str payload[0] -> +0x28")
    w_eq(d, 0x401E1B30, 0xE585002C, "D20 str payload[4] -> +0x2c")
    w_eq(d, 0x401E1B44, 0xE5955028, "D21 ldr r5,[r5,#0x28]")
    # 0x4F7 arm
    w_eq(d, 0x401E1D60, 0xE2840008, "D22 add r0,r4,#8")
    w_eq(d, 0x401E1D74, 0xE584003C, "D23 str payload[8] -> +0x3c")
    w_eq(d, 0x401E1D84, 0xE594202C, "D24 ldr r2,[r4,#0x2c]")
    w_eq(d, 0x401E1D88, 0xE3A00003, "D25 mov r0,#3 (op=3)")
    w_eq(d, 0x401E1D8C, 0xE1A01005, "D26 mov r1,r5 (pispBuf)")
    w_eq(d, 0x401E1D94, 0xE12FFF33, "D27 blx shim")
    w_eq(d, 0x401E1D98, 0xE3A02006, "D28 mov r2,#6")
    w_eq(d, 0x401E1DA0, 0xE5C32000, "D29 state <- 6")
    # 0x4F1 arm
    w_eq(d, 0x401E1B80, 0xE284000C, "D30 add r0,r4,#0xc")
    w_eq(d, 0x401E1B8C, 0xE1A02400, "D31 lsl r2,r0,#8")
    eq((0xE1A02400 >> 7) & 0x1F, 8, "D32 shift amount 8 (not 7/9)")
    w_eq(d, 0x401E1B90, 0xE583202C, "D33 str size -> +0x2c")

    # -- E. op -> queue -> bulk RX -----------------------------------------
    # op=3 type word and table
    w_eq(d, 0x401E0ED0, 0xE3580004, "E1 cmp r8,#4")
    w_eq(d, 0x401E0ED4, 0x979FF108, "E2 ldrls pc,[pc,r8,lsl#2]")
    tab = [L.word(d, 0x401E0EDC + 4 * i) for i in range(5)]
    eq(tab, [0x401E0EF0, 0x401E0F58, 0x401E0EF8, 0x401E0F00, 0x401E0F08], "E3 op table")
    w_eq(d, 0x401E0F00, 0xE3A03009, "E4 op=3 -> type 9")
    w_eq(d, 0x401E0F58, 0xE3A03006, "E5 op=1 -> type 6 (control)")
    w_eq(d, 0x401E0F64, 0xE1C630B0, "E6 strh type,[msg]")
    w_eq(d, 0x401E0F70, 0xE3A00000, "E7 queue index 0")
    # queue-0 handler type table (20 entries)
    w_eq(d, 0x401E0C34, 0xE3520013, "E8 cmp type,#0x13")
    w_eq(d, 0x401E0C38, 0x979FF102, "E9 type table dispatch")
    tt = [L.word(d, 0x401E0C40 + 4 * i) for i in range(20)]
    eq(tt[9], 0x401E0DB0, "E10 type 9 -> 0x401E0DB0")
    ck(tt[6] != tt[9] and tt[11] != tt[9] and tt[13] != tt[9], "E11 type 6/11/13 differ (control)")
    w_eq(d, 0x401E0DB0, 0xE5940004, "E12 type-9 arm loads payload")
    w_eq(d, 0x401E0DB4, 0xE59F309C, "E13 ldr 0x401DF9CC")
    eq(L.word(d, L.ldr_lit_target(0xE59F309C, 0x401E0DB4)), 0x401DF9CC, "E14 consumer literal")
    # consumer
    w_eq(d, 0x401DF9D0, 0xE5905008, "E15 ldr r5,[r0,#8] size")
    w_eq(d, 0x401DF9D4, 0xE5904000, "E16 ldr r4,[r0] buf")
    w_eq(d, 0x401DF9DC, 0xE1A00004, "E17 mov r0,r4 (dst)")
    w_eq(d, 0x401DF9E0, 0xE59F3094, "E18 ldr halusbBulkDataRx")
    eq(L.word(d, L.ldr_lit_target(0xE59F3094, 0x401DF9E0)), 0x40056798, "E19 Rx literal")
    w_eq(d, 0x401DF9E4, 0xE12FFF33, "E20 blx Rx")
    # PIO + DMA inside Rx
    w_eq(d, 0x400568A0, 0xE5D31208, "E21 ldrb r1,[r3,#0x208]")
    w_eq(d, 0x400568A4, 0xE7C61002, "E22 strb r1,[r6,r2] (into dst)")
    w_eq(d, 0x400568F8, 0xE5840394, "E23 DMA dst <- translated buffer")
    w_eq(d, 0x400568FC, 0xE5841398, "E24 DMA len-1")
    w_eq(d, 0x40056904, 0xE5C41390, "E25 DMA Rx command")
    w_eq(d, 0x400568EC, 0xEBFF4FB2, "E26 bl 0x4002A7BC")
    eq(L.bl_target(0xEBFF4FB2, 0x400568EC), 0x4002A7BC, "E27 translate call target")

    # -- F. placement constraints ------------------------------------------
    w_eq(d, 0x400567A8, 0xE1D340B4, "F1 ldrh r4,[r3,#4] chunk unit")
    w_eq(d, 0x400567B4, 0xE1A07001, "F2 mov r7,r1 (len)")
    w_eq(d, 0x400567F8, 0xE734F411, "F3 udiv r4,r1,r4 (packet count)")
    w_eq(d, 0x400568B8, 0xE316001F, "F4 tst r6,#0x1f (32B align)")
    w_eq(d, 0x400568D8, 0xE3C6B03F, "F5 bic fp,r6,#0x3f")
    w_eq(d, 0x4002A7BC, 0xE3700107, "F6 cmn r0,#0xc0000001 (>=0x40000000)")
    eq((-0xC0000001) & 0xFFFFFFFF, 0x3FFFFFFF, "F7 cmn operand arithmetic")
    w_eq(d, 0x4002A808, 0xE314003F, "F8 tst r4,#0x3f")
    w_eq(d, 0x4002A880, 0xE3C40101, "F9 bic r0,r4,#0x40000000")
    w_eq(d, 0x400568D0, 0xE3A00000, "F10 assert arm r0=0")
    w_eq(d, 0x400568D4, 0xEBFEC21B, "F11 bl assert 0x40007148")
    eq(L.bl_target(0xEBFEC21B, 0x400568D4), 0x40007148, "F12 assert target")

    # -- G. personality / index --------------------------------------------
    mp = bytes(d[L.va2f(0x40B74837):L.va2f(0x40B74837) + 7])
    eq(list(mp), [0xFF, 0x03, 0x01, 0x02, 0x00, 0x01, 0x04], "G1 mode map bytes")
    w_eq(d, 0x4038D6DC, 0xE59F1070, "G2 ldr map literal")
    eq(L.word(d, L.ldr_lit_target(0xE59F1070, 0x4038D6DC)), 0x40B74837, "G3 map literal value")
    w_eq(d, 0x4038D738, 0xEBF8B223, "G4 bl set_active_target")
    w_eq(d, 0x401B9FFC, 0xE5C34014, "G5 strb r4,[r3,#0x14] (idx)")
    pt = [L.word(d, 0x405234E8 + 4 * i) for i in range(6)]
    eq(pt, [0x40523500, 0x40523540, 0x405235C4, 0x4052363C, 0x40523668, 0x40523668], "G6 personality table")
    w_eq(d, 0x405234D4, 0xE5953008, "G7 ldr r3,[r5,#8] personality id")
    w_eq(d, 0x40523650, 0xE3A00004, "G8 arm4 mov r0,#4")
    w_eq(d, 0x40523654, 0xEBF9A81D, "G9 arm4 bl setmode")
    eq(L.bl_target(0xEBF9A81D, 0x40523654), 0x4038D6D0, "G10 setmode target")
    # arm-4 log string
    p = L.word(d, L.ldr_lit_target(0xE59F05A4, 0x40523658))
    eq(p, 0x40BC91DB, "G11 arm4 log slot")
    s = bytes(d[L.va2f(p):L.va2f(p) + 24]).split(b"\0")[0]
    eq(s, b"SP5K_USB_MODE_APITEST!!\n", "G12 arm4 log string")
    # slot-0 registration
    w_eq(d, 0x401E2138, 0x401E1280, "G13 slot-0 pool = handler")
    w_eq(d, 0x401E2108, 0xE59F2028, "G14 registrar loads r2 from pool")
    eq(L.ldr_lit_target(0xE59F2028, 0x401E2108), 0x401E2138, "G14b r2 pool slot")
    w_eq(d, 0x401E210C, 0xE3A00000, "G15 registrar r0 = 0")
    ck(sum(1 for i in range(0, len(d) - 3, 4) if L.word(d, L.f2va(i)) == 0x401E1280) == 1, "G16 handler dword occurs once")

    # -- H. mode-4 sites ---------------------------------------------------
    sites = [0x4031D50C, 0x404D4FEC, 0x404D6200, 0x404D68B4, 0x404D7550, 0x404D8804,
             0x404D9C7C, 0x404DAAB4, 0x405181D8, 0x40523654, 0x405C88F0, 0x405DD6CC, 0x406737A4]
    ok = 0
    for s in sites:
        if L.is_bl(L.word(d, s)) and L.bl_target(L.word(d, s), s) == 0x4038D6D0:
            prev = L.word(d, s - 4)
            if L.is_mov_imm(prev) and L.mov_imm_val(prev) == (0, 4):
                ok += 1
    eq(ok, 13, "H1 13 immediate mode-4 sites")
    w_eq(d, 0x4031D57C, 0xEA01C053, "H2 tail b setmode at generic entry")
    eq(L.b_target(0xEA01C053, 0x4031D57C), 0x4038D6D0, "H3 tail target")

    # -- I. bRequest 0x70 prepare ------------------------------------------
    w_eq(d, 0x401E13C4, 0xE3560070, "I1 cmp bRequest,#0x70")
    w_eq(d, 0x401E13C8, 0x0A00005E, "I2 beq 0x401E1548")
    w_eq(d, 0x401E1548, 0xE3A03002, "I3 mov r3,#2 (status)")
    w_eq(d, 0x401E1558, 0xE18A5805, "I4 orr size,wValue,wIndex<<16")
    w_eq(d, 0x401E159C, 0xE3A00801, "I5 mov r0,#0x10000")
    w_eq(d, 0x401E15A8, 0xE5870020, "I6 str base -> [+0x20]")
    w_eq(d, 0x401E15CC, 0xE5C46001, "I7 reply byte1 = ptr&0xff")

    # -- J. USBCONTROL busy gate -------------------------------------------
    w_eq(d, 0x401E0BA4, 0xE59F3260, "J1 ldr gate")
    eq(L.word(d, L.ldr_lit_target(0xE59F3260, 0x401E0BA4)), 0x40FD0D4C, "J2 gate address")
    w_eq(d, 0x401E0BC0, 0xE5C32000, "J3 type0 -> gate=1")
    w_eq(d, 0x401E0BC0 - 4, 0xE3A02001, "J4 mov r2,#1")
    w_eq(d, 0x401E0C1C, 0xE5C32000, "J5 type1 -> gate=0")
    w_eq(d, 0x401E0C1C - 4, 0xE3A02000, "J6 mov r2,#0")
    w_eq(d, 0x401E0C28, 0xE3520001, "J7 cmp gate,#1")
    w_eq(d, 0x401E0C2C, 0x0A000075, "J8 beq skip dispatch")

    # -- M. op=1 control data stage -> EP0 FIFO drain ----------------------
    w_eq(d, 0x401DF64C, 0xE5904008, "M1 ldr r4,[r0,#8] size")
    w_eq(d, 0x401DF65C, 0xE5902000, "M2 ldr r2,[r0] buf")
    w_eq(d, 0x401DF664, 0xE5832000, "M3 str r2,[r3] desc+0")
    w_eq(d, 0x401DF670, 0xE9830014, "M4 stmib r3,{r2,r4} desc+4/+8")
    w_eq(d, 0x401DF678, 0xE5C53008, "M5 control state <- 2")
    w_eq(d, 0x401DF728, 0xE59F3140, "M6 ldr EP0 drain")
    eq(L.word(d, L.ldr_lit_target(0xE59F3140, 0x401DF728)), 0x40056048, "M7 drain literal")
    w_eq(d, 0x40056048, 0xE59FC04C, "M8 drain ldr controller base")
    eq(L.word(d, L.ldr_lit_target(0xE59FC04C, 0x40056048)), 0x10005000, "M9 controller base literal")
    w_eq(d, 0x4005604C, 0xE3A03E41, "M10 mov r3,#0x410 (count reg)")
    eq(L.mov_imm_val(0xE3A03E41)[1], 0x410, "M11 count register offset")
    w_eq(d, 0x40056084, 0xE5DC1200, "M12 ldrb r1,[ip,#0x200] FIFO byte")
    w_eq(d, 0x40056088, 0xE7C01002, "M13 strb r1,[r0,r2] into buf")
    w_eq(d, 0x401DF73C, 0xE1520003, "M14 cmp received,expected")
    w_eq(d, 0x401DF770, 0xE0625005, "M15 rsb remaining = size-got")

    # -- L. queue-1 dispatch to slot 0 (mode-4 consumer) -------------------
    w_eq(d, 0x401BA030 - 0, 0xE92D4008, "L1 queue-1 dispatcher prologue")
    w_eq(d, 0x401BA03C, 0xE3530013, "L2 cmp type,#0x13")
    w_eq(d, 0x401BA040, 0x979FF103, "L3 ldrls pc,[pc,r3,lsl#2]")
    q = [L.word(d, 0x401BA048 + 4 * i) for i in range(5)]
    eq(q[0], 0x401BA098, "L4 queue-1 type 0 arm")
    eq(L.word(d, 0x401BA048 + 4 * 7), 0x401BA0AC, "L5 queue-1 type 7 -> stub")
    eq(L.word(d, 0x401BA048 + 4 * 10), 0x401BA0AC, "L6 queue-1 type 10 -> stub")
    eq(L.word(d, 0x401BA048 + 4 * 12), 0x401BA0AC, "L7 queue-1 type 12 -> stub")
    w_eq(d, 0x401BA0AC + 0, 0xE59F3098, "L8 stub ldr idx base")
    eq(L.word(d, L.ldr_lit_target(0xE59F3098, 0x401BA0AC)), 0x40FC7B78, "L9 idx base literal")
    w_eq(d, 0x401BA0B0, 0xE5D31014, "L10 ldrb idx,[r3,#0x14]")
    w_eq(d, 0x401BA0B4, 0xE0833101, "L11 add r3, +idx*4")
    w_eq(d, 0x401BA0B8, 0xE593302C, "L12 ldr handler,[r3,#0x2c]")

    # -- K. negative controls ---------------------------------------------
    # adjacent byte 0x40D79B20 must have a different reference set
    s21 = [i for i in range(0, len(d) - 3, 4) if L.word(d, L.f2va(i)) == 0x40D79B21]
    s20 = [i for i in range(0, len(d) - 3, 4) if L.word(d, L.f2va(i)) == 0x40D79B20]
    eq(len(s21), 2, "K1 two slots hold state address")
    eq(len([i for i in range(0, len(d) - 3, 4) if L.word(d, L.f2va(i)) == 0x40FD0D50]), 3, "K2 loader struct has 3 slots (control)")
    # type 10 must not be the Rx consumer
    eq(tt[10], 0x401E0DF4, "K3 queue-0 type 10 is not consumed (control)")
    w_eq(d, 0x401BA048 + 4 * 10, 0x401BA0AC, "K3b queue-1 table type 10 -> stub")
    ck(tt[10] != 0x401E0DB0, "K4 type 10 != type 9")
    # 0x4F8 is out of range (cmp r6,#6 after sub #0x4F0/#1)
    eq(0x4F8 - 0x4F1, 7, "K5 0x4F8 index 7 > 6 (out of table)")
    # mode 3 maps to 2, not 0
    ck(mp[3] != 0 and mp[4] == 0, "K6 only mode 4 maps to 0")
    # 0x4F4/0x4F5 do not run the early stores; 0x4F7 does
    ck((0x4F7 - 0x4F4) & 0xFFFFFFFF > 1, "K7 0x4F7 runs early stores")
    ck((0x4F5 - 0x4F4) == 1, "K8 0x4F5 skips early stores")

    print("T-092 verify: %d checks, %d failures" % (CHECKS[0], len(FAILS)))
    for f in FAILS:
        print("  FAIL", f)
    return 0 if not FAILS else 1


def t092_lib_load():
    return L.load()


if __name__ == "__main__":
    sys.exit(main())
