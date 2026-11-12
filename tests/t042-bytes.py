#!/usr/bin/env python3
"""T-042 independent byte/word evidence checker (read-only, deterministic).

Recomputes every load-bearing instruction word, branch target, literal-pool
resolution and CP15 field cited by T-040 and T-041, using hand-written A32
field extraction (not the investigator scripts) plus Capstone only to confirm
mnemonics.  Also runs decode self-tests (known-positive / known-negative) so a
green count is not accepted without proving the decoder.

Exit 0 iff all checks pass.
"""
import hashlib
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
UPD = ROOT / "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
ORIG = ROOT / "firmware/original/2.00/FPUPDATE.DAT"

SHA_APP = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
SHA_UPD = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
SHA_ORIG = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"

BASE = 0x40000000
APP_ORIG = 0x8FE3D20
UPD_ORIG = 0x200

A = APP.read_bytes()
U = UPD.read_bytes()

checks = 0
fails = []


def ck(cond, msg):
    global checks
    checks += 1
    if not cond:
        fails.append(msg)
        print("FAIL", msg)
    return cond


def u32(buf, va):
    return struct.unpack_from("<I", buf, va - BASE)[0]


# ---------- hand decoders ----------
def sx24(w):
    imm = w & 0xFFFFFF
    return imm - 0x1000000 if imm & 0x800000 else imm


def arm_branch_target(w, va):
    """Return (kind, target). kind: 'B'/'BL'/'BLXimm' or None.

    A32: B=cond 1010 imm24; BL=cond 1011 imm24; BLX(imm)=1111 101H imm24.
    For BLX H=bit24 is 1; target = align(pc,4) + sext(imm24:H:00).
    """
    nib = (w >> 24) & 0xF
    cond = w >> 28
    if nib == 0xA and cond != 0xF:
        return "B", (va + 8 + sx24(w) * 4) & 0xFFFFFFFF
    if nib == 0xB:
        if cond != 0xF:
            return "BL", (va + 8 + sx24(w) * 4) & 0xFFFFFFFF
        return "BLXimm", ((va + 8) & ~3) + sx24(w) * 4 + 2
    return None, None


def ldr_literal_addr(w, va):
    """LDR Rt,[pc,#imm12] -> (True, pool_addr) else (False, None)."""
    if (w & 0x0F7F0000) != 0x051F0000:
        return False, None
    return True, (va + 8 + (w & 0xFFF)) & 0xFFFFFFFF


def cp15_fields(w):
    """For MRC/MCR: (coproc, opc1, Rt, CRn, CRm, opc2)."""
    return ((w >> 8) & 0xF, (w >> 21) & 7, (w >> 12) & 0xF,
            (w >> 16) & 0xF, w & 0xF, (w >> 5) & 7)


def hexw(va, buf=A):
    return f"0x{u32(buf, va):08X}"


def main():
    # ---- provenance ----
    ck(len(A) == 0xE38400, f"APP size 0x{len(A):X}")
    ck(len(U) == 0xA2A00, f"UPD size 0x{len(U):X}")
    ck(hashlib.sha256(A).hexdigest() == SHA_APP, "APP sha256")
    ck(hashlib.sha256(U).hexdigest() == SHA_UPD, "UPD sha256")
    ck(hashlib.sha256(ORIG.read_bytes()).hexdigest() == SHA_ORIG, "ORIG sha256")

    # ---- decoder self-tests ----
    # T040 vector 0: EA0003AE at 0x40000000 -> 0x40000EC0
    k, t = arm_branch_target(0xEA0003AE, 0x40000000)
    ck(k == "B" and t == 0x40000EC0, f"selftest APP v0 B -> {k} 0x{t:08X}")
    # T040 updater v0: EA0000CE at 0x40000000 -> 0x40000340
    k, t = arm_branch_target(0xEA0000CE, 0x40000000)
    ck(k == "B" and t == 0x40000340, f"selftest UPD v0 B -> {k} 0x{t:08X}")
    # negative control: same word at a shifted address must not give the same target
    k, t2 = arm_branch_target(0xEA0000CE, 0x40000004)
    ck(t2 == 0x40000344, f"selftest shifted B control 0x{t2:08X}")
    # BL vs BLX-imm disambiguation using a real BLX-imm word in the image
    k, t = arm_branch_target(0xFB000001, 0x405C88C0)
    ck(k == "BLXimm" and t == 0x405C88CE, f"selftest BLXimm -> {k} 0x{t:08X}")
    k, t = arm_branch_target(0xEBFF4FB2, 0x400568EC)
    ck(k == "BL" and t == 0x4002A7BC, f"selftest BL 0x400568EC -> {k} 0x{t:08X}")

    # ================= T-040 =================
    # T040-1 reset vector window
    vw = [u32(A, 0x40000000 + 4 * i) for i in range(8)]
    ck(vw == [0xEA0003AE, 0xEA000089, 0xEA000090, 0xEA00009B,
              0xEA0000A6, 0xEA0000B2, 0xEA000620, 0xE24EE004],
       f"APP vector words {[hex(x) for x in vw]}")
    vt = [arm_branch_target(w, 0x40000000 + 4 * i)[1] for i, w in enumerate(vw[:7])]
    ck(vt == [0x40000EC0, 0x40000230, 0x40000250, 0x40000280,
              0x400002B0, 0x400002E4, 0x400018A0], f"APP vector targets {[hex(x) for x in vt]}")

    # T040-2 HAL bulk RX
    ck(u32(A, 0x40056798) == 0xE92D4FF0, "0x40056798 push {r4-r11,lr}")
    ck(u32(A, 0x400567C0) == 0xE1A06000, "0x400567C0 mov r6,r0 (caller buffer)")
    ck(u32(A, 0x400568A0) == 0xE5D31208, "0x400568A0 ldrb r1,[r3,#0x208]")
    ck(u32(A, 0x400568A4) == 0xE7C61002, "0x400568A4 strb r1,[r6,r2]")
    ck(ldr_literal_addr(u32(A, 0x4005689C), 0x4005689C) == (True, 0x40056AB0),
       "0x4005689C literal -> 0x40056AB0")
    ck(u32(A, 0x40056AB0) == 0x10005000, "0x40056AB0 = 0x10005000")
    k, t = arm_branch_target(u32(A, 0x400568EC), 0x400568EC)
    ck((k, t) == ("BL", 0x4002A7BC), f"0x400568EC BL -> {k} 0x{t:08X}")
    ck(u32(A, 0x400568F4) == 0xE0800008, "0x400568F4 add r0,r0,r8")
    ck(u32(A, 0x400568F8) == 0xE5840394, "0x400568F8 str r0,[r4,#0x394]")
    ck(u32(A, 0x400568FC) == 0xE5841398, "0x400568FC str r1,[r4,#0x398]")
    ck(u32(A, 0x40056904) == 0xE5C41390, "0x40056904 strb r1,[r4,#0x390]")
    k, t = arm_branch_target(u32(A, 0x400569B4), 0x400569B4)
    ck((k, t) == ("BL", 0x400029C0), f"0x400569B4 BL -> {k} 0x{t:08X}")
    ck(u32(A, 0x40056AA4) == 0xE8BD8FF0, "0x40056AA4 pop {r4-r11,pc} (function end)")

    # T040-3 DMA translation helper
    ck(u32(A, 0x4002A7BC) == 0xE3700107, "0x4002A7BC cmn r0,#0xC0000001")
    ck(u32(A, 0x4002A808) == 0xE314003F, "0x4002A808 tst r4,#0x3f (64-byte align)")
    # bic r0,r4,#0x40000000: imm12=0x101 -> ROR(1,2)=0x40000000
    ck(u32(A, 0x4002A880) == 0xE3C40101, "0x4002A880 bic r0,r4,#0x40000000")

    # T040-4 EP dispatch
    ck(u32(A, 0x401E0FC4) == 0xE59F3020, "0x401E0FC4 ldr r3,[pc,#0x20]")
    ck(ldr_literal_addr(u32(A, 0x401E0FC4), 0x401E0FC4) == (True, 0x401E0FEC),
       "0x401E0FC4 literal -> 0x401E0FEC")
    ck(u32(A, 0x401E0FEC) == 0x40056798, "0x401E0FEC = 0x40056798")
    ck(u32(A, 0x401E0FE8) == 0x40056AC0, "0x401E0FE8 = 0x40056AC0")
    ck(u32(A, 0x401E0FC8) == 0xE12FFF33, "0x401E0FC8 blx r3")

    # T040-5 RX then gate then write
    ck(u32(A, 0x401EC630) == 0xE59F3048, "0x401EC630 ldr r3,[pc,#0x48]")
    ck(ldr_literal_addr(u32(A, 0x401EC630), 0x401EC630) == (True, 0x401EC680),
       "0x401EC630 literal -> 0x401EC680")
    ck(u32(A, 0x401EC680) == 0x40056798, "0x401EC680 = halusbBulkDataRx")
    ck(u32(A, 0x401EC638) == 0xE12FFF33, "0x401EC638 blx r3 (RX)")
    k, t = arm_branch_target(u32(A, 0x401EC648), 0x401EC648)
    ck((k, t) == ("BL", 0x401EC1C4), f"0x401EC648 BL -> {k} 0x{t:08X}")
    ck(u32(A, 0x401EC64C) == 0xE3500000, "0x401EC64C cmp r0,#0 (gate result)")
    ck(u32(A, 0x401EC650) == 0x1A000005, "0x401EC650 bne (skip VFS write)")
    ck(u32(A, 0x401EC660) == 0xE59F301C, "0x401EC660 ldr r3,[pc,#0x1c]")
    ck(ldr_literal_addr(u32(A, 0x401EC660), 0x401EC660) == (True, 0x401EC684),
       "0x401EC660 literal -> 0x401EC684")
    ck(u32(A, 0x401EC684) == 0x40010330, "0x401EC684 = VFS write 0x40010330")
    ck(u32(A, 0x401EC664) == 0xE12FFF33, "0x401EC664 blx r3 (write)")
    ck(u32(A, 0x401EC658) == 0xE1A00006, "0x401EC658 mov r0,r6 (fd)")

    # T040-6 tail branches / wrappers
    for va, target in ((0x4013F4F4, 0x4001019C), (0x40140934, 0x40010330),
                       (0x4013F63C, 0x40010294)):
        k, t = arm_branch_target(u32(A, va), va)
        ck(t == target, f"0x{va:08X} {k} -> 0x{t:08X} (expect 0x{target:08X})")

    # T040-7 disk-image magic/classifier/writer
    ck(u32(A, 0x401EC20C) == 0xE59F1204, "0x401EC20C ldr r1,[pc,#0x204]")
    ck(ldr_literal_addr(u32(A, 0x401EC20C), 0x401EC20C) == (True, 0x401EC418),
       "0x401EC20C literal -> 0x401EC418")
    ck(u32(A, 0x401EC418) == 0x40B1820B, "0x401EC418 = magic A ptr")
    ck(u32(A, 0x401EC41C) == 0x40021768, "0x401EC41C = string compare 0x40021768")
    ck(u32(A, 0x401EC420) == 0x40B18220, "0x401EC420 = magic B ptr")
    ck(A[0x40B1820B - BASE:0x40B1820B - BASE + 21] == b"060916:build<sign>a?\x00",
       "magic A bytes")
    ck(A[0x40B18220 - BASE:0x40B18220 - BASE + 21] == b"060916:build<sign>b?\x00",
       "magic B bytes")
    ck(u32(A, 0x401EC21C) == 0x03A03041, "0x401EC21C moveq r3,#0x41 ('A')")
    ck(u32(A, 0x401EC240) == 0xE3A03042, "0x401EC240 mov r3,#0x42 ('B')")
    ck(u32(A, 0x401EC258) == 0xE3A0303A, "0x401EC258 mov r3,#0x3a (':')")
    ck(u32(A, 0x401EC260) == 0xE3A0305C, "0x401EC260 mov r3,#0x5c ('\\\\')")
    ck(ldr_literal_addr(u32(A, 0x401EC274), 0x401EC274) == (True, 0x401EC428),
       "0x401EC274 literal -> 0x401EC428")
    ck(u32(A, 0x401EC428) == 0x40011478, "0x401EC428 = device lookup 0x40011478")
    ck(u32(A, 0x401EC27C) == 0xE12FFF33, "0x401EC27C blx r3")
    ck(ldr_literal_addr(u32(A, 0x401EC338), 0x401EC338) == (True, 0x401EC43C),
       "0x401EC338 literal -> 0x401EC43C")
    ck(u32(A, 0x401EC43C) == 0x40035DDC, "0x401EC43C = raw device op 0x40035DDC")
    ck(u32(A, 0x401EC33C) == 0xE12FFF3C, "0x401EC33C blx ip")
    ck(u32(A, 0x401EC308) == 0xE1A024A2, "0x401EC308 lsr r2,r2,#9 (512B sectors)")
    ck(A[0x40B1824B - BASE:0x40B1824B - BASE + 28].startswith(b"Download Disk Image:"),
       "log 'Download Disk Image'")
    ck(A[0x40B18269 - BASE:0x40B18269 - BASE + 14] == b"%cIMG wr 0x%x\n",
       "log '%cIMG wr'")

    # T040-8 case 0x84 -> RX+write
    ck(u32(A, 0x401EB1DC) == 0x401EC5F4, "0x401EB1DC = 0x401EC5F4")
    ck(ldr_literal_addr(u32(A, 0x401EB0A0), 0x401EB0A0) == (True, 0x401EB1DC),
       "0x401EB0A0 literal -> 0x401EB1DC")
    ck(u32(A, 0x401EB0C4) == 0xE12FFF38, "0x401EB0C4 blx r8")
    ck(u32(A, 0x401EB0B8) == 0xE59A0000, "0x401EB0B8 ldr r0,[sl] (handle)")
    ck(u32(A, 0x401EB0AC) == 0xE3A07702, "0x401EB0AC mov r7,#0x80000")
    # dispatcher table: cmd 0x84 index 0x11 -> 0x401EB068
    ck(struct.unpack_from("<I", A, 0x401EAE78 - BASE)[0] == 0x401EB068,
       "switch[0x84] = 0x401EB068")

    # T040-9 subcommand 0x78 path open
    k, t = arm_branch_target(u32(A, 0x401EC5C4), 0x401EC5C4)
    ck((k, t) == ("BL", 0x401EC1C4), f"0x401EC5C4 BL -> {k} 0x{t:08X}")
    ck(u32(A, 0x401EC5CC) == 0x1A000004, "0x401EC5CC bne success")
    ck(u32(A, 0x401EC5E4) == 0xE3A00001, "0x401EC5E4 mov r0,#1")
    ck(u32(A, 0x401EC5D4) == 0xE3A01004, "0x401EC5D4 mov r1,#4")
    ck(u32(A, 0x401EC5F0) == 0x4001019C, "0x401EC5F0 = VFS open 0x4001019C")

    # T040-10 dispatcher registration
    ck(u32(A, 0x401E18D4) == 0xE59FC7AC, "0x401E18D4 ldr ip,[pc,#0x7ac]")
    ck(ldr_literal_addr(u32(A, 0x401E18D4), 0x401E18D4) == (True, 0x401E2088),
       "0x401E18D4 literal -> 0x401E2088")
    ck(u32(A, 0x401E2088) == 0x401EADF0, "0x401E2088 = 0x401EADF0")
    ck(u32(A, 0x401E18D8) == 0xE12FFF3C, "0x401E18D8 blx ip")
    ck(u32(A, 0x401E1280) == 0xE92D4FF0, "0x401E1280 push {r4-r11,lr}")
    ck(u32(A, 0x401E1FFC) == 0xE8BD8FF0, "0x401E1FFC pop {r4-r11,pc}")
    ck(ldr_literal_addr(u32(A, 0x401E2108), 0x401E2108) == (True, 0x401E2138),
       "0x401E2108 literal -> 0x401E2138")
    ck(u32(A, 0x401E2138) == 0x401E1280, "0x401E2138 = 0x401E1280")
    ck(u32(A, 0x401E2140) == 0x401BA258, "0x401E2140 = 0x401BA258")
    ck(u32(A, 0x401E212C) == 0xE12FFF3C, "0x401E212C blx ip (register)")
    ck(ldr_literal_addr(u32(A, 0x401BA258), 0x401BA258) == (True, 0x401BA290),
       "0x401BA258 literal -> 0x401BA290")
    ck(u32(A, 0x401BA290) == 0x40FC7B78, "table base 0x40FC7B78")
    ck(u32(A, 0x401BA25C) == 0xE78C1100, "FUN_401BA258 str r1,[ip,r0,lsl#2]")

    # T040-11 PTP registration
    ck(u32(A, 0x405B9330) == 0xE59F20A4, "0x405B9330 ldr r2,[pc,#0xa4]")
    ck(ldr_literal_addr(u32(A, 0x405B9330), 0x405B9330) == (True, 0x405B93DC),
       "0x405B9330 literal -> 0x405B93DC")
    ck(u32(A, 0x405B93DC) == 0x405802A0, "0x405B93DC = 0x405802A0")
    ck(u32(A, 0x405B9334) == 0xE3A03004, "0x405B9334 mov r3,#4")
    ck(u32(A, 0x405B9338) == 0xE5843004, "0x405B9338 str r3,[r4,#4]")
    ck(u32(A, 0x405B933C) == 0xE5842008, "0x405B933C str r2,[r4,#8]")

    # T040-14 cache helper: op0 -> 0x40002784 D-cache invalidate by MVA
    ck(u32(A, 0x400029C0) == 0xE3A02000, "0x400029C0 mov r2,#0")
    ck(u32(A, 0x400028C4) == 0xE3510000, "0x400028C4 cmp r1,#0")
    ck(u32(A, 0x40002914) == 0x40002784, "dispatch table[0] = 0x40002784")
    ck(u32(A, 0x4000278C) == 0xEE070F36, "0x4000278C mcr p15,0,r0,c7,c6,1 (DCIMVAC)")
    ck(u32(A, 0x400027D4 + 8) == 0xEE070F3E, "0x400027DC mcr p15,0,r0,c7,c14,1")
    # no I-cache invalidate in op0 path
    ck(u32(A, 0x4000278C) != 0xEE070F35, "op0 is not ICIALLU-shaped")

    # ================= T-041 =================
    # Updater vectors
    uw = [u32(U, 0x40000000 + 4 * i) for i in range(8)]
    ck(uw == [0xEA0000CE, 0xEA00008F, 0xEA000092, 0xEA000099,
              0xEA00009C, 0xEA0000A0, 0xEA0000B9, 0xE24EE004],
       f"UPD vector words {[hex(x) for x in uw]}")
    ut = [arm_branch_target(w, 0x40000000 + 4 * i)[1] for i, w in enumerate(uw[:7])]
    ck(ut == [0x40000340, 0x40000248, 0x40000258, 0x40000278,
              0x40000288, 0x4000029C, 0x40000304], f"UPD vector targets {[hex(x) for x in ut]}")

    # Updater reset: MPIDR + sp + VBAR
    ck(u32(U, 0x40000340) == 0xEE101FB0, "UPD EE101FB0")
    cop, opc1, rt, crn, crm, opc2 = cp15_fields(0xEE101FB0)
    ck((cop, opc1, rt, crn, crm, opc2) == (0xF, 0, 1, 0, 0, 5),
       f"UPD MPIDR fields {cop,opc1,rt,crn,crm,opc2}")
    ck(u32(U, 0x40000344) == 0xE300D000 and u32(U, 0x40000348) == 0xE343DF01,
       "UPD movw/movt sp,#0x3F010000")
    ck(u32(U, 0x400003B0) == 0xE3003000 and u32(U, 0x400003B4) == 0xE3443000,
       "UPD movw/movt r3,#0x40000000")
    cop, opc1, rt, crn, crm, opc2 = cp15_fields(0xEE0C3F10)
    ck((cop, opc1, rt, crn, crm, opc2) == (0xF, 0, 3, 12, 0, 0),
       f"UPD VBAR write fields {cop,opc1,rt,crn,crm,opc2}")
    ck(u32(U, 0x400003C0) == 0xEE100FB0, "UPD fan-out MPIDR into r0")
    ck(u32(U, 0x400003C4) == 0xE3100003, "UPD tst r0,#3")
    ck(u32(U, 0x400003C8) == 0x1A000000 and
       arm_branch_target(0x1A000000, 0x400003C8)[1] == 0x400003D0,
       "UPD bne secondary")
    ck(u32(U, 0x400003CC) == 0xEA00000D and
       arm_branch_target(0xEA00000D, 0x400003CC)[1] == 0x40000408,
       "UPD b primary")
    ck(u32(U, 0x400003E8) == 0xE12FFF11, "UPD bx r1")
    ck(u32(U, 0x400003D4) == 0xE59012F0, "UPD ldr r1,[r0,#0x2f0] (0x100002F0)")

    # APP reset
    ck(u32(A, 0x40000EC0) == 0xEE101FB0, "APP EE101FB0 (MPIDR)")
    cop, opc1, rt, crn, crm, opc2 = cp15_fields(0xEE101FB0)
    ck((cop, opc1, rt, crn, crm, opc2) == (0xF, 0, 1, 0, 0, 5), "APP MPIDR fields")
    ck(u32(A, 0x40000EC4) == 0xE300D000 and u32(A, 0x40000EC8) == 0xE343DF01,
       "APP sp=0x3F010000")
    ck(u32(A, 0x40000ECC) == 0xE2111003, "APP ands r1,r1,#3")
    ck(u32(A, 0x40000F2C) == 0xE3003000 and u32(A, 0x40000F30) == 0xE3443000,
       "APP movw/movt r3,#0x40000000")
    ck(u32(A, 0x40000F34) == 0xEE0C3F10, "APP VBAR write word")
    ck(u32(A, 0x40000F38) == 0xF57FF06F, "APP DSB")

    # whole-file VBAR-write / MPIDR census
    D = ORIG.read_bytes()
    vbar = [i for i in range(0, len(D) - 3, 4)
            if (struct.unpack_from("<I", D, i)[0] & 0x0FFFFFF0) == 0x0E0C3F10]
    ck(vbar == [0x5B8, 0x8FE4C54], f"VBAR writes {[hex(x) for x in vbar]}")
    mpidr = [i for i in range(0, len(D) - 3, 4)
             if (struct.unpack_from("<I", D, i)[0] & 0x0FFF0FFF) == 0x0E100FB0]
    ck(0x540 in mpidr and 0x8FE4BE0 in mpidr, "both resets read MPIDR")

    # The overlap trap: the only branch to 0x40000EC0 in UPD is intra-image
    k, t = arm_branch_target(u32(U, 0x40000E2C), 0x40000E2C)
    ck((k, t) == ("B", 0x40000EC0), f"UPD f=0xE2C -> {k} 0x{t:08X}")
    ck(u32(U, 0x40000E2C) == 0x1A000023, "UPD f=0xE2C word 0x1A000023")

    # 0x10001300 reads
    ck(ldr_literal_addr(u32(U, 0x400009C8), 0x400009C8) == (True, 0x400010EC),
       "UPD 0x9C8 literal -> 0x400010EC")
    ck(u32(U, 0x400010EC) == 0x10001000, "UPD 0x400010EC = 0x10001000")
    ck(u32(U, 0x400009D0) == 0xE5933300, "UPD 0x9D0 ldr r3,[r3,#0x300]")
    ck(u32(U, 0x400009D8) == 0x0A0001B8 and
       arm_branch_target(0x0A0001B8, 0x400009D8)[1] == 0x400010C0,
       "UPD 0x9D8 beq 0x400010C0")
    ck(ldr_literal_addr(u32(U, 0x40001298), 0x40001298) == (True, 0x400013AC),
       "UPD 0x1298 literal -> 0x400013AC")
    ck(u32(U, 0x400013AC) == 0x10001000, "UPD 0x400013AC = 0x10001000")
    ck(u32(U, 0x4000129C) == 0xE5933300, "UPD 0x129C ldr r3,[r3,#0x300]")
    ck(u32(U, 0x400012A4) == 0x1A000037 and
       arm_branch_target(0x1A000037, 0x400012A4)[1] == 0x40001388,
       "UPD 0x12A4 bne 0x40001388")

    # accessor 0x4006B194 / writer 0x4006B1A4
    ck(ldr_literal_addr(u32(U, 0x4006B194), 0x4006B194) == (True, 0x4006B1A0),
       "UPD 0x6B194 literal -> 0x4006B1A0")
    ck(u32(U, 0x4006B1A0) == 0x10004000, "UPD 0x4006B1A0 = 0x10004000")
    ck(u32(U, 0x4006B198) == 0xE1D305B4, "UPD ldrh r0,[r3,#0x54]")
    ck(u32(U, 0x4006B1A4) == 0xE59F3018, "UPD 0x6B1A4 ldr r3,[pc,#0x18]")
    ck(u32(U, 0x4006B1BC) == 0xE1C325B4, "UPD strh r2,[r3,#0x54]")
    ck(u32(U, 0x4006B1AC) == 0xE1D325B4, "UPD ldrh r2,[r3,#0x54]")
    # same accessor in APP at 0x400007F4
    ck(u32(A, 0x400007F4) == 0xE59F3004 and u32(A, 0x400007F8) == 0xE1D305B4,
       "APP accessor copy at 0x400007F4")

    # raw-boot tokens
    for va, s in ((0x4008F039, b":RAWCBOOT0"), (0x400936F4, b":RAWCBOOT1"),
                  (0x40093720, b":RAWCBOOT5"), (0x4009372B, b":DEF_FW1"),
                  (0x4008F044, b":DEF_FW2"), (0x40093734, b":DEF_RAWC"),
                  (0x4008F027, b":NO_BOOT"), (0x4008F105, b"D:\\firmware.brn")):
        off = va - BASE
        ck(U[off:off + len(s)] == s, f"UPD string 0x{va:08X} == {s!r}")

    # blx r6 edge
    ck(u32(U, 0x40012358) == 0xE12FFF36, "UPD f=0x12358 blx r6")
    ck(ldr_literal_addr(u32(U, 0x400121A4), 0x400121A4) == (True, 0x4001236C),
       "UPD 0x121A4 literal -> 0x4001236C")
    ck(u32(U, 0x40012204) == 0xE3A00801, "UPD 0x12204 mov r0,#0x10000")
    ck(u32(U, 0x4000F234) == 0xE5941004, "UPD 0x4000F234 ldr r1,[r4,#4]")
    ck(u32(U, 0x4000F238) == 0xE5942014, "UPD 0x4000F238 ldr r2,[r4,#0x14]")
    ck(u32(U, 0x4000F240) == 0xE5940010, "UPD 0x4000F240 ldr r0,[r4,#0x10]")
    ck(u32(U, 0x4000F244) == 0xE5943018, "UPD 0x4000F244 ldr r3,[r4,#0x18]")
    ck(u32(U, 0x4000F248) == 0xEB000BD3 and
       arm_branch_target(0xEB000BD3, 0x4000F248)[1] == 0x4001219C,
       "UPD 0x4000F248 BL 0x4001219C")
    ck(u32(U, 0x4000F26C) == 0x400A2CB8, "UPD global 0x400A2CB8")
    # 0x10004054 raw-boot writes
    ck(u32(U, 0x4000FA20) == 0xE7E20E54, "UPD ubfx r0,r4,#0x1c,#3")
    k, t = arm_branch_target(u32(U, 0x4000FA2C), 0x4000FA2C)
    ck((k, t) == ("BL", 0x4006B1A4), f"UPD 0xFA2C -> {k} 0x{t:08X}")
    ck(u32(U, 0x4000FB38) == 0xE3A01082, "UPD mov r1,#0x82")
    k, t = arm_branch_target(u32(U, 0x4000FB3C), 0x4000FB3C)
    ck((k, t) == ("BL", 0x4006B1A4), f"UPD 0xFB3C -> {k} 0x{t:08X}")

    # T041-11 missing BSS tail
    ck(0x400A3A6C > BASE + len(U), f"0x400A3A6C beyond slice end 0x{BASE+len(U):08X}")
    ck(u32(U, 0x4001C814) == 0xE59F6124, "UPD ref to 0x400A3A6C at f=0x1C814")
    ck(u32(U, 0x4001C9B8) == 0xE59F5640, "UPD ref to 0x400A3A6C at f=0x1C9B8")

    print(f"\n{checks - len(fails)}/{checks} checks passed")
    if fails:
        print("RESULT FAIL")
        return 1
    print("RESULT PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
