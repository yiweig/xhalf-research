#!/usr/bin/env python3
"""T-040 evidence checker (read-only, deterministic).

Verifies the instruction words, branch arithmetic, literal-pool targets and a
few scoped negative counts used in research/disassembly/T-040-usb-ram-execution.md.

Encoding facts used (ARM A32, LE):
  B/BL  : cond=1110 bits27-24=1010 (B) / 1011 (BL); target = pc+8+sext(imm24<<2)
  LDR Rt,[pc,#imm12] : (word & 0x0F7F0000) == 0x051F0000; pool = align4(pc)+8+imm12
  BLX Rm : (word & 0x0FFFFFF0) == 0x012FFF30
Exit 0 iff every check passes.
"""
import hashlib
import struct
import sys

APP = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
BASE = 0x40000000
ORIG = 0x8FE3D20
IMG_LEN = 0xE38400

data = open(APP, "rb").read()
fails = []
checks = 0


def w(va):
    return struct.unpack_from("<I", data, va - BASE)[0]


def check(cond, msg):
    global checks
    checks += 1
    if not cond:
        fails.append(msg)
        print(f"FAIL {msg}")
    return cond


def bl_target(va):
    word = w(va)
    assert (word & 0x0F000000) in (0x0A000000, 0x0B000000), hex(word)
    imm = word & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return (va + 8 + (imm << 2)) & 0xFFFFFFFF


def ldr_pool(va):
    word = w(va)
    assert (word & 0x0F7F0000) == 0x051F0000, hex(word)
    return (va + 8 + (word & 0xFFF)) & 0xFFFFFFFF


def main():
    h = hashlib.sha256(data).hexdigest()
    check(len(data) == IMG_LEN, f"size {len(data)}")
    check(h == SHA, f"sha256 {h}")

    # --- L1: HAL bulk RX writes USB endpoint bytes into the caller buffer.
    check(w(0x400568A0) == 0xE5D31208, "0x400568A0 ldrb r1,[r3,#0x208]")
    check(w(0x400568A4) == 0xE7C61002, "0x400568A4 strb r1,[r6,r2]")
    check(bl_target(0x400568EC) == 0x4002A7BC, "0x400568EC BL 0x4002A7BC (VA->DMA)")
    check(w(0x400568F8) == 0xE5840394, "0x400568F8 str r0,[r4,#0x394] DMA addr")
    check(w(0x400568FC) == 0xE5841398, "0x400568FC str r1,[r4,#0x398] DMA len-1")
    check(w(0x40056904) == 0xE5C41390, "0x40056904 strb r1,[r4,#0x390] start")
    check(bl_target(0x400569B4) == 0x400029C0, "0x400569B4 BL 0x400029C0 (cache range)")
    # data register base 0x10005000, pool at 0x40056AB0
    check(w(0x40056AB0) == 0x10005000, "0x40056AB0 = 0x10005000 (USB reg base)")

    # --- L2: endpoint wrapper picks a static RX routine (2/3), no data target.
    check(w(0x401E0FC4) == 0xE59F3020, "0x401E0FC4 ldr r3,[pc,#0x20]")
    check(ldr_pool(0x401E0FC4) == 0x401E0FEC, "pool 0x401E0FEC")
    check(w(0x401E0FEC) == 0x40056798, "0x401E0FEC = halusbBulkDataRx")
    check(w(0x401E0FE8) == 0x40056AC0, "0x401E0FE8 = second RX routine")
    check(w(0x401E0FC8) == 0xE12FFF33, "0x401E0FC8 blx r3")

    # --- L3: vendor frame RX then VFS write on the SAME buffer.
    check(w(0x401EC630) == 0xE59F3048, "0x401EC630 ldr r3,[pc,#0x48]")
    check(ldr_pool(0x401EC630) == 0x401EC680, "pool 0x401EC680")
    check(w(0x401EC680) == 0x40056798, "0x401EC680 = halusbBulkDataRx")
    check(w(0x401EC638) == 0xE12FFF33, "0x401EC638 blx r3 (RX into r5)")
    check(bl_target(0x401EC648) == 0x401EC1C4, "0x401EC648 BL frame checker")
    check(w(0x401EC660) == 0xE59F301C, "0x401EC660 ldr r3,[pc,#0x1c]")
    check(ldr_pool(0x401EC660) == 0x401EC684, "pool 0x401EC684")
    check(w(0x401EC684) == 0x40010330, "0x401EC684 = VFS write wrapper")
    check(w(0x401EC664) == 0xE12FFF33, "0x401EC664 blx r3 (write fd,buf,len)")

    # --- L3b: open/write/close chain behind FUN_401317e4.
    check(bl_target(0x40131808) == 0x4013F4AC, "0x40131808 BL open-wrapper")
    check(bl_target(0x40131850) == 0x401408E8, "0x40131850 BL write-wrapper")
    check(bl_target(0x4013185C) == 0x4013F604, "0x4013185C BL close-wrapper")
    check(w(0x4013F4F4) == 0xEAFB4328 and bl_target(0x4013F4F4) == 0x4001019C,
          "0x4013F4F4 tail-branch open VFS 0x40010194")
    check(w(0x40140934) == 0xEAFB3E7D and bl_target(0x40140934) == 0x40010330,
          "0x40140934 tail-branch write VFS 0x40010330")
    check(bl_target(0x4013F63C) == 0x40010294, "0x4013F63C BL close VFS 0x40010294")

    # --- L3c: apitest download handler passes packet payload to file writer.
    check(w(0x401C0C80) == 0xE59F3198, "0x401C0C80 ldr r3,[pc,#0x198]")
    check(ldr_pool(0x401C0C80) == 0x401C0E20, "pool 0x401C0E20")
    check(w(0x401C0E20) == 0x401317E4, "0x401C0E20 = file writer FUN_401317e4")
    check(w(0x401C0C84) == 0xE12FFF33, "0x401C0C84 blx r3")

    # --- L3d: host-supplied path open (subcommand 0x78) then streamed upload (0x84).
    check(w(0x401EC5C4) == 0xEBFFFEFE and bl_target(0x401EC5C4) == 0x401EC1C4,
          "0x401EC5C4 BL path checker")
    check(w(0x401EC5D4) == 0xE3A01004, "0x401EC5D4 mov r1,#4 (open flags)")
    check(ldr_pool(0x401EC5D8) == 0x401EC5F0, "0x401EC5D8 pool 0x401EC5F0")
    check(w(0x401EC5F0) == 0x4001019C, "0x401EC5F0 = VFS open 0x4001019c")
    check(w(0x401EC5DC) == 0xE12FFF33, "0x401EC5DC blx r3 (open)")
    check(ldr_pool(0x401EB0A0) == 0x401EB1DC, "0x401EB0A0 pool 0x401EB1DC")
    check(w(0x401EB1DC) == 0x401EC5F4, "0x401EB1DC = RX+write FUN_401ec5f4")
    check(w(0x401EB0C4) == 0xE12FFF38, "0x401EB0C4 blx r8 (streamed upload)")

    # --- L4: vendor 0x76 disk-image download (A:/B:) reaches a raw-write call.
    check(w(0x401EC418) == 0x40B1820B, "magic A string pointer")
    check(w(0x401EC420) == 0x40B18220, "magic B string pointer")
    check(data[0x40B1820B - BASE:0x40B1820B - BASE + 21] == b"060916:build<sign>a?\x00",
          "magic A bytes")
    check(data[0x40B18220 - BASE:0x40B18220 - BASE + 21] == b"060916:build<sign>b?\x00",
          "magic B bytes")
    check(w(0x401EC210) == 0xE59F4204, "0x401EC210 ldr r4,[pc,#0x204] strcmp")
    check(w(0x401EC214) == 0xE12FFF34, "0x401EC214 blx r4 (compare magic A)")
    check(w(0x401EC234) == 0xE12FFF34, "0x401EC234 blx r4 (compare magic B)")
    check(w(0x401EC21C) == 0x03A03041, "0x401EC21C moveq r3,#0x41 ('A')")
    check(w(0x401EC240) == 0xE3A03042, "0x401EC240 mov r3,#0x42 ('B')")
    check(w(0x401EC258) == 0xE3A0303A and w(0x401EC260) == 0xE3A0305C,
          "0x401EC258/260 build ':' '\\\\' drive path")
    check(ldr_pool(0x401EC274) == 0x401EC428, "0x401EC274 pool 0x401EC428")
    check(w(0x401EC428) == 0x40011478, "0x401EC428 = drive/device lookup 0x40011478")
    check(w(0x401EC27C) == 0xE12FFF33, "0x401EC27C blx r3 (device lookup)")
    check(ldr_pool(0x401EC338) == 0x401EC43C, "0x401EC338 pool 0x401EC43C")
    check(w(0x401EC43C) == 0x40035DDC, "0x401EC43C = raw image write 0x40035ddc")
    check(w(0x401EC33C) == 0xE12FFF3C, "0x401EC33C blx ip (handle, offset, sectors, buf)")

    # --- Front door: unrecovered dispatcher -> vendor request 0x76 handler.
    check(w(0x401E18D4) == 0xE59FC7AC, "0x401E18D4 ldr ip,[pc,#0x7ac]")
    check(ldr_pool(0x401E18D4) == 0x401E2088, "pool 0x401E2088")
    check(w(0x401E2088) == 0x401EADF0, "0x401E2088 = FUN_401eadf0 (0x76 handler)")
    check(w(0x401E18D8) == 0xE12FFF3C, "0x401E18D8 blx ip")
    check(w(0x401E1280) == 0xE92D4FF0, "0x401E1280 push {r4-r11,lr} (dispatcher entry)")
    check(w(0x401E1FFC) == 0xE8BD8FF0, "0x401E1FFC pop {r4-r11,pc} (dispatcher end)")
    # Registration of the dispatcher into the usb_target handler table.
    check(ldr_pool(0x401E2108) == 0x401E2138, "0x401E2108 pool 0x401E2138")
    check(w(0x401E2138) == 0x401E1280, "0x401E2138 = dispatcher 0x401e1280")
    check(w(0x401E2140) == 0x401BA258, "0x401E2140 = registration fn 0x401ba258")
    check(w(0x401E212C) == 0xE12FFF3C, "0x401E212C blx ip (register handler)")

    # --- PTP engine registration and handler shape.
    check(w(0x405B9330) == 0xE59F20A4, "0x405B9330 ldr r2,[pc,#0xa4]")
    check(ldr_pool(0x405B9330) == 0x405B93DC, "pool 0x405B93DC")
    check(w(0x405B93DC) == 0x405802A0, "0x405B93DC = PTP recv engine 0x405802a0")
    check(w(0x4057F880) == 0xE59F01F8, "0x4057F880 ldr r0,[pc,#0x1f8]")
    check(ldr_pool(0x4057F880) == 0x4057FA80, "pool 0x4057FA80")
    check(w(0x4057FA80) == 0x40BDA89D, "0x4057FA80 = IS_LAUNCH_AP_FW_UPDATE format string")

    # --- Scoped negative counts.
    # 5 LDR-literal refs to the usb_dev_app.c string (Ghidra also reported 5).
    n = 0
    for off in range(0, IMG_LEN - 3, 4):
        word = struct.unpack_from("<I", data, off)[0]
        if (word & 0x0F7F0000) != 0x051F0000:
            continue
        va = BASE + off
        t = (va + 8 + (word & 0xFFF)) & 0xFFFFFFFF
        if BASE <= t < BASE + IMG_LEN and struct.unpack_from("<I", data, t - BASE)[0] == 0x40B13803:
            n += 1
    check(n == 5, f"usb_dev_app.c string refs == 5 (got {n})")

    # No direct BL to halusbBulkDataRx anywhere in the PTP VA window.
    m = 0
    for off in range(0x40500000 - BASE, 0x40630000 - BASE, 4):
        word = struct.unpack_from("<I", data, off)[0]
        if (word & 0x0F000000) != 0x0B000000:
            continue
        imm = word & 0xFFFFFF
        if imm & 0x800000:
            imm -= 0x1000000
        va = BASE + off
        if ((va + 8 + (imm << 2)) & 0xFFFFFFFF) == 0x40056798:
            m += 1
    check(m == 0, f"no BL to halusbBulkDataRx in [0x40500000,0x40630000) (got {m})")

    # No direct BL to the card-update body from the PTP *service* functions.
    # (A whole-window count is 2, but both are inside the card-update
    #  orchestrator FUN_405efddc at 0x405f03e4/0x405f0434, not USB code.)
    def count_bl(target, lo, hi):
        n = 0
        for off in range(lo - BASE, hi - BASE, 4):
            word = struct.unpack_from("<I", data, off)[0]
            if (word & 0x0F000000) != 0x0B000000:
                continue
            imm = word & 0xFFFFFF
            if imm & 0x800000:
                imm -= 0x1000000
            va = BASE + off
            if ((va + 8 + (imm << 2)) & 0xFFFFFFFF) == target:
                n += 1
        return n

    n_ptp = count_bl(0x405EF18C, 0x4057EEA0, 0x40582BDB) + \
            count_bl(0x405EF18C, 0x4061898C, 0x40619194)
    check(n_ptp == 0, f"no BL to card-update body from PTP service ranges (got {n_ptp})")
    check(count_bl(0x405EF18C, 0x40500000, 0x40630000) == 2,
          "exactly 2 whole-window BLs to card-update body")
    check(0x405EFDDC <= 0x405F03E4 < 0x405F19DF and 0x405EFDDC <= 0x405F0434 < 0x405F19DF,
          "both card-update BLs lie inside orchestrator FUN_405efddc")

    # --- Report ranges (end-exclusive) and derived original offsets.
    ranges = {
        "halusbBulkDataRx": (0x40056798, 0x40056AA8),
        "usb_app_if_EP": (0x401E0F98, 0x401E0FE8),
        "vndr_frm_RX_write": (0x401EC5F4, 0x401EC674),
        "vendor_req_0x76": (0x401EADF0, 0x401EB19C),
        "vendor_dispatch": (0x401E1280, 0x401E2000),
        "apitest_download": (0x401C0A88, 0x401C0DF8),
        "file_writer": (0x401317E4, 0x40131890),
        "ptp_recv_engine": (0x405802A0, 0x40582BDB),
        "ptp_getprop_handler": (0x4057EEA0, 0x4057FA20),
        "ptp_tunnel": (0x40619024, 0x40619194),
    }
    for name, (lo, hi) in ranges.items():
        check(BASE <= lo < hi <= BASE + IMG_LEN, f"{name} range sane")
        print(f"RANGE {name}: VA [0x{lo:08X},0x{hi:08X}) f [0x{lo-BASE:07X},0x{hi-BASE:07X}) "
              f"orig [0x{ORIG+lo-BASE:08X},0x{ORIG+hi-BASE:08X})")

    # --- Architecture negative controls on the reset vector window.
    try:
        from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, \
            CS_MODE_LITTLE_ENDIAN, CS_MODE_BIG_ENDIAN
    except Exception as exc:  # pragma: no cover
        check(False, f"capstone unavailable: {exc}")
        Cs = None
    if Cs is not None:
        win = data[0:0x20]

        def branches(mode):
            out = []
            for i in mode.disasm(win, 0x40000000):
                if i.mnemonic == "b":
                    out.append((i.address, i.op_str))
            return out

        le = branches(Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN))
        th = branches(Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN))
        be = branches(Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_BIG_ENDIAN))
        check(len(le) == 7, f"A32-LE reset window: 7 B words (got {len(le)})")
        check(all(a in (0x40000000, 0x40000004, 0x40000008, 0x4000000C,
                        0x40000010, 0x40000014, 0x40000018) for a, _ in le),
              "A32-LE B words occupy the 7 vector slots")
        check(len(th) == 1 and th[0][0] == 0x4000001E,
              f"Thumb-LE: no vector table, only stray B at 0x1e (got {th})")
        check(len(be) == 0, f"A32-BE: no unconditional B words (got {be})")

    print(f"\n{checks - len(fails)}/{checks} checks passed")
    if fails:
        print("RESULT FAIL")
        return 1
    print("RESULT PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
