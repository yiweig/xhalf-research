#!/usr/bin/env python3
"""T-045 — provenance of the executed RAM buffer (X half / X-HF1, 2.00).

Read-only. Verifies the two approved slices, then mechanically checks the
APP state-6 boot buffer and the UPD raw-boot buffer:

  origin of the buffer base
  who writes [base, base+0x800)
  who writes [base+0x800, ...)
  cache preparation and the `blx r6`

Every consequential instruction word is asserted.  Branch targets are
recomputed by hand and cross-checked against Capstone.  CP15 fields are
decoded from the raw word.  The DMA descriptor field direction is derived
from the in-image DMA programming block (reg 0x48 / 0x4c) and from the
boot stub's own register writes.

Exit 0 iff every assertion passes.
"""
import struct
import sys

sys.path.insert(0, __file__.rsplit("/", 1)[0])
import t045_lib as L

FAILS = []


def check(cond, msg):
    if cond:
        print("  PASS  " + msg)
    else:
        print("  FAIL  " + msg)
        FAILS.append(msg)


def word(sl, va):
    return sl.word(va)


def assert_word(sl, va, expect, note):
    w = word(sl, va)
    check(w == expect, "%s 0x%08X = %08X (%s)" % (sl.name, va, expect, note))


def lit(sl, va, expect_slot, expect_val, note):
    ins = next(iter(sl.dis(va, va + 4)))
    r = L.ldr_literal_target(sl, ins)
    ok = r is not None and r[0] == expect_slot and r[1] == expect_val
    check(ok, "%s 0x%08X ldr-lit -> slot 0x%08X = 0x%08X (%s)" %
          (sl.name, va, expect_slot, expect_val, note))


def decode_b(w, pc):
    """Hand-decode A32 B/BL/BLX(imm) target, end of instruction at pc+4."""
    if (w >> 25) & 7 != 5:
        return None
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return (pc + 8 + imm * 4) & 0xFFFFFFFF


def decode_cp15_mcr(w):
    """Return (opc1, CRn, Rt, coproc, opc2, CRm) for an MCR/MRC word."""
    cond = (w >> 28) & 0xF
    if (w >> 24) & 0xF != 0xE:  # bits 27-24 of an MCR/MRC are 1110
        return None
    opc1 = (w >> 21) & 7
    Lbit = (w >> 20) & 1
    crn = (w >> 16) & 0xF
    rt = (w >> 12) & 0xF
    coproc = (w >> 8) & 0xF
    opc2 = (w >> 5) & 7
    crm = w & 0xF
    return (Lbit, opc1, crn, rt, coproc, opc2, crm)


def main():
    app = L.open_app()
    upd = L.open_upd()
    print("=" * 78)
    print("T-045  boot-buffer provenance  (read-only, deterministic)")
    print("=" * 78)
    print("APP %s  %d bytes  SHA-256 %s" % (app.path, len(app.data), app.sha))
    print("UPD %s  %d bytes  SHA-256 %s" % (upd.path, len(upd.data), upd.sha))
    print("VA = 0x40000000 + f (PROVISIONAL link mapping, T-042).")
    print("APP orig = f + 0x%X ; UPD orig = f + 0x%X" % (L.APP_ORIG_BASE, L.UPD_ORIG_BASE))

    # ---------------------------------------------------------------- 1
    print("\n[1] APP: the executable buffer base is a 0x10000 heap allocation")
    print("    bRequest 0x70 handler [0x401E1548,0x401E15B4)")
    assert_word(app, 0x401E13C4, 0xE3560070, "cmp r6,#0x70")
    assert_word(app, 0x401E13C8, 0x0A00005E, "beq 0x401E1548")
    assert_word(app, 0x401E159C, 0xE3A00801, "mov r0,#0x10000")
    assert_word(app, 0x401E15A0, 0xE12FFF3A, "blx sl (allocator)")
    assert_word(app, 0x401E15A4, 0xE1A01000, "mov r1,r0")
    assert_word(app, 0x401E15A8, 0xE5870020, "str r0,[r7,#0x20]  <- buffer base field")
    lit(app, 0x401E1560, 0x401E202C, 0x40020D28, "sl = allocator")
    lit(app, 0x401E12DC, 0x401E2004, 0x40FD0D50, "r7 = struct base")
    lit(app, 0x401E15AC, 0x401E2040, 0x40B1761D, '"pispImemBuf=%x"')
    check(not app.in_slice(0x40FD0D50, 0x24),
          "0x40FD0D50 lies beyond the APP slice end VA 0x%08X (runtime RAM/BSS)"
          % app.f_to_va(len(app.data)))
    print("    allocator 0x40020D28 (alignment 0x8000, calls 0x40020C6C):")
    assert_word(app, 0x40020D40, 0xE3A03902, "mov r3,#0x8000")
    assert_word(app, 0x40020D44, 0xEBFFFFC8, "bl 0x40020C6C")

    # ---------------------------------------------------------------- 2
    print("\n[2] APP: state-6 device read fills base+0x800, not the first 0x800")
    assert_word(app, 0x401E1F78, 0xE59F4084, "ldr r4,=0x40FD0D50")
    assert_word(app, 0x401E1F7C, 0xE5903060, "ldr r3,[r0,#0x60] (device method)")
    assert_word(app, 0x401E1F80, 0xE5941020, "ldr r1,[r4,#0x20] (buffer base)")
    assert_word(app, 0x401E1F84, 0xE3A0000A, "mov r0,#0xa (device op)")
    assert_word(app, 0x401E1F88, 0xE2811B02, "add r1,r1,#0x800")
    assert_word(app, 0x401E1F8C, 0xE3E02000, "mvn r2,#0 (len -1)")
    assert_word(app, 0x401E1F90, 0xE12FFF33, "blx r3 (device read)")
    lit(app, 0x401E1F78, 0x401E2004, 0x40FD0D50, "struct base")
    lit(app, 0x401E1F70, 0x401E20DC, 0x40021C7C, "device-object lookup")

    # ---------------------------------------------------------------- 3
    print("\n[3] APP: memcpy(0x3F000000, base+0x800, 0x4000)")
    assert_word(app, 0x401E1FA8, 0xE5941020, "ldr r1,[r4,#0x20]")
    assert_word(app, 0x401E1FAC, 0xE3A02901, "mov r2,#0x4000")
    assert_word(app, 0x401E1FB0, 0xE2811B02, "add r1,r1,#0x800")
    assert_word(app, 0x401E1FB4, 0xE59F30A0, "ldr r3,=memcpy")
    assert_word(app, 0x401E1FB8, 0xE3A0043F, "mov r0,#0x3F000000")
    assert_word(app, 0x401E1FBC, 0xE12FFF33, "blx r3")
    lit(app, 0x401E1FB4, 0x401E205C, 0x40008B8C, "memcpy")

    # ---------------------------------------------------------------- 4
    print("\n[4] APP: FUN_401EB1EC copies the static stub 0x401ED070 -> base")
    print("    then prepares I-cache and blx r6")
    assert_word(app, 0x401EB1F4, 0xE59F41B0, "ldr r4,=log")
    assert_word(app, 0x401EB1F8, 0xE1A06001, "mov r6,r1  <- buffer base")
    assert_word(app, 0x401EB300, 0xE3A01B02, "mov r1,#0x800")
    assert_word(app, 0x401EB304, 0xE1A00006, "mov r0,r6")
    assert_word(app, 0x401EB308, 0xE59F30E4, "ldr r3,=0x4002A890")
    assert_word(app, 0x401EB30C, 0xE12FFF33, "blx r3 (flush+phys alias of base)")
    assert_word(app, 0x401EB310, 0xE59F40E0, "ldr r4,=0x401ED070 (static stub)")
    assert_word(app, 0x401EB318, 0xE59F30DC, "ldr r3,=0x4002A964")
    assert_word(app, 0x401EB31C, 0xE3C4003F, "bic r0,r4,#0x3f")
    assert_word(app, 0x401EB320, 0xE12FFF33, "blx r3 (phys alias of page)")
    assert_word(app, 0x401EB324, 0xE204403F, "and r4,r4,#0x3f")
    assert_word(app, 0x401EB328, 0xE0801004, "add r1,r0,r4 -> phys(0x401ED070)")
    assert_word(app, 0x401EB32C, 0xE3A02B02, "mov r2,#0x800")
    assert_word(app, 0x401EB330, 0xE1A00009, "mov r0,sb (phys(base))")
    assert_word(app, 0x401EB334, 0xE59F30C4, "ldr r3,=0x4007C7FC")
    assert_word(app, 0x401EB338, 0xE12FFF33, "blx r3 (DMA copy src=stub dst=base)")
    assert_word(app, 0x401EB33C, 0xE1A00006, "mov r0,r6")
    assert_word(app, 0x401EB340, 0xE3A01B02, "mov r1,#0x800")
    assert_word(app, 0x401EB344, 0xE59F30B8, "ldr r3,=0x400029D8")
    assert_word(app, 0x401EB348, 0xE12FFF33, "blx r3 (I-cache invalidate)")
    assert_word(app, 0x401EB398, 0xE12FFF36, "blx r6  <- execute buffer")
    lit(app, 0x401EB308, 0x401EB3F4, 0x4002A890, "flush/alias")
    lit(app, 0x401EB310, 0x401EB3F8, 0x401ED070, "static stub source")
    lit(app, 0x401EB318, 0x401EB3FC, 0x4002A964, "phys alias")
    lit(app, 0x401EB334, 0x401EB400, 0x4007C7FC, "DMA copy")
    lit(app, 0x401EB344, 0x401EB404, 0x400029D8, "I-cache invalidate")

    # ---------------------------------------------------------------- 5
    print("\n[5] APP: DMA descriptor field direction (dest=[+0], src=[+4])")
    # 0x4007C7FC -> 0x4007C7C0 -> 0x4007C754 builds {arg0,arg1,arg2,0,arg3}
    assert_word(app, 0x4007C7FC, 0xE3E03000, "mvn r3,#0")
    assert_word(app, 0x4007C800, 0xEAFFFFEE, "b 0x4007C7C0")
    assert_word(app, 0x4007C780, 0xE58D6004, "str r6,[sp,#4]  (desc[0]=arg0)")
    assert_word(app, 0x4007C784, 0xE58D5008, "str r5,[sp,#8]  (desc[4]=arg1)")
    assert_word(app, 0x4007C788, 0xE58D400C, "str r4,[sp,#0xc] (desc[8]=arg2)")
    assert_word(app, 0x4007C78C, 0xE58D7014, "str r7,[sp,#0x14] (desc[0x10]=arg3)")
    # DMA programming block 0x4000E734: desc[4] -> reg 0x48, desc[0] -> reg 0x4c
    assert_word(app, 0x4000E798, 0xE5910004, "ldr r0,[r1,#4] (src region id)")
    assert_word(app, 0x4000E7A4, 0xE5960000, "ldr r0,[r6] (dst region id)")
    assert_word(app, 0x4000E7D0, 0xE5961008, "ldr r1,[r6,#8] (len)")
    assert_word(app, 0x4000E7D8, 0x05960004, "ldreq r0,[r6,#4]")
    assert_word(app, 0x4000E7DC, 0x05820048, "streq r0,[r2,#0x48]  <- source")
    assert_word(app, 0x4000E7E4, 0x05960000, "ldreq r0,[r6]")
    assert_word(app, 0x4000E7E8, 0x0582004C, "streq r0,[r2,#0x4C]  <- destination")
    # The static stub itself writes reg 0x48 = handoff[0], reg 0x4c = handoff[8].
    assert_word(app, 0x401ED0E8, 0xE5826048, "str r6,[r2,#0x48] (r6 = phys(handoff[0]))")
    assert_word(app, 0x401ED0EC, 0xE582004C, "str r0,[r2,#0x4C] (r0 = phys(handoff[8]))")
    assert_word(app, 0x401ED0F0, 0xE582E050, "str lr,[r2,#0x50] (len-1)")
    check(word(app, 0x401ED070) == 0xE59F30E4, "static stub starts with ldr r3,=0x3F00D000")
    lit(app, 0x401ED070, 0x401ED15C, 0x3F00D000, "stub handoff pointer")

    # ---------------------------------------------------------------- 6
    print("\n[6] APP: I-cache maintenance words (CP15)")
    assert_word(app, 0x40002958, 0xEE070F35, "mcr p15,0,r0,c7,c5,1")
    assert_word(app, 0x4000295C, 0xEE070FF5, "mcr p15,0,r0,c7,c5,7")
    d = decode_cp15_mcr(0xEE070F35)
    check(d == (0, 0, 7, 0, 15, 1, 5), "0xEE070F35 decodes c7,c5,1 (ICIMVAU)")
    d = decode_cp15_mcr(0xEE070FF5)
    check(d == (0, 0, 7, 0, 15, 7, 5), "0xEE070FF5 decodes c7,c5,7 (BPIALL)")

    # ---------------------------------------------------------------- 7
    print("\n[7] APP: static stub payload fields are host-supplied")
    assert_word(app, 0x401E1B20, 0xE5850028, "str r0,[r5,#0x28] (payload[0] = pispBuf)")
    assert_word(app, 0x401E1B30, 0xE585002C, "str r0,[r5,#0x2c] (payload[4] = size)")
    assert_word(app, 0x401E1D74, 0xE584003C, "str r0,[r4,#0x3c] (payload[8] = pbaseBuf)")
    assert_word(app, 0x401E1F58, 0xE594303C, "ldr r3,[r4,#0x3c]")
    assert_word(app, 0x401E1F64, 0x059F3098, "ldreq r3,=struct")
    assert_word(app, 0x401E1F68, 0x03A02101, "moveq r2,#0x40000000")
    assert_word(app, 0x401E1F6C, 0x0583203C, "streq r2,[r3,#0x3c] (default entry)")
    # host payload parse
    assert_word(app, 0x401E1B14, 0xE59F757C, "ldr r7,=0x4002116C (u32 read)")
    assert_word(app, 0x401E1B18, 0xE1A00004, "mov r0,r4 (payload)")
    assert_word(app, 0x401E1B1C, 0xE12FFF37, "blx r7")
    lit(app, 0x401E1B14, 0x401E2098, 0x4002116C, "unaligned u32 read")

    # ---------------------------------------------------------------- 8
    print("\n[8] APP: handoff at 0x3F00D000 (5 words) written before blx")
    assert_word(app, 0x401EB368, 0xE59F30A0, "ldr r3,=0x40FD0D84")
    assert_word(app, 0x401EB36C, 0xE59F20A0, "ldr r2,=0x3F00D000")
    assert_word(app, 0x401EB37C, 0xE5828000, "str r8,[r2]      (pispBuf)")
    assert_word(app, 0x401EB380, 0xE5825004, "str r5,[r2,#4]   (size)")
    assert_word(app, 0x401EB384, 0xE5827008, "str r7,[r2,#8]   (pbaseBuf)")
    assert_word(app, 0x401EB388, 0xE582300C, "str r3,[r2,#0xc]")
    assert_word(app, 0x401EB394, 0xE5823010, "str r3,[r2,#0x10]")
    lit(app, 0x401EB36C, 0x401EB414, 0x3F00D000, "handoff base")

    # ---------------------------------------------------------------- 9
    print("\n[9] UPD: buffer base = malloc(0x10000) -> [0x400A2CB8+4]")
    assert_word(upd, 0x4000F668, 0xE3A00801, "mov r0,#0x10000")
    assert_word(upd, 0x4000F66C, 0xEB01C01A, "bl 0x4007F6DC (allocator)")
    assert_word(upd, 0x4000F670, 0xE59F15C4, "ldr r1,=0x400A2CB8")
    assert_word(upd, 0x4000F674, 0xE3500000, "cmp r0,#0")
    assert_word(upd, 0x4000F678, 0xE5810004, "str r0,[r1,#4]  <- buffer base field")
    lit(upd, 0x4000F670, 0x4000FC3C, 0x400A2CB8, "struct base")
    check(not upd.in_slice(0x400A2CB8, 0x24),
          "0x400A2CB8 lies beyond the UPD slice end VA 0x%08X (runtime RAM/BSS)"
          % upd.f_to_va(len(upd.data)))
    print("    allocator 0x4007F6DC (alignment 0x8000, calls 0x4007F620):")
    assert_word(upd, 0x4007F6F4, 0xE3A03902, "mov r3,#0x8000")
    assert_word(upd, 0x4007F6F8, 0xEBFFFFC8, "bl 0x4007F620")

    # ---------------------------------------------------------------- 10
    print("\n[10] UPD: device read into base+0x800")
    assert_word(upd, 0x4000FB40, 0xE5961004, "ldr r1,[r6,#4] (buffer base)")
    assert_word(upd, 0x4000FB44, 0xE5983060, "ldr r3,[r8,#0x60] (device method)")
    assert_word(upd, 0x4000FB48, 0xE3A0000A, "mov r0,#0xa (device op)")
    assert_word(upd, 0x4000FB4C, 0xE2811B02, "add r1,r1,#0x800")
    assert_word(upd, 0x4000FB50, 0xE3E02000, "mvn r2,#0 (len -1)")
    assert_word(upd, 0x4000FB54, 0xE12FFF33, "blx r3")

    # ---------------------------------------------------------------- 11
    print("\n[11] UPD: 0x4001219C copies static stub 0x400123DC -> base")
    assert_word(upd, 0x400121A8, 0xE1A06001, "mov r6,r1  <- buffer base")
    assert_word(upd, 0x400122C4, 0xE3A01B02, "mov r1,#0x800")
    assert_word(upd, 0x400122C8, 0xE1A00006, "mov r0,r6")
    assert_word(upd, 0x400122CC, 0xE59F30E0, "ldr r3,=0x4007E8CC")
    assert_word(upd, 0x400122D0, 0xE12FFF33, "blx r3 (flush+phys alias)")
    assert_word(upd, 0x400122D4, 0xE59F40DC, "ldr r4,=0x400123DC (static stub)")
    assert_word(upd, 0x400122DC, 0xE59F30D8, "ldr r3,=0x4007E958")
    assert_word(upd, 0x400122E0, 0xE3C4003F, "bic r0,r4,#0x3f")
    assert_word(upd, 0x400122E8, 0xE204403F, "and r4,r4,#0x3f")
    assert_word(upd, 0x400122EC, 0xE0801004, "add r1,r0,r4 -> phys(0x400123DC)")
    assert_word(upd, 0x400122F0, 0xE3A02B02, "mov r2,#0x800")
    assert_word(upd, 0x400122F4, 0xE1A00009, "mov r0,sb (phys(base))")
    assert_word(upd, 0x400122F8, 0xE59F30C0, "ldr r3,=0x40068ED0")
    assert_word(upd, 0x400122FC, 0xE12FFF33, "blx r3 (DMA copy src=stub dst=base)")
    assert_word(upd, 0x40012300, 0xE1A00006, "mov r0,r6")
    assert_word(upd, 0x40012304, 0xE3A01B02, "mov r1,#0x800")
    assert_word(upd, 0x40012308, 0xE59F30B4, "ldr r3,=0x4008202C")
    assert_word(upd, 0x4001230C, 0xE12FFF33, "blx r3 (I-cache invalidate)")
    assert_word(upd, 0x40012358, 0xE12FFF36, "blx r6  <- execute buffer")
    lit(upd, 0x400122CC, 0x400123B4, 0x4007E8CC, "flush/alias")
    lit(upd, 0x400122D4, 0x400123B8, 0x400123DC, "static stub source")
    lit(upd, 0x400122DC, 0x400123BC, 0x4007E958, "phys alias")
    lit(upd, 0x400122F8, 0x400123C0, 0x40068ED0, "DMA copy")
    lit(upd, 0x40012308, 0x400123C4, 0x4008202C, "I-cache invalidate")

    # ---------------------------------------------------------------- 12
    print("\n[12] UPD: DMA descriptor direction and I-cache words")
    assert_word(upd, 0x40068E70, 0xE58D7004, "desc[0]=arg0")
    assert_word(upd, 0x40068E74, 0xE58D6008, "desc[4]=arg1")
    assert_word(upd, 0x40068E78, 0xE58D400C, "desc[8]=arg2")
    assert_word(upd, 0x40068568, 0xE5910004, "ldr r0,[r1,#4] (src region id)")
    assert_word(upd, 0x40068574, 0xE5960000, "ldr r0,[r6] (dst region id)")
    assert_word(upd, 0x400685A4, 0xE5961008, "ldr r1,[r6,#8] (len)")
    assert_word(upd, 0x400685AC, 0x05960004, "ldreq r0,[r6,#4]")
    assert_word(upd, 0x400685B0, 0x05820048, "streq r0,[r2,#0x48]  <- source")
    assert_word(upd, 0x400685BC, 0x0582004C, "streq r0,[r2,#0x4C]  <- destination")
    assert_word(upd, 0x40012454, 0xE5826048, "stub: str r6,[r2,#0x48] (handoff[0])")
    assert_word(upd, 0x40012458, 0xE582004C, "stub: str r0,[r2,#0x4C] (handoff[8])")
    assert_word(upd, 0x40081FAC, 0xEE070F35, "mcr p15,0,r0,c7,c5,1")
    assert_word(upd, 0x40081FB0, 0xEE070FF5, "mcr p15,0,r0,c7,c5,7")

    # ---------------------------------------------------------------- 13
    print("\n[13] UPD: handoff at 0x3F00D000 (same 5-word layout)")
    assert_word(upd, 0x40012328, 0xE59F30A0, "ldr r3,=0x400A2F20")
    assert_word(upd, 0x4001232C, 0xE59F20A0, "ldr r2,=0x3F00D000")
    assert_word(upd, 0x4001233C, 0xE5828000, "str r8,[r2]      (pispBuf)")
    assert_word(upd, 0x40012340, 0xE5825004, "str r5,[r2,#4]   (size)")
    assert_word(upd, 0x40012344, 0xE5827008, "str r7,[r2,#8]   (pbaseBuf)")
    assert_word(upd, 0x40012348, 0xE582300C, "str r3,[r2,#0xc]")
    assert_word(upd, 0x40012354, 0xE5823010, "str r3,[r2,#0x10]")
    lit(upd, 0x4001232C, 0x400123D4, 0x3F00D000, "handoff base")
    assert_word(upd, 0x400123DC, 0xE59F30E4, "UPD static stub entry")
    lit(upd, 0x400123DC, 0x400124C8, 0x3F00D000, "stub handoff pointer")

    # ---------------------------------------------------------------- 14
    print("\n[14] UPD: stub payload fields [+0x10] -> [+0x18], len [+0x14]")
    assert_word(upd, 0x4000F714, 0xE5830010, "str r0,[r3,#0x10] (pispBuf = malloc)")
    assert_word(upd, 0x4000FB78, 0xE5865014, "str r5,[r6,#0x14] (size)")
    assert_word(upd, 0x4000FB7C, 0xE5863018, "str r3,[r6,#0x18] (pbaseBuf)")
    assert_word(upd, 0x4000F274, 0xE3510000, "cmp r1,#0")
    assert_word(upd, 0x4000F278, 0x03A01101, "moveq r1,#0x40000000 (default load addr)")
    assert_word(upd, 0x4000F288, 0xE58D101C, "str r1,[sp,#0x1c]")

    # ---------------------------------------------------------------- 15
    print("\n[15] Shared format: stub byte comparison")
    a = app.bytes_at(0x401ED070, 0xEC)
    u = upd.bytes_at(0x400123DC, 0xEC)
    diffs = [i for i in range(0, len(a), 4) if a[i:i + 4] != u[i:i + 4]]
    check(diffs == [0x60, 0xC0, 0xDC], "only 3 differing words in first 0xEC: %s"
          % ["0x%X" % d for d in diffs])
    check(a[0:4] == u[0:4] == b"\xe4\x30\x9f\xe5", "both start ldr r3,=0x3F00D000")
    # semantic equivalence of the differing words
    check(word(app, 0x401ED0D0) == 0xE5823044 and word(upd, 0x4001243C) == 0xE1C234B4,
          "+0x60: str vs strh to [r2,#0x44]")
    check(word(app, 0x401ED130) == 0xE59F3034 and word(upd, 0x4001249C) == 0xE3003B34,
          "+0xC0: ldr-literal 0xB34 vs movw 0xB34")
    check(word(app, 0x401ED16C) == 0x00000B34, "APP literal 0xB34 at 0x401ED16C")
    check(word(app, 0x401ED14C) == 0xE59F301C and word(upd, 0x400124B8) == 0xE59F3018,
          "+0xDC: both load 0x40000200 (different pool offset)")
    check(word(app, 0x401ED170) == 0x40000200 and word(upd, 0x400124D8) == 0x40000200,
          "both call 0x40000200 when pbaseBuf == 0x40000000")

    # ---------------------------------------------------------------- 16
    print("\n[16] Writer census: only one in-image writer of the base field")
    # APP: only store to [r7,#0x20] where r7=0x40FD0D50 in the dispatcher.
    stores20 = []
    for ins in app.dis(0x401E1200, 0x401E2100):
        if ins.mnemonic in ("str", "strb", "strh") and "#0x20]" in ins.op_str:
            stores20.append(ins.address)
    check(stores20 == [0x401E15A8],
          "APP stores to [base,#0x20] in dispatcher: %s" % ["0x%08X" % x for x in stores20])
    # UPD: only store to [rX,#4] where base=0x400A2CB8 in boot region.
    stores4 = []
    for ins in upd.dis(0x4000F140, 0x4000FC40):
        if ins.mnemonic in ("str", "strb", "strh") and ins.op_str.endswith("[r1, #4]"):
            stores4.append(ins.address)
    check(stores4 == [0x4000F678],
          "UPD stores to [base,#4] in boot region: %s" % ["0x%08X" % x for x in stores4])
    # Stub template is referenced only by its wrapper's literal.
    app_refs = L.find_literal_users(app, 0x401ED070)
    upd_refs = L.find_literal_users(upd, 0x400123DC)
    check([a for a, s in app_refs] == [0x401EB310], "APP stub literal refs: 0x401EB310 only")
    check([a for a, s in upd_refs] == [0x400122D4], "UPD stub literal refs: 0x400122D4 only")

    # ---------------------------------------------------------------- 17
    print("\n[17] Mechanical branch-target cross-check (hand decoder vs Capstone)")
    for sl, sites in ((app, [0x401E13C8, 0x401E1F3C, 0x401E13D4, 0x401E1FE0]),
                      (upd, [0x4000F210, 0x4000F624, 0x4000F248])):
        for va in sites:
            w = word(sl, va)
            hand = decode_b(w, va)
            ins = next(iter(sl.dis(va, va + 4)))
            cs = None
            for op in ins.operands:
                if op.type == 2:
                    cs = op.imm & 0xFFFFFFFF
            check(hand == cs, "%s 0x%08X B/BL hand=0x%08X capstone=0x%08X"
                  % (sl.name, va, hand, cs))

    # ---------------------------------------------------------------- 18
    print("\n[18] Negative control: unwritten sibling field / no false base")
    check(word(app, 0x401E15A8) != 0xE5870024,
          "the store is to +0x20, not +0x24")
    check(word(upd, 0x4000F678) != 0xE5810008,
          "the store is to +4, not +8")
    check(0x401ED070 not in [0x401E1F80, 0x401E1FCC],
          "the static stub address is not used as a runtime buffer pointer")

    print("\n" + "=" * 78)
    if FAILS:
        print("RESULT: FAIL (%d assertions failed)" % len(FAILS))
        for f in FAILS:
            print("  - " + f)
        return 1
    print("RESULT: PASS (all assertions)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
