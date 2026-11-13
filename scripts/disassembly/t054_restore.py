#!/usr/bin/env python3
"""T-054: role, saved-structure layout and CP15 restore table of 0x40007E58.

Read-only.  Asserts exact little-endian instruction words, independently decodes
CP15 fields, and uses Capstone 5.0.7 only as a second opinion on the same words.
Exit 0 iff every check passes.
"""
import sys

import capstone

import t054_lib as L

APP = L.load(L.APP_PATH, L.APP_SHA)
UPD = L.load(L.UPD_PATH, L.UPD_SHA)
B = L.APP_BASE

_MD = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)


def text(data, va):
    off = va - B
    ins = next(_MD.disasm(data[off:off + 4], va), None)
    return None if ins is None else f"{ins.mnemonic} {ins.op_str}".strip()


def expect(chk, label, va, word, capstone_text, data=APP):
    chk.eq(f"{label} word @{va:08X}", L.u32(data, va - B), word)
    chk.eq(f"{label} capstone @{va:08X}", text(data, va), capstone_text)


def main():
    chk = L.Check("t054_restore")
    L.self_test(chk)
    print(f"capstone {capstone.__version__}")

    # ------------------------------------------------------------------ A1 gate
    # Reset hook: MPIDR&3 != 0 -> hook word [0x40000060] = 0x4000148C.
    expect(chk, "reset MPIDR read", 0x40000F3C, 0xEE100FB0,
           "mrc p15, #0, r0, c0, c0, #5")
    chk.eq("reset MPIDR decode", L.cp15(0xEE100FB0)["CRn"], 0)
    chk.eq("reset MPIDR opc2", L.cp15(0xEE100FB0)["opc2"], 5)
    expect(chk, "reset affinity mask", 0x40000F40, 0xE2100003, "ands r0, r0, #3")
    expect(chk, "reset affinity branch", 0x40000F44, 0x1A000000,
           "bne #0x40000f4c")
    chk.eq("branch to hook body", L.branch(0x1A000000, 0x40000F44),
           ("B", 0x40000F4C))
    expect(chk, "hook literal load", 0x40000F4C, 0xE59F0024,
           "ldr r0, [pc, #0x24]")
    chk.eq("hook literal slot", L.ldr_literal(0xE59F0024, 0x40000F4C),
           (0, 0x40000F78))
    chk.eq("hook slot -> 0x40000060", L.u32(APP, 0x0F78), 0x40000060)
    chk.eq("hook word [0x40000060]", L.u32(APP, 0x60), 0x4000148C)
    expect(chk, "hook indirect branch", 0x40000F58, 0x112FFF10,
           "bxne r0")

    # ------------------------------------------------------- A1 AMP dispatcher
    expect(chk, "amp entry push", 0x4000148C, 0xE92D45F0,
           "push {r4, r5, r6, r7, r8, sl, lr}")
    # (Capstone reglist rendering is checked above only as a second opinion; the
    #  authoritative assertion is the raw word.)
    expect(chk, "amp MPIDR read", 0x40001494, 0xEE103FB0,
           "mrc p15, #0, r3, c0, c0, #5")
    chk.eq("amp MPIDR is c0,c0,5",
           (L.cp15(0xEE103FB0)["CRn"], L.cp15(0xEE103FB0)["CRm"],
            L.cp15(0xEE103FB0)["opc2"], L.cp15(0xEE103FB0)["opc1"]),
           (0, 0, 5, 0))
    expect(chk, "amp affinity mask", 0x40001498, 0xE3130003, "tst r3, #3")
    expect(chk, "amp body gate", 0x4000149C, 0x1A000002, "bne #0x400014ac")
    chk.eq("amp body gate target", L.branch(0x1A000002, 0x4000149C),
           ("B", 0x400014AC))
    # 0x20B compare and the only call site of 0x40007E58.
    expect(chk, "amp movw 0x20B", 0x400014B8, 0xE300620B, "movw r6, #0x20b")
    chk.eq("amp 0x20B imm", L.movw_imm(0xE300620B), 0x20B)
    expect(chk, "amp mailbox compare", 0x400014D8, 0xE1520006, "cmp r2, r6")
    expect(chk, "amp call restoreA", 0x400014E0, 0xEB001A5C, "bl #0x40007e58")
    chk.eq("restoreA call target", L.branch(0xEB001A5C, 0x400014E0),
           ("BL", 0x40007E58))
    expect(chk, "amp post-restore log", 0x400014E8, 0xEB0017EF, "bl #0x400074ac")
    expect(chk, "amp post-restore trap", 0x400014EC, 0xEAFFFFFE, "b #0x400014ec")
    chk.eq("amp post-restore trap target", L.branch(0xEAFFFFFE, 0x400014EC),
           ("B", 0x400014EC))
    # 0x208 -> sibling restoreB, then back to the poll loop.
    expect(chk, "amp cmp 0x208", 0x400014F4, 0xE3520F82, "cmp r2, #0x208")
    expect(chk, "amp call restoreB", 0x400014FC, 0xEB001B5A, "bl #0x4000826c")
    chk.eq("restoreB call target", L.branch(0xEB001B5A, 0x400014FC),
           ("BL", 0x4000826C))
    expect(chk, "amp reloop", 0x40001500, 0xEAFFFFEE, "b #0x400014c0")

    # ---------------------------------------------------- A2/A4 restoreA body
    ra = [
        (0x40007E58, 0xE92D4038, "push {r3, r4, r5, lr}"),
        (0x40007E5C, 0xE59F3144, "ldr r3, [pc, #0x144]"),
        (0x40007E60, 0xE5934010, "ldr r4, [r3, #0x10]"),
        (0x40007E64, 0xE3540000, "cmp r4, #0"),
        (0x40007E68, 0x0A000048, "beq #0x40007f90"),
        (0x40007E6C, 0xE59F0138, "ldr r0, [pc, #0x138]"),
        (0x40007E70, 0xEBFFFD8D, "bl #0x400074ac"),
        (0x40007E74, 0xE320F002, "wfe"),
        (0x40007E78, 0xF57FF04F, "dsb sy"),
        (0x40007E7C, 0xE59F012C, "ldr r0, [pc, #0x12c]"),
        (0x40007E80, 0xEBFFFD89, "bl #0x400074ac"),
        (0x40007E84, 0xE3A00000, "mov r0, #0"),
        (0x40007E88, 0xEBFFEB2A, "bl #0x40002b38"),
        (0x40007E90, 0xE3A00000, "mov r0, #0"),
        (0x40007E94, 0xEBFFEB33, "bl #0x40002b68"),
        (0x40007E98, 0xE0800005, "add r0, r0, r5"),
        (0x40007E9C, 0xE1A05A00, "lsl r5, r0, #0x14"),
        (0x40007EA0, 0xE2855101, "add r5, r5, #0x40000000"),
        (0x40007EA4, 0xE2855901, "add r5, r5, #0x4000"),
        (0x40007EA8, 0xE300330B, "movw r3, #0x30b"),
        (0x40007EAC, 0xE5853000, "str r3, [r5]"),
        (0x40007EB0, 0xF57FF06F, "isb sy"),
        (0x40007EB4, 0xEBFFEA0D, "bl #0x400026f0"),
        (0x40007EB8, 0xE59F00F4, "ldr r0, [pc, #0xf4]"),
        (0x40007EBC, 0xEBFFFD7A, "bl #0x400074ac"),
        (0x40007EC0, 0xEE113F10, "mrc p15, #0, r3, c1, c0, #0"),
        (0x40007EC4, 0xE3C33001, "bic r3, r3, #1"),
        (0x40007EC8, 0xEE013F10, "mcr p15, #0, r3, c1, c0, #0"),
        (0x40007ECC, 0xE59F30D4, "ldr r3, [pc, #0xd4]"),
    ]
    for va, word, ctext in ra:
        expect(chk, "restoreA", va, word, ctext)
    chk.eq("restoreA movw 0x30B", L.movw_imm(0xE300330B), 0x30B)
    chk.eq("restoreA SCTLR-clear fields",
           (L.cp15(0xEE013F10)["opc1"], L.cp15(0xEE013F10)["CRn"],
            L.cp15(0xEE013F10)["CRm"], L.cp15(0xEE013F10)["opc2"]), (0, 1, 0, 0))

    # The CP15 restore table for structure base 0x40E48C60:
    # (MCR site, raw word, struct offset, opc1, CRn, CRm, opc2)
    tableA = [
        (0x40007ED4, 0xEE023F10, 0xC4, 0, 2, 0, 0),
        (0x40007EE0, 0xEE023F30, 0xC8, 0, 2, 0, 1),
        (0x40007EEC, 0xEE023F50, 0xCC, 0, 2, 0, 2),
        (0x40007EF8, 0xEE033F10, 0xD0, 0, 3, 0, 0),
        (0x40007F04, 0xEE053F10, 0xD4, 0, 5, 0, 0),
        (0x40007F10, 0xEE063F10, 0xD8, 0, 6, 0, 0),
        (0x40007F1C, 0xEE053F30, 0xDC, 0, 5, 0, 1),
        (0x40007F28, 0xEE063F50, 0xE0, 0, 6, 0, 2),
        (0x40007F34, 0xEE0A3F12, 0xE4, 0, 10, 2, 0),
        (0x40007F40, 0xEE0A3F32, 0xE8, 0, 10, 2, 1),
        (0x40007F4C, 0xEE8F3F10, 0xEC, 4, 15, 0, 0),
        (0x40007F58, 0xEE0D3F30, 0xF0, 0, 13, 0, 1),
        (0x40007F64, 0xEE013F30, 0xC0, 0, 1, 0, 1),
        (0x40007F70, 0xEE013F10, 0xBC, 0, 1, 0, 0),
    ]
    load_offsets = {}
    for va, word, field, opc1, crn, crm, opc2 in tableA:
        lw = L.u32(APP, va - 4 - B)
        chk.eq(f"structA load decode @{va - 4:08X}",
               L.ldr_imm_offset(lw), (3, 3, field))
        chk.eq(f"structA mcr word @{va:08X}", L.u32(APP, va - B), word)
        d = L.cp15(word)
        chk.eq(f"structA CP15 fields @{va:08X}",
               (d["opc1"], d["CRn"], d["CRm"], d["opc2"]), (opc1, crn, crm, opc2))

    # Entry branch: r4 = [0x40E48C60+0x10]; r1 = 0x40E48C70.
    expect(chk, "restoreA final dsb", 0x40007F74, 0xF57FF04F, "dsb sy")
    expect(chk, "restoreA final isb", 0x40007F78, 0xF57FF06F, "isb sy")
    expect(chk, "restoreA r0=1", 0x40007F7C, 0xE3A00001, "mov r0, #1")
    expect(chk, "restoreA entry slot load", 0x40007F80, 0xE59F3030,
           "ldr r3, [pc, #0x30]")
    chk.eq("restoreA entry-slot literal", L.ldr_literal(0xE59F3030, 0x40007F80),
           (3, 0x40007FB8))
    chk.eq("restoreA r1 = base+0x10", L.u32(APP, 0x7FB8), 0x40E48C70)
    expect(chk, "restoreA r1=slot", 0x40007F84, 0xE1A01003, "mov r1, r3")
    expect(chk, "restoreA bx r4", 0x40007F88, 0xE12FFF14, "bx r4")
    expect(chk, "restoreA trap", 0x40007F8C, 0xEAFFFFFE, "b #0x40007f8c")
    # Failure path: bad PC -> log, return -1.
    expect(chk, "restoreA fail log", 0x40007F9C, 0xEBFFF030, "bl #0x40004064")
    expect(chk, "restoreA fail r0=-1", 0x40007FA0, 0xE3E00000, "mvn r0, #0")
    expect(chk, "restoreA fail pop", 0x40007FA4, 0xE8BD8038,
           "pop {r3, r4, r5, pc}")

    # Structure pointer slot: 0x40007FA8 = 0x40E48C60, referenced by all the
    # ldr r3,[pc,#imm] sites in the body.
    chk.eq("restoreA struct slot", L.u32(APP, 0x7FA8), 0x40E48C60)
    for site in (0x40007E5C, 0x40007ECC):
        chk.eq(f"restoreA struct load @{site:08X}",
               L.ldr_literal(L.u32(APP, site - B), site)[1], 0x40007FA8)

    # ---------------------------------------------------- A2/A4 restoreB body
    rb = [
        (0x4000826C, 0xE92D4070, "push {r4, r5, r6, lr}"),
        (0x40008294, 0xE5945000, "ldr r5, [r4]"),
        (0x40008298, 0xE3550000, "cmp r5, #0"),
        (0x4000829C, 0x0A000039, "beq #0x40008388"),
        (0x400082DC, 0xE3A03FC2, "mov r3, #0x308"),
        (0x400082E0, 0xE5863000, "str r3, [r6]"),
        (0x400082F0, 0xEE113F10, "mrc p15, #0, r3, c1, c0, #0"),
        (0x400082F4, 0xE3C33001, "bic r3, r3, #1"),
        (0x400082F8, 0xEE013F10, "mcr p15, #0, r3, c1, c0, #0"),
        (0x4000837C, 0xE12FFF15, "bx r5"),
        (0x40008380, 0xE3A00000, "mov r0, #0"),
        (0x40008384, 0xE8BD8070, "pop {r4, r5, r6, pc}"),
    ]
    for va, word, ctext in rb:
        expect(chk, "restoreB", va, word, ctext)
    tableB = [
        (0x40008300, 0xEE023F10, 0xB4, 0, 2, 0, 0),
        (0x40008308, 0xEE023F30, 0xB8, 0, 2, 0, 1),
        (0x40008310, 0xEE023F50, 0xBC, 0, 2, 0, 2),
        (0x40008318, 0xEE033F10, 0xC0, 0, 3, 0, 0),
        (0x40008320, 0xEE053F10, 0xC4, 0, 5, 0, 0),
        (0x40008328, 0xEE063F10, 0xC8, 0, 6, 0, 0),
        (0x40008330, 0xEE053F30, 0xCC, 0, 5, 0, 1),
        (0x40008338, 0xEE063F50, 0xD0, 0, 6, 0, 2),
        (0x40008340, 0xEE0A3F12, 0xD4, 0, 10, 2, 0),
        (0x40008348, 0xEE0A3F32, 0xD8, 0, 10, 2, 1),
        (0x40008350, 0xEE8F3F10, 0xDC, 4, 15, 0, 0),
        (0x40008358, 0xEE0D3F30, 0xE0, 0, 13, 0, 1),
        (0x40008360, 0xEE013F30, 0xB0, 0, 1, 0, 1),
        (0x40008368, 0xEE013F10, 0xAC, 0, 1, 0, 0),
    ]
    for va, word, field, opc1, crn, crm, opc2 in tableB:
        chk.eq(f"structB load @{va - 4:08X}", L.u32(APP, va - 4 - B),
               0xE5943000 | field)
        chk.eq(f"structB mcr @{va:08X}", L.u32(APP, va - B), word)
        d = L.cp15(word)
        chk.eq(f"structB CP15 fields @{va:08X}",
               (d["opc1"], d["CRn"], d["CRm"], d["opc2"]), (opc1, crn, crm, opc2))

    # Negative field-mapping controls: the sibling layout is shifted by 0x10, so
    # A's PRRR offset (+0xE4) is B's CONTEXTIDR, and B's PRRR (+0xD4) is A's DFSR.
    chk.eq("negative B +0xE4 is c13,c0,1", L.u32(APP, 0x8358), 0xEE0D3F30)
    chk.eq("negative A +0xD4 is c5,c0,0", L.u32(APP, 0x7F04), 0xEE053F10)
    chk.ok("negative A +0xD4 is not PRRR",
           L.cp15(L.u32(APP, 0x7F04))["CRn"] != 10)

    # ------------------------------------------------------- A3 structure origin
    # Loader 0x400078E8 copies 0xF4 bytes from its 0x200-byte staging buffer to
    # the fixed context base 0x40E48C60.
    expect(chk, "loader struct base literal", 0x40007978, 0xE59F63C8,
           "ldr r6, [pc, #0x3c8]")
    chk.eq("loader struct base slot", L.ldr_literal(0xE59F63C8, 0x40007978),
           (6, 0x40007D48))
    chk.eq("loader struct base value", L.u32(APP, 0x7D48), 0x40E48C60)
    expect(chk, "loader r1=staging", 0x40007994, 0xE1A01007, "mov r1, r7")
    expect(chk, "loader len 0xF4", 0x40007998, 0xE3A020F4, "mov r2, #0xf4")
    expect(chk, "loader dst=r6", 0x4000799C, 0xE1A00006, "mov r0, r6")
    expect(chk, "loader memcpy call", 0x400079A0, 0xEB000479, "bl #0x40008b8c")
    chk.eq("loader memcpy target", L.branch(0xEB000479, 0x400079A0),
           ("BL", 0x40008B8C))
    # Two staged device reads feed the parser: 0x200 bytes at sl+0x20000 and
    # 0x200 bytes at sl+0x40000.  The 0x1F header check is on the first.
    expect(chk, "loader first read len", 0x4000793C, 0xE3A01C02, "mov r1, #0x200")
    expect(chk, "loader magic compare", 0x40007964, 0xE353001F, "cmp r3, #0x1f")
    expect(chk, "loader sl += 0x40000", 0x4000797C, 0xE28AA701,
           "add sl, sl, #0x40000")

    # -------------------------------------------------- A6/A5 release handshake
    expect(chk, "release MMIO value", 0x40007DC0, 0xE3A02101, "mov r2, #0x40000000")
    expect(chk, "release MMIO base", 0x40007DBC, 0xE3A03201, "mov r3, #0x10000000")
    expect(chk, "release MMIO store", 0x40007DC4, 0xE58322F4,
           "str r2, [r3, #0x2f4]")
    expect(chk, "release movw 0x20B", 0x40007DEC, 0xE300320B, "movw r3, #0x20b")
    chk.eq("release 0x20B imm", L.movw_imm(0xE300320B), 0x20B)
    expect(chk, "release mailbox store", 0x40007DF0, 0xE5853000, "str r3, [r5]")
    expect(chk, "release movw 0x30B", 0x40007DF4, 0xE300430B, "movw r4, #0x30b")
    chk.eq("release 0x30B imm", L.movw_imm(0xE300430B), 0x30B)
    expect(chk, "release wait compare", 0x40007E34, 0xE1530004, "cmp r3, r4")
    expect(chk, "release wait loop", 0x40007E38, 0x1AFFFFEF, "bne #0x40007dfc")
    chk.eq("release wait target", L.branch(0x1AFFFFEF, 0x40007E38),
           ("B", 0x40007DFC))

    # ------------------------------------------------------------- mailbox math
    chk.eq("geometry A", L.u32(APP, 0xD5DC40), 0xFC)
    chk.eq("geometry B", L.u32(APP, 0xD5DC44), 0x100)
    chk.eq("mailbox arithmetic", ((0xFC + 0x100) << 20) + 0x40004000, 0x5FC04000)
    for site, slot in ((0x40002B38, 0x40002B50), (0x40002B68, 0x40002B80)):
        chk.eq(f"geometry loader slot @{site:08X}",
               L.ldr_literal(L.u32(APP, site - B), site)[1], slot)
    chk.eq("geometry pointer 0x40D5DC40", L.u32(APP, 0x2B50), 0x40D5DC40)

    # ----------------------------------------------------- observed log strings
    strings = {
        0x40ADBA22: "[CPU1]wait cpu0 wakeup cpu1 to fastboot ...\n",
        0x40ADBA4F: "[CPU1]cpu0 wakeup cpu1 to fastboot ...\n",
        0x40ADBA77: "[CPU1]disable mmu\n",
        0x40ADB87A: "fastBoot",
        0x40ADBA0D: "[error]bad PC %s %d\n",
        0x40ADB86A: "fastBootPrepare",
    }
    for va, want in strings.items():
        chk.eq(f"string {va:08X}", L.cstr(APP, va), want)
    for site, slot in ((0x40007E6C, 0x40007FAC), (0x40007E7C, 0x40007FB0),
                       (0x40007EB8, 0x40007FB4), (0x40007F90, 0x40007FBC),
                       (0x40007F98, 0x40007FC0)):
        chk.eq(f"restoreA string slot @{site:08X}",
               L.ldr_literal(L.u32(APP, site - B), site)[1], slot)
    chk.eq("restoreA slot 0x7FAC", L.cstr(APP, L.u32(APP, 0x7FAC)), strings[0x40ADBA22])
    chk.eq("restoreA slot 0x7FB0", L.cstr(APP, L.u32(APP, 0x7FB0)), strings[0x40ADBA4F])
    chk.eq("restoreA slot 0x7FB4", L.cstr(APP, L.u32(APP, 0x7FB4)), strings[0x40ADBA77])
    chk.eq("restoreA slot 0x7FBC", L.cstr(APP, L.u32(APP, 0x7FBC)), strings[0x40ADB87A])
    chk.eq("restoreA slot 0x7FC0", L.cstr(APP, L.u32(APP, 0x7FC0)), strings[0x40ADBA0D])

    # ------------------------------------- terminal control transfer (no return)
    for lo, hi, label in ((0x7E58, 0x7FA8, "restoreA"), (0x826C, 0x8390, "restoreB")):
        bx_lr = [B + o for o in range(lo, hi, 4) if L.u32(APP, o) == 0xE12FFF1E]
        chk.eq(f"{label} has no bx lr", bx_lr, [])
    chk.eq("restoreA only pop is failure path",
           [(o, L.u32(APP, o)) for o in range(0x7E58, 0x7FA8, 4)
            if (L.u32(APP, o) & 0xFFFF0000) == 0xE8BD0000],
           [(0x7FA4, 0xE8BD8038)])

    return chk.done()


if __name__ == "__main__":
    sys.exit(main())
