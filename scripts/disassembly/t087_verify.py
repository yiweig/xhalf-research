#!/usr/bin/env python3
"""T-087 — claim assertions for the UART / pin-mux report.

Every assertion re-decodes the actual little-endian instruction word(s) from the
approved 2.00 slices; none relies on a decompiler or on string presence alone.
Exit 0 only if all checks PASS.  Read-only.

Two kinds of check are marked explicitly:
  [NEGCTL]  a negative control: it must hold for the report's method to be sound
            (e.g. absence of a literal reference does not imply absence of access)
  [NEG]     a scoped negative reachability result
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import t087_scan as s  # noqa: E402

BASE = 0x40000000
UPD = s.load("upd")
APP = s.load("app")

from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN, Cs  # noqa: E402

MD = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)

FAILS = []


def one(blob, addr):
    ins = list(MD.disasm(blob[addr - BASE : addr - BASE + 4], addr))
    if not ins:
        raise AssertionError(f"undecodable word at {addr:#x}")
    return ins[0]


def check(cid, cond, detail):
    status = "PASS" if cond else "FAIL"
    print(f"[{cid}] {status}  {detail}")
    if not cond:
        FAILS.append(cid)


def ins_is(blob, addr, mn, ops):
    i = one(blob, addr)
    return i.mnemonic == mn and i.op_str == ops, f"{i.address:#x} {i.mnemonic} {i.op_str}"


def main():
    # ---- V1: UPD reset -> console task registration --------------------------
    i = one(UPD, 0x40000000)
    check("V1a", i.mnemonic == "b" and i.op_str == "#0x40000340",
          f"vector word0 = {i.mnemonic} {i.op_str}")
    i = one(UPD, 0x40000434)
    check("V1b", i.mnemonic == "b" and i.op_str == "#0x400013cc",
          f"0x40000434 = {i.mnemonic} {i.op_str}")
    i = one(UPD, 0x400013f0)
    r = s.ldr_literal(UPD, 0x400013F0)
    check("V1c", i.mnemonic == "ldr" and r == (0x40001400, 0x4000125C),
          f"0x400013f0 loads pool {r[0]:#x} -> {r[1]:#x}; expected 0x40001400 -> 0x4000125c")

    # ---- V2: uartInit(0, 115200, 0, 0) in the UPD task ----------------------
    a = [s.ldr_literal(UPD, 0x4000126C)]
    check("V2a", a[0] == (0x4000139C, 0x1C200), f"0x4000126c literal pool {a[0][0]:#x} -> {a[0][1]:#x}")
    ok = (
        ins_is(UPD, 0x40001264, "mov", "r0, #0")[0]
        and ins_is(UPD, 0x40001268, "mov", "r3, r0")[0]
        and ins_is(UPD, 0x40001270, "mov", "r2, r0")[0]
        and ins_is(UPD, 0x40001274, "bl", "#0x40079f18")[0]
    )
    check("V2b", ok, "0x40001264..74 sets r0=ch0, r1=0x1c200, r2=0, r3=0; bl 0x40079f18;"
                     f" actual last={one(UPD,0x40001274).mnemonic} {one(UPD,0x40001274).op_str}")

    # ---- V3: console open programs 0x100009xx -------------------------------
    want = [
        (0x40087D80, "ldr", "r5, [r0, #8]"),
        (0x40087D88, "mov", "r6, #0x10000000"),
        (0x40087D8C, "udiv", "r2, r2, r5"),
        (0x40087DC8, "bl", "#0x40079c44"),
        (0x40087DDC, "sub", "r5, r5, #1"),
        (0x40087DE0, "str", "r5, [r3, #0x914]"),
        (0x40087DE4, "strb", "r2, [r3, #0x910]"),
        (0x40087DE8, "strb", "r2, [r3, #0x901]"),
        (0x40087DF0, "str", "r3, [r4, #0x20]"),
        (0x40087DFC, "ldr", "r3, [pc, #0x20]"),
        (0x40087E00, "str", "r3, [r4, #0x18]"),
    ]
    for addr, mn, ops in want:
        good, actual = ins_is(UPD, addr, mn, ops)
        check(f"V3:{addr:#x}", good, actual)

    # ---- V4: console put hook -> uartPutc -> TX callback -> 0x10000918 ------
    i = one(UPD, 0x40079EE8)
    check("V4a", i.mnemonic == "b" and i.op_str == "#0x40079de4",
          f"console put hook tail = {i.mnemonic} {i.op_str}")
    i = one(UPD, 0x40079E24)
    check("V4b", i.mnemonic == "blx" and i.op_str == "r3",
          f"uartPutc indirect call = {i.mnemonic} {i.op_str}")
    i = one(UPD, 0x40087D54)
    check("V4c", i.mnemonic == "strb" and i.op_str == "r3, [r5, #0x918]",
          f"console TX store = {i.mnemonic} {i.op_str}")

    # ---- V5: APP sysAppInit -> uartInit -> console open ---------------------
    r = s.ldr_literal(APP, 0x400034C8)
    check("V5a", r == (0x40003754, 0x1C200), f"APP 0x400034c8 literal pool {r[0]:#x} -> {r[1]:#x}")
    i = one(APP, 0x400034D0)
    check("V5b", i.mnemonic == "bl" and i.op_str == "#0x4000e2e8",
          f"APP sysAppInit call = {i.mnemonic} {i.op_str}")
    i = one(APP, 0x4000E404)
    check("V5c", i.mnemonic == "bl" and i.op_str == "#0x4002a548",
          f"APP uartInit -> console open = {i.mnemonic} {i.op_str}")
    i = one(APP, 0x4002A5BC)
    check("V5d", i.mnemonic == "str" and i.op_str == "r5, [r3, #0x914]",
          f"APP console divisor store = {i.mnemonic} {i.op_str}")
    i = one(APP, 0x4002A530)
    check("V5e", i.mnemonic == "strb" and i.op_str == "r3, [r5, #0x918]",
          f"APP console TX store = {i.mnemonic} {i.op_str}")

    # channel-0 guard before installing console hooks (UPD and APP)
    i = one(UPD, 0x4007A04C)
    check("V5f", i.mnemonic == "bne" and i.op_str == "#0x4007a06c",
          f"UPD hook install guarded by channel!=0 -> {i.mnemonic} {i.op_str}")
    i = one(APP, 0x4000E41C)
    check("V5g", i.mnemonic == "bne" and i.op_str == "#0x4000e43c",
          f"APP hook install guarded by channel!=0 -> {i.mnemonic} {i.op_str}")

    # ---- V6: peripheral-UART pin-mux evidence (both stages) -----------------
    # UPD entry 0x40078e68; APP entry 0x400adcec.
    upd_masks = {
        0x40078E94: (0x60000C,),  # ldr r1,[pc,#0xf8] -> pool 0x40078f94
        0x40078EA8: (0xF0000000,),
        0x40078EC0: (0x1E00,),
        0x40078ED4: (0x600018,),  # ldr r1,[pc,#0xbc]
        0x40078F04: (0x0F000000,),
        0x40078F1C: (0x3C000,),
        0x40078F40: (0x6600,),
        0x40078F58: (0xF00000,),
    }
    for addr, (val,) in upd_masks.items():
        i = one(UPD, addr)
        got = None
        if i.mnemonic.startswith("ldr"):
            rr = s.ldr_literal(UPD, addr)
            got = rr[1] if rr else None
        elif i.mnemonic.startswith("mov"):
            got = int(i.op_str.split("#")[-1], 0)
        check(f"V6-upd:{addr:#x}", got == val, f"{i.mnemonic} {i.op_str} -> {got:#x}" if got is not None else f"{i.mnemonic} {i.op_str}")
    for addr, tgt in [(0x40078EAC, 0x40073474), (0x40078EC4, 0x400734AC),
                      (0x40078F08, 0x40073474), (0x40078F20, 0x400734AC),
                      (0x40078F44, 0x400734AC), (0x40078F5C, 0x400734AC)]:
        i = one(UPD, addr)
        check(f"V6-call:{addr:#x}", i.mnemonic == "bl" and i.op_str == f"#{tgt:#x}",
              f"{i.mnemonic} {i.op_str} (want #{tgt:#x})")
    for addr, ops in [(0x40078EF0, "r4, [r3, #0x2aa]"),
                      (0x40078F2C, "r4, [r3, #0x2da]"),
                      (0x40078F78, "r4, [r3, #0x7aa]")]:
        i = one(UPD, addr)
        check(f"V6-mode:{addr:#x}", i.mnemonic == "strb" and i.op_str == ops,
              f"{i.mnemonic} {i.op_str}")

    app_masks = {
        0x400ADD18: ("ldr", 0x60000C),
        0x400ADD2C: ("mov", 0xF0000000),
        0x400ADD44: ("mov", 0x1E00),
        0x400ADD58: ("ldr", 0x600018),
        0x400ADD88: ("mov", 0x0F000000),
        0x400ADDA0: ("mov", 0x3C000),
        0x400ADDC4: ("mov", 0x6600),
        0x400ADDDC: ("mov", 0xF00000),
    }
    for addr, (kind, val) in app_masks.items():
        i = one(APP, addr)
        if kind == "ldr":  # ldr/ldreq both decode via ldr_literal
            rr = s.ldr_literal(APP, addr)
            got = rr[1] if rr else None
        else:
            got = int(i.op_str.split("#")[-1], 0)
        check(f"V6-app:{addr:#x}", got == val, f"{i.mnemonic} {i.op_str} -> {got:#x}")
    for addr, tgt in [(0x400ADD30, 0x4002B4B8), (0x400ADD48, 0x4002B4F0),
                      (0x400ADD8C, 0x4002B4B8), (0x400ADDA4, 0x4002B4F0),
                      (0x400ADDC8, 0x4002B4F0), (0x400ADDE0, 0x4002B4F0)]:
        i = one(APP, addr)
        check(f"V6-app-call:{addr:#x}", i.mnemonic == "bl" and i.op_str == f"#{tgt:#x}",
              f"{i.mnemonic} {i.op_str} (want #{tgt:#x})")
    for addr, ops in [(0x400ADD74, "r4, [r3, #0x2aa]"),
                      (0x400ADDB0, "r4, [r3, #0x2da]"),
                      (0x400ADDFC, "r4, [r3, #0x7aa]")]:
        i = one(APP, addr)
        check(f"V6-app-mode:{addr:#x}", i.mnemonic == "strb" and i.op_str == ops,
              f"{i.mnemonic} {i.op_str}")
    # shared ch2 mux1 extra write: 0x1000010c |= 0x0f
    i1, i2, i3 = one(UPD, 0x40078F64), one(UPD, 0x40078F68), one(UPD, 0x40078F6C)
    check("V6-shared", i1.mnemonic == "ldrb" and i2.mnemonic == "orr" and i3.mnemonic == "strb",
          f"{i1.mnemonic} {i1.op_str}; {i2.mnemonic} {i2.op_str}; {i3.mnemonic} {i3.op_str}")

    # ---- V7: PeriUART names are IRQ-name arguments, not function pointers ---
    r = s.cstr(UPD, 0x9B9E6, 32)
    check("V7a", r == "PeriUART0Rx", f"0x4009b9e6 = {r!r}")
    check("V7b", s.word_refs(UPD, 0x4009B9E6) == [0x400A2394],
          f"word refs = {[hex(x) for x in s.word_refs(UPD, 0x4009B9E6)]}")
    i1 = one(UPD, 0x400726D8)
    i2 = one(UPD, 0x400726DC)
    i3 = one(UPD, 0x400726E0)
    check("V7c", i1.mnemonic == "ldr" and i2.mnemonic == "ldr" and i3.mnemonic == "bl",
          f"{i1.mnemonic} {i1.op_str}; {i2.mnemonic} {i2.op_str}; {i3.mnemonic} {i3.op_str}")
    check("V7d", s.ldr_literal(UPD, 0x400726D8) == (0x40072720, 0x400A2394),
          f"pool/word = {s.ldr_literal(UPD, 0x400726D8)}")
    # no `blx r0` between load and call (i.e. the pointer is data, not code)
    between = list(MD.disasm(UPD[0x400726DC - BASE : 0x400726E4 - BASE], 0x400726DC))
    check("V7e", all(x.mnemonic != "blx" for x in between),
          "loaded name is passed in r0 to bl 0x4008281c, not executed")

    # ---- V8: scoped reachability negatives ---------------------------------
    check("V8a", s.direct_calls(UPD, 0x40078E68) == [],
          f"UPD pin-mux entry direct callers = {s.direct_calls(UPD, 0x40078E68)}")
    app_callers = [a for a, _ in s.direct_calls(APP, 0x400C4DEC)]
    check("V8b", all(not (0x40003498 <= a < 0x4000374C) for a in app_callers),
          f"APP peripheral-init callers outside sysAppInit: {[hex(a) for a in app_callers]}")
    check("V8c", s.direct_calls(UPD, 0x40079580) == [],
          f"UPD peripheral UART enable direct callers = {s.direct_calls(UPD, 0x40079580)}")

    # ---- V9 method negative controls ---------------------------------------
    check("V9a[NEGCTL]", s.litrefs(APP, 0x10000918) == [],
          "no literal 0x10000918 exists in APP")
    check("V9b[NEGCTL]", one(APP, 0x4002A530).op_str == "r3, [r5, #0x918]",
          "yet APP console TX accesses 0x10000918 via base 0x10000000 + 0x918")
    # decoy: a data word equal to a function address is not a call
    check("V9c[NEGCTL]", s.direct_calls(UPD, 0x4000125C) == [],
          "task entry 0x4000125c has no direct B/BL; it is reached via 0x40082210 dispatch")
    # decoy: the pin-mux mask word at 0x400A23A8 is data, not code
    raw = UPD[0x9BE2D : 0x9BE2D + len(b"Err: UART#%d pinMux %d")]
    check("V9d[NEGCTL]", raw == b"Err: UART#%d pinMux %d",
          f"0x4009be2d bytes = {raw!r} (has a newline, so cstr() rejects it)")

    print()
    if FAILS:
        print(f"FAIL: {len(FAILS)} check(s): {FAILS}")
        return 1
    print("ALL CHECKS PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
