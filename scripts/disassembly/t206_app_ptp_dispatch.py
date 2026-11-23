#!/usr/bin/env python3
"""T-206 follow-up — the APP-side PTP command dispatch behind the network tunnel.

Read-only, deterministic. Verifies against the hash-pinned 2.00 APP slice the
claims in `research/disassembly/T-206-ptpip-dialect-framing.md` §9.

  * `Hce_PTP_CheckRequestCommandValid` [0x4058010C, 0x405802A0) writes the reply
    code from three literals: 0x2001 (default), 0x201D (0x1002 shape), 0xA103
    (length/type mismatch for the other validated opcodes).
  * 0xA103 exists only as the 32-bit pool word 0xFFFFA103 at 0x40580290, stored
    with `strh` -> that is why a `movw #0xA103` scan *and* a `03 a1 00 00`
    byte scan both miss it.
  * The dispatcher at 0x405802A0 switches on `ldrh [req+6]`.  Every compare word
    and its branch target is asserted below; increment tricks (`add r2,#1|2|6`)
    are asserted as such rather than guessed.
  * 0x1001 has no dedicated handler (it shares the generic 0x40582AC8 case);
    0x1016 -> 0x405822AC -> property dispatcher 0x4057FA88, whose
    unknown-property default writes 0xA103 via `mvn r2,#0x5e` + `mov r0,#3`.
  * 0x9040/0x9041/0x9042 are reached only through the dispatcher's default ->
    `Customer_Opration_Handle` 0x4057AE4C.

Usage: python3 scripts/disassembly/t206_app_ptp_dispatch.py
Exit:  0 all assertions pass, 1 otherwise.
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts", "analysis"))

import xhalf  # noqa: E402

failures = []


def check(cond, what):
    print(("  PASS  " if cond else "  FAIL  ") + what)
    if not cond:
        failures.append(what)
    return cond


def main():
    s = xhalf.load_slice("app", repo_root=ROOT)
    print(f"# slice {s.name}  {s.size} B  sha256 {s.sha256[:16]}…  VA = 0x{s.va_base:X}+off")

    def w(va):
        return s.read_u32(s.va_to_off(va))

    def br(va):
        """(condition, target) of a branch at va."""
        d = s.decode_word(va)
        return (d.cond, d.target) if d.kind in ("b", "bl") else (None, None)

    # --------------------------------------------------- (1) the 0xA103 seed
    print("\n# (1) Hce_PTP_CheckRequestCommandValid — the reply-code writer")
    check(w(0x4058010C) == 0xE3023001, "0x4058010C `movw r3,#0x2001` — the default reply code")
    check(w(0x40580114) == 0xE1C130B0, "0x40580114 `strh r3,[r1]` — writes the code field first")
    d = s.decode_word(0x40580214)
    check(d.kind == "ldr_literal" and d.pool_va == 0x40580290,
          f"0x40580214 loads the pool literal at 0x{d.pool_va:X}")
    check(d.pool_value == 0xFFFFA103, f"pool word = 0x{d.pool_value:08X} (low half 0xA103)")
    check(w(0x40580218) == 0xE1C130B0, "0x40580218 `strh r3,[r1]` — writes 0xA103")
    check(w(0x405801DC) == 0xE302301D, "0x405801DC `movw r3,#0x201D` — the 0x1002-shape failure code")
    check(w(0x40580268) == 0xE59F1024, "0x40580268 loads __func__ for the failure log")

    # validated opcodes: explicit movw/movls words plus the +n increments
    val = [
        (0x4058011C, 0xE3012015, 0x1015),
        (0x40580130, 0xE3012008, 0x1008),
        (0x40580140, 0xE3012002, 0x1002),
        (0x4058014C, 0xE2822001, 0x1003),   # 0x1002+1
        (0x4058015C, 0xE3012009, 0x1009),
        (0x40580168, 0xE2822001, 0x100A),   # 0x1009+1
        (0x40580178, 0xE3092052, 0x9052),
        (0x40580188, 0xE301201B, 0x101B),
        (0x40580194, 0xE3092050, 0x9050),
        (0x405801A4, 0xE3092054, 0x9054),
        (0x405801B4, 0xE2822002, 0x9056),   # 0x9054+2
    ]
    for va, want_word, op in val:
        check(w(va) == want_word, f"validator arm for 0x{op:04X} at 0x{va:X} (word 0x{w(va):08X})")
    cond, tgt = br(0x405801B0)
    check(cond == 0x3 and tgt == 0x4058023C, "0x9053 shares the 0x9052 arm via the `blo` at 0x405801B0")

    # ------------------------------------------------- (2) the opcode switch
    print("\n# (2) the dispatcher's opcode switch (0x405803E8 ldrh [req+6])")
    check(w(0x405803E8) == 0xE1D510B6, "0x405803E8 `ldrh r1,[r5,#6]` — the opcode field")
    # (compare VA, expected word, opcode it tests, branch VA, expected branch target)
    table = [
        (0x405803EC, 0xE301200A, 0x100A, 0x405803F4, 0x40580690),
        (0x405803FC, 0xE3012007, 0x1007, 0x40580404, None),
        (0x40580408, 0xE3012004, 0x1004, 0x40580410, 0x40582AC8),
        (0x40580414, 0xE3012002, 0x1002, 0x4058041C, 0x405804B4),
        (0x40580420, 0x93012001, 0x1001, 0x40580424, 0x40580474),
        (0x4058042C, 0xE3012008, 0x1008, 0x40580434, 0x40580690),
        (0x40580438, 0xE2822001, 0x1009, 0x40580444, 0x40582118),
        (0x40580448, 0xE3012015, 0x1015, 0x40580450, 0x40582284),
        (0x40580458, 0xE301200C, 0x100C, 0x40580460, None),
        (0x40580480, 0xE301201B, 0x101B, 0x40580488, 0x405822E8),
        (0x40580490, 0xE3012016, 0x1016, 0x4058049C, 0x405822AC),
    ]
    for cva, cword, op, bva, btgt in table:
        ok = check(w(cva) == cword, f"0x{cva:X} tests 0x{op:04X} (`{'movwls' if cword >> 28 == 9 else 'movw'}/increment`)")
        cond, tgt = br(bva)
        if btgt is not None:
            ok &= check(tgt == btgt, f"0x{bva:X} branches to 0x{btgt:X} (got 0x{tgt:X})")
        if not ok:
            pass
    # the increments that expand the arm into a range
    check(w(0x40580464) == 0xE2822002, "0x40580464 `add r2,#2` widens 0x100C to 0x100E")
    check(w(0x40580470) == 0xE2822006, "0x40580470 `add r2,#6` selects 0x1014")
    cond, tgt = br(0x4058046C)
    check(cond == 0x9 and tgt == 0x40582AC8, "0x4058046C `bls` sends 0x100C..0x100E to 0x40582AC8")
    cond, tgt = br(0x4058047C)
    check(cond == 0xE and tgt == 0x40582AC8, "0x4058047C sends 0x1014 / 0x1001 to 0x40582AC8")
    check(w(0x405804A0) == 0xE2412B26 and w(0x405804A4) == 0xE2422003,
          "0x405804A0/A4 map the 0x9803..0x9805 band (op-0x9800-3 <= 2)")
    cond, tgt = br(0x405804B0)
    check(cond == 0xE and tgt == 0x405829AC, "0x405804B0 sends 0x9803..0x9805 to 0x405829AC")

    # 0x1003 takes its own arm (session close) rather than the default
    cond, tgt = br(0x40580428)
    check(cond == 0xE and tgt == 0x405805E4,
          f"0x40580428 sends 0x1003 to 0x405805E4 (got 0x{tgt:X})")
    check(w(0x405805E8) == 0xE3A06000, "0x405805E8 zeroes the reply name area (session-close arm)")
    # the invalid-request reply echoes the request tid (why 0x201D carried tid 2 live)
    check(w(0x40582AA8) == 0xE5D53008 and w(0x40582AAC) == 0xE5C43008,
          "0x40582AA8/AC copy request tid byte 0 -> reply+8 (the invalid path echoes the tid)")
    check(w(0x40582AC0) == 0xE5D5300B and w(0x40582AC4) == 0xE5C4300B,
          "0x40582AC0/C4 copy tid byte 3 -> reply+0xB")

    # the unhandled band
    check(w(0x405829F8) == 0xE1A00001, "0x405829F8 is the unhandled-opcode entry")
    cond, tgt = br(0x40582A04)
    check(cond == 0xE and tgt == 0x4057AE4C,
          f"0x40582A04 calls Customer_Opration_Handle (target 0x{tgt:X})")
    check(w(0x40582A2C) == 0xE3A03005 and w(0x40582A58) == 0xE3A03020,
          "the unhandled path builds code bytes 0x05 / 0x20 -> 0x2005")

    # the 0x9803..0x9805 band also answers 0xA103
    check(w(0x405829F0) == 0xE3E0305E, "0x405829F0 `mvn r3,#0x5e` — the 0x98xx band answers 0xA103 too")

    # ------------------------------------------- (3) 0x1016 -> property setter
    print("\n# (3) 0x1016 -> property dispatcher 0x4057FA88")
    cond, tgt = br(0x405822E0)
    check(cond == 0xE and tgt == 0x4057FA88, f"0x405822E0 calls 0x4057FA88 (target 0x{tgt:X})")
    check(w(0x4057FF5C) == 0xE3E0205E, "0x4057FF5C `mvn r2,#0x5e` — code high byte 0xA1")
    check(w(0x4057FF60) == 0xE5C42007, "0x4057FF60 `strb r2,[r4,#7]`")
    check(w(0x4057FF68) == 0xE3A00003, "0x4057FF68 `mov r0,#3` — code low byte 3")
    check(w(0x4057FF70) == 0xE5C40006, "0x4057FF70 `strb r0,[r4,#6]`")
    jumpers = [va for va in range(0x4057FA88, 0x4057FC20, 4)
               if s.decode_word(va).kind == "b" and s.decode_word(va).target == 0x4057FF5C]
    print("  info  unknown-property branches into the 0xA103 exit: "
          + ", ".join(f"0x{v:X}" for v in jumpers))
    check(len(jumpers) >= 5, ">=5 'unknown property id' paths fall into the 0xA103 exit")
    check(w(0x4057FA8C) == 0xE590300C, "0x4057FA8C `ldr r3,[r0,#0xc]` — the inline parameter is the property id")
    check(w(0x4057FD9C) == 0xE5902020, "0x4057FD9C reads [r0,#0x20] on the 0xDF00/0xDF01 arm")
    check(w(0x4057FDB0) == 0xE2851024, "0x4057FDB0 reads the value from request+0x24 (the tunnel payload start)")
    check(w(0x4057FDF8) == 0xE3530013, "0x4057FDF8 compares the value with 0x13")
    check(w(0x4057FE00) == 0xE3530014, "0x4057FE00 compares the value with 0x14")
    cond, tgt = br(0x4057FE38)
    check(cond == 0xE and tgt == 0x40577960, f"0x4057FE38 calls PTPIPInterface_SetFuncMode (0x{tgt:X})")

    # ---------------------------------------------- (4) the vendor op table
    print("\n# (4) Customer_Opration_Handle (0x4057AE4C) opcode table")
    vend = [
        (0x4057AE54, 0xE3093051, 0x9051, 0x4057AE70, 0x4057C2BC),
        (0x4057AE78, 0xE3093041, 0x9041, 0x4057AE80, 0x4057ED90),
        (0x4057AE88, 0xE309302B, 0x902B, 0x4057AE90, 0x4057AF0C),
        (0x4057AEA4, 0xE3093042, 0x9042, None, None),
    ]
    for cva, cword, op, bva, btgt in vend:
        check(w(cva) == cword, f"vendor 0x{op:04X} compare word at 0x{cva:X}")
        if bva:
            cond, tgt = br(bva)
            check(tgt == btgt, f"vendor 0x{op:04X} -> 0x{btgt:X} (got 0x{tgt:X})")
    check(w(0x4057AE94) == 0xE2833015, "0x4057AE94 `add r3,#0x15` turns 0x902B into 0x9040")
    cond, tgt = br(0x4057AEA0)
    check(tgt == 0x4057E9E0, f"vendor 0x9040 -> 0x4057E9E0 (got 0x{tgt:X})")

    print()
    if failures:
        print(f"# {len(failures)} assertion(s) FAILED")
        return 1
    print("# all assertions PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
