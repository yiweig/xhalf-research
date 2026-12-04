#!/usr/bin/env python3
"""T-310 section 3: is there a path from 0x4000F270 to the flash ISP?

The claim under audit is not only "which branch is taken" but "the default
D:\\firmware.brn does not reach the flash ISP".  This section censuses every
static reference to the ISP address in the whole UPD slice, then checks the
generic loader 0x4000F270 and its direct calls for any such reference.

Read-only.  No prior audit/task script is imported.
Runs: python3 -I -B research/audits/t310_noisp.py
"""
import hashlib
import os
import re
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
from capstone import arm as A

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
UPD = os.path.join(REPO, "firmware", "extracted", "2.00",
                   "updater_0x000200-0x0A2C00.bin")
UPD_SHA256 = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
UPD_SIZE = 666112
BASE = 0x40000000

ISP = 0x4000FC70
ISP_TAIL = 0x400172AC
GEN = 0x4000F270

MD = Cs(CS_ARCH_ARM, CS_MODE_ARM)
MD.detail = True


def load():
    with open(UPD, "rb") as f:
        d = f.read()
    assert len(d) == UPD_SIZE
    assert hashlib.sha256(d).hexdigest() == UPD_SHA256
    return d


def word(d, va):
    return struct.unpack_from("<I", d, va - BASE)[0]


def cstr(d, va):
    o = va - BASE
    e = d.index(b"\x00", o)
    return d[o:e]


def one(d, va):
    try:
        return next(MD.disasm(d[va - BASE:va - BASE + 4], va))
    except StopIteration:
        return None


def branch_target(ins):
    if ins.mnemonic in ("b", "bl", "blx") and ins.op_str.startswith("#"):
        try:
            return int(ins.op_str[1:], 16)
        except ValueError:
            return None
    return None


def literal_addr(ins):
    if ins.mnemonic in ("ldr", "ldrb", "ldrh", "ldrsb", "ldrsh") \
            and len(ins.operands) >= 2 \
            and ins.operands[1].type == A.ARM_OP_MEM \
            and ins.operands[1].mem.base == A.ARM_REG_PC:
        return (ins.address + 8 + ins.operands[1].mem.disp) & 0xFFFFFFFF
    return None


def census(d, target, literal_targets=None):
    """Per-word scan.  Returns branch hits and literal hits."""
    branches = []
    literals = []
    immediates = []
    for off in range(0, len(d) - 3, 4):
        va = BASE + off
        ins = one(d, va)
        if ins is None:
            continue
        t = branch_target(ins)
        if t == target:
            branches.append((va, ins.mnemonic, ins.op_str))
        la = literal_addr(ins)
        if la is not None and 0 <= la - BASE < len(d) - 3:
            v = word(d, la)
            if v == target:
                literals.append((va, ins.mnemonic, ins.op_str, la))
        if f"#0x{target & 0xFFFFFFFF:x}" in ins.op_str:
            immediates.append((va, ins.mnemonic, ins.op_str))
    return branches, literals, immediates


def main():
    print("T-310 section 3: static references to the card ISP 0x4000FC70")
    print("=" * 72)
    d = load()
    print(f"input sha256 {UPD_SHA256}  size {len(d)}")
    print()

    # --- 1. whole-slice census ----------------------------------------
    print("1. Whole-slice reference census (per aligned word, Capstone 5.0.7)")
    for target, label in ((ISP, "ISP 0x4000FC70"),
                          (ISP_TAIL, "ISP tail 0x400172AC"),
                          (GEN, "generic loader 0x4000F270")):
        br, lit, imm = census(d, target)
        print(f"  {label}:")
        print(f"    branch/call sites: {[(f'0x{a:08X}', m, o) for a, m, o in br]}")
        print(f"    literal-word loads: {[(f'0x{a:08X}', m, o, f'0x{l:08X}') for a, m, o, l in lit]}")
        print(f"    immediate mentions : {[(f'0x{a:08X}', m, o) for a, m, o in imm]}")
    print()

    # --- 2. negative and planted controls -----------------------------
    print("2. Controls")
    absent = 0x4000FC74
    br, lit, imm = census(d, absent)
    print(f"  absent target 0x{absent:08X}: {len(br)} branches, "
          f"{len(lit)} literals, {len(imm)} immediates")
    planted = bytearray(d)
    # Plant a B 0x4000FC70 at an aligned, executable-looking offset: 0x40007000.
    off = 0x7000
    # A32 B: cond=AL (0xE), 1010, imm24 = (target-(addr+8))>>2
    delta = (ISP - (BASE + off + 8)) >> 2
    planted[off:off + 4] = struct.pack("<I", 0xEA000000 | (delta & 0xFFFFFF))
    pbr, _, _ = census(bytes(planted), ISP)
    detected = any(a == BASE + off for a, _, _ in pbr)
    print(f"  planted B 0x4000FC70 at 0x{BASE + off:08X}: "
          f"{'DETECTED' if detected else 'MISSED'} "
          f"({[f'0x{a:08X}' for a, _, _ in pbr]})")
    print()

    # --- 3. the generic loader's own body -----------------------------
    print("3. Generic loader 0x4000F270: direct calls and indirect calls")
    start, end = 0x4000F270, 0x4000FBE8
    direct = []
    indirect = []
    for ins in MD.disasm(d[start - BASE:end - BASE], start):
        t = branch_target(ins)
        if ins.mnemonic in ("bl", "b") and t is not None:
            direct.append((ins.address, ins.mnemonic, t))
        if ins.mnemonic in ("blx", "bx") and ins.op_str and not ins.op_str.startswith("#"):
            indirect.append((ins.address, ins.mnemonic, ins.op_str))
    calls = [x for x in direct if x[1] == "bl"]
    print(f"  instructions decoded: {sum(1 for _ in MD.disasm(d[start-BASE:end-BASE], start))}")
    print(f"  direct BL sites: {len(calls)}")
    bad = [x for x in calls if x[2] in (ISP, ISP_TAIL)]
    print(f"  direct BL to ISP/ISP-tail: {[(f'0x{a:08X}', t) for a, _, t in bad]}")
    print(f"  direct B/tail sites: {len([x for x in direct if x[1] == 'b'])}")
    badb = [x for x in direct if x[1] == "b" and x[2] in (ISP, ISP_TAIL)]
    print(f"  direct B to ISP/ISP-tail: {[(f'0x{a:08X}', t) for a, _, t in badb]}")
    print(f"  indirect blx/bx sites: {len(indirect)}")
    print(f"    {[(f'0x{a:08X}', m, o) for a, m, o in indirect]}")
    # Show the source register for every indirect call.
    print("  source of each indirect call (preceding 3 instructions):")
    for a, m, o in indirect:
        win = list(MD.disasm(d[a - 12 - BASE:a - BASE], a - 12))
        print(f"    0x{a:08X} {m} {o} <- "
              + " | ".join(f"0x{i.address:08X} {i.mnemonic} {i.op_str}" for i in win))
    print()

    # --- 4. no literal or formed address anywhere ---------------------
    print("4. Address formation census for 0x4000FC70 (whole slice)")
    movw = []
    adr = []
    for off in range(0, len(d) - 3, 4):
        ins = one(d, BASE + off)
        if ins is None:
            continue
        if ins.mnemonic in ("movw", "movt"):
            m = re.search(r"#(0x[0-9a-f]+)", ins.op_str)
            if m and int(m.group(1), 16) in (0xFC70, 0x72AC):
                movw.append((ins.address, ins.mnemonic, ins.op_str))
        if ins.mnemonic in ("add", "sub", "adr") and "pc" in ins.op_str:
            adr.append((ins.address, ins.mnemonic, ins.op_str))
    print(f"  MOVW/MOVT with immediate 0xFC70 or 0x72AC: {movw}")
    print(f"  PC-relative add/sub/adr: "
          f"{[(f'0x{a:08X}', m, o) for a, m, o in adr]}")
    print()

    # --- 5. the two ISP references and their contexts -----------------
    print("5. The two ISP code references")
    for a, m, o in census(d, ISP)[0]:
        print(f"  site 0x{a:08X}: {m} {o}")
        win = list(MD.disasm(d[a - 16 - BASE:a + 12 - BASE], a - 16))
        print("    context: " + " | ".join(
            f"0x{i.address:08X} {i.mnemonic} {i.op_str}" for i in win))
    print()

    # --- 6. identity chain --------------------------------------------
    print("6. Identity chain of the two destinations")
    print("  ISP entry 0x4000FC70:")
    for ins in MD.disasm(d[ISP - BASE:ISP - BASE + 0x40], ISP):
        print(f"    0x{ins.address:08X}: {ins.bytes.hex():8s} {ins.mnemonic:8s} {ins.op_str}")
    print("  0x400172AC head:")
    for ins in MD.disasm(d[ISP_TAIL - BASE:ISP_TAIL - BASE + 0x30], ISP_TAIL):
        print(f"    0x{ins.address:08X}: {ins.bytes.hex():8s} {ins.mnemonic:8s} {ins.op_str}")
    print("  parser 0x40016758 magic strings:")
    for a in (0x400944FC, 0x4009450B):
        print(f"    0x{a:08X}: {cstr(d, a)!r}")
    print("  literal pool 0x40016BFC/0x40016C04:")
    for a in (0x40016BFC, 0x40016C00, 0x40016C04):
        print(f"    0x{a:08X}: 0x{word(d, a):08X}")
    print()

    # --- 7. dynamic handoff -------------------------------------------
    print("7. The generic loader's dynamic handoff")
    print("  0x4001219C head (boot task):")
    for ins in MD.disasm(d[0x4001219C - BASE:0x4001219C - BASE + 0x20], 0x4001219C):
        print(f"    0x{ins.address:08X}: {ins.bytes.hex():8s} {ins.mnemonic:8s} {ins.op_str}")
    print("  handoff site:")
    for ins in MD.disasm(d[0x40012340 - BASE:0x40012370 - BASE], 0x40012340):
        print(f"    0x{ins.address:08X}: {ins.bytes.hex():8s} {ins.mnemonic:8s} {ins.op_str}")
    print("  r6 is the caller's r1 (mov r6,r1 at 0x400121A8), i.e. the")
    print("  loaded image's entry argument, not a code-address constant.")
    print()

    # --- 8. strings ----------------------------------------------------
    print("8. String anchors")
    for va in (0x4008F105, 0x4008F0BC, 0x4008F0CA, 0x4008F0F3, 0x4008F044):
        print(f"  0x{va:08X}: {cstr(d, va)!r}")
    print()

    print("RESULT:")
    ok = (len(census(d, ISP)[0]) == 2
          and len(census(d, ISP)[1]) == 0
          and not bad and not badb and not movw)
    print("  PASS" if ok else "  FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
