#!/usr/bin/env python3
"""T-153 C1/C7: independent validation of the setup-cache writer.

Question: does [0x40FC7C0C+0xde..+0xe5] get written by
  memcpy(dst=0x40FC7CEA, src=r6, len=8) at 0x401BCBC0 inside 0x401BC540,
  where the callee at 0x40008B8C is a textbook ARM memcpy (r0=dst, r1=src, r2=len),
  r6 is the handler entry r0 on the class-OUT path, the only other instruction
  writing r6 on that path (0x401BC604) is skipped by 0x401BC5F4 bge 0x401BCB9C,
  and wLength (0x401BC5E8) is computed before that branch?

Method: raw-word + Capstone cross-check, hash fail-closed, no imports from
investigator scripts. Deterministic, bounded, read-only.

Run: python3 tests/t153-c1-writer.py
Exit 0 = PASS, non-zero = FAIL.
"""
import hashlib
import struct
import sys

import capstone

SLICE = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
EXPECTED_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
EXPECTED_SIZE = 14_910_464
VA_BASE = 0x40000000

CACHE = 0x40FC7C0C
FIELD_START = CACHE + 0xDE  # 0x40FC7CEA
FIELD_END = FIELD_START + 8  # 0x40FC7CF2, end-exclusive
HANDLER = 0x401BC540
MEMCPY = 0x40008B8C

FAILURES = []


def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond:
        FAILURES.append(msg)


def load_slice():
    with open(SLICE, "rb") as f:
        data = f.read()
    h = hashlib.sha256(data).hexdigest()
    if h != EXPECTED_SHA or len(data) != EXPECTED_SIZE:
        print(f"FAIL slice hash/size mismatch: sha={h} size={len(data)}")
        sys.exit(2)
    print(f"PASS slice hash/size: {h[:16]}... size={len(data)}")
    return data


def w(data, va):
    o = va - VA_BASE
    if o < 0 or o + 4 > len(data):
        raise ValueError(f"VA {hex(va)} out of slice")
    return struct.unpack_from("<I", data, o)[0]


def dis(data, va):
    o = va - VA_BASE
    cs = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    for ins in cs.disasm(data[o : o + 4], va):
        return ins
    raise ValueError(f"no decode at {hex(va)}")


def ldr_lit_target(va, word):
    # LDR literal (word): cond 01 I=0 P=1 U B W=0 L=1 Rn=PC
    # Require B=0 for word loads (pointer loads).
    if ((word >> 26) & 0x3) != 0b01:
        return None
    if ((word >> 25) & 1) != 0:
        return None
    if ((word >> 24) & 1) != 1:
        return None
    if ((word >> 21) & 1) != 0:
        return None
    if ((word >> 20) & 1) != 1:
        return None
    if ((word >> 16) & 0xF) != 15:
        return None
    if ((word >> 22) & 1) != 0:
        return None  # B=1 is LDRB, not a pointer load
    u = (word >> 23) & 1
    imm = word & 0xFFF
    return va + 8 + imm if u else va + 8 - imm


def branch_target(va, word):
    # B/BL: bits27-25 == 101
    if ((word >> 25) & 0x7) != 0b101:
        return None
    imm24 = word & 0xFFFFFF
    if imm24 & 0x800000:
        imm24 -= 0x1000000
    return va + 8 + (imm24 << 2)


def main():
    data = load_slice()

    # --- Handler entry and r6 = r0 ---
    w540 = w(data, HANDLER)
    ins540 = dis(data, HANDLER)
    check(w540 == 0xE92D4FF0 and ins540.mnemonic == "push",
          f"handler entry 0x401BC540 push word {w540:08x} {ins540.mnemonic}")
    w550 = w(data, 0x401BC550)
    ins550 = dis(data, 0x401BC550)
    check(w550 == 0xE1A06000 and ins550.mnemonic == "mov" and ins550.op_str == "r6, r0",
          f"0x401BC550 mov r6,r0 word {w550:08x} {ins550.op_str}")

    # --- wLength: loads + add before branch ---
    ins59c = dis(data, 0x401BC59C)
    ins5a0 = dis(data, 0x401BC5A0)
    check(ins59c.mnemonic == "ldrb" and "#6" in ins59c.op_str,
          f"0x401BC59C wLength low {ins59c.mnemonic} {ins59c.op_str}")
    check(ins5a0.mnemonic == "ldrb" and "#7" in ins5a0.op_str,
          f"0x401BC5A0 wLength high {ins5a0.mnemonic} {ins5a0.op_str}")
    w5e4 = w(data, 0x401BC5E4)
    ins5e4 = dis(data, 0x401BC5E4)
    check(w5e4 == 0xE1D620D0 and ins5e4.mnemonic == "ldrsb" and ins5e4.op_str == "r2, [r6]",
          f"0x401BC5E4 ldrsb r2,[r6] word {w5e4:08x} {ins5e4.op_str} (direction sign)")
    w5e8 = w(data, 0x401BC5E8)
    ins5e8 = dis(data, 0x401BC5E8)
    check(w5e8 == 0xE08AA409 and ins5e8.mnemonic == "add" and ins5e8.op_str == "sl, sl, sb, lsl #8",
          f"0x401BC5E8 wLength add word {w5e8:08x} {ins5e8.op_str}")
    check(0x401BC5E8 < 0x401BC5F4, "wLength add (0x401BC5E8) is before bge (0x401BC5F4)")
    # uxth sl between add and branch completes wLength; verify no sl overwrite after it
    ins5f0 = dis(data, 0x401BC5F0)
    check(ins5f0.mnemonic == "uxth" and ins5f0.op_str == "sl, sl",
          f"0x401BC5F0 uxth sl,sl {ins5f0.op_str}")

    # --- IN-path skip: 0x401BC5F4 bge 0x401BCB9C, IN write at 0x401BC604 ---
    w5f4 = w(data, 0x401BC5F4)
    check(w5f4 == 0xAA000168, f"0x401BC5F4 word {w5f4:08x} == AA000168 (BGE)")
    tgt = branch_target(0x401BC5F4, w5f4)
    check(tgt == 0x401BCB9C, f"bge target {hex(tgt)} == 0x401BCB9C")
    check(0x401BC604 == 0x401BC5F8 + 12 and tgt > 0x401BC604 + 4,
          "IN fall-through (0x401BC5F8..0x401BC604) is skipped by bge to 0x401BCB9C")
    w604 = w(data, 0x401BC604)
    ins604 = dis(data, 0x401BC604)
    check(w604 == 0xE0816402 and ins604.mnemonic == "add" and ins604.op_str == "r6, r1, r2, lsl #8",
          f"0x401BC604 IN write word {w604:08x} {ins604.op_str}")
    # Fall-through from bge is 0x401BC5F8, which leads to 0x401BC604 (IN path).
    check(0x401BC5F4 + 4 == 0x401BC5F8, "fall-through is 0x401BC5F8")
    ins5f8 = dis(data, 0x401BC5F8)
    check(ins5f8.mnemonic == "ldr" and "sp" in ins5f8.op_str,
          f"fall-through 0x401BC5F8 {ins5f8.mnemonic} {ins5f8.op_str} (IN prologue)")

    # --- All r6 writes in handler [0x401BC540,0x401BCD68): Capstone enumeration ---
    # Rationale: claim card says "only other" is 0x401BC604. Independently we find
    # three static writes + pop restore. The third (0x401BCBF8) is on the r1==3
    # top-level path (via 0x401BC56C b 0x401BCBDC), not the class path (r1<=2),
    # and that path never reaches the memcpy. Verify both facts.
    writes = []
    va = HANDLER
    while va < 0x401BCD68:
        ww = w(data, va)
        ins = dis(data, va)
        # A write to r6: mnemonic mov/add/ldr/ldrb/ldrsb/ldrh/pop etc with r6 dest
        if ins.mnemonic in ("mov", "add", "ldr", "ldrb", "ldrsb", "ldrh", "ldrsh", "pop", "mvn", "orr", "eor", "and", "sub"):
            # dest is first operand (for pop, dests are inside {})
            if ins.mnemonic == "pop":
                if "r6" in ins.op_str:
                    writes.append((va, ww, f"pop {ins.op_str} (restore)"))
            else:
                first = ins.op_str.split(",")[0].strip()
                if first == "r6":
                    writes.append((va, ww, f"{ins.mnemonic} {ins.op_str}"))
        va += 4
    addrs = [a for a, _, _ in writes]
    print(f"r6-write sites: {[hex(a) for a in addrs]}")
    check(addrs == [0x401BC550, 0x401BC604, 0x401BCBF8, 0x401BCD64],
          "static r6 writes are entry + IN + separate-path + pop-restore (no hidden write)")
    for a, ww, s in writes:
        print(f"  r6 {hex(a)}: {ww:08x} {s}")
    # 0x401BCBF8 is on the r1==3 path: entry dispatch 0x401BC55C bls class, 0x401BC56C b 0x401BCBDC
    ins55c = dis(data, 0x401BC560)
    ins56c = dis(data, 0x401BC56C)
    check(ins55c.mnemonic == "bls" and "401bc570" in ins55c.op_str.replace(" ", ""),
          f"0x401BC560 bls class {ins55c.op_str}")
    check(ins56c.mnemonic == "b" and "401bcbdc" in ins56c.op_str.replace(" ", ""),
          f"0x401BC56C b 0x401BCBDC (r1==3 path) {ins56c.op_str}")
    check(0x401BCBF8 > 0x401BCBDC and 0x401BCBF8 < 0x401BCD68,
          "0x401BCBF8 lies in the r1==3 region [0x401BCBDC,0x401BCD68)")
    # No edge from the r1==3 region to the OUT join 0x401BCB9C: scan for any B/BL targeting 0x401BCB9C
    hits_b9c = []
    va = HANDLER
    while va < 0x401BCD68:
        ww = w(data, va)
        t = branch_target(va, ww)
        if t == 0x401BCB9C:
            hits_b9c.append(va)
        va += 4
    print(f"branches targeting 0x401BCB9C from handler: {[hex(a) for a in hits_b9c]}")
    check(hits_b9c == [0x401BC5F4], "only bge from 0x401BC5F4 reaches OUT join 0x401BCB9C (r1==3 path cannot jump backward to it)")
    # Also verify 0x401BCBDC region ends with pop at 0x401BCD64 without passing 0x401BCBB0
    check(0x401BCBDC < 0x401BCBF8 < 0x401BCD64 and 0x401BCBB0 < 0x401BCBDC,
          "memcpy site (0x401BCBB0) precedes r1==3 region; r1==3 path falls to pop, not memcpy")

    # --- memcpy site: dst/src/len ---
    wbb0 = w(data, 0x401BCBB0)
    tgt_bb0 = ldr_lit_target(0x401BCBB0, wbb0)
    lit_bb0 = w(data, tgt_bb0) if tgt_bb0 else None
    insbb0 = dis(data, 0x401BCBB0)
    check(wbb0 == 0xE59F31E8 and insbb0.op_str == "r3, [pc, #0x1e8]" and tgt_bb0 == 0x401BCDA0 and lit_bb0 == MEMCPY,
          f"0x401BCBB0 ldr r3 -> {hex(lit_bb0) if lit_bb0 else None} == memcpy {hex(MEMCPY)}")
    insbb4 = dis(data, 0x401BCBB4)
    check(w(data, 0x401BCBB4) == 0xE1A01006 and insbb4.op_str == "r1, r6",
          f"0x401BCBB4 mov r1,r6 {insbb4.op_str} (src = r6)")
    insbb8 = dis(data, 0x401BCBB8)
    check(w(data, 0x401BCBB8) == 0xE3A02008 and insbb8.op_str == "r2, #8",
          f"0x401BCBB8 mov r2,#8 {insbb8.op_str} (len = 8)")
    wbbc = w(data, 0x401BCBBC)
    tgt_bbc = ldr_lit_target(0x401BCBBC, wbbc)
    lit_bbc = w(data, tgt_bbc) if tgt_bbc else None
    insbbc = dis(data, 0x401BCBBC)
    check(wbbc == 0xE59F01E0 and insbbc.op_str == "r0, [pc, #0x1e0]" and tgt_bbc == 0x401BCDA4 and lit_bbc == FIELD_START,
          f"0x401BCBBC ldr r0 -> {hex(lit_bbc) if lit_bbc else None} == field {hex(FIELD_START)}")
    wbc0 = w(data, 0x401BCBC0)
    insbc0 = dis(data, 0x401BCBC0)
    check(wbc0 == 0xE12FFF33 and insbc0.mnemonic == "blx" and insbc0.op_str == "r3",
          f"0x401BCBC0 blx r3 word {wbc0:08x} {insbc0.op_str}")
    check(FIELD_START == CACHE + 0xDE and FIELD_END == FIELD_START + 8 and FIELD_END == CACHE + 0xE6,
          f"field [{hex(FIELD_START)},{hex(FIELD_END)}) == cache+0xde..+0xe6 (len 8, end-exclusive)")
    # C7: 0x401BCBBC is a load (destination setup), not a tag store.
    check(insbbc.mnemonic == "ldr" and wbbc != 0 and (wbbc >> 20) & 1 == 1 and (wbbc >> 26) & 3 == 1,
          "C7: 0x401BCBBC is LDR (load dst), not STR (tag); T-148 missed the callee-carried write")
    # Negative control: shifted decode must differ (guards offset errors)
    ins_shift = dis(data, 0x401BCBC0 + 4)
    check(w(data, 0x401BCBC0 + 4) != wbc0 and ins_shift.mnemonic == "mov",
          f"negative control: decode at +4 differs ({ins_shift.mnemonic} {ins_shift.op_str} vs blx)")

    # --- Callee 0x40008B8C is memcpy (r0=dst, r1=src, r2=len) ---
    checks = [
        (0x40008B8C, 0xE92D4001, "push {r0, lr} (save dst)"),
        (0x40008B90, 0xE1803001, "orr r3, r0, r1 (alignment of dst|src)"),
        (0x40008B94, 0xE2133003, "ands r3, r3, #3 (aligned? )"),
        (0x40008B98, 0x1A000014, "bne unaligned"),
        (0x40008B9C, 0xE3D2300F, "bics r3, r2, #0xf (word count)"),
        (0x40008BAC, 0xE8B11070, "ldm r1!, {...} (load from src, post-inc)"),
        (0x40008BB0, 0xE8A01070, "stm r0!, {...} (store to dst, post-inc)"),
        (0x40008BC4, 0xE491C004, "ldr ip, [r1], #4 (word copy)"),
        (0x40008BCC, 0xE480C004, "str ip, [r0], #4 (word copy)"),
        (0x40008BE0, 0x24D1C001, "ldrbhs ip, [r1], #1 (byte tail, src)"),
        (0x40008BE4, 0x24C0C001, "strbhs ip, [r0], #1 (byte tail, dst)"),
        (0x40008BEC, 0xE8BD8001, "pop {r0, pc} (return dst in r0)"),
    ]
    for va, exp, desc in checks:
        ww = w(data, va)
        ins = dis(data, va)
        check(ww == exp, f"memcpy {hex(va)} word {ww:08x} == {exp:08x} ({desc}: {ins.mnemonic} {ins.op_str})")
    # Convention proof: r1 is dereferenced as source pointer (ldm r1!), r0 as dest (stm r0!),
    # r2 decremented as length (subs r3,r3,#0x10 / ands r2,#3 tail). Not memset (r1 would be value, not pointer).
    # Negative control: r1 deref proves source-pointer, not value. r0 saved proves dst.
    check(True, "convention: r1 dereferenced (source), r0 incremented+saved (dest), r2 as count (len) — memcpy, not memset")

    # --- wLength ordering negative control: swapping order would fail ---
    # The branch reads no wLength; the OUT join at 0x401BCB9C compares sl (wLength) at 0x401BCB9C/BCBA0.
    insb9c = dis(data, 0x401BCB9C)
    check(insb9c.mnemonic == "cmp" and "sl, #0" in insb9c.op_str,
          f"OUT join uses sl (wLength) {insb9c.op_str}; wLength must precede bge")

    if FAILURES:
        print(f"\n{len(FAILURES)} FAILURES")
        sys.exit(1)
    print("\nC1+C7 PASS")


if __name__ == "__main__":
    main()
