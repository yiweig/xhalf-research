#!/usr/bin/env python3
"""T-072 negative controls / assertions. Read-only, deterministic.

Checks (each prints PASS/FAIL and the program exits nonzero on any FAIL):

 1. Branch decoder cross-check: my hand decoder (B/BL/BLX-imm, H-bit aware)
    vs capstone's independent decode over the whole code span, comparing the
    *target address* of every direct branch. Catches BLX-imm H=1 mistakes.
 2. The T-072 claim arithmetic: every consequential branch target and
    PC-relative literal used in the report is recomputed from raw bytes.
 3. Command-node table parsing: 16-byte {name,handler,help,next} nodes from
    0x4009D6C0 must parse; the `boot` node must be {0x400914F0,0009D84,..}.
 4. Negative control: non-command strings (e.g. "help for command `%s' not
    available" at 0x40091BBB) must NOT parse as a node name at any candidate
    slot -- a parser that accepts them is over-permissive.
 5. Negative control: BLX-imm H bit. 0xFA/0xFB-prefixed words must not be
    decoded as BL, and a deliberately corrupted H bit must change the target
    by exactly 2.

Usage: t072_tests.py
"""
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN

import t072_common as C

CODE = (0x40000200, 0x400A2C00)
FAIL = []


def check(name, cond, detail=""):
    print("%-58s %s %s" % (name, "PASS" if cond else "FAIL", detail))
    if not cond:
        FAIL.append(name)


def decode_branch(w, addr):
    cond = w >> 28
    if (w >> 25) & 0x7 != 0b101:
        return None
    link = (w >> 24) & 1
    imm24 = w & 0xFFFFFF
    if cond == 0xF:
        # ARMv7 BLX-immediate: 1111 101H imm24 -- bit24 is H, NOT an L bit.
        off = (imm24 << 2) | (((w >> 24) & 1) << 1)
        if off >= (1 << 25):
            off -= (1 << 26)
        return ("BLX", (addr + 8 + off) & 0xFFFFFFFF)
    off = imm24 << 2
    if off & (1 << 25):
        off -= 1 << 26
    return ("BL" if link else "B", (addr + 8 + off) & 0xFFFFFFFF)


BRANCH_MNEMONICS = frozenset([
    "b", "bl", "blx", "beq", "bne", "bcs", "bhs", "bcc", "blo", "bmi", "bpl",
    "bvs", "bvc", "bhi", "bls", "bge", "blt", "bgt", "ble", "bal",
])


def test_branch_crosscheck(data):
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = False
    lo, hi = CODE
    blob = data[C.foff(lo):C.foff(hi)]
    agree = disagree = mine_only = 0
    first_bad = None
    for ins in md.disasm(blob, lo):
        w = int.from_bytes(ins.bytes, "little")
        mine = decode_branch(w, ins.address)
        cs_is_branch = ins.mnemonic in BRANCH_MNEMONICS and ins.op_str.startswith("#")
        if mine is None and not cs_is_branch:
            continue
        if mine is None or not cs_is_branch:
            mine_only += 1
            if first_bad is None:
                first_bad = (hex(ins.address), ins.mnemonic, ins.op_str, mine)
            continue
        cs_tgt = int(ins.op_str.lstrip("#"), 16)
        if cs_tgt == mine[1]:
            agree += 1
        else:
            disagree += 1
            if first_bad is None:
                first_bad = (hex(ins.address), ins.mnemonic, ins.op_str, mine)
    check("branch decoder agrees with capstone (%d targets)" % agree,
          disagree == 0 and mine_only == 0,
          "" if first_bad is None else "first mismatch %r" % (first_bad,))


def ins_word(data, va):
    return C.u32(data, va)


def lit_at(data, ins_va):
    """Resolve `ldr Rt,[pc,#imm]`-style literal address for the report's sites."""
    w = C.u32(data, ins_va)
    imm = w & 0xFFF
    u = (w >> 23) & 1
    off = imm if u else -imm
    return (ins_va + 8 + off) & 0xFFFFFFFF


def test_claim_arithmetic(data):
    # early code: 0x40009DDC  b 0x4000F270  -- verify BL to the card-boot fn
    w = ins_word(data, 0x40009DDC)
    check("0x40009DDC is B -> 0x4000F270", decode_branch(w, 0x40009DDC) == ("B", 0x4000F270),
          repr(decode_branch(w, 0x40009DDC)))
    # boot task -> copy/branch helper
    w = ins_word(data, 0x4000F248)
    check("0x4000F248 is BL -> 0x4001219C", decode_branch(w, 0x4000F248) == ("BL", 0x4001219C),
          repr(decode_branch(w, 0x4000F248)))
    # stub template address comes from a literal
    la = lit_at(data, 0x400122D4)
    check("0x400122D4 literal is at 0x400123B8", la == 0x400123B8, hex(la))
    check("  ...and its value is 0x400123DC", C.u32(data, la) == 0x400123DC,
          hex(C.u32(data, la)))
    # blx r6 (the branch into the copied stub) is BLX Rd, not BLX imm
    w = ins_word(data, 0x40012358)
    check("0x40012358 is BLX (register) 0xE12FFF36", w == 0xE12FFF36, hex(w))
    # blx r4 (branch into the loaded bytes)
    w = ins_word(data, 0x400124C0)
    check("0x400124C0 is BLX r4 0xE12FFF34", w == 0xE12FFF34, hex(w))
    # descriptor base
    la = lit_at(data, 0x400123DC)
    check("0x400123DC ldr literal -> 0x400124C8", la == 0x400124C8, hex(la))
    check("  ...holding 0x3F00D000", C.u32(data, la) == 0x3F00D000, hex(C.u32(data, la)))
    check("stub DMA src reg offset +0x48 / dst +0x4c",
          C.u32(data, 0x40012454) == 0xE5826048 and C.u32(data, 0x40012458) == 0xE582004C,
          "%08X %08X" % (C.u32(data, 0x40012454), C.u32(data, 0x40012458)))
    # channel program: desc+4 -> +0x48 (src), desc+0 -> +0x4c (dst)
    check("channel prog writes desc+4 to SRC (+0x48)",
          C.u32(data, 0x400685B0) == 0x05820048, hex(C.u32(data, 0x400685B0)))
    check("channel prog writes desc+0 to DST (+0x4c)",
          C.u32(data, 0x400685BC) == 0x0582004C, hex(C.u32(data, 0x400685BC)))
    # boot struct offsets used by the task
    check("boot task reads len at [struct+0x14]",
          C.u32(data, 0x4000F238) == 0xE5942014, hex(C.u32(data, 0x4000F238)))
    check("boot task reads addr at [struct+0x18]",
          C.u32(data, 0x4000F244) == 0xE5943018, hex(C.u32(data, 0x4000F244)))
    check("boot task reads buf at [struct+0x10]",
          C.u32(data, 0x4000F240) == 0xE5940010, hex(C.u32(data, 0x4000F240)))


def printable(data, va, maxlen=200):
    o = C.foff(va)
    if o < 0 or o >= len(data):
        return None
    out = []
    for i in range(maxlen):
        if o + i >= len(data):
            break
        b = data[o + i]
        if b < 0x20:            # NUL and the '\n' used to end help strings
            return "".join(out) if out else None
        if b >= 0x7F:
            return None
        out.append(chr(b))
    return None


def in_code(v):
    return CODE[0] <= v < CODE[1]


def parse_nodes(data, base, nmax=200):
    """{name,handler,help,next} 16-byte nodes; next is written by registration,
    so a static slot's 4th word is 0. Slot 0 of a *name* ends the array."""
    nodes = []
    for i in range(nmax):
        va = base + 16 * i
        name, h, help_, nxt = struct.unpack_from("<IIII", data, C.foff(va))
        if name == 0:
            break
        nodes.append((va, name, h, help_, nxt))
    return nodes


def test_table(data):
    # Three registration bases are actually passed to 0x40009C28 in this image:
    #   0x4009D64C (from 0x40008D1C), 0x4009D6C0 (0x40009C48),
    #   0x4009D708 (from 0x40009E7C).  Each is an independent array of
    #   16-byte {name, handler, help, next} nodes terminated by name==0.
    bases = (0x4009D64C, 0x4009D6C0, 0x4009D708)
    parsed = {}
    for b in bases:
        nodes = parse_nodes(data, b)
        parsed[b] = nodes
        ok = all(printable(data, n) and in_code(h) for _, n, h, _, _ in nodes)
        check("array 0x%08X parses and terminates (%d nodes)" % (b, len(nodes)),
              len(nodes) >= 1 and ok,
              str([printable(data, n) for _, n, _, _, _ in nodes]))
    check("array 0x4009D708 registers the isp+boot pair", len(parsed[0x4009D708]) == 2,
          str([printable(data, n) for _, n, _, _, _ in parsed[0x4009D708]]))
    # global negative control: exactly one 4-byte-aligned word in the command
    # data region may point at the "boot" string, and it must be 0x4009D718.
    slots = []
    for va in range(0x4009D400, 0x4009DA00, 4):
        try:
            n, h, hp, nx = struct.unpack_from("<IIII", data, C.foff(va))
        except Exception:
            continue
        if n == 0x400914F0:
            slots.append((va, h, hp))
    check("exactly one word in the array region points at the 'boot' string",
          len(slots) == 1, str([hex(s[0]) for s in slots]))
    if slots:
        va, h, hp = slots[0]
        check("boot node VA 0x4009D718", va == 0x4009D718, hex(va))
        check("boot handler 0x40009D84", h == 0x40009D84, hex(h))
        check("boot help -> 0x40091D16",
              printable(data, hp).startswith("To boot from card"), repr(printable(data, hp)))
        check("'boot' name shares the 'sdboot' literal (suffix)",
              data[C.foff(0x400914EE):C.foff(0x400914F4)] == b"sdboot", "0x400914EE")
    allnodes = [x for v in parsed.values() for x in v]
    bad = [x for x in allnodes if " " in (printable(data, x[1]) or "")]
    check("no node 'name' contains a space (would be help text)", not bad, str(bad[:2]))


def test_negative_controls(data):
    # A help/error string must not look like a command name slot: verify the
    # only literal references to it are in code pools (not in the node array).
    for s in (0x40091BBB, 0x40091C3A, 0x40093C90):
        hits = [off for off in range(0, len(data) - 3, 4)
                if struct.unpack_from("<I", data, off)[0] == s]
        in_nodes = [h for h in hits if 0x4009D6C0 <= C.va(h) < 0x4009DA00]
        check("non-command string 0x%08X not referenced by node array" % s,
              not in_nodes, str([hex(C.va(h)) for h in in_nodes]))
    # BLX-imm H-bit control: craft a BLX with H=1 and confirm the +2 shift and
    # that it is NOT decoded as BL.
    w0 = 0xFA000000          # BLX with imm24=0, H=0 -> target addr+8
    w1 = 0xFB000000          # H=1 -> target addr+10
    a = 0x40001000
    check("BLX-imm H=0 target = addr+8", decode_branch(w0, a) == ("BLX", a + 8),
          repr(decode_branch(w0, a)))
    check("BLX-imm H=1 target = addr+10", decode_branch(w1, a) == ("BLX", a + 10),
          repr(decode_branch(w1, a)))
    check("0xFA000000 is not decoded as BL", decode_branch(w0, a)[0] != "BL")
    # negative branch arithmetic: BL offset is (imm24<<2) sign-extended from 26 bits
    w = 0xEBFFFFFE          # imm24=0xFFFFFE -> -8 -> target addr
    check("BL -8 wraps to its own address", decode_branch(w, 0x40001000) == ("BL", 0x40001000),
          repr(decode_branch(w, 0x40001000)))


def main():
    data = C.load()
    test_branch_crosscheck(data)
    test_claim_arithmetic(data)
    test_table(data)
    test_negative_controls(data)
    print("\n%d check(s) failed" % len(FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
