#!/usr/bin/env python3
"""T-044 read-only A32 disassembly / lookup helper for the 2.00 main app.

Every address is the PROVISIONAL link VA  (VA = 0x40000000 + slice offset).
f       = VA - 0x40000000                (slice-relative, 0..0xE383FF)
orig    = 0x8FE3D20 + f                  (absolute offset in FPUPDATE.DAT 2.00)
All ranges are end-exclusive [start, end).

Subcommands
  dis    <lo> <hi>              linear A32 disassembly
  calls  <lo> <hi>              only control transfers / pc writes / literal loads
  words  <lo> <hi>              raw little-endian words with VA/f/orig
  refs   <target> [lo hi]       literal-pool words equal to <target> (data scan)
  xref   <target> [lo hi]       LDR-literal sites whose pc-relative word == <target>
  str    <lo> <hi>              printable strings in range
  table  <base> <count> <stride> dump table entries as words

No writes; no execution. Exit 0 on success, 2 on argument/format error.
"""
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG, ARM_REG_PC

ROOT = "/Users/yiweigao/Code/scratch/xhalf-research"
APP = ROOT + "/firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
BASE = 0x40000000
ORIG = 0x8FE3D20
IMG_LEN = 0xE38400
EXPECT_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"

import hashlib

DATA = open(APP, "rb").read()
assert len(DATA) == IMG_LEN, hex(len(DATA))
assert hashlib.sha256(DATA).hexdigest() == EXPECT_SHA

md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
md.detail = True


def w(va):
    if va < BASE or va + 4 > BASE + IMG_LEN:
        raise ValueError("word address outside slice: 0x%08X" % va)
    return struct.unpack_from("<I", DATA, va - BASE)[0]


def line(i):
    off = i.address - BASE
    return "0x%08X f=0x%07X orig=0x%08X %s %-8s %s" % (
        i.address, off, ORIG + off, DATA[off:off + 4].hex(), i.mnemonic, i.op_str)


def dis(lo, hi):
    for i in md.disasm(DATA[lo - BASE:hi - BASE], lo):
        print(line(i))


def ldr_literal_target(i):
    """Return the VA of the literal word loaded by `ldr Rt,[pc,#imm]`, or None."""
    if i.mnemonic != "ldr" or len(i.operands) < 2:
        return None
    m = i.operands[1]
    if m.type != ARM_OP_MEM or m.mem.base != ARM_REG_PC:
        return None
    return i.address + 8 + m.mem.disp


def calls(lo, hi):
    for i in md.disasm(DATA[lo - BASE:hi - BASE], lo):
        m = i.mnemonic
        hit = m in ("b", "bl", "blx", "bx")
        if m in ("mov", "add") and "pc," in i.op_str:
            hit = True
        lit = ldr_literal_target(i)
        if lit is not None:
            hit = True
        if hit:
            extra = "   ; -> 0x%08X = 0x%08X" % (lit, w(lit)) if lit is not None else ""
            print(line(i) + extra)


def words(lo, hi):
    for a in range(lo, hi, 4):
        off = a - BASE
        print("0x%08X f=0x%07X orig=0x%08X %08X" % (a, off, ORIG + off, w(a)))


def refs(target, lo=BASE, hi=BASE + IMG_LEN):
    print("literal words == 0x%08X in [0x%08X,0x%08X)" % (target, lo, hi))
    for a in range(lo & ~3, hi, 4):
        if w(a) == target:
            off = a - BASE
            print("  0x%08X f=0x%07X orig=0x%08X" % (a, off, ORIG + off))


def xref(target, lo=BASE, hi=BASE + IMG_LEN):
    print("ldr-literal sites whose slot holds 0x%08X in [0x%08X,0x%08X)" % (target, lo, hi))
    for i in md.disasm(DATA[lo - BASE:hi - BASE], lo):
        lit = ldr_literal_target(i)
        if lit is not None and BASE <= lit < BASE + IMG_LEN and w(lit) == target:
            print(line(i) + "   ; slot 0x%08X" % lit)


def strings(lo, hi):
    blob = DATA[lo - BASE:hi - BASE]
    cur, start = b"", 0
    for k, b in enumerate(blob + b"\x00"):
        if 32 <= b < 127:
            if not cur:
                start = k
            cur += bytes([b])
        else:
            if len(cur) >= 4:
                print("0x%08X f=0x%07X orig=0x%08X %r" %
                      (lo + start, lo + start - BASE, ORIG + lo + start - BASE, cur.decode()))
            cur = b""


def branch_sites(target):
    """Word-level decoder for A32 B / BL / BLX(imm). Faster than disasm-per-word and
    independent of Capstone; used as a cross-check for Capstone-based scans."""
    hits = []
    for off in range(0, IMG_LEN, 4):
        w = struct.unpack_from("<I", DATA, off)[0]
        cond = w >> 28
        op = (w >> 24) & 0xF
        a = BASE + off
        kind = None
        if cond != 0xF and op == 0xB:
            kind = "BL"
        elif cond != 0xF and op == 0xA:
            kind = "B"
        elif cond == 0xF and op == 0xA:
            kind = "BLX(imm)"
        if kind is None:
            continue
        imm = w & 0xFFFFFF
        if imm & 0x800000:
            imm -= 0x1000000
        tgt = a + 8 + (imm << 2)
        if kind == "BLX(imm)":
            tgt += (w >> 24) & 1  # H bit
            tgt &= ~3
        if tgt == target:
            hits.append((a, kind, w))
    return hits


def blto(target):
    print("direct B/BL/BLX(imm) -> 0x%08X over [0x%08X,0x%08X)" % (target, BASE, BASE + IMG_LEN))
    hits = branch_sites(target)
    for a, kind, w in hits:
        off = a - BASE
        print("  0x%08X f=0x%07X orig=0x%08X %08X %s" % (a, off, ORIG + off, w, kind))
    print("count = %d" % len(hits))
    return len(hits)


def refrange(lo, hi):
    print("literal words in [0x%08X,0x%08X) inside the slice" % (lo, hi))
    for a in range(BASE & ~3, BASE + IMG_LEN, 4):
        v = w(a)
        if lo <= v < hi:
            off = a - BASE
            print("  0x%08X f=0x%07X orig=0x%08X -> 0x%08X" % (a, off, ORIG + off, v))


def table(base, count, stride):
    print("table base 0x%08X stride 0x%X count %d" % (base, stride, count))
    for k in range(count):
        a = base + k * stride
        vals = [w(a + 4 * j) for j in range(stride // 4) if a + 4 * j + 4 <= BASE + IMG_LEN and a + 4 * j >= BASE]
        print("  [%2d] 0x%08X: " % (k, a) + " ".join("%08X" % v for v in vals))


def main(argv):
    if len(argv) < 3:
        print(__doc__)
        return 2
    cmd = argv[1]
    if cmd in ("dis", "calls", "words", "str"):
        lo, hi = int(argv[2], 0), int(argv[3], 0)
        if not (BASE <= lo < hi <= BASE + IMG_LEN):
            print("range outside slice")
            return 2
        {"dis": dis, "calls": calls, "words": words, "str": strings}[cmd](lo, hi)
        return 0
    if cmd == "refs":
        target = int(argv[2], 0)
        if len(argv) >= 5:
            refs(target, int(argv[3], 0), int(argv[4], 0))
        else:
            refs(target)
        return 0
    if cmd == "xref":
        target = int(argv[2], 0)
        if len(argv) >= 5:
            xref(target, int(argv[3], 0), int(argv[4], 0))
        else:
            xref(target)
        return 0
    if cmd == "table":
        table(int(argv[2], 0), int(argv[3], 0), int(argv[4], 0))
        return 0
    if cmd == "refrange":
        refrange(int(argv[2], 0), int(argv[3], 0))
        return 0
    if cmd == "blto":
        blto(int(argv[2], 0))
        return 0
    print("unknown command", cmd)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
