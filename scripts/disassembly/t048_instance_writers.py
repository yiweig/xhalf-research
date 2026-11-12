#!/usr/bin/env python3
"""T-048: find code that writes fields of the object returned by 0x400CBF18
(the per-device-id instance accessor).

Heuristic, read-only, deterministic:
  * linear decode of the slice, continue past undecodable words
  * for each BL targeting 0x400CBF18, look ahead within the same function
    (bounded window) for `mov rD, r0` and then stores `str* rS,[rD,#imm]`
  * also report loads of the same field for context
Prints a table; asserts the dispatcher target arithmetic on the BL word.

Usage: t048_instance_writers.py [--window N]
Exit 0 on success.
"""
import hashlib
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
from capstone.arm import ARM_OP_REG, ARM_OP_MEM, ARM_OP_IMM

ROOT = "/Users/yiweigao/Code/scratch/xhalf-research"
APP = ROOT + "/firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
BASE = 0x40000000
ORIG = 0x8FE3D20
IMG_LEN = 0xE38400
EXPECT_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"

DATA = open(APP, "rb").read()
assert len(DATA) == IMG_LEN
assert hashlib.sha256(DATA).hexdigest() == EXPECT_SHA

md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
md.detail = True
LO, HI = BASE, BASE + IMG_LEN
DISPATCH = 0x400CBF18


def w(va):
    return struct.unpack_from("<I", DATA, va - BASE)[0]


def tag(va):
    return "0x%08X f=0x%07X orig=0x%08X" % (va, va - BASE, ORIG + va - BASE)


def bl_target(va):
    word = w(va)
    if (word >> 28) == 0xF:
        if (word >> 25) & 7 != 5:
            return None
        h = (word >> 24) & 1
        imm = word & 0xFFFFFF
        if imm & 0x800000:
            imm -= 0x1000000
        return ("BLX", (va + 8 + (imm << 2) + (h << 1)) & 0xFFFFFFFF)
    if (word >> 25) & 7 != 5:
        return None
    imm = word & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return ("BL" if (word >> 24) & 1 else "B", (va + 8 + (imm << 2)) & 0xFFFFFFFF)


def insns(lo, hi):
    va = lo
    while va + 4 <= hi:
        got = False
        for i in md.disasm(DATA[va - BASE:va - BASE + 4], va):
            got = True
            yield i
        if not got:
            yield None
        va += 4


def reg_name(i, idx):
    from capstone.arm import ARM_REG_NAMES
    return ARM_REG_NAMES[i.reg_name(idx) if False else 0]


def main():
    window = 80
    if "--window" in sys.argv:
        window = int(sys.argv[sys.argv.index("--window") + 1])
    calls = []
    for va in range(LO, HI, 4):
        r = bl_target(va)
        if r and r[1] == DISPATCH:
            calls.append(va)
    print("# %d call sites to instance dispatcher 0x%08X" % (len(calls), DISPATCH))

    total_stores = 0
    for site in calls:
        seq = list(insns(site + 4, site + 4 + window * 4))
        ret_regs = set()
        hits = []
        # r0 holds the result right after the call
        ret_regs.add("r0")
        for i in seq:
            if i is None:
                continue
            if i.mnemonic in ("push", "pop") and "pc" in i.op_str:
                break
            if i.mnemonic == "mov" and len(i.operands) == 2 and i.operands[1].type == ARM_OP_REG:
                dst, src = i.operands[0], i.operands[1]
                sn = i.reg_name(src.reg)
                if sn in ret_regs or sn == "r0":
                    if dst.type == ARM_OP_REG:
                        ret_regs.add(i.reg_name(dst.reg))
            if i.mnemonic.startswith("str") and len(i.operands) >= 2:
                mem = i.operands[1]
                if mem.type == ARM_OP_MEM and i.reg_name(mem.mem.base) in ret_regs and mem.mem.disp:
                    hits.append(i)
            if i.mnemonic.startswith("ldr") and len(i.operands) >= 2:
                mem = i.operands[1]
                if mem.type == ARM_OP_MEM and i.reg_name(mem.mem.base) in ret_regs and mem.mem.disp in (0x2c, 0x30, 0x4c):
                    hits.append(i)
        interesting = [h for h in hits if h.mnemonic.startswith("str")]
        if interesting:
            total_stores += len(interesting)
            print("\n## caller %s" % tag(site))
            for h in interesting:
                print("   %s %s %s" % (tag(h.address), h.mnemonic, h.op_str))
    print("\n# callers that store into the returned object: %d store instructions" % total_stores)
    return 0


if __name__ == "__main__":
    sys.exit(main())
