#!/usr/bin/env python3
"""T-040 indirect-control-transfer audit (read-only).

Scans a VA range for A32 indirect branches and prints context so each target
provenance can be classified (literal pool / stack / buffer-derived / unknown).

Usage:
  t040_indirect.py <lo_va> <hi_va> [--ctx N] [--only bx|blx|all]

Classification is deliberately NOT automatic: the printed preceding window is
evidence for a human/agent to read, because a mechanical "safe" label would be
an unsupported claim.
"""
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
from capstone.arm import ARM_OP_REG, ARM_OP_MEM, ARM_REG_PC

APP = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
BASE = 0x40000000
ORIG = 0x8FE3D20
IMG_LEN = 0xE38400

md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
md.detail = True


def load():
    data = open(APP, "rb").read()
    assert len(data) == IMG_LEN
    return data


def lit_target(insn):
    if insn.mnemonic != "ldr" or len(insn.operands) < 2:
        return None
    op = insn.operands[1]
    if op.type != ARM_OP_MEM or op.mem.base != ARM_REG_PC:
        return None
    return (insn.address + 8 + op.mem.disp) & 0xFFFFFFFF


def fmt(insn, data):
    off = insn.address - BASE
    s = f"0x{insn.address:08X} f=0x{off:07X} {data[off:off+4].hex()} {insn.mnemonic:<7} {insn.op_str}"
    t = lit_target(insn)
    if t is not None and BASE <= t < BASE + IMG_LEN:
        s += f"   ; [0x{t:08X}] = 0x{struct.unpack_from('<I', data, t-BASE)[0]:08X}"
    return s


def main(argv):
    if len(argv) < 3:
        print(__doc__)
        return 2
    lo, hi = int(argv[1], 0), int(argv[2], 0)
    ctx = 8
    only = "all"
    if "--ctx" in argv:
        ctx = int(argv[argv.index("--ctx") + 1], 0)
    if "--only" in argv:
        only = argv[argv.index("--only") + 1]
    data = load()

    code = data[lo - BASE:hi - BASE]
    # Per-word decode: a linear sweep aborts at the first invalid word, but we
    # need every aligned slot in a mixed code/data region.
    insns = []
    for off in range(0, len(code) - 3, 4):
        va = lo + off
        dec = list(md.disasm(code[off:off + 4], va))
        if dec:
            insns.append(dec[0])
        else:
            insns.append(None)
    hits = []
    for idx, i in enumerate(insns):
        if i is None:
            continue
        m = i.mnemonic
        if m in ("bx", "blx"):
            if only != "all" and m != only:
                continue
            hits.append(idx)
        elif m == "mov" and i.op_str.startswith("pc,"):
            hits.append(idx)
        elif m == "ldr" and i.op_str.startswith("pc,"):
            hits.append(idx)
        elif m in ("pop", "ldm") and ("pc" in i.op_str):
            hits.append(idx)

    print(f"# scanned [0x{lo:08X},0x{hi:08X}) decoded_slots={sum(1 for i in insns if i)} indirect_sites={len(hits)}")
    for idx in hits:
        print("----")
        j = idx - ctx
        while j < idx:
            if j >= 0 and insns[j] is not None:
                print(fmt(insns[j], data))
            j += 1
        print(fmt(insns[idx], data))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
