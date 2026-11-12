#!/usr/bin/env python3
"""T-040 instruction-level tracer (read-only).

Usage:
  t040_trace.py dis <start_va> <end_va>          full disassembly
  t040_trace.py calls <start_va> <end_va>        only B/BL/BLX/BX/mov-pc/ldr-pc
  t040_trace.py fn <start_va> <end_va>           linear function listing + literal map
  t040_trace.py refs <target_va> [range_lo range_hi]  find literal-pool words equal target
  t040_trace.py xref <target_va>                 find LDR-literal sites whose pool word == target

All addresses are provisional VAs (VA = 0x40000000 + slice offset); the physical
load address is unknown. Every range is [start_va, end_va).
"""
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
from capstone.arm import ARM_OP_REG, ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

APP = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
BASE = 0x40000000
ORIG = 0x8FE3D20
IMG_LEN = 0xE38400

md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
md.detail = True


def load():
    data = open(APP, "rb").read()
    assert len(data) == IMG_LEN, len(data)
    return data


def fmt(va, insn, data):
    off = va - BASE
    orig = ORIG + off
    raw = data[off:off + 4].hex()
    return f"0x{va:08X} f=0x{off:07X} orig=0x{orig:08X} {raw} {insn.mnemonic:<8} {insn.op_str}"


def iter_range(data, lo, hi):
    off = lo - BASE
    code = data[off:hi - BASE]
    for insn in md.disasm(code, lo):
        yield insn


def cmd_dis(data, lo, hi):
    for i in iter_range(data, lo, hi):
        print(fmt(i.address, i, data))


def is_control(i):
    m = i.mnemonic
    if m in ("b", "bl", "blx", "bx"):
        return True
    if m == "mov" and i.op_str.startswith("pc,"):
        return True
    if m == "ldr" and i.op_str.startswith("pc,"):
        return True
    if m in ("ldr", "pop") and "pc" in i.op_str:
        return True
    return False


def cmd_calls(data, lo, hi):
    for i in iter_range(data, lo, hi):
        if is_control(i):
            print(fmt(i.address, i, data))


def literal_target(i):
    """Return the absolute address of an ARM LDR Rt,[pc,#imm] literal, else None."""
    if i.mnemonic != "ldr" or len(i.operands) < 2:
        return None
    op = i.operands[1]
    if op.type != ARM_OP_MEM or op.mem.base != ARM_REG_PC:
        return None
    # PC reads as address+8 in ARM mode; capstone resolves mem.disp as-is
    return (i.address + 8 + op.mem.disp) & 0xFFFFFFFF


def cmd_fn(data, lo, hi):
    for i in iter_range(data, lo, hi):
        t = literal_target(i)
        extra = ""
        if t is not None and BASE <= t < BASE + IMG_LEN:
            w = struct.unpack_from("<I", data, t - BASE)[0]
            extra = f"  ; [0x{t:08X}] = 0x{w:08X}"
        print(fmt(i.address, i, data) + extra)


def cmd_refs(data, target, lo=None, hi=None):
    if lo is None:
        lo, hi = BASE, BASE + IMG_LEN
    hits = 0
    for off in range(lo - BASE, hi - BASE, 4):
        if struct.unpack_from("<I", data, off)[0] == target:
            hits += 1
            print(f"WORD f=0x{off:07X} va=0x{BASE+off:08X} orig=0x{ORIG+off:08X} = 0x{target:08X}")
    print(f"#word_hits={hits}")


def cmd_xref(data, target):
    """Scan 4-aligned ARM LDR Rt,[pc,#imm] encodings by mask, not linear disassembly.

    Mask 0x0F7F0000 == 0x051F0000 identifies cond|010|P=1|U=1|B=0|W=0|L=1|Rn=1111.
    """
    hits = 0
    for off in range(0, IMG_LEN - 3, 4):
        w = struct.unpack_from("<I", data, off)[0]
        if (w & 0x0F7F0000) != 0x051F0000:
            continue
        imm = w & 0xFFF
        va = BASE + off
        t = (va + 8 + imm) & 0xFFFFFFFF
        if BASE <= t < BASE + IMG_LEN:
            v = struct.unpack_from("<I", data, t - BASE)[0]
            if v == target:
                hits += 1
                print(f"LDR f=0x{off:07X} va=0x{va:08X} orig=0x{ORIG+off:08X} word=0x{w:08X}"
                      f"  ; [0x{t:08X}] = 0x{v:08X}")
    print(f"#ldr_literal_xrefs={hits}")


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    data = load()
    cmd = argv[1]
    if cmd == "dis" and len(argv) == 4:
        cmd_dis(data, int(argv[2], 0), int(argv[3], 0))
    elif cmd == "calls" and len(argv) == 4:
        cmd_calls(data, int(argv[2], 0), int(argv[3], 0))
    elif cmd == "fn" and len(argv) == 4:
        cmd_fn(data, int(argv[2], 0), int(argv[3], 0))
    elif cmd == "refs" and len(argv) in (3, 5):
        lo = int(argv[3], 0) if len(argv) == 5 else None
        hi = int(argv[4], 0) if len(argv) == 5 else None
        cmd_refs(data, int(argv[2], 0), lo, hi)
    elif cmd == "xref" and len(argv) == 3:
        cmd_xref(data, int(argv[2], 0))
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
