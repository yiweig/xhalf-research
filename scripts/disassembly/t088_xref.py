#!/usr/bin/env python3
"""T-088 -- find 32-bit literal references to an address, and all instructions
that touch a given [base + off] with a literal-loaded base register.

Usage:
  python3 t088_xref.py <value>            # every u32 occurrence + nearest preceding literal-pool LDR
  python3 t088_xref.py --off 0x290        # all load/store with immediate offset 0x290
"""
import struct
import sys

import capstone

import t088_lib as L


def lit_refs(data, value):
    needle = struct.pack("<I", value & 0xFFFFFFFF)
    hits = []
    i = data.find(needle)
    while i >= 0:
        hits.append(i)
        i = data.find(needle, i + 1)
    return hits


def scan_offsets(data, off):
    """Return all ldr/str/ldrb/strb with immediate offset == off (A32, no register shift)."""
    m = L.md()
    out = []
    insns = list(m.disasm(data, L.BASE))
    for idx, ins in enumerate(insns):
        mn = ins.mnemonic
        if mn not in ("ldr", "str", "ldrb", "strb", "ldrh", "strh", "ldrd", "strd"):
            continue
        # capstone gives memory operand with disp
        for op in ins.operands:
            if op.type == capstone.arm.ARM_OP_MEM and op.mem.disp == off:
                # only constant-offset forms (no index register)
                if op.mem.index == 0:
                    out.append((ins.address, mn, ins.op_str, ins.bytes))
    return out


def main():
    data = L.load()
    if sys.argv[1] == "--off":
        off = int(sys.argv[2], 0)
        for addr, mn, ops, raw in scan_offsets(data, off):
            print("0x%08X  f=0x%06X  %-6s %s" % (addr, L.foff(addr), mn, ops))
        return
    value = int(sys.argv[1], 0)
    # find which literal-load instructions target each occurrence
    m = L.md()
    insns = list(m.disasm(data, L.BASE))
    by_lit = {}
    for ins in insns:
        if ins.mnemonic not in ("ldr", "ldrb", "ldrh"):
            continue
        w = struct.unpack_from("<I", ins.bytes)[0]
        la = L.pc_literal(ins.address, w)
        if la is not None and L.in_image(la):
            by_lit.setdefault(la, []).append(ins)
    for fo in lit_refs(data, value):
        va = L.va(fo)
        users = by_lit.get(va, [])
        print("literal pool 0x%08X (f=0x%06X)  xrefs=%d" % (va, fo, len(users)))
        for ins in users:
            print("    used by 0x%08X  %s %s" % (ins.address, ins.mnemonic, ins.op_str))


if __name__ == "__main__":
    main()
