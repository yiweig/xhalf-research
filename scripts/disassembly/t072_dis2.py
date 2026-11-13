#!/usr/bin/env python3
"""T-072 step 4: ARM disassembly with mechanical PC-relative literal resolution.

Annotates:
  * `ldr/ldrb/ldrh Rt,[pc,#imm]`  -> resolved word + printable string
  * PC-relative jump tables (`ldrls pc,[pc,Rn,lsl #2]`) -> table VA + entries
  * branch targets (capstone already absolute)

Every annotation is computed from PC = instruction_address + 8 (ARM state).
Usage: t072_dis2.py <startVA> <endVA>
"""
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
from capstone.arm import ARM_OP_MEM, ARM_OP_REG, ARM_REG_PC

import t072_common as C

STR_MIN = 4


def printable(data, addr, maxlen=64):
    o = C.foff(addr)
    if o < 0 or o >= len(data):
        return None
    out = []
    for i in range(maxlen):
        if o + i >= len(data):
            break
        b = data[o + i]
        if b == 0:
            break
        if not (0x20 <= b < 0x7f):
            return None
        out.append(chr(b))
    if len(out) < STR_MIN:
        return None
    return "".join(out)


def describe(data, val):
    s = printable(data, val)
    if s is not None:
        return '"%s"' % s
    return "0x%08X" % val


def main():
    start = int(sys.argv[1], 16)
    end = int(sys.argv[2], 16)
    data = C.load()
    blob = data[C.foff(start):C.foff(end)]
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    for ins in md.disasm(blob, start):
        raw = " ".join("%02x" % b for b in ins.bytes)
        line = "0x%08X  %-16s %-8s %s" % (ins.address, raw, ins.mnemonic, ins.op_str)
        note = []
        mn = ins.mnemonic
        if ins.operands:
            op0 = ins.operands[0]
            # PC-relative literal load into a register
            if len(ins.operands) >= 2 and ins.operands[1].type == ARM_OP_MEM:
                mem = ins.operands[1].mem
                if mem.base == ARM_REG_PC and mem.index == 0:
                    lit_va = ins.address + 8 + mem.disp
                    if mn.startswith("ldr") and not mn.startswith("ldrb") and not mn.startswith("ldrh"):
                        w = C.u32(data, lit_va)
                        note.append("=%s" % describe(data, w))
                    elif mn.startswith("ldrb"):
                        note.append("=byte 0x%02x" % C.u8(data, lit_va))
                    elif mn.startswith("ldrh"):
                        note.append("=half 0x%04x" % C.u16(data, lit_va))
                    note.append("(lit@0x%08X)" % lit_va)
                # PC-relative jump table
                if mem.base == ARM_REG_PC and mem.index != 0:
                    tbl = ins.address + 8 + mem.disp
                    note.append("JMPTBL@0x%08X" % tbl)
                    for i in range(8):
                        try:
                            w = C.u32(data, tbl + 4 * i)
                        except Exception:
                            break
                        note.append("[%d]=0x%08X" % (i, w))
        if note:
            line += "   ; " + " ".join(note)
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
