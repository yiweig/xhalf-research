#!/usr/bin/env python3
"""T-041 selection-state access census with base+offset local dataflow.

For each image (UPD slice, APP range of the 2.00 original):
  * find `ldr rB,[pc,#imm]` loads of a plausible MMIO base
  * scan forward in the same basic block (stop at B/BL/BX/POP/PC-write or
    write to rB) and report `ldr/ldrh/ldrb/str/strh/strb [rB,#imm]`
  * report effective address if it is one of the tracked selection addresses.

This is a locator with an explicit blind spot: it does not follow joins,
register copies, or computed addressing.  It is not an absence proof.
"""
import struct
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
from capstone.arm import (ARM_OP_MEM, ARM_OP_REG, ARM_REG_PC, ARM_REG_LR,
                          ARM_REG_SP)

ROOT = Path(__file__).resolve().parents[2]
ORIG = ROOT / "firmware/original/2.00/FPUPDATE.DAT"
BASE = 0x40000000
md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
md.detail = True

TRACK = {
    0x10001300: "boot-status word (0x9D0 gate)",
    0x10004054: "16-bit strap/status (bit7 card path, bits6:4 boot slot)",
    0x100040B4: "board strap byte 0",
    0x100040B5: "board strap byte 1",
    0x100040B6: "board strap byte 2",
    0x100040B7: "board strap byte 3 (timing nibble)",
    0x100040C0: "boot path source", 0x100040C1: "boot path byte",
    0x100040C4: "boot path limit",
    0x10000058: "media strap (bits 7:5)",
    0x1000003C: "written before reboot",
    0x10001000: "SoC block 0x10001000 base",
}
BASES = {0x10000000, 0x10001000, 0x10004000, 0x10005000, 0x100040B4 & ~0xFF}


def run(name, buf):
    print(f"\n== {name}: base+offset accesses to tracked state ==")
    found = {}
    for off in range(0, len(buf) - 3, 4):
        va = BASE + off
        ins = list(md.disasm(buf[off:off + 4], va))
        if not ins:
            continue
        i = ins[0]
        basev = None
        if i.mnemonic == "ldr" and len(i.operands) == 2:
            dst, src = i.operands
            if dst.type == ARM_OP_REG and src.type == ARM_OP_MEM and src.mem.base == ARM_REG_PC:
                lit = (i.address + 8 + src.mem.disp) & 0xFFFFFFFF
                lf = lit - BASE
                if 0 <= lf <= len(buf) - 4:
                    basev = struct.unpack_from("<I", buf, lf)[0]
                    reg = i.reg_name(dst.reg)
        elif i.mnemonic == "mov" and len(i.operands) == 2:
            dst, src = i.operands
            if dst.type == ARM_OP_REG and src.type == 2:  # ARM_OP_IMM
                basev = src.imm & 0xFFFFFFFF
                reg = i.reg_name(dst.reg)
        if basev is None:
            continue
        if not (0x10000000 <= basev < 0x10010000):
            continue
        # forward scan within the block
        for k in range(1, 13):
            o2 = off + 4 * k
            if o2 + 4 > len(buf):
                break
            ins2 = list(md.disasm(buf[o2:o2 + 4], BASE + o2))
            if not ins2:
                break
            j = ins2[0]
            if j.mnemonic in ("b", "bl", "bx", "blx", "pop", "ldm"):
                break
            if j.mnemonic in ("str", "strh", "strb") and j.operands and \
                    j.operands[0].type == ARM_OP_REG and j.reg_name(j.operands[0].reg) == reg:
                break
            reported = False
            for op in j.operands:
                if op.type == ARM_OP_MEM and j.reg_name(op.mem.base) == reg:
                    ea = (basev + op.mem.disp) & 0xFFFFFFFF
                    if ea in TRACK:
                        found.setdefault(ea, []).append((off, j.mnemonic, j.op_str, o2))
                        reported = True
            if j.mnemonic == "ldr" and j.operands and j.operands[0].type == ARM_OP_REG \
                    and j.reg_name(j.operands[0].reg) == reg:
                # base register reloaded: continue only with the new value
                newv = None
                for op in j.operands:
                    if op.type == ARM_OP_MEM and j.reg_name(op.mem.base) == reg:
                        newv = (basev + op.mem.disp) & 0xFFFFFFFF
                if reported and newv is not None and 0x10000000 <= newv < 0x10010000:
                    basev = newv
                    continue
                break
    for ea in sorted(TRACK):
        v = found.get(ea, [])
        print(f"  0x{ea:08X} {TRACK[ea]}: {len(v)} site(s)")
        for off, mn, ops, o2 in v[:10]:
            print(f"      base-load f=0x{off:X} use f=0x{o2:X}: {mn} {ops}")


def main():
    d = ORIG.read_bytes()
    run("UPD", d[0x200:0xA2C00])
    run("APP", d[0x8FE3D20:0x8FE3D20 + 0xE38400])
    return 0


if __name__ == "__main__":
    sys.exit(main())
