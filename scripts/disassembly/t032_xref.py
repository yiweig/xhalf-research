#!/usr/bin/env python3
"""T-032 pass 3: generic literal/movw-movt xref sweep for the updater slice.

Linear-sweeps 4-byte-aligned A32 and records:
  * ldr/ldrb/ldrh with [pc, #imm] -> effective target
  * movw/movt register constant pairs formed within 2 following insns
Then reports referencing sites for selected VAs, and disassembles initial
startup/reset continuation. Read-only.
"""
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
from capstone.arm import ARM_REG_PC, ARM_OP_MEM, ARM_OP_IMM, ARM_OP_REG

PATH = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
ORIG = 0x200
BASE = 0x40000000
md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
md.detail = True

def sweep():
    d = open(PATH, "rb").read()
    ldr_map = {}
    const_map = {}
    for off in range(0, len(d) - 16, 4):
        for insn in md.disasm(d[off:off+4], BASE + off):
            if insn.mnemonic in ("ldr", "ldrb", "ldrh", "ldrsb", "ldrsh") and len(insn.operands) >= 2:
                m = insn.operands[1]
                if m.type == ARM_OP_MEM and m.mem.base == ARM_REG_PC:
                    tgt = insn.address + 8 + m.mem.disp
                    ldr_map.setdefault(tgt, []).append(off)
            if insn.mnemonic in ("movw", "movt") and len(insn.operands) >= 2:
                rd = insn.operands[0].reg
                imm = insn.operands[1].imm & 0xFFFF
                # pair with a later movw/movt of same reg within 12 bytes
                for off2 in range(off + 4, off + 16, 4):
                    for i2 in md.disasm(d[off2:off2+4], BASE + off2):
                        if i2.mnemonic in ("movw", "movt") and len(i2.operands) >= 2 \
                                and i2.operands[0].reg == rd:
                            v1 = imm if insn.mnemonic == "movw" else (imm << 16)
                            v2 = (i2.operands[1].imm & 0xFFFF) << 16 if i2.mnemonic == "movt" else i2.operands[1].imm & 0xFFFF
                            const_map.setdefault(v1 | v2, []).append(off)
    return d, ldr_map, const_map

def dis(d, start, end, label):
    print(f"--- {label} f=0x{start:X}..0x{end:X}")
    for insn in md.disasm(d[start:end], BASE + start):
        f = insn.address - BASE
        tgt = ""
        if insn.mnemonic in ("b", "bl", "blx") and insn.op_str.startswith("#"):
            try:
                tgt = f" -> f=0x{int(insn.op_str[1:],0)-BASE:X}"
            except ValueError:
                pass
        print(f"  f=0x{f:06X} {insn.mnemonic:8s} {insn.op_str:36s} [{insn.bytes.hex()}]{tgt}")

if __name__ == "__main__":
    d, ldr_map, const_map = sweep()
    print(f"ldr targets={len(ldr_map)} consts={len(const_map)}")
    queries = [
        (0x4008F0F3, "FW boot error %x"),
        (0x4008F105, "D:\\firmware.brn"),
        (0x40080148, "&ptr FW boot error"),
        (0x4008F04D, "button pressed"),
        (0x4008F06C, "skip load FW"),
        (0x4008F093, "no FW"),
        (0x4008F0DA, "reboot"),
        (0x400935B4, "Boot from bootinfo%d"),
        (0x40093618, "no boot info"),
        (0x400937E3, "FW%d checksum error"),
        (0x4008F027, ":NO_BOOT"),
        (0x4008F039, ":RAWCBOOT0"),
        (0x40091B8D, "BASEFW_RELEASE_VERSION"),
        (0x4008F251, "MAIN-00.00.13"),
    ]
    for va, name in queries:
        sites = sorted(set(ldr_map.get(va, [])) | set(const_map.get(va, [])))
        print(f"QUERY {name!r} va=0x{va:08X} sites={[hex(s) for s in sites][:12]} n={len(sites)}")
        for s in sites[:6]:
            for i in md.disasm(d[s-8:s+12], BASE + s - 8):
                print(f"    f=0x{i.address-BASE:06X} {i.mnemonic:8s} {i.op_str:32s} [{i.bytes.hex()}]")
            print()
    dis(d, 0x380, 0x520, "updater reset continuation")
