#!/usr/bin/env python3
"""T-041 A32 window decoder (read-only, pool-aware).

Usage: t041_dis.py <f_start> <f_end> [--full]
VA = 0x40000000 + f (PROVISIONAL link mapping only).
Prints: f, VA, raw LE word, mnemonic/operands, recomputed branch target,
and the content of PC-relative literal slots.  Slots already referenced by an
ldr [pc,#imm] are printed as .word data, not decoded as instructions.
"""
import struct
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
from capstone.arm import ARM_OP_MEM, ARM_OP_IMM, ARM_REG_PC

ROOT = Path(__file__).resolve().parents[2]
UPD = ROOT / "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
BASE = 0x40000000
md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
md.detail = True


def main():
    a = int(sys.argv[1], 0)
    b = int(sys.argv[2], 0)
    d = UPD.read_bytes()
    b = min(b, len(d))
    pools = {}
    off = a
    print(f"# updater f=[0x{a:X},0x{b:X}) VA=[0x{BASE+a:X},0x{BASE+b:X}) file=[0x{a+0x200:X},0x{b+0x200:X})")
    while off < b:
        va = BASE + off
        w = struct.unpack_from("<I", d, off)[0]
        if off in pools and pools[off] is not None:
            print(f"0x{off:06X} 0x{va:08X}  {w:08X}  .word 0x{w:08X}   ; literal pool (ref by 0x{pools[off]:X})")
            off += 4
            continue
        ins = list(md.disasm(d[off:off + 4], va))
        if not ins:
            print(f"0x{off:06X} 0x{va:08X}  {w:08X}  .word 0x{w:08X}   ; undecodable")
            off += 4
            continue
        i = ins[0]
        extra = ""
        # record PC-relative literal slot
        for op in i.operands:
            if op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC:
                lit = (i.address + 8 + op.mem.disp) & 0xFFFFFFFF
                lf = lit - BASE
                if 0 <= lf <= len(d) - 4:
                    lw = struct.unpack_from("<I", d, lf)[0]
                    pools.setdefault(lf, i.address)
                    extra += f"   ; lit f=0x{lf:X} -> 0x{lw:08X}"
                    if 0x40000000 <= lw < 0x40100000 and lw - BASE < len(d):
                        s = d[lw - BASE:lw - BASE + 32].split(b"\0")[0]
                        if all(32 <= c < 127 for c in s) and len(s) >= 4:
                            extra += f" {s!r}"
                break
        if i.mnemonic in ("b", "bl", "blx") and i.operands and i.operands[0].type == ARM_OP_IMM:
            imm24 = w & 0xFFFFFF
            if imm24 & 0x800000:
                imm24 -= 0x1000000
            calc = (va + 8 + imm24 * 4) & 0xFFFFFFFF
            extra += f"   ; calc f=0x{calc-BASE:X}"
        print(f"0x{off:06X} 0x{va:08X}  {w:08X}  {i.mnemonic:9s} {i.op_str}{extra}")
        off += 4


if __name__ == "__main__":
    main()
