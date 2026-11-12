#!/usr/bin/env python3
"""T-041 xref instrument for the updater slice (read-only).

Finds, for a requested target value T (a string VA or a constant):
  * aligned little-endian literal-pool words == T (pool slots)
  * instructions `ldr rX,[pc,#imm]` whose literal slot is one of those
  * movw/movt immediate build-up of T in one register (simple 2-insn window)
Reports slice offset f, VA, raw word.  Linear sweep => data words can yield
false positives; every hit is printed with its raw word for manual checking.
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


def build(d):
    insns = {}
    pool_word_at = {}
    for off in range(0, len(d) - 3, 4):
        pass
    # literal pool slots: any aligned word equal to a VA in image or MMIO-ish
    # We index all aligned words by value for the requested targets only (caller supplies).
    return insns


def find(d, targets):
    n = len(d)
    # index aligned words
    words = {}
    for off in range(0, n - 3, 4):
        w = struct.unpack_from("<I", d, off)[0]
        if w in targets:
            words.setdefault(w, []).append(off)
    print(f"# pool words matching {[hex(t) for t in targets]}")
    for t in targets:
        for off in words.get(t, []):
            print(f"  pool f=0x{off:06X} VA=0x{BASE+off:08X} word=0x{t:08X}")

    # decode all and find ldr [pc,#imm] -> matching slots, and movw/movt
    print("# instructions referencing those slots / building the constant")
    slots = {off for offs in words.values() for off in offs}
    prev = {}
    for off in range(0, n - 3, 4):
        va = BASE + off
        w = struct.unpack_from("<I", d, off)[0]
        ins = list(md.disasm(d[off:off + 4], va))
        if not ins:
            prev = {}
            continue
        i = ins[0]
        hit = ""
        for op in i.operands:
            if op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC:
                lit = (i.address + 8 + op.mem.disp) & 0xFFFFFFFF
                lf = lit - BASE
                if lf in slots:
                    hit = f"  -> slot f=0x{lf:X} value 0x{struct.unpack_from('<I', d, lf)[0]:08X}"
        # movw/movt build
        if i.mnemonic in ("movw", "mov") and i.operands and i.operands[-1].type == ARM_OP_IMM:
            v = i.operands[-1].imm
            if v in targets:
                hit = f"  -> immediate 0x{v:08X}"
        if i.mnemonic == "movt" and i.operands and i.operands[-1].type == ARM_OP_IMM:
            hi = i.operands[-1].imm
            reg = i.reg_name(i.operands[0].reg)
            if reg in prev:
                lo = prev[reg][0]
                if ((hi << 16) | (lo & 0xFFFF)) in targets:
                    hit = f"  -> movw/movt pair 0x{((hi<<16)|(lo&0xFFFF)):08X}"
            prev[reg] = (hi << 16, off)
        elif i.mnemonic == "movw" and i.operands:
            reg = i.reg_name(i.operands[0].reg)
            prev[reg] = (i.operands[-1].imm & 0xFFFF, off)
        if hit:
            print(f"  insn f=0x{off:06X} VA=0x{va:08X} word=0x{w:08X} {i.mnemonic} {i.op_str}{hit}")
        if i.mnemonic in ("b", "bl", "bx", "pop", "ldr") and not hit:
            # keep prev map short-lived around branches to reduce false pairs
            if i.mnemonic == "bl":
                prev = {}


def main():
    d = UPD.read_bytes()
    targets = set()
    for a in sys.argv[1:]:
        if a.startswith("0x"):
            targets.add(int(a, 16))
        else:
            # treat as ASCII string, find its VA
            b = a.encode()
            i = d.find(b)
            if i < 0:
                print(f"# string {a!r} not found")
                continue
            print(f"# string {a!r} at f=0x{i:X} VA=0x{BASE+i:08X}")
            targets.add(BASE + i)
    find(d, targets)


if __name__ == "__main__":
    main()
