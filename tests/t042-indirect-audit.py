#!/usr/bin/env python3
"""T-042 independent indirect-target provenance audit (read-only).

Enumerates every indirect control transfer (BX/BLX reg, LDR pc, MOV pc,
POP/LDM ...pc) inside a named VA range and backwards-slices the target
register to its reaching definition, then classifies it:

  LITERAL_CODE : ldr Rt,[pc,#imm] whose pool word is inside the image
  LITERAL_DATA : ldr Rt,[pc,#imm] whose pool word is outside the image
  GLOBAL_SLOT  : ldr Rt,[Rb,#imm] where Rb is a literal-loaded address
                 (i.e. target read from writable memory == data-derived)
  PARAM        : register is an incoming argument (r0-r3 or lr) with no
                 local overwrite found
  STACK        : ldr from [sp,...] / pop
  UNKNOWN      : anything else

This is a bounded local slice, not a whole-program points-to analysis.  Its
purpose: test T-040's claim that no indirect target in the named handlers is
derived from received packet bytes.  A GLOBAL_SLOT/UNKNOWN result is not proof
of a bug; it is a site that the claim must explain.
"""
import struct
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
from capstone.arm import (
    ARM_OP_MEM, ARM_OP_REG, ARM_OP_IMM, ARM_REG_PC, ARM_REG_SP, ARM_REG_LR,
)

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
BASE = 0x40000000
APP_LEN = 0xE38400

md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
md.detail = True

RANGES = [
    ("halusbBulkDataRx", 0x40056798, 0x40056AA8),
    ("vendor_0xb0", 0x4018EF18, 0x401902EC),
    ("apitest", 0x401C0A88, 0x401C0DF8),
    ("vendor_0x76", 0x401EADF0, 0x401EB19C),
    ("frame_RX_write", 0x401EC5F4, 0x401EC674),
    ("ptp_prop", 0x4057EEA0, 0x4057FA20),
    ("ptp_recv_a", 0x405802A0, 0x405811D3),
    ("ptp_recv_b", 0x40581388, 0x40582BDB),
]

DATA = APP.read_bytes()


def dec(va):
    ins = list(md.disasm(DATA[va - BASE:va - BASE + 4], va))
    return ins[0] if ins else None


def pool_of(i):
    for op in i.operands:
        if op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC:
            t = (i.address + 8 + op.mem.disp) & 0xFFFFFFFF
            if BASE <= t < BASE + APP_LEN:
                return t, struct.unpack_from("<I", DATA, t - BASE)[0]
    return None, None


def def_of(reg, at, lo, depth=0):
    """Walk backwards from `at` for the reaching definition of `reg`."""
    if depth > 4:
        return ("UNKNOWN", f"depth>{depth}")
    steps = 0
    for va in range(at - 4, max(lo, at - 4 * 120) - 1, -4):
        i = dec(va)
        if i is None:
            continue
        steps += 1
        dst = None
        if i.operands and i.operands[0].type == ARM_OP_REG and i.mnemonic not in (
                "str", "strb", "strh", "strd", "stm", "push", "cmp", "tst", "teq",
                "cmn", "b", "bl", "bx", "blx", "mcr", "svc"):
            dst = i.operands[0].reg
        if dst != reg:
            continue
        # found the definition
        if i.mnemonic == "ldr" and len(i.operands) == 2:
            src = i.operands[1]
            if src.type == ARM_OP_MEM and src.mem.base == ARM_REG_PC:
                t, v = pool_of(i)
                if v is None:
                    return ("UNKNOWN", f"ldr literal outside image @0x{va:08X}")
                if BASE <= v < BASE + APP_LEN:
                    return ("LITERAL_CODE", f"0x{va:08X} -> [0x{t:08X}]=0x{v:08X}")
                return ("LITERAL_DATA", f"0x{va:08X} -> [0x{t:08X}]=0x{v:08X}")
            if src.type == ARM_OP_MEM and src.mem.base == ARM_REG_SP:
                return ("STACK", f"0x{va:08X} {i.mnemonic} {i.op_str}")
            if src.type == ARM_OP_MEM:
                b = src.mem.base
                kind, why = def_of(b, va, lo, depth + 1)
                if kind in ("LITERAL_DATA", "LITERAL_CODE"):
                    return ("GLOBAL_SLOT", f"0x{va:08X} {i.mnemonic} {i.op_str}; base {why}")
                return ("UNKNOWN", f"0x{va:08X} {i.mnemonic} {i.op_str}; base {why}")
        if i.mnemonic == "mov" and len(i.operands) == 2 and i.operands[1].type == ARM_OP_REG:
            return def_of(i.operands[1].reg, va, lo, depth + 1)
        if i.mnemonic in ("add", "sub", "orr", "and") and len(i.operands) >= 3 \
                and i.operands[1].type == ARM_OP_REG:
            return def_of(i.operands[1].reg, va, lo, depth + 1)
        if i.mnemonic in ("pop", "ldm", "ldmia") and "pc" in i.op_str:
            return ("STACK", f"0x{va:08X} {i.mnemonic} {i.op_str}")
        return ("UNKNOWN", f"0x{va:08X} {i.mnemonic} {i.op_str}")
    return ("PARAM", f"no local definition within 120 insns before 0x{at:08X}")


def main():
    counts = {}
    flagged = []
    print("== indirect sites and reaching-definition classification")
    for name, lo, hi in RANGES:
        print(f"\n-- {name} [0x{lo:08X},0x{hi:08X})")
        for va in range(lo, hi, 4):
            i = dec(va)
            if i is None:
                continue
            tgt = None
            if i.mnemonic in ("bx", "blx") and i.operands and i.operands[0].type == ARM_OP_REG:
                tgt = i.operands[0].reg
            elif i.mnemonic == "ldr" and i.op_str.startswith("pc"):
                tgt = None  # pc loaded from memory; provenance = the memory word
            elif i.mnemonic == "mov" and i.op_str.startswith("pc"):
                tgt = i.operands[1].reg if len(i.operands) > 1 and i.operands[1].type == ARM_OP_REG else None
            elif i.mnemonic in ("pop", "ldm", "ldmia") and "pc" in i.op_str:
                tgt = None
            else:
                continue
            if tgt is None:
                if i.mnemonic == "ldr" and i.op_str.startswith("pc"):
                    t, v = pool_of(i)
                    kind = ("LITERAL_CODE" if v is not None and BASE <= v < BASE + APP_LEN
                            else "LITERAL_DATA" if v is not None else "UNKNOWN")
                    why = f"0x{va:08X} ldr pc -> 0x{v:08X}" if v is not None else f"0x{va:08X} ldr pc (unresolved)"
                else:
                    kind, why = "STACK", f"0x{va:08X} {i.mnemonic} {i.op_str}"
            else:
                kind, why = def_of(tgt, va, lo)
                why = f"0x{va:08X} {i.mnemonic} {i.op_str}; {why}"
            counts[kind] = counts.get(kind, 0) + 1
            print(f"   {kind:12s} {why}")
            if kind not in ("LITERAL_CODE", "STACK"):
                flagged.append((name, va, kind, why))
    print("\n== summary")
    for k in sorted(counts):
        print(f"  {k:12s}: {counts[k]}")
    print("\n== non-LITERAL_CODE sites requiring explanation")
    if not flagged:
        print("  none")
    for f in flagged:
        print(f"  {f[0]} 0x{f[1]:08X} {f[2]} {f[3]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
