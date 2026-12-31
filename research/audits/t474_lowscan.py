#!/usr/bin/env python3
"""Bounded A32 store/back-branch census for T-474's low 0x2000 bytes.

This is an evidence-generation aid, not a proof that indirect/data-driven writes are
impossible. Code ranges were selected from direct control flow and function/literal
boundaries; excluded intervals are printed for independent inspection.
"""
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG, ARM_REG_PC

from t474_boot_gate import BASE, load_verified

LOW_START = 0x40000000
LOW_END = 0x40002000
MID_START = 0x40001820
HIGH_START = 0x40D5EFD0

# End-exclusive A32 intervals identified by direct branches/calls and literal pools.
CODE_RANGES = [
    (0x0000, 0x003C, "exception vectors and FIQ entry"),
    (0x0200, 0x0790, "claimed boot entry and final transfers"),
    (0x07F4, 0x0804, "hardware halfword reader"),
    (0x0804, 0x081C, "argument-driven word copy"),
    (0x081C, 0x0874, "boot geometry initializer"),
    (0x0878, 0x08C0, "runtime-table initializer"),
    (0x08D4, 0x08E4, "MMIO byte setter"),
    (0x08E8, 0x0908, "loader wrapper"),
    (0x0910, 0x0918, "constant return"),
    (0x0918, 0x0940, "callback-table initializer"),
    (0x0EC0, 0x0F78, "reset/stack setup"),
    (0x0F7C, 0x1038, "core-zero/MMIO setup"),
    (0x103C, 0x1090, "core handoff"),
    (0x10A0, 0x112C, "low-memory table initialization"),
    (0x114C, 0x11C8, "cache/MMU control wrapper"),
    (0x11C8, 0x11FC, "MMU disable"),
    (0x11FC, 0x1210, "cache control wrapper"),
    (0x1210, 0x1240, "cache control wrapper 2"),
    (0x1240, 0x12C4, "page-table initialization"),
    (0x12D4, 0x138C, "MMU/page-table setup"),
    (0x13B0, 0x1430, "page-table update"),
    (0x143C, 0x1474, "MMU configuration"),
    (0x147C, 0x148C, "two MMU configuration entries"),
    (0x148C, 0x1770, "secondary-core handoff"),
    (0x17A0, 0x17AC, "high-memory word setter"),
    (0x17B0, 0x17BC, "high-memory word setter 2"),
    (0x17C0, 0x1804, "interrupt-controller setup"),
    (0x1820, 0x1824, "empty return"),
    (0x1824, 0x1840, "core mailbox"),
    (0x1840, 0x1868, "TLB/cache control"),
    (0x186C, 0x1898, "TLB/cache control 2"),
    (0x18A0, 0x1C54, "IRQ dispatch/context switch"),
    (0x1C88, 0x1D44, "range validation/maintenance caller"),
    (0x1D4C, 0x1D9C, "range validation wrapper"),
    (0x1D9C, 0x1E40, "high-memory structure setters"),
    (0x1E40, 0x2000, "fault dispatcher prefix (continues above scan)"),
]


def u32(data, off):
    return int.from_bytes(data[off:off+4], "little")


def main():
    image_path = Path(__file__).resolve().parents[2] / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
    data = load_verified(image_path)
    low = data[:0x2000]
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    md.skipdata = False

    instructions = []
    labels = {}
    print("CODE_RANGES")
    covered = 0
    for start, end, label in CODE_RANGES:
        blob = low[start:end]
        decoded = list(md.disasm(blob, BASE + start))
        used = sum(ins.size for ins in decoded)
        print(f"[0x{BASE+start:08X},0x{BASE+end:08X}) {label}: instructions={len(decoded)} decoded=0x{used:X} undecoded=0x{end-start-used:X}")
        if used != end - start:
            raise SystemExit("incomplete decode in selected code range")
        instructions.extend(decoded)
        labels.update({ins.address: label for ins in decoded})
        covered += end - start
    print(f"selected_code_bytes=0x{covered:X} selected_code_fraction={covered/0x2000:.6f}")
    print("EXCLUDED_INTERVALS (data/literal pools/zero fill, not claimed non-code solely by this script)")
    cursor = 0
    for start, end, label in CODE_RANGES:
        if start > cursor:
            blob = low[cursor:start]
            nonzero = sum(byte != 0 for byte in blob)
            print(f"[0x{BASE+cursor:08X},0x{BASE+start:08X}) length=0x{start-cursor:X} nonzero_bytes={nonzero}")
        cursor = end
    if cursor < 0x2000:
        raise SystemExit("range list does not reach scan end")

    print("BACKWARD_BRANCH_LOOPS_WITH_MEMORY_WRITES_OR_CALLS")
    for ins in instructions:
        if not ins.mnemonic.startswith("b") or ins.mnemonic in ("bl", "blx") or not ins.operands:
            continue
        if ins.operands[0].type != ARM_OP_IMM:
            continue
        target = ins.operands[0].imm
        if target >= ins.address or target < LOW_START:
            continue
        body = [candidate for candidate in instructions if target <= candidate.address <= ins.address]
        interesting = [candidate for candidate in body if candidate.mnemonic.startswith(("str", "stm", "vstm")) or candidate.mnemonic in ("bl", "blx")]
        if not interesting:
            continue
        print(f"loop_back_edge=0x{ins.address:08X} target=0x{target:08X} instruction=0x{u32(low, ins.address-BASE):08X} {ins.mnemonic} {ins.op_str}")
        for candidate in interesting:
            raw = u32(low, candidate.address-BASE)
            print(f"  0x{candidate.address:08X}: 0x{raw:08X} {candidate.mnemonic} {candidate.op_str}")

    # Conservative straight-line constant propagation. It deliberately resets at
    # branches/calls and on unknown register writes; unresolved stores remain visible.
    print("STORE_CENSUS")
    constants = {}
    direct_targets = []
    for ins in instructions:
        # Stop propagation across any control transfer. New blocks rebuild constants.
        if ins.mnemonic.startswith("str") or ins.mnemonic.startswith("stm") or ins.mnemonic.startswith("vstm"):
            rendered = []
            if ins.mnemonic.startswith(("stm", "vstm")) and ins.operands and ins.operands[0].type == ARM_OP_REG:
                base = ins.operands[0].reg
                if base in constants:
                    address = constants[base]
                    direct_targets.append((ins.address, address, ins.mnemonic, ins.op_str))
                    rendered.append(f"resolved_base=0x{address:08X}")
                else:
                    rendered.append("resolved_base=UNKNOWN")
            for op in ins.operands:
                if op.type == ARM_OP_MEM:
                    base = op.mem.base
                    if base in constants:
                        address = (constants[base] + op.mem.disp) & 0xFFFFFFFF
                        if op.mem.index and op.mem.index in constants:
                            address = (address + constants[op.mem.index]) & 0xFFFFFFFF
                        elif op.mem.index:
                            address = None
                        if address is not None:
                            direct_targets.append((ins.address, address, ins.mnemonic, ins.op_str))
                            rendered.append(f"resolved_mem=0x{address:08X}")
                        else:
                            rendered.append("resolved_mem=UNKNOWN_INDEX")
                    else:
                        rendered.append("resolved_mem=UNKNOWN")
            raw = u32(low, ins.address-BASE)
            print(f"0x{ins.address:08X}: 0x{raw:08X} {ins.mnemonic} {ins.op_str} {' '.join(rendered)}")

        # Model only constant constructions needed for direct-address evidence.
        handled = False
        if ins.mnemonic.startswith("ldr") and len(ins.operands) >= 2 and ins.operands[0].type == ARM_OP_REG and ins.operands[1].type == ARM_OP_MEM:
            dest, mem = ins.operands[0].reg, ins.operands[1].mem
            if mem.base == ARM_REG_PC and not mem.index:
                literal_va = ins.address + 8 + mem.disp
                literal_off = literal_va - BASE
                if 0 <= literal_off <= len(data) - 4:
                    constants[dest] = u32(data, literal_off)
                    handled = True
        if ins.mnemonic in ("mov", "movw") and len(ins.operands) == 2 and ins.operands[0].type == ARM_OP_REG:
            dest, source = ins.operands[0].reg, ins.operands[1]
            if source.type == ARM_OP_IMM:
                constants[dest] = source.imm & 0xFFFFFFFF
                handled = True
            elif source.type == ARM_OP_REG and source.reg in constants:
                constants[dest] = constants[source.reg]
                handled = True
        if ins.mnemonic == "movt" and len(ins.operands) == 2 and ins.operands[0].type == ARM_OP_REG and ins.operands[1].type == ARM_OP_IMM:
            dest = ins.operands[0].reg
            if dest in constants:
                constants[dest] = (constants[dest] & 0xFFFF) | ((ins.operands[1].imm & 0xFFFF) << 16)
                handled = True
        if ins.mnemonic in ("add", "sub", "orr") and len(ins.operands) >= 3 and ins.operands[0].type == ARM_OP_REG:
            dest = ins.operands[0].reg
            left, right = ins.operands[1], ins.operands[2]
            if left.type == ARM_OP_REG and left.reg in constants and right.type == ARM_OP_IMM:
                if ins.mnemonic == "add":
                    constants[dest] = (constants[left.reg] + right.imm) & 0xFFFFFFFF
                elif ins.mnemonic == "sub":
                    constants[dest] = (constants[left.reg] - right.imm) & 0xFFFFFFFF
                else:
                    constants[dest] = (constants[left.reg] | right.imm) & 0xFFFFFFFF
                handled = True
        if not handled:
            for reg in ins.regs_write:
                constants.pop(reg, None)
        if ins.mnemonic.startswith("b") or ins.mnemonic in ("bl", "blx"):
            constants.clear()

    print("RESOLVED_DIRECT_STORE_TARGETS_IN_REQUESTED_RANGES")
    for site, target, mnemonic, operands in direct_targets:
        if target >= HIGH_START or MID_START <= target < HIGH_START:
            raw = u32(low, site-BASE)
            print(f"site=0x{site:08X} word=0x{raw:08X} target=0x{target:08X} {mnemonic} {operands}")
    print("END_CENSUS")


if __name__ == "__main__":
    main()
