#!/usr/bin/env python3
"""T-474 deterministic checks and in-memory negative/mutation controls.

Never modifies the firmware. Mutations are Python integers or bytearrays only.
The report, not the check count, establishes the interpretation of these results.
"""
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

from t474_boot_gate import BASE, EXPECTED_SHA256, EXPECTED_SIZE, load_verified

MD = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
MD.detail = True
FAILURES = []


def check(condition, label):
    print(f"{'PASS' if condition else 'FAIL'} {label}")
    if not condition:
        FAILURES.append(label)


def word(data, va, base=BASE):
    off = va - base
    return int.from_bytes(data[off:off+4], "little")


def half(data, va):
    off = va - BASE
    return int.from_bytes(data[off:off+2], "little")


def instruction(data, va):
    raw = word(data, va)
    decoded = list(MD.disasm(raw.to_bytes(4, "little"), va))
    assert len(decoded) == 1 and decoded[0].size == 4
    return raw, decoded[0]


def expect_instruction(data, va, expected_raw, mnemonic, operands):
    raw, ins = instruction(data, va)
    check(raw == expected_raw and ins.mnemonic == mnemonic and ins.op_str == operands,
          f"0x{va:08X} word=0x{raw:08X} decode={ins.mnemonic} {ins.op_str}")


def literal(data, ins):
    assert len(ins.operands) >= 2 and ins.operands[1].type == ARM_OP_MEM
    mem = ins.operands[1].mem
    assert mem.base == ARM_REG_PC and not mem.index
    va = ins.address + 8 + mem.disp
    return va, word(data, va)


def fill_model(start_word, end_word, base=BASE, stored_value=0):
    start = base + start_word
    end = base + ((end_word + 0x3F) & ~0x3F)
    intervals = []
    cursor = start
    # Exact semantics of 0x400006AC-0x400006C0, assuming the verified branch enters.
    while cursor != end:
        if cursor > end or end - cursor < 0x10:
            return start, end, intervals, False
        cursor += 0x10  # post-index of the first STR
        intervals.extend([(cursor-0x10, cursor-0x0C), (cursor-0x0C, cursor-0x08),
                          (cursor-0x08, cursor-0x04), (cursor-0x04, cursor)])
        if len(intervals) > 100_000:
            raise ValueError("runaway model")
    merged = []
    for lo, hi in sorted(intervals):
        if merged and merged[-1][1] == lo:
            merged[-1] = (merged[-1][0], hi)
        else:
            merged.append((lo, hi))
    exact = len(merged) == 1 and merged[0] == (start, end) and stored_value == 0
    return start, end, merged, exact


def matches_claimed_fill(start_word, end_word, base=BASE, stored_value=0):
    start, end, merged, exact = fill_model(start_word, end_word, base, stored_value)
    return start == 0x40E37C00 and end == 0x40E68880 and exact


def boot_reachable(data, goal, avoid=frozenset(), table_zero=False, bounds_skip=False):
    """Direct-CFG reachability, treating calls as ordinary returning calls.

    Only the two image-constant guards are constrained. Indirect calls are not
    followed, and exceptional/asynchronous control transfers are out of scope.
    """
    start, end = 0x40000200, 0x40000790
    decoded = list(MD.disasm(data[start-BASE:end-BASE], start))
    instructions = {ins.address: ins for ins in decoded}
    conditional = {"beq", "bne", "bhi", "bls", "bhs", "blo", "bgt", "bge", "blt", "ble", "bmi", "bpl", "bvs", "bvc"}
    todo = [start]
    seen = set()
    while todo:
        va = todo.pop()
        if va in seen or va in avoid or va not in instructions:
            continue
        seen.add(va)
        if va == goal:
            return True
        ins = instructions[va]
        mnemonic = ins.mnemonic
        following = va + 4
        successors = []
        if va == 0x4000078C:  # final indirect transfer; no in-image fall-through
            successors = []
        elif mnemonic == "b":
            successors = [ins.operands[0].imm]
        elif mnemonic in conditional:
            successors = [following]
            take = True
            if va == 0x40000370:
                take = table_zero
            elif va == 0x4000069C:
                take = bounds_skip
            if take:
                successors.append(ins.operands[0].imm)
        elif mnemonic in ("bl", "blx"):
            successors = [following]  # normal-return model; target itself not followed
        elif mnemonic in ("bx", "bkpt") or (mnemonic.startswith("pop") and "pc" in ins.op_str):
            successors = []
        else:
            successors = [following]
        for successor in successors:
            if start <= successor < end and successor not in seen:
                todo.append(successor)
    return False


def bl_target(site, raw):
    if raw >> 24 != 0xEB:
        return None
    imm = raw & 0x00FFFFFF
    if imm & 0x00800000:
        imm -= 0x01000000
    return site + 8 + (imm << 2)


def main():
    image = Path(__file__).resolve().parents[2] / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
    data = load_verified(image)
    check(len(data) == EXPECTED_SIZE, "size constant agrees with verified image")

    print("ADDRESS_AND_DECODE_CONTROLS")
    expect_instruction(data, 0x4000022C, 0xEA000041, "b", "#0x40000338")
    expect_instruction(data, 0x40000760, 0xE3A03101, "mov", "r3, #0x40000000")
    expect_instruction(data, 0x40000764, 0xEA000008, "b", "#0x4000078c")
    expect_instruction(data, 0x40000788, 0xE59F3060, "ldr", "r3, [pc, #0x60]")
    expect_instruction(data, 0x4000078C, 0xE12FFF33, "blx", "r3")
    check(word(data, 0x400007F0) == 0x000031D8, "non-success BLX path loads 0x000031D8")
    check(word(data, 0x4000078C, base=BASE+4) != 0xE12FFF33,
          "MUTANT wrong address translation base+4 breaks instruction identity")
    literal_va, table_pointer = literal(data, instruction(data, 0x40000684)[1])
    check(literal_va == 0x40000798 and table_pointer == 0x40000B00,
          "zero-fill table pointer resolves to VA 0x40000B00")
    check(table_pointer != 0x40000AD0,
          "MUTANT nearby table base 0x40000AD0 is rejected by pointer identity")

    print("CARD1_ZERO_FILL")
    expected_loop = [
        (0x40000684, 0xE59F210C, "ldr", "r2, [pc, #0x10c]"),
        (0x40000688, 0xE592301C, "ldr", "r3, [r2, #0x1c]"),
        (0x4000068C, 0xE592202C, "ldr", "r2, [r2, #0x2c]"),
        (0x40000690, 0xE282203F, "add", "r2, r2, #0x3f"),
        (0x40000694, 0xE3C2203F, "bic", "r2, r2, #0x3f"),
        (0x40000698, 0xE1520003, "cmp", "r2, r3"),
        (0x4000069C, 0x9A000020, "bls", "#0x40000724"),
        (0x400006A0, 0xE2821101, "add", "r1, r2, #0x40000000"),
        (0x400006A4, 0xE2833101, "add", "r3, r3, #0x40000000"),
        (0x400006A8, 0xE3A02000, "mov", "r2, #0"),
        (0x400006AC, 0xE4832010, "str", "r2, [r3], #0x10"),
        (0x400006B0, 0xE1530001, "cmp", "r3, r1"),
        (0x400006B4, 0xE503200C, "str", "r2, [r3, #-0xc]"),
        (0x400006B8, 0xE5032008, "str", "r2, [r3, #-8]"),
        (0x400006BC, 0xE5032004, "str", "r2, [r3, #-4]"),
        (0x400006C0, 0x1AFFFFF9, "bne", "#0x400006ac"),
    ]
    for va, raw, mnemonic, operands in expected_loop:
        expect_instruction(data, va, raw, mnemonic, operands)
    start_word = word(data, 0x40000B1C)
    end_word = word(data, 0x40000B2C)
    check(start_word == 0x00E37C00, "table word 7/start = 0x00E37C00")
    check(end_word == 0x00E68858, "table word 11/raw end = 0x00E68858")
    start, end, merged, exact = fill_model(start_word, end_word)
    print(f"fill_start=0x{start:08X} fill_end=0x{end:08X} length=0x{end-start:X} iterations=0x{(end-start)//0x10:X}")
    print("merged_writes=" + ",".join(f"[0x{lo:08X},0x{hi:08X})" for lo, hi in merged))
    check(start == 0x40E37C00 and end == 0x40E68880 and exact,
          "modeled stores cover exactly [0x40E37C00,0x40E68880) with zero")
    check((end_word & 0x3F) == 0x18 and ((end_word + 0x3F) & ~0x3F) == 0x00E68880,
          "rounding arithmetic: raw end low six bits = 0x18 and rounded end = 0x00E68880")
    check(not matches_claimed_fill(start_word + 0x10, end_word),
          "MUTANT start table word +0x10 breaks exact claimed range")
    check(not matches_claimed_fill(start_word, end_word - 0x40),
          "MUTANT raw end table word -0x40 breaks exact claimed range")
    check(not matches_claimed_fill(start_word, end_word, base=BASE+0x1000),
          "MUTANT load base +0x1000 breaks exact claimed VA range")
    check(not matches_claimed_fill(start_word, end_word, stored_value=1),
          "MUTANT stored value 1 breaks zero-store property")
    check(end > start, "unsigned BLs guard is false for the actual bounds, so loop is entered")

    print("CARD1_CONTROL_FLOW_CONSTANTS")
    check(word(data, 0x40000B00) == 6, "image table word 0 = 6, not alternate-path value zero")
    expect_instruction(data, 0x40000364, 0xE59F342C, "ldr", "r3, [pc, #0x42c]")
    expect_instruction(data, 0x40000368, 0xE5932000, "ldr", "r2, [r3]")
    expect_instruction(data, 0x40000370, 0x0A0000D4, "beq", "#0x400006c8")
    alt_literal_va, alt_table = literal(data, instruction(data, 0x40000364)[1])
    check(alt_literal_va == 0x40000798 and alt_table == 0x40000B00,
          "alternate-path guard reads the same 0x40000B00 word")
    expect_instruction(data, 0x400006C4, 0xEA000016, "b", "#0x40000724")
    expect_instruction(data, 0x40000760, 0xE3A03101, "mov", "r3, #0x40000000")
    completion = frozenset({0x400006C4})
    check(boot_reachable(data, 0x40000760),
          "direct-CFG success path to mov r3,#0x40000000 is reachable in normal-return model")
    check(not boot_reachable(data, 0x40000760, avoid=completion),
          "no direct-CFG path to the base-target success setup avoids zero-loop completion")
    check(boot_reachable(data, 0x40000788, avoid=completion),
          "error path can reach shared BLX setup 0x40000788 without the fill (target 0x31D8)")
    check(boot_reachable(data, 0x40000760, avoid=completion, table_zero=True),
          "MUTANT table word 0 opens alternate path that bypasses zero-loop completion")
    check(boot_reachable(data, 0x40000760, avoid=completion, bounds_skip=True),
          "MUTANT end<=start guard opens guarded bypass of zero-loop completion")

    print("CARD2_ZERO_REGION_AND_CONTAINMENT")
    region_start, region_end = 0x40E38274, 0x40E38348
    blob = data[region_start-BASE:region_end-BASE]
    check(len(blob) == 0xD4 and not any(blob), "all 212 bytes in Card-2 region are zero")
    check(start <= region_start and region_end <= end, "Card-2 VA range is contained in Card-1 fill")
    check(region_start - start == 0x674 and region_end - start == 0x748,
          "Card-2 offsets within fill are [0x674,0x748)")
    mutant = bytearray(blob)
    mutant[0] = 1
    check(any(mutant), "MUTANT first nonzero byte is detected")
    mutant = bytearray(blob)
    mutant[-1] = 1
    check(any(mutant), "MUTANT last nonzero byte is detected (end-exclusive boundary control)")
    check(any(data[0xB00:0xB01]), "positive nonzero control at file offset 0xB00")

    print("CARD3_EXPECTED_WORDS_AND_ACTUAL_COMPARE")
    expected = [0x8E05, 0xBDE6, 0xCD8F, 0xD350, 0x9677, 0xB757]
    actual = [half(data, va) for va in range(0x40000B94, 0x40000BAC, 4)]
    print("actual_halfwords=" + ",".join(f"0x{value:04X}" for value in actual))
    check(actual == expected, "six little-endian halfwords match Card 3")
    mutant_values = actual.copy()
    mutant_values[0] ^= 1
    check(mutant_values != expected, "MUTANT one expected-value bit is detected")
    compare_code = [
        (0x4002A174, 0xE3700001, "cmn", "r0, #1"),
        (0x4002A17C, 0xE1A02000, "mov", "r2, r0"),
        (0x4002A180, 0x1A00000B, "bne", "#0x4002a1b4"),
        (0x4002A188, 0xE59F3060, "ldr", "r3, [pc, #0x60]"),
        (0x4002A198, 0xE7D32081, "ldrb", "r2, [r3, r1, lsl #1]"),
        (0x4002A1A8, 0xE59F3044, "ldr", "r3, [pc, #0x44]"),
        (0x4002A1AC, 0xE1D314B0, "ldrh", "r1, [r3, #0x40]"),
        (0x4002A1B4, 0xE59F3038, "ldr", "r3, [pc, #0x38]"),
        (0x4002A1BC, 0xE1D310B0, "ldrh", "r1, [r3]"),
        (0x4002A1C4, 0xE1510002, "cmp", "r1, r2"),
        (0x4002A1C8, 0x0A000006, "beq", "#0x4002a1e8"),
        (0x4002A1D0, 0xE1520003, "cmp", "r2, r3"),
        (0x4002A1E0, 0xE3A00001, "mov", "r0, #1"),
        (0x4002A1E8, 0xE3A00000, "mov", "r0, #0"),
    ]
    for va, raw, mnemonic, operands in compare_code:
        expect_instruction(data, va, raw, mnemonic, operands)
    _, c80_pointer = literal(data, instruction(data, 0x4002A188)[1])
    c00_literal_va, c00_pointer = literal(data, instruction(data, 0x4002A1B4)[1])
    _, c00_pointer_2 = literal(data, instruction(data, 0x4002A1A8)[1])
    check(c80_pointer == 0x40000C80, "r0==-1 expected operand is built from 0x40000C80, not six-word table")
    check(c00_pointer == 0x40000C00 and c00_pointer_2 == 0x40000C00,
          "actual accumulator literal is 0x40000C00")
    check(c00_literal_va == 0x4002A1F4 and c00_pointer != 0x40000B00,
          "MUTANT/ALTERNATIVE table base 0x40000B00 is not the compare routine's literal")
    check(word(data, 0x4002A1F8) == 0x88888888, "mismatch sentinel is 0x88888888")

    print("CARD3_BYTE_SUM_AND_ACCUMULATION")
    for va, raw, mnemonic, operands in [
        (0x40029E38, 0xE59F6320, "ldr", "r6, [pc, #0x320]"),
        (0x40029E48, 0xE5968000, "ldr", "r8, [r6]"),
        (0x40029E4C, 0xEB00B7BB, "bl", "#0x40057d40"),
        (0x40029E50, 0xE0800008, "add", "r0, r0, r8"),
        (0x40029E54, 0xE5860000, "str", "r0, [r6]"),
        (0x40057D4C, 0xE7D0C003, "ldrb", "ip, [r0, r3]"),
        (0x40057D54, 0xE082200C, "add", "r2, r2, ip"),
        (0x40057D60, 0xE6FF0072, "uxth", "r0, r2"),
    ]:
        expect_instruction(data, va, raw, mnemonic, operands)
    _, accumulator_pointer = literal(data, instruction(data, 0x40029E38)[1])
    check(accumulator_pointer == 0x40000C00, "sum helper result is accumulated through 0x40000C00 pointer")
    _, initial_range_pointer = literal(data, instruction(data, 0x40029E04)[1])
    check(initial_range_pointer == 0x40000E80,
          "visible initial range bound comes from 0x40000E80 structure, not directly 0x40000B00")

    print("OTHER_LOW_COPY_LOOPS_AND_MIDDLE_RANGE_WRITE")
    for va, raw, mnemonic, operands in [
        (0x400005F4, 0xE59F11B0, "ldr", "r1, [pc, #0x1b0]"),
        (0x400005F8, 0xE59F21A4, "ldr", "r2, [pc, #0x1a4]"),
        (0x400005FC, 0xE59FE1CC, "ldr", "lr, [pc, #0x1cc]"),
        (0x40000604, 0xE79E0003, "ldr", "r0, [lr, r3]"),
        (0x40000608, 0xE7830001, "str", "r0, [r3, r1]"),
        (0x4000060C, 0xE2833004, "add", "r3, r3, #4"),
        (0x40000610, 0xE083C001, "add", "ip, r3, r1"),
        (0x40000614, 0xE15C0002, "cmp", "ip, r2"),
        (0x4000061C, 0x1AFFFFF8, "bne", "#0x40000604"),
    ]:
        expect_instruction(data, va, raw, mnemonic, operands)
    _, first_dest = literal(data, instruction(data, 0x400005F4)[1])
    _, first_dest_end = literal(data, instruction(data, 0x400005F8)[1])
    _, first_source = literal(data, instruction(data, 0x400005FC)[1])
    first_length = first_dest_end - first_dest
    print(f"loop_0x40000604 source=[0x{first_source:08X},0x{first_source+first_length:08X}) dest=[0x{first_dest:08X},0x{first_dest+first_length:08X}) length=0x{first_length:X}")
    check((first_dest, first_dest_end, first_source) == (0x3F000000, 0x3F000674, 0x40E37C00),
          "first copy has high source but low destination, length 0x674")
    check(first_source + first_length == region_start,
          "first copy source ends exactly at Card-2 region start")
    for va, raw, mnemonic, operands in [
        (0x40000644, 0xE59F1168, "ldr", "r1, [pc, #0x168]"),
        (0x40000648, 0xE59F0160, "ldr", "r0, [pc, #0x160]"),
        (0x40000650, 0xE7942003, "ldr", "r2, [r4, r3]"),
        (0x40000654, 0xE7832001, "str", "r2, [r3, r1]"),
        (0x4000065C, 0xE0832001, "add", "r2, r3, r1"),
        (0x40000660, 0xE1520000, "cmp", "r2, r0"),
        (0x40000664, 0x1AFFFFF9, "bne", "#0x40000650"),
        (0x4000066C, 0xE4821004, "str", "r1, [r2], #4"),
        (0x40000674, 0xE59F315C, "ldr", "r3, [pc, #0x15c]"),
        (0x40000678, 0xE3A01000, "mov", "r1, #0"),
        (0x4000067C, 0xE1520003, "cmp", "r2, r3"),
        (0x40000680, 0x1AFFFFF9, "bne", "#0x4000066c"),
    ]:
        expect_instruction(data, va, raw, mnemonic, operands)
    _, second_dest = literal(data, instruction(data, 0x40000644)[1])
    _, second_dest_end = literal(data, instruction(data, 0x40000648)[1])
    _, low_zero_end = literal(data, instruction(data, 0x40000674)[1])
    second_source = first_source + (first_length & ~3)
    check(second_dest == second_dest_end and second_dest == 0x3F00E000,
          "second copy loop has zero length for this image")
    check(second_source == region_start,
          "zero-length second copy's source base is Card-2 region start")
    print(f"loop_0x40000650 source_base=0x{second_source:08X} dest=[0x{second_dest:08X},0x{second_dest_end:08X}) length=0")
    print(f"loop_0x4000066C dest=[0x{second_dest_end:08X},0x{low_zero_end:08X}) length=0x{low_zero_end-second_dest_end:X} value=0")
    check(low_zero_end == 0x3F00E700, "following low-memory zero loop ends at 0x3F00E700")
    for va, raw, mnemonic, operands in [
        (0x400018A8, 0xE30D1C58, "movw", "r1, #0xdc58"),
        (0x400018AC, 0xE34410D5, "movt", "r1, #0x40d5"),
        (0x400018B0, 0xE5910000, "ldr", "r0, [r1]"),
        (0x400018B8, 0xE2800001, "add", "r0, r0, #1"),
        (0x400018BC, 0xE5810000, "str", "r0, [r1]"),
        (0x4000193C, 0xE30D3C58, "movw", "r3, #0xdc58"),
        (0x40001940, 0xE34430D5, "movt", "r3, #0x40d5"),
        (0x40001944, 0xE5932000, "ldr", "r2, [r3]"),
        (0x40001948, 0xE2522001, "subs", "r2, r2, #1"),
        (0x4000194C, 0xE5832000, "str", "r2, [r3]"),
    ]:
        expect_instruction(data, va, raw, mnemonic, operands)
    irq_counter = (0x40D5 << 16) | 0xDC58
    check(irq_counter == 0x40D5DC58 and 0x40001820 <= irq_counter < 0x40D5EFD0,
          "IRQ increment/decrement writes are inside the requested middle VA range")
    mutant_counter = (0x40E3 << 16) | 0xDC58
    check(not (0x40001820 <= mutant_counter < 0x40D5EFD0),
          "MUTANT MOVT high half changes the counter outside the middle range")

    print("COPY_HELPER_AND_BRANCH_ARITHMETIC")
    for va, raw, mnemonic, operands in [
        (0x40000804, 0xE0802002, "add", "r2, r0, r2"),
        (0x40000808, 0xE4913004, "ldr", "r3, [r1], #4"),
        (0x4000080C, 0xE4803004, "str", "r3, [r0], #4"),
        (0x40000810, 0xE1500002, "cmp", "r0, r2"),
        (0x40000814, 0x1AFFFFFB, "bne", "#0x40000808"),
    ]:
        expect_instruction(data, va, raw, mnemonic, operands)
    check(bl_target(0x4000088C, word(data, 0x4000088C)) == 0x40000804,
          "positive BL decoder control at 0x4000088C")
    check(bl_target(0x400004C8, word(data, 0x400004C8)) == 0x400008E8,
          "second positive BL decoder control at 0x400004C8")
    check(bl_target(0x4000088C, word(data, 0x4000088C) ^ 1) != 0x40000804,
          "MUTANT BL immediate changes decoded target")
    check(bl_target(0x40000890, word(data, 0x4000088C)) != 0x40000804,
          "MUTANT site/base address changes decoded target")
    hits = []
    for off in range(0, len(data), 4):
        raw = int.from_bytes(data[off:off+4], "little")
        if bl_target(BASE+off, raw) == 0x40000804:
            hits.append(BASE+off)
    print("direct_BL_callers_of_0x40000804=" + ",".join(f"0x{hit:08X}" for hit in hits))
    check(hits == [0x4000088C, 0x4000089C],
          "whole-image aligned-word scan finds exactly two direct BL callers (indirect calls out of scope)")
    # Actual call operands reconstructed from 0x40000878-0x4000089C.
    copy_calls = [
        (0x4000088C, 0x40000C80, 0x3F000000, 0x200),
        (0x4000089C, 0x40000E80, 0x3F00C518, 0x24),
    ]
    for site, dest, source, length in copy_calls:
        print(f"copy_call=0x{site:08X} source=[0x{source:08X},0x{source+length:08X}) dest=[0x{dest:08X},0x{dest+length:08X}) length=0x{length:X}")
        check(length % 4 == 0 and dest + length <= 0x40001820,
              f"copy at 0x{site:08X} ends below VA 0x40001820")

    print(f"SUMMARY failed_checks={len(FAILURES)}")
    if FAILURES:
        for failure in FAILURES:
            print("FAILED " + failure)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
