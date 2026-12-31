#!/usr/bin/env python3
"""T-474 tranche 2: fresh, bounded, read-only APP reference scans.

Raw encoding scans include data as potential instruction positions. Counts therefore
measure positions/classes examined, not executed code. Target hits must be classified
separately. No firmware mutation is performed; controls use synthetic byte arrays.
"""
import argparse
import hashlib
import struct
from collections import defaultdict
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN, CS_MODE_THUMB
from capstone.arm import ARM_OP_MEM, ARM_REG_PC

BASE = 0x40000000
EXPECTED_SIZE = 14_910_464
EXPECTED_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
IMAGE = Path(__file__).resolve().parents[2] / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
CAVE_FILE_START = 0x93DB1C
CAVE_FILE_END = 0x93E000
CAVE_START = BASE + CAVE_FILE_START
CAVE_END = BASE + CAVE_FILE_END
SUB_END = 0x4093DBF0
PAGE_START = 0x4093D000
PAGE_END = 0x4093E000
PAIR_WINDOW = 32  # bytes; conservative interpretation of "within a few instructions"


def load_verified(path=IMAGE):
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    print(f"image={path}")
    print(f"size={len(data)} expected={EXPECTED_SIZE} match={len(data)==EXPECTED_SIZE}")
    print(f"sha256={digest} match={digest==EXPECTED_SHA256}")
    if len(data) != EXPECTED_SIZE or digest != EXPECTED_SHA256:
        raise SystemExit("refusing analysis: size/hash mismatch")
    return data


def sign24(value):
    return value - (1 << 24) if value & 0x800000 else value


def ror32(value, amount):
    if amount == 0:
        return value
    return ((value >> amount) | (value << (32 - amount))) & 0xFFFFFFFF


def resolve_pc_rm_immediate_shift(word, va):
    """Resolve operand2 when Rm=PC and the shift is immediate; otherwise None.

    Register-controlled shifts and RRX depend on additional state and stay unresolved.
    """
    if word & 0x10 or (word & 0xF) != 0xF:
        return None
    value = va + 8
    shift = (word >> 7) & 0x1F
    kind = (word >> 5) & 3
    if kind == 0:  # LSL
        return (value << shift) & 0xFFFFFFFF
    if kind == 1:  # LSR, zero means 32
        return 0 if shift == 0 else value >> shift
    if kind == 2:  # ASR, zero means 32
        if shift == 0:
            return 0xFFFFFFFF if value & 0x80000000 else 0
        signed = value if value < 0x80000000 else value - 0x100000000
        return (signed >> shift) & 0xFFFFFFFF
    if shift == 0:  # RRX includes the current carry flag
        return None
    return ror32(value, shift)


def a32_mov_imm(word):
    return ((word >> 4) & 0xF000) | (word & 0xFFF)


def decode_a32_mov(word):
    """Return (kind, rd, imm16) for A32 MOVW/MOVT, else None."""
    if word >> 28 == 0xF:
        return None
    tag = word & 0x0FF00000
    if tag == 0x03000000:
        return "MOVW", (word >> 12) & 0xF, a32_mov_imm(word)
    if tag == 0x03400000:
        return "MOVT", (word >> 12) & 0xF, a32_mov_imm(word)
    return None


def decode_t32_mov(hw1, hw2):
    """Return (kind, rd, imm16) for T32 MOVW/MOVT, else None."""
    tag = hw1 & 0xFBF0
    if tag == 0xF240:
        kind = "MOVW"
    elif tag == 0xF2C0:
        kind = "MOVT"
    else:
        return None
    imm4 = hw1 & 0xF
    i = (hw1 >> 10) & 1
    imm3 = (hw2 >> 12) & 7
    rd = (hw2 >> 8) & 0xF
    imm8 = hw2 & 0xFF
    imm16 = (imm4 << 12) | (i << 11) | (imm3 << 8) | imm8
    return kind, rd, imm16


def encode_a32_mov(kind, rd, imm16):
    word = 0xE3000000 if kind == "MOVW" else 0xE3400000
    return word | ((imm16 >> 12) << 16) | (rd << 12) | (imm16 & 0xFFF)


def encode_t32_mov(kind, rd, imm16):
    hw1 = 0xF240 if kind == "MOVW" else 0xF2C0
    hw1 |= ((imm16 >> 12) & 0xF) | (((imm16 >> 11) & 1) << 10)
    hw2 = (((imm16 >> 8) & 7) << 12) | (rd << 8) | (imm16 & 0xFF)
    return hw1, hw2


def scan_any_offset_words(data, start, end):
    """Scan all byte offsets for addresses in [start,end), plus bit0-set forms."""
    normal, odd = [], []
    # This range-specific scan is exact for the Card-4 subrange, whose addresses
    # all have bytes DB 93 40 at positions 1..3. The fallback below handles other ranges.
    if (start >> 8) == ((end - 1) >> 8):
        marker = bytes([(start >> 8) & 0xFF, (start >> 16) & 0xFF, (start >> 24) & 0xFF])
        pos = 0
        candidates = 0
        while True:
            found = data.find(marker, pos)
            if found < 0:
                break
            candidates += 1
            off = found - 1
            if off >= 0:
                value = data[off] | (data[off+1] << 8) | (data[off+2] << 16) | (data[off+3] << 24)
                if start <= value < end:
                    normal.append((off, value))
                if value & 1 and start <= (value & ~1) < end:
                    odd.append((off, value))
            pos = found + 1
    else:
        candidates = len(data) - 3
        for off in range(len(data) - 3):
            value = struct.unpack_from("<I", data, off)[0]
            if start <= value < end:
                normal.append((off, value))
            if value & 1 and start <= (value & ~1) < end:
                odd.append((off, value))
    return normal, odd, candidates


def pair_movs(movs, t32=False):
    """Find MOVW(low page) -> MOVT(0x4093), same Rd, within PAIR_WINDOW bytes."""
    recent = defaultdict(list)
    pairs = []
    for mov in movs:
        off, va, kind, rd, imm, raw = mov
        if kind == "MOVW":
            recent[rd].append(mov)
            continue
        if imm != 0x4093:
            continue
        for prior in reversed(recent[rd]):
            if off - prior[0] > PAIR_WINDOW:
                break
            if 0xD000 <= prior[4] < 0xE000:
                pairs.append((prior, mov))
    return pairs


def print_mov(label, mov):
    off, va, kind, rd, imm, raw = mov
    if isinstance(raw, tuple):
        print(f"  {label} file=0x{off:X} va=0x{va:08X} hw1=0x{raw[0]:04X} hw2=0x{raw[1]:04X} {kind} r{rd},#0x{imm:04X}")
    else:
        print(f"  {label} file=0x{off:X} va=0x{va:08X} word=0x{raw:08X} {kind} r{rd},#0x{imm:04X}")


def full_scan(data):
    cave = data[CAVE_FILE_START:CAVE_FILE_END]
    print("ZERO_REGION")
    print(f"file=[0x{CAVE_FILE_START:X},0x{CAVE_FILE_END:X}) va=[0x{CAVE_START:08X},0x{CAVE_END:08X}) length={len(cave)}")
    print(f"sha256={hashlib.sha256(cave).hexdigest()}")
    print(f"nonzero_bytes={sum(byte != 0 for byte in cave)}")
    print(f"subregion_file=[0x{CAVE_FILE_START:X},0x{CAVE_FILE_START+0xD4:X}) subregion_va=[0x{CAVE_START:08X},0x{SUB_END:08X}) length=0xD4")

    a32_positions = len(data) // 4
    counts = defaultdict(int)
    target_hits = defaultdict(list)
    pc_register_examples = []
    a32_movs = []

    for off in range(0, len(data), 4):
        word = struct.unpack_from("<I", data, off)[0]
        va = BASE + off
        cond = word >> 28

        # (c) B/BL and BLX(immediate), every aligned word position.
        if ((word >> 25) & 7) == 5:
            imm = sign24(word & 0x00FFFFFF)
            if cond == 0xF:
                counts["BLX_imm"] += 1
                target = (va + 8 + (imm << 2) + (((word >> 24) & 1) << 1)) & 0xFFFFFFFF
                kind = "BLX_imm"
            else:
                kind = "BL" if (word & 0x01000000) else "B"
                counts[kind] += 1
                target = (va + 8 + (imm << 2)) & 0xFFFFFFFF
            if CAVE_START <= target < SUB_END:
                target_hits[kind].append((off, va, word, target))

        if cond != 0xF:
            # (a) A32 LDR Rt,[PC,#+/-imm12], P=1,W=0,B=0,L=1.
            if ((word >> 26) & 3) == 1 and not ((word >> 25) & 1) and ((word >> 24) & 1) and not ((word >> 22) & 1) and not ((word >> 21) & 1) and ((word >> 20) & 1) and ((word >> 16) & 0xF) == 0xF:
                counts["LDR_literal"] += 1
                imm = word & 0xFFF
                target = va + 8 + (imm if (word & 0x00800000) else -imm)
                if CAVE_START <= target < SUB_END:
                    target_hits["LDR_literal"].append((off, va, word, target))

            # (a) A32 LDRD/STRD immediate literal, P=1,W=0,I=0,Rn=PC.
            if ((word >> 25) & 7) == 0 and ((word >> 24) & 1) and not ((word >> 22) & 1) and not ((word >> 21) & 1) and not ((word >> 20) & 1) and ((word >> 16) & 0xF) == 0xF and (word & 0xF0) in (0xD0, 0xF0):
                kind = "LDRD_literal" if (word & 0xF0) == 0xD0 else "STRD_literal"
                counts[kind] += 1
                imm = ((word >> 4) & 0xF0) | (word & 0xF)
                target = va + 8 + (imm if (word & 0x00800000) else -imm)
                if CAVE_START <= target < SUB_END:
                    target_hits[kind].append((off, va, word, target))

            # (a) ADD/SUB Rd,PC,...: resolve immediate operand2; count register forms separately.
            if ((word >> 26) & 3) == 0 and ((word >> 21) & 0xF) in (2, 4) and ((word >> 16) & 0xF) == 0xF:
                opcode = (word >> 21) & 0xF
                if (word >> 25) & 1:
                    kind = "ADD_pc_imm" if opcode == 4 else "SUB_pc_imm"
                    counts[kind] += 1
                    immediate = ror32(word & 0xFF, ((word >> 8) & 0xF) * 2)
                    target = (va + 8 + immediate) & 0xFFFFFFFF if opcode == 4 else (va + 8 - immediate) & 0xFFFFFFFF
                    if CAVE_START <= target < SUB_END:
                        target_hits[kind].append((off, va, word, target))
                else:
                    shifted = resolve_pc_rm_immediate_shift(word, va)
                    if shifted is None:
                        counts["ADD_SUB_pc_register_unresolved"] += 1
                        if len(pc_register_examples) < 32:
                            pc_register_examples.append((off, va, word))
                    else:
                        kind = "ADD_pc_RmPC" if opcode == 4 else "SUB_pc_RmPC"
                        counts[kind] += 1
                        target = (va + 8 + shifted) & 0xFFFFFFFF if opcode == 4 else (va + 8 - shifted) & 0xFFFFFFFF
                        if CAVE_START <= target < SUB_END:
                            target_hits[kind].append((off, va, word, target))

            mov = decode_a32_mov(word)
            if mov:
                kind, rd, imm = mov
                counts[f"A32_{kind}"] += 1
                a32_movs.append((off, va, kind, rd, imm, word))
                if kind == "MOVT" and imm == 0x4093:
                    counts["A32_MOVT_high_4093"] += 1
                if kind == "MOVW" and 0xD000 <= imm < 0xE000:
                    counts["A32_MOVW_low_Dxxx"] += 1

    print("A32_SCAN_COUNTS")
    print(f"aligned_positions={a32_positions} bytes=0x{len(data):X}")
    for key in sorted(counts):
        print(f"{key}={counts[key]}")
    print("A32_TARGET_HITS")
    any_a32_hit = False
    for key in sorted(target_hits):
        hits = target_hits[key]
        print(f"{key}_hits={len(hits)}")
        for off, va, word, target in hits:
            any_a32_hit = True
            context = data[max(0,off-16):min(len(data),off+20)].hex()
            print(f"  file=0x{off:X} va=0x{va:08X} word=0x{word:08X} target=0x{target:08X} context={context}")
    if not any_a32_hit:
        print("no A32 literal/PC-arithmetic/branch target hits in Card-4 subrange")
    print(f"ADD_SUB_pc_register_examples_shown={len(pc_register_examples)} total={counts['ADD_SUB_pc_register_unresolved']} (register value unresolved; raw positions include data)")
    for off, va, word in pc_register_examples[:8]:
        print(f"  example file=0x{off:X} va=0x{va:08X} word=0x{word:08X}")

    print("ANY_OFFSET_WORD_SCAN")
    normal, odd, marker_candidates = scan_any_offset_words(data, CAVE_START, SUB_END)
    print(f"positions={len(data)-3} (every byte offset with four available bytes) marker_candidates={marker_candidates}")
    print(f"address_hits={len(normal)} bit0_set_hits={len(odd)}")
    for label, hits in (("address", normal), ("bit0_set", odd)):
        for off, value in hits:
            print(f"  {label} file=0x{off:X} va=0x{BASE+off:08X} value=0x{value:08X}")

    print("MOVW_MOVT_SCAN")
    a32_pairs = pair_movs(a32_movs)
    print(f"A32_positions={a32_positions} MOVW={counts['A32_MOVW']} MOVT={counts['A32_MOVT']} pair_window_bytes={PAIR_WINDOW}")
    print(f"A32_relevant_high={counts['A32_MOVT_high_4093']} relevant_low={counts['A32_MOVW_low_Dxxx']} target_pairs={len(a32_pairs)}")
    for low, high in a32_pairs:
        print("A32_PAIR")
        print_mov(" low", low)
        print_mov(" high", high)

    t32_positions = (len(data) - 2) // 2
    t32_movs = []
    t32_counts = defaultdict(int)
    for off in range(0, len(data) - 3, 2):
        hw1, hw2 = struct.unpack_from("<HH", data, off)
        mov = decode_t32_mov(hw1, hw2)
        if not mov:
            continue
        kind, rd, imm = mov
        t32_counts[kind] += 1
        t32_movs.append((off, BASE + off, kind, rd, imm, (hw1, hw2)))
        if kind == "MOVT" and imm == 0x4093:
            t32_counts["relevant_high"] += 1
        if kind == "MOVW" and 0xD000 <= imm < 0xE000:
            t32_counts["relevant_low"] += 1
    t32_pairs = pair_movs(t32_movs, t32=True)
    print(f"T32_halfword_positions={t32_positions} MOVW={t32_counts['MOVW']} MOVT={t32_counts['MOVT']} pair_window_bytes={PAIR_WINDOW}")
    print(f"T32_relevant_high={t32_counts['relevant_high']} relevant_low={t32_counts['relevant_low']} target_pairs={len(t32_pairs)}")
    for low, high in t32_pairs:
        print("T32_PAIR")
        print_mov(" low", low)
        print_mov(" high", high)

    print("RELEVANT_SINGLE_MOV_INSTRUCTIONS (possible incomplete constructions, not pair hits)")
    shown = 0
    for mov in a32_movs:
        if (mov[2] == "MOVT" and mov[4] == 0x4093) or (mov[2] == "MOVW" and 0xD000 <= mov[4] < 0xE000):
            if shown < 64:
                print_mov(" A32", mov)
            shown += 1
    print(f"A32_relevant_singles_total={shown}")
    shown_t = 0
    for mov in t32_movs:
        if (mov[2] == "MOVT" and mov[4] == 0x4093) or (mov[2] == "MOVW" and 0xD000 <= mov[4] < 0xE000):
            if shown_t < 64:
                print_mov(" T32", mov)
            shown_t += 1
    print(f"T32_relevant_singles_total={shown_t}")


def controls():
    print("DECODER_CONTROLS")
    arm = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    thumb = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
    for word in (0xE59F210C, 0xE1CF00D0, 0xE1CF00F0, 0xE28F1001, 0xE08F100F, 0xEA000041):
        decoded = list(arm.disasm(struct.pack("<I", word), 0x4000022C))
        print(f"A32 word=0x{word:08X} " + "; ".join(f"{ins.mnemonic} {ins.op_str}" for ins in decoded))
    low_a = encode_a32_mov("MOVW", 1, 0xDB1C)
    high_a = encode_a32_mov("MOVT", 1, 0x4093)
    print(f"A32_synthetic_MOVW=0x{low_a:08X} decode={decode_a32_mov(low_a)}")
    print(f"A32_synthetic_MOVT=0x{high_a:08X} decode={decode_a32_mov(high_a)}")
    low_t = encode_t32_mov("MOVW", 1, 0xDB1C)
    high_t = encode_t32_mov("MOVT", 1, 0x4093)
    for label, pair in (("low", low_t), ("high", high_t)):
        raw = struct.pack("<HH", *pair)
        decoded = list(thumb.disasm(raw, 0x40000000))
        print(f"T32_synthetic_{label} hw1=0x{pair[0]:04X} hw2=0x{pair[1]:04X} decode=" + "; ".join(f"{ins.mnemonic} {ins.op_str}" for ins in decoded))
    synthetic = bytearray(64)
    struct.pack_into("<I", synthetic, 3, CAVE_START + 4)
    struct.pack_into("<I", synthetic, 9, (CAVE_START + 8) | 1)
    normal, odd, _ = scan_any_offset_words(synthetic, CAVE_START, SUB_END)
    print(f"synthetic_any_offset_normal_hits={len(normal)} odd_hits={len(odd)} expected=2,1 (the bit0-set value is itself also inside the subrange)")
    boundary = bytearray(64)
    for off, value in ((1, CAVE_START - 1), (5, SUB_END), (9, CAVE_START), (13, SUB_END - 1), (17, SUB_END | 1)):
        struct.pack_into("<I", boundary, off, value)
    normal_b, odd_b, _ = scan_any_offset_words(boundary, CAVE_START, SUB_END)
    print(f"boundary_normal_hits={len(normal_b)} boundary_odd_hits={len(odd_b)} expected=2,1; start-1,end,end|1 rejected")
    print(f"branch_control=0x{(0x4000022C + 8 + (sign24(0xEA000041 & 0xFFFFFF) << 2)):08X} expected=0x40000338")


def words(data, start, end, width=4):
    off, stop = start - BASE, end - BASE
    if off < 0 or stop > len(data) or stop < off or width not in (2, 4) or (stop - off) % width:
        raise ValueError("invalid range/width")
    print(f"range_va=[0x{start:08X},0x{end:08X}) file=[0x{off:X},0x{stop:X}) length=0x{stop-off:X}")
    for pos in range(off, stop, width):
        value = int.from_bytes(data[pos:pos+width], "little")
        print(f"0x{BASE+pos:08X}: 0x{value:0{width*2}X}")


def find_words(data, values):
    for value in values:
        needle = struct.pack("<I", value)
        hits = []
        pos = 0
        while True:
            found = data.find(needle, pos)
            if found < 0:
                break
            hits.append(found)
            pos = found + 1
        print(f"value=0x{value:08X} hits={len(hits)}")
        for off in hits:
            print(f"  file=0x{off:X} va=0x{BASE+off:08X} alignment={off%4}")


def disasm(data, start, end, use_thumb=False):
    off, stop = start - BASE, end - BASE
    if off < 0 or stop > len(data) or stop < off:
        raise ValueError("invalid range")
    blob = data[off:stop]
    md = Cs(CS_ARCH_ARM, CS_MODE_LITTLE_ENDIAN | (CS_MODE_THUMB if use_thumb else CS_MODE_ARM))
    md.detail = True
    decoded = list(md.disasm(blob, start))
    used = 0
    for ins in decoded:
        raw = blob[ins.address-start:ins.address-start+ins.size]
        annotation = ""
        if ins.mnemonic.startswith("ldr") and len(ins.operands) >= 2 and ins.operands[1].type == ARM_OP_MEM:
            mem = ins.operands[1].mem
            if mem.base == ARM_REG_PC:
                pc = ((ins.address + 4) & ~3) if use_thumb else ins.address + 8
                literal_va = pc + mem.disp
                literal_off = literal_va - BASE
                if 0 <= literal_off <= len(data) - 4:
                    value = struct.unpack_from("<I", data, literal_off)[0]
                    annotation = f" ; literal [0x{literal_va:08X}]=0x{value:08X}"
        print(f"0x{ins.address:08X}: {raw.hex():<10} {ins.mnemonic:<10} {ins.op_str}{annotation}")
        used += ins.size
    print(f"mode={'T32' if use_thumb else 'A32'} instructions={len(decoded)} decoded=0x{used:X} undecoded=0x{len(blob)-used:X}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--image", type=Path, default=IMAGE)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("scan")
    sub.add_parser("controls")
    for name in ("disasm", "thumb"):
        p = sub.add_parser(name)
        p.add_argument("start", type=lambda x: int(x, 0))
        p.add_argument("end", type=lambda x: int(x, 0))
    p = sub.add_parser("words")
    p.add_argument("start", type=lambda x: int(x, 0))
    p.add_argument("end", type=lambda x: int(x, 0))
    p.add_argument("--width", type=int, default=4)
    p = sub.add_parser("find-words")
    p.add_argument("values", nargs="+", type=lambda x: int(x, 0))
    args = parser.parse_args()
    data = load_verified(args.image)
    if args.command == "scan":
        full_scan(data)
    elif args.command == "controls":
        controls()
    elif args.command == "words":
        words(data, args.start, args.end, args.width)
    elif args.command == "find-words":
        find_words(data, args.values)
    elif args.command in ("disasm", "thumb"):
        disasm(data, args.start, args.end, args.command == "thumb")


if __name__ == "__main__":
    main()
