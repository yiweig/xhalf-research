#!/usr/bin/env python3
"""T-474 Card-4(e): surrounding layout and broader consumer-reference scans."""
import argparse
import struct
from collections import defaultdict
from pathlib import Path

from t474_cave_scan import (
    BASE, IMAGE, load_verified, resolve_pc_rm_immediate_shift, ror32, scan_any_offset_words, sign24,
)


def layout(data, start_va, end_va):
    start, end = start_va - BASE, end_va - BASE
    if start < 0 or end > len(data) or end <= start:
        raise ValueError("bad layout range")
    print(f"LAYOUT file=[0x{start:X},0x{end:X}) va=[0x{start_va:08X},0x{end_va:08X})")
    pos = start
    runs = 0
    while pos < end:
        if data[pos] != 0:
            pos += 1
            continue
        run_start = pos
        while pos < end and data[pos] == 0:
            pos += 1
        if pos - run_start >= 16:
            runs += 1
            print(f"zero_run file=[0x{run_start:X},0x{pos:X}) va=[0x{BASE+run_start:08X},0x{BASE+pos:08X}) length=0x{pos-run_start:X}")
            before = data[max(start,run_start-16):run_start].hex()
            after = data[pos:min(end,pos+16)].hex()
            print(f"  before16={before} after16={after}")
    print(f"zero_runs_at_least_16={runs}")


def target_scan(data, start, end, external_readers_only=False, include_absolute=True):
    """Scan broad VA range for PC-relative targets and absolute address words."""
    print(f"TARGET_RANGE [0x{start:08X},0x{end:08X}) external_readers_only={external_readers_only}")
    counts = defaultdict(int)
    hits = defaultdict(list)
    for off in range(0, len(data), 4):
        word = struct.unpack_from("<I", data, off)[0]
        va = BASE + off
        cond = word >> 28
        if ((word >> 25) & 7) == 5:
            imm = sign24(word & 0xFFFFFF)
            if cond == 0xF:
                kind = "BLX_imm"
                target = (va + 8 + (imm << 2) + (((word >> 24) & 1) << 1)) & 0xFFFFFFFF
            else:
                kind = "BL" if word & 0x01000000 else "B"
                target = (va + 8 + (imm << 2)) & 0xFFFFFFFF
            counts[kind] += 1
            if start <= target < end:
                hits[kind].append((off, va, word, target))
        if cond == 0xF:
            continue
        if ((word >> 26) & 3) == 1 and not ((word >> 25) & 1) and ((word >> 24) & 1) and not ((word >> 22) & 1) and not ((word >> 21) & 1) and ((word >> 20) & 1) and ((word >> 16) & 0xF) == 0xF:
            counts["LDR_literal"] += 1
            imm = word & 0xFFF
            target = va + 8 + (imm if word & 0x00800000 else -imm)
            if start <= target < end:
                hits["LDR_literal"].append((off, va, word, target))
        if ((word >> 25) & 7) == 0 and ((word >> 24) & 1) and not ((word >> 22) & 1) and not ((word >> 21) & 1) and not ((word >> 20) & 1) and ((word >> 16) & 0xF) == 0xF and (word & 0xF0) in (0xD0, 0xF0):
            kind = "LDRD_literal" if (word & 0xF0) == 0xD0 else "STRD_literal"
            counts[kind] += 1
            imm = ((word >> 4) & 0xF0) | (word & 0xF)
            target = va + 8 + (imm if word & 0x00800000 else -imm)
            if start <= target < end:
                hits[kind].append((off, va, word, target))
        if ((word >> 26) & 3) == 0 and ((word >> 21) & 0xF) in (2, 4) and ((word >> 16) & 0xF) == 0xF:
            opcode = (word >> 21) & 0xF
            if (word >> 25) & 1:
                kind = "ADD_pc_imm" if opcode == 4 else "SUB_pc_imm"
                immediate = ror32(word & 0xFF, ((word >> 8) & 0xF) * 2)
            else:
                kind = "ADD_pc_RmPC" if opcode == 4 else "SUB_pc_RmPC"
                immediate = resolve_pc_rm_immediate_shift(word, va)
                if immediate is None:
                    continue
            counts[kind] += 1
            target = (va + 8 + immediate) & 0xFFFFFFFF if opcode == 4 else (va + 8 - immediate) & 0xFFFFFFFF
            if start <= target < end:
                hits[kind].append((off, va, word, target))

    # Thumb-1-format LDR literal and ADR are also valid Thumb-2 instructions.
    for off in range(0, len(data) - 1, 2):
        hw = struct.unpack_from("<H", data, off)[0]
        va = BASE + off
        if (hw & 0xF800) == 0x4800:
            kind = "T32_LDR_literal_16"
            target = ((va + 4) & ~3) + ((hw & 0xFF) << 2)
        elif (hw & 0xF800) == 0xA000:
            kind = "T32_ADR_16"
            target = ((va + 4) & ~3) + ((hw & 0xFF) << 2)
        else:
            continue
        counts[kind] += 1
        if start <= target < end:
            hits[kind].append((off, va, hw, target))

    # Thumb-2 32-bit scalar literal loads (positive/negative imm12), plus LDRD/STRD imm8*4.
    scalar_forms = {
        0xF8DF: ("T32_LDR_literal_32", 1),
        0xF85F: ("T32_LDR_literal_32", -1),
        0xF89F: ("T32_LDRB_literal_32", 1),
        0xF81F: ("T32_LDRB_literal_32", -1),
        0xF8BF: ("T32_LDRH_literal_32", 1),
        0xF83F: ("T32_LDRH_literal_32", -1),
        0xF99F: ("T32_LDRSB_literal_32", 1),
        0xF91F: ("T32_LDRSB_literal_32", -1),
        0xF9BF: ("T32_LDRSH_literal_32", 1),
        0xF93F: ("T32_LDRSH_literal_32", -1),
    }
    dual_forms = {
        0xE9DF: ("T32_LDRD_literal_32", 1),
        0xE95F: ("T32_LDRD_literal_32", -1),
        0xE9CF: ("T32_STRD_literal_32", 1),
        0xE94F: ("T32_STRD_literal_32", -1),
    }
    for off in range(0, len(data) - 3, 2):
        hw1, hw2 = struct.unpack_from("<HH", data, off)
        va = BASE + off
        if hw1 in scalar_forms:
            kind, direction = scalar_forms[hw1]
            target = ((va + 4) & ~3) + direction * (hw2 & 0xFFF)
        elif hw1 in dual_forms:
            kind, direction = dual_forms[hw1]
            target = ((va + 4) & ~3) + direction * ((hw2 & 0xFF) << 2)
        else:
            continue
        counts[kind] += 1
        if start <= target < end:
            hits[kind].append((off, va, (hw1 << 16) | hw2, target))

    visible_hits = {}
    for kind, rows in hits.items():
        if external_readers_only and kind in ("B", "BL", "BLX_imm"):
            continue
        selected = [row for row in rows if not external_readers_only or not (start <= row[1] < end)]
        if selected:
            visible_hits[kind] = selected

    print(f"A32_positions={len(data)//4} T32_halfword_positions_16={len(data)//2} T32_halfword_positions_32={(len(data)-2)//2}")
    for kind in sorted(visible_hits):
        print(f"{kind}_target_hits={len(visible_hits[kind])}")
        for off, va, word, target in visible_hits[kind]:
            if kind.startswith("T32") and word > 0xFFFF:
                encoding = f"hw1=0x{word >> 16:04X} hw2=0x{word & 0xFFFF:04X}"
            else:
                encoding = f"word=0x{word:0{4 if kind.startswith('T32') else 8}X}"
            print(f"  file=0x{off:X} va=0x{va:08X} {encoding} target=0x{target:08X} context={data[max(0,off-16):min(len(data),off+20)].hex()}")
    absent = [key for key in ("LDR_literal", "LDRD_literal", "STRD_literal", "ADD_pc_imm", "SUB_pc_imm", "ADD_pc_RmPC", "SUB_pc_RmPC", "B", "BL", "BLX_imm", "T32_LDR_literal_16", "T32_ADR_16", "T32_LDR_literal_32", "T32_LDRB_literal_32", "T32_LDRH_literal_32", "T32_LDRSB_literal_32", "T32_LDRSH_literal_32", "T32_LDRD_literal_32", "T32_STRD_literal_32") if key not in visible_hits]
    print("no_target_hits_classes=" + ",".join(absent))

    if include_absolute:
        normal, odd, candidates = scan_any_offset_words(data, start, end)
        print(f"ANY_OFFSET absolute positions={len(data)-3} candidates={candidates} address_hits={len(normal)} bit0_set_hits={len(odd)}")
        for label, rows in (("address", normal), ("bit0_set", odd)):
            for off, value in rows:
                print(f"  {label} file=0x{off:X} va=0x{BASE+off:08X} value=0x{value:08X} alignment={off%4}")


def absolute_scan(data, start, end):
    normal, odd, candidates = scan_any_offset_words(data, start, end)
    print(f"ABSOLUTE_RANGE [0x{start:08X},0x{end:08X}) positions={len(data)-3} candidates={candidates}")
    for label, rows in (("address", normal), ("bit0_set", odd)):
        alignment_counts = defaultdict(int)
        for off, value in rows:
            alignment_counts[off % 4] += 1
        print(f"{label}_hits={len(rows)} alignment_counts={dict(sorted(alignment_counts.items()))}")
        aligned = [(off, value) for off, value in rows if off % 4 == 0]
        print(f"{label}_aligned_hits={len(aligned)}")
        for off, value in aligned:
            print(f"  {label} file=0x{off:X} va=0x{BASE+off:08X} value=0x{value:08X}")
        print(f"{label}_unaligned_preview=" + ",".join(f"0x{off:X}:0x{value:08X}" for off, value in rows if off % 4)[:160])


def pattern_scan(data, start, end):
    counts = defaultdict(int)
    print(f"PATTERN_RANGE [0x{start:08X},0x{end:08X})")
    for off in range(start - BASE, end - BASE, 4):
        word = struct.unpack_from("<I", data, off)[0]
        labels = []
        if (word & 0xFFFF0000) == 0xE92D0000:
            labels.append("PUSH")
        if word == 0xE12FFF1E:
            labels.append("BX_LR")
        if (word & 0xFFFF0000) == 0xE8BD0000:
            labels.append("POP_OR_LDM_SP")
        for label in labels:
            counts[label] += 1
            if counts[label] <= 80:
                print(f"  {label} file=0x{off:X} va=0x{BASE+off:08X} word=0x{word:08X} context={data[max(0,off-8):off+12].hex()}")
    print("counts=" + ",".join(f"{key}:{counts[key]}" for key in sorted(counts)))


def absolute_histogram(data, start, end, limit=96):
    normal, odd, candidates = scan_any_offset_words(data, start, end)
    print(f"ABSOLUTE_HISTOGRAM [0x{start:08X},0x{end:08X}) positions={len(data)-3}")
    page_counts = defaultdict(lambda: [0, 0])
    for off, value in normal:
        if off % 4 == 0:
            page_counts[value >> 12][0] += 1
    for off, value in odd:
        if off % 4 == 0:
            page_counts[value >> 12][1] += 1
    print(f"pages_with_aligned_hits={len(page_counts)} shown_at_most={limit}")
    for index, page in enumerate(sorted(page_counts)):
        if index >= limit:
            break
        normal_count, odd_count = page_counts[page]
        print(f"  page=[0x{page<<12:08X},0x{(page+1)<<12:08X}) aligned_address_hits={normal_count} aligned_bit0_hits={odd_count}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--image", type=Path, default=IMAGE)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("layout")
    p.add_argument("start", type=lambda x: int(x, 0))
    p.add_argument("end", type=lambda x: int(x, 0))
    p = sub.add_parser("target-scan")
    p.add_argument("start", type=lambda x: int(x, 0))
    p.add_argument("end", type=lambda x: int(x, 0))
    p = sub.add_parser("reader-scan")
    p.add_argument("start", type=lambda x: int(x, 0))
    p.add_argument("end", type=lambda x: int(x, 0))
    p = sub.add_parser("absolute-scan")
    p.add_argument("start", type=lambda x: int(x, 0))
    p.add_argument("end", type=lambda x: int(x, 0))
    p = sub.add_parser("patterns")
    p.add_argument("start", type=lambda x: int(x, 0))
    p.add_argument("end", type=lambda x: int(x, 0))
    p = sub.add_parser("absolute-histogram")
    p.add_argument("start", type=lambda x: int(x, 0))
    p.add_argument("end", type=lambda x: int(x, 0))
    p.add_argument("--limit", type=int, default=96)
    args = parser.parse_args()
    data = load_verified(args.image)
    if args.command == "layout":
        layout(data, args.start, args.end)
    elif args.command == "absolute-scan":
        absolute_scan(data, args.start, args.end)
    elif args.command == "patterns":
        pattern_scan(data, args.start, args.end)
    elif args.command == "absolute-histogram":
        absolute_histogram(data, args.start, args.end, args.limit)
    elif args.command == "reader-scan":
        target_scan(data, args.start, args.end, external_readers_only=True, include_absolute=False)
    else:
        target_scan(data, args.start, args.end)


if __name__ == "__main__":
    main()
