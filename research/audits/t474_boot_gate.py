#!/usr/bin/env python3
"""T-474 blind audit: bounded, read-only inspection of the approved APP image."""
import argparse
import hashlib
import struct
import sys
from pathlib import Path

import capstone
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

BASE = 0x40000000
EXPECTED_SIZE = 14_910_464
EXPECTED_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
DEFAULT_IMAGE = Path(__file__).resolve().parents[2] / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"


def load_verified(path: Path) -> bytes:
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    print(f"image={path}")
    print(f"size={len(data)} expected={EXPECTED_SIZE} match={len(data) == EXPECTED_SIZE}")
    print(f"sha256={digest}")
    print(f"sha256_match={digest == EXPECTED_SHA256}")
    print(f"capstone={capstone.__version__}")
    if len(data) != EXPECTED_SIZE or digest != EXPECTED_SHA256:
        raise SystemExit("refusing analysis: image size/hash mismatch")
    return data


def offset(va: int) -> int:
    off = va - BASE
    if off < 0:
        raise ValueError(f"VA 0x{va:08X} precedes load base")
    return off


def checked_slice(data: bytes, start: int, end: int) -> bytes:
    if end < start:
        raise ValueError("end precedes start")
    lo, hi = offset(start), offset(end)
    if hi > len(data):
        raise ValueError(f"range [0x{start:08X},0x{end:08X}) exceeds image")
    print(f"range_va=[0x{start:08X},0x{end:08X}) range_file=[0x{lo:X},0x{hi:X}) length=0x{end-start:X}")
    return data[lo:hi]


def disasm(data: bytes, start: int, end: int, thumb: bool = False) -> None:
    blob = checked_slice(data, start, end)
    mode = CS_MODE_LITTLE_ENDIAN | (0 if thumb else CS_MODE_ARM)
    if thumb:
        from capstone import CS_MODE_THUMB
        mode = CS_MODE_LITTLE_ENDIAN | CS_MODE_THUMB
    md = Cs(CS_ARCH_ARM, mode)
    md.skipdata = False
    md.detail = True
    instructions = list(md.disasm(blob, start))
    decoded = 0
    for ins in instructions:
        raw = blob[ins.address-start:ins.address-start+ins.size]
        word = int.from_bytes(raw, "little")
        digits = ins.size * 2
        annotation = ""
        if not thumb and ins.mnemonic.startswith("ldr") and len(ins.operands) >= 2:
            memop = ins.operands[1]
            if memop.type == ARM_OP_MEM and memop.mem.base == ARM_REG_PC:
                literal_va = ins.address + 8 + memop.mem.disp
                literal_off = literal_va - BASE
                if 0 <= literal_off <= len(data) - 4:
                    value = int.from_bytes(data[literal_off:literal_off+4], "little")
                    annotation = f"  ; literal [0x{literal_va:08X}]=0x{value:08X}"
                else:
                    annotation = f"  ; literal VA 0x{literal_va:08X} outside image"
        print(f"0x{ins.address:08X}: 0x{word:0{digits}X}  {ins.mnemonic:<10} {ins.op_str}{annotation}")
        decoded += ins.size
    print(f"decoded_instructions={len(instructions)} decoded_bytes=0x{decoded:X} undecoded_bytes=0x{len(blob)-decoded:X}")


def words(data: bytes, start: int, end: int, width: int) -> None:
    blob = checked_slice(data, start, end)
    if width not in (2, 4) or (end - start) % width:
        raise ValueError("width must be 2 or 4 and evenly divide range")
    for i in range(0, len(blob), width):
        value = int.from_bytes(blob[i:i+width], "little")
        print(f"0x{start+i:08X}: 0x{value:0{width*2}X}")


def zero_check(data: bytes, start: int, end: int) -> None:
    blob = checked_slice(data, start, end)
    nonzero = [(start+i, b) for i, b in enumerate(blob) if b]
    print(f"zero_bytes={len(blob)-len(nonzero)} nonzero_bytes={len(nonzero)}")
    print("nonzero_preview=" + ", ".join(f"0x{va:08X}:0x{b:02X}" for va, b in nonzero[:32]))


def find_words(data: bytes, values: list[int]) -> None:
    for value in values:
        needle = value.to_bytes(4, "little")
        hits = []
        pos = 0
        while True:
            pos = data.find(needle, pos)
            if pos < 0:
                break
            hits.append(pos)
            pos += 1
        print(f"word=0x{value:08X} hits={len(hits)}")
        for off in hits[:128]:
            print(f"  file=0x{off:X} va=0x{BASE+off:08X} alignment={off % 4}")
        if len(hits) > 128:
            print(f"  ... {len(hits)-128} more")


def direct_callers(data: bytes, target: int, start: int, end: int) -> None:
    blob = checked_slice(data, start, end)
    if (end - start) % 4:
        raise ValueError("caller scan requires a multiple-of-four range")
    print(f"direct_A32_BL_target=0x{target:08X}")
    hits = 0
    for rel in range(0, len(blob), 4):
        word = int.from_bytes(blob[rel:rel+4], "little")
        if word >> 24 != 0xEB:
            continue
        imm = word & 0x00FFFFFF
        if imm & 0x00800000:
            imm -= 0x01000000
        site = start + rel
        destination = site + 8 + (imm << 2)
        if destination == target:
            print(f"  site=0x{site:08X} file=0x{site-BASE:X} word=0x{word:08X}")
            hits += 1
    print(f"direct_BL_hits={hits} (raw aligned-word scan; data false positives possible)")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--image", type=Path, default=DEFAULT_IMAGE)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("verify")
    for name in ("disasm", "thumb"):
        p = sub.add_parser(name)
        p.add_argument("start", type=lambda s: int(s, 0))
        p.add_argument("end", type=lambda s: int(s, 0))
    p = sub.add_parser("words")
    p.add_argument("start", type=lambda s: int(s, 0))
    p.add_argument("end", type=lambda s: int(s, 0))
    p.add_argument("--width", type=int, default=4)
    p = sub.add_parser("zero-check")
    p.add_argument("start", type=lambda s: int(s, 0))
    p.add_argument("end", type=lambda s: int(s, 0))
    p = sub.add_parser("find-words")
    p.add_argument("values", nargs="+", type=lambda s: int(s, 0))
    p = sub.add_parser("callers")
    p.add_argument("target", type=lambda s: int(s, 0))
    p.add_argument("start", type=lambda s: int(s, 0))
    p.add_argument("end", type=lambda s: int(s, 0))
    args = parser.parse_args()
    data = load_verified(args.image)
    if args.command == "verify":
        return
    if args.command in ("disasm", "thumb"):
        disasm(data, args.start, args.end, thumb=args.command == "thumb")
    elif args.command == "words":
        words(data, args.start, args.end, args.width)
    elif args.command == "zero-check":
        zero_check(data, args.start, args.end)
    elif args.command == "find-words":
        find_words(data, args.values)
    elif args.command == "callers":
        direct_callers(data, args.target, args.start, args.end)


if __name__ == "__main__":
    main()
