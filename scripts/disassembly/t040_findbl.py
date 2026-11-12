#!/usr/bin/env python3
"""T-040 find direct BL call sites to a target VA inside a VA range (read-only).

Decodes only 4-aligned ARM BL/B words by mask, so it does not depend on a
linear sweep surviving data. BL encoding: cond=1110, bits27-24=1011.
Target = pc + 8 + sign_extend(imm24<<2).
"""
import struct
import sys

APP = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
BASE = 0x40000000
ORIG = 0x8FE3D20
IMG_LEN = 0xE38400


def main(argv):
    if len(argv) != 4:
        print(__doc__)
        return 2
    target, lo, hi = (int(x, 0) for x in argv[1:4])
    data = open(APP, "rb").read()
    assert len(data) == IMG_LEN
    hits = 0
    for off in range(lo - BASE, hi - BASE, 4):
        w = struct.unpack_from("<I", data, off)[0]
        if (w & 0x0F000000) != 0x0B000000:
            continue
        imm = w & 0xFFFFFF
        if imm & 0x800000:
            imm -= 0x1000000
        va = BASE + off
        t = (va + 8 + (imm << 2)) & 0xFFFFFFFF
        if t == target:
            hits += 1
            print(f"BL f=0x{off:07X} va=0x{va:08X} orig=0x{ORIG+off:08X} word=0x{w:08X} -> 0x{t:08X}")
    print(f"#bl_hits={hits}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
