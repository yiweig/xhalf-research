#!/usr/bin/env python3
"""T-072 step 3: linear disassemble a VA range (ARM, little-endian) + word dump.

Usage: t072_dis.py <startVA> <endVA> [--words] [--thumb]
Read-only. Uses capstone 5.
"""
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN

import t072_common as C


def main():
    start = int(sys.argv[1], 16)
    end = int(sys.argv[2], 16)
    words = "--words" in sys.argv
    thumb = "--thumb" in sys.argv
    data = C.load()
    s, e = C.foff(start), C.foff(end)
    if s < 0 or e > len(data) or e <= s:
        sys.exit("range out of bounds")
    blob = data[s:e]
    if words:
        for off in range(0, len(blob) - 3, 4):
            w = int.from_bytes(blob[off:off + 4], "little")
            print("0x%08X: %08X" % (start + off, w))
        return 0
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN if thumb else CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = False
    for ins in md.disasm(blob, start):
        raw = " ".join("%02x" % b for b in ins.bytes)
        print("0x%08X  %-16s %-8s %s" % (ins.address, raw, ins.mnemonic, ins.op_str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
