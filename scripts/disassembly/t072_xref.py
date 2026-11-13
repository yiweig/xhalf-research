#!/usr/bin/env python3
"""T-072 step 2: find 32-bit little-endian literal references to an address.

Read-only scan of the whole image. Prints every file offset whose u32 == target.
Usage: t072_xref.py 0x40091C9D [0x40091CB0 ...]
"""
import struct
import sys

import t072_common as C

def refs(data, target):
    out = []
    for off in range(0, len(data) - 3, 4):
        if struct.unpack_from("<I", data, off)[0] == target:
            out.append(off)
    return out


def main():
    data = C.load()
    for a in sys.argv[1:]:
        t = int(a, 16)
        r = refs(data, t)
        print("target 0x%08X  hits=%d" % (t, len(r)))
        for off in r:
            print("    ref@0x%08X (f=0x%X)" % (C.va(off), off))
    return 0

if __name__ == "__main__":
    sys.exit(main())
