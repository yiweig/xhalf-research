#!/usr/bin/env python3
"""T-072 step 1: enumerate printable strings with VA, and locate command vocabulary.

Read-only. Prints `VA  len  string` and optionally writes nothing.
Usage: t072_strings.py [pattern]
"""
import re
import sys

import t072_common as C

def main():
    data = C.load()
    pat = sys.argv[1] if len(sys.argv) > 1 else None
    rx = re.compile(pat, re.I) if pat else None
    run = bytearray()
    start = 0
    out = []
    for i, b in enumerate(data):
        if 0x20 <= b < 0x7f:
            if not run:
                start = i
            run.append(b)
        else:
            if len(run) >= 5:
                s = run.decode("ascii")
                if rx is None or rx.search(s):
                    out.append((C.va(start), len(run), s))
            run = bytearray()
    if len(run) >= 5:
        s = run.decode("ascii")
        if rx is None or rx.search(s):
            out.append((C.va(start), len(run), s))
    for addr, n, s in out:
        print("0x%08X %3d  %s" % (addr, n, s))
    return 0

if __name__ == "__main__":
    sys.exit(main())
