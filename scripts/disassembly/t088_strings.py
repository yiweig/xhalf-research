#!/usr/bin/env python3
"""T-088 -- address-annotated strings.

Usage: python3 t088_strings.py [regex] [minlen]
"""
import re
import sys

import t088_lib as L


def main():
    data = L.load()
    pat = re.compile(sys.argv[1]) if len(sys.argv) > 1 else None
    minlen = int(sys.argv[2]) if len(sys.argv) > 2 else 5
    i = 0
    n = len(data)
    while i < n:
        c = data[i]
        if 32 <= c < 127 or c in (9, 10, 13):
            j = i
            while j < n and (32 <= data[j] < 127 or data[j] in (9, 10, 13)):
                j += 1
            if j - i >= minlen and j < n and data[j] == 0:
                s = data[i:j].decode("ascii")
                if pat is None or pat.search(s):
                    print("0x%08X  f=0x%06X  %r" % (L.va(i), i, s))
            i = j
        i += 1


if __name__ == "__main__":
    main()
