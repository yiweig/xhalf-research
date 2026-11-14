#!/usr/bin/env python3
"""T-088 -- find direct B/BL/BLX-imm callers and 32-bit literal references.

Usage: python3 t088_callers.py <target> [<target> ...]
"""
import struct
import sys

import t088_lib as L


def main():
    data = L.load()
    targets = set()
    for a in sys.argv[1:]:
        v = int(a, 0)
        targets.add(v)

    # 1) direct branch callers (B/BL/BLX-imm), recomputed from the raw word
    calls = {t: [] for t in targets}
    m = L.md()
    for ins in m.disasm(data, L.BASE):
        if ins.mnemonic == ".byte":
            continue
        w = struct.unpack_from("<I", ins.bytes)[0]
        bt = L.branch_target(ins.address, w)
        if bt and bt[1] in targets:
            calls[bt[1]].append((ins.address, bt[0]))
    # 2) literal refs (a word equal to the target anywhere in the image)
    for t in sorted(targets):
        hits = L.find_u32(data, t)
        print("=== 0x%08X ===" % t)
        print("  direct branch callers: %d" % len(calls.get(t, [])))
        for addr, kind in sorted(calls.get(t, [])):
            print("    0x%08X  %s" % (addr, kind))
        print("  32-bit literal occurrences: %d" % len(hits))
        for fo in hits:
            print("    pool 0x%08X" % L.va(fo))


if __name__ == "__main__":
    main()
