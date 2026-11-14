#!/usr/bin/env python3
"""T-088 -- annotated disassembly of a VA range with PC-relative literal resolution.

Usage: python3 t088_dis.py <start> <end>
"""
import sys

import t088_lib as L


def main():
    data = L.load()
    a = int(sys.argv[1], 0)
    b = int(sys.argv[2], 0)
    for addr, size, mn, ops, raw in L.dis(data, a, b):
        w = L.u32(data, addr)
        extra = ""
        bt = L.branch_target(addr, w)
        if bt:
            kind, tgt = bt
            extra = "   ; -> 0x%08X%s" % (tgt, "" if L.in_image(tgt) else " (OUTSIDE)")
        else:
            la = L.pc_literal(addr, w)
            if la is not None and L.in_image(la):
                v = L.u32(data, la)
                s = L.cstr(data, v)
                extra = "   ; [0x%08X]=0x%08X" % (la, v)
                if s is not None:
                    extra += ' "%s"' % s.replace("\n", "\\n").replace("\r", "\\r")
                elif L.in_image(v) and v % 4 == 0:
                    extra += " (ptr)"
        print("0x%08X  f=0x%06X  %08X  %-7s %-32s%s"
              % (addr, L.foff(addr), w, mn, ops, extra))


if __name__ == "__main__":
    main()
