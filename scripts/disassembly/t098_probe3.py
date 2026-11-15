#!/usr/bin/env python3
"""T-098 probe 3: full disassembly of the two bulk routines in the pool
(0x40056AC0 idx2, 0x40056798 idx3) with every literal-pool value resolved,
plus 0x40056048 (EP0 drain) for register-map comparison."""
import sys
sys.path.insert(0, "scripts/disassembly")
from t098_lib import (load, w, h, b, dis, check, FAIL, is_ldr_literal,
                      ldr_literal_target, APP_BASE)

buf = load()
END = APP_BASE + len(buf)


def dump_pools(lo, hi):
    for va in range(lo, hi, 4):
        x = w(buf, va)
        if is_ldr_literal(x):
            slot = ldr_literal_target(va, x) & ~3
            rd = (x >> 12) & 0xF
            if APP_BASE <= slot <= END - 4:
                print("   %08X: ldr r%d,=%08X  [slot %08X]" % (va, rd, w(buf, slot), slot))


print("=== A. 0x40056798 (pool idx 3) extent probe ===")
dis(buf, 0x40056798, 0x40056AC0)
print("\n -- literal pools in extent --")
dump_pools(0x40056798, 0x40056AC0)

print("\n=== B. 0x40056AC0 (pool idx 2) ===")
dis(buf, 0x40056AC0, 0x40056C40)
print("\n -- literal pools --")
dump_pools(0x40056AC0, 0x40056C40)

print("\n=== C. 0x40056048 (EP0 drain) ===")
dis(buf, 0x40056048, 0x40056200)
print("\n -- literal pools --")
dump_pools(0x40056048, 0x40056200)

print("\n%d failure(s)" % FAIL)
sys.exit(1 if FAIL else 0)
