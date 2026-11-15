#!/usr/bin/env python3
"""T-098 probe 1: the registration table at 0x401E06CC, its readers, and the
dispatch wrapper at 0x401E0F98 (endpoint index provenance)."""
import sys
sys.path.insert(0, "scripts/disassembly")
from t098_lib import (load, w, h, b, dis, check, FAIL, scan_literal_refs,
                      branch_target, is_bl, is_ldr_literal, ldr_literal_target,
                      mov_imm, cp15, APP_BASE)

buf = load()
L = len(buf)
END = APP_BASE + L

print("=== A. table at 0x401E06CC (raw words) ===")
for i in range(0, 0x48 // 4):
    va = 0x401E06CC + 4 * i
    print("  +0x%02X  %08X  = %08X" % (4 * i, va, w(buf, va)))

print("\n=== B. disassembly 0x401E0600..0x401E0720 (table context) ===")
dis(buf, 0x401E0600, 0x401E0720)

print("\n=== C. literal refs to 0x401E06CC (table base) ===")
for site, slot in scan_literal_refs(buf, 0x401E06CC):
    print("  site %08X slot %08X" % (site, slot))
print("  also scan for table-base+0 and any slot within the table:")
seen = set()
for va in range(APP_BASE, END - 4, 4):
    x = w(buf, va)
    if is_ldr_literal(x):
        slot = ldr_literal_target(va, x) & ~3
        if APP_BASE <= slot <= END - 4:
            v = w(buf, slot)
            if 0x401E06C0 <= v <= 0x401E0720:
                print("  ref-at-%08X slot=%08X val=%08X off=%+d" %
                      (va, slot, v, (v - 0x401E06CC) // 4))
                seen.add(va)

print("\n=== D. disassembly 0x401E0F40..0x401E1020 (dispatch wrapper) ===")
dis(buf, 0x401E0F40, 0x401E1020)

print("\n=== E. who calls 0x401E0F98 ===")
from t098_lib import scan_code_refs
for s in scan_code_refs(buf, 0x401E0F98):
    print("  %08X" % s)

print("\n=== F. literal refs to 0x401E0F98 ===")
for site, slot in scan_literal_refs(buf, 0x401E0F98):
    print("  site %08X slot %08X" % (site, slot))

print("\n%d failure(s)" % FAIL)
sys.exit(1 if FAIL else 0)
