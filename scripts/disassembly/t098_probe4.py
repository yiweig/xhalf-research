#!/usr/bin/env python3
"""T-098 probe 4: USB start/stop and device-core init (0x4038D764 -> 0x401E024C),
the endpoint-configuration registers, and the 0x40055DEC/0x40055F90 helpers."""
import sys
sys.path.insert(0, "scripts/disassembly")
from t098_lib import (load, w, h, b, dis, check, FAIL, is_ldr_literal,
                      ldr_literal_target, APP_BASE, scan_code_refs,
                      scan_literal_refs)

buf = load()
END = APP_BASE + len(buf)


def pools(lo, hi):
    for va in range(lo, hi, 4):
        x = w(buf, va)
        if is_ldr_literal(x):
            slot = ldr_literal_target(va, x) & ~3
            rd = (x >> 12) & 0xF
            if APP_BASE <= slot <= END - 4:
                print("   %08X: ldr r%d,=%08X  [slot %08X]" % (va, rd, w(buf, slot), slot))


print("=== A. 0x4038D764 USB start/stop (extent to next prologue) ===")
dis(buf, 0x4038D764, 0x4038D9A0)

print("\n=== B. disasm 0x401E024C .. 0x401E0600 (core init) ===")
dis(buf, 0x401E024C, 0x401E0400)

print("\n=== C. disasm 0x401E0400 .. 0x401E0600 ===")
dis(buf, 0x401E0400, 0x401E0600)

print("\n=== D. pools for the above ===")
pools(0x401E024C, 0x401E0600)

print("\n=== E. 0x40055DEC / 0x40055F90 / 0x40056164 ===")
dis(buf, 0x40055DEC, 0x40055E80)
print()
dis(buf, 0x40055F90, 0x40056048)
print("\n pools:")
pools(0x40055DEC, 0x40056048)

print("\n=== F. callers of 0x400560A0 (endpoint flush) ===")
print(" direct:", ["%08X" % s for s in scan_code_refs(buf, 0x400560A0)])
print(" literal:", ["%08X" % s for s, sl in scan_literal_refs(buf, 0x400560A0)])

print("\n%d failure(s)" % FAIL)
sys.exit(1 if FAIL else 0)
