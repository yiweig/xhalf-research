#!/usr/bin/env python3
"""T-098 probe 2: find the reader of the 0x401E06CC table by base+offset, and
disassemble the endpoint-config anchors 0x401DFE4C / 0x401DFE88."""
import sys
sys.path.insert(0, "scripts/disassembly")
from t098_lib import (load, w, h, b, dis, check, FAIL, scan_literal_refs,
                      branch_target, is_ldr_literal, ldr_literal_target,
                      is_ldr_str_imm, ls_imm, APP_BASE, is_bl)

buf = load()
L = len(buf)
END = APP_BASE + L
TAB = 0x401E06CC

print("=== A. every LDR-literal whose POOL VALUE lies near the table ===")
hits = []
for va in range(APP_BASE, END - 4, 4):
    x = w(buf, va)
    if not is_ldr_literal(x):
        continue
    slot = ldr_literal_target(va, x) & ~3
    if not (APP_BASE <= slot <= END - 4):
        continue
    v = w(buf, slot)
    if 0x401E0500 <= v <= 0x401E0740:
        hits.append((va, slot, v))
for va, slot, v in hits:
    print("  site %08X slot %08X base %08X" % (va, slot, v))

print("\n=== B. any LDR/STR imm using a base register loaded from those sites ===")
for va, slot, v in hits:
    # scan forward 60 instructions for [base,#imm] with imm reaching TAB
    for k in range(1, 60):
        s = va + 4 * k
        x = w(buf, s)
        if not is_ldr_str_imm(x):
            continue
        rn, rd, imm, load, byte, up, pre = ls_imm(x)
        # which reg was loaded at `va`?
        lrd = (w(buf, va) >> 12) & 0xF
        if rn != lrd:
            continue
        ea = v + (imm if up else -imm)
        if 0x401E0600 <= ea <= 0x401E0740:
            print("  %08X uses r%d -> EA %08X (imm %+d)" % (s, rn, ea, (imm if up else -imm)))

print("\n=== C. disasm 0x401DFE00..0x401DFF60 (core-init anchors) ===")
dis(buf, 0x401DFE00, 0x401DFF60)

print("\n=== D. direct callers / literal refs of 0x401DFE4C, 0x401DFE88, 0x401DFE00 ===")
for t in (0x401DFE4C, 0x401DFE88, 0x401DFE00):
    print("  -- target %08X" % t)
    from t098_lib import scan_code_refs
    print("     direct:", ["%08X" % s for s in scan_code_refs(buf, t)])
    print("     literal:", ["%08X(slot %08X)" % (s, sl) for s, sl in scan_literal_refs(buf, t)])

print("\n%d failure(s)" % FAIL)
sys.exit(1 if FAIL else 0)
