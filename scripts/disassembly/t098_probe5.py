#!/usr/bin/env python3
"""T-098 probe 5: every access to the USB register block 0x10005000 in the slice,
classified by offset and load/store, with the enclosing function. This is the
raw material for the endpoint-configuration question (S1)."""
import sys
sys.path.insert(0, "scripts/disassembly")
from t098_lib import (load, w, h, b, dis, check, FAIL, is_ldr_literal,
                      ldr_literal_target, APP_BASE, is_ldr_str_imm, ls_imm,
                      mov_imm, cmp_imm)

buf = load()
END = APP_BASE + len(buf)

BASE = 0x10005000
sites = []
for va in range(APP_BASE, END - 4, 4):
    x = w(buf, va)
    if is_ldr_literal(x):
        slot = ldr_literal_target(va, x) & ~3
        if APP_BASE <= slot <= END - 4 and w(buf, slot) == BASE:
            sites.append((va, (x >> 12) & 0xF))
print("literal sites for 0x10005000: %d" % len(sites))

# enclosing function = nearest preceding push {..lr}
def fn_entry(va, budget=0x2000):
    for s in range(va, max(APP_BASE, va - budget), -4):
        x = w(buf, s)
        if (x >> 16) == 0xE92D and ((x & 0x4000) or (x & 0x8000)):
            # push with lr somewhere in the list
            if x & 0x4000:
                return s
    return None

rows = []
for va, reg in sites:
    entry = fn_entry(va)
    # scan forward within function-ish window for [reg,#imm] transfers
    for k in range(0, 400):
        s = va + 4 * k
        if s > END - 4:
            break
        x = w(buf, s)
        if k and (x >> 16) == 0xE92D and (x & 0x4000) and s != entry:
            break  # next function
        if not is_ldr_str_imm(x):
            continue
        rn, rd, imm, load, byte, up, pre = ls_imm(x)
        if rn != reg:
            continue
        off = imm if up else -imm
        rows.append((s, entry, off, load, byte, rd))

rows.sort()
print("\naccesses via base 0x10005000 (site, fn, off, R/W, byte, rd):")
seen = set()
for s, entry, off, load, byte, rd in rows:
    key = (s, off)
    if key in seen:
        continue
    seen.add(key)
    print("  %08X fn=%08X off=%+5d %s%s r%d" %
          (s, entry or 0, off, "R" if load else "W", "B" if byte else ".", rd))

print("\n--- grouped by offset ---")
byoff = {}
for s, entry, off, load, byte, rd in rows:
    byoff.setdefault(off, []).append((s, "R" if load else "W", entry))
for off in sorted(byoff):
    print("  %+5d (0x%X): %s" % (off, off & 0xFFFFFFFF,
                                 ", ".join("%08X%s" % (s, m) for s, m, e in byoff[off])))

print("\n%d failure(s)" % FAIL)
sys.exit(1 if FAIL else 0)
