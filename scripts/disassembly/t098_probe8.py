#!/usr/bin/env python3
"""T-098 probe 8: identify the descriptor blob layout and who selects it.
Dump the byte region and find literal/code xrefs to the three config descriptors."""
import sys
sys.path.insert(0, "scripts/disassembly")
from t098_lib import load, w, b, check, FAIL, APP_BASE, scan_literal_refs

buf = load()
END = APP_BASE + len(buf)


def bytes_at(va, n):
    return " ".join("%02X" % x for x in buf[va - APP_BASE:va - APP_BASE + n])


print("=== A. byte dump 0x40D77D80..0x40D77E40 (16/row) ===")
for off in range(0x40D77D80, 0x40D77E40, 16):
    print("  %08X  %s" % (off, bytes_at(off, 16).replace(" ", " ", )))

print("\n=== B. walk config #1 from 0x40D77E20 ===")


def walk(start, stop):
    i = start
    while i < stop:
        ln = b(buf, i)
        if ln == 0 or ln == 0xFF:
            print("   %08X: 0x%02X stop" % (i, ln))
            return
        t = b(buf, i + 1)
        ex = ""
        if t == 1:
            ex = "bcdUSB=0x%04X class=0x%02X sub=0x%02X proto=0x%02X mps0=%d vid=0x%04X pid=0x%04X" % (
                b(buf, i + 2) | b(buf, i + 3) << 8, b(buf, i + 4), b(buf, i + 5),
                b(buf, i + 6), b(buf, i + 7),
                b(buf, i + 8) | b(buf, i + 9) << 8, b(buf, i + 10) | b(buf, i + 11) << 8)
        if t == 2:
            ex = "total=%d nIf=%d cfg=%d attr=0x%02X mA=%d" % (
                b(buf, i + 2) | b(buf, i + 3) << 8, b(buf, i + 4), b(buf, i + 5),
                b(buf, i + 7), b(buf, i + 8))
        if t == 4:
            ex = "if=%d alt=%d nEP=%d class=0x%02X sub=0x%02X proto=0x%02X" % (
                b(buf, i + 2), b(buf, i + 3), b(buf, i + 4), b(buf, i + 5),
                b(buf, i + 6), b(buf, i + 7))
        if t == 5:
            a = b(buf, i + 2)
            ex = "addr=0x%02X %s ep%d type=%d mps=%d iv=%d" % (
                a, "IN" if a & 0x80 else "OUT", a & 0xF, b(buf, i + 3) & 3,
                b(buf, i + 4) | b(buf, i + 5) << 8, b(buf, i + 6))
        print("   %08X len=%3d type=0x%02X %-60s | %s" % (i, ln, t, bytes_at(i, ln), ex))
        i += ln


walk(0x40D77E20, 0x40D77ED0)

print("\n=== C. literal refs to descriptor addresses ===")
for t in (0x40D77DDE, 0x40D77E14, 0x40D77E20, 0x40D77E26, 0x40D78169,
          0x40D781E9, 0x40D78160, 0x40D78168):
    refs = scan_literal_refs(buf, t)
    print("  %08X -> %s" % (t, ["%08X" % s for s, sl in refs] if refs else "none"))

print("\n=== D. any literal pointing into 0x40D77D00..0x40D78300 ===")
seen = {}
for va in range(APP_BASE, END - 4, 4):
    x = w(buf, va)
    if (x & 0x0F7F0000) == 0x051F0000:  # LDR literal
        from t098_lib import ldr_literal_target, is_ldr_literal
        if is_ldr_literal(x):
            slot = ldr_literal_target(va, x) & ~3
            if APP_BASE <= slot <= END - 4:
                v = w(buf, slot)
                if 0x40D77C00 <= v < 0x40D78300:
                    seen.setdefault(v, []).append(va)
for v in sorted(seen):
    print("  target %08X <- %s" % (v, ["%08X" % s for s in seen[v]]))

print("\n%d failure(s)" % FAIL)
sys.exit(1 if FAIL else 0)
