#!/usr/bin/env python3
"""T-098 probe 10: (a) the four selector callers -> GET_DESCRIPTOR servicing;
(b) USBHIDE.TXT / USBUVC15.BIN handling. Bounded."""
import sys
sys.path.insert(0, "scripts/disassembly")
from t098_lib import (load, w, b, dis, check, FAIL, APP_BASE, scan_literal_refs,
                      scan_code_refs)

buf = load()
END = APP_BASE + len(buf)


def find_strings(needle):
    out = []
    i = 0
    n = len(needle)
    while True:
        j = buf.find(needle, i)
        if j < 0:
            return out
        out.append((APP_BASE + j, j + n))
        i = j + 1


for s in (b"USBHIDE.TXT", b"USBUVC15.BIN", b"USBSTR.TXT", b"USBHIDE", b"USBUVC15"):
    hits = find_strings(s)
    print("string %-14s -> %s" % (s.decode(), ["%08X(len %d)" % (v, l) for v, l in hits]))

print("\n=== callers of the selector: 0x401B9378 / 0x401B9728 / 0x401B988C / 0x401B9AB4 ===")
dis(buf, 0x401B9360, 0x401B93C0)
print()
dis(buf, 0x401B9700, 0x401B9760)
print()
dis(buf, 0x401B9860, 0x401B98C0)
print()
dis(buf, 0x401B9A90, 0x401B9AE0)

print("\n=== literal refs to USBHIDE.TXT string ===")
for v, l in find_strings(b"USBHIDE.TXT"):
    print("  %08X -> %s" % (v, ["%08X" % s for s, sl in scan_literal_refs(buf, v)]))
for v, l in find_strings(b"USBUVC15.BIN"):
    print("  %08X -> %s" % (v, ["%08X" % s for s, sl in scan_literal_refs(buf, v)]))

print("\n%d failure(s)" % FAIL)
sys.exit(1 if FAIL else 0)
