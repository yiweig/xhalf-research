#!/usr/bin/env python3
"""T-098 probe 9: decode descriptor-set selector 0x401B928C, all five sets, and
its callers. Decisive for S1/S3."""
import sys
sys.path.insert(0, "scripts/disassembly")
from t098_lib import (load, w, b, check, FAIL, APP_BASE, scan_code_refs,
                      scan_literal_refs)

buf = load()
END = APP_BASE + len(buf)


def walk(start, stop, indent="   "):
    i = start
    out = []
    while i < stop:
        ln = b(buf, i)
        if ln == 0 or ln == 0xFF or i + ln > END:
            out.append((i, ln, None, ""))
            break
        t = b(buf, i + 1)
        ex = ""
        if t == 1:
            ex = "bcdUSB=0x%04X cls=0x%02X sub=0x%02X proto=0x%02X ep0mps=%d vid=0x%04X pid=0x%04X bcd=0x%04X" % (
                b(buf, i + 2) | b(buf, i + 3) << 8, b(buf, i + 4), b(buf, i + 5),
                b(buf, i + 6), b(buf, i + 7),
                b(buf, i + 8) | b(buf, i + 9) << 8, b(buf, i + 10) | b(buf, i + 11) << 8,
                b(buf, i + 12) | b(buf, i + 13) << 8)
        elif t == 2:
            ex = "wTotal=%d nIf=%d bCfg=%d attr=0x%02X mA=%d" % (
                b(buf, i + 2) | b(buf, i + 3) << 8, b(buf, i + 4), b(buf, i + 5),
                b(buf, i + 7), b(buf, i + 8))
        elif t == 4:
            ex = "if=%d alt=%d nEP=%d cls=0x%02X sub=0x%02X proto=0x%02X" % (
                b(buf, i + 2), b(buf, i + 3), b(buf, i + 4), b(buf, i + 5),
                b(buf, i + 6), b(buf, i + 7))
        elif t == 5:
            a = b(buf, i + 2)
            ex = "ADDR=0x%02X %s ep%d %s mps=%d iv=%d" % (
                a, "IN " if a & 0x80 else "OUT", a & 0xF,
                {0: "ctrl", 1: "iso ", 2: "bulk", 3: "int "}[b(buf, i + 3) & 3],
                b(buf, i + 4) | b(buf, i + 5) << 8, b(buf, i + 6))
        out.append((i, ln, t, ex))
        i += ln
    for va, ln, t, ex in out:
        print("%s%08X len=%3d t=0x%02X %s" % (indent, va, ln, t or 0, ex))
    return out


SETS = [("idx0 mode4 APITEST", 0x40D77E14), ("idx1 mode2 MSDC", 0x40D78157),
        ("idx2 mode3 SIDC", 0x40D781D7), ("idx3 mode1 PCCAM", 0x40D78257),
        ("idx4 mode6", 0x40D78A57)]
for name, base in SETS:
    print("\n=== %s : device desc @ %08X ===" % (name, base))
    if base - APP_BASE + 18 >= len(buf):
        print("   OUT OF SLICE")
        continue
    walk(base, base + 0x220)

print("\n=== selector 0x401B928C table (raw words) ===")
for i in range(5):
    va = 0x401B92A4 + 4 * i
    print("   case %d: %08X" % (i, w(buf, va)))

print("\n=== callers of 0x401B928C ===")
print("  direct:", ["%08X" % s for s in scan_code_refs(buf, 0x401B928C)])
print("  literal:", ["%08X" % s for s, sl in scan_literal_refs(buf, 0x401B928C)])

print("\n=== the index byte 0x40FC7B8C: selector load + writers ===")
print("  0x40FC7B78+0x14 == 0x40FC7B8C :", hex(0x40FC7B78 + 0x14))
# stb r?,[r3,#0x14] with r3=0x40FC7B78 documented (T-081) -- assert the word
check("idx_store_word", w(buf, 0x401B9FFC) == 0xE5C34014, "%08X" % w(buf, 0x401B9FFC))
check("selector_load", w(buf, 0x401B9290) == 0xE59F3064)
slot = (0x401B9290 + 8 + 0x64) & 0xFFFFFFFF
check("selector_pool_40FC7B8C", w(buf, slot) == 0x40FC7B8C, "%08X=%08X" % (slot, w(buf, slot)))

print("\n%d failure(s)" % FAIL)
sys.exit(1 if FAIL else 0)
