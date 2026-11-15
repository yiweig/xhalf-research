#!/usr/bin/env python3
"""T-098 probe 7: full dump/parse of the descriptor shadow region 0x40D77C00..
0x40D78300, structured as USB descriptors. Also fixes the out-of-slice globals."""
import sys
sys.path.insert(0, "scripts/disassembly")
from t098_lib import load, w, b, check, FAIL, APP_BASE

buf = load()
END = APP_BASE + len(buf)
LO, HI = 0x40D77C00, 0x40D78300

DESC = {0x01: "DEVICE", 0x02: "CONFIG", 0x03: "STRING", 0x04: "INTERFACE",
        0x05: "ENDPOINT", 0x06: "DEVQUAL", 0x21: "HID", 0x24: "CS_INTERFACE",
        0x25: "CS_ENDPOINT"}


def parse(start, stop):
    i = start
    print("\n-- walk from %08X --" % start)
    while i < stop:
        ln = buf[i - APP_BASE]
        if ln == 0 or ln == 0xFF or i + ln > HI:
            print("   %08X: 0x%02X (stop)" % (i, ln))
            break
        t = buf[i - APP_BASE + 1]
        name = DESC.get(t, "type0x%02X" % t)
        body = " ".join("%02X" % x for x in buf[i - APP_BASE:i - APP_BASE + ln])
        extra = ""
        if t == 0x02 and ln >= 9:
            extra = "total=%d nIf=%d bCfg=%d attr=0x%02X mA=%d" % (
                buf[i - APP_BASE + 2] | (buf[i - APP_BASE + 3] << 8),
                buf[i - APP_BASE + 4], buf[i - APP_BASE + 5],
                buf[i - APP_BASE + 7], buf[i - APP_BASE + 8])
        if t == 0x04 and ln >= 9:
            extra = "if=%d alt=%d nEP=%d class=0x%02X sub=0x%02X proto=0x%02X" % (
                buf[i - APP_BASE + 2], buf[i - APP_BASE + 3],
                buf[i - APP_BASE + 4], buf[i - APP_BASE + 5],
                buf[i - APP_BASE + 6], buf[i - APP_BASE + 7])
        if t == 0x05 and ln >= 7:
            a = buf[i - APP_BASE + 2]
            att = buf[i - APP_BASE + 3]
            mps = buf[i - APP_BASE + 4] | (buf[i - APP_BASE + 5] << 8)
            extra = "addr=0x%02X %s ep%d type=%s mps=%d iv=%d" % (
                a, "IN" if a & 0x80 else "OUT", a & 0xF,
                {0: "ctrl", 1: "iso", 2: "bulk", 3: "int"}[att & 3], mps,
                buf[i - APP_BASE + 6])
        print("   %08X len=%3d %-9s %s   %s" % (i, ln, name, body, extra))
        i += ln


parse(0x40D77DDE, HI)
print()
parse(0x40D78169, 0x40D781F0)
print()
parse(0x40D781E9, 0x40D78240)

print("\n=== region listing 0x40D77E00..0x40D77EE0 ===")
for i in range(0, 0xE0, 4):
    va = 0x40D77E00 + i
    print("   %08X = %08X" % (va, w(buf, va)))

print("\n=== 0x40D64E64 (in slice) ===")
for i in range(0, 32, 4):
    print("   %08X = %08X" % (0x40D64E64 + i, w(buf, 0x40D64E64 + i)))
print(" 0x40E4E818 f=0x%X  slice_end_f=0x%X -> %s" %
      (0x40E4E818 - APP_BASE, len(buf),
       "OUT OF SLICE (BSS/RAM)" if 0x40E4E818 - APP_BASE >= len(buf) else "in slice"))

print("\n%d failure(s)" % FAIL)
sys.exit(1 if FAIL else 0)
