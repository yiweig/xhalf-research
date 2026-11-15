#!/usr/bin/env python3
"""T-098 probe 6: USB descriptor census (endpoint descriptors in data), and the
USB parameter block at 0x40E4E818 / 0x40D64E64."""
import sys
sys.path.insert(0, "scripts/disassembly")
from t098_lib import (load, w, h, b, dis, check, FAIL, APP_BASE, scan_literal_refs,
                      is_ldr_str_imm, ls_imm, is_ldr_literal)

buf = load()
END = APP_BASE + len(buf)

print("=== A. endpoint-descriptor candidates: 07 05 <addr> <attr> <mps lo hi> <interval> ===")
ADDRS = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
         0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88}
ATT = {0x00, 0x01, 0x02, 0x03}
hits = []
for off in range(0, len(buf) - 8):
    if buf[off] != 0x07 or buf[off + 1] != 0x05:
        continue
    addr, att = buf[off + 2], buf[off + 3]
    mps = buf[off + 4] | (buf[off + 5] << 8)
    if addr in ADDRS and att in ATT and mps in (8, 16, 32, 64, 512, 1024) and buf[off + 6] in (0, 1, 10):
        va = APP_BASE + off
        hits.append((va, addr, att, mps, buf[off + 6], buf[off + 7]))
print("  candidates: %d" % len(hits))
for va, addr, att, mps, iv, nxt in hits:
    print("   %08X  addr=0x%02X dir=%s ep=%d type=%d mps=%d iv=%d next=0x%02X" %
          (va, addr, "IN" if addr & 0x80 else "OUT", addr & 0xF,
           att, mps, iv, nxt))

print("\n=== B. config-descriptor candidates: 09 02 <wTotal> <nIf> <bCfg> <iCfg> <attr> <mA> ===")
for off in range(0, len(buf) - 10):
    if buf[off] != 0x09 or buf[off + 1] != 0x02:
        continue
    total = buf[off + 2] | (buf[off + 3] << 8)
    nif = buf[off + 4]
    if 9 <= total <= 0x200 and 1 <= nif <= 4 and buf[off + 5] in (0, 1, 2):
        print("   %08X total=%d nIf=%d bCfg=%d iCfg=%d attr=0x%02X mA=%d" %
              (APP_BASE + off, total, nif, buf[off + 5], buf[off + 6],
               buf[off + 7], buf[off + 8]))

print("\n=== C. USB parameter block 0x40E4E818 (64 bytes) ===")
for i in range(0, 64, 4):
    va = 0x40E4E818 + i
    print("   +0x%02X %08X = %08X" % (i, va, w(buf, va)))

print("\n=== D. USB param block 0x40D64E64 (64 bytes) ===")
for i in range(0, 64, 4):
    va = 0x40D64E64 + i
    print("   +0x%02X %08X = %08X" % (i, va, w(buf, va)))

print("\n=== E. literal refs: 0x40E4E818 / 0x40D64E64 ===")
for t in (0x40E4E818, 0x40D64E64):
    print("  %08X ->" % t, ["%08X" % s for s, sl in scan_literal_refs(buf, t)])

print("\n%d failure(s)" % FAIL)
sys.exit(1 if FAIL else 0)
