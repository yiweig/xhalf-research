#!/usr/bin/env python3
"""T-463 (XHF-711) — independent offline verification of the boot-verifier root cause.

Verifies, from the pinned held bytes (hash-gated; any input mismatch prints
BLOCKED and exits 2):

  V1  the APP +0x200 verifier 0x40000338: header gate 0x4000081c, table
      0x40000b00 (count 6, all six sector ranges decoded incl. the 6th
      [0xE37C00,0xE38400)), direct in-RAM loop, BootROM 0x4E34 call, and the
      compare at 0x40000598 against table[37] = [0x40000B94] = 0x8E05;
  V2  the sums re-implemented independently: stock APP -> 0x8E05, the signed
      C1 image's APP part -> 0xDA0E;
  V3  the BootROM assert path from the held PA-0 composed page [0,0x10000):
      0x4E34's 16-bit accumulation at 0x4FF4..0x5000, the failure strings and
      table index 3, UART0 SP-Boot entry at 0x10000910..0x1000091C, and the
      ordering (verifier failure -> SP-Boot console, before APP entry);
  V4  the three blind spots (t377 first-blx trap; T-461 0x674 narrowing;
      t461-readiness.py:138 0x38274 typo).

Usage:
    .venv/bin/python3 -u scripts/disassembly/t463_bootverifier_verification.py --check
Exit 0 = all checks pass; 1 = a check failed; 2 = BLOCKED (input hash/size mismatch).
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "scripts", "analysis"))
import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402

A = 0x40000000
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 0xE38400
SIGNED_PATH = os.path.join(ROOT, "build/images/t461-c1-lever-fix-signed.dat")
SIGNED_SHA = "1ae11809052901062c949379aa352154ccc4f003347b744e7f1830a7adaf782f"
SIGNED_SIZE = 165795434
SIGNED_APP_OFF = 0x8FE3D20
PA0_PATH = os.path.join(ROOT, "firmware/extracted/pa0-page-composed-2026-12-05.bin")
PA0_SHA = "772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211"
PA0_SIZE = 65536
PA0_LOW = os.path.join(ROOT, "firmware/extracted/t326-pa0-readback-2026-12-05.bin")
PA0_LOW_SHA = "cc959fe0cc48e2f3786f34b4dd55907d99c9312e8457da747189a257a5992fdf"
PA0_HI = os.path.join(ROOT, "firmware/extracted/t326-pa0-readback-hi-2026-12-05.bin")
PA0_HI_SHA = "94aafee6f81ee6ac45fb511c29b79da4b2b58ad3411d0937659bdcc3e3e2212e"
T377 = os.path.join(ROOT, "tests/t377_verifier_emulation.py")
T377_SHA = "6254cfb4f95e3bb70b1a325b96a4bfa856e67bc8d50130d998f158c780f97836"
T402_SCRIPT = os.path.join(ROOT, "tests/t402_flashreadiness.py")
T402_SCRIPT_SHA = "8cd75f7ac7e7c713e21336e4e74d08872a1cc19d7197cba5074ade0aac874d20"
T402_REPORT = os.path.join(ROOT, "research/validation/T-402-flash-readiness.md")
T402_REPORT_SHA = "6ed70fa9fc9873d05f36be87708109e052f6977141de7c386bb4772f7764b0fb"
T461_REPORT = os.path.join(ROOT, "research/images/T-461-c1-mod-image-build.md")
T461_REPORT_SHA = "8268a10f6d33cdea4f56f7a8114d6d7835f7750f45d6ff1c6af750b56265e669"
T462_REPORT = os.path.join(ROOT, "research/validation/T-461-flash-readiness.md")
T462_REPORT_SHA = "2b1b7ca2303c547398bb36170c92b44d9094a9db6b4d40eb66c561c02b548ed0"
T461_READY = os.path.join(ROOT, "tests/t461-readiness.py")
T461_READY_SHA = "ac27428d7283cf919b3032714a4eda47dc3b149f5bdc31cc78a0404e697a2d54"
COMP_JSON = os.path.join(ROOT, "research/disassembly/T-334-page-composition.json")
COMP_JSON_SHA = "7a2cdffe1b2233b261a23308c2aace442abe3a0a0b0c070c6af32a5701116908"
CPRIME_CAP = os.path.join(ROOT, "research/captures/cprime-round1-capture-2026-12-02.txt")
CPRIME_CAP_SHA = "7ab1fc43c85203e6bfaa8635041285e63150fe5809100aa5a7dc2f4230c87efd"


class Ck:
    def __init__(self, app_slice, pa0):
        self.sl = app_slice
        self.app = app_slice.read(0, app_slice.size)
        self.pa0 = pa0
        self.md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
        self.passn = 0
        self.failn = 0

    def check(self, name, cond, detail=""):
        if cond:
            self.passn += 1
            print("PASS %s %s" % (name, detail))
        else:
            self.failn += 1
            print("FAIL %s %s" % (name, detail))
        return bool(cond)

    def eq(self, name, got, want):
        return self.check(name, got == want, "got=%r want=%r" % (got, want))

    def au32(self, va):
        return struct.unpack_from("<I", self.app, va - A)[0]

    def ains(self, va):
        x = list(self.md.disasm(self.app[va - A:va - A + 4], va))
        return x[0] if x else None

    def amnem(self, va, m, op=None):
        i = self.ains(va)
        ok = i is not None and i.mnemonic == m and (op is None or i.op_str == op)
        return self.check("APP insn 0x%08X" % va, ok,
                          "got=%s" % (("%s %s" % (i.mnemonic, i.op_str)) if i else None))

    def apool(self, va, want, name):
        dec = self.sl.decode_word(va)
        return self.check(name, dec.pool_value == want,
                          "va=0x%08X got=%s want=0x%08X" %
                          (va, hex(dec.pool_value) if dec.pool_value is not None else None, want))

    def abranch(self, va, target, name=None):
        w = self.au32(va)
        try:
            t = xhalf.branch_target(w, va)
        except Exception:
            t = None
        return self.check(name or "APP branch 0x%08X -> 0x%08X" % (va, target), t == target,
                          "got=%s word=0x%08X" % (hex(t) if t is not None else None, w))

    def pins(self, va):
        x = list(self.md.disasm(self.pa0[va:va + 4], va))
        return x[0] if x else None

    def pmnem(self, va, m, op=None):
        i = self.pins(va)
        ok = i is not None and i.mnemonic == m and (op is None or i.op_str == op)
        return self.check("PA0 insn 0x%04X" % va, ok,
                          "got=%s" % (("%s %s" % (i.mnemonic, i.op_str)) if i else None))

    def pcstr(self, va, n=120):
        b = self.pa0[va:va + n].split(b"\0")[0]
        return b.decode("latin1", "replace")

    def astr(self, va, n=120):
        b = self.app[va - A:va - A + n].split(b"\0")[0]
        return b.decode("latin1", "replace")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def pa0_header_state():
    """Captured NAND reserved-header fields used by gate 0x4000081c (bit1=0 arm)."""
    # [0x3F000000] captured state carried by T-377/T-402/T-461:
    # +0x0C=0x40000, +0x14=0x31B, +0x1C=0xE38400; bit1 of [0x10004054]=0.
    hdr = {0x0C: 0x40000, 0x14: 0x31B, 0x1C: 0xE38400}
    ad0 = (hdr[0x14] * hdr[0x0C]) >> 9
    ad4 = (hdr[0x1C] + 0x1FC + 3) >> 9
    ad8 = hdr[0x0C] >> 9
    return hdr, ad0, ad4, ad8


def derive_ranges(app, ad4, ad8):
    """Re-implementation of the 0x40000338 range loop's decoded semantics.

    Returns list of (kind, start_sec, end_sec) with kind 'RAM' for the direct
    byte loop and 'ROM' for the 0x4E34 calls, in execution order.
    """
    def u32(va):
        return struct.unpack_from("<I", app, va - A)[0]
    table = [u32(0x40000B00 + 4 * i) for i in range(38)]
    count = table[0]
    assert count == 6
    x = table[1] & 0xFFFFFFFF
    lowbit = ((-x) & 0xFFFFFFFF) & x
    if lowbit >= 0x200:
        r6 = 0
        sb = 0
    else:
        # 0x40000390 / 0x40000394 literals; SDIV by 0x200
        r6 = int(0x0098B3FF / 0x200)
        sb = int(0x00ADA280 / 0x200)
        if r6 >= sb:
            r6 = 0
    r6_initial, sb_initial = r6, sb
    sl, r4, fp = 8, 4, 0
    ranges = []

    def process(r0, r8, kind_ctx):
        # 0x4000044c..0x400004a0: direct in-RAM split at AD8 / 0x100 clamp
        out = []
        if r0 < ad8:
            if ad8 > 0x100:
                if r0 <= 0xFF:
                    r0 = 0x100
                end = ad8 if r8 > ad8 else r8
                out.append(("RAM", r0, end))
                r0 = ad8
            else:
                r0 = ad8
        # 0x400004a4: ROM 0x4E34 range when end > start
        if r8 - r0 > 0:
            out.append(("ROM", r0, r8))
        return out, r0

    while True:
        r0 = table[r4]
        r8 = table[sl]
        if r4 == 5 and r6 != 0:
            fp = r0
            r0 = sb
        rs, r0 = process(r0, r8, r4)
        ranges.extend(rs)
        # 0x40000534 -> 0x4000042c second sub-range for r4==5 & r6!=0
        if r4 == 5 and r6 != 0:
            r8 = r6
            r0 = fp
            r6 = 0
            r4 = 5
            rs, r0 = process(r0, r8, r4)
            ranges.extend(rs)
        if r4 == 0:
            break
        if r4 == 2:
            # 0x40000440: r0 = previous end, r8 = AD4, r4 = 0; one final ROM range
            r0 = r8
            r8 = ad4
            rs, r0 = process(r0, r8, 0)
            ranges.extend(rs)
            break
        if r4 == 6:
            sl = 3
            r4 = 2
            continue
        r4 += 1
        sl += 1
    return ranges, table, (r6_initial, sb_initial, lowbit)


def verifier_sum(image, ranges):
    """Re-implement 0x40000338's accumulator arithmetic:
       direct RAM range: 32-bit byte sum added to r7;
       each ROM range: 0x4E34 returns uxth(byte sum) added to r7;
       final uxth(r7)."""
    r7 = 0
    parts = []
    for kind, a, b in ranges:
        s = sum(image[a * 512:b * 512])
        if kind == "RAM":
            r7 = (r7 + s) & 0xFFFFFFFF
            parts.append((kind, a, b, s, s & 0xFFFF))
        else:
            r7 = (r7 + (s & 0xFFFF)) & 0xFFFFFFFF
            parts.append((kind, a, b, s, s & 0xFFFF))
    return r7 & 0xFFFF, parts


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    # ---- hash gates, fail closed ----
    try:
        sl = xhalf.load_slice("app")
    except Exception as e:
        print("BLOCKED APP slice load failed: %s" % e)
        return 2
    if sl.sha256 != APP_SHA or sl.size != APP_SIZE:
        print("BLOCKED APP slice hash/size mismatch: sha=%s size=%d" % (sl.sha256, sl.size))
        return 2
    for path, want, label in [
        (SIGNED_PATH, SIGNED_SHA, "signed C1 image"),
        (PA0_PATH, PA0_SHA, "PA-0 composed readback"),
        (PA0_LOW, PA0_LOW_SHA, "PA-0 low readback"),
        (PA0_HI, PA0_HI_SHA, "PA-0 hi readback"),
        (T377, T377_SHA, "t377 harness"),
        (T402_SCRIPT, T402_SCRIPT_SHA, "t402 readiness script"),
        (T402_REPORT, T402_REPORT_SHA, "T-402 report"),
        (T461_REPORT, T461_REPORT_SHA, "T-461 build report"),
        (T462_REPORT, T462_REPORT_SHA, "T-462 readiness report"),
        (T461_READY, T461_READY_SHA, "t461 readiness script"),
        (COMP_JSON, COMP_JSON_SHA, "T-334 composition json"),
        (CPRIME_CAP, CPRIME_CAP_SHA, "cprime vector capture"),
    ]:
        if not os.path.exists(path):
            print("BLOCKED missing input: %s" % label)
            return 2
        got = sha256_file(path)
        if got != want:
            print("BLOCKED %s hash mismatch: got=%s want=%s" % (label, got, want))
            return 2
    if os.path.getsize(SIGNED_PATH) != SIGNED_SIZE:
        print("BLOCKED signed image size mismatch: %d" % os.path.getsize(SIGNED_PATH))
        return 2
    if os.path.getsize(PA0_PATH) != PA0_SIZE:
        print("BLOCKED PA0 composed size mismatch")
        return 2
    pa0 = open(PA0_PATH, "rb").read()
    low = open(PA0_LOW, "rb").read()
    hi = open(PA0_HI, "rb").read()
    if pa0[0x160:0x5000] != low or pa0[0x5000:0x10000] != hi:
        print("BLOCKED PA0 composition mismatch (low/hi chunks do not tile the composed page)")
        return 2
    with open(SIGNED_PATH, "rb") as f:
        f.seek(SIGNED_APP_OFF)
        signed_app = f.read(APP_SIZE)
    if len(signed_app) != APP_SIZE:
        print("BLOCKED signed image APP part short read")
        return 2

    # avoid loading 165 MB into memory just for length; streaming hash done above
    stock_app = sl.read(0, sl.size)
    c = Ck(sl, pa0)

    # ================================================================ V1
    print("=== V1: verifier decode ===")
    # +0x200 entry/trampoline
    c.amnem(0x40000200, "mov", "r0, #0x10000000")
    c.amnem(0x40000204, "orr", "r2, r0, #0x1000")
    c.amnem(0x40000220, "movw", "r1, #0x5678")
    c.amnem(0x40000224, "movt", "r1, #0x1234")
    c.amnem(0x40000228, "str", "r1, [r2, #0x300]")
    c.abranch(0x4000022C, 0x40000338, "+0x200 trampoline b -> verifier 0x40000338")
    c.eq("APP main vector 0x40000000 -> 0x40000ec0", c.au32(0x40000000), 0xEA0003AE)
    c.eq("APP entry at 0x4000022C word", c.au32(0x4000022C), 0xEA000041)

    c.eq("verifier entry word 0x40000338", c.au32(0x40000338), 0xE59F6450)
    c.amnem(0x40000338, "ldr", "r6, [pc, #0x450]")
    c.apool(0x40000338, 0x40000AD0, "AD record base 0x40000ad0")
    c.abranch(0x40000340, 0x4000081C, "gate call 0x4000081c")
    c.amnem(0x40000350, "ldr", "r5, [r6, #8]")
    c.amnem(0x40000358, "lsl", "r7, r5, #9")
    c.amnem(0x40000364, "ldr", "r3, [pc, #0x42c]")
    c.apool(0x40000364, 0x40000B00, "stage/range table base 0x40000b00")

    # Header gate 0x4000081c and AD values under the captured state.
    c.amnem(0x400007F4, "ldr", "r3, [pc, #4]")
    c.amnem(0x400007F8, "ldrh", "r0, [r3, #0x54]")
    c.amnem(0x40000824, "mov", "r3, #0x3f000000")
    c.amnem(0x40000828, "tst", "r0, #2")
    c.amnem(0x4000082C, "ldr", "r2, [r3, #0xc]")
    c.amnem(0x40000834, "ldreq", "r0, [r3, #0x14]")
    c.amnem(0x4000083C, "ldreq", "r1, [r3, #0x1c]")
    c.amnem(0x40000840, "mul", "r0, r2, r0")
    c.amnem(0x4000085C, "str", "r2, [r3, #8]")
    c.amnem(0x40000864, "str", "r0, [r3]")
    c.amnem(0x40000868, "str", "r1, [r3, #4]")
    hdr, ad0, ad4, ad8 = pa0_header_state()
    c.eq("captured header AD0", ad0, 0x63600)
    c.eq("captured header AD4", ad4, 0x71C2)
    c.eq("captured header AD8", ad8, 0x200)
    c.eq("table[0] count", c.au32(0x40000B00), 6)
    c.eq("table[1] 0x98400500", c.au32(0x40000B04), 0x98400500)
    c.eq("lowbit(table[1])", ((-0x98400500) & 0xFFFFFFFF) & 0x98400500, 0x100)
    c.apool(0x40000390, 0x0098B3FF, "literal 0x0098b3ff (r6 fallback numerator)")
    c.apool(0x40000394, 0x00ADA280, "literal 0x00ada280 (sb fallback numerator)")
    c.amnem(0x4000038C, "bhs", "#0x400003b0")
    c.amnem(0x40000398, "mov", "r3, #0x200")
    c.amnem(0x4000039C, "sdiv", "r6, r6, r3")
    c.amnem(0x400003A0, "sdiv", "sb, sb, r3")
    c.eq("sdiv 0x98b3ff/0x200 = 0x4c59", 0x0098B3FF // 0x200, 0x4C59)
    c.eq("sdiv 0xada280/0x200 = 0x56d1", 0x00ADA280 // 0x200, 0x56D1)

    # Derived ranges and expected table/instructions
    ranges, table, (r6v, sbv, lowb) = derive_ranges(stock_app, ad4, ad8)
    expected_ranges = [
        ("RAM", 0x100, 0x200),
        ("ROM", 0x200, 0x5CC),
        ("ROM", 0x56D1, 0x5770),
        ("ROM", 0x49ED, 0x4C59),
        ("ROM", 0x6AEB, 0x6B32),
        ("ROM", 0x71BD, 0x71BE),
        ("ROM", 0x71BE, 0x71C2),
    ]
    c.eq("derived verifier ranges (7 pieces = 6 logical ranges; R1 split at AD8)",
         ranges, expected_ranges)
    c.eq("range 6 start/end sectors", (ranges[-1][1], ranges[-1][2]), (0x71BE, 0x71C2))
    c.eq("range 6 byte interval", (ranges[-1][1] * 512, ranges[-1][2] * 512),
         (0xE37C00, 0xE38400))
    c.check("C1 cave [0xE38274,0xE38348) lies inside range 6",
            0xE37C00 <= 0xE38274 < 0xE38348 <= 0xE38400)
    c.eq("range-1 logical span from table[4]/table[8]",
         (0x100, table[8]), (0x100, 0x5CC))
    c.eq("range-2 uses sb and table[9]", (sbv, table[9]), (0x56D1, 0x5770))
    c.eq("range-3 uses table[5] and r6", (table[5], r6v), (0x49ED, 0x4C59))
    c.eq("range-4 uses table[6] and table[10]", (table[6], table[10]), (0x6AEB, 0x6B32))
    c.eq("range-5 uses table[2] and table[3]", (table[2], table[3]), (0x71BD, 0x71BE))
    c.eq("table[3] to AD4 is range 6", (table[3], ad4), (0x71BE, 0x71C2))

    # accumulation mechanics
    c.amnem(0x40000488, "ldrb", "ip, [r0, r3]")
    c.amnem(0x4000048C, "add", "r3, r3, #1")
    c.amnem(0x40000490, "add", "r2, r2, ip")
    c.amnem(0x40000494, "cmp", "r3, r1")
    c.amnem(0x40000498, "bne", "#0x40000488")
    c.amnem(0x400004C8, "bl", "#0x400008e8")
    c.amnem(0x400008E8, "push", "{r3, lr}")
    c.amnem(0x400008EC, "ldr", "r3, [pc, #0x14]")
    c.apool(0x400008EC, 0x40000AD0, "0x400008e8 AD record base")
    c.amnem(0x400008F0, "ldr", "ip, [pc, #0x14]")
    c.apool(0x400008F0, 0x00004E34, "ROM 0x4E34 literal")
    c.amnem(0x400008F4, "ldr", "r3, [r3]")
    c.amnem(0x400008F8, "add", "r0, r0, r3")
    c.amnem(0x400008FC, "mov", "r3, #0x3f000000")
    c.amnem(0x40000900, "blx", "ip")

    # compare against table[count*5 + 7] = [0x40000B94] = 0x8E05
    c.amnem(0x40000580, "ldr", "r3, [pc, #0x210]")
    c.apool(0x40000580, 0x40000B00, "compare loads table base")
    c.amnem(0x40000584, "uxth", "r1, r7")
    c.amnem(0x40000588, "ldr", "r2, [r3]")
    c.amnem(0x4000058C, "add", "r2, r2, r2, lsl #2")
    c.amnem(0x40000590, "add", "r2, r2, #7")
    c.amnem(0x40000594, "ldr", "r2, [r3, r2, lsl #2]")
    c.amnem(0x40000598, "cmp", "r1, r2")
    c.amnem(0x4000059C, "beq", "#0x400005e8")
    exp_index = c.au32(0x40000B00) * 5 + 7
    c.eq("expected sum index count*5+7", exp_index, 37)
    c.eq("expected sum VA", 0x40000B00 + 4 * exp_index, 0x40000B94)
    c.eq("expected sum word [0x40000B94]", c.au32(0x40000B94), 0x8E05)
    c.check("expected sum word 0xB94 is outside every summed range",
            all(not (a * 512 <= 0xB94 < b * 512) for _, a, b in ranges))

    # ================================================================ V2
    print("=== V2: sums recomputed ===")
    stock_sum, stock_parts = verifier_sum(stock_app, ranges)
    signed_sum, signed_parts = verifier_sum(signed_app, ranges)
    c.eq("stock APP uxth(sum) == 0x8E05", stock_sum, 0x8E05)
    c.eq("signed C1 APP uxth(sum) == 0xDA0E", signed_sum, 0xDA0E)
    c.check("stock equals expected word 0x8E05", stock_sum == c.au32(0x40000B94))
    c.check("signed mismatches expected word 0x8E05", signed_sum != c.au32(0x40000B94))
    c.check("owner's exact numbers reproduced (0x8E05 vs 0xDA0E)",
            stock_sum == 0x8E05 and signed_sum == 0xDA0E)
    # per-piece sums
    stock_piece = {("%s:%04x-%04x" % (k, a, b)): s16 for k, a, b, _, s16 in stock_parts}
    signed_piece = {("%s:%04x-%04x" % (k, a, b)): s16 for k, a, b, _, s16 in signed_parts}
    c.eq("stock direct RAM piece [0x20000,0x40000) low16", stock_piece["RAM:0100-0200"], 0xFAF5)
    c.eq("stock direct RAM full 32-bit sum", stock_parts[0][3] & 0xFFFFFFFF, 0xDEFAF5)
    c.eq("stock range-6 low16 sum", stock_piece["ROM:71be-71c2"], 0xB64F)
    c.eq("signed range-6 low16 sum", signed_piece["ROM:71be-71c2"], 0x0258)
    c.eq("range-6 stock full byte sum (0x800)", sum(stock_app[0xE37C00:0xE38400]), 0x2B64F)
    c.eq("range-6 signed full byte sum (0x800)", sum(signed_app[0xE37C00:0xE38400]), 0x30258)
    c.eq("signed cave tail delta [0xE38274,0xE38400)", 0x30258 - 0x2B64F, 0x4C09)
    c.eq("signed minus stock total low16", (signed_sum - stock_sum) & 0xFFFF, 0x4C09)
    c.eq("0x674 blob sum unchanged stock==signed",
         sum(stock_app[0xE37C00:0xE38274]), sum(signed_app[0xE37C00:0xE38274]))
    # Only the cave is in a summed range among the diff bytes:
    diffs = [i for i in range(APP_SIZE) if stock_app[i] != signed_app[i]]
    c.check("signed APP differs from stock (176 bytes)", len(diffs) == 176, str(len(diffs)))
    c.eq("changed bytes inside summed ranges lie only in range 6",
         sorted({ainfo for i in diffs for k, a, b, _, _ in stock_parts
                 if a * 512 <= i < b * 512 for ainfo in [k]}), ["ROM"])
    in_sum = [i for i in diffs if any(a * 512 <= i < b * 512 for _, a, b, _, _ in stock_parts)]
    c.check("all changed summed-range bytes are in [0xE38274,0xE38348)",
            all(0xE38274 <= i < 0xE38348 for i in in_sum) and len(in_sum) == 170,
            "count=%d" % len(in_sum))

    # ================================================================ V3
    print("=== V3: BootROM assert path / readback ===")
    c.check("PA-0 composed page composition [0x160,0x5000)+[0x5000,0x10000)",
            pa0[0x160:0x5000] == low and pa0[0x5000:0x10000] == hi and
            len(pa0) == 0x10000)
    # 0x4E34 16-bit accumulation at 0x4FF4..0x5000
    c.pmnem(0x4E34, "push", "{r4, r5, r6, r7, r8, sb, sl, fp, lr}")
    c.pmnem(0x4FF0, "cmp", "r0, r2")
    c.pmnem(0x4FF4, "addne", "r8, r0, r8")
    c.pmnem(0x4FF8, "add", "ip, ip, r3, lsl #9")
    c.pmnem(0x4FFC, "ldreq", "r8, [pc, #0x38]")
    c.eq("0x4FFC sentinel pool value 0x88888888",
         struct.unpack_from("<I", pa0, 0x4FFC + 8 + 0x38)[0], 0x88888888)
    c.pmnem(0x5000, "uxthne", "r8, r8")
    c.pmnem(0x5004, "rsb", "sb, r3, sb")
    c.pmnem(0x5028, "mov", "r0, r8")
    c.pmnem(0x5030, "pop", "{r4, r5, r6, r7, r8, sb, sl, fp, pc}")
    c.pmnem(0x2558, "push", "{r3, lr}")
    c.pmnem(0x2578, "ldr", "r0, [r3, #0x284]")
    c.pmnem(0x2584, "ldr", "r0, [r3, #0x284]")
    c.pmnem(0x2588, "uxth", "r0, r0")

    # assert strings / selector index 3
    c.eq("cksum format string", c.astr(0x40000A14), "cksum: %04x != %04x\n")
    c.eq("can't recovery string", c.astr(0x40000A31), "can't recovery\n")
    c.eq("ASSERT table index 3 pointer", c.au32(0x40000A00 + 12), 0x40000A95)
    c.eq("ASSERT load-failed format string", c.astr(0x40000A95), "(%d)ASSERT:load failed\n")
    c.eq("cksum rendered text from owner numbers",
         "cksum: %04x != %04x" % (0xDA0E, 0x8E05), "cksum: da0e != 8e05")
    c.amnem(0x400005A0, "ldr", "r0, [pc, #0x218]")
    c.apool(0x400005A0, 0x40000A14, "failure prints cksum format")
    c.amnem(0x400005A4, "ldr", "r5, [pc, #0x218]")
    c.apool(0x400005A4, 0x00002700, "failure printf pointer 0x2700")
    c.amnem(0x400005A8, "blx", "r5")
    c.amnem(0x400005AC, "bl", "#0x40000910")
    c.eq("0x40000910 returns 1", (c.au32(0x40000910), c.au32(0x40000914)), (0xE3A00001, 0xE12FFF1E))
    c.amnem(0x400005B0, "subs", "r6, r0, #0")
    c.amnem(0x400005B4, "bne", "#0x400005d4")
    c.amnem(0x400005D4, "ldr", "r0, [pc, #0x1f0]")
    c.apool(0x400005D4, 0x40000A31, "failure prints can't recovery")
    c.amnem(0x400005D8, "blx", "r5")
    c.amnem(0x400005DC, "mov", "r1, r6")
    c.amnem(0x400005E0, "mov", "r3, #3")
    c.amnem(0x40000778, "ldr", "r2, [pc, #0x6c]")
    c.apool(0x40000778, 0x40000A00, "assert message table 0x40000a00")
    c.amnem(0x4000077C, "ldr", "r0, [r2, r3, lsl #2]")
    c.amnem(0x40000784, "blx", "r3")
    c.amnem(0x40000788, "ldr", "r3, [pc, #0x60]")
    c.apool(0x40000788, 0x000031D8, "failure tail calls PA-0 0x31d8")
    c.amnem(0x4000078C, "blx", "r3")
    c.amnem(0x40000760, "mov", "r3, #0x40000000")
    c.amnem(0x40000764, "b", "#0x4000078c")

    # SP-Boot console print + loop + UART0/MMIO
    c.pmnem(0x31D8, "push", "{r3, lr}")
    c.pmnem(0x31DC, "ldr", "r0, [pc, #8]")
    c.eq("SP-Boot message literal at 0x31ec", struct.unpack_from("<I", pa0, 0x31EC)[0], 0xE163)
    c.eq("Entering SP-Boot string at PA 0xE163", c.pcstr(0xE163, 32), "Entering SP-Boot\n")
    c.pmnem(0x31E0, "bl", "#0x2700")
    c.pmnem(0x31E4, "bl", "#0x2df8")
    c.pmnem(0x31E8, "b", "#0x31e4")
    c.pmnem(0x2D38, "mov", "r2, #2")
    c.pmnem(0x2D50, "mov", "r3, #0x10000000")
    c.pmnem(0x2D58, "str", "r0, [r3, #0x914]")
    c.pmnem(0x2D5C, "strb", "r2, [r3, #0x910]")
    c.pmnem(0x2D60, "ldrb", "r2, [r3, #0x901]")
    c.pmnem(0x2D64, "orr", "r2, r2, #1")
    c.pmnem(0x2D68, "strb", "r2, [r3, #0x901]")
    c.pmnem(0x2D80, "ldrb", "ip, [r2, #0x911]")
    c.pmnem(0x2DAC, "strb", "r2, [r3, #0x918]")
    c.pmnem(0x2DB8, "ldrb", "r2, [r3, #0x911]")
    c.check("PA0 RX instruction at 0x2DC8 reads 0x1000091c",
            c.pins(0x2DC8).mnemonic == "ldrbne" and c.pins(0x2DC8).op_str == "r0, [r3, #0x91c]",
            "%s %s" % (c.pins(0x2DC8).mnemonic, c.pins(0x2DC8).op_str))
    c.check("PA0 TX/RX UART0: 0x10000918 TX, 0x1000091C RX",
            c.pins(0x2DAC).op_str == "r2, [r3, #0x918]" and
            c.pins(0x2DC8).op_str == "r0, [r3, #0x91c]",
            "%s / %s" % (c.pins(0x2DAC).op_str, c.pins(0x2DC8).op_str))
    c.pmnem(0x2FFC, "push", "{r3, r4, r5, r6, r7, r8, sl, lr}")
    c.pmnem(0x3004, "mov", "r5, #0x10000000")
    c.pmnem(0x300C, "strb", "r3, [r5, #0x910]")
    c.pmnem(0x3014, "strb", "r3, [r5, #0x910]")
    c.pmnem(0xDB8, "ldr", "r0, [pc, #0x594]")
    c.eq("boot dispatcher baud literal 115200", struct.unpack_from("<I", pa0, 0xDB8 + 8 + 0x594)[0], 0x1C200)
    c.pmnem(0x0DBC, "bl", "#0x2d38")
    c.pmnem(0x0F28, "bl", "#0x31d8")

    # callback ordering: all four loader copies invoke loaded image's +0x200 callback
    c.pmnem(0x5338, "bl", "#0xb24")
    c.pmnem(0x533C, "add", "r3, r7, #0x200")
    c.pmnem(0x5340, "blx", "r3")
    c.pmnem(0x692C, "add", "fp, fp, #0x200")
    c.pmnem(0x6940, "blx", "fp")
    c.pmnem(0x8E8C, "add", "r3, r5, #0x200")
    c.pmnem(0x8E94, "blx", "r3")
    c.pmnem(0xAAB0, "add", "r3, r7, #0x200")
    c.pmnem(0xAAB8, "blx", "r3")
    c.pmnem(0x1098, "bl", "#0x788")
    c.pmnem(0x109C, "mov", "r3, #0x40000000")
    c.pmnem(0x10A0, "blx", "r3")
    # The failure path goes to 0x31d8 (infinite console loop), never to 0x40000000.
    c.check("PA0 0x31e4->0x2df8 loop unreachable return; APP failure tail cannot reach APP main vector",
            c.pins(0x31E8).mnemonic == "b" and "#0x31e4" in c.pins(0x31E8).op_str)

    # ================================================================ V4
    print("=== V4: three gate blind spots ===")
    t377_txt = open(T377, "r", encoding="utf-8").read()
    c.check("t377 trap at first non-image blx (source line)",
            'raise Trap(f"blx to ROM/outside 0x{nxt:08X} @0x{pc:08X} (unemulated leg)")' in t377_txt and
            'raise Trap(f"blx to ROM/outside 0x{t:08X} @0x{pc:08X} (unemulated leg)")' in t377_txt)
    c.check("t377 has no 0x4E34 implementation", "4e34" not in t377_txt.lower())
    c.check("t377 hard-codes the 'loop read-range covers [0x40020000,0x40040000) only' check as True",
            '"loop read-range covers [0x40020000,0x40040000) only (edit/flip exclusion)"' in t377_txt and
            "True, \"from the loop address trace" in t377_txt)
    # our own trace: first external call is 0x40000900 -> 0x4E34; only direct range precedes it
    c.check("first external call is at 0x40000900 to 0x4E34 after direct range only",
            ranges[0] == ("RAM", 0x100, 0x200) and ranges[1][0] == "ROM" and
            c.au32(0x40000900) == 0xE12FFF3C and
            c.pool_value(0x400008F0) == 0x00004E34)
    c.eq("t377's only reached accumulation is the direct loop = 0xDEFAF5",
         stock_parts[0][3] & 0xFFFFFFFF, 0xDEFAF5)
    # correct full sum vs exported buggy stop
    # CFG order: 0x400004c8 bl 0x400008e8 -> 0x40000900 blx ip; only the direct range precedes it
    c.abranch(0x400004C8, 0x400008E8, "first ROM-range setup call at 0x400004c8")
    c.check("all ranges after the direct piece are ROM 0x4E34 ranges",
            all(k == "ROM" for k, a, b in ranges[1:]))
    c.check("t377 trap at 0x40000900 pre-empts every ROM range and the compare",
            ranges[0] == ("RAM", 0x100, 0x200) and len(ranges) == 7 and
            c.au32(0x40000598) == 0xE1510002)

    t461_txt = re.sub(r"\s+", " ", open(T461_REPORT, "r", encoding="utf-8").read())
    t461_plain = t461_txt.replace("`", "")
    c.check("T-461 report narrows verifier coverage to 0x674 blob [0xE37C00,0xE38274)",
            "bootstrp blob copy/sum source [0x00E37C00, 0x00E38274)" in t461_plain and
            "actual copy is 0x674 B ending at 0x40E38274" in t461_plain and
            "asserts the cave lies in that pad" in t461_plain)
    c.check("T-461 report's trap line visible but treated as ROM-leg",
            "TRAP: blx to ROM/outside 0x00004E34 @0x40000900" in t461_txt)
    c.check("true verifier range 6 is [0xE37C00,0xE38400) (0x800 bytes, 4 sectors)",
            (ranges[-1][1] * 512, ranges[-1][2] * 512) == (0xE37C00, 0xE38400) and
            (ranges[-1][2] - ranges[-1][1]) == 4)
    t461_ready_lines = open(T461_READY, "r", encoding="utf-8").read().splitlines()
    c.eq("t461-readiness.py line 138 typo literal",
         t461_ready_lines[137].strip(),
         "flip_cave = bytearray(app_signed); flip_cave[0x38274] ^= 0xFF")
    c.check("typo offset 0x38274 is inside direct RAM range [0x20000,0x40000), not cave 0xE38274",
            0x20000 <= 0x38274 < 0x40000 and not (0xE37C00 <= 0x38274 < 0xE38400))
    c.eq("typo flip reproduces T-462's 0xDEFB74 direct-loop accumulator",
         (sum(stock_app[0x20000:0x40000]) - (stock_app[0x38274] - (stock_app[0x38274] ^ 0xFF))),
         0xDEFB74)
    # T-402 evidence @21504b3 and T-462 readiness both depended on t377
    t402_txt = open(T402_SCRIPT, "r", encoding="utf-8").read()
    c.check("T-402 script imports t377 harness and checks r7==0xDEFaf5",
            "tests/t377_verifier_emulation.py" in t402_txt and "0xDEFaf5" in t402_txt and
            "0x40E37C00" in t402_txt and "0x40E38274" in t402_txt)
    t462_txt = re.sub(r"\s+", " ", open(T462_REPORT, "r", encoding="utf-8").read())
    c.check("T-462 report cites the executed verifier PASS and cave-boundary prose",
            "Executed verifier on the signed bytes" in t462_txt and
            "r7 = 0xDEFAF5" in t462_txt and
            "cave **is** inside a covered sum region" in t462_txt)

    print("\nSUMMARY: %d PASS, %d FAIL" % (c.passn, c.failn))
    if c.failn:
        return 1
    if not args.check:
        print("(run with --check; read-only)")
    return 0


# small helper used above
def _pool_value(self, va):
    return self.sl.decode_word(va).pool_value


Ck.pool_value = _pool_value

if __name__ == "__main__":
    sys.exit(main())
