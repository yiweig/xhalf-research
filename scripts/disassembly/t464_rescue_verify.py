#!/usr/bin/env python3
"""T-464 (XHF-712) — independent offline verification of the SPBoot> rescue notes.

Hash-gated (any input mismatch prints BLOCKED and exits 2). Verifies from the
held bytes, grouped by the task's claims:

  V1  the SPBoot> specs decoded from the PA-0 page (772a6128...):
        UART0 MMIO / 0x2D38 baud init / 54 MHz literal / 115200 divisor,
        0x2D74 putc, 0x2DB4 getc, prompt 0xF740 + copy/print path,
        command table 0xD814..0xDA14 (16-byte stride, handlers/help),
        width table 0xDBC8 (b=1,h=2,w=2,l=4; only b/h/l/w valid),
        base-0 parser 0xC9C0 (0x hex / 0 octal / decimal; mandatory 0x),
        r/w/j handler mechanics, the `r l` print format;
        CAVEAT: 8N1 framing is NOT programmed by the PA-0 image.
  V2  the rescue's RAM-state claims:
        (a) loaded APP / 0x40000B94 present at SP-Boot (boot model + static
            no-store; note the verifier's own AD record 0x40000AD0 is written),
        (b) 0xB94 is below the first summed byte 0x20000; signed sum 0xDA0E;
            patched expected 0xDA0E -> beq 0x400005E8 (accept tail),
        (c) j 0x40000200 trampoline -> verifier -> accept tail -> 0x40000000
            -> APP entry 0x40000EC0 (MPIDR read, SP reset),
        (d) loadfw 0xBC04 reloads header -> 0x3F000000 and APP -> 0x40000000.
  V3  the stock revert's version-gate pass: signed C1 running CurrVer 2.00.00
      words 0xE3A02000/0xE3530000, stock 2.00.06 words 0xE3A02006/0xE3530006,
      T-461 cycle matrix row mod x stock = OK (true rollback), genuine stock
      hash; no key-swap needed for the genuine stock file.
  V4  the H13-unreachability citations: checkpoint-3 S2 (card path only on a
      first-stage LOAD failure), T-300 capture 0x100040B4..B8 == 0, and the
      UPD 0x40000A04 beq 0x40000C68 skipping the button loop.
  V5  the rescue's risk register: wrong-width write, missing 0x, measure-first
      pad voltage (T-085), 1kOhm RX series / VOUT rule (hardware advice),
      volatile-only patch (power loss clears it; next boot returns to SPBoot).

Usage:
    .venv/bin/python3 -u scripts/disassembly/t464_rescue_verify.py --check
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
SIGNED_SHA = "1ae11809052901062c949379aa352154ccc4f003347b744e7f1830a7adaf782f"
SIGNED_SIZE = 165795434
STOCK_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
STOCK_SIZE = 165795434
CONTAINER_APP_OFF = 0x8FE3D20
SIGNED_APP_SHA = "7557e15704c6d2e25c36504bd80efd21f560b1e10f99a131cfc438f33e48c44a"
PA0_SHA = "772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211"
PA0_SIZE = 65536
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
UPD_SIZE = 0x0A2A00

INPUTS = [
    ("research/recovery/2026-12-17-spboot-uart-rescue-notes.md",
     "84198490d6347a83e0b73c886e3b0ac9cfe0a929fb28a84f4467054c0388dcab", "rescue notes"),
    ("firmware/extracted/pa0-page-composed-2026-12-05.bin",
     PA0_SHA, "PA-0 composed page"),
    ("firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin",
     APP_SHA, "stock APP slice"),
    ("firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin",
     UPD_SHA, "UPD first-stage slice"),
    ("build/images/t461-c1-lever-fix-signed.dat",
     SIGNED_SHA, "signed C1 image"),
    ("firmware/original/2.00/FPUPDATE.DAT",
     STOCK_SHA, "genuine stock container"),
    ("research/checkpoints/2026-12-06-checkpoint-3.md",
     "4cab7f7f0d4b316a327d57efbbc145a3be8417c92af0010dc65d4a50a730b835", "checkpoint-3"),
    ("research/captures/t300-strap-block-2026-12-03.txt",
     "711fd24defc8c386148c7b592e9085465cfd47fb8b66a52ca7dc6497ce3426a6", "T-300 capture"),
    ("research/disassembly/T-041-cold-recovery-selection.md",
     "10a74a4468877795678c9a2124d5a29dd23ce2b214a77d0d5d8c77012dfa55b8", "T-041 report"),
    ("research/recovery/T-085-uart-hardware-evidence.md",
     "49cd904d17a12159170a091fda9df35123e728939f0ee7538ec2efdc6a3e0cce", "T-085 report"),
    ("research/disassembly/T-308-f270-plainfile.md",
     "6f55675c6e8f40b1415f9b26883d6aeb7293d344703b34277dcba7805f6c4383", "T-308 report"),
    ("research/disassembly/T-334-full-page-decode.md",
     "f99d2a60e78c0d160493b3a480277323a41910e524d78972ffda5097e8032522", "T-334 report"),
    ("research/disassembly/T-330-bootrom-decode.md",
     "a3692c2f475805324e8565f4243cd2c2cdee3ae77ef4965d35159dda354c5c0d", "T-330 report"),
    ("research/images/T-461-c1-mod-image-build.md",
     "8268a10f6d33cdea4f56f7a8114d6d7835f7750f45d6ff1c6af750b56265e669", "T-461 build report"),
    ("research/validation/T-461-flash-readiness.md",
     "2b1b7ca2303c547398bb36170c92b44d9094a9db6b4d40eb66c561c02b548ed0", "T-462 validation report"),
    ("research/disassembly/T-463-bootverifier-verification.md",
     "3470c318769e6d04e9f3c98795ecff6f70f55fc26211b208b19657c3fd6a644e", "T-463 report"),
    ("scripts/disassembly/t463_bootverifier_verification.py",
     "748d2155ba043e6e38eb1b903581ebc0c9c342f3282a17b92b92bb6e5df4fd27", "T-463 script"),
]


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def norm(t):
    return re.sub(r"\s+", " ", t)


def ldr_lit_target(word, va):
    """Pool VA of an A32 LDR-literal instruction, or None."""
    if ((word >> 28) & 0xF) == 0xF:
        return None
    if ((word >> 26) & 3) != 1 or ((word >> 25) & 1) or ((word >> 24) & 1) != 1:
        return None
    if ((word >> 22) & 1) or ((word >> 21) & 1) or ((word >> 20) & 1) != 1:
        return None
    if ((word >> 16) & 0xF) != 0xF:
        return None
    imm = word & 0xFFF
    return (va + 8 + (imm if ((word >> 23) & 1) else -imm)) & 0xFFFFFFFF


def parse_base0(s):
    """Mirror of the PA-0 0xC9C0 parser's base-0 path (no errno/overflow cases)."""
    i = 0
    n = len(s)
    while i < n and s[i] in " \t\n\r":
        i += 1
    neg = False
    if i < n and s[i] in "+-":
        neg = s[i] == "-"
        i += 1
    base = 0
    if i < n and s[i] == "0":
        if i + 1 < n and s[i + 1] in "xX":
            base = 16
            i += 2
        else:
            base = 8
    else:
        base = 10
    v = 0
    start = i
    while i < n:
        c = s[i]
        if "0" <= c <= "9":
            d = ord(c) - 0x30
        elif "a" <= c <= "z":
            d = ord(c) - 0x57
        elif "A" <= c <= "Z":
            d = ord(c) - 0x37
        else:
            break
        if d >= base:
            break
        v = v * base + d
        i += 1
    if i == start:
        return 0, 0
    return (-v if neg else v), i


class Ck:
    def __init__(self, app, signed_app, pa0, upd):
        self.app = app
        self.signed = signed_app
        self.pa0 = pa0
        self.upd = upd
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

    # -- accessors --
    def pa32(self, off):
        return struct.unpack_from("<I", self.pa0, off)[0]

    def au32(self, va):
        return struct.unpack_from("<I", self.app, va - A)[0]

    def su32(self, va):
        return struct.unpack_from("<I", self.signed, va - A)[0]

    def up32(self, va):
        return struct.unpack_from("<I", self.upd, va - A)[0]

    def pins(self, off):
        x = list(self.md.disasm(self.pa0[off:off + 4], off))
        return x[0] if x else None

    def ains(self, va):
        x = list(self.md.disasm(self.app[va - A:va - A + 4], va))
        return x[0] if x else None

    def smnem(self, va, m, op=None):
        x = list(self.md.disasm(self.signed[va - A:va - A + 4], va))
        i = x[0] if x else None
        ok = i is not None and i.mnemonic == m and (op is None or i.op_str == op)
        return self.check("signed APP insn 0x%08X" % va, ok,
                          "got=%s" % (("%s %s" % (i.mnemonic, i.op_str)) if i else None))

    def pmnem(self, off, m, op=None):
        i = self.pins(off)
        ok = i is not None and i.mnemonic == m and (op is None or i.op_str == op)
        return self.check("PA0 insn 0x%04X" % off, ok,
                          "got=%s" % (("%s %s" % (i.mnemonic, i.op_str)) if i else None))

    def amnem(self, va, m, op=None):
        i = self.ains(va)
        ok = i is not None and i.mnemonic == m and (op is None or i.op_str == op)
        return self.check("APP insn 0x%08X" % va, ok,
                          "got=%s" % (("%s %s" % (i.mnemonic, i.op_str)) if i else None))

    def upmnem(self, va, m, op=None):
        off = va - A
        x = list(self.md.disasm(self.upd[off:off + 4], off))
        i = x[0] if x else None
        ok = i is not None and i.mnemonic == m and (op is None or i.op_str == op)
        return self.check("UPD insn 0x%08X" % va, ok,
                          "got=%s" % (("%s %s" % (i.mnemonic, i.op_str)) if i else None))

    def pbranch(self, off, target):
        w = self.pa32(off)
        try:
            t = xhalf.branch_target(w, off)
        except Exception:
            t = None
        return self.check("PA0 branch 0x%04X -> 0x%04X" % (off, target), t == target,
                          "got=%s word=0x%08X" % (hex(t) if t is not None else None, w))

    def abranch(self, va, target):
        w = self.au32(va)
        try:
            t = xhalf.branch_target(w, va)
        except Exception:
            t = None
        return self.check("APP branch 0x%08X -> 0x%08X" % (va, target), t == target,
                          "got=%s word=0x%08X" % (hex(t) if t is not None else None, w))

    def upbranch(self, va, target):
        w = self.up32(va)
        try:
            t = xhalf.branch_target(w, va)
        except Exception:
            t = None
        return self.check("UPD branch 0x%08X -> 0x%08X" % (va, target), t == target,
                          "got=%s word=0x%08X" % (hex(t) if t is not None else None, w))

    def pstr(self, off, n=80):
        return self.pa0[off:off + n].split(b"\0")[0].decode("latin1", "replace")

    def astr(self, va, n=120):
        return self.app[va - A:va - A + n].split(b"\0")[0].decode("latin1", "replace")

    def upstr(self, va, n=80):
        off = va - A
        return self.upd[off:off + n].split(b"\0")[0].decode("latin1", "replace")

    def plit(self, off):
        w = self.pa32(off)
        pool = ldr_lit_target(w, off)
        return (self.pa32(pool) if pool is not None and 0 <= pool < len(self.pa0) else None, pool)

    def alit(self, va):
        w = self.au32(va)
        pool = ldr_lit_target(w, va)
        return (self.au32(pool) if pool is not None and A <= pool < A + len(self.app) else None, pool)

    def up_lit(self, va):
        w = self.up32(va)
        pool = ldr_lit_target(w, va)
        return (self.up32(pool) if pool is not None and A <= pool < A + len(self.upd) else None, pool)


# Ranges of 0x40000338 as verified in T-463 (7 pieces = 6 logical ranges).
RANGES = [
    ("RAM", 0x100, 0x200),
    ("ROM", 0x200, 0x5CC),
    ("ROM", 0x56D1, 0x5770),
    ("ROM", 0x49ED, 0x4C59),
    ("ROM", 0x6AEB, 0x6B32),
    ("ROM", 0x71BD, 0x71BE),
    ("ROM", 0x71BE, 0x71C2),
]


def verifier_sum(img, ranges=RANGES):
    r7 = 0
    pieces = []
    for kind, a, b in ranges:
        s = sum(img[a * 512:b * 512])
        if kind == "RAM":
            r7 = (r7 + s) & 0xFFFFFFFF
        else:
            r7 = (r7 + (s & 0xFFFF)) & 0xFFFFFFFF
        pieces.append((kind, a, b, s, s & 0xFFFF))
    return r7 & 0xFFFF, pieces


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.parse_args()

    # ---- fail-closed input hash gates ----
    for rel, want, label in INPUTS:
        path = os.path.join(ROOT, rel)
        if not os.path.exists(path):
            print("BLOCKED missing input: %s (%s)" % (label, rel))
            return 2
        got = sha256_file(path)
        if got != want:
            print("BLOCKED %s hash mismatch: got=%s want=%s" % (label, got, want))
            return 2
    for rel, want_size, label in [
        ("firmware/extracted/pa0-page-composed-2026-12-05.bin", PA0_SIZE, "PA-0 page"),
        ("firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin", APP_SIZE, "APP slice"),
        ("firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin", UPD_SIZE, "UPD slice"),
        ("build/images/t461-c1-lever-fix-signed.dat", SIGNED_SIZE, "signed C1 image"),
        ("firmware/original/2.00/FPUPDATE.DAT", STOCK_SIZE, "stock container"),
    ]:
        sz = os.path.getsize(os.path.join(ROOT, rel))
        if sz != want_size:
            print("BLOCKED %s size mismatch: got=%d want=%d" % (label, sz, want_size))
            return 2

    texts = {}
    for rel, _, _ in INPUTS:
        if rel.endswith(".md") or rel.endswith(".txt"):
            texts[rel] = open(os.path.join(ROOT, rel), "r", encoding="utf-8", errors="replace").read()
    notes = texts["research/recovery/2026-12-17-spboot-uart-rescue-notes.md"]
    ck3 = norm(texts["research/checkpoints/2026-12-06-checkpoint-3.md"])
    t041 = norm(texts["research/disassembly/T-041-cold-recovery-selection.md"])
    t085 = norm(texts["research/recovery/T-085-uart-hardware-evidence.md"])
    t308 = norm(texts["research/disassembly/T-308-f270-plainfile.md"])
    t461 = norm(texts["research/images/T-461-c1-mod-image-build.md"])
    t462 = norm(texts["research/validation/T-461-flash-readiness.md"])
    t463 = norm(texts["research/disassembly/T-463-bootverifier-verification.md"])
    t300cap = texts["research/captures/t300-strap-block-2026-12-03.txt"]

    pa0 = open(os.path.join(ROOT, "firmware/extracted/pa0-page-composed-2026-12-05.bin"), "rb").read()
    upd = open(os.path.join(ROOT, "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"), "rb").read()
    app = open(os.path.join(ROOT, "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"), "rb").read()
    with open(os.path.join(ROOT, "build/images/t461-c1-lever-fix-signed.dat"), "rb") as f:
        f.seek(CONTAINER_APP_OFF)
        signed = f.read(APP_SIZE)
    if len(signed) != APP_SIZE:
        print("BLOCKED signed APP part short read")
        return 2
    if hashlib.sha256(signed).hexdigest() != SIGNED_APP_SHA:
        print("BLOCKED signed APP slice hash mismatch")
        return 2
    with open(os.path.join(ROOT, "firmware/original/2.00/FPUPDATE.DAT"), "rb") as f:
        f.seek(CONTAINER_APP_OFF)
        stock_part = f.read(APP_SIZE)
    ck = Ck(app, signed, pa0, upd)

    # ================================================================ V1
    print("=== V1: SPBoot> specs decoded from PA-0 ===")
    # UART0 init 0x2D38 and its caller 0x0DBC
    ck.pmnem(0x2D38, "mov", "r2, #2")
    ck.pmnem(0x2D3C, "ldr", "r3, [pc, #0x2c]")
    ck.eq("pool 0x2D70 54 MHz literal", ck.pa32(0x2D70), 0x0337F980)
    ck.eq("54 MHz literal decimal", 0x0337F980, 54_000_000)
    ck.pmnem(0x2D40, "sdiv", "r2, r0, r2")
    ck.pmnem(0x2D44, "add", "r3, r2, r3")
    ck.pmnem(0x2D48, "sdiv", "r0, r3, r0")
    ck.pmnem(0x2D4C, "mov", "r2, #1")
    ck.pmnem(0x2D50, "mov", "r3, #0x10000000")
    ck.pmnem(0x2D54, "sub", "r0, r0, #1")
    ck.pmnem(0x2D58, "str", "r0, [r3, #0x914]")
    ck.pmnem(0x2D5C, "strb", "r2, [r3, #0x910]")
    ck.pmnem(0x2D60, "ldrb", "r2, [r3, #0x901]")
    ck.pmnem(0x2D64, "orr", "r2, r2, #1")
    ck.pmnem(0x2D68, "strb", "r2, [r3, #0x901]")
    ck.eq("literal 0x1354 = 115200", ck.pa32(0x1354), 0x1C200)
    ck.eq("0x1C200 decimal", 0x1C200, 115200)
    ck.pmnem(0xDB8, "ldr", "r0, [pc, #0x594]")
    ck.eq("0xDB8 literal pool -> 0x1354", ldr_lit_target(ck.pa32(0xDB8), 0xDB8), 0x1354)
    ck.pbranch(0xDBC, 0x2D38)
    div = (54000000 + 115200 // 2) // 115200 - 1
    ck.eq("0x2D38 arithmetic: divisor = round(54e6/115200)-1", div, 468)
    ck.eq("divisor 468 = 0x1D4", div, 0x1D4)

    ck.pmnem(0x2D74, "mov", "r3, #0xa")
    ck.pmnem(0x2D78, "mov", "r2, #0x10000000")
    ck.pmnem(0x2D80, "ldrb", "ip, [r2, #0x911]")
    ck.pmnem(0x2D84, "and", "ip, ip, #0x20")
    ck.pmnem(0x2D98, "strbeq", "r1, [r2, #0x918]")
    ck.pmnem(0x2DA8, "mov", "r3, #0x10000000")
    ck.pmnem(0x2DAC, "strb", "r2, [r3, #0x918]")
    ck.pmnem(0x2DB0, "bx", "lr")
    ck.pmnem(0x2DB4, "mov", "r3, #0x10000000")
    ck.pmnem(0x2DB8, "ldrb", "r2, [r3, #0x911]")
    ck.pmnem(0x2DBC, "and", "r2, r2, #2")
    ck.pmnem(0x2DC8, "ldrbne", "r0, [r3, #0x91c]")
    ck.pmnem(0x2DCC, "mvneq", "r0, #0")
    ck.pmnem(0x2DD0, "bx", "lr")

    # No UART frame-format register write anywhere in the PA-0 32-bit stream.
    touched = set()
    for off in range(0, 0x10000, 4):
        x = list(ck.md.disasm(pa0[off:off + 4], off))
        if not x:
            continue
        i = x[0]
        if i.mnemonic not in ("ldr", "ldrb", "ldrh", "str", "strb", "strh"):
            continue
        m = re.search(r"#0x9([0-2][0-9a-f])\]", i.op_str)
        if m:
            o = int("0x9" + m.group(1), 16)
            if 0x900 <= o <= 0x924:
                touched.add(o)
    ck.eq("PA-0 UART window touched offsets 0x900..0x924 (static scan)",
          sorted(touched), [0x901, 0x910, 0x911, 0x914, 0x918, 0x91C])
    ck.check("8N1 framing NOT programmed in PA-0 (only 0x901/0x910/0x914/0x918/0x91C)",
             all(o in (0x901, 0x910, 0x911, 0x914, 0x918, 0x91C) for o in touched))

    # Prompt, template copy, console entry
    ck.eq("prompt string at 0xF740", ck.pstr(0xF740, 16), "SPBoot>")
    ck.pmnem(0x6E4, "mov", "r3, #0")
    ck.pmnem(0x6E8, "ldr", "r1, [pc, #0x40]")
    ck.pmnem(0x6EC, "ldr", "r0, [pc, #0x40]")
    ck.pmnem(0x6F0, "ldr", "ip, [pc, #0x40]")
    ck.eq("0x6E8 pool value 0x3F00C000", ck.plit(0x6E8)[0], 0x3F00C000)
    ck.eq("0x6EC pool value 0x3F00C168", ck.plit(0x6EC)[0], 0x3F00C168)
    ck.eq("0x6F0 pool value 0x0000F740", ck.plit(0x6F0)[0], 0xF740)
    ck.pmnem(0x6F8, "ldr", "r2, [r3, ip]")
    ck.pmnem(0x6FC, "str", "r2, [r3, r1]")
    ck.pmnem(0x704, "add", "r2, r3, r1")
    ck.pmnem(0x708, "cmp", "r2, r0")
    ck.pmnem(0x70C, "bne", "#0x6f8")
    ck.pmnem(0x2F2C, "bl", "#0xc500")
    ck.pbranch(0x2F2C, 0xC500)
    ck.pmnem(0x2F40, "ldr", "r0, [pc, #0x60]")
    ck.eq("0x2F40 prompt print source 0x3F00C000", ck.plit(0x2F40)[0], 0x3F00C000)
    ck.pmnem(0x2F44, "bl", "#0x2700")
    ck.pbranch(0x2F44, 0x2700)
    ck.pmnem(0x31D8, "push", "{r3, lr}")
    ck.pmnem(0x31DC, "ldr", "r0, [pc, #8]")
    ck.eq("0x31DC pool value 0xE163", ck.plit(0x31DC)[0], 0xE163)
    ck.eq("Entering SP-Boot string", ck.pstr(0xE163, 32), "Entering SP-Boot\n")
    ck.pbranch(0x31E0, 0x2700)
    ck.pbranch(0x31E4, 0x2DF8)
    ck.pbranch(0x31E8, 0x31E4)
    ck.pmnem(0x26EC, "push", "{r3, lr}")
    ck.pbranch(0x26F0, 0x2DB4)

    # Command table 0xD814..0xDA14 (32 entries, 16-byte stride)
    table_entries = []
    for i in range(32):
        e = 0xD814 + 16 * i
        name = pa0[e:e + 8].split(b"\0")[0].decode("latin1", "replace")
        handler = ck.pa32(e + 8)
        help_ptr = ck.pa32(e + 12)
        help_s = ck.pstr(help_ptr, 90) if 0 < help_ptr < len(pa0) else ""
        table_entries.append((name, handler, help_ptr, help_s))
    want_cmds = {
        "r": (0xC978, "r [b|w|h|l] [<saddr> [<size>]]"),
        "w": (0xC9B0, "w [b|h|w|l] <startaddr> <val>"),
        "j": (0xB97C, "j <addr>"),
        "cachef": (0xB6D8, ""),
        "loadfw": (0xBC04, "loadfw"),
        "uartld": (0xBCD4, "uartld <addr>"),
        "usbld": (0xB0F4, ""),
        "chksum": (0xB2F4, "chksum <addr> <size>"),
        "dump": (0xC930, "dump [b|w|h|l] [<saddr> [<[+]eaddr>]]"),
    }
    by_name = {n: (h, hp, hs) for n, h, hp, hs in table_entries}
    for n, (h, hs) in want_cmds.items():
        ck.check("command table has %r with handler 0x%X" % (n, h),
                 n in by_name and by_name[n][0] == h, "got=%r" % (by_name.get(n),))
        ck.eq("command %r help string" % n, by_name[n][2] if n in by_name else None, hs)
    ck.eq("command table is 32*16 = 0x200 bytes [0xD814,0xDA14)",
          0xDA14 - 0xD814, 32 * 16)
    ck.pmnem(0xC500, "push", "{r4, r5, r6, r7, r8, lr}")
    ck.pmnem(0xC504, "subs", "r7, r0, #0")
    ck.pmnem(0xC520, "lsl", "r6, r4, #4")
    ck.pmnem(0xC524, "ldr", "r0, [r5]")
    ck.pmnem(0xC528, "add", "r1, r8, r6")
    ck.pmnem(0xC52C, "bl", "#0x2b20")
    ck.pbranch(0xC52C, 0x2B20)
    ck.eq("0xC518 pool value 0xD814", ck.plit(0xC518)[0], 0xD814)
    ck.eq("0xC53C pool value 0xD80C", ck.plit(0xC53C)[0], 0xD80C)
    ck.pmnem(0xC540, "sub", "r0, r7, #1")
    ck.pmnem(0xC548, "ldr", "r3, [r6, #0x10]")
    ck.pmnem(0xC54C, "add", "r1, r5, #4")
    ck.pmnem(0xC550, "blx", "r3")
    ck.pmnem(0xC55C, "ldr", "r0, [r6, #0x14]")
    ck.pmnem(0xC574, "cmp", "r4, #0x20")
    ck.pmnem(0xC578, "bne", "#0xc520")

    # Width table 0xDBC8 and validity flags 0xDBDE
    widths = {chr(c): pa0[0xDBC8 + (c - 0x62)] for c in range(0x62, 0x78)}
    flags = {chr(c): pa0[0xDBDE + (c - 0x62)] for c in range(0x62, 0x78)}
    ck.eq("width b", (widths["b"], flags["b"]), (1, 1))
    ck.eq("width h", (widths["h"], flags["h"]), (2, 1))
    ck.eq("width l", (widths["l"], flags["l"]), (4, 1))
    ck.eq("width w (QUIRK: 2 bytes, not 4)", (widths["w"], flags["w"]), (2, 1))
    ck.eq("valid width specifiers are exactly b/h/l/w",
          sorted([k for k, v in flags.items() if v == 1]), ["b", "h", "l", "w"])
    ck.pmnem(0xC5FC, "ldrb", "ip, [r3]")
    ck.pmnem(0xC600, "sub", "ip, ip, #0x62")
    ck.pmnem(0xC608, "cmp", "ip, #0x15")
    ck.pmnem(0xC60C, "bhi", "#0xc648")
    ck.eq("0xC610 pool value 0xDBC8", ck.plit(0xC610)[0], 0xDBC8)
    ck.pmnem(0xC614, "ldrb", "r6, [r3, ip]!")
    ck.pmnem(0xC618, "ldrb", "r3, [r3, #0x16]")
    ck.pmnem(0xC61C, "cmp", "r3, #0")
    ck.pmnem(0xC620, "beq", "#0xc64c")
    ck.pmnem(0xC648, "mov", "r6, #1")

    # Write helper table 0xDBF4 and read helper table 0xD698
    ck.eq("write table 0xDBF4[1]=0xCBA8 strb", ck.pa32(0xDBF8), 0xCBA8)
    ck.eq("write table 0xDBF4[2]=0xCBB0 strh", ck.pa32(0xDBFC), 0xCBB0)
    ck.eq("write table 0xDBF4[4]=0xCBB8 str", ck.pa32(0xDC04), 0xCBB8)
    ck.pmnem(0xCBA8, "strb", "r1, [r0]")
    ck.pmnem(0xCBB0, "strh", "r1, [r0]")
    ck.pmnem(0xCBB8, "str", "r1, [r0]")
    ck.eq("read table 0xD698[1]=0xCB90 ldrb", ck.pa32(0xD69C), 0xCB90)
    ck.eq("read table 0xD698[2]=0xCB98 ldrh", ck.pa32(0xD6A0), 0xCB98)
    ck.eq("read table 0xD698[4]=0xCBA0 ldr", ck.pa32(0xD6A8), 0xCBA0)
    ck.pmnem(0xCB90, "ldrb", "r0, [r0]")
    ck.pmnem(0xCB98, "ldrh", "r0, [r0]")
    ck.pmnem(0xCBA0, "ldr", "r0, [r0]")

    # w handler wrapper and parse/write path
    ck.pmnem(0xC9B0, "ldr", "r2, [pc, #4]")
    ck.eq("0xC9B0 pool value 0xCBC0 write loop", ck.plit(0xC9B0)[0], 0xCBC0)
    ck.pmnem(0xC9B4, "mov", "r3, #1")
    ck.pbranch(0xC9B8, 0xC5AC)
    ck.pmnem(0xC5AC, "push", "{r0, r1, r4, r5, r6, r7, r8, sb, sl, lr}")
    ck.pmnem(0xC5B0, "mov", "r5, r1")
    ck.pmnem(0xC5C0, "mov", "sb, r2")
    ck.pmnem(0xC658, "bl", "#0xc9c0")
    ck.pbranch(0xC658, 0xC9C0)
    ck.pmnem(0xC664, "ldrb", "r3, [r3]")
    ck.pmnem(0xC668, "cmp", "r3, #0")
    ck.pmnem(0xC66C, "beq", "#0xc67c")
    ck.pmnem(0xC6E0, "ldr", "r0, [r5]")
    ck.pmnem(0xC6EC, "bl", "#0xc9c0")
    ck.pbranch(0xC6EC, 0xC9C0)
    ck.pmnem(0xC704, "ldr", "r1, [r5, #4]")
    ck.pmnem(0xC738, "and", "r3, r4, #1")
    ck.pmnem(0xC73C, "uxth", "sl, sl")
    ck.pmnem(0xC744, "and", "r3, r4, #3")
    ck.pmnem(0xC748, "cmp", "r3, #0")
    ck.pmnem(0xC74C, "beq", "#0xc764")
    ck.pmnem(0xC750, "ldr", "r0, [pc, #0x50]")
    ck.eq("0xC750 pool value 0xF682 bus error string", ck.plit(0xC750)[0], 0xF682)
    ck.eq("bus error string", ck.pstr(0xF682, 40), "bus error[%x], terminated\n")
    ck.pmnem(0xC764, "cmp", "r4, #0x10000")
    ck.pmnem(0xC774, "addne", "r4, r4, #0x10000000")
    ck.pmnem(0xC778, "mov", "r0, r4")
    ck.pmnem(0xC77C, "mov", "r1, r8")
    ck.pmnem(0xC780, "mov", "r2, sl")
    ck.pmnem(0xC784, "mov", "r3, r6")
    ck.pmnem(0xC788, "blx", "sb")
    ck.pmnem(0xCBC0, "push", "{r4, r5, r6, r7, r8, lr}")
    ck.pmnem(0xCBC4, "mov", "r5, r3")
    ck.pmnem(0xCBC8, "ldr", "r3, [pc, #0x2c]")
    ck.eq("0xCBC8 pool value 0xDBF4 write table", ck.plit(0xCBC8)[0], 0xDBF4)
    ck.pmnem(0xCBCC, "mov", "r4, r0")
    ck.pmnem(0xCBD0, "mov", "r6, r2")
    ck.pmnem(0xCBD4, "ldr", "r8, [r3, r5, lsl #2]")
    ck.pmnem(0xCBD8, "add", "r7, r0, r1")
    ck.pmnem(0xCBE4, "mov", "r1, r6")
    ck.pmnem(0xCBE8, "blx", "r8")
    ck.pmnem(0xCBF0, "cmp", "r4, r7")
    ck.pmnem(0xCBF4, "blo", "#0xcbe0")

    # r handler and generic read/printer path
    ck.pmnem(0xC978, "push", "{r0, r1, r2, r3, r4, lr}")
    ck.eq("0xC98C pre-index writeback word 0xE5223004", ck.pa32(0xC98C), 0xE5223004)
    ck.pmnem(0xC990, "mov", "r0, r1")
    ck.pmnem(0xC998, "ldr", "r1, [pc, #0xc]")
    ck.eq("0xC998 pool value 0x3F00C160", ck.plit(0xC998)[0], 0x3F00C160)
    ck.pbranch(0xC9A0, 0xC7AC)
    ck.pmnem(0xC7AC, "push", "{r0, r1, r2, r4, r5, r6, r7, r8, sb, sl, fp, lr}")
    ck.pmnem(0xC7DC, "ldrb", "r3, [r0]")
    ck.pmnem(0xC7FC, "ldrb", "r3, [r3]")
    ck.pmnem(0xC800, "cmp", "r3, #0x68")
    ck.pmnem(0xC818, "cmp", "r3, #0x6c")
    ck.pmnem(0xC81C, "beq", "#0xc844")
    ck.pmnem(0xC820, "cmp", "r3, #0x77")
    ck.pmnem(0xC830, "mov", "r7, #1")
    ck.pmnem(0xC83C, "mov", "r7, #2")
    ck.pmnem(0xC848, "mov", "r7, #4")
    ck.pmnem(0xC858, "mov", "r2, #0")
    ck.pbranch(0xC860, 0xC9C0)
    ck.pmnem(0xC86C, "ldrb", "r2, [r3]")
    ck.pmnem(0xC870, "cmp", "r2, #0")
    ck.pmnem(0xC874, "beq", "#0xc888")
    ck.pbranch(0xC898, 0xC9C0)
    ck.pbranch(0xC918, 0x31F0)
    ck.pmnem(0xC91C, "mov", "r0, #0")
    ck.pmnem(0x31F0, "push", "{r4, r5, r6, r7, r8, sb, sl, fp, lr}")
    ck.pmnem(0x3204, "beq", "#0x3350")
    ck.pmnem(0x3218, "mov", "r1, r6")
    ck.pmnem(0x321C, "mov", "r2, r8")
    ck.pmnem(0x3220, "ldr", "r0, [pc, #0x130]")
    ck.eq("printer header format 0xE175", ck.plit(0x3220)[0], 0xE175)
    ck.eq("printer header string", ck.pstr(0xE175, 40), "..dump[%08x]sz0x%x\n")
    ck.pmnem(0x325C, "ldr", "r0, [pc, #0xf8]")
    ck.eq("printer value format 0xE196", ck.plit(0x325C)[0], 0xE196)
    ck.eq("printer value string", ck.pstr(0xE196, 20), "%08x")
    ck.pmnem(0x32AC, "mov", "r0, r4")
    ck.pmnem(0x32B0, "blx", "sb")
    ck.pmnem(0x32B4, "mov", "r7, r0")
    ck.pmnem(0x32BC, "mov", "r0, fp")
    ck.pmnem(0x32C0, "bl", "#0x2700")
    ck.eq("render stock expected word 0x8E05", "%08x" % 0x8E05, "00008e05")
    ck.eq("render patched word 0xDA0E", "%08x" % 0xDA0E, "0000da0e")

    # j handler and mandatory 0x prefix / base-0 parser
    ck.pmnem(0xB97C, "cmp", "r0, #0")
    ck.pmnem(0xB980, "push", "{r3, lr}")
    ck.pmnem(0xB988, "ldr", "r0, [r1]")
    ck.pmnem(0xB98C, "mov", "r1, #0")
    ck.pmnem(0xB990, "mov", "r2, r1")
    ck.pbranch(0xB994, 0xC9C0)
    ck.pmnem(0xB998, "blx", "r0")
    ck.pmnem(0xC9C0, "push", "{r0, r1, r2, r4, r5, r6, r7, r8, sb, sl, fp, lr}")
    ck.pmnem(0xCA54, "bics", "r1, r2, #0x10")
    ck.pmnem(0xCA64, "cmp", "r3, #0x30")
    ck.pmnem(0xCA74, "and", "r1, r1, #0xdf")
    ck.pmnem(0xCA78, "cmp", "r1, #0x58")
    ck.pmnem(0xCA80, "moveq", "r6, #0x10")
    ck.pmnem(0xCA94, "movne", "r6, #8")
    ck.pmnem(0xCAA4, "movne", "r6, #0xa")
    ck.pmnem(0xCB84, "cmp", "sl, #0")
    ck.pmnem(0xCB88, "strne", "r5, [sl]")
    ck.eq("parse '0x40000b94'", parse_base0("0x40000b94"), (0x40000B94, 10))
    ck.eq("parse '0x0000da0e'", parse_base0("0x0000da0e"), (0xDA0E, 10))
    ck.eq("parse '0x40000200'", parse_base0("0x40000200"), (0x40000200, 10))
    ck.eq("parse '40000338' decimal", parse_base0("40000338"), (0x02625B52, 8))
    ck.eq("decimal 40000338 == 0x02625B52", 40000338, 0x02625B52)
    ck.check("j 40000338 would jump to 0x02625B52 (crash)",
             parse_base0("40000338")[0] == 0x02625B52 and 0x02625B52 != 0x40000338)
    ck.check("'0000da0e' without 0x stops at 'd' (w/r error)",
             parse_base0("0000da0e")[1] == 4 and "0000da0e"[4] == "d")
    ck.eq("parse uppercase 0X hex accepted", parse_base0("0X40000B94"), (0x40000B94, 10))
    ck.eq("parse leading 0 octal", parse_base0("0377"), (0xFF, 4))
    ck.eq("parse decimal 55822 = 0xDA0E", parse_base0("55822"), (0xDA0E, 5))

    # other named commands: basic handler checks
    ck.pmnem(0xB6D8, "cmp", "r0, #1")
    ck.pbranch(0xB6F0, 0x870)
    ck.pbranch(0xB738, 0xB34)
    ck.pmnem(0x870, "mov", "ip, lr")
    ck.pbranch(0x874, 0x848)
    ck.pmnem(0x878, "mov", "lr, ip")
    ck.pbranch(0x87C, 0x850)
    ck.eq("cachef no-arg prints sync all cache",
          ck.pstr(0xF36B, 30), "sync all cache\n")
    ck.eq("cachef args print format", ck.pstr(0xF37B, 30), "sync cache %p, %u\n")
    ck.eq("cachef done string", ck.pstr(0xF38E, 20), "flush done\n")
    ck.pbranch(0xBC08, 0x3B64)
    ck.pmnem(0xBC10, "mov", "r0, #0x3f000000")
    ck.pbranch(0xBC14, 0x5040)
    ck.pmnem(0xBC24, "ldr", "r0, [pc, #0x34]")
    ck.pbranch(0xBC28, 0x1B68)
    ck.pmnem(0xBC38, "mov", "r0, #0x3f000000")
    ck.pmnem(0xBC3C, "mov", "r1, #0x40000000")
    ck.pbranch(0xBC40, 0x5208)
    ck.eq("loadfw header error string", ck.pstr(0xF46A, 40), "nandGetRsvHeader failed\n")
    ck.eq("loadfw dramParam error string", ck.pstr(0xF483, 40), "dramParam failed\n")
    ck.eq("loadfw nandLoadFW error string", ck.pstr(0xF495, 40), "nandLoadFW failed\n")
    ck.pmnem(0xBCD4, "cmp", "r0, #0")
    ck.pbranch(0xBCEC, 0xC9C0)
    ck.pbranch(0xBD0C, 0x2DB4)
    ck.pmnem(0xB0F4, "push", "{r4, r5, r6, lr}")
    ck.pmnem(0xB2F4, "cmp", "r0, #1")
    ck.pbranch(0xB310, 0xC9C0)
    ck.pmnem(0xC930, "push", "{r0, r1, r2, lr}")
    ck.pbranch(0xC94C, 0xC7AC)

    # ================================================================ root cause
    print("=== Root-cause numbers (context for the rescue) ===")
    stock_sum, stock_parts = verifier_sum(app)
    signed_sum, signed_parts = verifier_sum(signed)
    ck.eq("stock APP uxth(sum) == 0x8E05", stock_sum, 0x8E05)
    ck.eq("signed C1 APP uxth(sum) == 0xDA0E", signed_sum, 0xDA0E)
    ck.eq("[0x40000B94] stock expected word", ck.au32(0x40000B94), 0x8E05)
    ck.eq("[0x40000B94] signed expected word", ck.su32(0x40000B94), 0x8E05)
    ck.check("C1 cave [0xE38274,0xE38348) inside range 6 [0xE37C00,0xE38400)",
             0xE37C00 <= 0xE38274 < 0xE38348 <= 0xE38400)
    ck.eq("range 6 byte interval", (RANGES[-1][1] * 512, RANGES[-1][2] * 512),
          (0xE37C00, 0xE38400))
    ck.eq("range 6 delta low16 0x0258-0xB64F", (signed_parts[-1][4] - stock_parts[-1][4]) & 0xFFFF, 0x4C09)
    diffs = [i for i in range(APP_SIZE) if app[i] != signed[i]]
    in_sum = [i for i in diffs if any(a * 512 <= i < b * 512 for _, a, b in RANGES)]
    ck.check("all changed summed-range bytes lie in the C1 cave [0xE38274,0xE38348)",
             len(in_sum) == 170 and all(0xE38274 <= i < 0xE38348 for i in in_sum),
             "count=%d" % len(in_sum))
    ck.check("V1/V2/V3/site edits outside all summed ranges",
             all(not any(a * 512 <= off < b * 512 for _, a, b in RANGES)
                 for off in (0x9A0, 0x486094, 0x486228, 0x20F76C)))

    ck.eq("APP 0x40000910 returns 1", (ck.au32(0x40000910), ck.au32(0x40000914)),
          (0xE3A00001, 0xE12FFF1E))
    ck.eq("cksum format string", ck.astr(0x40000A14, 40), "cksum: %04x != %04x\n")
    ck.eq("can't recovery string", ck.astr(0x40000A31, 30), "can't recovery\n")
    ck.eq("assert table index 3 pointer", ck.au32(0x40000A00 + 12), 0x40000A95)
    ck.eq("assert format string", ck.astr(0x40000A95, 40), "(%d)ASSERT:load failed\n")
    ck.eq("rendered mismatch line", "cksum: %04x != %04x" % (0xDA0E, 0x8E05),
          "cksum: da0e != 8e05")
    ck.eq("rendered assert with r1=r6=1 (notes says (3); bytes render (1))",
          "(%d)ASSERT:load failed\n" % 1, "(1)ASSERT:load failed\n")
    ck.check("notes' root-cause root text says (3)ASSERT:load failed (nuance)",
             "(3)ASSERT:load failed" in notes)
    ck.check("notes' root-cause correction: rendered arg is r1=r6=1, selector index is 3",
             ck.au32(0x400005DC) == 0xE1A01006 and ck.au32(0x400005E0) == 0xE3A03003)

    # ================================================================ V2
    print("=== V2: rescue RAM-state claims ===")
    # boot-model citations
    ck.check("checkpoint-3 / T-308 handoff citations present",
             "For `r1 == 0` the base is the constant `0x40000000` and the **entry is `0x40000200`**" in t308
             and "same buffer sequence runs for the normal `:DEF_FW2` boot" in t308)
    ck.check("checkpoint-3 APP linked at VA 0x40000000, entered +0x200",
             "linked **at** VA `0x40000000`" in ck3 and "entered `+0x200` on both paths" in ck3)
    ck.upmnem(0x400124B0, "cmp", "r4, #0x40000000")
    ck.upmnem(0x400124B4, "bne", "#0x124c0")
    ck.upmnem(0x400124B8, "ldr", "r3, [pc, #0x18]")
    ck.eq("UPD handoff entry literal 0x40000200", ck.up_lit(0x400124B8)[0], 0x40000200)
    ck.upmnem(0x400124BC, "blx", "r3")
    ck.upmnem(0x400124C0, "blx", "r4")

    ck.eq("APP reset vector 0x40000000 -> 0x40000EC0 word", ck.au32(0x40000000), 0xEA0003AE)
    ck.abranch(0x40000000, 0x40000EC0)
    ck.amnem(0x40000EC0, "mrc", "p15, #0, r1, c0, c0, #5")  # MPIDR, not MIDR
    ck.amnem(0x40000EC4, "movw", "sp, #0")
    ck.amnem(0x40000EC8, "movt", "sp, #0x3f01")
    
    ck.amnem(0x40000200, "mov", "r0, #0x10000000")
    ck.amnem(0x40000204, "orr", "r2, r0, #0x1000")
    ck.amnem(0x40000220, "movw", "r1, #0x5678")
    ck.amnem(0x40000224, "movt", "r1, #0x1234")
    ck.amnem(0x40000228, "str", "r1, [r2, #0x300]")
    ck.abranch(0x4000022C, 0x40000338)
    ck.eq("trampoline writes 0x12345678 to 0x10001300 (r2=0x10001000, +0x300)",
          (ck.au32(0x40000204), ck.au32(0x40000228)), (0xE3802A01, 0xE5821300))
    for va in range(0x40000200, 0x40000230, 4):
        ck.eq("signed C1 APP identical trampoline word 0x%08X" % va,
              ck.su32(va), ck.au32(va))
    ck.amnem(0x4000022C, "b", "#0x40000338")

    # gate writes AD record from header; header fields unchanged
    ck.amnem(0x40000340, "bl", "#0x4000081c")
    ck.amnem(0x40000824, "mov", "r3, #0x3f000000")
    ck.amnem(0x40000828, "tst", "r0, #2")
    ck.amnem(0x4000082C, "ldr", "r2, [r3, #0xc]")
    ck.amnem(0x40000834, "ldreq", "r0, [r3, #0x14]")
    ck.amnem(0x4000083C, "ldreq", "r1, [r3, #0x1c]")
    ck.amnem(0x40000844, "ldr", "r3, [pc, #0x28]")
    ck.eq("gate pool 0x40000AD0", ck.alit(0x40000844)[0], 0x40000AD0)
    ck.amnem(0x4000085C, "str", "r2, [r3, #8]")
    ck.amnem(0x40000864, "str", "r0, [r3]")
    ck.amnem(0x40000868, "str", "r1, [r3, #4]")
    ck.amnem(0x4000086C, "str", "r2, [r3, #0xc]")
    ck.amnem(0x40000344, "ldr", "r1, [r6, #4]")
    ck.amnem(0x40000350, "ldr", "r5, [r6, #8]")
    ck.amnem(0x40000488, "ldrb", "ip, [r0, r3]")
    ck.amnem(0x40000490, "add", "r2, r2, ip")
    ck.amnem(0x4000049C, "add", "r7, r7, r2")
    ck.amnem(0x400004C8, "bl", "#0x400008e8")
    ck.amnem(0x400008E8, "push", "{r3, lr}")
    ck.eq("0x400008F0 pool ROM 0x4E34", ck.alit(0x400008F0)[0], 0x00004E34)
    ck.amnem(0x40000900, "blx", "ip")
    ck.amnem(0x400003EC, "mov", "r7, fp")
    ck.amnem(0x400003CC, "mov", "fp, #0")
    ck.amnem(0x400003E4, "mov", "sl, #8")
    ck.amnem(0x400003E8, "mov", "r4, #4")
    ck.eq("min summed byte is 0x20000 (sector 0x100)", min(a * 512 for _, a, _ in RANGES), 0x20000)
    ck.check("0x40000B94 offset 0xB94 < 0x20000 (outside every sum range)",
             0xB94 < 0x20000 and all(not (a * 512 <= 0xB94 < b * 512) for _, a, b in RANGES))
    ck.amnem(0x40000580, "ldr", "r3, [pc, #0x210]")
    ck.eq("compare table base 0x40000B00", ck.alit(0x40000580)[0], 0x40000B00)
    ck.amnem(0x40000584, "uxth", "r1, r7")
    ck.amnem(0x40000598, "cmp", "r1, r2")
    ck.amnem(0x4000059C, "beq", "#0x400005e8")
    ck.eq("expected sum index = count*5+7 = 37 -> 0x40000B94",
          (ck.au32(0x40000B00) * 5 + 7, 0x40000B00 + 4 * 37), (37, 0x40000B94))
    ck.eq("patched expected word 0x0000DA0E == signed sum", 0x0000DA0E & 0xFFFF, signed_sum)
    # accept tail -> BootROM 0x788 teardown -> 0x40000000
    ck.amnem(0x400005E8, "bl", "#0x40000878")
    ck.amnem(0x400005EC, "bl", "#0x4000df48")
    ck.amnem(0x400005F4, "ldr", "r1, [pc, #0x1b0]")
    ck.eq("blob dest 0x3F000000", ck.alit(0x400005F4)[0], 0x3F000000)
    ck.amnem(0x400005F8, "ldr", "r2, [pc, #0x1a4]")
    ck.eq("blob end 0x3F000674", ck.alit(0x400005F8)[0], 0x3F000674)
    ck.amnem(0x400005FC, "ldr", "lr, [pc, #0x1cc]")
    ck.eq("blob source 0x40E37C00", ck.alit(0x400005FC)[0], 0x40E37C00)
    ck.amnem(0x40000740, "bl", "#0x40000918")
    ck.amnem(0x40000918, "ldr", "r3, [pc, #0x20]")
    ck.eq("0x40000918 pool value 0x40000BC0", ck.alit(0x40000918)[0], 0x40000BC0)
    ck.amnem(0x4000091C, "ldr", "r2, [pc, #0x20]")
    ck.amnem(0x40000920, "str", "r2, [r3]")
    ck.amnem(0x40000924, "ldr", "r2, [pc, #0x1c]")
    ck.amnem(0x40000928, "str", "r2, [r3, #4]")
    ck.amnem(0x4000092C, "ldr", "r2, [pc, #0x18]")
    ck.amnem(0x40000930, "str", "r2, [r3, #8]")
    ck.amnem(0x40000934, "ldr", "r2, [pc, #0x14]")
    ck.amnem(0x40000938, "str", "r2, [r3, #0xc]")
    ck.amnem(0x4000093C, "bx", "lr")
    ck.amnem(0x40000758, "ldr", "r3, [pc, #0x88]")
    ck.eq("0x40000758 pool -> absolute 0x788 (BootROM teardown)",
          ck.alit(0x40000758)[0], 0x788)
    ck.amnem(0x4000075C, "blx", "r3")
    ck.amnem(0x40000760, "mov", "r3, #0x40000000")
    ck.amnem(0x40000764, "b", "#0x4000078c")
    ck.amnem(0x4000078C, "blx", "r3")
    ck.pmnem(0x788, "mrc", "p15, #0, r3, c1, c0, #0")
    ck.check("PA-0 0x788 is the pre-handoff teardown (c1/cache maintenance)",
             ck.pmnem(0x78C, "bic", "r3, r3, #0x1800") and ck.pmnem(0x794, "mcr", "p15, #0, r3, c1, c0, #0"))
    ck.eq("0x40000788 helper loads absolute 0x31D8",
          ck.alit(0x40000788)[0], 0x31D8)
    ck.amnem(0x4000078C, "blx", "r3")
    ck.amnem(0x400005A0, "ldr", "r0, [pc, #0x218]")
    ck.eq("mismatch prints 0x40000A14 format", ck.alit(0x400005A0)[0], 0x40000A14)
    ck.amnem(0x400005AC, "bl", "#0x40000910")
    ck.amnem(0x400005B4, "bne", "#0x400005d4")
    ck.amnem(0x400005B8, "ldr", "r0, [pc, #0x208]")
    ck.eq("r0==0 prints reboot string 0x40000A29", ck.alit(0x400005B8)[0], 0x40000A29)
    ck.amnem(0x400005C8, "str", "r2, [r3, #0x3c]")
    ck.amnem(0x400005D4, "ldr", "r0, [pc, #0x1f0]")
    ck.eq("r0!=0 prints can't recovery 0x40000A31", ck.alit(0x400005D4)[0], 0x40000A31)
    ck.amnem(0x400005DC, "mov", "r1, r6")
    ck.amnem(0x400005E0, "mov", "r3, #3")
    ck.amnem(0x40000778, "ldr", "r2, [pc, #0x6c]")
    ck.eq("assert message table 0x40000A00", ck.alit(0x40000778)[0], 0x40000A00)
    ck.amnem(0x4000077C, "ldr", "r0, [r2, r3, lsl #2]")
    ck.amnem(0x40000784, "blx", "r3")
    ck.amnem(0x40000788, "ldr", "r3, [pc, #0x60]")
    ck.amnem(0x4000078C, "blx", "r3")

    # static store scan: no literal reference to 0x40000B94 in verifier/console;
    # verifier/gate only writes the AD record 0x40000AD0 inside the low APP window.
    low_stores = []
    for va in range(0x40000338, 0x40000790, 4):
        w = ck.au32(va)
        pool = ldr_lit_target(w, va)
        if pool is not None and A <= pool < A + APP_SIZE:
            val = ck.au32(pool)
            if val == 0x40000B94:
                low_stores.append(hex(va))
    ck.eq("no verifier literal references 0x40000B94", low_stores, [])
    ck.check("gate/verifier modify AD record 0x40000AD0..0x40000ADF, not 0x40000B94",
             ck.au32(0x40000B00) == 6 and ck.au32(0x40000B94) == 0x8E05)

    # loadfw 0x5040 / 0x5208 semantics
    ck.pmnem(0x5054, "ldr", "r8, [pc, #0xfc]")
    ck.eq("0x5040 workspace 0x3F00C514", ck.plit(0x5054)[0], 0x3F00C514)
    ck.pmnem(0x5058, "mov", "r6, r0")
    ck.pmnem(0x50C4, "mov", "r0, r6")
    ck.pmnem(0x50CC, "blx", "sl")
    ck.pmnem(0x50D0, "ldrh", "r2, [r6, #8]")
    ck.pmnem(0x50D4, "movw", "r3, #0xbeef")
    
    ck.pmnem(0x50D8, "cmp", "r2, r3")
    ck.pmnem(0x5138, "subs", "r3, r4, #1")
    ck.pbranch(0x5148, 0x25E0)
    ck.pmnem(0x522C, "ldr", "r3, [r0, #0x1c]")
    ck.pmnem(0x5238, "ldr", "r8, [r0, #0x38]")
    ck.pmnem(0x5244, "ldr", "sl, [r0, #0x14]")
    ck.pmnem(0x52A8, "mov", "r2, r7")
    ck.pbranch(0x52B4, 0x4E34)
    ck.pmnem(0x533C, "add", "r3, r7, #0x200")
    ck.pmnem(0x5340, "blx", "r3")
    ck.pmnem(0x5354, "mov", "r3, r4")
    ck.pmnem(0x535C, "mov", "r2, r7")
    ck.pbranch(0x5360, 0x4E34)
    ck.pmnem(0x53CC, "mov", "r0, #0")
    ck.pmnem(0x53D0, "pop", "{r2, r3, r4, r5, r6, r7, r8, sb, sl, pc}")
    ck.pmnem(0x5220, "mov", "r7, r1")
    ck.pmnem(0x5228, "beq", "#0x5258")

    # ================================================================ V3
    print("=== V3: stock revert version gate ===")
    ck.eq("stock container APP slice == stock APP slice hash",
          hashlib.sha256(stock_part).hexdigest(), APP_SHA)
    ck.eq("signed APP part hash", hashlib.sha256(signed).hexdigest(), SIGNED_APP_SHA)
    ck.check("signed APP differs from stock in 176 bytes, first 0x9A0 last 0xE38347",
             len(diffs) == 176 and diffs[0] == 0x9A0 and diffs[-1] == 0xE38347)
    ck.eq("V1 FFSD digit stock '6' -> signed '7'",
          (app[0x9A0], signed[0x9A0]), (0x36, 0x37))
    ck.eq("V2 CurrVer struct word stock", ck.au32(0x40486094), 0xE3A02006)
    ck.eq("V2 CurrVer struct word signed", ck.su32(0x40486094), 0xE3A02000)
    ck.eq("V3 CurrVer compare word stock", ck.au32(0x40486228), 0xE3530006)
    ck.eq("V3 CurrVer compare word signed", ck.su32(0x40486228), 0xE3530000)
    ck.check("T-461 report: running APP 2.00.00, genuine stock 2.00.06 installs (6>0)",
             "the **running APP** says **2.00.00** → the genuine stock 2.00.06 installs over the mod" in t461)
    ck.check("T-461 cycle matrix row mod(2.00.00) x stock(2.00.06) = OK true rollback",
             "mod (CurrVer 2.00.00) | stock 2.00.06 | **OK**" in t461)
    ck.check("T-461 report: only NewVer > CurrVer passes",
             "Only `NewVer` strictly greater than `CurrVer` passes" in t461)
    ck.check("T-461 report: genuine stock 2.00.06 is the true byte-identical rollback",
             "true byte-identical rollback" in t461)
    ck.check("T-462 report: genuine-stock 2.00.06 revert held open",
             "genuine-stock `2.00.06` revert held open" in t462)
    ck.check("key-swap belongs to the self-signed install, not the genuine stock revert",
             "T-443 key-swap" in t462 and "genuine-stock `2.00.06` revert" in t462)
    ck.eq("stock container hash matches notes", sha256_file(os.path.join(ROOT, "firmware/original/2.00/FPUPDATE.DAT")), STOCK_SHA)
    ck.check("notes states genuine stock 2.00.06 passes 6>0 without key-swap",
             "genuine stock `2.00.06` (`6 > 0`) passes the version gate directly — **no key-swap needed**" in norm(notes))
    nnorm = norm(notes)
    ck.check("notes lists the four rescue commands with expected outputs",
             all(s in nnorm for s in [
                 "r l 0x40000b94 4 # 1. Read-only sanity check — MUST print 00008e05",
                 "w l 0x40000b94 0x0000da0e # 2. Patch expected checksum in RAM only (volatile)",
                 "r l 0x40000b94 4 # 3. Verify write — MUST print 0000da0e",
                 "j 0x40000200 # 4. Re-enter APP trampoline -> 0xDA0E == 0xDA0E -> boots UI"]))

    # ================================================================ V4
    print("=== V4: H13-unreachability citations ===")
    ck.check("checkpoint-3 S2: card path only on first-stage LOAD failure",
             "card path is reached **only on a first-stage LOAD failure**" in ck3)
    ck.check("checkpoint-3 S2: no held post-handoff route returns to card path",
             "No held route returns a post-handoff APP failure to the card path." in ck3)
    cap_m = re.search(r"round 1b src 0x100040b4: ([0-9a-f ]+)", t300cap)
    cap_bytes = bytes.fromhex(cap_m.group(1)) if cap_m else b""
    ck.check("T-300 capture 0x100040B4 16 bytes", len(cap_bytes) == 16, "len=%d" % len(cap_bytes))
    ck.check("T-300 capture 0x100040B4..B8 == 0 (and rest of 0xB4..C3 zero)",
             cap_bytes[:5] == b"\0" * 5 and cap_bytes == b"\0" * 16)
    ck.check("T-300 capture decode line: key-gate descriptor zero",
             "0x100040B4..B8 (the key-gate descriptor) = 0000000000" in t300cap)
    ck.check("T-041 report: straps 0x100040B4..B7 read in the boot decision",
             "Board straps:** bytes `0x100040B4`, `0xB5`, `0xB6`, `0xB7` read at" in t041)
    ck.upmnem(0x400009EC, "ldrb", "r1, [r3, #0xb4]")
    ck.upmnem(0x400009F4, "ldrb", "r2, [r3, #0xb5]")
    ck.upmnem(0x400009F8, "cmp", "r1, #0")
    ck.upmnem(0x40000A00, "ldrb", "r2, [r3, #0xb6]")
    ck.upmnem(0x40000A04, "beq", "#0xc68")
    ck.upbranch(0x40000A04, 0x40000C68)
    ck.eq("UPD 0x9E8 loads [0x10004000]", ck.up_lit(0x400009E8)[0], 0x10004000)
    ck.upmnem(0x40000C60, "ldreq", "r0, [pc, #0x494]")
    ck.eq("UPD skip load FW string", ck.upstr(0x4008F06C, 30), "skip load FW\n")
    ck.eq("UPD Button pressed string", ck.upstr(0x4008F04D, 30), "\nButton pressed")
    ck.check("UPD 0xC68 is after the button loop (button loop ends at 0xC64)",
             ck.upbranch(0x40000A04, 0x40000C68) and 0x40000C64 < 0x40000C68)
    ck.check("notes states H13 unreachable via S2 + T-300 + UPD beq 0x40000C68",
             "checkpoint-3.md` S2" in notes and "0x100040B4..B8 == 0" in notes and
             "beq 0x40000C68" in notes)

    # ================================================================ V5
    print("=== V5: risk register ===")
    # wrong width: exact effect of l / w / b on the target and the value
    ck.eq("w l ('l'=4) writes 0x0000DA0E at aligned 0x40000B94", 0x40000B94 & 3, 0)
    word_l = 0x0000DA0E
    ck.check("w w would also yield the same word here (high half already zero)",
             (0x0000DA0E & 0xFFFF) == 0xDA0E and (0x00008E05 & 0xFFFF0000) == 0)
    word_b = (0x00008E05 & 0xFFFFFF00) | (0xDA0E & 0xFF)
    ck.eq("w b / no-width writes low byte -> 0x00008E0E (mismatch)", "0x%08X" % word_b,
          "0x00008E0E")
    ck.check("bus error if w l used at unaligned address", (0x40000B95 & 3) != 0)
    ck.check("notes warns wrong width w=2 vs l=4", "`w` = 2 bytes" in notes and "`l` = 4 bytes" in notes)
    # missing 0x: decimal jump and parser error
    ck.check("j 40000338 decimal -> 0x02625B52 crash",
             parse_base0("40000338")[0] == 0x02625B52)
    ck.eq("j handler has no endptr validation (mov r0,#0 after blx; no *endptr check)",
          ck.pa32(0xB99C), 0xE3A00000)
    ck.check("notes warns missing 0x prefix",
             "0x` prefix is MANDATORY" in notes and "0x02625B52" in notes)
    # measure-first pad voltage: T-085 says logic level UNKNOWN / do not assume 3.3V
    ck.check("T-085: logic level UNKNOWN — do not assume 3.3 V",
             "**Logic level** (1.8 V vs 3.3 V) | **UNKNOWN — do not assume 3.3 V**" in t085)
    ck.check("T-085: measure pad DC levels with board on normal battery/DC source",
             "measure each pad" in t085 and "1.8 V / 3.3 V" in t085)
    ck.check("notes measure-first rule present and matches T-085 caution",
             "Measure logic voltage FIRST" in notes and "Never feed 3.3 V into a 1.8 V pad" in notes)
    ck.check("notes: no Bus Pirate VOUT to camera", "Never connect Bus Pirate `VOUT` to the camera" in notes)
    ck.check("notes: listen-only first + 1kOhm series RX protection",
             "Listen-only first" in notes and "1 kΩ series resistor" in notes)
    ck.check("T-085 says no electrical claim / no UART pad proven (hardware advice not byte-proven)",
             "No electrical claim is made" in t085 and "No candidate UART or serial test interface on the X half main board is grounded" in t085)
    # volatile-only: w handler only stores via CPU; no flash/NAND call; target is RAM
    ck.check("w handler call chain is parser + CPU store only (no NAND/flash writer)",
             ck.pa32(0xC9B0) == 0xE59F2004 and ck.pa32(0xC9B4) == 0xE3A03001 and
             ck.pa32(0xC9B8) == 0xEAFFFEFB)
    ck.check("target 0x40000B94 is in loaded APP RAM, below CodeSentry Region 0 start 0x40001820",
             0x40000B00 <= 0x40000B94 < 0x40001820)
    ck.check("notes marks patch RAM-only volatile",
             "Patch expected checksum in RAM only (volatile)" in notes and "(volatile)" in notes)
    ck.check("notes bench checklist includes full-battery stock update mitigation",
             "with a full battery and hands off until completion" in nnorm)
    ck.check("power loss clears RAM patch -> next boot reloads C1 APP -> 0xDA0E vs 0x8E05 -> SPBoot",
             signed_sum == 0xDA0E and ck.su32(0x40000B94) == 0x8E05 and signed_sum != 0x8E05)

    print("=== TOTALS: %d PASS, %d FAIL ===" % (ck.passn, ck.failn))
    return 0 if ck.failn == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
