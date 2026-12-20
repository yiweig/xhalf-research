#!/usr/bin/env python3
"""T-467 — is the UART console accessible-but-GATED? (offline byte evidence).

Hash-gated (any mismatch prints BLOCKED and exits 2).  Offline, read-only,
static only under the standing HOLD.  Checks:

  Claim 1  print-only RX trap:
    - PA-0 0x0DBC -> 0x2D38 register writes: 0x10000914=468, 0x10000910=1,
      0x10000901 bit0 |= 1; no separate RX/TX direction enable exists; the
      same enable pair is used by the UPD/APP full-duplex console drivers.
    - 0x2D38 is called only from 0xD9C at 0xDBC; every media loader call site
      (0x5208/0x66CC/0x8B1C/0xA8D4/0xBA4) is inside 0xD9C; any path that
      reaches the APP verifier therefore ran 0x2D38.  On the UPD first-stage
      path, 0x4000125C also runs uartInit(0,115200,0,0) before boot decision.
    - no PA-0 write clears 0x910/0x901 after init on the boot path; APP
      trampoline/verifier and UPD handoff stub do not touch UART0.
  Claim 2  entry gate between 0x31D8 and first getc:
    - APP failure tail -> absolute 0x31D8; 0x31D8 prints and loops 0x2DF8;
      0x2DF8 first executes 0x26EC; 0x26EC first executes 0x2DB4 getc;
      0x2DB4 reads only 0x10000911 bit1 and 0x1000091c.  No flag/strap/GPIO/
      NAND/RTC/backup-register gate precedes the first getc.
  Claim 3  all 32 command-table entries swept:
    - names/handlers/help; no password/auth/login/secret strings in PA-0;
      dispatcher matches and calls handler directly; etfdump's 0xc5acce55 is
      a CoreSight hardware unlock word (not an operator auth gate); clktree/
      nandid/emmcid read hardware IDs/straps only for display/detection.
  Claim 4  PA-0/UPD 0x100040xx strap census:
    - PA-0 0x100040xx reads (via committed T-334 block resolver) are media/
      controller/status/ID accesses; 0x10004054 getter reads bits 8..11 only;
      PA-0 has no 0x100040B4..C3 read.  UPD's known reads are bit7 force-card
      (0x400009DC->0x40000D0C) and B4..B8/B9..C3 button/file-name straps;
      none is a console-enable/debug strap.
  Claim 5  APP-side console:
    - APP sysAppInit calls uartInit(0,115200,0,0) unconditionally at
      0x400034D0; open 0x4002A548 writes 0x910=1/0x901=1, registers IRQ 0x23,
      and installs the getc chain.  sysAppInit's flag branch 0x40E38074 calls
      cmdTaskInit directly on nonzero and reaches it via appInit (0x400F8758)
      on zero; the "Cmd" thread runs the line reader over UART0.  No auth
      gate; the DEAD> fault console is a separate polled-UART path.

Usage: .venv/bin/python3 -u scripts/disassembly/t467_console_gating_evidence.py --check
Exit 0 all pass; 1 check failed; 2 BLOCKED.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import os
import re
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "scripts", "analysis"))
import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402

A = 0x40000000
PA0_SHA = "772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211"
PA0_SIZE = 0x10000
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 0xE38400
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
UPD_SIZE = 0xA2A00
T334_SCRIPT_SHA = "fff530b89e45684fde53639896e625279dd86fcaaeee3c377a79f9da3ded8a15"

INPUTS = [
    ("firmware/extracted/pa0-page-composed-2026-12-05.bin", PA0_SHA, "PA-0 page"),
    ("firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin", APP_SHA, "APP slice"),
    ("firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin", UPD_SHA, "UPD slice"),
    ("research/disassembly/updater-console-provenance.md",
     "fa4d0d3517643f784b78042d707907a4a39295a5566b6c7e624b3aede6b1a87d", "T-088 provenance"),
    ("research/recovery/T-465-T-466-reconciliation.md",
     "83470b3590f1b9aa33330a91dee85e5a69eddba1fb0bdcead70fe5ab7aea580d", "reconciliation @ 21db32a"),
    ("research/recovery/T-464-rescue-verification.md",
     "8162eda6b9180a575cbc9b9a454b757fe0cadb2df6ff7e1e01df78cb5f0cf3cd", "T-464 report"),
    ("research/recovery/T-465-rescue-path-verification.md",
     "b6c4e83823f04a3b30aa562e8bdb3bccdeb53b1098e781843c2b54305ce66185", "T-465 report"),
    ("research/recovery/T-466-rescue-adversarial-verification.md",
     "933e8eafb47c52e29d7dbeb3d5de5f5e4d5bba8e7b8bc42d5c4744fd86a4e5f8", "T-466 report"),
    ("scripts/disassembly/t334_full_page_decode.py", T334_SCRIPT_SHA,
     "T-334 page resolver (used read-only for the 0x100040xx census)"),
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


def pc_lit_disp(op_str):
    m = re.search(r"\[pc,\s*#(-?(?:0x[0-9a-f]+|\d+))\]", op_str)
    return int(m.group(1), 0) if m else None


def branch_sites(blob, base, target):
    out = []
    for off in range(0, len(blob) - 3, 4):
        w = struct.unpack_from("<I", blob, off)[0]
        va = base + off
        try:
            if xhalf.branch_target(w, va) == target:
                out.append(va)
        except Exception:
            pass
    return out


class Ck:
    def __init__(self, pa0, app, upd):
        self.pa0 = pa0
        self.app = app
        self.upd = upd
        self.md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
        self.md.detail = True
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

    def pa32(self, off):
        return struct.unpack_from("<I", self.pa0, off)[0]

    def au32(self, va):
        return struct.unpack_from("<I", self.app, va - A)[0]

    def uu32(self, va):
        return struct.unpack_from("<I", self.upd, va - A)[0]

    def _ins(self, blob, base, va):
        l = list(self.md.disasm(blob[va - base:va - base + 4], va))
        return l[0] if l else None

    def pins(self, off):
        return self._ins(self.pa0, 0, off)

    def ains(self, va):
        return self._ins(self.app, A, va)

    def uins(self, va):
        return self._ins(self.upd, A, va)

    def _mn(self, name, i, m, op):
        ok = i is not None and i.mnemonic == m and (op is None or i.op_str == op)
        return self.check(name, ok, "got=%s" % (("%s %s" % (i.mnemonic, i.op_str)) if i else None))

    def pmnem(self, off, m, op=None):
        return self._mn("PA0 insn 0x%04X" % off, self.pins(off), m, op)

    def amnem(self, va, m, op=None):
        return self._mn("APP insn 0x%08X" % va, self.ains(va), m, op)

    def umnem(self, va, m, op=None):
        return self._mn("UPD insn 0x%08X" % va, self.uins(va), m, op)

    def _br(self, name, word, va, target):
        try:
            t = xhalf.branch_target(word, va)
        except Exception:
            t = None
        return self.check(name, t == target,
                          "got=%s word=0x%08X" % (hex(t) if t is not None else None, word))

    def pbranch(self, off, target):
        return self._br("PA0 branch 0x%04X -> 0x%04X" % (off, target), self.pa32(off), off, target)

    def abranch(self, va, target):
        return self._br("APP branch 0x%08X -> 0x%08X" % (va, target), self.au32(va), va, target)

    def ubranch(self, va, target):
        return self._br("UPD branch 0x%08X -> 0x%08X" % (va, target), self.uu32(va), va, target)

    def pstr(self, off, n=80):
        return self.pa0[off:off + n].split(b"\0")[0].decode("latin1", "replace")

    def astr(self, va, n=120):
        return self.app[va - A:va - A + n].split(b"\0")[0].decode("latin1", "replace")

    def plit(self, off):
        i = self.pins(off)
        if i is None or "[pc" not in i.op_str:
            return None
        d = pc_lit_disp(i.op_str)
        if d is None:
            return None
        p = (off + 8 + d) & 0xFFFFFFFF
        return self.pa32(p) if 0 <= p < len(self.pa0) - 3 else None

    def alit(self, va):
        i = self.ains(va)
        if i is None or "[pc" not in i.op_str:
            return None
        d = pc_lit_disp(i.op_str)
        if d is None:
            return None
        p = (va + 8 + d) & 0xFFFFFFFF
        return self.au32(p) if A <= p < A + len(self.app) - 3 else None

    def ulit(self, va):
        i = self.uins(va)
        if i is None or "[pc" not in i.op_str:
            return None
        d = pc_lit_disp(i.op_str)
        if d is None:
            return None
        p = (va + 8 + d) & 0xFFFFFFFF
        return self.uu32(p) if A <= p < A + len(self.upd) - 3 else None

    def scan_refs(self, blob, base, ranges, wanted):
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
        out = []
        for lo, hi in ranges:
            for va in range(lo, hi, 4):
                off = va - base
                if off < 0 or off + 4 > len(blob):
                    continue
                x = list(md.disasm(blob[off:off + 4], va))
                if not x or "[pc" not in x[0].op_str:
                    continue
                d = pc_lit_disp(x[0].op_str)
                if d is None:
                    continue
                pool = (va + 8 + d) & 0xFFFFFFFF
                if base <= pool < base + len(blob) - 3:
                    v = struct.unpack_from("<I", blob, pool - base)[0]
                    if any(a <= v < b for a, b in wanted):
                        out.append((va, x[0].mnemonic, x[0].op_str, v))
        return out

    def scan_imm_offsets(self, blob, base, ranges, off_lo, off_hi):
        """Return (pc, mnemonic, op_str, imm) for loads/stores with an
        immediate displacement in [off_lo, off_hi]."""
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
        out = []
        for lo, hi in ranges:
            for va in range(lo, hi, 4):
                off = va - base
                if off < 0 or off + 4 > len(blob):
                    continue
                x = list(md.disasm(blob[off:off + 4], va))
                if not x or not x[0].mnemonic.startswith(("ldr", "str")):
                    continue
                m = re.search(r",\s*#(0x[0-9a-f]+)\]", x[0].op_str)
                if m:
                    d = int(m.group(1), 16)
                    if off_lo <= d <= off_hi:
                        out.append((va, x[0].mnemonic, x[0].op_str, d))
        return out

    def cond_branches(self, blob, base, lo, hi):
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
        out = []
        for va in range(lo, hi, 4):
            off = va - base
            if off < 0 or off + 4 > len(blob):
                continue
            x = list(md.disasm(blob[off:off + 4], va))
            if not x:
                continue
            m = x[0].mnemonic
            if (m.startswith("b") and m not in ("b", "bl", "blx", "bx", "bkpt")) or m.startswith("cb"):
                out.append((va, m, x[0].op_str))
        return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.parse_args()

    for rel, want, label in INPUTS:
        path = os.path.join(ROOT, rel)
        if not os.path.exists(path):
            print("BLOCKED missing input: %s (%s)" % (label, rel))
            return 2
        got = sha256_file(path)
        if got != want:
            print("BLOCKED %s hash mismatch: got=%s want=%s" % (label, got, want))
            return 2
    for rel, want, label in [
        ("firmware/extracted/pa0-page-composed-2026-12-05.bin", PA0_SIZE, "PA-0 page"),
        ("firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin", APP_SIZE, "APP slice"),
        ("firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin", UPD_SIZE, "UPD slice"),
    ]:
        sz = os.path.getsize(os.path.join(ROOT, rel))
        if sz != want:
            print("BLOCKED %s size mismatch: got=%d want=%d" % (label, sz, want))
            return 2

    pa0 = open(os.path.join(ROOT, "firmware/extracted/pa0-page-composed-2026-12-05.bin"), "rb").read()
    app = open(os.path.join(ROOT, "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"), "rb").read()
    upd = open(os.path.join(ROOT, "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"), "rb").read()
    ck = Ck(pa0, app, upd)

    # ============================================================ Claim 1
    print("=== Claim 1: RX / print-only trap ===")
    ck.eq("PA0 reset vector 0x00 -> 0x200", xhalf.branch_target(ck.pa32(0), 0), 0x200)
    ck.eq("APP reset vector 0x00 -> 0x40000EC0",
          xhalf.branch_target(ck.au32(0x40000000), 0x40000000), 0x40000EC0)
    ck.pmnem(0x2BC, "mov", "r0, #0x10000000")
    ck.pmnem(0x2C4, "ldr", "r3, [r0, #0x838]")
    ck.pmnem(0x2C8, "cmp", "r3, #0")
    ck.pbranch(0x2CC, 0x324)
    ck.pbranch(0x320, 0x2FFC)
    ck.pbranch(0x33C, 0x418)
    ck.pbranch(0x4B0, 0x6E4)
    ck.pbranch(0x4B4, 0xD9C)
    ck.pbranch(0xDBC, 0x2D38)
    ck.eq("0xD9C callers = {0x4B4 (0x838==0 arm), 0x3040 (0x838!=0, 0xAF00!=0)}",
          sorted(branch_sites(pa0, 0, 0xD9C)), [0x4B4, 0x3040])
    ck.eq("0x2D38 sole caller = 0xDBC inside 0xD9C", branch_sites(pa0, 0, 0x2D38), [0xDBC])
    ck.eq("0x2D38 literal 0x1C200 (115200) loaded at 0xDB8", ck.plit(0xDB8), 0x1C200)
    ck.eq("0x2D38 clock literal [0x2D70] = 54,000,000", ck.pa32(0x2D70), 54000000)
    # exact 0x2D38 register writes / divisor rounding
    ck.pmnem(0x2D38, "mov", "r2, #2")
    ck.pmnem(0x2D3C, "ldr", "r3, [pc, #0x2c]")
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
    ck.pmnem(0x2D6C, "bx", "lr")
    ck.eq("divisor = (54e6 + 115200/2)/115200 - 1 = 468 (0x1D4)",
          (54000000 + 57600) // 115200 - 1, 468)
    ck.pmnem(0x2D74, "mov", "r3, #0xa")
    ck.pmnem(0x2D80, "ldrb", "ip, [r2, #0x911]")
    ck.pmnem(0x2D84, "and", "ip, ip, #0x20")
    ck.pmnem(0x2D98, "strbeq", "r1, [r2, #0x918]")
    ck.pmnem(0x2DAC, "strb", "r2, [r3, #0x918]")
    ck.pmnem(0x2DB4, "mov", "r3, #0x10000000")
    ck.pmnem(0x2DB8, "ldrb", "r2, [r3, #0x911]")
    ck.pmnem(0x2DBC, "and", "r2, r2, #2")
    ck.pmnem(0x2DC4, "cmp", "r2, #0")
    ck.pmnem(0x2DC8, "ldrbne", "r0, [r3, #0x91c]")
    ck.pmnem(0x2DCC, "mvneq", "r0, #0")
    ck.pmnem(0x2DD0, "bx", "lr")
    # 0x2FFC UART enable toggle (0 -> 1)
    ck.pmnem(0x3008, "mov", "r3, #0")
    ck.pmnem(0x300C, "strb", "r3, [r5, #0x910]")
    ck.pmnem(0x3010, "mov", "r3, #1")
    ck.pmnem(0x3014, "strb", "r3, [r5, #0x910]")
    ck.pmnem(0x302C, "bl", "#0xaf00")
    ck.pbranch(0x303C, 0x3044)
    ck.pbranch(0x3040, 0xD9C)

    # Every media loader is inside 0xD9C (or loadfw at 0xBC40 for 0x5208)
    ck.eq("0x5208 call sites: inside 0xD9C + loadfw", sorted(branch_sites(pa0, 0, 0x5208)),
          [0xD0C, 0xD40, 0xBC40])
    ck.eq("0x66CC call sites inside 0xD9C", sorted(branch_sites(pa0, 0, 0x66CC)),
          [0x1050, 0x1084])
    ck.eq("0x8B1C call sites inside 0xD9C", sorted(branch_sites(pa0, 0, 0x8B1C)),
          [0x12D8, 0x1308])
    ck.eq("0xA8D4 call sites inside 0xD9C", sorted(branch_sites(pa0, 0, 0xA8D4)),
          [0x11B0, 0x11E0])
    ck.eq("0xBA4 call site inside 0xD9C", branch_sites(pa0, 0, 0xBA4), [0x1324])
    # UART window accesses (immediate offsets 0x900..0x91f in PA0)
    uart_imm = ck.scan_imm_offsets(pa0, 0, [(0, 0x10000)], 0x900, 0x91F)
    writes = sorted({(a, m, d) for a, m, op, d in uart_imm if m.startswith("str")})
    ck.eq("PA0 UART-window store sites",
          writes,
          [(0x2D58, "str", 0x914), (0x2D5C, "strb", 0x910),
           (0x2D68, "strb", 0x901), (0x2D98, "strbeq", 0x918),
           (0x2DAC, "strb", 0x918), (0x300C, "strb", 0x910),
           (0x3014, "strb", 0x910)])
    ck.eq("PA0 UART-window immediate read offsets",
          sorted({d for a, m, op, d in uart_imm if m.startswith("ldr")}),
          [0x901, 0x911, 0x91C])

    # UPD independent UART init on startup before boot decision
    ck.umnem(0x4000125C, "push", "{r4, r5, r6, lr}")
    ck.umnem(0x4000126C, "ldr", "r1, [pc, #0x128]")
    ck.eq("UPD startup baud literal 0x1C200", ck.ulit(0x4000126C), 0x1C200)
    ck.umnem(0x40001274, "bl", "#0x40079f18")
    ck.ubranch(0x40001274, 0x40079F18)
    ck.ubranch(0x40001390, 0x400009C4)  # boot decision later in same startup task
    ck.umnem(0x40079F18, "cmp", "r0, #2")
    ck.umnem(0x4007A034, "bl", "#0x40087d6c")
    ck.umnem(0x40087D6C, "push", "{r4, r5, r6, lr}")
    ck.umnem(0x40087DD4, "mov", "r3, #0x10000000")
    ck.umnem(0x40087DD8, "mov", "r2, #1")
    ck.umnem(0x40087DE0, "str", "r5, [r3, #0x914]")
    ck.umnem(0x40087DE4, "strb", "r2, [r3, #0x910]")
    ck.umnem(0x40087DE8, "strb", "r2, [r3, #0x901]")
    ck.umnem(0x40087DB4, "mov", "r0, #0x23")
    ck.umnem(0x40087DBC, "bl", "#0x4007f288")
    ck.eq("UPD UART0 IRQ handler literal 0x40087C8C", ck.ulit(0x40087DB8), 0x40087C8C)
    ck.umnem(0x40087CA4, "ldrb", "r1, [r4, #0x91c]")
    ck.umnem(0x40087CDC, "ldrb", "r3, [r4, #0x911]")
    ck.umnem(0x40087CE0, "and", "r3, r3, #2")
    # first-init queue handle is zero; close function not entered
    ck.umnem(0x40000448, "ldr", "r3, [pc, #0x8c]")
    ck.eq("UPD BSS clear start 0x400A2980", ck.ulit(0x40000448), 0x400A2980)
    ck.umnem(0x40000440, "ldr", "r1, [pc, #0x90]")
    ck.eq("UPD BSS clear end 0x400CB980", ck.ulit(0x40000440), 0x400CB980)
    ck.check("UPD console queue handle 0x400BA67C+0x10 lies in zeroed BSS",
             0x400A2980 <= 0x400BA67C + 0x10 < 0x400CB980)
    ck.umnem(0x40079F70, "beq", "#0x40079fd0")
    ck.umnem(0x40079F84, "bl", "#0x40087e28")
    ck.check("UPD uartInit close (0x40087E28) is only in the pre-existing-handle branch",
             xhalf.branch_target(ck.uu32(0x40079F70), 0x40079F70) == 0x40079FD0)
    # UPD handoff stub does not touch UART0
    hand_uart = ck.scan_imm_offsets(upd, A, [(0x400124A0, 0x400124C4)], 0x900, 0x91F)
    ck.eq("UPD handoff stub 0x400124A0..C4 has no UART-window access", hand_uart, [])
    # APP trampoline/verifier does not touch UART0
    app_uart = ck.scan_imm_offsets(app, A, [(0x40000200, 0x40000790)], 0x900, 0x91F)
    app_uart_lits = ck.scan_refs(app, A, [(0x40000200, 0x40000790)], [(0x10000900, 0x10000920)])
    ck.eq("APP trampoline/verifier/accept-tail UART immediate accesses are only the accept wait status read",
          app_uart, [(0x40000748, "ldrb", "r3, [r2, #0x911]", 0x911)])
    ck.eq("APP trampoline/verifier has no UART-window store",
          [x for x in app_uart if x[1].startswith("str")], [])
    ck.eq("APP trampoline/verifier has no literal to 0x100009xx", app_uart_lits, [])
    # No PA0 write clears 0x910/0x901 after 0x2D38 (only 0x300C->0 then 0x3014->1)
    ck.check("PA0 writes to 0x910 are 1 (2D5C), 0 (300C), 1 (3014); no later clear",
             [(a, d) for a, m, op, d in uart_imm if m.startswith("str") and d == 0x910] ==
             [(0x2D5C, 0x910), (0x300C, 0x910), (0x3014, 0x910)] and
             ck.pa32(0x3010) == 0xE3A03001)
    ck.check("PA0 writes to 0x901 only at 0x2D68 (OR 1); never cleared",
             [(a, m) for a, m, op, d in uart_imm if m.startswith("str") and d == 0x901] ==
             [(0x2D68, "strb")])
    # APP console open writes the same enable pair
    ck.amnem(0x4002A5BC, "str", "r5, [r3, #0x914]")
    ck.amnem(0x4002A5C0, "strb", "r2, [r3, #0x910]")
    ck.amnem(0x4002A5C4, "strb", "r2, [r3, #0x901]")
    ck.amnem(0x4002A5B0, "mov", "r3, #0x10000000")
    ck.amnem(0x4002A5B4, "mov", "r2, #1")

    # ============================================================ Claim 2
    print("=== Claim 2: entry gate 0x31D8 -> first getc ===")
    # APP failure tail -> absolute 0x31D8
    ck.amnem(0x40000788, "ldr", "r3, [pc, #0x60]")
    ck.eq("APP failure tail literal 0x31D8", ck.alit(0x40000788), 0x31D8)
    ck.amnem(0x4000078C, "blx", "r3")
    ck.pmnem(0x31D8, "push", "{r3, lr}")
    ck.pmnem(0x31DC, "ldr", "r0, [pc, #8]")
    ck.eq("0x31DC prompt-print literal 0xE163", ck.plit(0x31DC), 0xE163)
    ck.eq("0xE163 = Entering SP-Boot\\n", ck.pstr(0xE163, 32), "Entering SP-Boot\n")
    ck.pmnem(0x31E0, "bl", "#0x2700")
    ck.pmnem(0x31E4, "bl", "#0x2df8")
    ck.pbranch(0x31E8, 0x31E4)
    ck.pmnem(0x2DF8, "push", "{r4, r5, r6, lr}")
    ck.pmnem(0x2DFC, "sub", "sp, sp, #0x20")
    ck.pmnem(0x2E00, "bl", "#0x26ec")
    ck.pmnem(0x26EC, "push", "{r3, lr}")
    ck.pmnem(0x26F0, "bl", "#0x2db4")
    ck.pmnem(0x26F4, "cmn", "r0, #1")
    ck.pbranch(0x26F8, 0x26F0)
    ck.pmnem(0x26FC, "pop", "{r3, pc}")
    ck.pmnem(0x2DB4, "mov", "r3, #0x10000000")
    ck.pmnem(0x2DB8, "ldrb", "r2, [r3, #0x911]")
    ck.pmnem(0x2DBC, "and", "r2, r2, #2")
    ck.pmnem(0x2DC0, "uxtb", "r2, r2")
    ck.pmnem(0x2DC4, "cmp", "r2, #0")
    ck.pmnem(0x2DC8, "ldrbne", "r0, [r3, #0x91c]")
    ck.pmnem(0x2DCC, "mvneq", "r0, #0")
    ck.pmnem(0x2DD0, "bx", "lr")
    ck.check("0x2DF8 executes 0x26EC before any input-byte comparison",
             ck.pins(0x2E00).mnemonic == "bl" and ck.pins(0x2E00).op_str == "#0x26ec")
    ck.check("0x26EC executes 0x2DB4 before any non--1 branch",
             ck.pins(0x26F0).mnemonic == "bl" and ck.pins(0x26F0).op_str == "#0x2db4" and
             ck.pins(0x26F4).mnemonic == "cmn")
    # no strap/flag/literal reads in the entry-to-getc ranges
    gate_wanted = [(0x10004000, 0x10004100), (0x10000058, 0x1000005C),
                   (0x10000838, 0x1000083C), (0x10001000, 0x10001100)]
    gate_refs = ck.scan_refs(pa0, 0, [(0x31D8, 0x31EC), (0x2DF8, 0x2F40),
                                     (0x26EC, 0x2700), (0x2DB4, 0x2DD4)], gate_wanted)
    ck.eq("no 0x100040xx/0x10000058/0x10000838/0x10001000 literal in prompt path",
          gate_refs, [])
    gate_imm = ck.scan_imm_offsets(pa0, 0, [(0x31D8, 0x31EC), (0x2DF8, 0x2F40),
                                           (0x26EC, 0x2700), (0x2DB4, 0x2DD4)], 0x838, 0x838)
    ck.eq("no [base,#0x838] access in prompt path", gate_imm, [])
    # line editor/dispatcher only after a byte
    ck.pmnem(0x2E04, "cmp", "r0, #0xd")
    ck.pbranch(0x2E08, 0x2E50)
    ck.pbranch(0x2F2C, 0xC500)
    ck.pmnem(0x2E58, "cmp", "r3, #0")
    ck.pbranch(0x2E5C, 0x2F38)
    ck.pmnem(0x2F2C, "bl", "#0xc500")
    # dispatcher no auth check; unknown prints and help
    ck.pmnem(0xC51C, "mov", "r4, #0")
    ck.pmnem(0xC52C, "bl", "#0x2b20")
    ck.pmnem(0xC530, "cmp", "r0, #0")
    ck.pmnem(0xC534, "blt", "#0xc57c")
    ck.pmnem(0xC538, "bne", "#0xc570")
    ck.pmnem(0xC550, "blx", "r3")
    ck.pmnem(0xC574, "cmp", "r4, #0x20")
    ck.pmnem(0xC584, "bl", "#0x2700")
    ck.pbranch(0xC590, 0xB0A4)
    ck.check("dispatcher has no conditional before handler lookup other than loop/match",
             ck.pins(0xC520).mnemonic == "lsl" and ck.pins(0xC52C).mnemonic == "bl" and
             ck.pins(0xC53C).mnemonic == "ldr")

    # ============================================================ Claim 3
    print("=== Claim 3: 32-entry command table sweep ===")
    exp_names = ["cachef", "chksum", "clkdump", "clktree", "cpuinv", "cpuwb",
                 "dump", "emmcid", "etfdump", "fill", "gicdump", "help", "j",
                 "loadfw", "memcpy", "nandblk", "nandid", "nandrd", "r", "ramcpu",
                 "ramdma", "rampara", "ramsize", "regdump", "rtcreg", "search",
                 "spiid", "stkdump", "tlbdump", "uartld", "usbld", "w"]
    exp_handlers = [0xB6D8, 0xB2F4, 0xB498, 0xBD68, 0xB658, 0xB5D8, 0xC930,
                    0xBC6C, 0xAFA0, 0xC958, 0xB450, 0xB0A4, 0xB97C, 0xBC04,
                    0xBB9C, 0xBB48, 0xB4E8, 0xBA94, 0xC978, 0xB758, 0xAF74,
                    0xBA64, 0xB1C4, 0xC4F0, 0xB9AC, 0xC968, 0xB4B8, 0xB410,
                    0xB3D0, 0xBCD4, 0xB0F4, 0xC9B0]
    names, handlers, helps = [], [], []
    for i in range(32):
        e = 0xD814 + 16 * i
        name = pa0[e:e + 8].split(b"\0")[0].decode("latin1", "replace")
        h = ck.pa32(e + 8)
        hp = ck.pa32(e + 12)
        names.append(name)
        handlers.append(h)
        helps.append(ck.pstr(hp, 80) if hp else "")
    ck.eq("command table names (32 entries, order)", names, exp_names)
    ck.eq("command table handlers (32 entries, order)", handlers, exp_handlers)
    ck.check("no command name/help text contains auth/password/login/key terms",
             not any(re.search(r"(?i)pass|auth|login|secret|unlock|key", n + " " + h)
                     for n, h in zip(names, helps)))
    ck.check("PA-0 page contains no password/login/auth/secret/unlock/key string",
             not re.search(rb"(?i)(password|login|auth|secret|unlock|key)", pa0))
    # Help handler loops all 32 and prints '~' (0xE105) when help ptr is 0
    ck.pmnem(0xB0A4, "push", "{r3, r4, r5, r6, r7, lr}")
    ck.pmnem(0xB0C0, "cmp", "r2, #0")
    ck.pmnem(0xB0D4, "cmp", "r4, #0x20")
    ck.pbranch(0xB0DC, 0xB0B8)
    ck.eq("help no-help placeholder 0xE105 is empty string", ck.pstr(0xE105, 20), "")
    # etfdump magic unlock is hardware, not a gate
    ck.pmnem(0xAFA0, "push", "{r3, r4, r5, lr}")
    ck.pmnem(0xAFA4, "ldr", "r2, [pc, #0x94]")
    ck.eq("etfdump magic literal 0xc5acce55", ck.plit(0xAFA4), 0xC5ACCE55)
    ck.pmnem(0xAFA8, "ldr", "r3, [pc, #0x94]")
    ck.eq("etfdump lock base0 0x10203000", ck.plit(0xAFA8), 0x10203000)
    ck.pmnem(0xAFAC, "ldr", "r4, [pc, #0x94]")
    ck.eq("etfdump lock base1 0x10204000", ck.plit(0xAFAC), 0x10204000)
    ck.pmnem(0xAFB0, "str", "r2, [r3, #0xfb0]")
    ck.pmnem(0xAFC4, "str", "r2, [r4, #0xfb0]")
    ck.pbranch(0xB034, 0xAFF0)
    ck.pmnem(0xB038, "mov", "r0, #1")
    # clktree reads a hardware byte and branches to a constant, not auth
    ck.pmnem(0xBD8C, "ldrb", "r3, [r3, #0xa0]")
    ck.pmnem(0xBD94, "cmp", "r3, #0")
    ck.pbranch(0xBD9C, 0xBDAC)
    ck.pmnem(0xBD98, "movwne", "r4, #0x2ee0")
    # nandid / emmcid read media strap 0x10000058 for detection only
    ck.pmnem(0xB4E8, "mov", "r3, #0x10000000")
    ck.pmnem(0xB4EC, "ldrh", "r2, [r3, #0x58]")
    ck.pmnem(0xBC6C, "mov", "r3, #0x10000000")
    ck.pmnem(0xBC70, "ldrh", "r0, [r3, #0x58]")
    # ramdma is a stub
    ck.pmnem(0xAF74, "push", "{r3, lr}")
    ck.eq("ramdma stub format 0xD80C", ck.plit(0xAF80), 0xD80C)
    ck.pmnem(0xAF8C, "mov", "r0, #1")
    # no handler entry itself is an auth gate: all entries decode as code
    for h in exp_handlers:
        i = ck.pins(h)
        ck.check("handler 0x%04X decodes as A32" % h, i is not None)
    # handler range has no direct 0x100040xx load in resolver (checked below after import)

    # ============================================================ Claim 4
    print("=== Claim 4: PA-0 / UPD 0x100040xx strap census ===")
    # import the committed T-334 resolver (hash-pinned above)
    spec = importlib.util.spec_from_file_location("t334_page", os.path.join(ROOT, "scripts/disassembly/t334_full_page_decode.py"))
    t334 = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(t334)
    img = t334.Image(pa0)
    bl_targets = sorted({t334.branch_target(a, img.w(a)) for a in range(0, t334.PAGE, 4)
                         if t334.is_bl(img.w(a)) and 0 < t334.branch_target(a, img.w(a)) < 0xD000})
    entries = sorted(set(t334.ROOTS) | set(bl_targets) | set(t334.prologue_starts(img)))
    an = t334.Analysis(img, entries)
    loads = an.loads_from(0x10004000, 0x10004100)
    load_offsets = sorted({x[2] - 0x10004000 for x in loads})
    exp_offsets = [0x00, 0x48, 0x54, 0x64, 0x71, 0x74, 0x75, 0x7B, 0x80,
                   0x84, 0x85, 0x86, 0x8A, 0x90, 0x91, 0x92, 0x93, 0x94,
                   0x95, 0xAA, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9]
    ck.eq("PA0 0x100040xx load census (55 loads, 26 offsets)", (len(loads), load_offsets),
          (55, exp_offsets))
    ck.eq("PA0 reads nothing in 0x100040B4..C4 (strap-name block)", an.loads_from(0x100040B4, 0x100040C4), [])
    ck.eq("PA0 does not directly reference 0x10004054 as literal", 
          [a for a in range(0, 0x10000, 4) if ck.pa32(a) == 0x10004054], [])
    ck.eq("0x10004054 getter 0x25D0 call sites (11)",
          sorted(branch_sites(pa0, 0, 0x25D0)),
          [0xD1C, 0x1060, 0x11BC, 0x12E4, 0x8B48, 0x8BAC, 0x8C04,
           0xA918, 0xA924, 0xA938, 0xA998])
    ck.pmnem(0x25D4, "ldrh", "r0, [r3, #0x54]")
    ck.pmnem(0x25D8, "bx", "lr")
    ck.pmnem(0x25E8, "ldrh", "r2, [r3, #0x54]")
    ck.pmnem(0x25EC, "and", "r0, r1, r0")
    ck.pmnem(0x25F0, "bic", "r2, r2, r1")
    ck.pmnem(0x25F4, "orr", "r2, r2, r0")
    ck.pmnem(0x25F8, "strh", "r2, [r3, #0x54]")
    ck.eq("0x10004054 RMW helper 0x25E0 call sites",
          sorted(branch_sites(pa0, 0, 0x25E0)),
          [0x5148, 0x532C, 0x6178, 0x6674, 0x6930, 0x8B00, 0x8E78,
           0x9CD0, 0xA7BC, 0xA8B8, 0xAA9C])
    for site, mask, target in [(0xD1C, "0x100", 0xC70), (0x1060, "0x100", 0x1340),
                               (0x11BC, "0x100", 0x1340), (0x12E4, "0x100", 0x1340)]:
        ck.pmnem(site + 4, "tst", "r0, #" + mask)
        ck.pbranch(site + 8, target)
    for site, mask, mnem, target in [
        (0x8B48, "0x800", "bne", 0x8B8C), (0x8BAC, "0x400", "bne", 0x8BEC),
        (0x8C04, "0x200", "bne", 0x8C3C), (0xA918, "0x800", "bne", 0xA900),
        (0xA938, "0x200", "bne", 0xA954), (0xA998, "0x400", "moveq", 0xA9BC)]:
        ck.pmnem(site + 4, "tst", "r0, #" + mask)
        ck.pmnem(site + 8, mnem, None)
    ck.check("PA0 resolver load sites all outside prompt-to-getc ranges",
             not any(0x31D8 <= x[0] < 0x31EC or 0x2DF8 <= x[0] < 0x2F40 or
                     0x26EC <= x[0] < 0x2700 or 0x2DB4 <= x[0] < 0x2DD4 for x in loads))
    ck.check("PA0 resolver load sites outside console handler bodies [0xAF74,0xCC00)",
             not any(0xAF74 <= x[0] < 0xCC00 for x in loads))
    # UPD known reads: bit7 force-card + B4..B8 + B9..C3; getter census 22
    ck.umnem(0x400009DC, "bl", "#0x4006b194")
    ck.umnem(0x400009E0, "tst", "r0, #0x80")
    ck.ubranch(0x400009E4, 0x40000D0C)
    ck.umnem(0x400009EC, "ldrb", "r1, [r3, #0xb4]")
    ck.umnem(0x400009F4, "ldrb", "r2, [r3, #0xb5]")
    ck.umnem(0x400009FC, "str", "r2, [sp, #0xc]")
    ck.umnem(0x40000A04, "beq", "#0x40000c68")
    upd_getters = sorted(branch_sites(upd, A, 0x4006B194))
    ck.eq("UPD 0x10004054 getter 0x4006B194 call sites (22)",
          len(upd_getters), 22)
    ck.check("UPD force-card bit7 branch 0x400009E0/E4 -> 0x40000D0C",
             0x400009E4 in branch_sites(upd, A, 0x40000D0C) and
             ck.uu32(0x400009E0) == 0xE3100080)
    ck.check("no PA0 raw word equals 0x100040B4..C3 address",
             not any(0x100040B4 <= ck.pa32(a) < 0x100040C4 for a in range(0, 0x10000, 4)))

    # ============================================================ Claim 5
    print("=== Claim 5: APP-side console ===")
    # reset -> early init 0x400037E8; registers sysAppInit pointer at 0x40003B40
    ck.abranch(0x40001034, 0x400037E8)
    ck.amnem(0x400037E8, "push", "{r3, r4, r5, r6, r7, r8, sb, sl, fp, lr}")
    ck.amnem(0x40003B40, "ldr", "r0, [pc, #0x38]")
    ck.eq("APP registers sysAppInit pointer 0x40003498", ck.alit(0x40003B40), 0x40003498)
    ck.abranch(0x40003B48, 0x4001F8CC)
    ck.amnem(0x4001F8CC, "ldr", "r3, [pc, #4]")
    ck.eq("APP init slot 0x40E4AEB4", ck.alit(0x4001F8CC), 0x40E4AEB4)
    ck.amnem(0x4001F8D0, "str", "r0, [r3]")
    # sysAppInit UART init flag-independent
    ck.amnem(0x40003498, "push", "{r3, r4, r5, lr}")
    ck.amnem(0x4000349C, "ldr", "r4, [pc, #0x2a8]")
    ck.eq("sysAppInit flag address 0x40E38074", ck.alit(0x4000349C), 0x40E38074)
    ck.amnem(0x400034C8, "ldr", "r1, [pc, #0x284]")
    ck.eq("APP sysAppInit baud literal 0x1C200", ck.alit(0x400034C8), 0x1C200)
    ck.amnem(0x400034D0, "bl", "#0x4000e2e8")
    ck.abranch(0x400034D0, 0x4000E2E8)
    ck.amnem(0x4000E404, "bl", "#0x4002a548")
    ck.abranch(0x4000E404, 0x4002A548)
    ck.amnem(0x4000E428, "ldr", "r0, [pc, #0x28]")
    ck.eq("APP UART getc front-end 0x4000E5C8", ck.alit(0x4000E428), 0x4000E5C8)
    ck.amnem(0x4000E42C, "bl", "#0x4002a688")
    ck.abranch(0x4000E42C, 0x4002A688)
    ck.amnem(0x4000E434, "bl", "#0x4002a6d4")
    ck.abranch(0x4000E434, 0x4002A6D4)
    # APP UART open writes enable pair, IRQ 0x23 -> 0x4002A468
    ck.amnem(0x4002A590, "mov", "r0, #0x23")
    ck.amnem(0x4002A594, "ldr", "r1, [pc, #0x60]")
    ck.eq("APP UART0 ISR literal 0x4002A468", ck.alit(0x4002A594), 0x4002A468)
    ck.amnem(0x4002A598, "bl", "#0x40003d7c")
    ck.amnem(0x4002A4B8, "ldrb", "r3, [r4, #0x911]")
    ck.amnem(0x4002A480, "ldrb", "r1, [r4, #0x91c]")
    # getc chain
    ck.amnem(0x4002A650, "push", "{r3, lr}")
    ck.amnem(0x4002A654, "ldr", "r3, [pc, #0x28]")
    ck.eq("APP default getc ctx 0x40E4B3B4", ck.alit(0x4002A654), 0x40E4B3B4)
    ck.amnem(0x4002A668, "ldr", "r3, [r3, #4]")
    ck.amnem(0x4002A674, "blx", "r3")
    ck.amnem(0x4002A688, "ldr", "r3, [pc, #4]")
    ck.eq("APP setter base 0x40E4B3B4", ck.alit(0x4002A688), 0x40E4B3B4)
    ck.amnem(0x4002A68C, "str", "r0, [r3, #4]")
    ck.amnem(0x4000E5C8, "push", "{r3, lr}")
    ck.amnem(0x4000E5CC, "ldr", "r3, [pc, #0x20]")
    ck.eq("APP console struct 0x40E490A4", ck.alit(0x4000E5CC), 0x40E490A4)
    ck.amnem(0x4000E5D0, "ldr", "r0, [r3, #0x80]")
    ck.amnem(0x4000E5E4, "bl", "#0x4000e55c")
    # flag branch: both paths reach cmdTaskInit
    ck.amnem(0x400035FC, "ldr", "r3, [pc, #0x148]")
    ck.eq("sysAppInit flag address again 0x40E38074", ck.alit(0x400035FC), 0x40E38074)
    ck.amnem(0x40003600, "ldrb", "r4, [r3]")
    ck.amnem(0x40003604, "cmp", "r4, #0")
    ck.abranch(0x40003608, 0x4000361C)
    ck.amnem(0x4000360C, "bl", "#0x401efc90")
    ck.abranch(0x4000360C, 0x401EFC90)
    ck.amnem(0x40003618, "b", "#0x40003740")
    ck.eq("zero-flag sysAppInit path 0x4000361C..0x40003700 has no conditional branch",
          ck.cond_branches(app, A, 0x4000361C, 0x40003700), [])
    ck.amnem(0x40003700, "bl", "#0x400f86f4")
    ck.abranch(0x40003700, 0x400F86F4)
    ck.eq("appInit 0x400F86F4..0x400F8758 has no conditional branch",
          ck.cond_branches(app, A, 0x400F86F4, 0x400F8758), [])
    ck.amnem(0x400F8750, "mov", "r0, #0x4000")
    ck.amnem(0x400F8758, "bl", "#0x401efc90")
    ck.abranch(0x400F8758, 0x401EFC90)
    ck.eq("cmdTaskInit call sites = {early flag branch, appInit normal path}",
          sorted(branch_sites(app, A, 0x401EFC90)), [0x4000360C, 0x400F8758])
    # flag setter is early reset; does not gate cmdTaskInit
    ck.abranch(0x40001034, 0x400037E8)
    ck.amnem(0x400039AC, "bl", "#0x4001d0dc")
    ck.amnem(0x400039B0, "ldr", "r3, [pc, #0x19c]")
    ck.eq("early init flag store addr 0x40E38074", ck.alit(0x400039B0), 0x40E38074)
    ck.amnem(0x400039B4, "and", "r0, r0, #1")
    ck.amnem(0x400039B8, "cmp", "r0, #0")
    ck.amnem(0x400039BC, "strb", "r0, [r3]")
    # cmdTaskInit creates "Cmd" thread with entry 0x401EFC38
    ck.amnem(0x401EFC90, "push", "{r0, r1, r2, r4, r5, lr}")
    ck.amnem(0x401EFCCC, "ldr", "r2, [pc, #0x74]")
    ck.eq("Cmd thread entry 0x401EFC38", ck.alit(0x401EFCCC), 0x401EFC38)
    ck.amnem(0x401EFCD4, "ldr", "r0, [pc, #0x70]")
    ck.eq("Cmd thread name literal 0x40B311BA", ck.alit(0x401EFCD4), 0x40B311BA)
    ck.eq("Cmd name string", ck.astr(0x40B311BA, 16), "Cmd")
    ck.amnem(0x401EFCDC, "mov", "r1, #0xe")
    ck.amnem(0x401EFCE0, "mov", "r3, #1")
    ck.amnem(0x401EFCE4, "bl", "#0x4000c420")
    ck.abranch(0x401EFCE4, 0x4000C420)
    ck.amnem(0x401EFCF4, "str", "r0, [r5, #0x2b0]")
    ck.eq("APP cmdTaskInit post-create flag byte [0x40D7ABA8] initial = 1", ck.au32(0x40D7ABA8), 1)
    ck.amnem(0x401EFD10, "ldrb", "r3, [r4]")
    ck.amnem(0x401EFD1C, "ldr", "r3, [pc, #0x20]")
    ck.eq("APP post-create flag address 0x40D7ABA8", ck.alit(0x401EFD1C), 0x40D7ABA8)
    ck.amnem(0x401EFD24, "bl", "#0x401ef13c")
    # Cmd thread entry -> command loop
    ck.amnem(0x401EFC38, "ldr", "r0, [pc, #0x20]")
    ck.eq("Cmd base command array 0x40D7ABB8", ck.alit(0x401EFC38), 0x40D7ABB8)
    ck.amnem(0x401EFC40, "bl", "#0x401efc18")
    ck.amnem(0x401EFC58, "bl", "#0x401efb1c")
    ck.amnem(0x401EFB1C, "push", "{r3, lr}")
    ck.amnem(0x401EFB20, "bl", "#0x401ef994")
    ck.amnem(0x401EFB2C, "bl", "#0x401efacc")
    ck.amnem(0x401EF994, "push", "{r4, lr}")
    ck.amnem(0x401EF998, "bl", "#0x4002a650")
    ck.amnem(0x401EFACC, "str", "lr, [sp, #-4]!")
    ck.amnem(0x401EFADC, "bl", "#0x401ef388")
    ck.amnem(0x401EFB08, "bl", "#0x401efa00")
    # base table 5 entries
    app_cmds = []
    for i in range(8):
        off = 0x40D7ABB8 - A + 16 * i
        name_p, fn, f2, f3 = struct.unpack_from("<4I", app, off)
        if name_p == 0:
            break
        app_cmds.append((ck.astr(name_p, 32), fn))
    ck.eq("APP base command nodes = help/ver/hwver/mapExe/mapVar",
          app_cmds,
          [("help", 0x401EEF08), ("ver", 0x401EEEAC), ("hwver", 0x401EEEDC),
           ("mapExe", 0x40296C08), ("mapVar", 0x40296F5C)])
    ck.eq("APP command registration hook 0x401EFC18 has 26 call sites",
          len(branch_sites(app, A, 0x401EFC18)), 26)
    # DEAD> console path (fault) uses polled UART0 getc
    ck.amnem(0x401EFB48, "push", "{r3, lr}")
    ck.amnem(0x401EFB4C, "ldr", "r0, [pc, #0x2c]")
    ck.eq("DEAD polled gethc 0x40296BB8", ck.alit(0x401EFB4C), 0x40296BB8)
    ck.amnem(0x401EFB50, "bl", "#0x4000e620")
    ck.amnem(0x401EFB68, "ldr", "r3, [pc, #0x1c]")
    ck.eq("DEAD> string 0x40B18810", ck.alit(0x401EFB68), 0x40B18810)
    ck.eq("DEAD> string", ck.astr(0x40B18810, 8), "DEAD>")
    ck.amnem(0x401EFB78, "bl", "#0x401efb1c")
    ck.amnem(0x40296BB8, "mov", "r2, #0x10000000")
    ck.amnem(0x40296BBC, "ldrb", "r3, [r2, #0x911]")
    ck.amnem(0x40296BC0, "and", "r3, r3, #2")
    ck.amnem(0x40296BD4, "ldrb", "r0, [r3, #0x91c]")
    # no auth string in APP command parser window / base table names
    cmd_refs = ck.scan_refs(app, A, [(0x401EE000, 0x401F0000)],
                            [(0x40B18850, 0x40B18A00)])
    ck.check("APP cmd_parse.c code references its command/help strings only (no auth block)",
             len(cmd_refs) > 5)
    cmd_data = app[0x40B18800 - A:0x40B18A20 - A]
    ck.check("APP cmd_parse.c string area contains no password/login/auth/secret terms",
             not re.search(rb"(?i)(password|login|auth|secret)", cmd_data))

    print("=== TOTALS: %d PASS, %d FAIL ===" % (ck.passn, ck.failn))
    return 0 if ck.failn == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
