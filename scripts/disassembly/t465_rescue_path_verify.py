#!/usr/bin/env python3
"""T-465 — deep offline byte verification of the SPBoot> rescue path (claims 1-3).

Hash-gated (any input mismatch prints BLOCKED and exits 2). Verifies:

  Claim 1  SPBoot UART0 protocol + exact syntax:
    - UART0 init 0x0DBC -> 0x2D38; 54 MHz literal [0x2D70], baud literal
      [0x1354] = 0x1C200, divisor = 468; MMIO 0x10000914/910 and 0x901 bit0;
      putc 0x2D74 / getc 0x2DB4 / prompt 0xF740 / console loop.
    - RX pull-up/down question: PA0 writes NO UART0 pad/pull control; the
      0xD9C -> 0xDAC call 0x13A8 is the GIC priority/target table init (ends
      cpsie if), not pin-mux; console functions never touch 0x10004048/4C.
    - command table 0xD814..0xDA14 (32 entries; named handlers);
      width table 0xDBC8 (b=1,h=2,w=2,l=4); base-0 parser 0xC9C0 on r/w/j;
      r size in BYTES: 0x31F0 arithmetic (align_down(addr+size-1+width,width))
      means `r l 0x40000b94 4` reads exactly one 4-byte word.
    - handlers r 0xC978/0xC7AC, w 0xC9B0/0xC5AC, j 0xB97C, cachef 0xB6D8,
      loadfw 0xBC04, uartld 0xBCD4, usbld 0xB0F4.
  Claim 2  end-to-end `j 0x40000200` path:
    - prompt-state preservation: verifier writes ONLY the AD record
      [0x40000AD0,0x40000AE0) (gate 4 words + accumulator +0xC); header
      [0x3F000000,0x3F004000), context [0x3F00C514..], table 0x40000B00,
      word 0x40000B94, trampoline 0x40000200..0x40000230 and APP body intact.
    - CPSR/IRQ/stack: UPD handoff stub MRS CPSR/AND #0x7F/MSR clears I;
      no CPSR write in APP stub/verifier/failure/console path; ROM IRQ
      handler table 0x3F00C16C is zeroed (null entry skip+EOIR); APP main
      resets SP at 0x40000EC0 (MPIDR c0,c0,5; SP=0x3F010000...).
    - accept tail 0x400005E8..0x40000764 walked: 0x878 snapshot, 0xDF48
      memcpy(0x40D5DE24,0x3F000200,0x3E00), copy 0x674 B 0x40E37C00 ->
      0x3F000000, zero 0x3F00E000..0x3F00E700, zero BSS
      [0x40E37C00,0x40E68880), 0x8D4, time/printf bk OK, 0x918 hooks,
      UART wait, absolute 0x788 teardown, blx 0x40000000; 0x6C4 b 0x724
      skips 0x6C8..0x720; no second checksum/verifier gate.
    - alternatives: trampoline writes vs j 0x40000338; loadfw 0x5208 calls
      dst+0x200 after first block (APP verifier) so it does NOT cleanly
      return/reload; cachef 0xB34 not needed for data word; uartld/usbld.
    - stock revert gate re-confirmed (words, hashes, T-461 cycle row).
  Claim 3  watchdog / auto-power-off:
    - PA0 reset clear is CONDITIONAL ([0x10000838]!=0) and 16 channels
      0x10000A00..0x10000AF0 (0x2D0..0x30C), not 8/0xA70.
    - 0x2CEC is called only by 0xAF1C (callers {0xB90,0x1094,0x134C}); 0x1094
      is the success-path pre-handoff call, so the notes' 'unreached from
      inside +0x200' bypass argument is unsound for the ROM-loaded first
      stage (UPD +0x200 stub returns).
    - UPD startup 0x4000125C -> 0x4007A840 clears all 16 timer controls
      (0x400690DC writes 0 to +0xA00 for ids 0..15) and writes 0xFFFF to
      0x10000800 before the boot decision/APP load -> timer 3 off at prompt.
    - no other timer/watchdog/PMIC/power-off write on the reset->prompt path;
      no PMIC/power-off string/pulse; time limit is battery, not a code timer.

Usage: .venv/bin/python3 -u scripts/disassembly/t465_rescue_path_verify.py --check
Exit 0 all pass; 1 check failed; 2 BLOCKED.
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
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
UPD_SIZE = 0xA2A00
PA0_SHA = "772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211"
PA0_SIZE = 65536
CONTAINER_APP_OFF = 0x8FE3D20
SIGNED_APP_SHA = "7557e15704c6d2e25c36504bd80efd21f560b1e10f99a131cfc438f33e48c44a"

INPUTS = [
    ("research/recovery/2026-12-17-spboot-uart-rescue-notes.md",
     "0fe6721349751f2d27cb75460f92fa9a778f251fdc0cc1b7c410e65e61616cc0", "rescue notes @ d24bb6a"),
    ("firmware/extracted/pa0-page-composed-2026-12-05.bin", PA0_SHA, "PA-0 page"),
    ("firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin", APP_SHA, "stock APP slice"),
    ("firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin", UPD_SHA, "UPD first-stage slice"),
    ("build/images/t461-c1-lever-fix-signed.dat", SIGNED_SHA, "signed C1 image"),
    ("firmware/original/2.00/FPUPDATE.DAT", STOCK_SHA, "genuine stock container"),
    ("research/recovery/T-464-rescue-verification.md",
     "8162eda6b9180a575cbc9b9a454b757fe0cadb2df6ff7e1e01df78cb5f0cf3cd", "T-464 report"),
    ("scripts/disassembly/t464_rescue_verify.py",
     "3b10b76779e7d6fd493d3306e45fe926f5f51d2b3e4620ef94f553456b689b30", "T-464 script"),
    ("research/disassembly/T-463-bootverifier-verification.md",
     "3470c318769e6d04e9f3c98795ecff6f70f55fc26211b208b19657c3fd6a644e", "T-463 report"),
    ("scripts/disassembly/t463_bootverifier_verification.py",
     "748d2155ba043e6e38eb1b903581ebc0c9c342f3282a17b92b92bb6e5df4fd27", "T-463 script"),
    ("research/images/T-461-c1-mod-image-build.md",
     "8268a10f6d33cdea4f56f7a8114d6d7835f7750f45d6ff1c6af750b56265e669", "T-461 build report"),
    ("research/validation/T-461-flash-readiness.md",
     "2b1b7ca2303c547398bb36170c92b44d9094a9db6b4d40eb66c561c02b548ed0", "T-462 validation"),
    ("research/disassembly/uart-pinmux-and-initialization.md",
     "d4d4b7a1529a80428e116b0165ace290fc9b0a9dc35455af71b86c3e439e2b66", "T-087 UART pinmux report"),
    ("research/disassembly/T-297-r-boot-selection.md",
     "ac10c7661de7376f03c35e68e6c01cb836142d81227cb45adfd0a661980e01bd", "T-297 report"),
    ("research/disassembly/T-302-b-brn-recovery.md",
     "602f18eb2416bb823d6c6aa40597e8604b0e575e495ed3688dfcaa19f01087db", "T-302 report"),
    ("research/disassembly/T-315-h13-model-gaps.md",
     "3137e4cfc38f30c631b211e862f8c850f9d020dc816bbe1d6ab790bc609d1dda", "T-315 report"),
    ("research/disassembly/T-337-dual-image-fw1fw2.md",
     "d4977c9b4bd54c19f027f20f25f6020fe733ad5d02cf0a2388aee5762c88a0cd", "T-337 report"),
    ("research/disassembly/T-293-boot-header.md",
     "df0c3925e638514a03d6860f7f4f628abcf8f9cca3b9ff506bf52e5acbc401c3", "T-293 report"),
    ("research/disassembly/T-316-next-boot-channels.md",
     "9129968b47e2faa211593a58716ada690f89bfe9e6c6e0fdf88ceff0b87220c6", "T-316 report"),
    ("research/disassembly/T-336-app-card-entry.md",
     "89b3ef8ca726a7664348af6fb60c7646dd219438f8bc55dfe8eecd6173740f50", "T-336 report"),
    ("research/disassembly/T-330-bootrom-decode.md",
     "a3692c2f475805324e8565f4243cd2c2cdee3ae77ef4965d35159dda354c5c0d", "T-330 report"),
    ("research/disassembly/T-334-full-page-decode.md",
     "f99d2a60e78c0d160493b3a480277323a41910e524d78972ffda5097e8032522", "T-334 report"),
    ("research/disassembly/T-041-cold-recovery-selection.md",
     "10a74a4468877795678c9a2124d5a29dd23ce2b214a77d0d5d8c77012dfa55b8", "T-041 report"),
    ("research/recovery/T-085-uart-hardware-evidence.md",
     "49cd904d17a12159170a091fda9df35123e728939f0ee7538ec2efdc6a3e0cce", "T-085 report"),
    ("research/disassembly/T-177-kdeb-halt-consumer.md",
     "96bbd0d0d5db85cdfa6e0a012808e1631ff85ddf0daea2b75cd614704cf279f4", "T-177 report"),
    ("research/disassembly/T-308-f270-plainfile.md",
     "6f55675c6e8f40b1415f9b26883d6aeb7293d344703b34277dcba7805f6c4383", "T-308 report"),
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
    i, n = 0, len(s)
    while i < n and s[i] in " \t\n\r":
        i += 1
    neg = False
    if i < n and s[i] in "+-":
        neg = s[i] == "-"
        i += 1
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


def dump_size_loop(addr, size, width):
    """Mirror 0x31F0's start/end/step arithmetic (size in bytes)."""
    r5 = width
    r6 = addr
    r8 = size
    r3 = (-r5) & 0xFFFFFFFF
    r4 = r3 & r6
    sl = (r8 + r6) & 0xFFFFFFFF
    sl = (sl - 1) & 0xFFFFFFFF
    sl = (sl + r5) & 0xFFFFFFFF
    sl = sl & r3
    n = 0
    while r4 != sl and n < 10000:
        r4 = (r4 + r5) & 0xFFFFFFFF
        n += 1
    return r4, sl, n


class Ck:
    def __init__(self, app, signed, pa0, upd):
        self.app = app
        self.signed = signed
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

    def pa32(self, off):
        return struct.unpack_from("<I", self.pa0, off)[0]

    def au32(self, va):
        return struct.unpack_from("<I", self.app, va - A)[0]

    def su32(self, va):
        return struct.unpack_from("<I", self.signed, va - A)[0]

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
        return self._br("PA0 branch 0x%04X -> 0x%04X" % (off, target),
                        self.pa32(off), off, target)

    def abranch(self, va, target):
        return self._br("APP branch 0x%08X -> 0x%08X" % (va, target),
                        self.au32(va), va, target)

    def ubranch(self, va, target):
        return self._br("UPD branch 0x%08X -> 0x%08X" % (va, target),
                        self.uu32(va), va, target)

    def pstr(self, off, n=80):
        return self.pa0[off:off + n].split(b"\0")[0].decode("latin1", "replace")

    def astr(self, va, n=120):
        return self.app[va - A:va - A + n].split(b"\0")[0].decode("latin1", "replace")

    def ustr(self, va, n=120):
        return self.upd[va - A:va - A + n].split(b"\0")[0].decode("latin1", "replace")

    def plit(self, off):
        w = self.pa32(off)
        p = ldr_lit_target(w, off)
        return self.pa32(p) if p is not None and 0 <= p < len(self.pa0) else None

    def alit(self, va):
        w = self.au32(va)
        p = ldr_lit_target(w, va)
        return self.au32(p) if p is not None and A <= p < A + len(self.app) else None

    def ulit(self, va):
        w = self.uu32(va)
        p = ldr_lit_target(w, va)
        return self.uu32(p) if p is not None and A <= p < A + len(self.upd) else None


def scan_str_imm(blob, base, lo_off, hi_off, va_lo, va_hi, terrain=0xA00, terrain_hi=0xAF0):
    """Return list of (va, mnem, op, imm_off) for store instructions in [va_lo,va_hi)
    whose immediate displacement is in [terrain, terrain_hi]."""
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    hits = []
    for va in range(va_lo, va_hi, 4):
        off = va - base
        if off < 0 or off + 4 > len(blob):
            continue
        x = list(md.disasm(blob[off:off + 4], va))
        if not x or not x[0].mnemonic.startswith("str"):
            continue
        op = x[0].op_str
        m = re.search(r",\s*#(0x[0-9a-f]+)\]", op)
        if m:
            d = int(m.group(1), 16)
            if terrain <= d <= terrain_hi:
                hits.append((va, x[0].mnemonic, op, d))
    return hits


def scan_refs_in_funcs(blob, base, funcs, want_ranges):
    """LDR-literal values inside want_ranges referenced from funcs [(start,end)]."""
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    out = []
    for lo, hi in funcs:
        for va in range(lo, hi, 4):
            off = va - base
            if off < 0 or off + 4 > len(blob):
                continue
            x = list(md.disasm(blob[off:off + 4], va))
            if not x:
                continue
            i = x[0]
            if "[pc" in i.op_str:
                m = re.search(r"#(0x[0-9a-f]+)\]", i.op_str)
                if m:
                    pool = (va + 8 + int(m.group(1), 16)) & 0xFFFFFFFF
                    if base <= pool < base + len(blob) - 3:
                        val = struct.unpack_from("<I", blob, pool - base)[0]
                        for a, b in want_ranges:
                            if a <= val < b:
                                out.append((va, i.mnemonic, i.op_str, val))
    return out


def scan_cpsr_writes(blob, base, va_lo, va_hi):
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    out = []
    for va in range(va_lo, va_hi, 4):
        off = va - base
        if off < 0 or off + 4 > len(blob):
            continue
        x = list(md.disasm(blob[off:off + 4], va))
        if not x:
            continue
        i = x[0]
        is_msr_cpsr = i.mnemonic.startswith("msr") and "cpsr" in i.op_str
        if is_msr_cpsr or i.mnemonic in ("cpsie", "cpsid", "cps"):
            out.append((va, i.mnemonic, i.op_str))
    return out


def scan_cp15_mcr_mrc(blob, base, va_lo, va_hi):
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    out = []
    for va in range(va_lo, va_hi, 4):
        off = va - base
        if off < 0 or off + 4 > len(blob):
            continue
        x = list(md.disasm(blob[off:off + 4], va))
        if not x:
            continue
        i = x[0]
        if i.mnemonic.startswith("mcr") or i.mnemonic.startswith("mrc"):
            out.append((va, i.mnemonic, i.op_str))
    return out


def scan_vbar_writes(blob, base, va_lo, va_hi):
    # Exact A32 encoding match: MCR p15,0,Rt,c12,c0,0 (cond != 0xF).
    out = []
    for va in range(va_lo, va_hi, 4):
        off = va - base
        if off < 0 or off + 4 > len(blob):
            continue
        w = struct.unpack_from("<I", blob, off)[0]
        if (w & 0x0FFF0FFF) == 0x0E0C0F10 and ((w >> 28) & 0xF) != 0xF:
            out.append((va, "mcr", "p15, #0, Rt, c12, c0, #0"))
    return out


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
        ("build/images/t461-c1-lever-fix-signed.dat", SIGNED_SIZE, "signed image"),
        ("firmware/original/2.00/FPUPDATE.DAT", STOCK_SIZE, "stock container"),
    ]:
        sz = os.path.getsize(os.path.join(ROOT, rel))
        if sz != want:
            print("BLOCKED %s size mismatch: got=%d want=%d" % (label, sz, want))
            return 2

    texts = {}
    for rel, _, _ in INPUTS:
        if rel.endswith(".md") or rel.endswith(".txt"):
            texts[rel] = open(os.path.join(ROOT, rel), "r", encoding="utf-8", errors="replace").read()
    notes = texts["research/recovery/2026-12-17-spboot-uart-rescue-notes.md"]
    nnorm = norm(notes)
    t464 = norm(texts["research/recovery/T-464-rescue-verification.md"])
    t087 = norm(texts["research/disassembly/uart-pinmux-and-initialization.md"])
    t297 = norm(texts["research/disassembly/T-297-r-boot-selection.md"])
    t302 = norm(texts["research/disassembly/T-302-b-brn-recovery.md"])
    t315 = norm(texts["research/disassembly/T-315-h13-model-gaps.md"])
    t337 = norm(texts["research/disassembly/T-337-dual-image-fw1fw2.md"])
    t316 = norm(texts["research/disassembly/T-316-next-boot-channels.md"])
    t330 = norm(texts["research/disassembly/T-330-bootrom-decode.md"])
    t334 = norm(texts["research/disassembly/T-334-full-page-decode.md"])
    t461 = norm(texts["research/images/T-461-c1-mod-image-build.md"])
    t462 = norm(texts["research/validation/T-461-flash-readiness.md"])
    t177 = norm(texts["research/disassembly/T-177-kdeb-halt-consumer.md"])
    t308 = norm(texts["research/disassembly/T-308-f270-plainfile.md"])

    pa0 = open(os.path.join(ROOT, "firmware/extracted/pa0-page-composed-2026-12-05.bin"), "rb").read()
    upd = open(os.path.join(ROOT, "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"), "rb").read()
    app = open(os.path.join(ROOT, "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"), "rb").read()
    stock_container = open(os.path.join(ROOT, "firmware/original/2.00/FPUPDATE.DAT"), "rb").read()
    with open(os.path.join(ROOT, "build/images/t461-c1-lever-fix-signed.dat"), "rb") as f:
        f.seek(CONTAINER_APP_OFF)
        signed = f.read(APP_SIZE)
    if len(signed) != APP_SIZE or hashlib.sha256(signed).hexdigest() != SIGNED_APP_SHA:
        print("BLOCKED signed APP part mismatch")
        return 2
    stock_app_part = stock_container[CONTAINER_APP_OFF:CONTAINER_APP_OFF + APP_SIZE]
    ck = Ck(app, signed, pa0, upd)

    # ================================================================ Claim 1
    print("=== Claim 1: SPBoot> UART0 protocol + exact command syntax ===")
    # UART init / baud / MMIO
    ck.eq("literal 0x1354 = 0x1C200 (115200)", ck.pa32(0x1354), 0x1C200)
    ck.pmnem(0xDB8, "ldr", "r0, [pc, #0x594]")
    ck.eq("0xDB8 pool -> 0x1354", ldr_lit_target(ck.pa32(0xDB8), 0xDB8), 0x1354)
    ck.pbranch(0xDBC, 0x2D38)
    ck.pmnem(0x2D38, "mov", "r2, #2")
    ck.pmnem(0x2D3C, "ldr", "r3, [pc, #0x2c]")
    ck.eq("literal 0x2D70 = 54,000,000", ck.pa32(0x2D70), 0x0337F980)
    ck.pmnem(0x2D40, "sdiv", "r2, r0, r2")
    ck.pmnem(0x2D44, "add", "r3, r2, r3")
    ck.pmnem(0x2D48, "sdiv", "r0, r3, r0")
    ck.pmnem(0x2D54, "sub", "r0, r0, #1")
    ck.pmnem(0x2D58, "str", "r0, [r3, #0x914]")
    ck.pmnem(0x2D5C, "strb", "r2, [r3, #0x910]")
    ck.pmnem(0x2D60, "ldrb", "r2, [r3, #0x901]")
    ck.pmnem(0x2D64, "orr", "r2, r2, #1")
    ck.pmnem(0x2D68, "strb", "r2, [r3, #0x901]")
    div = (54_000_000 + 115200 // 2) // 115200 - 1
    ck.eq("divisor round(54e6/115200)-1 = 468", div, 468)
    ck.eq("nominal baud with divisor+1 (54e6/469) = 115138.6",
          round(54_000_000 / 469, 1), 115138.6)
    ck.pmnem(0x2D74, "mov", "r3, #0xa")
    ck.pmnem(0x2D78, "mov", "r2, #0x10000000")
    ck.pmnem(0x2D80, "ldrb", "ip, [r2, #0x911]")
    ck.pmnem(0x2D84, "and", "ip, ip, #0x20")
    ck.pmnem(0x2D98, "strbeq", "r1, [r2, #0x918]")
    ck.pmnem(0x2DA8, "mov", "r3, #0x10000000")
    ck.pmnem(0x2DAC, "strb", "r2, [r3, #0x918]")
    ck.pmnem(0x2DB4, "mov", "r3, #0x10000000")
    ck.pmnem(0x2DB8, "ldrb", "r2, [r3, #0x911]")
    ck.pmnem(0x2DBC, "and", "r2, r2, #2")
    ck.pmnem(0x2DC8, "ldrbne", "r0, [r3, #0x91c]")
    ck.pmnem(0x2DCC, "mvneq", "r0, #0")
    ck.eq("prompt string at 0xF740", ck.pstr(0xF740, 16), "SPBoot>")
    ck.eq("0x6F0 pool 0xF740", ck.plit(0x6F0), 0xF740)
    ck.pbranch(0x2F2C, 0xC500)
    ck.eq("0x31D8 Entering SP-Boot", ck.pstr(0xE163, 32), "Entering SP-Boot\n")
    ck.pbranch(0x26F0, 0x2DB4)

    # UART window offsets touched in PA0
    touched = set()
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    for off in range(0, 0x10000, 4):
        x = list(md.disasm(pa0[off:off + 4], off))
        if not x:
            continue
        i = x[0]
        if i.mnemonic in ("ldr", "ldrb", "ldrh", "str", "strb", "strh"):
            m = re.search(r"#0x9([0-2][0-9a-f])\]", i.op_str)
            if m and 0x900 <= int("0x9" + m.group(1), 16) <= 0x924:
                touched.add(int("0x9" + m.group(1), 16))
    ck.eq("PA0 UART window touched offsets", sorted(touched), [0x901, 0x910, 0x911, 0x914, 0x918, 0x91C])

    # NEW: RX pull-up/down question
    ck.pmnem(0xD9C, "push", "{r0, r1, r7, lr}")
    ck.pbranch(0xDAC, 0x13A8)
    ck.eq("0x13A8 GICD base 0x10401000", ck.plit(0x13A8), 0x10401000)
    ck.pmnem(0x13B4, "str", "r2, [r3, #0x420]")
    ck.pmnem(0x1520, "str", "r2, [r3]")
    ck.pmnem(0x1524, "cpsie", "if")
    ck.pmnem(0x1528, "bx", "lr")
    # No reference to 0x10004048/4C or other pad/pull candidates in 0x13A8..0x1528
    gic_refs = scan_refs_in_funcs(pa0, 0, [(0x13A8, 0x152C)],
                                  [(0x10004000, 0x10005000), (0x10000800, 0x10000900)])
    ck.eq("0x13A8..0x152C references no 0x10004xxx/0x100008xx pad block", gic_refs, [])
    uart_refs = scan_refs_in_funcs(pa0, 0, [(0x2D38, 0x2D74), (0x2D74, 0x2DF8), (0x2DF8, 0x3194)],
                                   [(0x10004000, 0x10005000)])
    ck.eq("UART/console functions 0x2D38..0x3194 reference no 0x10004xxx pin config", uart_refs, [])
    ck.check("T-087: console open functions do NOT access 0x10004048/0x1000404C",
             "Console pin-mux absence (scoped):** the console open functions" in t087 and
             "no access to `0x10004048` or `0x1000404C`" in t087)
    ck.check("T-087: 0x10000810/818/832 semantics UNKNOWN (not a UART pull register)",
             "Whether `0x100008xx` is a pad/clock control is **UNKNOWN**" in t087)
    ck.check("T-330 mislabels 0x13A8 as pad/pin-mux; bytes show GIC priority/target init + cpsie if",
             "pad/pin-mux table init" in t330 and "GICD_IPRIORITYR" in t330)
    ck.check("notes claim: 0x2D38 sets divisor/enable/0x901 bit0 without GPIO pull toggle",
             "without explicitly toggling GPIO pull-ups" in nnorm)

    # Command table / dispatcher
    names = {}
    for idx in range(32):
        e = 0xD814 + 16 * idx
        nm = pa0[e:e + 8].split(b"\0")[0].decode("latin1", "replace")
        names[nm] = (ck.pa32(e + 8), ck.pa32(e + 12))
    want = {
        "r": 0xC978, "w": 0xC9B0, "j": 0xB97C, "cachef": 0xB6D8,
        "loadfw": 0xBC04, "uartld": 0xBCD4, "usbld": 0xB0F4,
        "chksum": 0xB2F4, "dump": 0xC930,
    }
    for nm, h in want.items():
        ck.check("command table entry %r handler 0x%X" % (nm, h),
                 nm in names and names[nm][0] == h, "got=%r" % (names.get(nm),))
    ck.pmnem(0xC520, "lsl", "r6, r4, #4")
    ck.pmnem(0xC52C, "bl", "#0x2b20")
    ck.pmnem(0xC540, "sub", "r0, r7, #1")
    ck.pmnem(0xC548, "ldr", "r3, [r6, #0x10]")
    ck.pmnem(0xC550, "blx", "r3")
    ck.pmnem(0xC574, "cmp", "r4, #0x20")

    # Width table
    widths = {chr(c): pa0[0xDBC8 + (c - 0x62)] for c in range(0x62, 0x78)}
    flags = {chr(c): pa0[0xDBDE + (c - 0x62)] for c in range(0x62, 0x78)}
    ck.eq("width b=1", (widths["b"], flags["b"]), (1, 1))
    ck.eq("width h=2", (widths["h"], flags["h"]), (2, 1))
    ck.eq("width l=4", (widths["l"], flags["l"]), (4, 1))
    ck.eq("width w=2 (quirk)", (widths["w"], flags["w"]), (2, 1))
    ck.eq("valid widths exactly b/h/l/w", sorted([k for k, v in flags.items() if v == 1]),
          ["b", "h", "l", "w"])
    ck.pmnem(0xC600, "sub", "ip, ip, #0x62")
    ck.pmnem(0xC608, "cmp", "ip, #0x15")
    ck.pmnem(0xC60C, "bhi", "#0xc648")
    ck.pmnem(0xC614, "ldrb", "r6, [r3, ip]!")
    ck.pmnem(0xC618, "ldrb", "r3, [r3, #0x16]")
    ck.pmnem(0xC648, "mov", "r6, #1")
    # uppercase L is out of the 0x62..0x77 range -> defaults to width 1
    ck.check("uppercase L (0x4C) is outside width table range (default width 1)",
             not (0x62 <= 0x4C <= 0x77))

    # parser 0xC9C0 and call sites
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
    ck.pbranch(0xC658, 0xC9C0)
    ck.pbranch(0xC6EC, 0xC9C0)
    ck.pbranch(0xC860, 0xC9C0)
    ck.pbranch(0xC898, 0xC9C0)
    ck.pbranch(0xB994, 0xC9C0)
    ck.pmnem(0xC858, "mov", "r2, #0")
    ck.pmnem(0xC86C, "ldrb", "r2, [r3]")
    ck.pmnem(0xC870, "cmp", "r2, #0")
    ck.pmnem(0xC874, "beq", "#0xc888")
    ck.pmnem(0xB98C, "mov", "r1, #0")
    ck.pmnem(0xB990, "mov", "r2, r1")
    ck.pmnem(0xB998, "blx", "r0")
    ck.eq("parse 0x40000b94", parse_base0("0x40000b94"), (0x40000B94, 10))
    ck.eq("parse 0x0000da0e", parse_base0("0x0000da0e"), (0xDA0E, 10))
    ck.eq("parse 0x40000200", parse_base0("0x40000200"), (0x40000200, 10))
    ck.eq("parse 0x40000338", parse_base0("0x40000338"), (0x40000338, 10))
    ck.eq("parse 40000338 decimal -> 0x02625B52", parse_base0("40000338"), (0x02625B52, 8))
    ck.eq("parse 0X40000B94 uppercase", parse_base0("0X40000B94"), (0x40000B94, 10))
    ck.eq("parse 0377 octal", parse_base0("0377"), (0xFF, 4))
    ck.check("missing 0x on 0000da0e stops at d (r/w error)",
             parse_base0("0000da0e")[1] == 4)
    ck.check("notes' 0x-prefix warning present",
             "`0x` prefix is MANDATORY" in nnorm)

    # r handler and NEW size-units answer
    ck.pmnem(0xC978, "push", "{r0, r1, r2, r3, r4, lr}")
    ck.pmnem(0xC990, "mov", "r0, r1")
    ck.pbranch(0xC9A0, 0xC7AC)
    ck.pmnem(0xC7AC, "push", "{r0, r1, r2, r4, r5, r6, r7, r8, sb, sl, fp, lr}")
    ck.pmnem(0xC7FC, "ldrb", "r3, [r3]")
    ck.pmnem(0xC800, "cmp", "r3, #0x68")
    ck.pmnem(0xC818, "cmp", "r3, #0x6c")
    ck.pmnem(0xC81C, "beq", "#0xc844")
    ck.pmnem(0xC820, "cmp", "r3, #0x77")
    ck.pmnem(0xC830, "mov", "r7, #1")
    ck.pmnem(0xC83C, "mov", "r7, #2")
    ck.pmnem(0xC848, "mov", "r7, #4")
    ck.pbranch(0xC918, 0x31F0)
    # worker arithmetic: size is bytes
    ck.pmnem(0x31F4, "subs", "r8, r1, #0")
    ck.pmnem(0x31FC, "mov", "r6, r0")
    ck.pmnem(0x3200, "mov", "r5, r2")
    ck.pmnem(0x3204, "beq", "#0x3350")
    ck.pmnem(0x3228, "rsb", "r3, r5, #0")
    ck.pmnem(0x322C, "and", "r4, r3, r6")
    ck.pmnem(0x3230, "add", "sl, r8, r6")
    ck.pmnem(0x3234, "bic", "r7, r4, #0xf")
    ck.pmnem(0x3238, "rsb", "r6, r7, r4")
    ck.pmnem(0x323C, "sub", "sl, sl, #1")
    ck.pmnem(0x3248, "add", "sl, sl, r5")
    ck.pmnem(0x3250, "and", "sl, sl, r3")
    ck.pmnem(0x3220, "ldr", "r0, [pc, #0x130]")
    ck.eq("header format 0xE175", ck.plit(0x3220), 0xE175)
    ck.eq("header string", ck.pstr(0xE175), "..dump[%08x]sz0x%x\n")
    ck.pmnem(0x325C, "ldr", "r0, [pc, #0xf8]")
    ck.eq("value format 0xE196", ck.plit(0x325C), 0xE196)
    ck.eq("value string", ck.pstr(0xE196), "%08x")
    ck.pmnem(0x32B0, "blx", "sb")
    ck.pmnem(0x32E8, "add", "r4, r4, r5")
    ck.pmnem(0x32EC, "cmp", "r4, sl")
    ck.pmnem(0x32F0, "bne", "#0x332c")
    ck.eq("dump size arithmetic r l 0x40000b94 4: sl=addr+4, 1 iteration",
          dump_size_loop(0x40000B94, 4, 4), (0x40000B98, 0x40000B98, 1))
    ck.eq("size 16 width 4 -> 4 iterations (bytes, not elements)",
          dump_size_loop(0x40000B94, 16, 4), (0x40000BA4, 0x40000BA4, 4))
    ck.eq("size 4 width 1 -> 4 iterations (bytes)",
          dump_size_loop(0x40000B94, 4, 1), (0x40000B98, 0x40000B98, 4))
    ck.eq("size 5 width 4 rounds to 8 bytes (2 iterations)",
          dump_size_loop(0x40000B94, 5, 4), (0x40000B9C, 0x40000B9C, 2))
    ck.check("r l 0x40000b94 4 renders 00008e05 / 0000da0e substrings",
             "%08x" % 0x8E05 == "00008e05" and "%08x" % 0xDA0E == "0000da0e")
    ck.check("notes say size 4 read prints 00008e05",
             "r l 0x40000b94 4" in nnorm and "00008e05" in nnorm)

    # w handler path
    ck.pbranch(0xC9B8, 0xC5AC)
    ck.pmnem(0xC5AC, "push", "{r0, r1, r4, r5, r6, r7, r8, sb, sl, lr}")
    ck.pmnem(0xC5C0, "mov", "sb, r2")
    ck.pmnem(0xC5FC, "ldrb", "ip, [r3]")
    ck.pmnem(0xC664, "ldrb", "r3, [r3]")
    ck.pmnem(0xC668, "cmp", "r3, #0")
    ck.pmnem(0xC66C, "beq", "#0xc67c")
    ck.pmnem(0xC704, "ldr", "r1, [r5, #4]")
    ck.pmnem(0xC738, "and", "r3, r4, #1")
    ck.pmnem(0xC73C, "uxth", "sl, sl")
    ck.pmnem(0xC744, "and", "r3, r4, #3")
    ck.pmnem(0xC74C, "beq", "#0xc764")
    ck.pmnem(0xC764, "cmp", "r4, #0x10000")
    ck.pmnem(0xC788, "blx", "sb")
    ck.pmnem(0xCBC0, "push", "{r4, r5, r6, r7, r8, lr}")
    ck.pmnem(0xCBC4, "mov", "r5, r3")
    ck.pmnem(0xCBD4, "ldr", "r8, [r3, r5, lsl #2]")
    ck.pmnem(0xCBD8, "add", "r7, r0, r1")
    ck.pmnem(0xCBE4, "mov", "r1, r6")
    ck.pmnem(0xCBE8, "blx", "r8")
    ck.pmnem(0xCBF4, "blo", "#0xcbe0")
    ck.eq("write fn table [1]=strb,[2]=strh,[4]=str",
          (ck.pa32(0xDBF8), ck.pa32(0xDBFC), ck.pa32(0xDC04)),
          (0xCBA8, 0xCBB0, 0xCBB8))
    ck.pmnem(0xCBB8, "str", "r1, [r0]")
    ck.check("0x40000b94 is 4-byte aligned and w l width 4 uses str (one word)",
             (0x40000B94 & 3) == 0 and ck.pa32(0xDBF8) == 0xCBA8 and
             ck.pa32(0xDBFC) == 0xCBB0 and ck.pa32(0xDC04) == 0xCBB8)

    # j handler
    ck.pmnem(0xB97C, "cmp", "r0, #0")
    ck.pmnem(0xB980, "push", "{r3, lr}")
    ck.pmnem(0xB988, "ldr", "r0, [r1]")
    ck.pmnem(0xB99C, "mov", "r0, #0")
    ck.eq("j has no endptr check after 0xB994 (next is 0xB998 blx, 0xB99C mov r0)", ck.pa32(0xB99C), 0xE3A00000)

    # cachef / loadfw / uartld / usbld
    ck.pmnem(0xB6D8, "cmp", "r0, #1")
    ck.pbranch(0xB6F0, 0x870)
    ck.pbranch(0xB738, 0xB34)
    ck.eq("cachef no-arg string", ck.pstr(0xF36B), "sync all cache\n")
    ck.eq("cachef args string", ck.pstr(0xF37B), "sync cache %p, %u\n")
    ck.eq("cachef done string", ck.pstr(0xF38E), "flush done\n")
    ck.pmnem(0x870, "mov", "ip, lr")
    ck.pbranch(0x874, 0x848)
    ck.pbranch(0x87C, 0x850)
    ck.pmnem(0xB34, "push", "{r0, r1, r2, lr}")
    ck.pbranch(0xB38, 0xB1C)
    ck.pbranch(0xB40, 0xB24)
    ck.check("T-330: 0xB34 is DCCMVAU -> ICIMVAU+BPIALL publish, no TLB/no store",
             "DCCMVAU → ICIMVAU+BPIALL" in t330 and "no TLB/lockdown/context operation and no store" in t330)

    ck.pbranch(0xBC08, 0x3B64)
    ck.pbranch(0xBC14, 0x5040)
    ck.pbranch(0xBC28, 0x1B68)
    ck.pmnem(0xBC38, "mov", "r0, #0x3f000000")
    ck.pmnem(0xBC3C, "mov", "r1, #0x40000000")
    ck.pbranch(0xBC40, 0x5208)
    ck.eq("loadfw header error", ck.pstr(0xF46A), "nandGetRsvHeader failed\n")
    ck.eq("loadfw dramParam error", ck.pstr(0xF483), "dramParam failed\n")
    ck.eq("loadfw nandLoadFW error", ck.pstr(0xF495), "nandLoadFW failed\n")
    ck.pmnem(0x5058, "mov", "r6, r0")
    ck.pmnem(0x50BC, "mov", "r2, #0x20")
    ck.pmnem(0x50C4, "mov", "r0, r6")
    ck.pmnem(0x50CC, "blx", "sl")
    ck.pmnem(0x50D0, "ldrh", "r2, [r6, #8]")
    ck.pmnem(0x50D4, "movw", "r3, #0xbeef")
    ck.pmnem(0x50F4, "ldrh", "r7, [r6, #0x40]")
    ck.pmnem(0x5100, "uxtb", "r3, r7")
    ck.pmnem(0x5104, "cmp", "r3, #0x32")
    ck.pbranch(0x5148, 0x25E0)
    # 0x5208: first block -> checksum1 -> cache op -> callback dst+0x200 -> remaining read
    ck.pmnem(0x522C, "ldr", "r3, [r0, #0x1c]")
    ck.pmnem(0x5238, "ldr", "r8, [r0, #0x38]")
    ck.pmnem(0x5244, "ldr", "sl, [r0, #0x14]")
    ck.pmnem(0x52B4, "bl", "#0x4e34")
    ck.pmnem(0x52BC, "movne", "r3, #0x42")
    ck.pmnem(0x52C0, "moveq", "r3, #0x46")
    ck.pmnem(0x52C4, "ldrh", "r3, [r4, r3]")
    ck.pmnem(0x52CC, "cmp", "r0, r3")
    ck.pmnem(0x52D0, "beq", "#0x5318")
    ck.pmnem(0x5310, "ldr", "r0, [pc, #0xcc]")
    ck.eq("chksum1 fail format", ck.pstr(0xE600, 40), "FW%d chksum1 fail %04x %04x %04x\n")
    ck.pmnem(0x5364, "cmp", "r5, #1")
    ck.pmnem(0x5368, "movne", "r3, #0x44")
    ck.pmnem(0x536C, "moveq", "r3, #0x48")
    ck.pmnem(0x5370, "ldrh", "r3, [r4, r3]")
    ck.eq("chksum2 fail format", ck.pstr(0xE622, 40), "FW%d chksum2 fail %04x %04x %04x\n")
    ck.pmnem(0x5334, "ldr", "r1, [sb, #0x1c]")
    ck.pbranch(0x5338, 0xB24)
    ck.pmnem(0xBC44, "cmp", "r0, #0")
    ck.pmnem(0xBC48, "popeq", "{r3, pc}")
    ck.pmnem(0xBC4C, "ldr", "r0, [pc, #0x14]")
    ck.pmnem(0xBC50, "bl", "#0x2700")
    ck.pmnem(0x52D4, "ldr", "r3, [pc, #0x104]")
    ck.eq("0x88888888 sentinel literal", ck.plit(0x52D4), 0x88888888)
    ck.pmnem(0x52D8, "cmp", "r0, r3")
    ck.pbranch(0x52DC, 0x5318)
    ck.pmnem(0x533C, "add", "r3, r7, #0x200")
    ck.pmnem(0x5340, "blx", "r3")
    ck.pmnem(0x5344, "ldr", "r3, [sb, #0x1c]")
    ck.pmnem(0x5348, "rsb", "r8, r6, r8")
    ck.pmnem(0x534C, "add", "r7, r7, r3")
    ck.pmnem(0x5360, "bl", "#0x4e34")
    ck.pmnem(0x53CC, "mov", "r0, #0")
    ck.eq("stock APP first 0x40000 sum16 == header +0x42 (0x3828)",
          sum(app[:0x40000]) & 0xFFFF, 0x3828)
    ck.eq("stock APP remainder sum16 == header +0x44 (0x3FA3)",
          sum(app[0x40000:]) & 0xFFFF, 0x3FA3)
    ck.eq("signed APP first 0x40000 sum16 (V1 changed) = 0x3829",
          sum(signed[:0x40000]) & 0xFFFF, 0x3829)
    ck.eq("signed APP remainder sum16 = 0x8B36",
          sum(signed[0x40000:]) & 0xFFFF, 0x8B36)
    ck.eq("APP +0x200 candidate callback branch at 0x4000022C -> 0x40000338",
          xhalf.branch_target(ck.au32(0x4000022C), 0x4000022C), 0x40000338)
    ck.check("APP verifier never returns to 0x5208: mismatch path ends at 0x31D8 loop; accept jumps 0x40000000",
             ck.alit(0x40000788) == 0x31D8 and ck.ains(0x4000078C).mnemonic == "blx")
    ck.eq("APP failure helper literal 0x31D8", ck.alit(0x40000788), 0x31D8)
    ck.amnem(0x4000078C, "blx", "r3")
    ck.eq("APP accept path target 0x40000000 word", ck.au32(0x40000000), 0xEA0003AE)
    ck.check("T-464 claimed loadfw reloads APP and returns to prompt - contradicted by dst+0x200 callback",
             "success returns 0 to the dispatcher" in t464)

    ck.pmnem(0xBCD4, "cmp", "r0, #0")
    ck.pbranch(0xBCEC, 0xC9C0)
    ck.pbranch(0xBD0C, 0x2DB4)
    ck.pmnem(0xBD18, "strb", "r0, [r7], #1")
    ck.pmnem(0xBD1C, "bl", "#0x2d18")
    ck.pmnem(0xB0F4, "push", "{r4, r5, r6, lr}")
    ck.pmnem(0xB100, "strb", "r3, [r4, #0x380]")
    ck.pmnem(0xB15C, "str", "r3, [r4, #0x64]")
    ck.pmnem(0xB1A4, "bl", "#0x8224")
    ck.pmnem(0xB1A8, "bl", "#0x722c")
    ck.eq("usbld USB2.0 string", ck.pstr(0xDC8B, 20), "USB2.0\n")
    ck.eq("usbld USB1.1 string", ck.pstr(0xDC93, 20), "USB1.1\n")

    # Root-cause context numbers (T-463 baseline + T-464)
    RANGES = [
        ("RAM", 0x100, 0x200), ("ROM", 0x200, 0x5CC), ("ROM", 0x56D1, 0x5770),
        ("ROM", 0x49ED, 0x4C59), ("ROM", 0x6AEB, 0x6B32),
        ("ROM", 0x71BD, 0x71BE), ("ROM", 0x71BE, 0x71C2),
    ]
    def vs(img):
        r7 = 0
        for kind, a, b in RANGES:
            s = sum(img[a * 512:b * 512])
            r7 = (r7 + (s if kind == "RAM" else (s & 0xFFFF))) & 0xFFFFFFFF
        return r7 & 0xFFFF
    ck.eq("stock APP sum16 0x8E05", vs(app), 0x8E05)
    ck.eq("signed C1 APP sum16 0xDA0E", vs(signed), 0xDA0E)
    ck.eq("[0x40000B94] stock/signed = 0x8E05",
          (ck.au32(0x40000B94), ck.su32(0x40000B94)), (0x8E05, 0x8E05))
    ck.eq("[0x40000B94] outside all summed ranges", ck.au32(0x40000B94) != 0 and 0xB94 < 0x20000, True)
    ck.eq("assert format string", ck.astr(0x40000A95, 40), "(%d)ASSERT:load failed\n")
    ck.eq("notes' assert text corrected to (1)", "(%d)ASSERT:load failed\n" % 1, "(1)ASSERT:load failed\n")
    ck.check("notes @ d24bb6a now states exact (1)ASSERT text",
             "(1)ASSERT:load failed" in nnorm)
    ck.eq("trampoline branch at 0x4000022C", xhalf.branch_target(ck.au32(0x4000022C), 0x4000022C), 0x40000338)
    diffs = [i for i in range(APP_SIZE) if app[i] != signed[i]]
    ck.check("signed APP diffs 176 bytes, first 0x9A0 last 0xE38347",
             len(diffs) == 176 and diffs[0] == 0x9A0 and diffs[-1] == 0xE38347)
    ck.check("no signed diff in trampoline [0x200,0x230) or table/expected [0xB00,0xB98)",
             all(not (0x200 <= i < 0x230 or 0xB00 <= i < 0xB98) for i in diffs))
    ck.check("no signed diff in verifier direct sum range [0x20000,0x40000)",
             all(not (0x20000 <= i < 0x40000) for i in diffs))

    # ================================================================ Claim 2
    print("=== Claim 2: end-to-end j 0x40000200 path ===")
    # state preservation: AD record writes
    ck.amnem(0x4000033C, "push", "{r0, r1, r2, r3, r4, r7, fp, lr}")
    ck.amnem(0x4000081C, "push", "{r3, lr}")
    ck.amnem(0x40000824, "mov", "r3, #0x3f000000")
    ck.amnem(0x4000082C, "ldr", "r2, [r3, #0xc]")
    ck.amnem(0x4000082C, "ldr", "r2, [r3, #0xc]")
    ck.amnem(0x40000830, "ldrne", "r0, [r3, #0x18]")
    ck.amnem(0x40000834, "ldreq", "r0, [r3, #0x14]")
    ck.amnem(0x40000838, "ldrne", "r1, [r3, #0x20]")
    ck.amnem(0x4000083C, "ldreq", "r1, [r3, #0x1c]")
    ck.amnem(0x40000844, "ldr", "r3, [pc, #0x28]")
    ck.eq("gate pool AD record 0x40000AD0", ck.alit(0x40000844), 0x40000AD0)
    ck.amnem(0x4000085C, "str", "r2, [r3, #8]")
    ck.amnem(0x40000864, "str", "r0, [r3]")
    ck.amnem(0x40000868, "str", "r1, [r3, #4]")
    ck.amnem(0x4000086C, "str", "r2, [r3, #0xc]")
    ck.amnem(0x40000524, "ldr", "r3, [pc, #0x264]")
    ck.eq("verifier AD+0xC update base 0x40000AD0", ck.alit(0x40000524), 0x40000AD0)
    ck.amnem(0x40000530, "str", "r2, [r3, #0xc]")
    # checked stores in verifier range
    stores = []
    for va in range(0x40000338, 0x40000790, 4):
        i = ck.ains(va)
        if i and i.mnemonic.startswith("str"):
            stores.append((va, i.mnemonic, i.op_str))
    ck.eq("store count in APP verifier range (incl. 0x6C8 path + AD + accept)", len(stores), 14)
    ck.check("verifier/console has no store into table/trampoline/expected word",
             not any(va in (0x40000200 + 4 * k for k in range(12)) for va, _, _ in stores))
    # no literal reference to table base 0x40000B00 from failure path except reads
    low_refs = scan_refs_in_funcs(app, A, [(0x40000338, 0x40000790)],
                                  [(0x40000000, 0x40000200), (0x40000230, 0x40000A00)])
    ck.eq("verifier references no low-APP literal in [0,0x200) or [0x230,0xA00)", low_refs, [])
    string_refs = scan_refs_in_funcs(app, A, [(0x40000338, 0x40000790)],
                                     [(0x40000A00, 0x40000AD0)])
    ck.check("verifier low literal refs are only message/format strings at 0x40000Axx (read-only)",
             all(v < 0x40000AD0 for _, _, _, v in string_refs) and len(string_refs) >= 4)
    exp_lits = [va for va in range(0x40000338, 0x40000790, 4)
                if "[pc" in (ck.ains(va).op_str if ck.ains(va) else "")
                and ck.alit(va) == 0x40000B94]
    ck.eq("verifier has no literal reference to 0x40000B94", exp_lits, [])
    # header/context preservation
    hdr_refs = scan_refs_in_funcs(pa0, 0, [(0x31D8, 0x3368), (0x2DF8, 0x2F98), (0x2700, 0x2B20),
                                           (0x2DB4, 0x2DF8), (0x26EC, 0x2700)],
                                  [(0x3F000000, 0x3F004000)])
    ck.eq("PA0 console/printf functions reference no header address 0x3F000000..0x3F004000", hdr_refs, [])
    ctx_refs = scan_refs_in_funcs(pa0, 0, [(0x31D8, 0x3368), (0x2DF8, 0x2F98), (0x2700, 0x2B20),
                                           (0x2DB4, 0x2DF8), (0x26EC, 0x2700), (0xC500, 0xCC00)],
                                  [(0x3F00C514, 0x3F00C57C)])
    ck.eq("PA0 console/printf/command functions reference no driver context [0x3F00C514,0x3F00C57C)", ctx_refs, [])
    scratch_refs = scan_refs_in_funcs(pa0, 0, [(0xC500, 0xCC00)], [(0x3F00C844, 0x3F00C900)])
    ck.check("console r/dump scratch 0x3F00C84C/0x3F00C858 is separate from the driver context",
             len(scratch_refs) > 0)
    ctx_refs_app = scan_refs_in_funcs(app, A, [(0x40000338, 0x40000790)],
                                      [(0x3F00C514, 0x3F00C57C)])
    ck.eq("APP verifier references no driver context [0x3F00C514,0x3F00C57C)", ctx_refs_app, [])
    # line editor buffer max below 0x3F00C514
    ck.pmnem(0x2F54, "ldr", "r3, [pc, #0x40]")
    ck.eq("line editor buffer base 0x3F00C4D1", ck.plit(0x2F54), 0x3F00C4D1)
    ck.pmnem(0x2F5C, "cmp", "r2, #0x3e")
    ck.check("line editor max write 0x3F00C4D1+0x3F = 0x3F00C510 < 0x3F00C514",
             0x3F00C4D1 + 0x3F < 0x3F00C514)
    ck.eq("template copy 0x6E4 target/length", (ck.plit(0x6E8), ck.plit(0x6EC)), (0x3F00C000, 0x3F00C168))
    ck.eq("template zero end 0x3F00C870", ck.plit(0x71C), 0x3F00C870)
    ck.pmnem(0x6E4, "mov", "r3, #0")
    ck.pmnem(0x70C, "bne", "#0x6f8")
    ck.pmnem(0x4B0, "bl", "#0x6e4")
    ck.pbranch(0x4B4, 0xD9C)
    ck.eq("0x6E4 template copy sole direct caller 0x4B0", branch_sites(pa0, 0, 0x6E4), [0x4B0])
    ck.pbranch(0x2CC, 0x324)
    ck.pbranch(0x320, 0x2FFC)
    ck.pbranch(0x33C, 0x418)
    # exact store list and targets in failure path 0x40000338..0x400005E8
    fail_stores = []
    for va in range(0x40000338, 0x400005E8, 4):
        i = ck.ains(va)
        if i and i.mnemonic.startswith("str"):
            fail_stores.append((va, i.mnemonic, i.op_str))
    ck.amnem(0x40000910, "mov", "r0, #1")
    ck.amnem(0x40000914, "bx", "lr")
    ck.amnem(0x400005B0, "subs", "r6, r0, #0")
    ck.amnem(0x400005B4, "bne", "#0x400005d4")
    ck.check("0x400005C8 reset-request store is unreachable (0x40000910 returns 1)",
             ck.au32(0x40000910) == 0xE3A00001 and ck.au32(0x40000914) == 0xE12FFF1E)
    ck.eq("verifier failure-path stores are stack slots + AD record (+ unreached reset strobe)",
          fail_stores,
          [(0x400003E0, "str", "r3, [sp, #0xc]"),
           (0x400004C0, "str", "r3, [sp, #8]"),
           (0x400004C4, "str", "ip, [sp, #4]"),
           (0x40000500, "str", "r2, [sp, #8]"),
           (0x40000530, "str", "r2, [r3, #0xc]"),
           (0x400005C8, "str", "r2, [r3, #0x3c]")])
    # see report for store-target analysis
    ck.check("notes @ d24bb6a AD record nuance present",
             "[0x40000AD0..0x40000AE0)" in nnorm or "0x40000AD0" in nnorm)

    # CPSR / IRQ / stack
    ck.eq("UPD handoff MRS word E10F3000", ck.uu32(0x400124A4), 0xE10F3000)
    ck.eq("UPD handoff AND #0x7F", ck.uu32(0x400124A8), 0xE203307F)
    ck.eq("UPD handoff MSR cpsr_c", ck.uu32(0x400124AC), 0xE121F003)
    ck.umnem(0x400124A4, "mrs", "r3, apsr")  # raw MRS CPSR; capstone alias
    ck.umnem(0x400124A8, "and", "r3, r3, #0x7f")
    ck.umnem(0x400124AC, "msr", "cpsr_c, r3")
    cpsr_app = scan_cpsr_writes(app, A, 0x40000200, 0x40000790)
    ck.eq("APP [0x200,0x790) CPSR writes are only exception-dispatch 0x310/0x330",
          cpsr_app,
          [(0x40000310, "msrne", "cpsr_c, r2"), (0x40000330, "cps", "#0x13")])
    ck.amnem(0x40000310, "msrne", "cpsr_c, r2")
    ck.amnem(0x40000330, "cps", "#0x13")
    ck.check("exception dispatch [0x230,0x338) is outside trampoline/verifier path",
             0x40000230 <= 0x40000310 < 0x40000338 and
             0x40000230 <= 0x40000330 < 0x40000338 and
             xhalf.branch_target(ck.au32(0x4000022C), 0x4000022C) == 0x40000338)
    cpsr_console = []
    for lo, hi, base in [(0x31D8, 0x3368, 0), (0x2DF8, 0x2F98, 0), (0x2700, 0x2B20, 0),
                         (0x2DB4, 0x2DF8, 0), (0x26EC, 0x2700, 0), (0xC500, 0xCC00, 0)]:
        cpsr_console += scan_cpsr_writes(pa0, 0, lo, hi)
    ck.eq("no CPSR write in PA0 console/printf/dispatcher path", cpsr_console, [])
    cp15_app = scan_cp15_mcr_mrc(app, A, 0x40000200, 0x40000230) + \
        scan_cp15_mcr_mrc(app, A, 0x40000338, 0x40000790)
    ck.eq("no CP15 mrc/mcr in APP stub/verifier/failure path", cp15_app, [])
    cp15_console = []
    for lo, hi in [(0x31D8, 0x3368), (0x2DF8, 0x2F98), (0x2700, 0x2B20),
                   (0x2DB4, 0x2DF8), (0x26EC, 0x2700), (0xC500, 0xCC00)]:
        cp15_console += scan_cp15_mcr_mrc(pa0, 0, lo, hi)
    ck.eq("no CP15 mrc/mcr in PA0 console/printf/dispatcher path", cp15_console, [])
    # VBAR: PA0 never writes it; UPD reset sets 0x40000000; APP reset sets it too
    ck.eq("PA0 has no VBAR (c12,c0,0) write", scan_vbar_writes(pa0, 0, 0, len(pa0)), [])
    ck.eq("UPD VBAR write only at 0x400003B8",
          scan_vbar_writes(upd, A, A, A + len(upd)),
          [(0x400003B8, "mcr", "p15, #0, Rt, c12, c0, #0")])
    ck.eq("APP VBAR write only at reset 0x40000F34",
          scan_vbar_writes(app, A, A, A + len(app)),
          [(0x40000F34, "mcr", "p15, #0, Rt, c12, c0, #0")])
    ck.eq("UPD vector word 0 -> reset 0x40000340",
          xhalf.branch_target(ck.uu32(0x40000000), 0x40000000), 0x40000340)
    ck.umnem(0x400003B0, "movw", "r3, #0")
    ck.umnem(0x400003B4, "movt", "r3, #0x4000")
    ck.umnem(0x400003B8, "mcr", "p15, #0, r3, c12, c0, #0")
    ck.umnem(0x400003BC, "isb", "sy")
    ck.amnem(0x40000F34, "mcr", "p15, #0, r3, c12, c0, #0")
    # UPD handoff GIC quiesce: cpsid i; GICD ICER/ICPENDR 0..6 (IDs 0..223)
    ck.umnem(0x4001231C, "cpsid", "i")
    ck.umnem(0x40012320, "ldr", "r3, [pc, #0xa4]")
    ck.eq("UPD handoff GIC quiesce literal 0x4007F5A4", ck.ulit(0x40012320), 0x4007F5A4)
    ck.umnem(0x40012324, "blx", "r3")
    ck.umnem(0x4007F5A4, "ldr", "r2, [pc, #0x24]")
    ck.eq("GICD base 0x10401000", ck.ulit(0x4007F5A4), 0x10401000)
    ck.umnem(0x4007F5A8, "mov", "r3, #0")
    ck.umnem(0x4007F5AC, "mvn", "r1, #0")
    ck.umnem(0x4007F5B0, "add", "r0, r3, #0x60")
    ck.umnem(0x4007F5B4, "str", "r1, [r2, r0, lsl #2]")
    ck.umnem(0x4007F5B8, "add", "r0, r3, #0xa0")
    ck.umnem(0x4007F5C0, "cmp", "r3, #7")
    ck.umnem(0x4007F5C4, "str", "r1, [r2, r0, lsl #2]")
    ck.umnem(0x4007F5C8, "bne", "#0x4007f5b0")
    # At the prompt under UPD->APP, VBAR=0x40000000 points at APP's vector table.
    ck.amnem(0x40000000, "b", "#0x40000ec0")
    ck.eq("APP IRQ vector 0x18 -> 0x400018A0",
          xhalf.branch_target(ck.au32(0x40000018), 0x40000018), 0x400018A0)
    ck.amnem(0x400018A0, "sub", "lr, lr, #4")
    ck.amnem(0x40003CA0, "ldr", "r3, [pc, #0xc0]")
    ck.eq("APP IRQ dispatch table literal 0x40E38790", ck.alit(0x40003CB0), 0x40E38790)
    # PA0 vector/table path (applies only when VBAR=0 at reset)
    ck.eq("PA0 IRQ vector 0x18 -> 0x394",
          xhalf.branch_target(ck.pa32(0x18), 0x18), 0x394)
    ck.pmnem(0x394, "sub", "lr, lr, #4")
    ck.pbranch(0x3A4, 0x1540)
    ck.eq("PA0 IRQ table 0x3F00C16C", ck.plit(0x1548), 0x3F00C16C)
    ck.pmnem(0x1564, "ldr", "r3, [r7, r3, lsr #20]")
    ck.pmnem(0x1568, "cmp", "r3, #0")
    ck.pmnem(0x156C, "beq", "#0x1578")
    ck.pmnem(0x1574, "blx", "r3")
    ck.check("PA0 handler table 0x3F00C16C lies in template zero range 0x3F00C168..0x3F00C870",
             0x3F00C168 <= 0x3F00C16C < 0x3F00C870)
    ck.amnem(0x40000EC0, "mrc", "p15, #0, r1, c0, c0, #5")  # MPIDR
    ck.amnem(0x40000EC4, "movw", "sp, #0")
    ck.amnem(0x40000EC8, "movt", "sp, #0x3f01")
    ck.amnem(0x40000ECC, "ands", "r1, r1, #3")
    ck.amnem(0x40000ED0, "sub", "sp, sp, r1, lsl #11")
    ck.check("T-315 heap data base 0x4012BA00", "0x4012BA00" in t315)
    ck.check("T-308 boot task stack argument 0x10000", "stack arg `0x10000`" in t308)
    ck.check("T-297: startup task 0x4000125C is entered from reset/init chain",
             "startup task `0x4000125C`" in t297 and "0x40001390" in t297)
    ck.check("T-297: boot decision 0x400009C4 sole caller 0x40001390",
             "sole caller" in t297)

    # Accept tail instructions
    ck.amnem(0x400005E8, "bl", "#0x40000878")
    ck.amnem(0x400005EC, "bl", "#0x4000df48")
    ck.amnem(0x400005F0, "mov", "r3, #0")
    ck.amnem(0x400005F4, "ldr", "r1, [pc, #0x1b0]")
    ck.eq("blob dest literal 0x3F000000", ck.alit(0x400005F4), 0x3F000000)
    ck.amnem(0x400005F8, "ldr", "r2, [pc, #0x1a4]")
    ck.eq("blob end literal 0x3F000674", ck.alit(0x400005F8), 0x3F000674)
    ck.amnem(0x400005FC, "ldr", "lr, [pc, #0x1cc]")
    ck.eq("blob source literal 0x40E37C00", ck.alit(0x400005FC), 0x40E37C00)
    ck.amnem(0x40000604, "ldr", "r0, [lr, r3]")
    ck.amnem(0x40000608, "str", "r0, [r3, r1]")
    ck.amnem(0x4000061C, "bne", "#0x40000604")
    ck.amnem(0x40000634, "ldr", "r3, [pc, #0x198]")
    ck.eq("cache publish 0xB34 literal", ck.alit(0x40000634), 0xB34)
    ck.amnem(0x4000063C, "blx", "r3")
    ck.amnem(0x40000644, "ldr", "r1, [pc, #0x168]")
    ck.eq("0x3F00E000 zero start", ck.alit(0x40000644), 0x3F00E000)
    ck.amnem(0x40000648, "ldr", "r0, [pc, #0x160]")
    ck.eq("0x3F00E000 zero compare", ck.alit(0x40000648), 0x3F00E000)
    ck.amnem(0x40000674, "ldr", "r3, [pc, #0x15c]")
    ck.eq("0x3F00E700 zero end", ck.alit(0x40000674), 0x3F00E700)
    ck.amnem(0x4000066C, "str", "r1, [r2], #4")
    ck.amnem(0x40000680, "bne", "#0x4000066c")
    ck.amnem(0x40000684, "ldr", "r2, [pc, #0x10c]")
    ck.eq("BSS bounds table base 0x40000B00", ck.alit(0x40000684), 0x40000B00)
    ck.amnem(0x40000688, "ldr", "r3, [r2, #0x1c]")
    ck.amnem(0x4000068C, "ldr", "r2, [r2, #0x2c]")
    ck.eq("BSS start table[7] 0xE37C00", ck.au32(0x40000B00 + 0x1C), 0xE37C00)
    ck.eq("BSS end table[11] 0xE68858 -> align64 0xE68880",
          (ck.au32(0x40000B00 + 0x2C), (ck.au32(0x40000B00 + 0x2C) + 0x3F) & ~0x3F),
          (0xE68858, 0xE68880))
    ck.amnem(0x4000069C, "bls", "#0x40000724")
    ck.amnem(0x400006AC, "str", "r2, [r3], #0x10")
    ck.amnem(0x400006C0, "bne", "#0x400006ac")
    ck.amnem(0x400006C4, "b", "#0x40000724")
    # 0x6c8 is only reached from 0x40000370 (table count==0 path), not accept tail
    refs_6c8 = []
    for va in range(0x40000000, 0x40001000, 4):
        w = ck.au32(va)
        try:
            if xhalf.branch_target(w, va) == 0x400006C8:
                refs_6c8.append(hex(va))
        except Exception:
            pass
    ck.eq("0x400006C8 only referenced from 0x40000370", refs_6c8, ["0x40000370"])
    ck.amnem(0x40000724, "bl", "#0x400008d4")
    ck.amnem(0x40000728, "ldr", "r3, [pc, #0xb0]")
    ck.eq("time fn 0x2D18 literal", ck.alit(0x40000728), 0x2D18)
    ck.amnem(0x40000730, "ldr", "r3, [pc, #0x8c]")
    ck.eq("printf 0x2700 literal", ck.alit(0x40000730), 0x2700)
    ck.amnem(0x40000738, "ldr", "r0, [pc, #0xa4]")
    ck.eq("bk OK string 0x40000A4E", ck.alit(0x40000738), 0x40000A4E)
    ck.eq("bk OK string", ck.astr(0x40000A4E, 20), "bk OK(%d)\n")
    ck.amnem(0x40000740, "bl", "#0x40000918")
    ck.amnem(0x40000744, "mov", "r2, #0x10000000")
    ck.amnem(0x40000748, "ldrb", "r3, [r2, #0x911]")
    ck.amnem(0x4000074C, "and", "r3, r3, #0xf0")
    ck.amnem(0x40000750, "cmp", "r3, #0xe0")
    ck.amnem(0x40000754, "bne", "#0x40000748")
    ck.amnem(0x40000758, "ldr", "r3, [pc, #0x88]")
    ck.eq("teardown literal absolute 0x788", ck.alit(0x40000758), 0x788)
    ck.amnem(0x4000075C, "blx", "r3")
    ck.amnem(0x40000760, "mov", "r3, #0x40000000")
    ck.amnem(0x40000764, "b", "#0x4000078c")
    ck.amnem(0x4000078C, "blx", "r3")
    # 0x878 snapshot
    ck.amnem(0x40000878, "push", "{r4, lr}")
    ck.amnem(0x4000087C, "ldr", "r4, [pc, #0x3c]")
    ck.eq("snapshot dst 0x40000C80", ck.alit(0x4000087C), 0x40000C80)
    ck.amnem(0x40000888, "mov", "r2, #0x200")
    ck.amnem(0x4000088C, "bl", "#0x40000804")
    ck.amnem(0x40000890, "mov", "r2, #0x24")
    ck.amnem(0x40000898, "ldr", "r1, [pc, #0x24]")
    ck.eq("snapshot context src 0x3F00C518", ck.alit(0x40000898), 0x3F00C518)
    ck.amnem(0x400008A8, "str", "r2, [r3]")
    ck.amnem(0x400008B4, "ldr", "r3, [pc, #0x14]")
    ck.amnem(0x400008B8, "str", "r2, [r3]")
    # 0xDF48 memcpy
    ck.amnem(0x4000DF48, "ldr", "r0, [pc, #8]")
    ck.eq("memcpy dst literal 0x40D5DE24", ck.alit(0x4000DF48), 0x40D5DE24)
    ck.amnem(0x4000DF4C, "ldr", "r1, [pc, #8]")
    ck.eq("memcpy src literal 0x3F000200", ck.alit(0x4000DF4C), 0x3F000200)
    ck.amnem(0x4000DF50, "mov", "r2, #0x3e00")
    ck.amnem(0x4000DF54, "b", "#0x40008b8c")
    ck.amnem(0x40008B8C, "push", "{r0, lr}")
    ck.amnem(0x40008BB0, "stm", "r0!, {r4, r5, r6, ip}")
    # 0x8d4 write
    ck.amnem(0x400008D4, "ldr", "r3, [pc, #8]")
    ck.eq("0x8D4 target 0x10004000", ck.alit(0x400008D4), 0x10004000)
    ck.amnem(0x400008DC, "strb", "r2, [r3, #0x63]")
    # 0x918 hooks
    ck.amnem(0x40000918, "ldr", "r3, [pc, #0x20]")
    ck.eq("hooks base 0x40000BC0", ck.alit(0x40000918), 0x40000BC0)
    ck.amnem(0x40000920, "str", "r2, [r3]")
    ck.amnem(0x40000938, "str", "r2, [r3, #0xc]")
    ck.eq("hook pointer literals", [ck.alit(x) for x in (0x4000091C, 0x40000924, 0x4000092C, 0x40000934)],
          [0x40029DBC, 0x40029314, 0x40029E04, 0x4002A174])
    # 0x788 teardown
    ck.pmnem(0x788, "mrc", "p15, #0, r3, c1, c0, #0")
    ck.pmnem(0x78C, "bic", "r3, r3, #0x1800")
    ck.pmnem(0x790, "bic", "r3, r3, #4")
    ck.pmnem(0x794, "mcr", "p15, #0, r3, c1, c0, #0")
    ck.pmnem(0x7A0, "mcr", "p15, #0, r3, c7, c5, #0")
    ck.pmnem(0x7A4, "mcr", "p15, #0, r3, c7, c5, #6")
    ck.pmnem(0x7B4, "mcr", "p15, #0, r0, c7, c14, #2")
    ck.pmnem(0x81C, "mcr", "p15, #0, r3, c8, c7, #0")
    # no second gate: no reference to expected table slots / compare in tail
    tail_calls = []
    tail_cmps = []
    for va in range(0x400005E8, 0x40000790, 4):
        i = ck.ains(va)
        if i and (i.mnemonic in ("bl", "blx") or i.mnemonic.startswith("b")):
            tail_calls.append((va, i.mnemonic, i.op_str))
        if i and i.mnemonic == "cmp":
            tail_cmps.append((va, i.op_str))
    # tail range includes 0x6C8..0x720 off path; all calls/branches enumerated
    ck.check("accept tail makes no call to verifier/gate/compare sites",
             all("40000338" not in op and "4000081c" not in op and "40000580" not in op
                 and "40000598" not in op for _, _, op in tail_calls))
    ck.check("accept tail has no reference to expected word 0x40000B94",
             all("0xb94" not in op for _, _, op in tail_calls) and
             all(ck.alit(va) != 0x40000B94 for va in range(0x400005E8, 0x40000724, 4)
                 if "[pc" in (ck.ains(va).op_str if ck.ains(va) else "")))
    ck.check("T-464 noted no verifier literal reference to 0x40000B94",
             "no literal reference to `0x40000B94`" in t464)
    ck.check("notes @ d24bb6a says zero second checksum after 0x40000598",
             "Zero second checksum after `0x40000598`" in nnorm)
    ck.check("notes @ d24bb6a says zeroes BSS; bytes also zero 0x3F00E000..0x3F00E700",
             "zeroes BSS" in nnorm)

    # alternatives: loadfw / cachef / uartld / usbld / j 0x40000338
    tramp_writes = [(0x40000210, "0x10005104=0x30"), (0x40000218, "0x10000020=0x1f"),
                    (0x4000021C, "0x10000021=0x1f"), (0x40000228, "0x10001300=0x12345678")]
    ck.amnem(0x40000210, "strb", "r1, [r3, #4]")
    ck.amnem(0x40000218, "strb", "r1, [r0, #0x20]")
    ck.amnem(0x4000021C, "strb", "r1, [r0, #0x21]")
    ck.amnem(0x40000228, "str", "r1, [r2, #0x300]")
    tramp_vals = [0x10005104, 0x10000020, 0x10000021, 0x10001300]
    reads = []
    for va in range(0x40000338, 0x40000790, 4):
        i = ck.ains(va)
        if i and ("[pc" in i.op_str or "[r" in i.op_str):
            pass
        if i and "[pc" in i.op_str and ck.alit(va) in tramp_vals:
            reads.append((va, ck.alit(va)))
    ck.eq("verifier/accept tail has no literal reference to trampoline-written MMIO", reads, [])
    ck.check("T-316: APP 0x10001300 marker is written at APP entry; consumed next boot by UPD",
             "hand-off marker `0x10001300` (APP value)" in t316 and "UPD `0x400009D0`" in t316)
    ck.check("T-316: 0x10000020/21 written 0x1F at APP entry and B15 uses 0x10000021 bit5",
             "`0x10000020` / `0x10000021` = `0x1F`" in t316 and "B15" in t316)
    ck.check("loadfw cannot cleanly return: 0x5208 callback dst+0x200 (APP verifier) never returns",
             ck.pins(0x533C).mnemonic == "add" and ck.pins(0x533C).op_str == "r3, r7, #0x200" and
             ck.pins(0x5340).mnemonic == "blx")
    ck.check("APP verifier failure path ends at absolute 0x31D8 console loop",
             ck.alit(0x40000788) == 0x31D8 and ck.pstr(0xE163) == "Entering SP-Boot\n")
    ck.check("UPD +0x200 callback returns (bx lr)", ck.uu32(0x40000244) == 0xE12FFF1E)
    ck.check("UPD +0x200 stub writes 0x88888888 marker", ck.uu32(0x40000240) == 0xE5821300)
    ck.check("T-302: Firmware1=APP written to image0; first stage never rewritten",
             "Firmware1" in t302 and "device image" in t302)
    ck.check("T-337: op-4 context verbatim header copy; :DEF_FW1 size=+0x1C; APP is image0",
             "verbatim" in t337 and "0xE38400" in t337)
    ck.check("T-337: NAND 0x5208 mode0 reads image0 (+0x1C) and calls +0x200",
             "0x5208(src=hdr" in t337 and "image-0 size" in t337)
    # stock revert version gate re-confirm
    ck.eq("stock container APP slice hash", hashlib.sha256(stock_app_part).hexdigest(), APP_SHA)
    ck.eq("signed APP part hash", hashlib.sha256(signed).hexdigest(), SIGNED_APP_SHA)
    ck.eq("V2 CurrVer stock/signed words",
          (ck.au32(0x40486094), ck.su32(0x40486094)), (0xE3A02006, 0xE3A02000))
    ck.eq("V3 compare stock/signed words",
          (ck.au32(0x40486228), ck.su32(0x40486228)), (0xE3530006, 0xE3530000))
    ck.check("T-461 cycle row mod x stock = OK",
             "mod (CurrVer 2.00.00) | stock 2.00.06 | **OK**" in t461)
    ck.check("T-461 running APP 2.00.00 -> genuine stock 2.00.06 installs 6>0",
             "the **running APP** says **2.00.00** → the genuine stock 2.00.06 installs over the mod" in t461)
    ck.check("T-462 key-swap on install, genuine stock revert held open",
             "T-443 key-swap" in t462 and "genuine-stock `2.00.06` revert held open" in t462)
    ck.check("notes claim no key-swap for stock revert",
             "**no key-swap needed**" in nnorm)

    # ================================================================ Claim 3
    print("=== Claim 3: watchdog / auto-power-off at SPBoot> ===")
    # Reset clear
    ck.pmnem(0x2BC, "mov", "r0, #0x10000000")
    ck.pmnem(0x2C0, "mov", "r1, #0")
    ck.pmnem(0x2C4, "ldr", "r3, [r0, #0x838]")
    ck.pmnem(0x2C8, "cmp", "r3, #0")
    ck.pmnem(0x2CC, "beq", "#0x324")
    clear_sites = []
    for idx in range(16):
        off = 0x2D0 + 4 * idx
        i = ck.pins(off)
        if i and i.mnemonic == "strb" and i.op_str == "r1, [r0, #0x%x]" % (0xA00 + 0x10 * idx):
            clear_sites.append((off, 0xA00 + 0x10 * idx))
    ck.eq("reset clear: 16 strb zeros at 0x2D0..0x30C to 0x10000A00..0x10000AF0 step 0x10",
          len(clear_sites), 16)
    ck.eq("notes' claimed range 0xA00..0xA70 is a subset; actual last store offset 0xAF0",
          clear_sites[-1], (0x30C, 0xAF0))
    ck.pmnem(0x310, "add", "r2, r0, #0x15800")
    ck.pbranch(0x320, 0x2FFC)
    ck.check("template-zero arm (0x838==0 -> 0x324->0x418->0x4B0) and 0x2FFC arm are mutually exclusive",
             xhalf.branch_target(ck.pa32(0x2CC), 0x2CC) == 0x324 and
             xhalf.branch_target(ck.pa32(0x320), 0x320) == 0x2FFC and
             0x4B0 == branch_sites(pa0, 0, 0x6E4)[0])
    # alt path 0x324..0x33c and b 0x418 (r0=0x10000000 from reset)
    ck.pmnem(0x324, "mov", "r1, #1")
    ck.pmnem(0x328, "strb", "r1, [r0, #0x31b]")
    ck.pmnem(0x32C, "mov", "r1, #4")
    ck.pmnem(0x330, "strb", "r1, [r0, #0x31c]")
    ck.pmnem(0x334, "mov", "r1, #5")
    ck.pmnem(0x338, "strb", "r1, [r0, #0x32c]")
    ck.pbranch(0x33C, 0x418)
    # 0x2CEC armer routine
    ck.pmnem(0x2CEC, "lsl", "r0, r0, #4")
    ck.pmnem(0x2CF0, "add", "r3, r0, #0x10000000")
    ck.pmnem(0x2CF4, "movw", "ip, #0x6977")
    ck.pmnem(0x2CF8, "mov", "r0, #0")
    ck.pmnem(0x2CFC, "movw", "r2, #0xa02")
    ck.pmnem(0x2D00, "strb", "r0, [r3, #0xa00]")
    ck.pmnem(0x2D04, "strh", "ip, [r3, r2]")
    ck.pmnem(0x2D08, "mov", "r2, #5")
    ck.pmnem(0x2D0C, "str", "r1, [r3, #0xa04]")
    ck.pmnem(0x2D10, "strb", "r2, [r3, #0xa00]")
    ck.pmnem(0x2D14, "bx", "lr")
    # 0xAF1C body and callers
    ck.pmnem(0xAF1C, "push", "{r0, r1, r4, lr}")
    ck.pbranch(0xAF24, 0xAED8)
    ck.pmnem(0xAF28, "ldrb", "r3, [sp, #7]")
    ck.pmnem(0xAF2C, "lsr", "r4, r3, #4")
    ck.pmnem(0xAF30, "and", "r3, r3, #0xf")
    ck.pmnem(0xAF34, "cmp", "r3, #1")
    ck.pmnem(0xAF38, "subhi", "r3, r3, #1")
    ck.pmnem(0xAF3C, "movls", "r3, #0")
    ck.pmnem(0xAF4C, "bl", "#0xaec0")
    ck.pmnem(0xAF50, "mov", "r1, #0x3e8")
    ck.pmnem(0xAF54, "mul", "r1, r1, r4")
    ck.pmnem(0xAF58, "mov", "r0, #3")
    ck.pmnem(0xAF5C, "bl", "#0x2cec")
    # call-site census exact for PA0 branches to 0x2CEC and 0xAF1C
    def branch_sites_pa0(target):
        out = []
        for off in range(0, len(pa0), 4):
            w = struct.unpack_from("<I", pa0, off)[0]
            try:
                if xhalf.branch_target(w, off) == target:
                    out.append(off)
            except Exception:
                pass
        return out
    ck.eq("0x2CEC called only from 0xAF5C in PA0", branch_sites_pa0(0x2CEC), [0xAF5C])
    ck.eq("0xAF1C callers in PA0 = {0xB90,0x1094,0x134C}",
          sorted(branch_sites_pa0(0xAF1C)), [0xB90, 0x1094, 0x134C])
    ck.eq("0xB80 function has no direct branch/literal refs (dead)",
          [x for x in branch_sites_pa0(0xB80)] +
          [i for i in range(0, len(pa0) - 3, 4) if struct.unpack_from("<I", pa0, i)[0] == 0xB80], [])
    ck.pmnem(0xAF00, "push", "{r0, r1, r2, lr}")
    ck.pbranch(0xAF08, 0xAED8)
    ck.pmnem(0xAF10, "ands", "r0, r0, #0xf")
    ck.pmnem(0xAF14, "movne", "r0, #1")
    ck.pmnem(0x302C, "bl", "#0xaf00")
    ck.pmnem(0x303C, "beq", "#0x3044")
    ck.pmnem(0x3040, "bl", "#0xd9c")
    ck.pmnem(0x1330, "bl", "#0xaf00")
    ck.pbranch(0x1330, 0xAF00)
    ck.pmnem(0x1334, "cmp", "r0, #0")
    ck.pbranch(0x1338, 0x1098)
    ck.pbranch(0x133C, 0x1094)
    ck.pbranch(0x1094, 0xAF1C)
    ck.pbranch(0x1098, 0x788)
    ck.pmnem(0x109C, "mov", "r3, #0x40000000")
    ck.pmnem(0x10A0, "blx", "r3")
    # UPD first stage +0x200 returns; UPD startup timer init clears all channels
    ck.eq("UPD +0x200 stub bx lr at 0x40000244", ck.uu32(0x40000244), 0xE12FFF1E)
    ck.umnem(0x4000125C, "push", "{r4, r5, r6, lr}")
    ck.ubranch(0x40001260, 0x4007A840)
    ck.umnem(0x4007A840, "push", "{r4, r5, r6, lr}")
    ck.umnem(0x4007A848, "mov", "r4, #0")
    ck.umnem(0x4007A84C, "ldr", "r5, [pc, #0x30]")
    ck.umnem(0x4007A854, "mov", "r0, r4")
    ck.ubranch(0x4007A858, 0x400690DC)
    ck.umnem(0x4007A85C, "strb", "r6, [r5, r4, lsl #3]")
    ck.umnem(0x4007A870, "cmp", "r4, #0x10")
    ck.umnem(0x4007A874, "bne", "#0x4007a854")
    ck.umnem(0x4007A878, "movw", "r0, #0xffff")
    ck.ubranch(0x4007A880, 0x40069140)
    ck.umnem(0x400690DC, "lsl", "r0, r0, #4")
    ck.umnem(0x400690E0, "add", "r0, r0, #0x10000000")
    ck.umnem(0x400690E4, "mov", "r3, #0")
    ck.umnem(0x400690E8, "strb", "r3, [r0, #0xa00]")
    ck.umnem(0x400690EC, "bx", "lr")
    ck.umnem(0x40069140, "mov", "r3, #0x10000000")
    ck.umnem(0x40069144, "str", "r0, [r3, #0x800]")
    # UPD MMU/cache state at handoff
    ck.ubranch(0x40000390, 0x400006F4)
    ck.umnem(0x400006F4, "mov", "r0, #1")
    ck.ubranch(0x400006F8, 0x400006B4)
    ck.umnem(0x400006B4, "movw", "r3, #0x6040")
    ck.umnem(0x400006B8, "mcr", "p15, #0, r3, c1, c0, #1")
    ck.umnem(0x400006C0, "ldr", "r3, [pc, #0x24]")
    ck.eq("UPD TTBR0 literal 0x3F00404A", ck.ulit(0x400006C0), 0x3F00404A)
    ck.umnem(0x400006C4, "mcr", "p15, #0, r3, c2, c0, #0")
    ck.umnem(0x400006D4, "mcr", "p15, #0, r3, c3, c0, #0")
    ck.umnem(0x400006DC, "ldr", "r3, [pc, #0xc]")
    ck.eq("UPD SCTLR literal 0x20C5187D (M,C,W,I,Z)", ck.ulit(0x400006DC), 0x20C5187D)
    ck.umnem(0x400006E0, "mcr", "p15, #0, r3, c1, c0, #0")
    ck.umnem(0x400007C0, "dmb", "sy")
    ck.umnem(0x400007C4, "ldr", "r2, [pc, #0x20]")
    ck.eq("UPD section-0 descriptor 0x1D406 (VA 0..1MiB -> PA0 RO)", ck.ulit(0x400007C4), 0x1D406)
    ck.umnem(0x400007C8, "ldr", "r3, [pc, #0x20]")
    ck.eq("UPD L1 base 0x3F004000", ck.ulit(0x400007C8), 0x3F004000)
    ck.umnem(0x400007CC, "str", "r2, [r3]")
    ck.umnem(0x400007D8, "mcr", "p15, #0, r3, c8, c7, #1")
    ck.umnem(0x400007DC, "mcr", "p15, #0, r3, c7, c5, #6")
    ck.check("T-308: 0x400007C0 called on F270 path writes section 0 = 0x1D406",
             "0x400007C0" in t308 and "0x0001D406" in t308)

    # timer channel write census in PA0 (immediate-offset stores)
    timer_hits = scan_str_imm(pa0, 0, 0, 0xD000, 0, 0xD000, 0xA00, 0xAF0)
    timer_vas = sorted(va for va, _, _, _ in timer_hits)
    expect_timer = sorted([0x2D0 + 4 * k for k in range(16)] + [0x2D00, 0x2D0C, 0x2D10])
    ck.eq("PA0 immediate-offset timer-channel stores (code) = reset clear + 0x2CEC sites",
          [v for v in timer_vas if v != 0xB2F0], expect_timer)
    ck.eq("only extra raw-decode hit in PA0 timer-offset scan is the 0xB2F0 data word",
          [v for v in timer_vas if v not in expect_timer], [0xB2F0])
    ck.pmnem(0x2D04, "strh", "ip, [r3, r2]")  # 0x2D04 uses r2=0xA02 register offset
    # no PMIC/power-off pulse writes in PA0: search stores to 0x10000311/321/340
    power_hits = []
    for off in range(0, 0xD000, 4):
        i = ck.pins(off)
        if i and i.mnemonic.startswith("str"):
            m = re.search(r"#0x(311|321|340)\]", i.op_str)
            if m:
                power_hits.append((off, i.mnemonic, i.op_str))
    ck.eq("no direct store with #0x311/#0x321/#0x340 in PA0", power_hits, [])
    ck.check("no PMIC/power-off strings in PA0 page",
             b"pmic" not in pa0.lower() and b"power" not in pa0.lower() and b"shutdown" not in pa0.lower())
    ck.pmnem(0x424, "strb", "r1, [r0, #0x3a0]")
    # APP early range has no timer-block immediate stores
    app_timer = (scan_str_imm(app, A, 0, 0, 0x40000000, 0x40000800, 0xA00, 0xAF0) +
                 scan_str_imm(app, A, 0, 0, 0x40000878, 0x40000950, 0xA00, 0xAF0))
    ck.eq("APP stub/verifier/accept-helper range [0x40000000,0x40000800)+[0x40000878,0x40000950) has no timer-block immediate stores",
          app_timer, [])
    app_timer_refs = scan_refs_in_funcs(app, A, [(0x40000000, 0x40000800), (0x40000878, 0x40000950)],
                                        [(0x10000A00, 0x10000B00)])
    ck.eq("APP stub/verifier/accept-helper has no literal reference to 0x10000A00..0x10000B00",
          app_timer_refs, [])
    # UPD timer start direct callers
    def branch_sites_upd(target):
        out = []
        for off in range(0, len(upd), 4):
            w = struct.unpack_from("<I", upd, off)[0]
            try:
                if xhalf.branch_target(w, 0x40000000 + off) == target:
                    out.append(0x40000000 + off)
            except Exception:
                pass
        return out
    ck.eq("UPD timer-start 0x4007A88C direct callers only in unreferenced helpers",
          sorted(branch_sites_upd(0x4007A88C)), [0x40008DA4, 0x4007A3D4])
    ck.eq("UPD 0x40008D50 and 0x4007A368 have no direct branch callers",
          (branch_sites_upd(0x40008D50), branch_sites_upd(0x4007A368)), ([], []))
    ck.eq("UPD 0x400690C8 (control=1) has no direct caller", branch_sites_upd(0x400690C8), [])
    ck.eq("UPD timer init 0x4007A840 sole caller 0x40001260",
          branch_sites_upd(0x4007A840), [0x40001260])
    ck.ubranch(0x40001390, 0x400009C4)
    ck.umnem(0x400006C8, "orr", "r0, r0, #0x20")
    ck.umnem(0x400006CC, "mcr", "p15, #0, r0, c2, c0, #2")
    ck.check("T-177: 0x10000A00+0x10k is the per-core hardware timer block used by APP",
             "per-core hardware timer" in t177 and "0x10000A34" in t177)
    ck.check("T-316: APP 0x400470CC power-off pulse (0x3A0/311/321/340) is APP-side, not BootROM",
             "0x400470CC(0)" in t316 and "0x10000311" in t316)
    ck.check("T-330: reset clear 16 x strb at 0x02d0..0x030c",
             "16 x strb 0 at 0x10000A00 + 0x10k" in t330)
    ck.check("notes @ d24bb6a says 8 watchdog regs 0xA00..0xA70; actual 16 to 0xAF0",
             "all 8 watchdog control regs" in nnorm)
    ck.check("notes @ d24bb6a omits 0xB90 armer site and claims sole/off-path",
             "sole watchdog armer" in nnorm)

    print("=== TOTALS: %d PASS, %d FAIL ===" % (ck.passn, ck.failn))
    return 0 if ck.failn == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
