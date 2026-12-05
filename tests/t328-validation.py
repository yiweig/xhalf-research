#!/usr/bin/env python3
"""T-328 (XHF-553) independent validation of T-327 (XHF-552) @ a0454be.

STATIC + READ-ONLY.  No USB, no camera, no firmware execution, no writes
outside stdout.  The T-327 report is the CLAIM LIST, never evidence: this
file has its OWN A32 interpreter (Machine328), its OWN canaries (different
formula from the analyst's), its OWN capture parsers, its OWN read-mutants
and its OWN census.  The analyst's script (t327_retroactive_captures.py)
and its superset executor (Machine327) are run only as black-box evidence
(subprocess + import-and-call on identical inputs), never trusted for
semantics.

Exit 0 iff every check passes; 1 on any failed check; 2 on a
missing/mismatched pin (fail closed, before any verdict check).

Pins (fail-closed): T-327 report (both copies), analyst script, tool,
t289 S4 model, the five live image SHAs, and every capture/log file this
suite parses.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import struct
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(REPO, "tools/h12/sidc-payload.py")
T289 = os.path.join(REPO, "scripts/disassembly/t289_cprime_image.py")
ANALYST = os.path.join(REPO, "scripts/disassembly/t327_retroactive_captures.py")
REPORT_A = os.path.join(REPO, "research/disassembly/T-327-retroactive-captures.md")
REPORT_B = os.path.join(REPO, "research/audits/retroactive-captures-2026-12-05.md")
RUNBOOK = os.path.join(REPO, "research/runbooks/h12-live-session-log.md")
T319 = os.path.join(REPO, "research/disassembly/T-319-bootrom-location.md")
CAP = os.path.join(REPO, "research/captures")

PIN_FILES = {
    REPORT_A: "8165f5652e52ff4b30ff61f36b8c8ecd1fa7bb61a02d0ea3034657221159888f",
    REPORT_B: "8165f5652e52ff4b30ff61f36b8c8ecd1fa7bb61a02d0ea3034657221159888f",
    ANALYST: "da6c7bdb6fa6452885f1d8217798229f82c783ade5a2fd7edaf28a4c1b68c646",
    TOOL: "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3",
    T289: "4f78e3ce14b2a69db637b5524cc401567bc3c0640c3130dad4b54270fee3fe4b",
    os.path.join(CAP, "cprime-continuation-capture-2026-12-02.txt"):
        "013ab71402e0e76d20f87535e69a2d0916d61c813247a515b68e64d900e9d74a",
    os.path.join(CAP, "cprime-service-region-2026-12-02.txt"):
        "2e4ac05dcff4af2df5400ff6b4a70a09948c88bc143bb8a7223d5529fae27906",
    os.path.join(CAP, "cprime-continuation-2026-12-02.log"):
        "b83263f9af931d44a8556d6a6ce7e0e78b2a2a443255d2833be2da88ccc11175",
    os.path.join(CAP, "cprime-service-region-2026-12-02.log"):
        "ee0001226a978c75ef936eb84924cbbb8cf0f85ecfc3979bcd9c3af14092d7f6",
    os.path.join(CAP, "boundedread-stage3-capture-2026-12-01.txt"):
        "6e630967eb4e6037d9db74334c2e913f1d995ffd15f526fc3fa461a16641656a",
    os.path.join(CAP, "boundedread-stage3b-capture-2026-12-01.txt"):
        "7e07280ad13eb59142ed99eca7d476a76acf4274d363a57bd42b4397aa3ee0ad",
    os.path.join(CAP, "coldboot-stage3-capture-2026-12-02.txt"):
        "daec6cecbd2431177896cdbd61f68cc6be442d4b1f7c3047a3f31d3da5652ce0",
    os.path.join(CAP, "t300-strap-block-2026-12-03.txt"):
        "711fd24defc8c386148c7b592e9085465cfd47fb8b66a52ca7dc6497ce3426a6",
    os.path.join(CAP, "boundedread-stage3-run-2026-12-01.log"):
        "4a4cc38ad692f354b05649dffa508d237ac02bfa07d9fda625ef13eebcfb0eb6",
    os.path.join(CAP, "boundedread-stage3b-run-2026-12-01.log"):
        "2f5b8d1d7e1392b7fb6661e6939c654ec7db73b56278940e3b675f817bfaafba",
    os.path.join(CAP, "t300-session-take2-2026-12-03.log"):
        "2bad632fb77cb7cb09874bfa76cc94cd609600b5c3c24cae0ebf25990f4d960c",
    os.path.join(CAP, "cprime-round1-capture-2026-12-02.txt"):
        "7ab1fc43c85203e6bfaa8635041285e63150fe5809100aa5a7dc2f4230c87efd",
    os.path.join(CAP, "l1read-stage2-capture-2026-12-01.txt"):
        "792801cfffb2876bbc152cc05ad26ad8a73434ab17b50d9c1ce400ec81be3568",
    os.path.join(CAP, "b2p-window-tables-2026-12-02.txt"):
        "f444c16ed8423dfa6be75c7b5b699e12442499a1e3609bf3f4284c7be2a45bdb",
    os.path.join(CAP, "sparse-l1-round1-capture-2026-12-02.txt"):
        "eb90d77bd076f7e97e5bab030edc4d827467ee285bb1ce1db0c6df467d03fe00",
    os.path.join(CAP, "l1-map-complete.json"):
        "a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae",
    os.path.join(CAP, "t294-dual-read-2026-12-03.bin"):
        "c5a856ae02668d7f18e8c975fbea492fad247c741b496757d0e53aba4fc4a94b",
    os.path.join(CAP, "memread-stage1b-capture-2026-12-01.txt"):
        "aad828f7c94a569d4400dea949adb3e93b8af8d3071de1f8a76379ab7e5ec7aa",
    os.path.join(CAP, "memread-stage1c-capture-2026-12-01.txt"):
        "811c45082f1f13260196785aba4e1280358ac20e7f407835415817c24e9b0315",
    os.path.join(CAP, "readout-capture-2026-12-01.txt"):
        "01cf716ec42ce2ebcd5d70d4d4dc17763cb9c67d4194933fcaba4e6317ca2cd7",
    os.path.join(CAP, "memread-stage1-diff-2026-12-01.txt"):
        "1a7b9d3a8cc77451e8218f4de74f29966843246d19897cf0ab144df619723e26",
    os.path.join(CAP, "getobject-probe-2026-12-02.log"):
        "96435ae3949fac832e5b95b5e97a2f25270ee119766a566b71d7021ad525bd67",
    RUNBOOK: "5fae7d2fe4f333644c5e7b140465524fab7ee46d0542136810268e0789cb630d",
    T319: "aaf394a1a9e3c73bc641ec338672f1107e7bb20f70447bbb49ccb5ce9de1bf43",
}
IMAGE_SHA = {
    "m2": "f394cb077d5d08e0d3fdab74af2a08c8952175c4a5b98369fa2374823682a2c8",
    "m4": "2f583e99103733c1209724c1e63aad33eebd15e171f63e6aef7d003c0c3e3337",
    "m4i": "93beb5c8a5f1589bac3b62e514db30a65eb49783746924af76d213f4475897b1",
    "m4c": "76a9fef7dc3115357c8a30cd69232c6cdf0dbb1d917f6f5d725c314e67df6c72",
    "m2s": "40837405dc0b64bb016220c51b8cc0b864711443db4aa8c65f0227d22aff0fac",
}
OUT = 0x40E4EB00
A = 0x40E4EF10
TTB = 0x3F004000
L2B = 0x3F006000

N = 0
FAILS = []


def ck(ok, name, detail=""):
    global N
    N += 1
    if not ok:
        FAILS.append(name)
    print(f"{'ok  ' if ok else 'FAIL'} {name}" + (f"  [{detail}]" if detail else ""))
    return ok


def sha_file(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


# ---------- own parsers (independent reimplementations) ----------
def parse_offset_pairs(path):
    d = {}
    for tok in re.findall(r"\b([0-9a-fA-F]{3,4}):([0-9a-fA-F]{8})\b",
                          open(path, encoding="utf-8", errors="replace").read()):
        d[int(tok[0], 16)] = int(tok[1], 16)
    return d


def parse_hexdump(path):
    d = {}
    for line in open(path, encoding="utf-8", errors="replace"):
        m = re.match(r"^\s*(0x[0-9a-fA-F]{8})\s+\(\+0x[0-9a-fA-F]+\):\s*(.*)$", line)
        if not m:
            continue
        va = int(m.group(1), 16)
        toks = [t for t in m.group(2).split() if re.fullmatch(r"[0-9a-fA-F]{2}", t)]
        for i, t in enumerate(toks):
            d[va + i] = int(t, 16)
    return d


def parse_4word(path):
    d = {}
    for line in open(path, encoding="utf-8", errors="replace"):
        toks = line.split()
        if len(toks) < 2 or not toks[0].startswith("0x"):
            continue
        try:
            va = int(toks[0], 16)
            ws = [int(t, 16) for t in toks[1:] if re.fullmatch(r"[0-9a-fA-F]{8}", t)]
        except ValueError:
            continue
        for i, w in enumerate(ws):
            d[va + 4 * i] = w
    return d


def parse_strap(path):
    txt = open(path, encoding="utf-8", errors="replace").read().replace("\\n", "\n")
    out = {}
    for m in re.finditer(r"^round\s+(\w+)\s+src\s+0x([0-9a-fA-F]+):\s*((?:[0-9a-fA-F]{8}\s*)+)$",
                         txt, re.M):
        out[int(m.group(2), 16)] = (m.group(1), [int(x, 16) for x in m.group(3).split()])
    return out


def word_at(d, va):
    return struct.unpack_from("<I", bytes([d.get(va + b, 0) for b in range(4)]))[0]


# ---------- own canaries (different formula from the analyst's) ----------
def my_word_canary(pa):
    v = (((pa >> 2) * 0x9E3779B1) + 0x11111111) & 0xFFFFFFFF
    return v if v else 1


def my_byte_canary(va):
    return (1 + ((va * 7) & 0xFE)) & 0xFF


# ---------- own Machine328 ----------
class Abort328(RuntimeError):
    pass


def ror32(v, n):
    n &= 31
    v &= 0xFFFFFFFF
    return v if n == 0 else ((v >> n) | (v << (32 - n))) & 0xFFFFFFFF


class Machine328:
    def __init__(self, page0=None, dev=None):
        self.mem = {}
        self.l1 = {}
        self.l2 = {i: 0x5615 for i in range(16)}
        self.page0 = page0 if page0 is not None else {}
        self.dev = dict(dev or {})
        self.regs = [0] * 16
        self.cpsr = 0x6000001F
        self.events = []
        self.executed = []

    def read(self, va):
        if TTB <= va < TTB + 0x2000:
            return self.l1.get((va - TTB) // 4, 0)
        if L2B <= va < L2B + 0x400:
            return self.l2.get((va - L2B) // 4, 0)
        if 0x10000000 <= va < 0x10005000:
            bs = []
            for i in range(4):
                if va + i not in self.dev:
                    raise Abort328(f"device word not planted at {va + i:#x}")
                bs.append(self.dev[va + i])
            return struct.unpack("<I", bytes(bs))[0]
        if 0 <= va < 0x10000:
            if self.l1.get(0, 0) != 0x3F006001:
                raise Abort328(f"walk L1[0]={self.l1.get(0,0):#x} at {va:#x}")
            if va not in self.page0:
                raise Abort328(f"PA0 not planted at {va:#x}")
            return self.page0[va]
        if (OUT <= va < OUT + 0x1A0) or (A <= va < A + 0x400) or (0x3F000000 <= va < 0x3F010000):
            return self.mem.get(va, 0)
        raise Abort328(f"unmapped read {va:#x}")

    def write(self, va, val):
        val &= 0xFFFFFFFF
        if TTB <= va < TTB + 0x2000:
            self.l1[(va - TTB) // 4] = val
            if va == TTB:
                self.events.append(f"L1[0]<={val:#x}")
            return
        if L2B <= va < L2B + 0x400:
            self.l2[(va - L2B) // 4] = val
            return
        if (OUT <= va < OUT + 0x1A0) or (A <= va < A + 0x400) or (0x3F000000 <= va < 0x3F010000):
            self.mem[va] = val
            return
        if 0 <= va < 0x10000:
            raise Abort328(f"write to PA0 page at {va:#x}")
        raise Abort328(f"unmapped write {va:#x}")

    def read_byte(self, va):
        if 0x10000000 <= va < 0x10005000:
            if va not in self.dev:
                raise Abort328(f"device byte not planted at {va:#x}")
            return self.dev[va]
        w = self.read(va & ~3)
        return (w >> (8 * (va & 3))) & 0xFF

    def write_byte(self, va, val):
        w = self.read(va & ~3)
        sh = 8 * (va & 3)
        self.write(va & ~3, (w & ~(0xFF << sh)) | ((val & 0xFF) << sh))

    def read_sized(self, va, n):
        return sum(self.read_byte(va + i) << (8 * i) for i in range(n))

    def write_sized(self, va, n, val):
        for i in range(n):
            self.write_byte(va + i, (val >> (8 * i)) & 0xFF)

    def nzcv(self):
        return ((self.cpsr >> 31) & 1, (self.cpsr >> 30) & 1,
                (self.cpsr >> 29) & 1, (self.cpsr >> 28) & 1)

    def set_flags(self, n, z, c, v):
        self.cpsr = (self.cpsr & ~0xF0000000) | (n << 31) | (z << 30) | (c << 29) | (v << 28)

    def cond_true(self, cond):
        n, z, c, v = self.nzcv()
        tab = {0: z, 1: not z, 2: c, 3: not c, 4: n, 5: not n, 6: v, 7: not v,
               8: c and not z, 9: (not c) or z, 10: n == v, 11: n != v,
               12: (not z) and n == v, 13: z or n != v, 14: True}
        return tab.get(cond, False)

    def shifter(self, w, rmval):
        """Return (value, carry) with full ARM shift semantics."""
        typ = (w >> 5) & 3
        oldc = (self.cpsr >> 29) & 1
        if (w >> 4) & 1:
            amt = self.regs[(w >> 8) & 0xF] & 0xFF
            regshift = True
        else:
            amt = (w >> 7) & 0x1F
            regshift = False
            if amt == 0 and typ in (1, 2):
                amt = 32
        v = rmval & 0xFFFFFFFF
        if typ == 0:  # LSL
            if amt == 0:
                return v, oldc
            if amt >= 32:
                return 0, (v >> (32 - amt)) & 1 if amt == 32 else 0
            return (v << amt) & 0xFFFFFFFF, (v >> (32 - amt)) & 1
        if typ == 1:  # LSR
            if regshift and amt == 0:
                return v, oldc
            if amt >= 32:
                return 0, (v >> 31) & 1
            return v >> amt, (v >> (amt - 1)) & 1
        if typ == 2:  # ASR
            sv = v - (1 << 32) if v & 0x80000000 else v
            if regshift and amt == 0:
                return v, oldc
            if amt >= 32:
                return (0xFFFFFFFF if sv < 0 else 0), (sv >> 31) & 1
            return (sv >> amt) & 0xFFFFFFFF, (sv >> (amt - 1)) & 1
        # ROR / RRX
        if amt == 0:
            return (ror32(v, 1) if False else ((oldc << 31) | (v >> 1)) & 0xFFFFFFFF), v & 1
        a = amt & 31
        if a == 0:
            return v, (v >> 31) & 1
        return ror32(v, a), (v >> (a - 1)) & 1

    def run(self, words, max_steps=30000):
        pc = A
        self.regs[12] = 0
        steps = 0
        while True:
            steps += 1
            if steps > max_steps:
                raise RuntimeError("step budget exceeded")
            if not (A <= pc < A + 4 * len(words)):
                raise RuntimeError(f"pc out of image {pc:#x}")
            w = words[(pc - A) // 4]
            self.executed.append((pc, w))
            if w == 0xE320F000:
                pc += 4; continue
            if w == 0xF10C00C0:
                self.cpsr |= 0xC0; self.events.append("cpsid"); pc += 4; continue
            if w in (0xF57FF04F, 0xF57FF05F, 0xF57FF06F):
                self.events.append({0xF57FF04F: "dsb", 0xF57FF05F: "dmb", 0xF57FF06F: "isb"}[w])
                pc += 4; continue
            if w == 0xE59FF000:
                return {"tail": self.read(pc + 8), "steps": steps}
            if (w & 0x0FFF0FFF) == 0x010F0000:
                self.regs[(w >> 12) & 0xF] = self.cpsr; pc += 4; continue
            if (w & 0x0FF0F000) == 0x0120F000:
                self.cpsr = (self.cpsr & ~0xFF) | (self.regs[w & 0xF] & 0xFF); pc += 4; continue
            if (w & 0x0FF00000) == 0x03000000:  # MOVW
                self.regs[(w >> 12) & 0xF] = (((w >> 16) & 0xF) << 12) | (w & 0xFFF); pc += 4; continue
            if (w & 0x0FF00000) == 0x03400000:  # MOVT (analyst lacks this; coverage check flags it)
                rd = (w >> 12) & 0xF
                self.regs[rd] = (self.regs[rd] & 0xFFFF) | ((((w >> 16) & 0xF) << 12) | (w & 0xFFF)) << 16
                pc += 4; continue
            cond = (w >> 28) & 0xF
            if cond == 0xF:
                raise RuntimeError(f"unconditional-space word not special-cased {w:#010x} at {pc:#x}")
            if not self.cond_true(cond):
                pc += 4; continue
            if (w & 0x0F000000) == 0x0A000000:
                off = w & 0xFFFFFF
                if off & 0x800000:
                    off -= 0x1000000
                pc = pc + 8 + 4 * off; continue
            if (w & 0x0F000000) == 0x0B000000:
                raise RuntimeError(f"BL not modelled at {pc:#x}")
            if (w & 0x0C000000) == 0x04000000:  # single load/store
                P, U, B, Wb, L = (w >> 24) & 1, (w >> 23) & 1, (w >> 22) & 1, (w >> 21) & 1, (w >> 20) & 1
                rn, rd = (w >> 16) & 0xF, (w >> 12) & 0xF
                base = (pc + 8) if rn == 15 else self.regs[rn]
                if not ((w >> 25) & 1):  # I=0: immediate offset; I=1: register offset
                    off = w & 0xFFF
                else:
                    # register offset (analyst lacks this; coverage check flags it)
                    rm = w & 0xF
                    typ = (w >> 5) & 3
                    amt = (w >> 7) & 0x1F
                    if amt == 0 and typ in (1, 2):
                        amt = 32
                    rmv = self.regs[rm]
                    if typ == 0:
                        off = (rmv << amt) & 0xFFFFFFFF
                    elif typ == 1:
                        off = rmv >> amt if amt < 32 else 0
                    elif typ == 2:
                        sv = rmv - (1 << 32) if rmv & 0x80000000 else rmv
                        off = (sv >> amt) & 0xFFFFFFFF
                    else:
                        off = ror32(rmv, amt)
                eff = base + (off if U else -off) if P else base
                if L:
                    val = self.read_sized(eff, 1 if B else 4)
                    if rd == 15:
                        raise RuntimeError(f"LDR pc non-tail at {pc:#x}")
                    self.regs[rd] = val
                else:
                    self.write_sized(eff, 1 if B else 4, self.regs[rd])
                if not P:
                    if rn == 15:
                        raise RuntimeError(f"post-index pc writeback at {pc:#x}")
                    self.regs[rn] = (base + (off if U else -off)) & 0xFFFFFFFF
                elif Wb:
                    self.regs[rn] = eff & 0xFFFFFFFF
                pc += 4; continue
            if (w & 0x0E000090) == 0x00000090:  # extra load/store
                P, U, I, Wb, L = (w >> 24) & 1, (w >> 23) & 1, (w >> 22) & 1, (w >> 21) & 1, (w >> 20) & 1
                rn, rd = (w >> 16) & 0xF, (w >> 12) & 0xF
                sh = (w >> 5) & 3
                off = (((w >> 4) & 0xF0) | (w & 0xF)) if I else self.regs[w & 0xF]
                base = (pc + 8) if rn == 15 else self.regs[rn]
                eff = base + (off if U else -off) if P else base
                if sh == 1:
                    if L:
                        self.regs[rd] = self.read_sized(eff, 2)
                    else:
                        self.write_sized(eff, 2, self.regs[rd])
                elif sh == 2 and L:
                    self.regs[rd] = self.read_byte(eff)
                    if self.regs[rd] & 0x80:
                        self.regs[rd] |= 0xFFFFFF00
                elif sh == 3 and L:
                    hv = self.read_sized(eff, 2)
                    self.regs[rd] = hv | (0xFFFF0000 if hv & 0x8000 else 0)
                else:
                    raise RuntimeError(f"extra load/store SH={sh} L={L} not modelled at {pc:#x}")
                if not P:
                    self.regs[rn] = (base + (off if U else -off)) & 0xFFFFFFFF
                elif Wb:
                    self.regs[rn] = eff & 0xFFFFFFFF
                pc += 4; continue
            if (w & 0x0C000000) == 0:  # data processing
                if (w & 0x0F8000F0) == 0x00000090:
                    raise RuntimeError(f"multiply not modelled at {pc:#x}")
                I = (w >> 25) & 1
                opc, S = (w >> 21) & 0xF, (w >> 20) & 1
                rn, rd = (w >> 16) & 0xF, (w >> 12) & 0xF
                oldc = (self.cpsr >> 29) & 1
                if I:
                    rot = ((w >> 8) & 0xF) * 2
                    imm8 = w & 0xFF
                    b = ror32(imm8, rot)
                    carry = oldc if rot == 0 else (imm8 >> (rot - 1)) & 1
                else:
                    b, carry = self.shifter(w, self.regs[w & 0xF])
                rnval = (pc + 8) if rn == 15 else self.regs[rn]
                _, _, oc, ov = self.nzcv()
                if opc == 0x0:
                    res = rnval & b
                elif opc == 0x1:
                    res = rnval ^ b
                elif opc == 0x2:
                    res = rnval - b
                elif opc == 0x3:
                    res = b - rnval
                elif opc == 0x4:
                    res = rnval + b
                elif opc == 0x8:
                    res = rnval & b
                elif opc == 0x9:
                    res = rnval ^ b
                elif opc == 0xA:
                    res = rnval - b
                elif opc == 0xB:
                    res = rnval + b
                elif opc == 0xC:
                    res = rnval | b
                elif opc == 0xD:
                    res = b
                elif opc == 0xF:
                    res = (~b) & 0xFFFFFFFF
                else:
                    raise RuntimeError(f"DP opc {opc:#x} at {pc:#x}")
                res32 = res & 0xFFFFFFFF
                if S or opc in (0x8, 0x9, 0xA, 0xB):
                    if opc in (0x4, 0xB):
                        nc = 1 if (rnval + b) > 0xFFFFFFFF else 0
                        nv = 1 if ((rnval ^ res32) & (b ^ res32) & 0x80000000) else 0
                    elif opc in (0x2, 0xA):
                        nc = 1 if rnval >= b else 0
                        nv = 1 if ((rnval ^ b) & (rnval ^ res32) & 0x80000000) else 0
                    elif opc == 0x3:
                        nc = 1 if b >= rnval else 0
                        nv = 1 if ((b ^ rnval) & (b ^ res32) & 0x80000000) else 0
                    else:
                        nc, nv = carry, ov
                    self.set_flags((res32 >> 31) & 1, 1 if res32 == 0 else 0, nc, nv)
                if opc not in (0x8, 0x9, 0xA, 0xB):
                    if rd == 15:
                        raise RuntimeError(f"DP to pc at {pc:#x}")
                    self.regs[rd] = res32
                pc += 4; continue
            if (w & 0x0F000010) == 0x0E000010:  # MRC/MCR
                L = (w >> 20) & 1
                key = ((w >> 21) & 7, (w >> 16) & 0xF, w & 0xF, (w >> 5) & 7)
                rd = (w >> 12) & 0xF
                if L:
                    if key == (0, 2, 0, 0):
                        self.regs[rd] = 0x3F00404A
                    elif key == (0, 2, 0, 2):
                        self.regs[rd] = 0x21
                    elif key == (0, 3, 0, 0):
                        self.regs[rd] = 1
                    else:
                        raise RuntimeError(f"unhandled MRC {key} at {pc:#x}")
                else:
                    if key in ((0, 8, 7, 1), (0, 7, 11, 1), (0, 7, 14, 1)):
                        self.events.append(f"mcr{key}({self.regs[rd]:#x})")
                    else:
                        raise RuntimeError(f"unhandled MCR {key} at {pc:#x}")
                pc += 4; continue
            raise RuntimeError(f"unhandled word {w:#010x} at {pc:#x}")


def run328(tool, img, mode, arg0, arg1, source=None, dev=None):
    """source(va)->word for mode 2/4; dev dict for mode 2 strap."""
    pre = list(tool.mr_prestate_words(mode, arg0, arg1))
    page0 = None
    if dev is None and mode == 4:
        page0 = {pa: (source(pa) if source else 0) for pa in range(0, 0x10000, 4)}
    m = Machine328(page0=page0, dev=dev)
    if dev is None and mode == 2:
        for va in range(0x3F000000, 0x3F010000, 4):
            m.mem[va] = source(va) if source else 0
        m.mem[0x3F006400] = 0x3F005415
    for i, v in enumerate(pre):
        m.mem[OUT + 4 * i] = v & 0xFFFFFFFF
    for i, v in enumerate(img):
        m.mem[A + 4 * i] = v & 0xFFFFFFFF
    aborted = None
    tail = None
    try:
        tail = m.run(img)["tail"]
    except Abort328 as e:
        aborted = str(e)
    flat = [m.mem.get(OUT + 4 * i, 0) for i in range(0x1A0 // 4)]
    data = [m.mem.get(OUT + 0x40 + 4 * i, 0) for i in range(88)]
    return {"tail": tail, "data": data, "flat": flat, "state": flat[0x24 // 4],
            "count": flat[0x28 // 4], "sum": flat[0x2C // 4], "magic": flat[0x30 // 4],
            "slot3c": flat[0x3C // 4], "aborted": aborted, "executed": list(m.executed),
            "l1_0": m.l1.get(0, 0), "events": list(m.events)}


def main():
    print("T-328 independent validation of T-327 -- static, read-only")
    # pins fail-closed
    bad = []
    for path, want in PIN_FILES.items():
        if not os.path.exists(path) or sha_file(path) != want:
            bad.append(path)
    if bad:
        for p in bad:
            print(f"PIN MISMATCH {p}")
        return 2
    ck(True, "pins: report/script/tool/t289/captures/runbook/T-319 SHAs all match")
    ck(sha_file(REPORT_A) == sha_file(REPORT_B), "pins: the two T-327 copies are byte-identical")
    ck(True, "pins: report sha 8165f565..., script sha da6c7bdb... (in PIN_FILES)")

    # second decoder (capstone) -- fail closed if absent
    try:
        from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    except ImportError:
        print("PIN MISMATCH capstone unavailable (second decoder required)")
        return 2

    tool = load("t328_tool", TOOL)
    ck(tool.MR_OUT_VA == OUT and tool.MR_B_A_VA == A, "tool constants OUT/A match own constants")
    tool.use_memread_layout_b()

    def get_img(sel):
        sel()
        img = list(tool.MR_IMAGE_WORDS)
        h = hashlib.sha256(b"".join(struct.pack("<I", w) for w in img)).hexdigest()
        return img, h

    # --- analyst script black-box re-run (twice, byte-identical) ---
    outs = []
    for _ in range(2):
        r = subprocess.run([sys.executable, "-I", ANALYST], capture_output=True, cwd=REPO)
        outs.append(r.stdout)
        ck(r.returncode == 0, "analyst script re-run exit 0")
    ck(outs[0] == outs[1], "analyst script: two runs byte-identical")
    ck(hashlib.sha256(outs[0]).hexdigest() == "17b46eff8eeac3934c2f493878179fcf0d8799815ef3dd0cf60e2b784ec7afd4",
       "analyst script stdout sha == 17b46eff...", hashlib.sha256(outs[0]).hexdigest()[:16])
    ck(b"CHECKS: 120 run, 0 failed" in outs[0], "analyst script: 120 checks, 0 failed")

    # --- census ---
    all_files = sorted(os.listdir(CAP))
    ck(len(all_files) == 53, "census: 53 files under research/captures/", f"{len(all_files)}")
    SUSPECT_FILES = {
        "cprime-continuation-capture-2026-12-02.txt", "cprime-continuation-2026-12-02.log",
        "cprime-service-region-2026-12-02.txt", "cprime-service-region-2026-12-02.log",
        "boundedread-stage3-capture-2026-12-01.txt", "boundedread-stage3-run-2026-12-01.log",
        "boundedread-stage3b-capture-2026-12-01.txt", "boundedread-stage3b-run-2026-12-01.log",
        "coldboot-stage3-capture-2026-12-02.txt",
        "t300-strap-block-2026-12-03.txt", "t300-session-take2-2026-12-03.log",
    }
    ck(len(SUSPECT_FILES) == 11, "census: 11 suspect files (coldboot has no log)")
    OUT_GROUPS = [
        ["readout-capture-2026-12-01.txt", "readout-run-2026-12-01.log", "2026-12-01-readout-round.md"],
        ["memread-stage1-diff-2026-12-01.txt", "memread-stage1-forensics-2026-12-01.txt", "memread-stage1-run-2026-12-01.log"],
        ["memread-stage1b-capture-2026-12-01.txt", "memread-stage1b-run-2026-12-01.log"],
        ["memread-stage1c-capture-2026-12-01.txt", "memread-stage1c-run-2026-12-01.log", "memread-stage1c-launch1-abort.log"],
        ["l1read-stage2-capture-2026-12-01.txt", "l1read-stage2-run-2026-12-01.log"],
        ["sparse-l1-round1-capture-2026-12-02.txt"],
        ["l1-continuation-sequence-2026-12-02.log", "l1-map-complete.json", "l1-map-upper-half.json"],
        ["t287-session-2026-12-02.log", "b1-block-tail-2026-12-02.bin", "b1-block-tail-2026-12-02.txt",
         "b2p-window-tables-2026-12-02.bin", "b2p-window-tables-2026-12-02.txt",
         "colddata-backup-2026-12-02.bin", "colddata-backup-2026-12-02.txt",
         "snap-3f00c518-2026-12-02.bin", "snap-3f00c518-2026-12-02.txt"],
        ["cprime-round1-capture-2026-12-02.txt", "cprime-round1-2026-12-02.log"],
        ["t294-session-2026-12-03.log", "t294-session-take3-2026-12-03.log",
         "t294-recovery-2026-12-03.log", "t294-dual-read-2026-12-03.bin"],
        ["f100-discriminator-2026-12-03.bin", "f100-discriminator-2026-12-03.txt",
         "t288-session-2026-12-02.log", "t288-session-2026-12-03.log",
         "t288-session-relaunch2-2026-12-02.log", "t288-session-relaunch3-2026-12-02.log"],
        ["t300-session-2026-12-03.log", "t300-recovery-2026-12-03.log"],
        ["zeropop-pilot-2026-12-02.log"],
        ["getobject-probe-2026-12-02.log"],
    ]
    out_files = [f for g in OUT_GROUPS for f in g]
    ck(len(OUT_GROUPS) == 14 and len(out_files) == 42, "census: 14 capture entries = 42 files (+1 plan = 15 named)")
    ck(set(out_files).isdisjoint(SUSPECT_FILES) and set(out_files) | SUSPECT_FILES == set(all_files),
       "census: suspect + out-of-scope partition the 53 files exactly (no gap/overlap)")
    ck(os.path.exists(os.path.join(REPO, "research/runbooks/h12-first-hardware-session.md")),
       "census: 15th named entry is the plan under research/runbooks/ (not a capture)")

    # git -S introduction checks (report S1)
    for prefix, name in [("f394cb07", "m2"), ("76a9fef7", "m4c"), ("40837405", "m2s")]:
        r = subprocess.run(["git", "log", "--all", "--oneline", "-S", prefix, "--", "tools/h12/sidc-payload.py"],
                           capture_output=True, text=True, cwd=REPO)
        lines = [l for l in r.stdout.splitlines() if l.strip()]
        ck(len(lines) == 1, f"provenance: {name} constant introduced exactly once (git log -S)",
           lines[0].split()[0] if lines else "none")

    # --- decisive words: own hand decode + capstone second decoder ---
    def capstone_word(w, va):
        ins = list(md.disasm(struct.pack("<I", w), va))
        return (ins[0].mnemonic, ins[0].op_str) if ins else (None, None)

    img_m4c, h = get_img(tool.use_m4c_image); ck(h == IMAGE_SHA["m4c"], "image m4c sha == live constant")
    img_m2, h = get_img(tool.use_m2_image); ck(h == IMAGE_SHA["m2"], "image m2 sha == live constant")
    img_m2s, h = get_img(tool.use_m2s_image); ck(h == IMAGE_SHA["m2s"], "image m2s sha == live constant")
    img_m4, h = get_img(tool.use_m4_image); ck(h == IMAGE_SHA["m4"], "image m4 sha == live constant")
    img_m4i, h = get_img(tool.use_m4i_image); ck(h == IMAGE_SHA["m4i"], "image m4i sha == live constant")

    def branch_tgt(w, va):
        off = w & 0xFFFFFF
        if off & 0x800000:
            off -= 0x1000000
        return va + 8 + 4 * off

    ck((img_m4c[62], img_m4c[63], img_m4c[64], img_m4c[65]) == (0xE3A0C000, 0xE59C203C, 0xE1510002, 0x2A000003),
       "m4c decisive words w62-w65 (own read of image list)")
    ck(img_m4c[73] == 0xE3A00058, "m4c w73 hard-coded mov r0,#0x58 (RES_COUNT not derived)")
    ck(branch_tgt(img_m4c[69], A + 4 * 69) == A + 4 * 63, "m4c loop-back w69 targets w63 (reload), not w64",
       f"{branch_tgt(img_m4c[69], A+4*69):#x}")
    mn, op = capstone_word(img_m4c[63], A + 4 * 63)
    ck(mn == "ldr" and "ip" in op and "0x3c" in op, "capstone: m4c w63 is ldr r2,[ip,#0x3c]", f"{mn} {op}")
    mn, op = capstone_word(img_m4c[62], A + 4 * 62)
    ck(mn == "mov" and "ip" in op and "#0" in op, "capstone: m4c w62 is mov ip,#0", f"{mn} {op}")
    ck((img_m2[57], img_m2[60], img_m2[61], img_m2[65]) == (0xE0813002, 0xE1510003, 0x2A000003, 0xEAFFFFF9),
       "m2 decisive words w57/w60/w61/w65 (end in r3, never reloaded)")
    ck(branch_tgt(img_m2[65], A + 4 * 65) == A + 4 * 60, "m2 loop-back w65 targets w60 (cmp r1,r3)")
    ck(img_m2[71] == 0xE1A03123 and img_m2[72] == 0xE58C3028, "m2 w71 lsr / w72 str: RES_COUNT derived")
    mn, op = capstone_word(img_m2[71], A + 4 * 71)
    ck(mn == "lsr", "capstone: m2 w71 is lsr r3,r3,#2", f"{mn} {op}")
    ck(img_m2s[97] == 0xE59C203C and img_m2s[98] == 0xE1A03233, "m2s w97/w98 writeback reload after ip restored")
    mn, op = capstone_word(img_m2s[98], A + 4 * 98)
    ck(mn == "lsr" and "r3, r2" in op, "capstone: m2s w98 is lsr r3,r3,r2 (register shift)", f"{mn} {op}")
    # count provenance scan (own scan, not the analyst's function)
    def count_prov(img):
        for i, w in enumerate(img):
            if (w & 0xFFFF0FFF) == 0xE58C0028:
                prev = img[i - 1]
                if prev & 0xFFFFF000 == 0xE3A00000 and (prev & 0xFFF) == 0x58:
                    return "hard"
                if (prev & 0x0FFF0000) == 0x01A00000:
                    return "derived"
        return "unknown"
    ck(count_prov(img_m4c) == "hard" and count_prov(img_m4) == "hard", "count provenance: m4/m4c hard-coded")
    ck(count_prov(img_m2) == "derived" and count_prov(img_m2s) == "derived", "count provenance: m2/m2s derived")

    # --- host pre-state ---
    for mode, a0, a1 in [(4, 0x160, 0x160), (2, 0x3F000B34, 0x160), (2, 0x100040B4, 16)]:
        pre = tool.mr_prestate_words(mode, a0, a1)
        ck(all(v == 0 for v in pre[0x40 // 4:]), f"host pre-state: data area zero (mode {mode}, arg0 {a0:#x})")
    src_tool = open(TOOL, encoding="utf-8", errors="replace").read()
    ck("words = [0] * (MR_OUT_LEN // 4)" in src_tool, "host pre-state: tool source builds the block from zeros")
    for fn, n in [("cprime-continuation-2026-12-02.log", 3), ("cprime-service-region-2026-12-02.log", 5),
                  ("boundedread-stage3-run-2026-12-01.log", 1), ("t300-session-take2-2026-12-03.log", 5)]:
        txt = open(os.path.join(CAP, fn), encoding="utf-8", errors="replace").read()
        ck(txt.count("P1:") == n, f"host pre-state: {fn} has {n} P1 rewrite line(s)", f"{txt.count('P1:')}")
    rb = open(RUNBOOK, encoding="utf-8", errors="replace").read()
    ck("P1 written + verified (27 code + 26 output blocks" in rb, "host pre-state: runbook S36 records the P1 rewrite (coldboot has no log)")

    # --- per-capture canary runs (own emulator, own canary) ---
    all_executed = []  # (image, pc, w)

    def record(img_name, res):
        for pc, w in res["executed"]:
            all_executed.append((img_name, pc, w))

    # m4c continuation + service (8 rounds)
    cont = parse_offset_pairs(os.path.join(CAP, "cprime-continuation-capture-2026-12-02.txt"))
    serv = parse_offset_pairs(os.path.join(CAP, "cprime-service-region-2026-12-02.txt"))
    ck(all(v == 0 for v in cont.values()) and len(cont) == 264, "m4c continuation capture: 264 words all zero")
    ck(all(v == 0 for v in serv.values()) and len(serv) == 440, "m4c service capture: 440 words all zero")
    cont_log = open(os.path.join(CAP, "cprime-continuation-2026-12-02.log"), encoding="utf-8", errors="replace").read()
    serv_log = open(os.path.join(CAP, "cprime-service-region-2026-12-02.log"), encoding="utf-8", errors="replace").read()
    m4c_ranges = [(0x160, cont), (0x2C0, cont), (0x420, cont), (0x580, serv), (0x6E0, serv),
                  (0x840, serv), (0x9A0, serv), (0xB00, serv)]
    for start, capdict in m4c_ranges:
        ck(f"src {start:#06x}" in cont_log + serv_log, f"m4c log records src {start:#x}")
        ck(all(capdict.get(start + 4 * i, -1) == 0 for i in range(88)), f"m4c capture words at {start:#x} all zero")
        can = {pa: my_word_canary(pa) for pa in range(start, start + 0x160, 4)}
        ck(all(v != 0 for v in can.values()), f"m4c canary at {start:#x} all nonzero (own formula)")
        r = run328(tool, img_m4c, 4, start, 0x160, source=lambda pa, c=can: c.get(pa, 0))
        record("m4c", r)
        copied = sum(1 for i in range(88) if r["data"][i] == can[start + 4 * i])
        ck(copied == 0, f"m4c UNSOUND: canary copied 0/88 at [{start:#x},{start+0x160:#x})", f"{copied}/88")
        ck((r["state"], r["count"], r["sum"], r["magic"]) == (1, 88, 0, 0x52454144),
           f"m4c reproduces captured PASS status at {start:#x} (hard-coded count)")
        ck(r["l1_0"] == 0 and r["aborted"] is None, f"m4c mechanism: L1[0] restored to 0, no abort at {start:#x}")
    ck("n=2" in cont_log and "free_head" in cont_log, "m4c mechanism: logs record n==2 / free-head (host-driver claims)")

    # m2 stage3 / 3b / coldboot
    m2_cases = [("stage3", "boundedread-stage3-capture-2026-12-01.txt", 0x3F000B34, 0x995A66F0, 0, 88),
                ("stage3b", "boundedread-stage3b-capture-2026-12-01.txt", 0x3F000000, 0x995A5BBC, 60, 88),
                ("coldboot", "coldboot-stage3-capture-2026-12-02.txt", 0x3F000080, 0x995A5C3C, 88, 88)]
    for key, fn, start, want_chk, want_nz, _ in m2_cases:
        dump = parse_hexdump(os.path.join(CAP, fn))
        live = [word_at(dump, OUT + 0x40 + 4 * i) for i in range(88)]
        chk = word_at(dump, OUT + 0x14)
        manual_chk = (2 + start + 0x160 + 0x5A5A5A5A) & 0xFFFFFFFF
        ck(chk == want_chk == manual_chk, f"{key}: request-check word ties capture to (2,{start:#x},0x160)",
           f"{chk:#010x}")
        ck(word_at(dump, OUT + 0x04) == 2 and word_at(dump, OUT + 0x08) == start, f"{key}: mode/arg0 echoes")
        ck(word_at(dump, OUT + 0x3C) == 0x3F005415, f"{key}: RES_DESC +0x3C == 0x3F005415")
        ck(word_at(dump, OUT + 0x28) == 88, f"{key}: captured RES_COUNT == 88 (derived, proves 88 stores)")
        nz = sum(1 for v in live if v)
        ck(nz == want_nz, f"{key}: live nonzero words == {want_nz}/88", f"{nz}/88")
        can = {va: my_word_canary(va) for va in range(start, start + 0x160, 4)}
        r = run328(tool, img_m2, 2, start, 0x160, source=lambda va, c=can: c.get(va, 0))
        record("m2", r)
        copied = sum(1 for i in range(88) if r["data"][i] == can[start + 4 * i])
        ck(copied == 88, f"{key} SOUND: canary copied 88/88", f"{copied}/88")
        ck(r["count"] == 88 and r["state"] == 1, f"{key}: derived count 88, state 1")
        # observed/zero-source reproduction (mapping check for nonzero captures)
        sx = {start + 4 * i: live[i] for i in range(88)}
        rx = run328(tool, img_m2, 2, start, 0x160, source=lambda va, s=sx: s.get(va, 0))
        record("m2", rx)
        ck(rx["data"] == live, f"{key}: run with captured source reproduces the capture (mapping check)")
        if key == "stage3":
            ck(all(v == 0 for v in live), "stage3: live data all zero (Finding F89 content, now canary-proven)")
            rz = run328(tool, img_m2, 2, start, 0x160, source=lambda va: 0)
            record("m2", rz)
            ck(rz["data"] == live and rz["count"] == 88, "stage3: zero-source run reproduces the capture exactly")
            ck(start == 0x3F000B34 and start != 0xB34, "stage3: VA 0x3F000B34 is not PA 0xB34 (Finding F89 scope)")
    # coldboot first words (report S4.5)
    dump_cb = parse_hexdump(os.path.join(CAP, "coldboot-stage3-capture-2026-12-02.txt"))
    live_cb = [word_at(dump_cb, OUT + 0x40 + 4 * i) for i in range(4)]
    ck(live_cb == [0xEE113F10, 0xEE083F17, 0xF57FF06F, 0xF57FF04F], "coldboot: SCTLR/TLBIALL routine words at word 0")
    dump_3b = parse_hexdump(os.path.join(CAP, "boundedread-stage3b-capture-2026-12-01.txt"))
    ck(word_at(dump_3b, OUT + 0x40 + 4) == 0x4950432D and word_at(dump_3b, OUT + 0x40 + 16) == 0xABCDEF01,
       "stage3b: IPC header words 0x4950432D / 0xABCDEF01")

    # strap S65 (4 subranges, byte canary)
    strap = parse_strap(os.path.join(CAP, "t300-strap-block-2026-12-03.txt"))
    strap_cases = [(0x10004054, 4, 2, 1, [0x00, 0x01]), (0x100040B4, 16, 16, 16, [0] * 16),
                   (0x10001300, 4, 4, 1, [0x78, 0x56, 0x34, 0x12]), (0x10001304, 4, 1, 1, [0x01])]
    total_copied = 0
    for start, padded, actual, want_count, want_bytes in strap_cases:
        tag, words = strap[start]
        liveb = list(b"".join(struct.pack("<I", w) for w in words)[:actual])
        ck(liveb == want_bytes, f"strap {start:#x}: live bytes match capture", f"{liveb}")
        dev = {va: my_byte_canary(va) for va in range(start, start + actual)}
        ck(all(v != 0 for v in dev.values()), f"strap canary at {start:#x} all nonzero")
        r = run328(tool, img_m2s, 2, start, padded, dev=dev)
        record("m2s", r)
        outb = [(r["flat"][(0x40 + k) // 4] >> (8 * ((0x40 + k) % 4))) & 0xFF for k in range(actual)]
        copied = sum(1 for k in range(actual) if outb[k] == dev[start + k])
        total_copied += copied
        ck(copied == actual, f"strap SOUND: canary copied {actual}/{actual} bytes at {start:#x}", f"{copied}/{actual}")
        ck(r["count"] == want_count, f"strap {start:#x}: derived count == {want_count}", f"{r['count']}")
        # padding never read: dev holds exactly the actual range; any outside read would abort
        ck(r["aborted"] is None, f"strap {start:#x}: no read outside the actual range (padding never read)")
        # observed-source reproduction
        devx = {start + k: liveb[k] for k in range(actual)}
        rx = run328(tool, img_m2s, 2, start, padded, dev=devx)
        record("m2s", rx)
        outx = [(rx["flat"][(0x40 + k) // 4] >> (8 * ((0x40 + k) % 4))) & 0xFF for k in range(actual)]
        ck(outx == liveb, f"strap {start:#x}: observed-source run reproduces the capture")
    ck(total_copied == 23, "strap total canary 23/23 bytes")

    # --- known-positive control: m4 copies the same canary on the same machine ---
    can0 = {pa: my_word_canary(pa) for pa in range(0, 0x160, 4)}
    rpos = run328(tool, img_m4, 4, 0, 0x160, source=lambda pa, c=can0: c.get(pa, 0))
    record("m4", rpos)
    copied_pos = sum(1 for i in range(88) if rpos["data"][i] == can0[4 * i])
    ck(copied_pos == 88, "positive control: sound m4 copies canary 88/88 (harness can detect copying)", f"{copied_pos}/88")
    ck(rpos["state"] == 1 and rpos["count"] == 88, "positive control: m4 state 1 / count 88")

    # --- Failure-F107 / address-base mutants (change WHAT IS READ) ---
    # m4c mutant A: nop the w62 zeroing (analyst's mutant, re-derived)
    mut = list(img_m4c); mut[62] = 0xE320F000
    can = {pa: my_word_canary(pa) for pa in range(0x160, 0x2C0, 4)}
    r = run328(tool, mut, 4, 0x160, 0x160, source=lambda pa, c=can: c.get(pa, 0))
    record("m4c-mut", r)
    copied_mut = sum(1 for i in range(88) if r["data"][i] == can[0x160 + 4 * i])
    ck(copied_mut >= 1 and r["data"][0] == can[0x160], "mutant m4c-A (w62 nop): reload base moves, copies >=1 then aborts",
       f"{copied_mut}/88 aborted={r['aborted']}")
    # m4c mutant B: plant nonzero at the READ address VA 0x3C (change what is read, not the branch)
    canB = {pa: my_word_canary(pa) for pa in range(0x160, 0x2C0, 4)}
    canB[0x3C] = 0x1000
    r = run328(tool, img_m4c, 4, 0x160, 0x160, source=lambda pa, c=canB: c.get(pa, 0))
    record("m4c-mut", r)
    copied_B = sum(1 for i in range(88) if r["data"][i] == canB.get(0x160 + 4 * i, -1))
    ck(copied_B >= 1, "mutant m4c-B (VA 0x3C nonzero): the read value flips the verdict from 0 to >=1 copy",
       f"{copied_B}/88 aborted={r['aborted']}")
    # m2 mutant: request base +4
    start = 0x3F000B34
    can = {va: my_word_canary(va) for va in range(start, start + 0x160 + 4, 4)}
    r = run328(tool, img_m2, 2, start + 4, 0x160, source=lambda va, c=can: c.get(va, 0))
    record("m2-mut", r)
    at_old = sum(1 for i in range(88) if r["data"][i] == can.get(start + 4 * i, -1))
    at_new = sum(1 for i in range(88) if r["data"][i] == can.get(start + 4 + 4 * i, -1))
    ck(at_new == 88 and at_old == 0, "mutant m2 (+4 request base): copies shifted window, 0 at requested range")
    # m2s mutant: table word + request +4 (whitelist entry moves with the request)
    start, padded, actual = 0x100040B4, 16, 16
    mut = list(img_m2s)
    tidx = img_m2s.index(start)
    mut[tidx] = start + 4
    dev = {va: my_byte_canary(va) for va in range(start, start + actual + 4)}
    r = run328(tool, mut, 2, start + 4, padded, dev=dev)
    record("m2s-mut", r)
    outb = [(r["flat"][(0x40 + k) // 4] >> (8 * ((0x40 + k) % 4))) & 0xFF for k in range(actual)]
    ck(sum(1 for k in range(actual) if outb[k] == dev[start + 4 + k]) == actual
       and sum(1 for k in range(actual) if outb[k] == dev[start + k]) == 0,
       "mutant m2s (table+request +4): copies shifted window, 0 at requested range")
    # m2s request-only mutant is refused (whitelist gate bites)
    r = run328(tool, img_m2s, 2, start + 4, padded, dev=dev)
    record("m2s-mut", r)
    ck(r["state"] == 0xE1, "mutant m2s request-only +4: refused E1 (whitelist, not a copy)")

    # --- re-take list: no sound existing image can read PA [0x160,0xC60) ---
    for start in (0x160, 0xB00):
        r = run328(tool, img_m4, 4, start, 0x160, source=lambda pa: my_word_canary(pa))
        record("m4", r)
        ck(r["state"] == 0xE0, f"re-take: m4 with arg0={start:#x} refuses E0 (fixed [0,0x160))")
        r = run328(tool, img_m4i, 4, start, 0x160, source=lambda pa: my_word_canary(pa))
        record("m4i", r)
        ck(r["state"] == 0xE0, f"re-take: m4i with arg0={start:#x} refuses E0 (fixed [0,0x160))")
        r = run328(tool, img_m2, 2, start, 0x160, source=lambda va: 0)
        record("m2", r)
        ck(r["state"] in (0xE1, 0xE2), f"re-take: m2 with arg0={start:#x} refuses (0x3F000000 page gate)", f"{r['state']:#x}")
        r = run328(tool, img_m2s, 2, start, 0x160, dev={})
        record("m2s", r)
        ck(r["state"] == 0xE1, f"re-take: m2s with (arg0={start:#x},0x160) refuses E1 (whitelist)")
    # m2 gate words (own decode)
    ck(img_m2[31] == 0xE3520E16 and img_m2[35] == 0xE3530801, "re-take: m2 len/page gate words w31/w35")
    mn, op = capstone_word(img_m2[49], A + 4 * 49)
    ck(mn == "add", "re-take: m2 w49 computes the L2 descriptor VA (capstone)", f"{mn} {op}")
    # m2s whitelist table (own parse of w76..w91)
    table = img_m2s[76:92]
    ck(table == [0x10004054, 4, 1, 2, 0x100040B4, 16, 0, 16, 0x10001300, 4, 2, 4, 0x10001304, 4, 0, 1],
       "re-take: m2s 4-entry whitelist table (base,padded,shift,actual)")

    # --- out-of-scope spot-checks (6 entries, own re-derivation) ---
    # S44 round1 / Finding F102: Python checksum over the captured words
    cap1 = parse_4word(os.path.join(CAP, "cprime-round1-capture-2026-12-02.txt"))
    data1 = [cap1[OUT + 0x40 + 4 * i] for i in range(88)]
    want11 = [0xEA00007E, 0xEA0000CD, 0xEA0000D0, 0xEA0000D7, 0xEA0000DA, 0xEA0000DD, 0xEA0000DD,
              0xE24EE004, 0xE88D4009, 0xE3A00007, 0xEA0000E1]
    ck(data1[:11] == want11 and all(v == 0 for v in data1[11:]), "spot S44: 11-word vector table then zeros")
    ck((sum(data1) & 0xFFFFFFFF) == 0xFE7C267B == cap1[OUT + 0x2C], "spot S44: checksum 0xFE7C267B by plain Python sum")
    ck(cap1[OUT + 0x28] == 88 and cap1[OUT + 0x30] == 0x52454144, "spot S44: count 88 / magic READ")
    r = run328(tool, img_m4, 4, 0, 0x160, source=lambda pa: data1[pa // 4] if pa // 4 < 88 else 0)
    record("m4", r)
    ck(r["data"] == data1 and r["sum"] == 0xFE7C267B, "spot S44: own emulator reproduces round1 bit-for-bit")
    # S31 CP15
    d31 = parse_hexdump(os.path.join(CAP, "memread-stage1b-capture-2026-12-01.txt"))
    cp = [word_at(d31, OUT + 0x40 + 4 * i) for i in range(15)]
    ck(cp[0] == 0x6000001F and cp[1] == 0x410FC075 and cp[5] == 0x20C5187D,
       "spot S31: CPSR/MIDR/SCTLR nonzero predicted values", f"{cp[1]:#x}")
    # S33 L1
    d33 = parse_hexdump(os.path.join(CAP, "l1read-stage2-capture-2026-12-01.txt"))
    ck(word_at(d33, OUT + 0x40 + 4 * 16) == 0x3F006401 and word_at(d33, OUT + 0x40 + 4 * 49) == 0x40E15406,
       "spot S33: L1[0x3F0]/L1[0x40E] nonzero predicted descriptors in the same capture")
    # S40 L1 map
    m = json.load(open(os.path.join(CAP, "l1-map-complete.json"), encoding="utf-8"))
    keys = sorted(int(k, 0) for k in m.keys())
    ck(len(keys) == 1030 and keys[0] == 0x100 and all(v != 0 for v in list(m.values())[:8]),
       "spot S40: 1030 nonzero entries, none below L1[0x10]", f"{len(keys)} keys, min {keys[0]:#x}")
    # S42 B2 tables
    d42 = parse_4word(os.path.join(CAP, "b2p-window-tables-2026-12-02.txt"))
    ck(all(d42.get(0x3F006000 + 4 * i) == 0x5615 for i in range(16))
       and all(d42.get(0x3F006400 + 4 * i) == 0x3F005415 for i in range(16)),
       "spot S42: 16x0x5615 and 16x0x3F005415 predicted exactly")
    # S55-57 dual-read exact counts (report gives exact numbers; analyst script only bounds them)
    blob = open(os.path.join(CAP, "t294-dual-read-2026-12-03.bin"), "rb").read()
    nzp = sum(1 for i in range(0x6FA) if blob[i]); nzt = sum(1 for i in range(0x6FA, len(blob)) if blob[i])
    ck((nzp, nzt) == (1408, 33), "spot S57: dual-read populated counts exact", f"{nzp}/{nzt}")
    txt294 = open(os.path.join(CAP, "t294-session-take3-2026-12-03.log"), encoding="utf-8", errors="replace").read()
    ck("77/88 zero" in txt294 and "H-c ELIMINATED" in txt294, "spot S57: m4i log carries 11 nonzero vector words")
    r = run328(tool, img_m4i, 4, 0, 0x160, source=lambda pa: 0)
    record("m4i", r)
    ck(r["state"] == 1 and r["count"] == 88, "spot S57: m4i emulation reaches state 1 / count 88 (incl. DCCIMVAC sweep)")
    # S30 three-word change (descriptive zero, not a relied-on capture)
    diff = open(os.path.join(CAP, "memread-stage1-diff-2026-12-01.txt"), encoding="utf-8", errors="replace").read()
    ck("DIFFERING WORDS 3" in diff and "USBSTR.TXT" in diff, "spot S30: F69/F70 claim is the 3-word change, zero output described")
    # S37 host-only
    go = open(os.path.join(CAP, "getobject-probe-2026-12-02.log"), encoding="utf-8", errors="replace").read()
    ck("Nothing was ever armed" in go and "P1:" not in go, "spot S37: host-only probe, no payload armed, no capture content")
    # S29 nonzero (extra spot)
    d29 = parse_hexdump(os.path.join(CAP, "readout-capture-2026-12-01.txt"))
    ck(sum(1 for v in d29.values() if v) == 109, "spot S29: 109 nonzero bytes in the read-out capture")

    # --- impact-map testable parts ---
    ck(rb.index("## 44") < rb.index("## 45"), "impact: runbook S44 (Finding F102) precedes S45 (m4c)")
    ck("Promoted as\n  Finding F102" in rb or "Promoted as Finding F102" in rb, "impact: runbook S44 promotes Finding F102 from round 1")
    t319 = open(T319, encoding="utf-8", errors="replace").read()
    ck("T319-6" in t319 and "PA `0xB34` reads 0" in t319, "impact: T-319 T319-6 cites the m4c continuation reads (affected)")
    ck("0x3F000B34" in rb, "impact: Finding F89 capture is at VA 0x3F000B34, not PA 0xB34")

    # --- executor adjudication ---
    # (a) coverage: every executed word's class vs the analyst executor's forms
    kinds = set()
    for name, pc, w in all_executed:
        if w in (0xE320F000, 0xF10C00C0, 0xF57FF04F, 0xF57FF05F, 0xF57FF06F, 0xE59FF000):
            kinds.add("special")
        elif (w & 0x0FFF0FFF) == 0x010F0000:
            kinds.add("mrs")
        elif (w & 0x0FF0F000) == 0x0120F000:
            kinds.add("msr")
        elif (w & 0x0FF00000) in (0x03000000, 0x03400000):
            kinds.add("movw/movt")
        elif (w & 0x0F000000) == 0x0A000000:
            kinds.add("branch")
        elif (w & 0x0C000000) == 0x04000000:
            kinds.add("ls-imm" if not ((w >> 25) & 1) else "ls-reg")
            if (w >> 21) & 1:
                kinds.add("ls-W")
        elif (w & 0x0E000090) == 0x00000090:
            kinds.add(f"extra-sh{(w >> 5) & 3}")
        elif (w & 0x0C000000) == 0:
            kinds.add(f"dp-{(w >> 21) & 0xF:x}")
            if (w >> 20) & 1:
                kinds.add("dp-S")
                if not ((w >> 25) & 1) and ((w >> 4) & 1 or ((w >> 7) & 0x1F) or ((w >> 5) & 3)):
                    kinds.add("dp-S-shifted")
        elif (w & 0x0F000010) == 0x0E000010:
            kinds.add("mrc/mcr")
        else:
            kinds.add("OTHER")
    print(f"    executed classes: {sorted(kinds)}")
    ck("OTHER" not in kinds, "executor coverage: no executed word outside the classified forms")
    ck("ls-reg" not in kinds and "ls-W" not in kinds, "executor coverage: no register-offset or W-bit load/store executed")
    ck("extra-sh1" in kinds and "extra-sh2" not in kinds and "extra-sh3" not in kinds,
       "executor coverage: only unsigned halfword extra transfers executed")
    ck(not any(k.startswith("dp-") and k not in ("dp-0", "dp-2", "dp-4", "dp-8", "dp-a", "dp-d", "dp-c", "dp-S", "dp-S-shifted") for k in kinds),
       "executor coverage: DP ops executed are within the analyst's supported set (AND/SUB/ADD/TST/CMP/MOV/ORR)")
    ck("movw/movt" in kinds, "executor coverage: MOVW executed (MOVT would be flagged separately)")
    # MOVT absence: scan executed words specifically
    ck(not any((w & 0x0FF00000) == 0x03400000 for _, _, w in all_executed), "executor coverage: no MOVT executed")
    # flag-setting inventory: S=1 DP executed are only SUBS/CMP/TST (analyst computes these correctly)
    s_ops = set()
    for _, _, w in all_executed:
        if w in (0xE320F000, 0xF10C00C0, 0xF57FF04F, 0xF57FF05F, 0xF57FF06F, 0xE59FF000):
            continue
        if (w & 0x0FFF0FFF) == 0x010F0000 or (w & 0x0FF0F000) == 0x0120F000 or (w & 0x0FF00000) in (0x03000000, 0x03400000):
            continue
        if (w & 0x0C000000) == 0 and ((w >> 20) & 1 or ((w >> 21) & 0xF) in (8, 9, 10, 11)):
            if (w & 0x0E000090) == 0x00000090 or (w & 0x0F000010) == 0x0E000010:
                continue
            s_ops.add((w >> 21) & 0xF)
    ck(s_ops <= {0x2, 0x8, 0xA}, "executor flags: flag-setting DP executed are only SUB/TST/CMP (no ADDS/logical-S)", f"{sorted(s_ops)}")
    ck("dp-S-shifted" not in kinds, "executor flags: no S=1 shifted DP executed (carry fidelity cannot bite)")

    # (b) cross-check the analyst executor on identical inputs (own canary)
    analyst = load("t328_analyst", ANALYST)
    t289 = load("t328_t289", T289)
    tool.use_m4c_image()
    for start in (0x160, 0xB00):
        can = {pa: my_word_canary(pa) for pa in range(start, start + 0x160, 4)}
        pre = list(tool.mr_prestate_words(4, start, 0x160))
        ra = analyst.run_request(t289, list(tool.MR_IMAGE_WORDS), mode=4, arg0=start, arg1=0x160,
                                 source_words=lambda pa, c=can: c.get(pa, 0), prestate=pre)
        ca = sum(1 for i in range(88) if ra["data"][i] == can[start + 4 * i])
        ck(ca == 0, f"cross-check analyst executor: m4c copies {ca}/88 at {start:#x} (agrees with own emulator)")
    tool.use_m2_image()
    for start in (0x3F000B34, 0x3F000000):
        can = {va: my_word_canary(va) for va in range(start, start + 0x160, 4)}
        pre = list(tool.mr_prestate_words(2, start, 0x160))
        ra = analyst.run_request(t289, list(tool.MR_IMAGE_WORDS), mode=2, arg0=start, arg1=0x160,
                                 source_words=lambda va, c=can: c.get(va, 0), prestate=pre)
        ca = sum(1 for i in range(88) if ra["data"][i] == can[start + 4 * i])
        ck(ca == 88, f"cross-check analyst executor: m2 copies {ca}/88 at {start:#x} (agrees)")
    tool.use_m2s_image()
    start, padded, actual = 0x100040B4, 16, 16
    dev = {va: my_byte_canary(va) for va in range(start, start + actual)}
    pre = list(tool.mr_prestate_words(2, start, padded))
    ra = analyst.run_request(t289, list(tool.MR_IMAGE_WORDS), mode=2, arg0=start, arg1=padded,
                             source_words=None, prestate=pre, dev_bytes=dev)
    outb = [(ra["flat"][(0x40 + k) // 4] >> (8 * ((0x40 + k) % 4))) & 0xFF for k in range(actual)]
    ck(sum(1 for k in range(actual) if outb[k] == dev[start + k]) == 16, "cross-check analyst executor: m2s copies 16/16 (agrees)")
    # (c) analyst _shifter ROR#0 approximation probe (non-executed form)
    mach_a = analyst.Machine327(t289)
    got, _ = mach_a._shifter(0xE1A00060, 0x80000001)  # mov r0, r0, ror #0 (RRX form)
    ck(got == 0x80000001, "probe: analyst _shifter ROR#0 returns val (ARM RRX would differ; form not executed)",
       f"{got:#x} (documented approximation, non-verdict-changing)")

    print(f"\nCHECKS: {N} run, {len(FAILS)} failed")
    if FAILS:
        for f in FAILS:
            print(f"  FAILED: {f}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
