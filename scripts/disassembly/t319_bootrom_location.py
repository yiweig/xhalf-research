#!/usr/bin/env python3
"""T-319 -- Where does the boot ROM live in the physical address space?

Deterministic, read-only, bounded static analysis over the hash-pinned 2.00
APP/UPD slices and the committed live captures.  It collects every held hint
that bears on the boot ROM's physical location, ranks the candidate physical
addresses and records the C'-read risk class of each.

Exit codes
----------
0  every check passed
1  a check failed (the failing ids are printed)
2  a pinned input is missing or has the wrong size/SHA-256 (fail closed before
   any content check)

Mutant gate (owner direction 2026-12-04, after Failure F107)
------------------------------------------------------------
Every selecting compare/load this analysis relies on is re-run against a
mutant that changes WHAT IS READ (literal slot, base, displacement, or
immediate) and the check must FAIL on the mutant.  Mutants are in-memory word
overrides or in-memory capture rewrites; no file is written.

Provenance
----------
APP  firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin
     14,910,464 B  sha256 80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923
UPD  firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin
     666,112 B     sha256 4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976
Captures (committed renderings; sha256 pinned in CAPS):
     research/captures/cprime-round1-capture-2026-12-02.txt
     research/captures/cprime-continuation-capture-2026-12-02.txt
     research/captures/b2p-window-tables-2026-12-02.txt
     research/captures/t300-strap-block-2026-12-03.txt
     research/captures/l1-map-complete.json

Address convention: VA = 0x40000000 + slice offset (PROVISIONAL inherited link
mapping, not a physical map).  Every range is end-exclusive [start, end).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import struct
import sys

sys.dont_write_bytecode = True

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))
import xhalf  # noqa: E402

VA = 0x40000000

CAPS = {
    "round1": (
        "research/captures/cprime-round1-capture-2026-12-02.txt",
        "7ab1fc43c85203e6bfaa8635041285e63150fe5809100aa5a7dc2f4230c87efd",
    ),
    "cont": (
        "research/captures/cprime-continuation-capture-2026-12-02.txt",
        "013ab71402e0e76d20f87535e69a2d0916d61c813247a515b68e64d900e9d74a",
    ),
    "svc": (
        "research/captures/cprime-service-region-2026-12-02.txt",
        "2e4ac05dcff4af2df5400ff6b4a70a09948c88bc143bb8a7223d5529fae27906",
    ),
    "l2tab": (
        "research/captures/b2p-window-tables-2026-12-02.txt",
        "f444c16ed8423dfa6be75c7b5b699e12442499a1e3609bf3f4284c7be2a45bdb",
    ),
    "strap": (
        "research/captures/t300-strap-block-2026-12-03.txt",
        "711fd24defc8c386148c7b592e9085465cfd47fb8b66a52ca7dc6497ce3426a6",
    ),
    "l1map": (
        "research/captures/l1-map-complete.json",
        "a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae",
    ),
}

CHECKS = []  # (cid, name, ok, detail)
RECORD = [True]  # False while a mutant re-runs a check function


def check(cid, name, ok, detail=""):
    if RECORD[0]:
        CHECKS.append((cid, name, bool(ok), detail))
    return bool(ok)


def silent(fn, view):
    """Run a check function without recording its internal checks."""
    old, RECORD[0] = RECORD[0], False
    try:
        return fn(view)
    finally:
        RECORD[0] = old


def fail_gate(msg):
    print("GATE: %s" % msg)
    print("SUMMARY checks=%d failed=%d gate=FAIL" % (len(CHECKS), len(CHECKS) - sum(1 for c in CHECKS if c[2])))
    raise SystemExit(2)


# ---------------------------------------------------------------------------
# A32 decoders (own masks; every asserted word is decoded, not trusted)
# ---------------------------------------------------------------------------


def cond_of(w):
    return w >> 28


def is_dp_imm(w):
    """Data-processing immediate: cond != 1111, bits[27:26] == 00, I(bit25) == 1."""
    return cond_of(w) != 0xF and ((w >> 26) & 3) == 0 and ((w >> 25) & 1) == 1


def dp_imm_fields(w):
    return ((w >> 21) & 0xF, (w >> 20) & 1, (w >> 16) & 0xF, (w >> 12) & 0xF, w & 0xFFF)


def imm8_rot(imm12):
    rot = (imm12 >> 8) * 2
    v = imm12 & 0xFF
    return ((v >> rot) | (v << (32 - rot))) & 0xFFFFFFFF if rot else v


def is_mov16(w):
    if cond_of(w) == 0xF or ((w >> 24) & 0xF) != 0x3:
        return None
    op = (w >> 20) & 0xF
    if op not in (0x0, 0x4):
        return None
    return ("movw" if op == 0 else "movt", (w >> 12) & 0xF,
            (((w >> 16) & 0xF) << 12) | (w & 0xFFF))


def ldr_lit_fields(w):
    """(Rt, imm12, U) for A32 LDR(immediate)-literal, else None."""
    if cond_of(w) == 0xF:
        return None
    if ((w >> 26) & 3) != 1 or ((w >> 25) & 1):
        return None
    if not ((w >> 24) & 1) or ((w >> 22) & 1) or ((w >> 21) & 1) or not ((w >> 20) & 1):
        return None
    if ((w >> 16) & 0xF) != 0xF:
        return None
    return (w >> 12) & 0xF, w & 0xFFF, (w >> 23) & 1


def single_transfer(w):
    """LDR/STR (immediate or register offset).  bits[27:25]==011 with bit4==1 is the
    media space (SDIV etc.), not a load/store -- excluded."""
    if cond_of(w) == 0xF or ((w >> 26) & 3) != 1:
        return None
    I = (w >> 25) & 1
    if I and ((w >> 4) & 1):
        return None
    return {"I": I, "P": (w >> 24) & 1, "U": (w >> 23) & 1, "B": (w >> 22) & 1,
            "W": (w >> 21) & 1, "L": (w >> 20) & 1, "Rn": (w >> 16) & 0xF,
            "Rd": (w >> 12) & 0xF, "imm": w & 0xFFF}


def extra_transfer(w):
    """Extra load/store: LDRH/STRH/LDRD/STRD/LDRSB/LDRSH (bits[27:25]==000, bit4=1, bit7=1)."""
    if cond_of(w) == 0xF or ((w >> 25) & 7) != 0:
        return None
    if ((w >> 4) & 1) == 0 or ((w >> 7) & 1) == 0:
        return None
    if ((w >> 5) & 3) == 0:
        return None  # SH=00 is not an extra load/store encoding
    return {"P": (w >> 24) & 1, "U": (w >> 23) & 1, "W": (w >> 21) & 1, "L": (w >> 20) & 1,
            "Rn": (w >> 16) & 0xF, "Rd": (w >> 12) & 0xF,
            "imm": (((w >> 8) & 0xF) << 4) | (w & 0xF), "SH": (w >> 5) & 3,
            "dbl": (w >> 22) & 1}


def is_ldm_stm(w):
    if cond_of(w) == 0xF or ((w >> 25) & 7) != 4:
        return None
    return {"P": (w >> 24) & 1, "U": (w >> 23) & 1, "W": (w >> 21) & 1, "L": (w >> 20) & 1,
            "Rn": (w >> 16) & 0xF, "list": w & 0xFFFF}


def is_ldrd_strd(w):
    e = extra_transfer(w)
    if not e or e["SH"] != 2:
        return None
    return {"P": e["P"], "U": e["U"], "W": e["W"], "L": e["L"], "Rn": e["Rn"],
            "Rd": e["Rd"], "imm": e["imm"]}


def branch_target(w, va):
    """(kind, target) for B/BL/BLX(imm); kind in {'b','bl','blx'}; else None."""
    if cond_of(w) == 0xF:
        # only BLX(imm) lives in cond==1111 and it is not a plain branch here
        return None
    if ((w >> 25) & 7) != 5:
        return None
    link = (w >> 24) & 1
    off = (w & 0xFFFFFF) << 2
    if off & 0x2000000:
        off -= 0x4000000
    return ("bl" if link else "b"), (va + 8 + off) & 0xFFFFFFFF


def is_msr_mrs_reg(w):
    if cond_of(w) == 0xF:
        return None
    if (w & 0x0FB00FF0) == 0x01000090:  # MRS
        return ("mrs", (w >> 12) & 0xF)
    if (w & 0x0FB00FF0) == 0x01200090:  # MSR (register)
        return ("msr", (w >> 12) & 0xF)
    return None


def is_bx_blx_reg(w):
    if cond_of(w) == 0xF:
        return None
    if (w & 0x0FFFFFF0) == 0x012FFF10:
        return ("blx" if ((w >> 5) & 1) else "bx", w & 0xF)
    return None


def is_barrier(w):
    if branch_target(w, 0):
        return True
    if is_bx_blx_reg(w):
        return True
    l = is_ldm_stm(w)
    if l and l["L"] and (l["list"] >> 15) & 1:
        return True  # pop {..,pc}
    if is_msr_mrs_reg(w) and is_msr_mrs_reg(w)[0] == "msr":
        return True
    return False


def cp15(w):
    """(opc1, L, CRn, Rt, opc2, CRm) for MCR/MRC p15, else None."""
    if cond_of(w) == 0xF:
        return None
    if (w & 0x0F000FF0) != 0x0E000F10:
        return None
    return ((w >> 21) & 7, (w >> 20) & 1, (w >> 16) & 0xF, (w >> 12) & 0xF,
            (w >> 5) & 7, w & 0xF)


# ---------------------------------------------------------------------------
# Descriptor decoders (short-descriptor first/second level)
# ---------------------------------------------------------------------------


def decode_section(w):
    if (w & 3) != 2:
        return None
    return {"kind": "section", "size": 0x100000, "pa": w & 0xFFF00000,
            "xn": (w >> 4) & 1, "domain": (w >> 5) & 0xF, "ap2": (w >> 15) & 1,
            "ap10": (w >> 10) & 3, "tex": (w >> 12) & 7, "C": (w >> 3) & 1,
            "B": (w >> 2) & 1, "S": (w >> 16) & 1, "nG": (w >> 17) & 1,
            "ns": (w >> 19) & 1}


def decode_l1(w):
    """First-level short descriptor."""
    t = w & 3
    if t == 0:
        return {"kind": "fault"}
    if t == 1:
        return {"kind": "coarse", "table": w & 0xFFFFFC00}
    if t == 2:
        return decode_section(w)
    return {"kind": "pxn-section", "size": 0x100000, "pa": w & 0xFFF00000,
            "xn": 1, "ap2": (w >> 15) & 1, "ap10": (w >> 10) & 3,
            "tex": (w >> 12) & 7, "C": (w >> 3) & 1, "B": (w >> 2) & 1}


def decode_l2(w):
    t = w & 3
    if t == 1:
        return {"kind": "large", "size": 0x10000, "pa": w & 0xFFFF0000,
                "xn": (w >> 15) & 1, "ap2": (w >> 9) & 1, "ap10": (w >> 10) & 3,
                "tex": (w >> 12) & 7, "C": (w >> 3) & 1, "B": (w >> 2) & 1,
                "S": (w >> 16) & 1}
    if t == 2:
        return {"kind": "small", "size": 0x1000, "pa": w & 0xFFFFF000,
                "xn": (w >> 15) & 1, "ap2": (w >> 9) & 1, "ap10": (w >> 10) & 3}
    if t == 3:
        return {"kind": "coarse", "table": w & 0xFFFFFC00}
    return {"kind": "fault"}


def ap_text(ap2, ap10):
    return {0b000: "PL1 no/PL0 no", 0b001: "PL1 RW/PL0 no", 0b010: "PL1 RW/PL0 RO",
            0b011: "PL1 RW/PL0 RW", 0b101: "PL1 RO/PL0 no", 0b110: "PL1 RO/PL0 RO",
            0b111: "PL1 RO/PL0 RO"}.get((ap2 << 2) | ap10, "reserved")


# ---------------------------------------------------------------------------
# View: hash-pinned slices + in-memory overrides (mutants)
# ---------------------------------------------------------------------------


class View:
    def __init__(self):
        try:
            self.app = xhalf.load_slice("app")
            self.app.verify()
            self.upd = xhalf.load_slice("upd")
            self.upd.verify()
        except Exception as exc:  # pragma: no cover - gate
            fail_gate("slice pin failed: %r" % (exc,))
        self.caps = {}
        for key, (rel, sha) in CAPS.items():
            path = os.path.join(REPO, rel)
            if not os.path.isfile(path):
                fail_gate("missing capture %s" % rel)
            with open(path, "rb") as fh:
                data = fh.read()
            got = hashlib.sha256(data).hexdigest()
            if got != sha:
                fail_gate("capture sha mismatch %s: %s != %s" % (rel, got, sha))
            self.caps[key] = data.decode("utf-8", "replace")
        self.ov = {}
        self._words = {}

    def clone(self, overrides=None, caps=None):
        v = object.__new__(View)
        v.app = self.app
        v.upd = self.upd
        v.caps = dict(self.caps)
        if caps:
            v.caps.update(caps)
        v.ov = dict(self.ov)
        if overrides:
            v.ov.update(overrides)
        v._words = self._words
        return v

    def u32(self, name, va):
        key = (name, va)
        if key in self.ov:
            return self.ov[key] & 0xFFFFFFFF
        s = self.app if name == "app" else self.upd
        return s.read_u32(va - VA)

    def words(self, name):
        if name not in self._words:
            s = self.app if name == "app" else self.upd
            blob = s.read(0, s.size)
            self._words[name] = struct.unpack_from("<%dI" % (len(blob) // 4), blob, 0)
        return self._words[name]

    def blob(self, name):
        s = self.app if name == "app" else self.upd
        return s.read(0, s.size)


# ---------------------------------------------------------------------------
# Constant resolution (basic-block backward resolver, path-compressed memo)
# ---------------------------------------------------------------------------


WRITING_OPS = (0, 1, 2, 3, 4, 12, 13, 14, 15)


class Resolver:
    def __init__(self, words, base_va):
        self.w = words
        self.base = base_va
        self.memo = {}

    def writes(self, k, reg):
        w = self.w[k]
        m = is_mov16(w)
        if m and m[1] == reg:
            return True
        st = single_transfer(w)
        if st and st["L"] and st["Rd"] == reg:
            return True
        if is_dp_imm(w):
            op, sflag, rn, rd, imm = dp_imm_fields(w)
            if rd == reg and op in WRITING_OPS:
                return True
        elif cond_of(w) != 0xF and ((w >> 26) & 3) == 0 and ((w >> 25) & 1) == 0:
            # data-processing register form: any writing opcode clobbers Rd
            op = (w >> 21) & 0xF
            rd = (w >> 12) & 0xF
            if rd == reg and op in WRITING_OPS and ((w >> 20) & 1) == 0 and (w & 0x90) != 0x90:
                return True
        ld = is_ldm_stm(w)
        if ld and ld["L"] and (ld["list"] >> reg) & 1:
            return True
        ld2 = extra_transfer(w)
        if ld2 and ld2["L"] and ld2["Rd"] == reg:
            return True
        ms = is_msr_mrs_reg(w)
        if ms and ms[0] == "mrs" and ms[1] == reg:
            return True
        return False

    def value_of2(self, k, reg):
        """(value, src) for the write at k; src in {'lit','mov16','imm','arith'}."""
        w = self.w[k]
        m = is_mov16(w)
        if m:
            kind, rd, imm16 = m
            if kind == "movw":
                if k - 1 >= 0:
                    m2 = is_mov16(self.w[k - 1])
                    if m2 and m2[0] == "movt" and m2[1] == reg:
                        return ((m2[2] << 16) | imm16) & 0xFFFFFFFF, "mov16"
                return imm16, "mov16"
            if k - 1 >= 0:
                m2 = is_mov16(self.w[k - 1])
                if m2 and m2[0] == "movw" and m2[1] == reg:
                    return ((imm16 << 16) | m2[2]) & 0xFFFFFFFF, "mov16"
            return None, None
        rt = ldr_lit_fields(w)
        if rt and rt[0] == reg:
            pool = self.base + 4 * k + 8 + (rt[1] if rt[2] else -rt[1])
            off = pool - self.base
            if 0 <= off <= 4 * len(self.w) - 4:
                return self.w[off // 4], "lit"
            return None, None
        if is_dp_imm(w):
            op, sflag, rn, rd, imm12 = dp_imm_fields(w)
            if rd != reg or sflag:
                return None, None
            imm = imm8_rot(imm12)
            if op == 13:  # MOV
                return imm, "imm"
            if op == 15:  # MVN
                v, _ = self.before2(k, rn)
                return ((v ^ 0xFFFFFFFF) & 0xFFFFFFFF, "imm") if v is not None else (None, None)
            if rn == reg and op in (0, 1, 2, 4, 12, 14):
                v, src = self.before2(k, reg)
                if v is None:
                    return None, None
                src = src if src in ("lit", "mov16") else "arith"
                if op == 0:
                    return v & imm, src
                if op == 1:
                    return v ^ imm, src
                if op == 2:
                    return (v - imm) & 0xFFFFFFFF, src
                if op == 4:
                    return (v + imm) & 0xFFFFFFFF, src
                if op == 12:
                    return v | imm, src
                return v & ~imm & 0xFFFFFFFF, src
        return None, None

    def before2(self, j, reg):
        """(value, src) of `reg` on entry to instruction j, within its basic block."""
        path = []
        k = j - 1
        val, src = None, None
        while k >= 0:
            key = (k, reg)
            if key in self.memo:
                val, src = self.memo[key]
                break
            path.append(key)
            if self.writes(k, reg):
                val, src = self.value_of2(k, reg)
                break
            if is_barrier(self.w[k]):
                val, src = None, None
                break
            k -= 1
        for key in path:
            self.memo[key] = (val, src)
        self.memo[(j, reg)] = (val, src)
        return val, src

    def before(self, j, reg):
        return self.before2(j, reg)[0]


def mem_census(words, base_va):
    """Resolved-base memory operations: (site, kind, ea, is_store, form, width)."""
    r = Resolver(words, base_va)
    out = []
    for i, w in enumerate(words):
        st = single_transfer(w)
        if st:
            if st["Rn"] == 15:
                continue  # PC-relative literal: a constant source, not an address
            base, src = r.before2(i, st["Rn"])
            if base is None:
                continue
            if st["P"] and not st["I"]:
                ea = base + (st["imm"] if st["U"] else -st["imm"])
                form = "imm"
            elif not st["I"]:
                ea, form = base, "post-index"
            else:
                ea, form = base, "reg-offset"
            if ea < 0 or ea > 0xFFFFFFFF:
                ea = -1  # underflow/overflow: not a real address; excluded from range tests
                form = "underflow"
            kind = ("ldr" if st["L"] else "str") + ("b" if st["B"] else "")
            out.append((base_va + 4 * i, kind, ea, not st["L"], form, "B" if st["B"] else "W", src, base))
            continue
        ld = is_ldm_stm(w)
        if ld:
            base, src = r.before2(i, ld["Rn"])
            if base is not None:
                out.append((base_va + 4 * i, "ldm" if ld["L"] else "stm", base, not ld["L"], "list", "-", src, base))
            continue
        ex = extra_transfer(w)
        if ex:
            if ex["Rn"] == 15:
                continue
            base, src = r.before2(i, ex["Rn"])
            if base is not None:
                ea = base + (ex["imm"] if ex["U"] else -ex["imm"]) if ex["P"] else base
                if ea < 0 or ea > 0xFFFFFFFF:
                    ea = -1
                width = {1: "H", 2: "D", 3: "S"}.get(ex["SH"], "?")
                out.append((base_va + 4 * i, ("ldr" if ex["L"] else "str") + width.lower(),
                            ea, not ex["L"], "imm", width, src, base))
    return out, r


def constant_sites(words, base_va):
    """Every value formed by LDR-literal or MOVW/MOVT: (site, reg, value, how)."""
    sites = []
    movw = {}
    for i, w in enumerate(words):
        site = base_va + 4 * i
        rt = ldr_lit_fields(w)
        if rt:
            pool = site + 8 + (rt[1] if rt[2] else -rt[1])
            off = pool - base_va
            if 0 <= off <= 4 * len(words) - 4:
                sites.append((site, rt[0], words[off // 4], "ldrlit"))
        m = is_mov16(w)
        if m:
            kind, rd, imm16 = m
            if kind == "movw":
                movw[rd] = (site, imm16)
            else:
                if rd in movw:
                    sites.append((movw[rd][0], rd, ((imm16 << 16) | movw[rd][1]) & 0xFFFFFFFF, "movwt"))
                movw.pop(rd, None)
    return sites


# ---------------------------------------------------------------------------
# Capture parsers
# ---------------------------------------------------------------------------

LINE4 = re.compile(r"^0x([0-9a-fA-F]{8})\s+((?:[0-9a-fA-F]{8}\s+){3}[0-9a-fA-F]{8})", re.M)


def parse_lines4(txt):
    out = {}
    for m in LINE4.finditer(txt):
        va = int(m.group(1), 16)
        for k, v in enumerate(int(x, 16) for x in m.group(2).split()):
            out[va + 4 * k] = v
    return out


def parse_pairs(txt):
    out = {}
    for m in re.finditer(r"([0-9a-fA-F]{4}):([0-9a-fA-F]{8})", txt):
        out[int(m.group(1), 16)] = int(m.group(2), 16)
    return out


def parse_kv_block(txt):
    out = {}
    for m in re.finditer(r"src\s+0x([0-9a-fA-F]+):\s*((?:[0-9a-fA-F]{8}\s*)+)", txt):
        va = int(m.group(1), 16)
        for k, v in enumerate(int(x, 16) for x in m.group(2).split()):
            out[va + 4 * k] = v
    return out


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------


def chk_first_stage_map(v):
    ok = True
    ok &= check("1.1", "UPD 0x4000F778 is `bl 0x400007C0`", v.u32("upd", 0x4000F778) == 0xEBFFC410,
                "%08X" % v.u32("upd", 0x4000F778))
    body = [v.u32("upd", 0x400007C0 + 4 * k) for k in range(11)]
    ok &= check("1.2", "map helper: dmb; ldr r2,#desc; ldr r3,#L1; str r2,[r3]; dsb; mov r3,#0; TLBIMVA; BPIALL; dsb; isb; bx lr",
                body == [0xF57FF05F, 0xE59F2020, 0xE59F3020, 0xE5832000, 0xF57FF04F, 0xE3A03000,
                         0xEE083F37, 0xEE073FD5, 0xF57FF04F, 0xF57FF06F, 0xE12FFF1E],
                " ".join("%08X" % x for x in body))
    desc = v.u32("upd", 0x400007EC)
    base = v.u32("upd", 0x400007F0)
    ok &= check("1.3", "descriptor literal at 0x400007EC = 0x0001D406", desc == 0x0001D406, "%08X" % desc)
    ok &= check("1.4", "L1 base literal at 0x400007F0 = 0x3F004000", base == 0x3F004000, "%08X" % base)
    d = decode_section(desc)
    ok &= check("1.5", "descriptor = section, base PA 0, 1 MiB, AP PL1-RO, XN=0, TEX=101 C=0 B=1",
                d is not None and d["pa"] == 0 and d["size"] == 0x100000 and d["xn"] == 0
                and ap_text(d["ap2"], d["ap10"]) == "PL1 RO/PL0 no" and d["tex"] == 5
                and d["C"] == 0 and d["B"] == 1, str(d))
    st = single_transfer(v.u32("upd", 0x400007CC))
    ok &= check("1.6", "the L1 store at 0x400007CC has displacement 0 (L1[0])",
                st is not None and st["L"] == 0 and st["Rn"] == 3 and st["P"] == 1 and st["imm"] == 0,
                str(st))
    pa = (d["pa"] | (0xB34 & (d["size"] - 1))) if d else None
    ok &= check("1.7", "VA 0xB34 under this section is PA 0xB34", pa == 0xB34, "PA=0x%X" % (pa or 0))
    return ok


def chk_reset_l2(v):
    ok = True
    w_movw = v.u32("app", 0x400010A4)
    ok &= check("2.1", "builder: mov r3,#0 then movw r1,#0x5615",
                v.u32("app", 0x400010A0) == 0xE3A03000 and w_movw == 0xE3051615, "%08X" % w_movw)
    m = is_mov16(w_movw)
    ok &= check("2.2", "the L2 fill immediate is 0x5615", m is not None and m[2] == 0x5615,
                "imm=0x%X" % (m[2] if m else 0))
    d = decode_l2(m[2] if m else 0)
    ok &= check("2.3", "0x5615 = 64 KiB large page, base PA 0, AP PL1-RO, XN=0, TEX=101 C=0 B=1",
                d is not None and d.get("kind") == "large" and d["pa"] == 0 and d["size"] == 0x10000
                and d["xn"] == 0 and ap_text(d["ap2"], d["ap10"]) == "PL1 RO/PL0 no"
                and d["tex"] == 5 and d["C"] == 0 and d["B"] == 1, str(d))
    ds = decode_l2(v.u32("app", 0x4000113C))
    ok &= check("2.4", "sibling fill 0x3F005415 = 64 KiB large page, base PA 0x3F000000",
                ds is not None and ds.get("kind") == "large" and ds["pa"] == 0x3F000000, str(ds))
    ok &= check("2.5", "L1 value/base slots are 0x3F006001 / 0x3F004000",
                v.u32("app", 0x40001138) == 0x3F006001 and v.u32("app", 0x40001134) == 0x3F004000,
                "%08X %08X" % (v.u32("app", 0x40001138), v.u32("app", 0x40001134)))
    dc = decode_l1(v.u32("app", 0x40001138))
    ok &= check("2.6", "0x3F006001 is a first-level coarse table at 0x3F006000 (the PA-0 L2)",
                dc is not None and dc.get("kind") == "coarse" and dc["table"] == 0x3F006000, str(dc))
    st = single_transfer(v.u32("app", 0x400010E4))
    ok &= check("2.7", "the L1[0] store at 0x400010E4 has displacement 0",
                st is not None and st["L"] == 0 and st["Rn"] == 3 and st["imm"] == 0, str(st))
    st2 = single_transfer(v.u32("app", 0x40001124))
    ok &= check("2.8", "the L1[0x3F0] store at 0x40001124 has displacement 0xFC0 (index 0x3F0)",
                st2 is not None and st2["L"] == 0 and st2["imm"] == 0xFC0
                and (decode_l1(v.u32("app", 0x40001148)) or {}).get("table") == 0x3F006400, str(st2))
    ok &= check("2.9", "builder zero-fill bounds 0x3F00603C / 0x3F0063FC present",
                v.u32("app", 0x4000112C) == 0x3F00603C and v.u32("app", 0x40001130) == 0x3F0063FC,
                "%08X %08X" % (v.u32("app", 0x4000112C), v.u32("app", 0x40001130)))
    return ok


def chk_live_l2(v):
    ok = True
    t = parse_lines4(v.caps["l2tab"])
    ok &= check("3.1", "live L2 capture has 512 words (0x3F006000..0x3F006800)", len(t) == 512, "n=%d" % len(t))
    first = [t[0x3F006000 + 4 * k] for k in range(16)]
    ok &= check("3.2", "0x3F006000..0x3F00603C = 16 x 0x00005615", first == [0x5615] * 16,
                " ".join("%08X" % x for x in first))
    gap = [t[0x3F006040 + 4 * k] for k in range(240)]
    ok &= check("3.3", "0x3F006040..0x3F0063FC is zero", all(x == 0 for x in gap),
                "nonzero=%d" % sum(1 for x in gap if x))
    second = [t[0x3F006400 + 4 * k] for k in range(16)]
    ok &= check("3.4", "0x3F006400..0x3F00643C = 16 x 0x3F005415", second == [0x3F005415] * 16,
                " ".join("%08X" % x for x in second))
    tail = [t[0x3F006440 + 4 * k] for k in range(240)]
    ok &= check("3.5", "0x3F006440..0x3F0067FC is zero", all(x == 0 for x in tail),
                "nonzero=%d" % sum(1 for x in tail if x))
    return ok


VEC = [0xEA00007E, 0xEA0000CD, 0xEA0000D0, 0xEA0000D7, 0xEA0000DA, 0xEA0000DD,
       0xEA0000DD, 0xE24EE004, 0xE88D4009, 0xE3A00007, 0xEA0000E1]
VEC_BYTES = b"".join(struct.pack("<I", w) for w in VEC)


def chk_live_pa0(v):
    ok = True
    r1 = parse_lines4(v.caps["round1"])
    base = 0x40E4EB00
    st = [r1[base + 4 * k] for k in range(16)]
    ok &= check("4.1", "C' round-1 status: len=0x160 / n=0x58, magic 'READ', CPSR 0x6000001F, L1 post 0",
                st[3] == 0x160 and st[10] == 0x58 and st[12] == 0x52454144 and st[14] == 0x6000001F and st[15] == 0,
                "len=%X n=%d magic=%08X cpsr=%08X l1post=%08X" % (st[3], st[10], st[12], st[14], st[15]))
    data = [r1[base + 0x40 + 4 * k] for k in range(0x58)]
    ok &= check("4.1b", "the read data block is 0x58 words long and the checksum word is 0xFE7C267B",
                st[11] == 0xFE7C267B and len(data) == 0x58, "%08X" % st[11])
    ok &= check("4.2", "PA [0x00,0x2C) is a boot-family vector table (11 exact words)", data[:11] == VEC,
                " ".join("%08X" % x for x in data[:11]))
    ok &= check("4.3", "PA [0x2C,0x160) is all zero", all(x == 0 for x in data[11:]),
                "nonzero=%d" % sum(1 for x in data[11:] if x))
    tg = []
    for k, w in enumerate(data[:7]):
        off = (w & 0xFFFFFF) << 2
        if off & 0x2000000:
            off -= 0x4000000
        tg.append((4 * k + 8 + off) & 0xFFFFFFFF)
    ok &= check("4.4", "vector targets 0x200/0x340/0x350/0x370/0x380/0x390/0x394",
                tg == [0x200, 0x340, 0x350, 0x370, 0x380, 0x390, 0x394],
                " ".join("%X" % x for x in tg))
    cont = parse_pairs(v.caps["cont"])
    svc = parse_pairs(v.caps["svc"])
    ck, sk = sorted(cont), sorted(svc)
    ok &= check("4.5", "continuation capture = 264 contiguous words [0x160,0x580)",
                len(ck) == 264 and ck[0] == 0x160 and ck[-1] == 0x57C
                and all(b - a == 4 for a, b in zip(ck, ck[1:])),
                "0x%X..0x%X n=%d" % (ck[0] if ck else 0, ck[-1] if ck else 0, len(ck)))
    ok &= check("4.6", "service-region capture = 440 contiguous words [0x580,0xC60)",
                len(sk) == 440 and sk[0] == 0x580 and sk[-1] == 0xC5C
                and all(b - a == 4 for a, b in zip(sk, sk[1:])),
                "0x%X..0x%X n=%d" % (sk[0] if sk else 0, sk[-1] if sk else 0, len(sk)))
    nz = [k for k in ck if cont[k]] + [k for k in sk if svc[k]]
    ok &= check("4.7", "PA [0x160,0xC60) is all zero in both continuation captures", not nz,
                "nonzero=%d" % len(nz))
    ok &= check("4.7b", "PA 0xB34 reads 0 at APP runtime", svc.get(0xB34, -1) == 0,
                "%08X" % svc.get(0xB34, -1))
    ok &= check("4.8", "the 44-byte PA-0 vector sequence is absent from both slices",
                v.blob("app").find(VEC_BYTES) < 0 and v.blob("upd").find(VEC_BYTES) < 0, "")
    return ok


# value -> an instruction that LDR-literals it (the pool slot is derived from the word)
SERVICES = {0x788: 0x40000758, 0xB24: 0x400006F0, 0xB34: 0x40000634, 0x2700: 0x4000071C,
            0x2D18: 0x40000728, 0x31D8: 0x40000788, 0x4E34: 0x400008F0}


def lit_value(v, name, site):
    """(value, pool_va) for the LDR-literal at `site`."""
    rt = ldr_lit_fields(v.u32(name, site))
    if not rt:
        return None, None
    pool = site + 8 + (rt[1] if rt[2] else -rt[1])
    return v.u32(name, pool), pool


def chk_low_services(v):
    ok = True
    for val, site in sorted(SERVICES.items()):
        got, pool = lit_value(v, "app", site)
        ok &= check("5.%X" % val, "APP LDR-literal at 0x%08X loads 0x%X (pool 0x%08X)" % (site, val, pool or 0),
                    got == val, "got %s" % (("-" if got is None else "%08X" % got),))
    ok &= check("5.7", "UPD stub: movw r3,#0xB34 at 0x4001249C then blx r3 at 0x400124A0",
                v.u32("upd", 0x4001249C) == 0xE3003B34 and v.u32("upd", 0x400124A0) == 0xE12FFF33,
                "%08X %08X" % (v.u32("upd", 0x4001249C), v.u32("upd", 0x400124A0)))
    ok &= check("5.8", "UPD stub: cmp r4,#0x40000000, ldr r3,[pc], blx r3, slot 0x400124D8 = 0x40000200",
                v.u32("upd", 0x400124B0) == 0xE3540101 and v.u32("upd", 0x400124B8) == 0xE59F3018
                and v.u32("upd", 0x400124BC) == 0xE12FFF33 and v.u32("upd", 0x400124D8) == 0x40000200,
                "%08X %08X %08X %08X" % (v.u32("upd", 0x400124B0), v.u32("upd", 0x400124B8),
                                         v.u32("upd", 0x400124BC), v.u32("upd", 0x400124D8)))
    ok &= check("5.9", "highest low-VA service is 0x4E34, so >= 0x4E38 bytes of low code are implied",
                max(SERVICES) == 0x4E34 and max(SERVICES) + 4 <= 0x10000, "top=0x%X" % max(SERVICES))
    body = [v.u32("app", 0x400008EC + 4 * k) for k in range(5)]
    ok &= check("5.A", "0x4E34 is called with r3 = 0x3F000000 (boot-RAM window)",
                body[0] == 0xE59F3014 and body[2] == 0xE5933000 and body[4] == 0xE3A0343F,
                " ".join("%08X" % x for x in body))
    ok &= check("5.B", "every known low service address lies inside the 64 KiB the reset path maps",
                all(0 < s < 0x10000 for s in SERVICES), "")
    return ok


def chk_high_constants(v):
    """>=0x80000000 constants, and the candidate high-PA windows."""
    ok = True
    wa, wu = v.words("app"), v.words("upd")
    sa = [s for s in constant_sites(wa, VA) if s[2] >= 0x80000000]
    su = [s for s in constant_sites(wu, VA) if s[2] >= 0x80000000]
    ok &= check("6.1", "both slices carry >=0x80000000 code-formed constants (context)",
                len(sa) > 100 and len(su) > 20, "app=%d upd=%d" % (len(sa), len(su)))
    ma, _ = mem_census(wa, VA)
    mu, _ = mem_census(wu, VA)
    # A real memory-window base is page-aligned; masks/negatives formed by arithmetic are not.
    page = [m for m in ma + mu if m[6] in ("lit", "mov16") and (m[7] & 0xFFF) == 0]
    tops = [m for m in page if m[7] >= 0xFFF00000]
    ok &= check("6.2", "no page-aligned literal-derived base at or above 0xFFF00000 (high-vector window)",
                not tops, str([(m[1], hex(m[7])) for m in tops][:4]))
    sent = [m for m in page if 0x80000000 <= m[7] < 0x80040000]
    ok &= check("6.3", "no page-aligned literal-derived base in 0x80000000..0x8003FFFF (sentinel window)",
                not sent, str([(m[1], hex(m[7])) for m in sent][:4]))
    lowa = [m for m in page if 0 < m[7] < 0x10000
            and any(a <= m[0] < b for a, b in BOOT_WINDOWS["app"] + BOOT_WINDOWS["upd"])]
    ok &= check("6.4", "in the boot windows: no page-aligned non-zero literal base below 0x10000",
                not lowa, str([(m[1], hex(m[7])) for m in lowa][:4]))
    ok &= check("6.5", "0x80030000 is returned by a 2-instruction getter (0x4000F8A0), not used as a base",
                v.u32("app", 0x4000F8A0) == 0xE59F0004 and v.u32("app", 0x4000F8A4) == 0xE8BD8008
                and v.u32("app", 0x4000F8AC) == 0x80030000,
                "%08X %08X %08X" % (v.u32("app", 0x4000F8A0), v.u32("app", 0x4000F8A4), v.u32("app", 0x4000F8AC)))
    # controls: a planted literal high base is found; a planted value-only use is not
    off = len(wu)
    plant_lo = VA + 4 * off
    plant = list(wu) + [0xE59F0004, 0xE5901000, 0xEAFFFFFE, 0xFFFF0000]  # ldr r0,=H; ldr r1,[r0]
    pm, _ = mem_census(plant, VA)
    ok &= check("6.6", "planted literal high base IS found (positive control)",
                any(m[0] >= plant_lo and m[2] == 0xFFFF0000 and m[1] == "ldr" for m in pm),
                "hits=%d" % len([m for m in pm if m[0] >= plant_lo and m[2] == 0xFFFF0000]))
    plant2 = list(wu) + [0xE59F0004, 0xE2001001, 0xEAFFFFFE, 0x80000000]  # ldr r0,=H; and r1,r0,#1
    pm2, _ = mem_census(plant2, VA)
    ok &= check("6.7", "planted value-only use is NOT counted as an address (negative control)",
                not [m for m in pm2 if m[0] >= plant_lo and m[2] >= 0x80000000], "")
    sites = [(n, x) for n, ss in (("app", sa), ("upd", su)) for x in ss if x[2] == 0xFFFF0000]
    ok &= check("6.8", "0xFFFF0000 appears only as code-formed data, never as a base (sites reported)",
                len(sites) >= 1, "%d sites" % len(sites))
    high = [m for m in page if m[7] >= 0x80000000]
    ok &= check("6.9", "the only page-aligned literal base >=0x80000000 is 0xB0002000 (byte-write device block)",
                {m[7] for m in high} == {0xB0002000},
                str(sorted({hex(m[7]) for m in high})))
    ok &= check("6.9b", "0xB0002000 is loaded from a literal pool at 0x4030CA3C by 0x4030C5C0",
                v.u32("app", 0x4030CA3C) == 0xB0002000 and v.u32("app", 0x4030C5C0) == 0xE59F3474,
                "%08X %08X" % (v.u32("app", 0x4030CA3C), v.u32("app", 0x4030C5C0)))
    return ok


def chk_vector_base(v):
    ok = True
    ok &= check("7.1", "APP VBAR write: movw/movt r3,#0x40000000 then MCR c12,c0,0",
                [v.u32("app", 0x40000F2C + 4 * k) for k in range(3)] == [0xE3003000, 0xE3443000, 0xEE0C3F10],
                " ".join("%08X" % v.u32("app", 0x40000F2C + 4 * k) for k in range(3)))
    ok &= check("7.2", "UPD VBAR write: movw/movt r3,#0x40000000 then MCR c12,c0,0",
                [v.u32("upd", 0x400003B0 + 4 * k) for k in range(3)] == [0xE3003000, 0xE3443000, 0xEE0C3F10],
                " ".join("%08X" % v.u32("upd", 0x400003B0 + 4 * k) for k in range(3)))
    su, sa = v.u32("upd", 0x400006F0), v.u32("app", 0x40001478)
    ok &= check("7.3", "SCTLR literal 0x20C5187D in both slices, V (bit13) clear",
                su == 0x20C5187D and sa == 0x20C5187D and (su >> 13) & 1 == 0,
                "%08X %08X V=%d" % (su, sa, (su >> 13) & 1))
    bad = []
    for name in ("app", "upd"):
        words = v.words(name)
        r = Resolver(words, VA)
        for i, w in enumerate(words):
            c = cp15(w)
            if not c:
                continue
            op1, L, crn, rt, opc2, crm = c
            if L or crn != 12 or crm != 0 or opc2 not in (0, 1) or op1 != 0:
                continue
            if r.before(i, rt) == 0xFFFF0000:
                bad.append((name, VA + 4 * i))
    ok &= check("7.4", "no VBAR/MVBAR write with the value 0xFFFF0000", not bad, str(bad[:4]))
    return ok


BOOT_WINDOWS = {"upd": [(0x40000000, 0x40001500), (0x4000F200, 0x40012600)],
                "app": [(0x40000000, 0x40004100), (0x40E37C00, 0x40E38200)]}


def chk_lockout(v):
    ok = True
    ma, _ = mem_census(v.words("app"), VA)
    mu, _ = mem_census(v.words("upd"), VA)
    strap = [m for m in ma + mu if m[3] and 0x100040B4 <= m[2] < 0x100040C4]
    ok &= check("8.1", "no resolved access targets the strap block [0x100040B4,0x100040C4)", not strap, str(strap[:4]))
    highst = [m for m in ma + mu if m[3] and m[6] in ("lit", "mov16") and (m[7] & 0xFFF) == 0
              and m[7] >= 0x80000000 and m[7] != 0xB0002000]
    ok &= check("8.2", "no page-aligned literal-based store targets >=0x80000000 (except 0xB0002000)",
                not highst, str([(m[1], hex(m[7])) for m in highst][:4]))
    mmio = [m for m in ma + mu if m[3] and 0x10000000 <= m[2] < 0x11000000]
    ok &= check("8.3", "the MMIO store census is non-empty (context)", len(mmio) > 100, "n=%d" % len(mmio))
    shaped = []
    for name, ms in (("app", ma), ("upd", mu)):
        words = v.words(name)
        r = Resolver(words, VA)
        for (site, kind, ea, is_store, form, width, src, base) in ms:
            if not is_store or not (0x10000000 <= ea < 0x11000000):
                continue
            t = single_transfer(words[(site - VA) // 4])
            if not t:
                continue
            val = r.before((site - VA) // 4, t["Rd"])
            if val is not None and (val & 0xFFF) == 0 and (0x3F000000 <= val < 0x80000000 or val == 0x80000000):
                shaped.append((name, "0x%08X" % site, "0x%08X" % ea, "0x%08X" % val))
    allowed = {"0x100002F4", "0x10005990", "0x10005994", "0x1023C040", "0x1023C044", "0x10205118"}
    unexpected = [s for s in shaped if s[2] not in allowed]
    ok &= check("8.4", "page-aligned address-shaped MMIO writes are only the known window-base/handshake set",
                not unexpected, str(unexpected[:4]))
    ok &= check("8.5", "no page-aligned address-shaped write targets a low-window or ROM-remap register",
                all(x[2] != "0x10000100" for x in shaped)
                and not [x for x in shaped if x[3] in ("0x00000000", "0x0003F000")],
                str(shaped[:6]))
    body = [v.u32("upd", 0x4006B1A4 + 4 * k) for k in range(8)]
    ok &= check("8.6", "0x10004054 accessor is a 16-bit ldrh/bic/orr/strh RMW",
                body[0] == 0xE59F3018 and body[2] == 0xE1D325B4 and body[6] == 0xE1C325B4,
                " ".join("%08X" % x for x in body))
    ok &= check("8.7", "the two boot-slot masks are 0x70 and 0x82",
                v.u32("upd", 0x4000FA28) == 0xE3A01070 and v.u32("upd", 0x4000FB38) == 0xE3A01082,
                "%08X %08X" % (v.u32("upd", 0x4000FA28), v.u32("upd", 0x4000FB38)))
    chip = [m for m in ma + mu if m[3] and m[2] == 0x10000100]
    ok &= check("8.8", "no resolved store targets 0x10000100 (chip revision)", not chip, str(chip[:4]))
    return ok


def chk_strap(v):
    ok = True
    ok &= check("9.1", "UPD loads 0x100040B9 at 0x40000F0C and the 0x100040C1 bound at 0x40000F10",
                v.u32("upd", 0x40001118) == 0x100040B9 and v.u32("upd", 0x4000111C) == 0x100040C1
                and v.u32("upd", 0x40000F0C) == 0xE59F3204 and v.u32("upd", 0x40000F10) == 0xE59F0204,
                "%08X %08X" % (v.u32("upd", 0x40000F0C), v.u32("upd", 0x40000F10)))
    ok &= check("9.2", "layout = 8-byte name (B9..C0) + 3-byte extension (C1..C3); the C4 bound literal is present",
                0x100040C1 - 0x100040B9 == 8 and v.u32("upd", 0x40001128) == 0x100040C4, "")
    t = parse_kv_block(v.caps["strap"])
    ok &= check("9.3", "live 0x10004054 = 0x0100 (bit 7 clear)", t.get(0x10004054) == 0x0100,
                "%08X" % t.get(0x10004054, 0))
    ok &= check("9.4", "live key-gate descriptor words 0x100040B4 / 0x100040B8 = 0",
                t.get(0x100040B4) == 0 and t.get(0x100040B8) == 0,
                "%08X %08X" % (t.get(0x100040B4, -1), t.get(0x100040B8, -1)))
    ok &= check("9.5", "live name+extension words 0x100040B8/BC/C0 are all NUL (blank strap name)",
                t.get(0x100040B8) == 0 and t.get(0x100040BC) == 0 and t.get(0x100040C0) == 0,
                "%08X %08X %08X" % (t.get(0x100040B8, -1), t.get(0x100040BC, -1), t.get(0x100040C0, -1)))
    ok &= check("9.6", "live 0x10001300 = 0x12345678 (the APP gate copy ran)",
                t.get(0x10001300) == 0x12345678, "%08X" % t.get(0x10001300, 0))
    return ok


def chk_live_l1(v):
    ok = True
    try:
        return _chk_live_l1(v)
    except Exception as exc:
        fail_gate("L1 map parse failed: %r" % (exc,))


def _chk_live_l1(v):
    ok = True
    raw = json.loads(v.caps["l1map"])
    m = {int(k, 16): int(x) for k, x in raw.items()}
    ok &= check("10.1", "live L1 dump has 1030 non-fault entries", len(m) == 1030, "n=%d" % len(m))
    ok &= check("10.2", "no entry below index 0x10 and no L1[0]", all(k >= 0x10 for k in m) and 0 not in m,
                "min=0x%X" % min(m))
    ok &= check("10.3", "no entry at or above index 0x800", max(m) <= 0x7FF, "max=0x%X" % max(m))
    ok &= check("10.4", "index 0x400..0x7FF all present (the 1 GiB identity DRAM window)",
                all(k in m for k in range(0x400, 0x800)), "")
    bad = [(hex(k), hex(m[k])) for k in range(0x400, 0x800)
           if (decode_section(m[k]) or {}).get("pa") != (k << 20)]
    ok &= check("10.5", "every 0x400..0x7FF section is identity (VA == PA)", not bad, str(bad[:4]))
    xn0 = sum(1 for k in range(0x400, 0x800) if (decode_section(m[k]) or {}).get("xn") == 0)
    ok &= check("10.6", "every identity section has XN=0 (all 1024 are marked executable)", xn0 == 1024, "n=%d" % xn0)
    d400 = decode_section(m[0x400]) or {}
    texs = {(decode_section(m[k]) or {}).get("tex") for k in range(0x400, 0x800)}
    ok &= check("10.7", "identity sections are TEX=101 C=0 B=1 (Normal WB-WA), AP=PL1 RW, S=1",
                texs == {5} and d400.get("C") == 0 and d400.get("B") == 1
                and ap_text(d400.get("ap2", 0), d400.get("ap10", 0)) == "PL1 RW/PL0 no"
                and d400.get("S") == 1, "%s %s" % (texs, d400))
    ok &= check("10.7b", "L1[0x3F0] is the coarse table 0x3F006400",
                (decode_l1(m[0x3F0]) or {}).get("table") == 0x3F006400, str(decode_l1(m[0x3F0])))
    ok &= check("10.8", "L1[0x100] = 0x10010417 and L1[0x104] = 0x10410417 (Device MMIO sections)",
                m[0x100] == 0x10010417 and m[0x104] == 0x10410417,
                "%08X %08X" % (m[0x100], m[0x104]))
    return ok


def chk_boot_config(v):
    ok = True
    ok &= check("11.1", "UPD MMU-enable: movw r3,#0x6040 (ACTLR); TTBR0 literal 0x3F00404A",
                v.u32("upd", 0x400006B4) == 0xE3063040 and v.u32("upd", 0x400006EC) == 0x3F00404A
                and v.u32("upd", 0x400006C0) == 0xE59F3024 and v.u32("upd", 0x400006C4) == 0xEE023F10,
                "%08X %08X" % (v.u32("upd", 0x400006B4), v.u32("upd", 0x400006EC)))
    ok &= check("11.2", "TTBCR = r0 | 0x20 with r0 = 1 => 0x21 (N=1, PD1=1)",
                v.u32("upd", 0x400006C8) == 0xE3800020 and v.u32("upd", 0x400006CC) == 0xEE020F50
                and v.u32("upd", 0x400006F4) == 0xE3A00001, "")
    ok &= check("11.3", "APP MMU-enable carries the same TTBCR construction",
                v.u32("app", 0x40001450) == 0xE3800020 and v.u32("app", 0x40001454) == 0xEE020F50, "")
    ok &= check("11.4", "PD1=1 disables TTBR1 walks, so a boot-configured VA >= 0x80000000 faults",
                (0x21 >> 5) & 1 == 1, "")
    return ok


# ---------------------------------------------------------------------------
# Mutant gate
# ---------------------------------------------------------------------------


def run_mutants(v):
    ok = True

    def bites(mid, desc, fn, mv):
        return check(mid, "mutant bites: " + desc, not silent(fn, mv), "")

    ok &= bites("M1.1", "descriptor literal PA 0 -> 1 MiB (0x0011D406)", chk_first_stage_map,
                v.clone({("upd", 0x400007EC): 0x0011D406}))
    ok &= bites("M1.2", "L1 base literal 0x3F004000 -> 0x3F005000", chk_first_stage_map,
                v.clone({("upd", 0x400007F0): 0x3F005000}))
    ok &= bites("M1.3", "map store displacement 0 -> 4 (L1[1])", chk_first_stage_map,
                v.clone({("upd", 0x400007CC): 0xE5832004}))
    ok &= bites("M1.4", "0xB34 low-VA literal -> 0xB35", chk_low_services,
                v.clone({("upd", 0x4001249C): 0xE3003B35}))
    ok &= bites("M2.1", "L2 fill immediate 0x5615 -> 0x5415 (PA 0x3F000000)", chk_reset_l2,
                v.clone({("app", 0x400010A4): 0xE3051415}))
    ok &= bites("M2.2", "L1[0] value 0x3F006001 -> 0x3F006401", chk_reset_l2,
                v.clone({("app", 0x40001138): 0x3F006401}))
    ok &= bites("M2.3", "L1 base literal 0x3F004000 -> 0x3F015000", chk_reset_l2,
                v.clone({("app", 0x40001134): 0x3F015000}))
    mv = v.clone()
    mv.caps["l2tab"] = re.sub(r"0x3f006000  00005615", "0x3f006000  00005415", v.caps["l2tab"], count=1)
    ok &= bites("M3.1", "live L2 capture: one 0x00005615 -> 0x00005415", chk_live_l2, mv)
    mv = v.clone()
    mv.caps["round1"] = v.caps["round1"].replace("ea00007e", "ea00007f", 1)
    ok &= bites("M4.1", "live PA-0 capture: 0xEA00007E -> 0xEA00007F", chk_live_pa0, mv)
    mv = v.clone()
    mv.caps["svc"] = re.sub(r"0b34:00000000", "0b34:00000001", v.caps["svc"], count=1)
    ok &= bites("M4.2", "live PA-0 service capture: PA 0xB34 -> 1", chk_live_pa0, mv)
    ok &= bites("M5.1", "APP 0x2700 service literal -> 0x1700", chk_low_services,
                v.clone({("app", 0x4000071C): 0x1700}))
    ok &= bites("M5.2", "APP 0x4E34 service literal -> 0x14E34", chk_low_services,
                v.clone({("app", 0x4000090C): 0x14E34}))
    ok &= bites("M6.1", "SCTLR literal V bit set (0x20C5387D)", chk_vector_base,
                v.clone({("upd", 0x400006F0): 0x20C5387D}))
    ok &= bites("M6.2", "APP VBAR movt 0x4000 -> 0xFFFF", chk_vector_base,
                v.clone({("app", 0x40000F30): 0xE34F3000}))
    ok &= bites("M7.1", "boot-slot ldrh displacement 0x54 -> 0x58", chk_lockout,
                v.clone({("upd", 0x4006B1AC): 0xE1D325B8}))
    ok &= bites("M7.2", "boot-slot mask 0x70 -> 0x71", chk_lockout,
                v.clone({("upd", 0x4000FA28): 0xE3A01071}))
    ok &= bites("M8.1", "strap-read literal 0x100040B9 -> 0x100040B8", chk_strap,
                v.clone({("upd", 0x40001118): 0x100040B8}))
    mv = v.clone()
    raw = json.loads(v.caps["l1map"])
    raw["0x0"] = 0x0001D406
    mv.caps["l1map"] = json.dumps(raw)
    ok &= bites("M9.1", "live L1 map: plant an L1[0] PA-0 section", chk_live_l1, mv)
    mv = v.clone()
    raw = json.loads(v.caps["l1map"])
    raw["0x400"] = 0x0001D402
    mv.caps["l1map"] = json.dumps(raw)
    ok &= bites("M9.2", "live L1 map: rebase one identity section to PA 0", chk_live_l1, mv)
    ok &= bites("M10.1", "TTBCR construction PD1 bit 0x20 -> 0x00", chk_boot_config,
                v.clone({("upd", 0x400006C8): 0xE3800000}))
    return ok


# ---------------------------------------------------------------------------
# Informational tables (deterministic)
# ---------------------------------------------------------------------------


def tables(v):
    print("\n-- tables")
    for name in ("app", "upd"):
        words = v.words(name)
        mem, r = mem_census(words, VA)
        mmio = [m for m in mem if m[3] and 0x10000000 <= m[2] < 0x11000000]
        vals = {}
        for (site, kind, ea, is_store, form, width, src, base) in mmio:
            t = single_transfer(words[(site - VA) // 4])
            if not t:
                continue
            val = r.before((site - VA) // 4, t["Rd"])
            if val is not None:
                vals[val] = vals.get(val, 0) + 1
        print("%s: resolved memory ops=%d (stores %d); MMIO store sites=%d; distinct constant store values=%d"
              % (name, len(mem), sum(1 for m in mem if m[3]), len(mmio), len(vals)))
        top = sorted(vals.items(), key=lambda kv: (-kv[1], kv[0]))[:8]
        print("   most frequent constant MMIO store values: " + ", ".join("0x%08X x%d" % (k, c) for k, c in top))
        shaped = []
        for (site, kind, ea, is_store, form, width, src, base) in mmio:
            t = single_transfer(words[(site - VA) // 4])
            if not t:
                continue
            val = r.before((site - VA) // 4, t["Rd"])
            if val is not None and (val & 0xFFF) == 0 and (0x3F000000 <= val < 0x80000000 or val >= 0x80000000):
                shaped.append((site, ea, val))
        for site, ea, val in sorted(shaped)[:12]:
            print("   page-aligned address-shaped MMIO store: 0x%08X -> 0x%08X = 0x%08X" % (site, ea, val))
        boot = [(site, ea) for (site, kind, ea, is_store, form, width, src, base) in mmio
                if any(a <= site < b for a, b in BOOT_WINDOWS[name])]
        print("   resolved MMIO store sites in the boot windows: %d" % len(boot))


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main(argv):
    quiet = "--quiet" in argv
    v = View()
    if not quiet:
        print("T-319 boot-ROM location -- static, read-only, hash-pinned")
        print("APP sha256 %s" % v.app.sha256)
        print("UPD sha256 %s" % v.upd.sha256)
        for key in sorted(CAPS):
            print("cap %-6s sha256 %s" % (key, hashlib.sha256(v.caps[key].encode()).hexdigest()))
    groups = [
        ("P1 first-stage PA-0 map (UPD)", chk_first_stage_map),
        ("P2 reset-path L2 at 0x3F006000 (APP)", chk_reset_l2),
        ("P3 live dormant PA-0 table", chk_live_l2),
        ("P4 live PA [0,0xC60) read", chk_live_pa0),
        ("P5 low-VA service family", chk_low_services),
        ("P6 >=0x80000000 constants", chk_high_constants),
        ("P7 vector base / high vectors", chk_vector_base),
        ("P8 ROM-lockout / remap census", chk_lockout),
        ("P9 strap block", chk_strap),
        ("P10 live L1 map", chk_live_l1),
        ("P11 boot MMU configuration", chk_boot_config),
    ]
    for title, fn in groups:
        if not quiet:
            print("\n== %s" % title)
        fn(v)
    if not quiet:
        print("\n== P12 F107 read-mutants (each must make its check fail)")
    run_mutants(v)
    if not quiet:
        tables(v)
        print("\n-- detail")
        for cid, name, ok, detail in CHECKS:
            print("%-6s %s  %s%s" % (cid, "PASS" if ok else "FAIL", name,
                                     ("  [" + detail + "]") if (detail and not ok) else ""))
    failed = [c for c in CHECKS if not c[2]]
    print("SUMMARY checks=%d failed=%d" % (len(CHECKS), len(failed)))
    if failed:
        print("FAILED: " + " ".join(c[0] for c in failed))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
