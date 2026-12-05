#!/usr/bin/env python3
"""T-320 independent validation of T-319 boot-ROM location.

Deterministic, read-only, bounded static validation. Own decoders throughout;
does not import or execute the analyst script (t319_bootrom_location.py).
Pinned inputs verified fail-closed before any content check (exit 2).
Exit 0 = all checks pass; exit 1 = a check failed.

Address convention: VA = 0x40000000 + slice offset (PROVISIONAL inherited
link mapping). All ranges end-exclusive [start, end).

Provenance (verified in-script):
  APP slice 14,910,464 B sha256 80350bd2...
  UPD slice 666,112 B sha256 4bdcdb06...
  6 captures + function index (hashes pinned in PINNED).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import struct
import sys

sys.dont_write_bytecode = True

VA_BASE = 0x40000000

PINNED = {
    "app": ("firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin",
            14910464, "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"),
    "upd": ("firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin",
            666112, "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"),
    "round1": ("research/captures/cprime-round1-capture-2026-12-02.txt",
               1383, "7ab1fc43c85203e6bfaa8635041285e63150fe5809100aa5a7dc2f4230c87efd"),
    "cont": ("research/captures/cprime-continuation-capture-2026-12-02.txt",
             3887, "013ab71402e0e76d20f87535e69a2d0916d61c813247a515b68e64d900e9d74a"),
    "svc": ("research/captures/cprime-service-region-2026-12-02.txt",
            6395, "2e4ac05dcff4af2df5400ff6b4a70a09948c88bc143bb8a7223d5529fae27906"),
    "l2tab": ("research/captures/b2p-window-tables-2026-12-02.txt",
              12330, "f444c16ed8423dfa6be75c7b5b699e12442499a1e3609bf3f4284c7be2a45bdb"),
    "strap": ("research/captures/t300-strap-block-2026-12-03.txt",
              1899, "711fd24defc8c386148c7b592e9085465cfd47fb8b66a52ca7dc6497ce3426a6"),
    "l1map": ("research/captures/l1-map-complete.json",
              22657, "a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae"),
    "index": ("research/tooling/firmware-2.00-app-index.json",
              13410674, "323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5"),
}

RESULTS = []  # (cid, ok, detail)
RECORD = [True]


def record(cid, ok, detail=""):
    if RECORD[0]:
        RESULTS.append((cid, bool(ok), detail))
    return bool(ok)


def silent(fn):
    old = RECORD[0]
    RECORD[0] = False
    try:
        return fn()
    finally:
        RECORD[0] = old


def gate(msg):
    print("GATE: %s" % msg)
    print("SUMMARY checks=%d failed=%d gate=FAIL" % (len(RESULTS), sum(1 for _, ok, _ in RESULTS if not ok)))
    raise SystemExit(2)


# ---------------------------------------------------------------------------
# Own A32 decoders (fresh masks; ARMv7-A DDI0406C)
# ---------------------------------------------------------------------------

def cond(w):
    return w >> 28


def rot_imm(w):
    imm12 = w & 0xFFF
    rot = ((imm12 >> 8) & 0xF) * 2
    v = imm12 & 0xFF
    if rot == 0:
        return v
    return ((v >> rot) | (v << (32 - rot))) & 0xFFFFFFFF


def decode_ldrlit(w):
    """Return (Rt, imm12, up) for LDR literal, else None."""
    if cond(w) == 0xF:
        return None
    if ((w >> 26) & 3) != 1:
        return None
    if (w >> 25) & 1:
        return None
    if not (w >> 24) & 1:
        return None
    if (w >> 22) & 1:
        return None
    if (w >> 21) & 1:
        return None
    if not (w >> 20) & 1:
        return None
    if ((w >> 16) & 0xF) != 0xF:
        return None
    return ((w >> 12) & 0xF, w & 0xFFF, (w >> 23) & 1)


def decode_mov16(w):
    """Return (kind, Rd, imm16) for MOVW/MOVT, else None."""
    if cond(w) == 0xF:
        return None
    if ((w >> 24) & 0xF) != 0x3:
        return None
    op = (w >> 20) & 0xF
    if op not in (0x0, 0x4):
        return None
    imm16 = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
    return ("movw" if op == 0 else "movt", (w >> 12) & 0xF, imm16)


def decode_single(w):
    """Return dict for LDR/STR immediate/register, else None. Excludes media
    (bits[27:25]==011 with bit4==1) which are not load/store."""
    if cond(w) == 0xF:
        return None
    if ((w >> 26) & 3) != 1:
        return None
    I = (w >> 25) & 1
    if I and ((w >> 4) & 1):
        return None
    return {"I": I, "P": (w >> 24) & 1, "U": (w >> 23) & 1, "B": (w >> 22) & 1,
            "W": (w >> 21) & 1, "L": (w >> 20) & 1, "Rn": (w >> 16) & 0xF,
            "Rd": (w >> 12) & 0xF, "imm": w & 0xFFF}


def decode_extra(w):
    """LDRH/STRH/LDRD/STRD/LDRSB/LDRSH."""
    if cond(w) == 0xF:
        return None
    if ((w >> 25) & 7) != 0:
        return None
    if not ((w >> 4) & 1) or not ((w >> 7) & 1):
        return None
    if ((w >> 5) & 3) == 0:
        return None
    return {"P": (w >> 24) & 1, "U": (w >> 23) & 1, "W": (w >> 21) & 1,
            "L": (w >> 20) & 1, "Rn": (w >> 16) & 0xF, "Rd": (w >> 12) & 0xF,
            "imm": (((w >> 8) & 0xF) << 4) | (w & 0xF), "SH": (w >> 5) & 3}


def decode_dp_imm(w):
    if cond(w) == 0xF:
        return None
    if ((w >> 26) & 3) != 0:
        return None
    if not (((w >> 25) & 1) == 1):
        return None
    return {"op": (w >> 21) & 0xF, "S": (w >> 20) & 1, "Rn": (w >> 16) & 0xF,
            "Rd": (w >> 12) & 0xF, "imm12": w & 0xFFF}


def is_branch(w):
    if cond(w) == 0xF:
        return False
    return ((w >> 25) & 7) == 5


def is_bx_blx_reg(w):
    if cond(w) == 0xF:
        return None
    if (w & 0x0FFFFFF0) == 0x012FFF10:
        return ("blx" if ((w >> 5) & 1) else "bx", w & 0xF)
    return None


def is_ldm_stm(w):
    if cond(w) == 0xF:
        return None
    if ((w >> 25) & 7) != 4:
        return None
    return {"P": (w >> 24) & 1, "U": (w >> 23) & 1, "W": (w >> 21) & 1,
            "L": (w >> 20) & 1, "Rn": (w >> 16) & 0xF, "list": w & 0xFFFF}


def cp15_fields(w):
    if cond(w) == 0xF:
        return None
    if (w & 0x0F000FF0) != 0x0E000F10:
        return None
    return {"opc1": (w >> 21) & 7, "L": (w >> 20) & 1, "CRn": (w >> 16) & 0xF,
            "Rt": (w >> 12) & 0xF, "opc2": (w >> 5) & 7, "CRm": w & 0xF}


def stops_scan(w):
    """Conservative: a later definition beyond this instruction is not the
    reaching definition for our bounded backward scan."""
    if is_branch(w):
        return True
    if is_bx_blx_reg(w):
        return True
    ld = is_ldm_stm(w)
    if ld and ld["L"] and ((ld["list"] >> 15) & 1):
        return True  # pop {..,pc}
    if (w & 0x0FB00FF0) == 0x01200090:
        return True  # msr (register)
    return False


def branch_target(w, va):
    if cond(w) == 0xF or ((w >> 25) & 7) != 5:
        return None
    link = (w >> 24) & 1
    off = w & 0xFFFFFF
    if off & 0x800000:
        off -= 0x1000000
    return (("bl" if link else "b"), (va + 8 + (off << 2)) & 0xFFFFFFFF)


# --- Descriptor decoders (correct bit positions) -----------------------------

def sect_desc(w):
    """First-level section (bits[1:0]==10)."""
    if (w & 3) != 2:
        return None
    return {"type": 2, "pa": w & 0xFFF00000, "size": 0x100000,
            "xn": (w >> 4) & 1, "ap10": (w >> 10) & 3, "ap2": (w >> 15) & 1,
            "tex": (w >> 12) & 7, "C": (w >> 3) & 1, "B": (w >> 2) & 1,
            "S": (w >> 16) & 1}


def l1_desc(w):
    t = w & 3
    if t == 0:
        return {"type": 0}
    if t == 1:
        return {"type": 1, "table": w & 0xFFFFFC00}
    if t == 2:
        return sect_desc(w)
    return {"type": 3, "pa": w & 0xFFF00000, "size": 0x100000, "xn": 1,
            "ap10": (w >> 10) & 3, "ap2": (w >> 15) & 1,
            "tex": (w >> 12) & 7, "C": (w >> 3) & 1, "B": (w >> 2) & 1}


def l2_desc(w):
    t = w & 3
    if t == 1:
        # 64 KiB large page: base[31:16], XN[15], TEX[14:12], AP[2]=[9],
        # AP[1:0]=[5:4] (DDI0406C). Bit 10 is S for large pages in
        # some descriptions; not used as a verdict input here.
        return {"type": 1, "kind": "large", "pa": w & 0xFFFF0000, "size": 0x10000,
                "xn": (w >> 15) & 1, "ap2": (w >> 9) & 1,
                "ap10": (w >> 4) & 3, "tex": (w >> 12) & 7,
                "C": (w >> 3) & 1, "B": (w >> 2) & 1}
    if t == 2:
        return {"type": 2, "kind": "small", "pa": w & 0xFFFFF000, "size": 0x1000,
                "xn": (w >> 15) & 1, "ap2": (w >> 9) & 1, "ap10": (w >> 4) & 3}
    if t == 3:
        return {"type": 3, "kind": "coarse", "table": w & 0xFFFFFC00}
    return {"type": 0, "kind": "fault"}


def ap_label(ap2, ap10):
    return {0b000: "PL1 no/PL0 no", 0b001: "PL1 RW/PL0 no",
            0b010: "PL1 RW/PL0 RO", 0b011: "PL1 RW/PL0 RW",
            0b101: "PL1 RO/PL0 no", 0b110: "PL1 RO/PL0 RO",
            0b111: "PL1 RO/PL0 RO"}.get((ap2 << 2) | ap10, "reserved")


# ---------------------------------------------------------------------------
# Image + constant resolver (own implementation, bounded backward scan)
# ---------------------------------------------------------------------------

class Ctx:
    def __init__(self, blobs, overrides=None):
        # blobs: {"app": bytes, "upd": bytes}; overrides: (name, va) -> word
        self.blobs = blobs
        self.ov = dict(overrides or {})
        self._words = {}
        self._census = {}

    def word(self, name, va):
        key = (name, va)
        if key in self.ov:
            return self.ov[key] & 0xFFFFFFFF
        off = va - VA_BASE
        blob = self.blobs[name]
        if off < 0 or off + 4 > len(blob):
            raise ValueError("va out of range %s %08X" % (name, va))
        return struct.unpack_from("<I", blob, off)[0]

    def words(self, name):
        if name not in self._words:
            blob = self.blobs[name]
            n = len(blob) // 4
            lst = list(struct.unpack_from("<%dI" % n, blob, 0))
            for (nm, va), wv in self.ov.items():
                if nm == name:
                    lst[(va - VA_BASE) // 4] = wv & 0xFFFFFFFF
            self._words[name] = lst
        return self._words[name]

    def clone_with(self, overrides=None, new_words=None):
        # overrides applied lazily via word(); words() materialises them
        ov = dict(self.ov)
        if overrides:
            ov.update(overrides)
        c = Ctx(self.blobs, ov)
        if new_words:
            c._words.update(new_words)
        return c


def resolve_reg(words, idx, reg, depth=0):
    """Bounded backward scan (48 insns) for value of reg entering idx.
    Returns int value or None. Only LDR-literal, MOVW/MOVT and DP-immediate
    MOV (and AND/ORR/ADD/SUB/MVN with a resolvable source) are resolved;
    everything else yields None (honest unknown, not a guess)."""
    if depth > 8:
        return None
    j = idx - 1
    steps = 0
    while j >= 0 and steps < 48:
        steps += 1
        w = words[j]
        d = decode_dp_imm(w)
        # Does w write reg?
        writes = False
        m = decode_mov16(w)
        if m and m[1] == reg:
            writes = True
        elif decode_single(w) and decode_single(w)["L"] and decode_single(w)["Rd"] == reg:
            writes = True
        elif d and d["Rd"] == reg and d["op"] in (0, 1, 2, 3, 4, 8, 9, 10, 12, 13, 14, 15):
            writes = True
        elif d is None and cond(w) != 0xF and ((w >> 26) & 3) == 0 and ((w >> 25) & 1) == 0:
            # DP register form
            op = (w >> 21) & 0xF
            rd = (w >> 12) & 0xF
            if rd == reg and op in (0, 1, 2, 3, 4, 12, 13, 14, 15) and not ((w >> 20) & 1):
                writes = True
        else:
            ld = is_ldm_stm(w)
            if ld and ld["L"] and ((ld["list"] >> reg) & 1):
                writes = True
            ex = decode_extra(w)
            if ex and ex["L"] and ex["Rd"] == reg:
                writes = True
        if writes:
            # value produced at j
            if m:
                kind, rd, imm16 = m
                if kind == "movw":
                    return imm16
                # movt: need prior movw same reg
                if j - 1 >= 0:
                    m2 = decode_mov16(words[j - 1])
                    if m2 and m2[0] == "movw" and m2[1] == reg:
                        return (((imm16 << 16) | m2[2]) & 0xFFFFFFFF)
                return None
            lit = decode_ldrlit(w)
            if lit and lit[0] == reg:
                site = VA_BASE + 4 * j
                pool = site + 8 + (lit[1] if lit[2] else -lit[1])
                off = pool - VA_BASE
                if 0 <= off <= 4 * len(words) - 4:
                    return words[off // 4]
                return None
            if d:
                if d["S"]:
                    # MOVS/ADDS/... (S=1) in the wild is a test/compute op,
                    # not a base setup; analyst's Resolver likewise refuses
                    # S=1 values (value_of2 returns None). Excluding it avoids
                    # data-word false positives on a linear sweep.
                    return None
                op, rn, rd, imm12 = d["op"], d["Rn"], d["Rd"], d["imm12"]
                imm = rot_imm(w)
                if op == 13:  # MOV
                    return imm
                if rn == reg and op in (0, 1, 2, 4, 12, 14):
                    base = resolve_reg(words, j, reg, depth + 1) if depth < 2 else None
                    # resolve_reg(j, reg) would loop on same j; instead resolve
                    # value of reg before j via one-step lookback in this loop:
                    if op == 0:
                        return (base & imm) if base is not None else None
                    if op == 1:
                        return (base ^ imm) if base is not None else None
                    if op == 2:
                        return ((base - imm) & 0xFFFFFFFF) if base is not None else None
                    if op == 4:
                        return ((base + imm) & 0xFFFFFFFF) if base is not None else None
                    if op == 12:
                        return (base | imm) if base is not None else None
                    if op == 14:
                        return (base & ~imm & 0xFFFFFFFF) if base is not None else None
                # MOV with Rn==reg? MOV ignores Rn; MVN not handled here
                return None
            return None  # defined but not resolvable -> unknown
        if stops_scan(words[j]):
            return None
        j -= 1
    return None


WRITING_OPS = (0, 1, 2, 3, 4, 12, 13, 14, 15)


class BwdResolver:
    """Memoised basic-block backward resolver (independent implementation).
    Mirrors the analyst's *stated* census definition (basic-block scope,
    S=1 values unresolvable, MOVT pairs with the immediately preceding MOVW)
    so the 'page-aligned literal-derived base' claim is tested under its own
    definition; the blind spots (across-block/computed bases) are carried as
    scoped limitations, not hidden."""

    def __init__(self, words):
        self.words = words
        self.memo = {}

    def writes_reg(self, k, reg):
        w = self.words[k]
        m = decode_mov16(w)
        if m and m[1] == reg:
            return True
        st = decode_single(w)
        if st and st["L"] and st["Rd"] == reg:
            return True
        d = decode_dp_imm(w)
        if d and d["Rd"] == reg and d["op"] in WRITING_OPS:
            return True
        if d is None and cond(w) != 0xF and ((w >> 26) & 3) == 0 and ((w >> 25) & 1) == 0:
            op = (w >> 21) & 0xF
            rd = (w >> 12) & 0xF
            if rd == reg and op in WRITING_OPS and ((w >> 20) & 1) == 0 and (w & 0x90) != 0x90:
                return True
        ld = is_ldm_stm(w)
        if ld and ld["L"] and ((ld["list"] >> reg) & 1):
            return True
        ex = decode_extra(w)
        if ex and ex["L"] and ex["Rd"] == reg:
            return True
        if (w & 0x0FB00FF0) == 0x01000090 and ((w >> 12) & 0xF) == reg:
            return True  # mrs
        return False

    def value_at(self, k, reg):
        """(value, src) produced at k; src in lit/mov16/imm/arith/None."""
        w = self.words[k]
        m = decode_mov16(w)
        if m:
            kind, rd, imm16 = m
            if kind == "movw":
                if k - 1 >= 0:
                    m2 = decode_mov16(self.words[k - 1])
                    if m2 and m2[0] == "movt" and m2[1] == reg:
                        return (((m2[2] << 16) | imm16) & 0xFFFFFFFF, "mov16")
                return (imm16, "mov16")
            if k - 1 >= 0:
                m2 = decode_mov16(self.words[k - 1])
                if m2 and m2[0] == "movw" and m2[1] == reg:
                    return (((imm16 << 16) | m2[2]) & 0xFFFFFFFF, "mov16")
            return (None, None)
        lit = decode_ldrlit(w)
        if lit and lit[0] == reg:
            pool = (VA_BASE + 4 * k + 8 + (lit[1] if lit[2] else -lit[1]))
            off = pool - VA_BASE
            if 0 <= off <= 4 * len(self.words) - 4:
                return (self.words[off // 4], "lit")
            return (None, None)
        d = decode_dp_imm(w)
        if d:
            if d["S"]:
                return (None, None)
            op, rn, rd = d["op"], d["Rn"], d["Rd"]
            imm = rot_imm(w)
            if op == 13:
                return (imm, "imm")
            if op == 15:
                v, _ = self.before2(k, rn)
                return (((v ^ 0xFFFFFFFF) & 0xFFFFFFFF, "imm") if v is not None else (None, None))
            if rn == reg and op in (0, 1, 2, 4, 12, 14):
                v, src = self.before2(k, reg)
                if v is None:
                    return (None, None)
                src = src if src in ("lit", "mov16") else "arith"
                if op == 0:
                    return (v & imm, src)
                if op == 1:
                    return (v ^ imm, src)
                if op == 2:
                    return ((v - imm) & 0xFFFFFFFF, src)
                if op == 4:
                    return ((v + imm) & 0xFFFFFFFF, src)
                if op == 12:
                    return (v | imm, src)
                return (v & ~imm & 0xFFFFFFFF, src)
        return (None, None)

    def before2(self, idx, reg):
        path = []
        k = idx - 1
        val, src = None, None
        while k >= 0:
            key = (k, reg)
            if key in self.memo:
                val, src = self.memo[key]
                break
            path.append(key)
            if self.writes_reg(k, reg):
                val, src = self.value_at(k, reg)
                break
            if stops_scan(self.words[k]):
                val, src = None, None
                break
            k -= 1
        for key in path:
            self.memo[key] = (val, src)
        self.memo[(idx, reg)] = (val, src)
        return (val, src)

    def before(self, idx, reg):
        return self.before2(idx, reg)[0]


def census(ctx, name):
    """(site, is_store, ea, base, width, form, src) for resolved memory ops.
    Cached per-Ctx (mutant Ctxs are fresh objects, so they recompute)."""
    if name in ctx._census:
        return ctx._census[name]
    words = ctx.words(name)
    r = BwdResolver(words)
    out = []
    for i, w in enumerate(words):
        st = decode_single(w)
        if st:
            if st["Rn"] == 15:
                continue
            base, src = r.before2(i, st["Rn"])
            if base is None:
                continue
            if st["P"] and not st["I"]:
                ea = (base + st["imm"]) if st["U"] else (base - st["imm"])
                form = "imm"
            elif not st["I"]:
                ea, form = base, "post"
            else:
                ea, form = base, "regoff"
            if ea < 0 or ea > 0xFFFFFFFF:
                continue
            out.append((VA_BASE + 4 * i, (st["L"] == 0), ea, base,
                        "B" if st["B"] else "W", form, src))
            continue
        ex = decode_extra(w)
        if ex:
            if ex["Rn"] == 15:
                continue
            base, src = r.before2(i, ex["Rn"])
            if base is None:
                continue
            ea = (base + ex["imm"]) if (ex["P"] and ex["U"]) else ((base - ex["imm"]) if ex["P"] else base)
            if ea < 0 or ea > 0xFFFFFFFF:
                continue
            out.append((VA_BASE + 4 * i, (ex["L"] == 0), ea, base,
                        {1: "H", 2: "D", 3: "S"}[ex["SH"]], "extra", src))
    ctx._census[name] = out
    return out


def constant_values(words):
    """All (site, reg, value) from LDR-literal and MOVW[/MOVT]; used as a
    second, coarser census (value-only, not base)."""
    out = []
    movw = {}
    for i, w in enumerate(words):
        lit = decode_ldrlit(w)
        if lit:
            site = VA_BASE + 4 * i
            pool = site + 8 + (lit[1] if lit[2] else -lit[1])
            off = pool - VA_BASE
            if 0 <= off <= 4 * len(words) - 4:
                out.append((site, lit[0], words[off // 4], "lit"))
        m = decode_mov16(w)
        if m:
            kind, rd, imm16 = m
            site = VA_BASE + 4 * i
            if kind == "movw":
                movw[rd] = (site, imm16)
                out.append((site, rd, imm16, "movw"))
            else:
                if rd in movw:
                    out.append((movw[rd][0], rd, ((imm16 << 16) | movw[rd][1]) & 0xFFFFFFFF, "movwt"))
                    movw.pop(rd, None)
    return out


# ---------------------------------------------------------------------------
# Capture parsers (own; deliberately simple/regex-light)
# ---------------------------------------------------------------------------

def parse_hex_lines(text):
    """'0xVA  w0 w1 w2 w3 [ascii]' lines -> dict va->word (first 4 words only;
    the b2p rendering carries a trailing hex-ASCII field which is not a word)."""
    d = {}
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("0x"):
            continue
        parts = line.split()
        try:
            base = int(parts[0], 16)
        except ValueError:
            continue
        for k, tok in enumerate(parts[1:5]):
            d[base + 4 * k] = int(tok, 16)
    return d


def parse_colon_words(text):
    """'HHHH:VVVVVVVV' pairs -> dict off->word."""
    d = {}
    for m in re.finditer(r"([0-9a-fA-F]{4}):([0-9a-fA-F]{8})", text):
        d[int(m.group(1), 16)] = int(m.group(2), 16)
    return d


def parse_src_blocks(text):
    """'src 0xVA: w0 w1 ...' blocks -> dict va->word."""
    d = {}
    for m in re.finditer(r"src\s+0x([0-9a-fA-F]+):\s*((?:[0-9a-fA-F]{8}\s*)+)", text):
        base = int(m.group(1), 16)
        for k, tok in enumerate(m.group(2).split()):
            d[base + 4 * k] = int(tok, 16)
    return d


# ---------------------------------------------------------------------------
# Checks. Each predicate takes ctx (+ parsed caps) and returns bool; the
# runner records a PASS/FAIL per predicate. Mutants re-run predicates under
# an override and must return False (bite).
# ---------------------------------------------------------------------------

def V1(ctx, caps):
    return (ctx.word("upd", 0x4000F778) == 0xEBFFC410
            and branch_target(ctx.word("upd", 0x4000F778), 0x4000F778) == ("bl", 0x400007C0))


def V1b(ctx, caps):
    body = [ctx.word("upd", 0x400007C0 + 4 * k) for k in range(11)]
    return body == [0xF57FF05F, 0xE59F2020, 0xE59F3020, 0xE5832000, 0xF57FF04F,
                    0xE3A03000, 0xEE083F37, 0xEE073FD5, 0xF57FF04F, 0xF57FF06F,
                    0xE12FFF1E]


def V1c(ctx, caps):
    # LDR pool arithmetic recomputed from the LDR immediates (not copied).
    def pool_val(site):
        w = ctx.word("upd", site)
        lit = decode_ldrlit(w)
        if not lit:
            return None, None
        pool = site + 8 + (lit[1] if lit[2] else -lit[1])
        return ctx.word("upd", pool), pool
    d, pd = pool_val(0x400007C4)
    b, pb = pool_val(0x400007C8)
    return d == 0x0001D406 and pd == 0x400007EC and b == 0x3F004000 and pb == 0x400007F0


def V1d(ctx, caps):
    d = sect_desc(ctx.word("upd", 0x400007EC))
    if d is None:
        return False
    st = decode_single(ctx.word("upd", 0x400007CC))
    if not st or st["L"] != 0 or st["imm"] != 0 or st["Rn"] != 3 or st["P"] != 1:
        return False
    pa = d["pa"] | (0xB34 & (d["size"] - 1))
    return (d["pa"] == 0 and d["size"] == 0x100000 and d["xn"] == 0
            and ap_label(d["ap2"], d["ap10"]) == "PL1 RO/PL0 no"
            and d["tex"] == 5 and d["C"] == 0 and d["B"] == 1 and pa == 0xB34)


def V2(ctx, caps):
    return (ctx.word("app", 0x400010A0) == 0xE3A03000
            and ctx.word("app", 0x400010A4) == 0xE3051615)


def V2b(ctx, caps):
    m = decode_mov16(ctx.word("app", 0x400010A4))
    return m == ("movw", 1, 0x5615)


def V2c(ctx, caps):
    d = l2_desc(0x00005615)
    s = l2_desc(0x3F005415)
    return (d["kind"] == "large" and d["pa"] == 0 and d["size"] == 0x10000
            and d["xn"] == 0 and ap_label(d["ap2"], d["ap10"]) == "PL1 RO/PL0 no"
            and d["tex"] == 5 and d["C"] == 0 and d["B"] == 1
            and s["kind"] == "large" and s["pa"] == 0x3F000000)


def V2d(ctx, caps):
    # LDR encoding -> pool recompute for the builder's three L1 loads and two
    # later loads (closes the analyst script's uncovered LDR encodings).
    def pv(site):
        w = ctx.word("app", site)
        lit = decode_ldrlit(w)
        if not lit:
            return None, None
        pool = site + 8 + (lit[1] if lit[2] else -lit[1])
        return ctx.word("app", pool), pool
    a, pa = pv(0x400010D8)
    b, pb = pv(0x400010DC)
    c, pc = pv(0x400010E0)
    d, pd = pv(0x4000111C)
    e, pe = pv(0x40001120)
    return (a == 0x3F004000 and pa == 0x40001134
            and b == 0x3F006001 and pb == 0x40001138
            and c == 0x3F005415 and pc == 0x4000113C
            and d == 0x3F006401 and pd == 0x40001148
            and e == 0x3F004000 and pe == 0x40001134)


def V2e(ctx, caps):
    st = decode_single(ctx.word("app", 0x400010E4))
    st2 = decode_single(ctx.word("app", 0x40001124))
    dc = l1_desc(ctx.word("app", 0x40001138))
    t = l1_desc(ctx.word("app", 0x40001148))
    return (st["L"] == 0 and st["imm"] == 0 and st2["L"] == 0 and st2["imm"] == 0xFC0
            and dc.get("table") == 0x3F006000 and t.get("table") == 0x3F006400
            and ctx.word("app", 0x4000112C) == 0x3F00603C
            and ctx.word("app", 0x40001130) == 0x3F0063FC)


def V3(ctx, caps):
    t = caps["l2"]
    if len(t) != 512:
        return False
    return ([t[0x3F006000 + 4 * k] for k in range(16)] == [0x5615] * 16
            and all(t[0x3F006040 + 4 * k] == 0 for k in range(240))
            and [t[0x3F006400 + 4 * k] for k in range(16)] == [0x3F005415] * 16
            and all(t[0x3F006440 + 4 * k] == 0 for k in range(240)))


VEC = [0xEA00007E, 0xEA0000CD, 0xEA0000D0, 0xEA0000D7, 0xEA0000DA, 0xEA0000DD,
       0xEA0000DD, 0xE24EE004, 0xE88D4009, 0xE3A00007, 0xEA0000E1]


def V4a(ctx, caps):
    r1 = caps["round1"]
    st = [r1[0x40E4EB00 + 4 * k] for k in range(16)]
    data = [r1[0x40E4EB40 + 4 * k] for k in range(0x58)]
    # Checksum recomputed as the 32-bit sum over DATA (analyst checks the
    # word only); it must equal st[11] (B11).
    return (st[3] == 0x160 and st[10] == 0x58 and st[12] == 0x52454144
            and st[14] == 0x6000001F and st[15] == 0 and st[11] == 0xFE7C267B
            and (sum(data) & 0xFFFFFFFF) == st[11])


def V4b(ctx, caps):
    r1 = caps["round1"]
    data = [r1[0x40E4EB40 + 4 * k] for k in range(0x58)]
    return data[:11] == VEC and all(x == 0 for x in data[11:])


def V4c(ctx, caps):
    tg = []
    for k, w in enumerate(VEC[:7]):
        off = (w & 0xFFFFFF) << 2
        if off & 0x2000000:
            off -= 0x4000000
        tg.append((4 * k + 8 + off) & 0xFFFFFFFF)
    return tg == [0x200, 0x340, 0x350, 0x370, 0x380, 0x390, 0x394]


def V4d(ctx, caps):
    cont = caps["cont"]
    svc = caps["svc"]
    ck = sorted(cont)
    sk = sorted(svc)
    nok = (len(ck) == 264 and ck[0] == 0x160 and ck[-1] == 0x57C
           and all(b - a == 4 for a, b in zip(ck, ck[1:]))
           and len(sk) == 440 and sk[0] == 0x580 and sk[-1] == 0xC5C
           and all(b - a == 4 for a, b in zip(sk, sk[1:])))
    return nok and not any(cont[k] for k in ck) and not any(svc[k] for k in sk) and svc.get(0xB34) == 0


def V4e(ctx, caps):
    needle = b"".join(struct.pack("<I", w) for w in VEC)
    return ctx.blobs["app"].find(needle) < 0 and ctx.blobs["upd"].find(needle) < 0


SVC = {0x788: 0x40000758, 0xB24: 0x400006F0, 0xB34: 0x40000634,
       0x2700: 0x4000071C, 0x2D18: 0x40000728, 0x31D8: 0x40000788,
       0x4E34: 0x400008F0}


def svc_lit(ctx, site):
    w = ctx.word("app", site)
    lit = decode_ldrlit(w)
    if not lit:
        return None
    pool = site + 8 + (lit[1] if lit[2] else -lit[1])
    return ctx.word("app", pool)


def V5(ctx, caps):
    if any(svc_lit(ctx, site) != val for val, site in SVC.items()):
        return False
    return (ctx.word("upd", 0x4001249C) == 0xE3003B34
            and ctx.word("upd", 0x400124A0) == 0xE12FFF33
            and max(SVC) == 0x4E34 and max(SVC) + 4 <= 0x10000
            and all(0 < s < 0x10000 for s in SVC))


def V5b(ctx, caps):
    # APP call edges the analyst script does not assert (validator additions).
    return (ctx.word("app", 0x4000063C) == 0xE12FFF33  # blx r3 after B34 load
            and ctx.word("app", 0x40000900) == 0xE12FFF3C  # blx ip for 4E34
            and ctx.word("app", 0x400008FC) == 0xE3A0343F  # mov r3,#0x3F000000
            and ctx.word("app", 0x400008F0) == 0xE59FC014)


def page_bases(ctx, names=("app", "upd")):
    # Claim definition: page-aligned *literal-derived* base (LDR-lit or
    # MOVW/MOVT). MOV-imm (src imm/arith) high values are data masks in the
    # wild and are excluded by the claim's own definition; V6d/V6f check the
    # value-only census separately so the exclusion is auditable, not hidden.
    out = []
    for nm in names:
        for (site, is_store, ea, base, width, form, src) in census(ctx, nm):
            if src not in ("lit", "mov16"):
                continue
            if (base & 0xFFF) == 0 and base >= 0x80000000:
                out.append((nm, site, ea, base, is_store))
    return out


def V6a(ctx, caps):
    pb = page_bases(ctx)
    return not [p for p in pb if p[3] >= 0xFFF00000]


def V6b(ctx, caps):
    pb = page_bases(ctx)
    return not [p for p in pb if 0x80000000 <= p[3] < 0x80040000]


def V6c(ctx, caps):
    pb = page_bases(ctx)
    others = sorted({p[3] for p in pb})
    return others == [0xB0002000]


def V6d(ctx, caps):
    # Independent second method: raw constant census must contain 0xFFFF0000
    # and 0x80030000 as values (so the base/value distinction is real), and the
    # getter must be return-only.
    appc = constant_values(ctx.words("app"))
    updc = constant_values(ctx.words("upd"))
    has_ffff = any(v == 0xFFFF0000 for _, _, v, _ in appc + updc)
    has_sentinel = any(v == 0x80030000 for _, _, v, _ in appc + updc)
    getter = (ctx.word("app", 0x4000F8A0) == 0xE59F0004
              and ctx.word("app", 0x4000F8A4) == 0xE8BD8008
              and ctx.word("app", 0x4000F8AC) == 0x80030000)
    return has_ffff and has_sentinel and getter


def V6e(ctx, caps):
    # Positive/negative controls for the census itself (synthetic words).
    # Planted literal high base must be found; planted value-only must not be.
    words = ctx.words("upd")
    plant = list(words) + [0xE59F0004, 0xE5901000, 0xEAFFFFFE, 0xFFFF0000]
    pctx = ctx.clone_with(new_words={"upd": plant})
    found = [m for m in census(pctx, "upd") if m[1] == False and m[2] == 0xFFFF0000]
    # m[1] is_store False => load; census returns (site,is_store,ea,base,...)
    plant2 = list(words) + [0xE59F0004, 0xE2001001, 0xEAFFFFFE, 0x80000000]
    pctx2 = ctx.clone_with(new_words={"upd": plant2})
    # AND r1,r0,#1 must not create a high-EA op
    bad = [m for m in census(pctx2, "upd") if m[2] >= 0x80000000 and m[0] >= VA_BASE + 4 * len(words)]
    return len(found) >= 1 and len(bad) == 0


def V6f(ctx, caps):
    # 0xFFFF0000 sites (data, not base): count distinct forming sites.
    hits = 0
    for nm in ("app", "upd"):
        for (site, reg, val, how) in constant_values(ctx.words(nm)):
            if val == 0xFFFF0000:
                hits += 1
    # analyst: UPD 0x40031F1C + 4 APP sites
    return hits >= 5


def V7(ctx, caps):
    return ([ctx.word("app", 0x40000F2C + 4 * k) for k in range(3)]
            == [0xE3003000, 0xE3443000, 0xEE0C3F10]
            and [ctx.word("upd", 0x400003B0 + 4 * k) for k in range(3)]
            == [0xE3003000, 0xE3443000, 0xEE0C3F10]
            and ctx.word("upd", 0x400006F0) == 0x20C5187D
            and ctx.word("app", 0x40001478) == 0x20C5187D
            and ((0x20C5187D >> 13) & 1) == 0)


def V7b(ctx, caps):
    # No VBAR/MVBAR write with 0xFFFF0000 (own CP15 scan + resolver).
    for nm in ("app", "upd"):
        words = ctx.words(nm)
        for i, w in enumerate(words):
            f = cp15_fields(w)
            if not f:
                continue
            if f["L"] or f["CRn"] != 12 or f["CRm"] != 0 or f["opc2"] not in (0, 1) or f["opc1"] != 0:
                continue
            if resolve_reg(words, i, f["Rt"]) == 0xFFFF0000:
                return False
    return True


BOOT_WIN = {"upd": [(0x40000000, 0x40001500), (0x4000F200, 0x40012600)],
            "app": [(0x40000000, 0x40004100), (0x40E37C00, 0x40E38200)]}


def shaped_writes(ctx):
    """Page-aligned address-shaped MMIO stores (own definition, stated):
    store into 0x10000000..0x11000000 whose stored value is page-aligned and
    in [0x3F000000,0x80000000) or ==0x80000000. The 0xE0E0E000 fill pattern
    is excluded by definition (fill family, also the commonest value)."""
    out = []
    for nm in ("app", "upd"):
        words = ctx.words(nm)
        r = BwdResolver(words)
        for (site, is_store, ea, base, width, form, src) in census(ctx, nm):
            if not is_store or not (0x10000000 <= ea < 0x11000000):
                continue
            st = decode_single(words[(site - VA_BASE) // 4])
            if not st:
                continue
            val = r.before((site - VA_BASE) // 4, st["Rd"])
            if val is not None and (val & 0xFFF) == 0 and (0x3F000000 <= val < 0x80000000 or val == 0x80000000):
                out.append((nm, site, ea, val))
    return out


def V8(ctx, caps):
    sh = shaped_writes(ctx)
    allowed = {0x100002F4, 0x10005990, 0x10005994, 0x1023C040, 0x1023C044, 0x10205118}
    if any(ea not in allowed for _, _, ea, _ in sh):
        return False
    # required members present (spot-pin the claimed sites)
    have = {(site) for _, site, _, _ in sh}
    need = {0x40001830, 0x40007DC4, 0x400080C4, 0x400083F8, 0x400084A4}
    if not need.issubset(have):
        return False
    if (("upd", 0x400003F8) not in {(nm, site) for nm, site, _, _ in sh}):
        return False
    return True


def V8b(ctx, caps):
    # No resolved store to 0x10000100; boot-slot RMW words + masks.
    for nm in ("app", "upd"):
        for (site, is_store, ea, base, width, form, src) in census(ctx, nm):
            if is_store and ea == 0x10000100:
                return False
    return (ctx.word("upd", 0x4006B1A4) == 0xE59F3018
            and ctx.word("upd", 0x4006B1AC) == 0xE1D325B4
            and ctx.word("upd", 0x4006B1BC) == 0xE1C325B4
            and ctx.word("upd", 0x4000FA28) == 0xE3A01070
            and ctx.word("upd", 0x4000FB38) == 0xE3A01082)


def V8c(ctx, caps):
    # Boot-window MMIO-store counts (informational assertion; method-exact).
    counts = {}
    for nm in ("app", "upd"):
        n = sum(1 for (site, is_store, ea, base, width, form, src) in census(ctx, nm)
                if is_store and 0x10000000 <= ea < 0x11000000
                and any(a <= site < b for a, b in BOOT_WIN[nm]))
        counts[nm] = n
    return counts.get("app") == 206 and counts.get("upd") == 21


def V9(ctx, caps):
    return (ctx.word("upd", 0x40000F0C) == 0xE59F3204
            and ctx.word("upd", 0x40000F10) == 0xE59F0204
            and ctx.word("upd", 0x40001118) == 0x100040B9
            and ctx.word("upd", 0x4000111C) == 0x100040C1
            and ctx.word("upd", 0x40001128) == 0x100040C4)


def V9b(ctx, caps):
    t = caps["strap"]
    return (t.get(0x10004054) == 0x0100 and t.get(0x100040B4) == 0
            and t.get(0x100040B8) == 0 and t.get(0x100040BC) == 0
            and t.get(0x100040C0) == 0 and t.get(0x10001300) == 0x12345678)


def V9c(ctx, caps):
    # No resolved STORE into the strap block (loads are the loader's reads).
    for nm in ("app", "upd"):
        for (site, is_store, ea, base, width, form, src) in census(ctx, nm):
            if is_store and 0x100040B4 <= ea < 0x100040C4:
                return False
    return True


def V10(ctx, caps):
    m = caps["l1"]
    if len(m) != 1030:
        return False
    return (0 not in m and min(m) == 0x100 and max(m) == 0x7FF
            and all(k in m for k in range(0x400, 0x800))
            and all(sect_desc(m[k]) and sect_desc(m[k])["pa"] == (k << 20) for k in range(0x400, 0x800))
            and m.get(0x100) == 0x10010417 and m.get(0x104) == 0x10410417
            and l1_desc(m[0x3F0]).get("table") == 0x3F006400)


def V10b(ctx, caps):
    m = caps["l1"]
    xn0 = sum(1 for k in range(0x400, 0x800) if sect_desc(m[k])["xn"] == 0)
    texs = {sect_desc(m[k])["tex"] for k in range(0x400, 0x800)}
    cbs = {(sect_desc(m[k])["C"], sect_desc(m[k])["B"], sect_desc(m[k])["S"])
           for k in range(0x400, 0x800)}
    return xn0 == 1024 and texs == {5} and cbs == {(0, 1, 1)}


def V11(ctx, caps):
    # TTBR0/TTBCR/DACR incl. DACR the analyst script does not assert.
    return (ctx.word("upd", 0x400006B4) == 0xE3063040
            and ctx.word("upd", 0x400006EC) == 0x3F00404A
            and ctx.word("upd", 0x400006C0) == 0xE59F3024
            and ctx.word("upd", 0x400006C4) == 0xEE023F10
            and ctx.word("upd", 0x400006C8) == 0xE3800020
            and ctx.word("upd", 0x400006CC) == 0xEE020F50
            and ctx.word("upd", 0x400006F4) == 0xE3A00001
            and ctx.word("upd", 0x400006D0) == 0xE3A03001
            and ctx.word("upd", 0x400006D4) == 0xEE033F10
            and ctx.word("app", 0x40001450) == 0xE3800020
            and ctx.word("app", 0x40001454) == 0xEE020F50
            and ctx.word("app", 0x40001458) == 0xE3A03001)


def V12(ctx, caps):
    # 0xB0002000: pool, byte-write forms, not in the function index.
    if ctx.word("app", 0x4030CA3C) != 0xB0002000:
        return False
    if ctx.word("app", 0x4030C5C0) != 0xE59F3474:
        return False
    # byte writes: STRB with Rn=3 resolved to 0xB0002000
    words = ctx.words("app")
    idx = (0x4030C5C8 - VA_BASE) // 4
    if resolve_reg(words, idx, 3) != 0xB0002000:
        return False
    idx2 = (0x4030C60C - VA_BASE) // 4
    if resolve_reg(words, idx2, 3) != 0xB0002000:
        return False
    fns = caps["index"]["functions"]
    inside = [e for e in fns if e["va"] <= 0x4030C5C0 < e["end_va"]]
    return len(inside) == 0


def V13(ctx, caps):
    # Record note (a): Finding F99 executable-count adjudication.
    m = caps["l1"]
    xn0 = sum(1 for k in range(0x400, 0x800) if sect_desc(m[k])["xn"] == 0)
    return xn0 == 1024


def V14(ctx, caps):
    # Record note (b): Failure F69 wording already superseded.
    # The bytes are E3051615 (movw 0x5615); T-249 text says 0x3F005615.
    if ctx.word("app", 0x400010A4) != 0xE3051615:
        return False
    p249 = os.path.join(os.getcwd(), "research/disassembly/T-249-memory-read-payload.md")
    if not os.path.isfile(p249):
        return False
    txt = open(p249, "r", encoding="utf-8", errors="replace").read()
    return ("0x3F005615" in txt and "0x3F006000" in txt)


# ---------------------------------------------------------------------------
# F107 read-mutants (own set; each must make its predicate FAIL).
# ---------------------------------------------------------------------------

def expect_bites(cid, ctx, caps, pred, mut_ctx, mut_caps=None):
    got = silent(lambda: pred(mut_ctx, mut_caps if mut_caps is not None else caps))
    return record(cid, (got is False), "")


def run_mutants(ctx, caps):
    n = 0
    def bites(mid, pred, mctx, mcaps=None):
        nonlocal n
        n += 1
        return expect_bites(mid, ctx, caps, pred, mctx, mcaps)

    bites("M.1", V1d, ctx.clone_with({("upd", 0x400007EC): 0x0011D406}))
    bites("M.2", V1c, ctx.clone_with({("upd", 0x400007F0): 0x3F005000}))
    bites("M.3", V1d, ctx.clone_with({("upd", 0x400007CC): 0xE5832004}))
    # ADDRESS mutant: LDR pool-address (imm) — analyst set has none for this load.
    bites("M.4", V1c, ctx.clone_with({("upd", 0x400007C4): 0xE59F2024}))
    bites("M.5", V2b, ctx.clone_with({("app", 0x400010A4): 0xE3051415}))
    bites("M.6", V2d, ctx.clone_with({("app", 0x40001138): 0x3F006401}))
    # ADDRESS mutant: builder LDR pool-address.
    bites("M.7", V2d, ctx.clone_with({("app", 0x400010D8): 0xE59F3050}))
    bites("M.8", V2e, ctx.clone_with({("app", 0x40001124): 0xE5832FC4}))
    bites("M.9", V5, ctx.clone_with({("app", 0x400007C4): 0x00001700}))
    bites("M.10", V5, ctx.clone_with({("app", 0x4000090C): 0x00014E34}))
    bites("M.11", V7, ctx.clone_with({("upd", 0x400006F0): 0x20C5387D}))
    bites("M.12", V7, ctx.clone_with({("app", 0x40000F30): 0xE34F3000}))
    bites("M.13", V12, ctx.clone_with({("app", 0x4030CA3C): 0xB0003000}))
    bites("M.14", V6c, ctx.clone_with({("app", 0x4030CA3C): 0xC0002000}))
    bites("M.15", V11, ctx.clone_with({("upd", 0x400006C8): 0xE3800000}))
    bites("M.16", V11, ctx.clone_with({("upd", 0x400006D0): 0xE3A03003}))
    bites("M.17", V9, ctx.clone_with({("upd", 0x40001118): 0x100040B8}))
    # Capture mutants
    mc = dict(caps)
    l2m = dict(caps["l2"]); l2m[0x3F006000] = 0x00005415
    mc["l2"] = l2m
    bites("M.18", V3, ctx, mc)
    mr = dict(caps)
    r1m = dict(caps["round1"]); r1m[0x40E4EB40] = 0xEA00007F
    mr["round1"] = r1m
    bites("M.19", V4b, ctx, mr)
    ms = dict(caps)
    sm = dict(caps["svc"]); sm[0xB34] = 1
    ms["svc"] = sm
    bites("M.20", V4d, ctx, ms)
    ml = dict(caps)
    l1m = dict(caps["l1"]); l1m[0x0] = 0x0001D406
    ml["l1"] = l1m
    bites("M.21", V10, ctx, ml)
    ml2 = dict(caps)
    l1n = dict(caps["l1"]); l1n[0x400] = 0x0001D402
    ml2["l1"] = l1n
    bites("M.22", V10b, ctx, ml2)
    # High-census boundary mutant: repoint a real memory-op BASE to the high
    # window. The 0xB0002000 pool feeds actual STRB/LDRB sites; pointing it at
    # 0xFFFF0000 must make the high-window empty check fail (it must bite).
    bites("M.23", V6a, ctx.clone_with({("app", 0x4030CA3C): 0xFFFF0000}))
    return n


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main(argv):
    quiet = "--quiet" in argv
    # --- pinned inputs, fail closed -----------------------------------
    blobs = {}
    caps_txt = {}
    for key, (rel, size, sha) in PINNED.items():
        path = os.path.join(os.getcwd(), rel)
        if not os.path.isfile(path):
            gate("missing pinned input %s" % rel)
        data = open(path, "rb").read()
        if len(data) != size:
            gate("size mismatch %s: %d != %d" % (rel, len(data), size))
        if hashlib.sha256(data).hexdigest() != sha:
            gate("sha256 mismatch %s" % rel)
        if key in ("app", "upd"):
            blobs[key] = data
        else:
            caps_txt[key] = data
    ctx = Ctx(blobs)
    try:
        caps = {
            "round1": parse_hex_lines(caps_txt["round1"].decode("utf-8", "replace")),
            "cont": parse_colon_words(caps_txt["cont"].decode("utf-8", "replace")),
            "svc": parse_colon_words(caps_txt["svc"].decode("utf-8", "replace")),
            "l2": parse_hex_lines(caps_txt["l2tab"].decode("utf-8", "replace")),
            "strap": parse_src_blocks(caps_txt["strap"].decode("utf-8", "replace")),
            "l1": {int(k, 16): int(v) for k, v in json.loads(caps_txt["l1map"].decode("utf-8")).items()},
            "index": json.loads(caps_txt["index"].decode("utf-8")),
        }
    except Exception as exc:
        gate("capture parse failed: %r" % (exc,))
    if not quiet:
        print("T-320 independent validation of T-319")
        print("APP sha256 %s" % hashlib.sha256(blobs["app"]).hexdigest())
        print("UPD sha256 %s" % hashlib.sha256(blobs["upd"]).hexdigest())

    groups = [
        ("V1", V1), ("V1b", V1b), ("V1c", V1c), ("V1d", V1d),
        ("V2", V2), ("V2b", V2b), ("V2c", V2c), ("V2d", V2d), ("V2e", V2e),
        ("V3", V3), ("V4a", V4a), ("V4b", V4b), ("V4c", V4c), ("V4d", V4d), ("V4e", V4e),
        ("V5", V5), ("V5b", V5b),
        ("V6a", V6a), ("V6b", V6b), ("V6c", V6c), ("V6d", V6d), ("V6e", V6e), ("V6f", V6f),
        ("V7", V7), ("V7b", V7b),
        ("V8", V8), ("V8b", V8b), ("V8c", V8c),
        ("V9", V9), ("V9b", V9b), ("V9c", V9c),
        ("V10", V10), ("V10b", V10b),
        ("V11", V11), ("V12", V12), ("V13", V13), ("V14", V14),
    ]
    # Group preds into one record each (detail on failure only).
    for cid, fn in groups:
        try:
            ok = fn(ctx, caps)
        except Exception as exc:
            ok = False
            record(cid, False, "exc %r" % (exc,))
            continue
        record(cid, ok, "")
    if not quiet:
        print("main checks=%d" % len(RESULTS))
    run_mutants(ctx, caps)
    failed = [cid for cid, ok, _ in RESULTS if not ok]
    print("SUMMARY checks=%d failed=%d" % (len(RESULTS), len(failed)))
    if failed:
        print("FAILED: " + " ".join(failed))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
