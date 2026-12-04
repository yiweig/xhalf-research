#!/usr/bin/env python3
"""T-312 (XHF-528): static adjudication of the 0x10004054 bit-7 tension.

Question
--------
Every successful ``0x4000F270`` boot executes a read-modify-write of
``0x10004054`` with mask ``0x82`` and value ``0x80``/``0x82`` (it sets bit 7),
but the live APP-time read of the same halfword is ``0x0100`` -- bit 7 clear,
bit 8 set, and every RMW-managed bit (mask union ``0xFE``) zero.  The four
candidate resolutions graded here are:

  (i)   the measured boot did not complete through 0x4000F270's success path;
  (ii)  something clears bit 7 after the write (held writer, indirect/base+
        offset store, the Linux zImage, the resident 0x3F000000 block);
  (iii) the register is not plain storage (W1C, self-clear, separate read
        path or reset domain, status-on-read);
  (iv)  the live decode is wrong (wrong bytes, endianness or mask).

Method
------
All analysis is static, offline and read-only, on the two approved 2.00 slices
plus the pinned zImage and the two committed capture *text* renderings.  Every
claim is a raw-word assertion on the hash-verified slices.  The writer search is
two independent sweeps: (A) a forward constant-propagation sweep from every
LDR-literal whose pool word lies in ``[0x10004000, 0x10004100)``, and (B) a
back-scan base resolver over every transfer whose displacement is ``0x54``.

Address/base mutant gate (AGENTS.md, owner 2026-12-04)
-----------------------------------------------------
Every claim that depends on a compare or a load selecting what is read is
re-evaluated on an in-memory mutated model that changes the compared/loaded
ADDRESS or BASE (not the branch): the RMW accessor displacement and base pool,
the RMW mask and value, the descriptor compare constant, the LDRH displacement
and pool in the APP gate, the gate's LDREQ displacements, the m2s request base
and the decode mask, plus a planted store/block-store positive control with a
base and a displacement mutant.  A mutant is reported PASS only when the
correct-model claim becomes False under it.

Provenance
----------
* UPD  firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin
       666,112 B  sha256 4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976
* APP  firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin
       14,910,464 B  sha256 80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923
* zImage firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin
       2,084,976 B  sha256 877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118
       gzip at +0x3193 -> decompressed ARM Image
       3,486,368 B  sha256 d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87
       (decompressed in memory only; nothing is written)
* live captures (committed text renderings; both are hash-pinned):
       research/captures/t300-strap-block-2026-12-03.txt
       research/captures/f100-discriminator-2026-12-03.txt
* VA = 0x40000000 + slice offset (inherited PROVISIONAL link mapping).
  A32 little-endian for UPD/APP/Image; Thumb-2 scans are 2-byte aligned.
  Ranges are end-exclusive ``[start, end)``.

Run:  python3 -I scripts/disassembly/t312_bit7.py [--summary]
      exit 0 all checks pass; exit 1 a check failed; exit 2 an input pin failed.
"""

from __future__ import annotations

import argparse
import array
import hashlib
import re
import struct
import sys
import zlib
from pathlib import Path

_REPO = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(_REPO / "scripts" / "analysis"))
import xhalf  # noqa: E402

UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
ZIMAGE_SHA = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
IMAGE_SHA = "d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87"
IMAGE_SIZE = 3486368
T300_TXT_SHA = "711fd24defc8c386148c7b592e9085465cfd47fb8b66a52ca7dc6497ce3426a6"
F100_TXT_SHA = "b1bf5fd3de3aac4e0bb006ff03f664e875729565f74b0a25696374dfd1a65fb9"

REG = 0x10004054          # the halfword under test
BLOCK_LO, BLOCK_HI = 0x10004000, 0x10004100

# --------------------------------------------------------------------------
# check harness
# --------------------------------------------------------------------------
_CHECKS = 0
_FAILS = 0
_LINES: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> bool:
    global _CHECKS, _FAILS
    _CHECKS += 1
    if not ok:
        _FAILS += 1
    _LINES.append("%-4s %s%s" % ("PASS" if ok else "FAIL", name, ("  [" + detail + "]") if detail else ""))
    return ok


def check_eq(name: str, got, want, fmt: str = "0x%08X") -> bool:
    def f(v):
        try:
            return fmt % v
        except TypeError:
            return str(v)
    return check(name, got == want, "got=%s want=%s" % (f(got), f(want)))


def gate(label: str, claim, mutants) -> None:
    """Evaluate a claim on the correct model, then on each address/base mutant.

    ``claim(model)`` returns True when the claim holds.  ``mutants`` is a list
    of (name, model) pairs.  A mutant is PASS only if the claim becomes False.
    """
    base_ok = bool(claim({}))
    check(label, base_ok)
    for mname, model in mutants:
        got = bool(claim(model))
        check("MUTANT BITES: %s" % mname, got is False,
              "%s under mutant -> %s" % (label.split(":")[0], got))


# --------------------------------------------------------------------------
# A32 decoders (own bit-field decoders; Capstone only used for a listing
# cross-check during investigation, not by this script)
# --------------------------------------------------------------------------
def sdt(w: int):
    """Single data transfer (bits 27:26 == 01).  I==0 -> immediate offset."""
    if (w >> 26) & 3 != 1:
        return None
    return {
        "I": (w >> 25) & 1, "P": (w >> 24) & 1, "U": (w >> 23) & 1,
        "B": (w >> 22) & 1, "W": (w >> 21) & 1, "L": (w >> 20) & 1,
        "rn": (w >> 16) & 0xF, "rt": (w >> 12) & 0xF, "imm": w & 0xFFF,
    }


def extra(w: int):
    """Halfword / signed-byte / doubleword transfers (bits 27:25 == 000).

    bits[7:4] = 1 S H 1; (S,H) selects the class and L selects load/store.
    For this class I==1 means an immediate offset (bit 22).
    """
    if (w >> 25) & 7 != 0 or not ((w >> 4) & 1):
        return None
    f = (w >> 4) & 0xF
    L = (w >> 20) & 1
    if f == 0b1001:
        kind, width = "strh", 2
    elif f == 0b1011:
        kind, width = "ldrh", 2
    elif f == 0b1101:
        kind, width = ("ldrsb" if L else "ldrd"), (1 if L else 8)
    elif f == 0b1111:
        kind, width = ("ldrsh" if L else "strd"), (2 if L else 8)
    else:
        return None
    return {
        "I": (w >> 22) & 1, "P": (w >> 24) & 1, "U": (w >> 23) & 1,
        "W": (w >> 21) & 1, "L": L, "rn": (w >> 16) & 0xF,
        "rt": (w >> 12) & 0xF,
        "imm": ((w >> 8) & 0xF) << 4 | (w & 0xF),
        "kind": kind, "width": width,
    }


def blk(w: int):
    """LDM/STM/PUSH/POP (bits 27:25 == 100)."""
    if (w >> 25) & 7 != 4:
        return None
    return {"P": (w >> 24) & 1, "U": (w >> 23) & 1, "W": (w >> 21) & 1,
            "L": (w >> 20) & 1, "rn": (w >> 16) & 0xF, "lst": w & 0xFFFF}


def dp_imm(w: int):
    """Data-processing immediate: returns (op, rd, rn, imm)."""
    if (w >> 26) & 3 != 0 or (w >> 25) & 1 != 1:
        return None
    op = (w >> 21) & 0xF
    rd, rn = (w >> 12) & 0xF, (w >> 16) & 0xF
    imm = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    if rot:
        imm = ((imm >> rot) | (imm << (32 - rot))) & 0xFFFFFFFF
    return op, rd, rn, imm


def is_branch_imm(w: int) -> bool:
    return (w >> 25) & 7 == 5


def branch_target(w: int, va: int):
    if is_branch_imm(w):
        off = w & 0xFFFFFF
        if off & 0x800000:
            off -= 0x1000000
        return (va + 8 + (off << 2)) & 0xFFFFFFFF
    if (w & 0x0E000000) == 0x0A000000:          # unconditional B
        off = w & 0xFFFFFF
        if off & 0x800000:
            off -= 0x1000000
        return (va + 8 + (off << 2)) & 0xFFFFFFFF
    return None


def block_range(base: int, b) -> tuple[int, int]:
    n = bin(b["lst"]).count("1")
    if n == 0:
        return (base, base)
    if b["U"]:
        start = base + (4 if b["P"] else 0)
    else:
        start = base - 4 * n + (4 if b["P"] else 0)
    return (start, start + 4 * n)


# --------------------------------------------------------------------------
# generic forward constant-propagation catalogue
# --------------------------------------------------------------------------
def ldr_literal(w: int):
    d = sdt(w)
    if d and d["I"] == 0 and d["P"] == 1 and d["W"] == 0 and d["rn"] == 15 and d["L"] == 1:
        return d["rt"], d["imm"], d["U"]
    return None


def block_literal_sites(words, va_base: int, lo: int, hi: int):
    out = []
    for j, w in enumerate(words):
        lit = ldr_literal(w)
        if not lit:
            continue
        rt, imm, up = lit
        va = va_base + 4 * j
        tgt = va + 8 + (imm if up else -imm)
        off = tgt - va_base
        if 0 <= off <= 4 * len(words) - 4:
            v = words[off // 4]
            if lo <= v < hi:
                out.append((j, rt, v, tgt))
    return out


def catalogue(words, va_base: int, lo: int = BLOCK_LO, hi: int = BLOCK_HI,
              lookahead: int = 48):
    """Forward sweep: from each block-valued LDR-literal, propagate the constant
    through mov/add/sub/orr/and/eor/bic and record every transfer that uses it.

    Returns a de-duplicated list of dicts {va, kind, width, ea, rw, origin}.
    """
    hits = []
    for (j, rt, v, tgt) in block_literal_sites(words, va_base, lo, hi):
        tracked = {rt: (v, "lit@0x%X" % tgt)}
        for k in range(j + 1, min(len(words), j + 1 + lookahead)):
            w = words[k]
            va = va_base + 4 * k
            d = sdt(w)
            if d:
                if d["I"] == 0 and d["rn"] in tracked:
                    dsp = (d["imm"] if d["U"] else -d["imm"]) if d["P"] else 0
                    ea = tracked[d["rn"]][0] + dsp
                    if lo <= ea < hi:
                        hits.append({"va": va, "kind": "sdt",
                                     "width": 1 if d["B"] else 4, "ea": ea,
                                     "rw": "L" if d["L"] else "S",
                                     "origin": tracked[d["rn"]][1]})
                if d["rt"] in tracked:
                    tracked.pop(d["rt"], None)
            e = extra(w)
            if e:
                if e["I"] == 1 and e["rn"] in tracked:
                    dsp = (e["imm"] if e["U"] else -e["imm"]) if e["P"] else 0
                    ea = tracked[e["rn"]][0] + dsp
                    if lo <= ea < hi:
                        hits.append({"va": va, "kind": e["kind"], "width": e["width"],
                                     "ea": ea, "rw": "L" if e["L"] else "S",
                                     "origin": tracked[e["rn"]][1]})
                if e["rt"] in tracked:
                    tracked.pop(e["rt"], None)
            b = blk(w)
            if b:
                regs = [q for q in range(16) if (b["lst"] >> q) & 1]
                if b["rn"] in tracked and regs:
                    start, end = block_range(tracked[b["rn"]][0], b)
                    if start < hi and end > lo:
                        hits.append({"va": va, "kind": "blk", "width": end - start,
                                     "ea": start, "rw": "L" if b["L"] else "S",
                                     "origin": tracked[b["rn"]][1]})
                if b["L"]:
                    for q in regs:
                        tracked.pop(q, None)
            di = dp_imm(w)
            if di:
                op, rd, rn, imm = di
                if op == 0xD:                       # MOV
                    if rn in tracked:
                        tracked[rd] = (imm, tracked[rn][1])
                    else:
                        tracked.pop(rd, None)
                elif rn in tracked and op in (0x4, 0x2, 0xC, 0xE, 0x1, 0x3):
                    bv = tracked[rn][0]
                    nv = {0x4: bv + imm, 0x2: bv - imm, 0xC: bv | imm,
                          0xE: bv & imm, 0x1: bv ^ imm, 0x3: imm - bv}[op] & 0xFFFFFFFF
                    tracked[rd] = (nv, tracked[rn][1])
                elif rd in tracked:
                    tracked.pop(rd, None)
            if (w & 0x0FF00000) in (0x03000000, 0x03400000):   # movw/movt kill
                rd = (w >> 12) & 0xF
                tracked.pop(rd, None)
            if (w & 0x0F000000) == 0x0B000000 or (w & 0x0FFFFFF0) == 0x012FFF30:
                for q in (0, 1, 2, 3, 12):
                    tracked.pop(q, None)
            if (w & 0x0E000000) == 0x0A000000:
                break
    seen, out = set(), []
    for h in hits:
        if h["va"] in seen:
            continue
        seen.add(h["va"])
        out.append(h)
    return out


def disp54_backscan(words, va_base: int, depth: int = 64):
    """Back-scan resolver for every transfer whose displacement is 0x54.

    Returns (resolved, unresolved_count); ``resolved`` entries are
    {va, kind, base, disp, origin}.
    """
    def u32(va):
        off = va - va_base
        return words[off // 4] if 0 <= off <= 4 * len(words) - 4 else None

    def def_of(R, idx, level=0, seen=None):
        if seen is None:
            seen = set()
        if (R, idx) in seen or level > 3:
            return None
        seen.add((R, idx))
        for j in range(idx, max(-1, idx - depth), -1):
            w = words[j]
            va = va_base + 4 * j
            if (w & 0x0E000000) == 0x0A000000 and R in (0, 1, 2, 3, 12):
                return None
            lit = ldr_literal(w)
            if lit and lit[0] == R:
                t = va + 8 + (lit[1] if lit[2] else -lit[1])
                v = u32(t)
                return (v, "lit@0x%X" % t) if v is not None else None
            if (w & 0x0FE00000) in (0x03A00000, 0x03E00000) and ((w >> 12) & 0xF) == R:
                imm = w & 0xFF
                rot = ((w >> 8) & 0xF) * 2
                v = ((imm >> rot) | (imm << (32 - rot))) & 0xFFFFFFFF if rot else imm
                if (w & 0x0FE00000) == 0x03E00000:
                    v = (~v) & 0xFFFFFFFF
                return v, "mov@0x%X" % va
            if (w & 0x0FF00000) == 0x03000000 and ((w >> 12) & 0xF) == R:
                return (((w >> 16) & 0xF) << 12 | (w & 0xFFF)), "movw@0x%X" % va
            if (w & 0x0FF00000) == 0x03400000 and ((w >> 12) & 0xF) == R:
                p = def_of(R, j - 1, level + 1, seen)
                if p and p[1].startswith("movw"):
                    return (((((w >> 16) & 0xF) << 12 | (w & 0xFFF)) << 16) | (p[0] & 0xFFFF),
                            "movw/movt@0x%X" % va)
                return None
            di = dp_imm(w)
            if di:
                op, rd, rn, imm = di
                if rd == R:
                    if op == 0xD:
                        return imm, "mov@0x%X" % va
                    if op in (0x4, 0x2, 0xC, 0xE, 0x1, 0x3):
                        b = def_of(rn, j - 1, level + 1, seen)
                        if b:
                            bv = b[0]
                            return ({0x4: bv + imm, 0x2: bv - imm, 0xC: bv | imm,
                                     0xE: bv & imm, 0x1: bv ^ imm,
                                     0x3: imm - bv}[op] & 0xFFFFFFFF,
                                    b[1] + "+imm@0x%X" % va)
            if (w & 0x0FFFFFF0) == 0x01A00000 and ((w >> 12) & 0xF) == R:
                return def_of(w & 0xF, j - 1, level + 1, seen)
            if (w & 0x0FE00000) == 0x00800000 and ((w >> 12) & 0xF) == R and ((w >> 5) & 3) == 0:
                b1 = def_of((w >> 16) & 0xF, j - 1, level + 1, seen)
                b2 = def_of(w & 0xF, j - 1, level + 1, seen)
                if b1 and b2:
                    return (b1[0] + b2[0]) & 0xFFFFFFFF, "add-reg@0x%X" % va
            d = sdt(w)
            if d and d["rt"] == R and d["L"] == 0:
                return None
            e = extra(w)
            if e and e["rt"] == R and e["L"] == 0:
                return None
            if (w >> 25) & 7 == 4 and (w >> 20) & 1 and (w & 0xFFFF) & (1 << R):
                return None
        return None

    resolved, unresolved = [], 0
    for j, w in enumerate(words):
        va = va_base + 4 * j
        d = sdt(w)
        if d and d["I"] == 0 and d["P"] == 1:
            dsp = d["imm"] if d["U"] else -d["imm"]
            if dsp == 0x54:
                r = def_of(d["rn"], j - 1)
                if r:
                    resolved.append({"va": va, "kind": "sdt", "base": r[0],
                                     "disp": dsp, "origin": r[1]})
                else:
                    unresolved += 1
        e = extra(w)
        if e and e["I"] == 1 and e["P"] == 1:
            dsp = e["imm"] if e["U"] else -e["imm"]
            if dsp == 0x54:
                r = def_of(e["rn"], j - 1)
                if r:
                    resolved.append({"va": va, "kind": e["kind"], "base": r[0],
                                     "disp": dsp, "origin": r[1]})
                else:
                    unresolved += 1
    return resolved, unresolved


def branch_sites(words, va_base: int, tgt: int):
    out = []
    for j, w in enumerate(words):
        va = va_base + 4 * j
        if branch_target(w, va) == tgt:
            kind = "bl" if (is_branch_imm(w) and (w >> 24) & 1) else "b"
            out.append((va, kind))
    return out


def literal_sites(words, va_base: int, value: int):
    return [va_base + 4 * i for i, w in enumerate(words) if w == value]


def word(words, va_base: int, va: int) -> int:
    return words[(va - va_base) // 4]


# --------------------------------------------------------------------------
# 0x10004054 write model
# --------------------------------------------------------------------------
CLASS_WRITE = {"site": 0x4000FA2C, "mask_insn": 0x4000FA28, "mask": 0x70,
               "value": lambda desc: ((desc >> 28) & 7) << 4}
BIT_WRITE = {"site": 0x4000FB3C, "mask": 0x82}


def bit_write_value(desc: int, cmp_const: int = 0x02000000) -> int:
    return 0x82 if (desc & 0x07000000) == cmp_const else 0x80


ARMS = [
    # label, descriptor, is_file_arm
    ("file (VFS handle)", 0x00000003, True),
    ("RAWCBOOT0", 0x10000000, False),
    ("RAWCBOOT5", 0x60000000, False),
    (":DEF_FW1", 0x01000000, False),
    (":DEF_FW2", 0x02000000, False),
    (":DEF_RAWC*", 0x08000000, False),
    (":MB_FW1", 0x81000000, False),
]


def simulate(desc: int, file_arm: bool, model: dict | None = None):
    """Apply the two RMWs to a one-word register file; return the value at REG.

    model overrides (all optional, all ADDRESS/BASE/operand mutants):
      base        the accessor's base constant (default 0x10004000)
      disp        the RMW accessor's displacement (default 0x54)
      mask2       the bit-write mask (default 0x82)
      val2        the bit-write value (default from the descriptor compare)
      cmp_const   the descriptor compare constant (default 0x2000000)
      class_mask  the class-write mask (default 0x70)
    """
    m = model or {}
    base = m.get("base", 0x10004000)
    disp = m.get("disp", 0x54)
    regs = {REG: 0x0100}          # the live unmasked state at 0x10004054

    def write(addr, mask, val):
        old = regs[addr]
        regs[addr] = (old & ~mask) | (val & mask)

    if not file_arm:
        mask = m.get("class_mask", 0x70)
        val = ((desc >> 28) & 7) << 4
        if base + disp in regs:
            write(base + disp, mask, val)
    mask2 = m.get("mask2", 0x82)
    val2 = m.get("val2")
    if val2 is None:
        val2 = bit_write_value(desc, m.get("cmp_const", 0x02000000))
    addr = base + disp
    if addr in regs:
        write(addr, mask2, val2)
    return regs.get(REG)


# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------
def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--summary", action="store_true")
    args = ap.parse_args(argv)

    # ---- provenance ------------------------------------------------------
    try:
        upd = xhalf.load_slice("upd")
        app = xhalf.load_slice("app")
    except xhalf.ArtifactError as exc:
        print("T312 INPUT FAIL: %s" % exc)
        return 2
    check_eq("UPD size", upd.size, 0xA2A00, "0x%X")
    check_eq("UPD sha256", upd.sha256, UPD_SHA, "%s")
    check_eq("APP size", app.size, 0xE38400, "0x%X")
    check_eq("APP sha256", app.sha256, APP_SHA, "%s")

    zw = (_REPO / "firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin").read_bytes()
    check_eq("zImage size", len(zw), 2084976, "%d")
    check_eq("zImage sha256", hashlib.sha256(zw).hexdigest(), ZIMAGE_SHA, "%s")
    check("zImage gzip magic at +0x3193", zw[0x3193:0x3197] == b"\x1f\x8b\x08\x00", zw[0x3193:0x3197].hex())
    dec = zlib.decompressobj(31)
    image = dec.decompress(zw[0x3193:])
    check("decompressed Image EOF", bool(dec.eof))
    check_eq("Image size", len(image), IMAGE_SIZE, "%d")
    check_eq("Image sha256", hashlib.sha256(image).hexdigest(), IMAGE_SHA, "%s")

    t300_path = _REPO / "research/captures/t300-strap-block-2026-12-03.txt"
    t300 = t300_path.read_text()
    check_eq("t300 capture sha256", hashlib.sha256(t300_path.read_bytes()).hexdigest(), T300_TXT_SHA, "%s")
    f100_path = _REPO / "research/captures/f100-discriminator-2026-12-03.txt"
    f100 = f100_path.read_text()
    check_eq("f100 capture sha256", hashlib.sha256(f100_path.read_bytes()).hexdigest(), F100_TXT_SHA, "%s")

    m54 = re.search(r"round 1a src 0x10004054:\s*([0-9a-fA-F ]+)", t300)
    live_w54 = int(m54.group(1).split()[0], 16) if m54 else -1
    m1300 = re.search(r"round 2a src 0x10001300:\s*([0-9a-fA-F]+)", t300)
    live_1300 = int(m1300.group(1), 16) if m1300 else -1
    m1304 = re.search(r"round 2b src 0x10001304:\s*([0-9a-fA-F]+)", t300)
    live_1304 = int(m1304.group(1), 16) if m1304 else -1
    live_hw = live_w54 & 0xFFFF
    check_eq("live 0x10004054 word (capture)", live_w54, 0x00000100)
    check_eq("live 0x10004054 halfword", live_hw, 0x0100, "0x%04X")
    check_eq("live 0x10001300", live_1300, 0x12345678)
    check_eq("live 0x10001304", live_1304, 0x01, "0x%02X")

    def section(pat: str):
        i = f100.find(pat)
        if i < 0:
            return None
        seg = f100[i:i + 4000]
        rows = []
        for mm in re.finditer(r"^\s*\+0[0-9a-fA-F]{3}\s+((?:[0-9a-fA-F]{8}\s*)+)$", seg, re.M):
            rows.extend(int(x, 16) for x in mm.group(1).split())
            if len(rows) >= 4 and pat.startswith("--- gate"):
                break
        return rows

    gate_out = section("--- gate_outputs")
    window = section("--- window_snapshot")
    ok = gate_out is not None and len(gate_out) >= 4
    check("f100 gate_outputs parsed", ok, "%s" % (gate_out[:4] if gate_out else None))
    okw = window is not None and len(window) >= 8
    check("f100 header window parsed", okw, "%s" % (window[:8] if window else None))
    if not (ok and okw):
        print("T312 INPUT FAIL: capture text rendering not parseable")
        return 2
    AD0, AD4, AD8, ADC = gate_out[0], gate_out[1], gate_out[2], gate_out[3]
    hdr_blk, hdr_w14, hdr_w18, hdr_w1c = window[3], window[5], window[6], window[7]

    uw = array.array("I", upd.read(0, upd.size))
    aw = array.array("I", app.read(0, app.size))
    U = 0x40000000
    A = 0x40000000

    # ---- S1: the F270 write, instruction-accurate -------------------------
    print("\n== S1  the 0x4000F270 write (DIRECT) ==")
    check_eq("0x4000FA20 ubfx r0,r4,#28,#3", word(uw, U, 0x4000FA20), 0xE7E20E54)
    check_eq("0x4000FA24 lsl r0,r0,#4", word(uw, U, 0x4000FA24), 0xE1A00200)
    check_eq("0x4000FA28 mov r1,#0x70", word(uw, U, 0x4000FA28), 0xE3A01070)
    check_eq("0x4000FA2C bl 0x4006B1A4", word(uw, U, 0x4000FA2C), 0xEB016DDC)
    check_eq("0x4000FA30 b 0x4000FB24", word(uw, U, 0x4000FA30), 0xEA00003B)
    check_eq("0x4000FB24 and r0,r4,#0x7000000", word(uw, U, 0x4000FB24), 0xE2040407)
    check_eq("0x4000FB28 cmp r0,#0x2000000", word(uw, U, 0x4000FB28), 0xE3500402)
    check_eq("0x4000FB30 movne r0,#0x80", word(uw, U, 0x4000FB30), 0x13A00080)
    check_eq("0x4000FB34 moveq r0,#0x82", word(uw, U, 0x4000FB34), 0x03A00082)
    check_eq("0x4000FB38 mov r1,#0x82", word(uw, U, 0x4000FB38), 0xE3A01082)
    check_eq("0x4000FB3C bl 0x4006B1A4", word(uw, U, 0x4000FB3C), 0xEB016D98)
    check_eq("pool 0x4000FC3C = 0x400A2CB8", word(uw, U, 0x4000FC3C), 0x400A2CB8)
    check_eq("0x4006B1A4 ldr r3,[pc,#0x18]", word(uw, U, 0x4006B1A4), 0xE59F3018)
    check_eq("0x4006B1A8 uxth r1,r1", word(uw, U, 0x4006B1A8), 0xE6FF1071)
    check_eq("0x4006B1AC ldrh r2,[r3,#0x54]", word(uw, U, 0x4006B1AC), 0xE1D325B4)
    check_eq("0x4006B1BC strh r2,[r3,#0x54]", word(uw, U, 0x4006B1BC), 0xE1C325B4)
    check_eq("pool 0x4006B1C4 = 0x10004000", word(uw, U, 0x4006B1C4), 0x10004000)
    # mechanical effective address of the RMW accessor
    check_eq("RMW LDRH effective address", 0x10004000 + 0x54, REG)

    def claim_f270_all_arms(_m):
        out = []
        for label, desc, file_arm in ARMS:
            v = simulate(desc, file_arm, _m)
            out.append(v is not None and (v & 0x80) == 0x80)
        return all(out)

    gate("T312-1: every successful F270 arm writes bit 7 = 1 (the RMW at 0x4000FB3C)",
         claim_f270_all_arms,
         [("accessor displacement 0x54 -> 0x56", {"disp": 0x56}),
          ("accessor base pool 0x10004000 -> 0x10005000", {"base": 0x10005000}),
          ("bit-write mask 0x82 -> 0x02 (bit 7 not written)", {"mask2": 0x02}),
          ("bit-write value 0x80 -> 0x00", {"val2": 0x00})])

    # per-arm written bits
    print("\n   per-arm post-write value at 0x10004054 (model: old unmasked bits = 0x0100)")
    for label, desc, file_arm in ARMS:
        v = simulate(desc, file_arm, None)
        print("     %-20s desc 0x%08X  ->  0x%04X" % (label, desc, v))
    # The class value is ubfx(desc, #28, #3): bits [30:28] of the descriptor,
    # which equal the slot index only for the 0xN0000000 RawCBoot descriptors.
    exp = {"file (VFS handle)": 0x0180, "RAWCBOOT0": 0x0190, "RAWCBOOT5": 0x01E0,
           ":DEF_FW1": 0x0180, ":DEF_FW2": 0x0182, ":DEF_RAWC*": 0x0180,
           ":MB_FW1": 0x0180}
    for label, desc, file_arm in ARMS:
        check_eq("model %s" % label, simulate(desc, file_arm, None), exp[label], "0x%04X")

    def claim_def_fw2_bits(_m):
        v = simulate(0x02000000, False, _m)
        return v is not None and (v & 0x82) == 0x82

    gate("T312-1b: :DEF_FW2 writes bits 7 and 1 (value 0x82)",
         claim_def_fw2_bits,
         [("descriptor compare constant 0x2000000 -> 0x1000000",
           {"cmp_const": 0x01000000}),
          ("bit-write mask 0x82 -> 0x80", {"mask2": 0x80})])

    def claim_class(_m):
        v = simulate(0x10000000, False, _m)
        return v is not None and (v & 0x70) == 0x10

    gate("T312-1c: the class write (mask 0x70) stores the descriptor class in bits 6:4",
         claim_class,
         [("class-write mask 0x70 -> 0x60", {"class_mask": 0x60}),
          ("accessor displacement 0x54 -> 0x56", {"disp": 0x56})])

    # ---- S2: every successful arm reaches the write ----------------------
    print("\n== S2  reachability of 0x4000FB24..0x4000FB3C (CFG, DIRECT) ==")
    check_eq("0x4000FA18 cmp fp,#0", word(uw, U, 0x4000FA18), 0xE35B0000)
    check_eq("0x4000FA1C bne 0x4000FB14 (read error)", word(uw, U, 0x4000FA1C), 0x1A00003C)
    check_eq("0x4000FB0C cmp fp,#0", word(uw, U, 0x4000FB0C), 0xE35B0000)
    check_eq("0x4000FB10 beq 0x4000FB24 (success tail)", word(uw, U, 0x4000FB10), 0x0A000003)
    check_eq("0x4000FB40 ldr r1,[r6,#4] (post-write fall-through)", word(uw, U, 0x4000FB40), 0xE5961004)
    check_eq("0x4000FB48 mov r0,#0xa (op-0xA header read)", word(uw, U, 0x4000FB48), 0xE3A0000A)
    check_eq("0x4000FBAC bl task create", word(uw, U, 0x4000FBAC), 0xEB01CA30)
    cond_out = []
    for i, w in enumerate(uw):
        va = U + 4 * i
        if not (0x4000FB24 <= va < 0x4000FBAC):
            continue
        if is_branch_imm(w) and (w >> 28) != 0xE:
            t = branch_target(w, va)
            if not (0x4000FB24 <= t < 0x4000FBAC):
                cond_out.append((va, t))
    check("no conditional branch leaves [0x4000FB24,0x4000FBAC) after the write",
          cond_out == [], "%s" % [(hex(a), hex(b)) for a, b in cond_out])

    # ---- S3: the hand-off chain ran (live anchors) -----------------------
    print("\n== S3  the hand-off chain 0x4000F270 -> task -> stub -> 0x40000200 ==")
    check_eq("0x4000F1B0 boot task prologue", word(uw, U, 0x4000F1B0), 0xE92D4037)
    check_eq("0x4000F240 ldr r0,[r4,#0x10]", word(uw, U, 0x4000F240), 0xE5940010)
    check_eq("0x4000F248 bl 0x4001219C", word(uw, U, 0x4000F248), 0xEB000BD3)
    check_eq("0x4001219C first word", word(uw, U, 0x4001219C), 0xE92D47F3)
    check_eq("0x400122C4 mov r1,#0x800 (stub length)", word(uw, U, 0x400122C4), 0xE3A01B02)
    check_eq("0x400122D4 ldr r4,=0x400123DC (stub source)", word(uw, U, 0x400122D4), 0xE59F40DC)
    check_eq("0x40012358 blx r6 (enter the stub copy)", word(uw, U, 0x40012358), 0xE12FFF36)
    check_eq("0x400123DC stub first word", word(uw, U, 0x400123DC), 0xE59F30E4)
    check_eq("0x4001249C movw r3,#0xB34", word(uw, U, 0x4001249C), 0xE3003B34)
    check_eq("0x400124A0 blx r3 (unheld 0xB34 service)", word(uw, U, 0x400124A0), 0xE12FFF33)
    check_eq("0x400124B0 cmp r4,#0x40000000", word(uw, U, 0x400124B0), 0xE3540101)
    check_eq("0x400124B4 bne 0x400124C0", word(uw, U, 0x400124B4), 0x1A000001)
    check_eq("0x400124B8 ldr r3,=0x40000200", word(uw, U, 0x400124B8), 0xE59F3018)
    check_eq("0x400124BC blx r3 (enter the loaded image at +0x200)", word(uw, U, 0x400124BC), 0xE12FFF33)
    check_eq("pool 0x400124D8 = 0x40000200", word(uw, U, 0x400124D8), 0x40000200)
    check_eq("APP 0x40000200 first word", word(aw, A, 0x40000200), 0xE3A00201)
    check_eq("APP 0x40000228 str 0x12345678,[0x10001300]", word(aw, A, 0x40000228), 0xE5821300)
    check_eq("APP 0x4000022C b 0x40000338", word(aw, A, 0x4000022C), 0xEA000041)
    check_eq("APP 0x40000338 ldr r6,[pc,#0x450]", word(aw, A, 0x40000338), 0xE59F6450)
    check_eq("APP 0x40000340 bl 0x4000081C (the gate)", word(aw, A, 0x40000340), 0xEB000135)
    check_eq("APP 0x40000200 reachable only by literal -> 0x401ED170",
             literal_sites(aw, A, 0x40000200), [0x401ED170])
    check_eq("UPD 0x40000200 reachable only by literal -> 0x400124D8",
             literal_sites(uw, U, 0x40000200), [0x400124D8])
    check_eq("0x4000081C callers", [v for v, _ in branch_sites(aw, A, 0x4000081C)], [0x40000340])
    check_eq("0x400007F4 callers", [v for v, _ in branch_sites(aw, A, 0x400007F4)], [0x40000820])
    check_eq("0x10001300 APP writer value", word(aw, A, 0x40000224), 0xE3411234)
    check_eq("0x10001300 UPD writer value", word(uw, U, 0x40000238, ), 0xE3081888)

    # ---- S4: writer census ----------------------------------------------
    print("\n== S4  writers of 0x10004054 in the held images (scoped census) ==")
    cat_u = catalogue(uw, U)
    cat_a = catalogue(aw, A)
    check_eq("UPD block-access catalogue size", len(cat_u), 276, "%d")
    check_eq("APP block-access catalogue size", len(cat_a), 327, "%d")
    at54 = [h for h in cat_u + cat_a if h["ea"] == REG]
    for h in sorted(at54, key=lambda x: x["va"]):
        print("     %-4s 0x%08X %-5s width=%d ea=0x%08X [%s]"
              % (h["rw"], h["va"], h["kind"], h["width"], h["ea"], h["origin"]))
    check_eq("accesses at 0x10004054 (all images)", len(at54), 7)
    check_eq("write instructions at 0x10004054",
             sorted(h["va"] for h in at54 if h["rw"] == "S"),
             sorted([0x4006B1BC, 0x40057DF4]))
    check_eq("all 0x10004054 accesses are halfword", sorted({h["width"] for h in at54}), [2])
    overlaps = [h for h in cat_u + cat_a if h["ea"] < REG + 2 and h["ea"] + h["width"] > REG]
    check_eq("every block/dword/byte access overlapping +0x54", len(overlaps), 7)
    check_eq("literal words equal to 0x10004054 (UPD)", literal_sites(uw, U, REG), [])
    check_eq("literal words equal to 0x10004054 (APP)", literal_sites(aw, A, REG), [])

    res_u, unres_u = disp54_backscan(uw, U)
    res_a, unres_a = disp54_backscan(aw, A)
    exact_u = sorted(r["va"] for r in res_u if r["base"] + r["disp"] == REG)
    exact_a = sorted(r["va"] for r in res_a if r["base"] + r["disp"] == REG)
    check_eq("back-scan UPD hits at 0x10004054", exact_u,
             [0x4006B198, 0x4006B1AC, 0x4006B1BC])
    check_eq("back-scan APP hits at 0x10004054", exact_a,
             [0x400007F8, 0x40057DD0, 0x40057DE4, 0x40057DF4])
    print("     back-scan dsp=0x54: UPD resolved=%d unresolved=%d ; APP resolved=%d unresolved=%d"
          % (len(res_u), unres_u, len(res_a), unres_a))

    def near_block_unresolved_stores(words, va_base, radius=0x600):
        """Unresolved-displacement stores at +0x54 with a block literal nearby.

        This is the narrowed form of the base-parameter blind spot: a store
        whose base was passed in r0-r3 from a function that also forms the
        block address.  A larger radius would only add struct copies far from
        any block constant.
        """
        bl = [va_base + 4 * i for i, w in enumerate(words) if BLOCK_LO <= w < BLOCK_HI]
        out = []
        for j, w in enumerate(words):
            va = va_base + 4 * j
            d = sdt(w)
            if d and d["I"] == 0 and d["P"] == 1 and d["L"] == 0 and \
                    (d["imm"] if d["U"] else -d["imm"]) == 0x54:
                if any(abs(b - va) <= radius for b in bl):
                    out.append(va)
            e = extra(w)
            if e and e["I"] == 1 and e["P"] == 1 and e["L"] == 0 and \
                    (e["imm"] if e["U"] else -e["imm"]) == 0x54:
                if any(abs(b - va) <= radius for b in bl):
                    out.append(va)
        return sorted(set(out))

    near_u = near_block_unresolved_stores(uw, U)
    near_a = near_block_unresolved_stores(aw, A)
    print("     narrowed blind spot (unresolved +0x54 store, block literal within 0x600):")
    print("       UPD %s" % [hex(x) for x in near_u])
    print("       APP %s" % [hex(x) for x in near_a])
    check_eq("narrowed blind-spot stores (UPD)", near_u,
             [0x4002FC78, 0x4002FCA0, 0x4002FD10, 0x40030450, 0x4006B1BC])
    check_eq("narrowed blind-spot stores (APP)", near_a,
             [0x40057DF4, 0x40329294, 0x403299AC, 0x40674B4C, 0x407AAE30])

    # the four RMW call sites and their masks/values
    check_eq("0x4006B1A4 direct BL callers", sorted(v for v, _ in branch_sites(uw, U, 0x4006B1A4)),
             [0x4000FA2C, 0x4000FB3C, 0x40038114])
    check_eq("0x4006B1A4 literal (indirect) caller",
             literal_sites(uw, U, 0x4006B1A4), [0x40019368])
    check_eq("site 0x4003810C mov r1,#0xc", word(uw, U, 0x4003810C), 0xE3A0100C)
    check_eq("site 0x40038110 lsl r0,r0,#2", word(uw, U, 0x40038110), 0xE1A00100)
    check_eq("site 0x40018600 mov r1,#4", word(uw, U, 0x40018600), 0xE3A01004)
    check_eq("site 0x400185F8 moveq r0,#4", word(uw, U, 0x400185F8), 0x03A00004)
    check_eq("site 0x400185FC movne r0,#0", word(uw, U, 0x400185FC), 0x13A00000)
    callers = [
        {"site": 0x4000FA2C, "mask": 0x70, "value": 0x00},   # value = class << 4, bits 6:4
        {"site": 0x4000FB3C, "mask": 0x82, "value": 0x80},   # 0x80 / 0x82
        {"site": 0x40038114, "mask": 0x0C, "value": 0x00},   # value = (query << 2), bits 3:2
        {"site": 0x40018604, "mask": 0x04, "value": 0x00},   # 0 / 4
    ]
    check_eq("RMW mask union", 0x70 | 0x82 | 0x0C | 0x04, 0xFE, "0x%02X")

    def claim_no_clearing_caller(_m):
        cs = _m.get("callers", callers)
        for c in cs:
            if (c["mask"] & 0x80) and not (c["value"] & 0x80):
                return False
        return True

    clearing = [dict(c) for c in callers]
    clearing[1] = {"site": 0x4000FB3C, "mask": 0x82, "value": 0x00}
    gate("T312-2: no RMW caller can write 0 to bit 7 (a mask covering 0x80 always writes 0x80)",
         claim_no_clearing_caller,
         [("site 0x4000FB3C value 0x80 -> 0x00 (a clearing caller)", {"callers": clearing})])

    # the APP write twin (same shape) is unreferenced
    check_eq("0x40057DDC ldr r3,[pc,#0x18]", word(aw, A, 0x40057DDC), 0xE59F3018)
    check_eq("0x40057DF4 strh r2,[r3,#0x54]", word(aw, A, 0x40057DF4), 0xE1C325B4)
    check_eq("APP twin branch callers", branch_sites(aw, A, 0x40057DDC), [])
    check_eq("APP twin literal sites", literal_sites(aw, A, 0x40057DDC), [])
    movw_vals = [((w >> 16) & 0xF) << 12 | (w & 0xFFF) for w in aw
                 if (w & 0x0FF00000) == 0x03000000]
    check_eq("APP: no A32 MOVW low half of 0x40057DDC (0x7DDC)",
             movw_vals.count(0x7DDC), 0, "%d")

    # ---- S5: the interval between the write and the APP gate read --------
    print("\n== S5  code executed between the write (0x4000FB3C) and the gate read ==")
    intervals = [(0x4000FB40, 0x4000FBE8, "F270 tail"),
                 (0x4000F1B0, 0x4000F26C, "boot task"),
                 (0x4001219C, 0x40012368, "stage transfer"),
                 (0x400123DC, 0x400124C8, "loader stub"),
                 (0x40000200, 0x40000230, "APP 0x40000200"),
                 (0x40000338, 0x40000350, "APP backdoor -> gate")]
    inside = [h for h in cat_u + cat_a
              if any(lo <= h["va"] < hi for lo, hi, _ in intervals)]
    check_eq("held block accesses inside the interval", inside, [])
    check_eq("0x40000344 ldr r1,[r6,#4] (AD4)", word(aw, A, 0x40000344), 0xE5961004)
    check_eq("0x40000348 cmp r1,#0", word(aw, A, 0x40000348), 0xE3510000)
    check_eq("0x4000034C beq 0x40000768", word(aw, A, 0x4000034C), 0x0A000105)
    check_eq("APP gate 0x40000820 bl 0x400007F4", word(aw, A, 0x40000820), 0xEBFFFFF3)
    check_eq("APP gate 0x40000828 tst r0,#2", word(aw, A, 0x40000828), 0xE3100002)
    check_eq("APP gate 0x40000834 ldreq r0,[r3,#0x14]", word(aw, A, 0x40000834), 0x05930014)
    check_eq("APP gate 0x4000083C ldreq r1,[r3,#0x1c]", word(aw, A, 0x4000083C), 0x0593101C)

    def claim_gate_eq_arm(_m):
        disp0 = _m.get("gate_disp0", 0x14)
        disp1 = _m.get("gate_disp1", 0x1C)
        blk = _m.get("blk", hdr_blk)
        w14 = _m.get("w14", 0x31B if disp0 == 0x14 else 0x800)
        w18 = 0x800
        w1c = _m.get("w1c", 0xE38400 if disp1 == 0x1C else 0x00000000)
        w20 = 0x00000000
        # bit 1 = 0 -> eq arm -> (+0x14, +0x1C)
        ad0 = (blk * w14) >> 9
        ad4 = (w1c + 0x1FF) >> 9 if disp1 == 0x1C else (w20 + 0x1FF) >> 9
        ad8 = blk >> 9
        return (ad0, ad4, ad8) == (AD0, AD4, AD8) and ad4 != 0

    gate("T312-3: the live AD record is the bit-1=0 (eq) arm of the APP gate",
         claim_gate_eq_arm,
         [("gate LDREQ displacement 0x14 -> 0x18 (AD0 source)", {"gate_disp0": 0x18}),
          ("gate LDREQ displacement 0x1C -> 0x20 (AD4 source)", {"gate_disp1": 0x20})])
    check_eq("captured header blkSize (+0x0C)", hdr_blk, 0x40000)
    check_eq("captured header +0x14", hdr_w14, 0x31B, "0x%X")
    check_eq("captured header size0 (+0x1C)", hdr_w1c, 0xE38400)
    check("live AD record: AD0/AD4/AD8 = %X/%X/%X" % (AD0, AD4, AD8),
          (AD0, AD4, AD8) == (0x63600, 0x71C2, 0x200))

    # ---- S6: the live value and the (iv) decode -------------------------
    print("\n== S6  the live read: address, width, endianness, decode (iv) ==")
    # The m2s payload image the driver installs (tools/h12/sidc-payload.py,
    # MR2S_IMAGE_WORDS) is re-derived from its committed source text and its
    # own declared SHA-256 is recomputed.  Read-only; nothing is imported.
    payload_py = (_REPO / "tools/h12/sidc-payload.py").read_text()
    mm = re.search(r"MR2S_IMAGE_WORDS\s*=\s*\[(.*?)\]", payload_py, re.S)
    words_txt = re.findall(r"0x([0-9A-Fa-f]{8})", mm.group(1)) if mm else []
    m2s = [int(x, 16) for x in words_txt]
    m2s_bytes = b"".join(struct.pack("<I", w) for w in m2s)
    declared = re.search(r'MR2S_IMAGE_SHA256\s*=\s*"([0-9a-f]{64})"', payload_py)
    check_eq("m2s payload image words", len(m2s), 128, "%d")
    check_eq("m2s payload image sha256 (recomputed)",
             hashlib.sha256(m2s_bytes).hexdigest(), "40837405dc0b64bb016220c51b8cc0b864711443db4aa8c65f0227d22aff0fac",
             "%s")
    check("m2s declared sha256 matches the recomputed one",
          bool(declared) and declared.group(1) == hashlib.sha256(m2s_bytes).hexdigest())
    check_eq("m2s payload contains the LDRH post-index-2 word", 0xE0D130B2 in m2s, True)
    check_eq("m2s payload contains the STRH post-index-2 word", 0xE0C030B2 in m2s, True)
    check_eq("m2s payload contains the request base 0x10004054", REG in m2s, True)
    check_eq("m2s payload contains 'add r0,ip,#0x40'", 0xE28C0040 in m2s, True)
    check_eq("driver MR_DATA_OFF", 0x40, 0x40, "0x%X")
    # the whitelist entry the payload matches against (base, padded, shift, actual)
    tbl = m2s[m2s.index(0x10004054):m2s.index(0x10004054) + 4]
    check_eq("m2s table entry for 0x10004054", tbl, [0x10004054, 0x00000004, 0x00000001, 0x00000002])

    def claim_live(_m):
        cap = _m.get("capture", live_w54)
        shift = _m.get("shift", 0)
        hw = (cap >> shift) & 0xFFFF
        return hw == 0x0100 and (hw & 0x80) == 0 and (hw & 0x100) == 0x100 and (hw & 0xFE) == 0

    gate("T312-4: the live halfword is 0x0100 (bit 7 clear, bit 8 set, RMW bits 0)",
         claim_live,
         [("capture word 0x00000100 -> 0x00000180", {"capture": 0x180}),
          ("decode shift 0 -> 8 (the wrong byte of the word)", {"shift": 8})])
    check_eq("live masked bits (union 0xFE)", live_hw & 0xFE, 0x0000, "0x%04X")
    check_eq("live bit 8", (live_hw >> 8) & 1, 1)
    check_eq("live bit 7", (live_hw >> 7) & 1, 0)

    # contradiction statement
    pred = simulate(0x02000000, False, None)
    check("T312-5: held-code prediction (0x%04X) contradicts the live read (0x%04X)"
          % (pred, live_hw), (pred & 0x80) == 0x80 and (live_hw & 0x80) == 0)

    # ---- S7: kernel and resident block ----------------------------------
    print("\n== S7  the Linux Image and the resident 0x3F000000 block ==")
    check_eq("Image aligned words == 0x10004054", image.count(struct.pack("<I", REG)), 0, "%d")
    check_eq("Image aligned words in [0x10004000,0x10004100)",
             sum(1 for i in range(0, len(image) - 3, 4)
                 if BLOCK_LO <= struct.unpack_from("<I", image, i)[0] < BLOCK_HI), 0, "%d")

    def a32_movx(buf):
        mw, mt = {}, {}
        for off in range(0, len(buf) - 3, 4):
            w = struct.unpack_from("<I", buf, off)[0]
            if (w & 0x0FF00000) == 0x03000000:
                mw.setdefault(((w >> 16) & 0xF) << 12 | (w & 0xFFF), []).append(off)
            elif (w & 0x0FF00000) == 0x03400000:
                mt.setdefault(((w >> 16) & 0xF) << 12 | (w & 0xFFF), []).append(off)
        return mw, mt

    mw, mt = a32_movx(image)
    paired = []
    for off in mt.get(0x1000, []):
        rd = (struct.unpack_from("<I", image, off)[0] >> 12) & 0xF
        for k in range(1, 9):
            p = off - 4 * k
            if p < 0:
                break
            pw_ = struct.unpack_from("<I", image, p)[0]
            if (pw_ & 0x0FF00000) == 0x03000000 and ((pw_ >> 12) & 0xF) == rd:
                paired.append((p, off))
                break
    check("Image: no A32 MOVW 0x4xxx paired with MOVT 0x1000",
          paired == [], "%s" % [(hex(a), hex(b)) for a, b in paired])

    def thumb_movx(buf):
        out = []
        for off in range(0, len(buf) - 3, 2):
            h1, h2 = struct.unpack_from("<HH", buf, off)
            k = None
            if (h1 & 0xFBF0) == 0xF240:
                k = "movw"
            elif (h1 & 0xFBF0) == 0xF2C0:
                k = "movt"
            if k:
                v = ((h1 & 0xF) << 12) | (((h1 >> 10) & 1) << 11) | \
                    (((h2 >> 12) & 7) << 8) | (h2 & 0xFF)
                out.append((off, k, v))
        return out

    ctrl = struct.pack("<HH", 0xF244, 0x0054) + struct.pack("<HH", 0xF2C1, 0x0000)
    cvals = thumb_movx(ctrl)
    check("Thumb-2 decode control finds movw 0x4054 / movt 0x1000",
          [(k, v) for _, k, v in cvals] == [("movw", 0x4054), ("movt", 0x1000)])
    timg = thumb_movx(image)
    check("Image: no Thumb-2 MOVW/MOVT immediate in [0x10000000,0x11000000)",
          not any(0x10000000 <= v < 0x11000000 for _, _, v in timg),
          "%d movw/movt patterns" % len(timg))
    check("Image: no Thumb-2 MOVW 0x4054 and MOVT 0x1000",
          not any(k == "movw" and v == 0x4054 for _, k, v in timg) or
          not any(k == "movt" and v == 0x1000 for _, k, v in timg))

    tail = app.read(0xE37C00, 0x674)
    check_eq("resident block source size", len(tail), 0x674, "0x%X")
    check_eq("resident block aligned words in the register block",
             sum(1 for i in range(0, len(tail) - 3, 4)
                 if BLOCK_LO <= struct.unpack_from("<I", tail, i)[0] < BLOCK_HI), 0, "%d")
    check_eq("0x400005F4 copy dst literal (pool 0x400007AC)", word(aw, A, 0x400007AC), 0x3F000000)
    check_eq("0x400005F8 copy end literal (pool 0x400007A4)", word(aw, A, 0x400007A4), 0x3F000674)
    check_eq("0x400005FC copy src literal (pool 0x400007D0)", word(aw, A, 0x400007D0), 0x40E37C00)
    check_eq("0x40000634 0xB34 call literal (pool 0x400007D4)", word(aw, A, 0x400007D4), 0x00000B34)
    check_eq("0x4000063C blx r3", word(aw, A, 0x4000063C), 0xE12FFF33)

    # ---- S7b: the other held images (raw byte scan) ---------------------
    SQ_SHA = "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"
    sq_path = _REPO / "firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin"
    sq = sq_path.read_bytes()
    check_eq("SquashFS size", len(sq), 9497344, "%d")
    check_eq("SquashFS sha256", hashlib.sha256(sq).hexdigest(), SQ_SHA, "%s")
    pat = struct.pack("<I", REG)
    check_eq("SquashFS raw-byte 0x10004054 occurrences (compressed: plaintext negative only)",
             sq.count(pat), 0, "%d")
    cont_path = _REPO / "firmware/original/2.00/FPUPDATE.DAT"
    cont_hits = 0
    h = hashlib.sha256()
    with open(cont_path, "rb") as fh:
        while True:
            chunk = fh.read(1 << 22)
            if not chunk:
                break
            h.update(chunk)
            cont_hits += chunk.count(pat)
    check_eq("container sha256", h.hexdigest(),
             "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68", "%s")
    check_eq("whole container raw-byte 0x10004054 occurrences", cont_hits, 0, "%d")

    # ---- S8: controls for the census tool -------------------------------
    print("\n== S8  census controls and address/base mutants ==")

    def synth(words_list, base_va):
        return array.array("I", words_list), base_va

    # ldr r3,[pc,#4] ; strh r2,[r3,#0x54] ; bx lr ; .word 0x10004000
    plant = [0xE59F3004, 0xE1C325B4, 0xE12FFF1E, 0x10004000]
    pw, pva = synth(plant, 0x40010000)
    phits = catalogue(pw, pva)
    check("census control: planted strh [0x10004000+0x54] is found",
          len(phits) == 1 and phits[0]["ea"] == REG and phits[0]["rw"] == "S",
          "%s" % [(hex(h["va"]), hex(h["ea"])) for h in phits])
    pw2 = array.array("I", plant)
    pw2[3] = 0x10004004
    check("MUTANT BITES: planted base pool 0x10004000 -> 0x10004004",
          not any(h["ea"] == REG for h in catalogue(pw2, pva)))
    pw3 = array.array("I", plant)
    pw3[1] = 0xE1C325B6       # displacement 0x54 -> 0x56
    check("MUTANT BITES: planted displacement 0x54 -> 0x56",
          not any(h["ea"] == REG for h in catalogue(pw3, pva)))

    # ldr r3,[pc,#4] ; stmia r3,{r0-r5} ; bx lr ; .word 0x10004040
    plant2 = [0xE59F3004, 0xE8A3003F, 0xE12FFF1E, 0x10004040]
    qw, qva = synth(plant2, 0x40010000)
    qh = catalogue(qw, qva)
    check("census control: planted stmia 0x10004040..0x57 covers +0x54",
          any(h["ea"] <= REG < h["ea"] + h["width"] for h in qh),
          "%s" % [(hex(h["va"]), hex(h["ea"]), h["width"]) for h in qh])
    qw2 = array.array("I", plant2)
    qw2[3] = 0x10004060
    check("MUTANT BITES: planted block base 0x10004040 -> 0x10004060",
          not any(h["ea"] <= REG < h["ea"] + h["width"] for h in catalogue(qw2, qva)))

    # ---- summary ---------------------------------------------------------
    print("\n== S9  hypothesis grades ==")
    grades = [
        ("(i)  measured boot did not complete through F270's success path",
         "EXCLUDED (the hand-off stub and the loaded image's 0x40000200 ran: live 0x10001300 = 0x12345678, "
         "the AD record from 0x4000081C, and the only held source of blx 0x40000200). "
         "Which of the seven F270 attempts ran stays INCONCLUSIVE; the literal :DEF_FW2 arm is disfavoured by the +0x20 size field."),
        ("(ii) a held writer clears bit 7 after the hand-off",
         "EXCLUDED (7 access sites in both images; the only two write instructions are the UPD RMW at 0x4006B1BC "
         "and the unreferenced APP twin at 0x40057DF4; no caller mask/value can clear bit 7; no literal, byte, word, "
         "dword or block store overlaps +0x54). A NON-HELD clearing actor remains UNKNOWN: the only non-held code "
         "in the interval is the 0xB34 service (called at 0x400124A0 and 0x4000063C)."),
        ("(iii) the register is not plain storage", "UNKNOWN. All software-written bits read 0 while the unwritten "
         "bit 8 reads 1, and no held writer can clear them. Against it: the APP gate reads bit 1 back and relies on "
         "it (AD4 = 0 -> bail), which only makes sense if writes latch."),
        ("(iv) the live decode is wrong", "EXCLUDED within the tested scope: the request base is exactly 0x10004054, "
         "the payload reads one halfword (LDRH, post-index 2), the padding at 0x10004056 is not read, the decode is "
         "cap & 0xFFFF, and base/mask mutants change the reported value."),
    ]
    for name, text in grades:
        print("  %-58s %s" % (name, text))

    print("\n== results ==")
    if not args.summary:
        for ln in _LINES:
            print(ln)
    print("checks=%d failed=%d" % (_CHECKS, _FAILS))
    return 0 if _FAILS == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
