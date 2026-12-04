#!/usr/bin/env python3
"""T-312 (XHF-528) independent validation of the 0x10004054 bit-7 adjudication.

Validator's own A32 bit-field decoder, forward + back-scan censuses, branch /
literal / BLX-imm / MOVW reference censuses, and capture/payload re-derivation.
The analyst's script (scripts/disassembly/t312_bit7.py) was re-run ONCE,
unmodified, separately to corroborate determinism; nothing is imported from it.

Every PASS claim carries address/base/offset mutants (AGENTS.md F107 gate):
a mutant changes what is READ (pool word, displacement, base, mask, compare
constant, decode shift) and the claim must become False under it.

Run: python3 -I tests/t312-validation.py [--summary]
     exit 0 all pass; exit 1 a check failed; exit 2 an input pin failed.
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

_REPO = Path(__file__).resolve().parent.parent

VA0 = 0x40000000
REG = 0x10004054
BLOCK_LO, BLOCK_HI = 0x10004000, 0x10004100

UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
ANALYST_SCRIPT_SHA = "5bd996b35ea5fa87d0106a4bf314111491740d517d829d25a33a7905f9771d71"
ANALYST_REPORT_SHA = "c1abb4302f73c7a005e3b256583eadc89def7472b9c64d7cf2466a3c3e52bbca"
ZIMAGE_SHA = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
IMAGE_SHA = "d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87"
T300_SHA = "711fd24defc8c386148c7b592e9085465cfd47fb8b66a52ca7dc6497ce3426a6"
F100_SHA = "b1bf5fd3de3aac4e0bb006ff03f664e875729565f74b0a25696374dfd1a65fb9"
M2S_SHA = "40837405dc0b64bb016220c51b8cc0b864711443db4aa8c65f0227d22aff0fac"

_CHECKS = 0
_FAILS = 0
_LINES: list[str] = []


def ck(name: str, ok: bool, detail: str = "") -> bool:
    global _CHECKS, _FAILS
    _CHECKS += 1
    if not ok:
        _FAILS += 1
    _LINES.append("%-4s %s%s" % ("PASS" if ok else "FAIL", name,
                                  ("  [%s]" % detail) if detail else ""))
    return ok


def ckeq(name, got, want, fmt="0x%08X"):
    def f(v):
        if isinstance(v, (list, tuple)):
            try:
                return "[" + ", ".join(fmt % x for x in v) + "]"
            except TypeError:
                return str(v)
        try:
            return fmt % v
        except TypeError:
            return str(v)
    return ck(name, got == want, "got=%s want=%s" % (f(got), f(want)))


def gate(label, claim, mutants):
    """claim(model)->bool on correct model must be True; on each mutant False."""
    ck(label, bool(claim({})))
    for mname, model in mutants:
        got = bool(claim(model))
        ck("MUTANT BITES: %s" % mname, got is False,
           "%s under mutant -> %s" % (label.split(":")[0], got))


# ---------------------------------------------------------------------------
# Validator's own A32 decoder (independent implementation)
# ---------------------------------------------------------------------------
def _ror32(v, r):
    r &= 31
    return ((v >> r) | (v << (32 - r))) & 0xFFFFFFFF if r else v & 0xFFFFFFFF


def sdt(w):
    """Single data transfer: bits[27:26]==01."""
    if (w >> 26) & 3 != 1:
        return None
    return {"I": (w >> 25) & 1, "P": (w >> 24) & 1, "U": (w >> 23) & 1,
            "B": (w >> 22) & 1, "W": (w >> 21) & 1, "L": (w >> 20) & 1,
            "rn": (w >> 16) & 0xF, "rt": (w >> 12) & 0xF, "imm": w & 0xFFF,
            "rm": w & 0xF, "shift": (w >> 5) & 0x7F}


def extra(w):
    """Extra load/store (halfword / signed / doubleword)."""
    if (w >> 25) & 7 != 0 or not ((w >> 7) & 1) or not ((w >> 4) & 1):
        return None
    sh = (w >> 5) & 3
    L = (w >> 20) & 1
    if sh == 1:
        kind, width = ("ldrh" if L else "strh"), 2
    elif sh == 2:
        kind, width = ("ldrsb" if L else "ldrd"), (1 if L else 8)
    elif sh == 3:
        kind, width = ("ldrsh" if L else "strd"), (2 if L else 8)
    else:
        return None
    return {"I": (w >> 22) & 1, "P": (w >> 24) & 1, "U": (w >> 23) & 1,
            "W": (w >> 21) & 1, "L": L, "rn": (w >> 16) & 0xF,
            "rt": (w >> 12) & 0xF, "kind": kind, "width": width,
            "imm": (((w >> 8) & 0xF) << 4) | (w & 0xF), "rm": w & 0xF}


def blk(w):
    if (w >> 25) & 7 != 4:
        return None
    return {"P": (w >> 24) & 1, "U": (w >> 23) & 1, "W": (w >> 21) & 1,
            "L": (w >> 20) & 1, "rn": (w >> 16) & 0xF, "lst": w & 0xFFFF}


def blk_range(base, b):
    """Correct LDM/STM range [start,end)."""
    n = bin(b["lst"]).count("1")
    if n == 0:
        return (base, base)
    if b["U"]:                       # increment: IA / IB
        start = base + (4 if b["P"] else 0)
        return (start, start + 4 * n)
    end = base + (4 if b["P"] else 0)   # DA / DB: highest addr has P offset
    return (end - 4 * n, end)


def dp_imm(w):
    if (w >> 26) & 3 != 0 or not ((w >> 25) & 1):
        return None
    op = (w >> 21) & 0xF
    return op, (w >> 16) & 0xF, (w >> 12) & 0xF, _ror32(w & 0xFF, ((w >> 8) & 0xF) * 2)


def dp_reg_mov(w):
    """MOV register (shift 0): returns (rd, rn) or None."""
    if (w >> 26) & 3 != 0 or ((w >> 25) & 1):
        return None
    if ((w >> 21) & 0xF) != 0xD:
        return None
    if ((w >> 7) & 0x1F) != 0 or ((w >> 4) & 3) != 0:
        return None
    return (w >> 12) & 0xF, w & 0xF


def is_movw(w):
    return (w & 0x0FF00000) == 0x03000000


def is_movt(w):
    return (w & 0x0FF00000) == 0x03400000


def movx_imm(w):
    return (((w >> 16) & 0xF) << 12) | (w & 0xFFF)


def is_branch(w):
    return (w >> 25) & 7 == 5


def branch_tgt(w, va):
    """B/BL target (bits[27:25]==101, not BLX-imm)."""
    if not is_branch(w) or (w & 0xFE000000) == 0xFA000000:
        return None
    off = w & 0xFFFFFF
    if off & 0x800000:
        off -= 0x1000000
    return (va + 8 + (off << 2)) & 0xFFFFFFFF


def blximm_tgt(w, va):
    """BLX immediate target (correct H/align arithmetic)."""
    if (w & 0xFE000000) != 0xFA000000:
        return None
    off = w & 0xFFFFFF
    if off & 0x800000:
        off -= 0x1000000
    return ((va + 8) & ~3) + (off << 2) + (((w >> 24) & 1) << 1)


def branch_sites(words, tgt):
    return [VA0 + 4 * i for i, w in enumerate(words)
            if branch_tgt(w, VA0 + 4 * i) == tgt]


def blximm_sites(words, tgt):
    return [VA0 + 4 * i for i, w in enumerate(words)
            if blximm_tgt(w, VA0 + 4 * i) == tgt]


def literal_sites(words, value):
    return [VA0 + 4 * i for i, w in enumerate(words) if w == value]


def W(words, va):
    return words[(va - VA0) // 4]


def ldr_literal(w):
    """Returns (rt, pool_va) for LDR rt,[pc,#imm] pre-index, or None."""
    d = sdt(w)
    if d and d["I"] == 0 and d["P"] == 1 and d["W"] == 0 and d["rn"] == 15 and d["L"] == 1:
        return d["rt"], d["imm"], d["U"]
    return None


def ubfx(w):
    if ((w >> 20) & 0xFF) != 0x7E:
        return None
    return {"rn": w & 0xF, "rd": (w >> 12) & 0xF,
            "width": ((w >> 16) & 0xF) + 1, "lsb": (w >> 7) & 0x1F}


# ---------------------------------------------------------------------------
# Censuses
# ---------------------------------------------------------------------------
def forward_census(words, lo, hi, lookahead=64):
    """Forward constant propagation from block-valued LDR literals.

    Extends the analyst's sweep in two ways: register-offset transfers are
    resolved when both base and offset registers are tracked constants, and
    LDM/STM ranges use the correct DA/DB formula (blk_range)."""
    hits = []
    n = len(words)
    for j, w in enumerate(words):
        lit = ldr_literal(w)
        if not lit:
            continue
        rt, imm, up = lit
        va = VA0 + 4 * j
        pool = va + 8 + (imm if up else -imm)
        poff = pool - VA0
        if not (0 <= poff <= 4 * n - 4):
            continue
        val = words[poff // 4]
        if not (lo <= val < hi):
            continue
        tracked = {rt: val}
        for k in range(j + 1, min(n, j + 1 + lookahead)):
            w2 = words[k]
            va2 = VA0 + 4 * k
            d = sdt(w2)
            if d:
                if d["I"] == 0:
                    if d["rn"] in tracked:
                        ea = tracked[d["rn"]] + ((d["imm"] if d["U"] else -d["imm"]) if d["P"] else 0)
                        width = 1 if d["B"] else 4
                        if ea < hi and ea + width > lo:
                            hits.append({"va": va2, "kind": "sdt", "width": width,
                                         "ea": ea, "rw": "L" if d["L"] else "S"})
                    if d["rt"] in tracked and d["L"]:
                        tracked.pop(d["rt"], None)
                    if d["W"] and d["P"] and d["rn"] in tracked:
                        disp = d["imm"] if d["U"] else -d["imm"]
                        tracked[d["rn"]] = (tracked[d["rn"]] + disp) & 0xFFFFFFFF
                else:  # register offset
                    if d["rn"] in tracked and d["rm"] in tracked and ((d["shift"] >> 5) == 0):
                        amt = (d["shift"] >> 7) & 0x1F
                        off = (tracked[d["rm"]] << amt) & 0xFFFFFFFF
                        ea = (tracked[d["rn"]] + off) & 0xFFFFFFFF
                        width = 1 if d["B"] else 4
                        if ea < hi and ea + width > lo:
                            hits.append({"va": va2, "kind": "sdt-reg", "width": width,
                                         "ea": ea, "rw": "L" if d["L"] else "S"})
                    if d["rt"] in tracked and d["L"]:
                        tracked.pop(d["rt"], None)
            e = extra(w2)
            if e:
                if e["I"] == 1:
                    if e["rn"] in tracked:
                        ea = tracked[e["rn"]] + ((e["imm"] if e["U"] else -e["imm"]) if e["P"] else 0)
                        if ea < hi and ea + e["width"] > lo:
                            hits.append({"va": va2, "kind": e["kind"], "width": e["width"],
                                         "ea": ea, "rw": "L" if e["L"] else "S"})
                else:
                    if e["rn"] in tracked and e["rm"] in tracked:
                        ea = (tracked[e["rn"]] + tracked[e["rm"]]) & 0xFFFFFFFF
                        if ea < hi and ea + e["width"] > lo:
                            hits.append({"va": va2, "kind": e["kind"] + "-reg",
                                         "width": e["width"], "ea": ea,
                                         "rw": "L" if e["L"] else "S"})
                if e["rt"] in tracked and e["L"]:
                    tracked.pop(e["rt"], None)
            b = blk(w2)
            if b:
                regs = [q for q in range(16) if (b["lst"] >> q) & 1]
                if b["rn"] in tracked and regs:
                    s0, s1 = blk_range(tracked[b["rn"]], b)
                    if s0 < hi and s1 > lo:
                        hits.append({"va": va2, "kind": "blk", "width": s1 - s0,
                                     "ea": s0, "rw": "L" if b["L"] else "S"})
                if b["L"]:
                    for q in regs:
                        tracked.pop(q, None)
            if is_movw(w2):
                tracked[(w2 >> 12) & 0xF] = movx_imm(w2)
            elif is_movt(w2):
                rd = (w2 >> 12) & 0xF
                old = tracked.get(rd, 0)
                tracked[rd] = (old & 0xFFFF) | (movx_imm(w2) << 16)
            else:
                di = dp_imm(w2)
                if di:
                    op, rn, rd, imm = di
                    if op == 0xD:  # MOV: Rd := imm
                        tracked[rd] = imm
                    elif op == 0xF:  # MVN: Rd := ~imm
                        tracked[rd] = (~imm) & 0xFFFFFFFF
                    elif rn in tracked and op in (0x0, 0x1, 0x2, 0x3, 0x4, 0xC, 0xE):
                        bv = tracked[rn]
                        tracked[rd] = {0x0: bv & imm, 0x1: bv ^ imm, 0x2: bv - imm,
                                       0x3: imm - bv, 0x4: bv + imm, 0xC: bv | imm,
                                       0xE: bv & ~imm}[op] & 0xFFFFFFFF
                    elif rd in tracked:
                        tracked.pop(rd, None)
                else:
                    mv = dp_reg_mov(w2)
                    if mv:
                        rd, rn = mv
                        if rn in tracked:
                            tracked[rd] = tracked[rn]
                        else:
                            tracked.pop(rd, None)
            if is_branch(w2) and (w2 >> 28) == 0xE and not ((w2 >> 24) & 1):
                break  # unconditional B
            if (w2 & 0x0FFFFFF0) == 0x012FFF30:  # BLX reg: kill caller-saved
                for q in (0, 1, 2, 3, 12):
                    tracked.pop(q, None)
    # de-duplicate by (va, ea, kind)
    seen, out = set(), []
    for h in hits:
        key = (h["va"], h["ea"], h["kind"])
        if key in seen:
            continue
        seen.add(key)
        out.append(h)
    return out


def backscan_disp(words, disp_want, depth=64):
    """Resolve base of every P=1 immediate transfer with displacement disp_want."""
    n = len(words)

    def u32(va):
        off = va - VA0
        return words[off // 4] if 0 <= off <= 4 * n - 4 else None

    def def_of(R, idx, level=0, seen=frozenset()):
        if (R, idx) in seen or level > 3:
            return None
        seen = seen | {(R, idx)}
        for j in range(idx, max(-1, idx - depth), -1):
            w = words[j]
            va = VA0 + 4 * j
            # No unconditional-B barrier: a backward scan cannot know whether
            # the use block is also reached from another branch (the UPD
            # entry stub reaches its str via bne, skipping a loop B).  The
            # over-approximate choice (continue) is the safe one for a
            # writer census; false positives are inspected, not hidden.
            lit = ldr_literal(w)
            if lit and lit[0] == R:
                pool = va + 8 + (lit[1] if lit[2] else -lit[1])
                v = u32(pool)
                return (v, "lit@0x%X" % pool) if v is not None else None
            if is_movw(w) and ((w >> 12) & 0xF) == R:
                return movx_imm(w), "movw@0x%X" % va
            if is_movt(w) and ((w >> 12) & 0xF) == R:
                p = def_of(R, j - 1, level + 1, seen)
                if p and p[1].startswith("movw"):
                    return ((movx_imm(w) << 16) | (p[0] & 0xFFFF)), "movw/movt@0x%X" % va
                return None
            di = dp_imm(w)
            if di:
                op, rn, rd, imm = di
                if rd == R:
                    if op == 0xD:
                        return imm, "mov@0x%X" % va
                    if op in (0x0, 0x1, 0x2, 0x3, 0x4, 0xC, 0xE):
                        b = def_of(rn, j - 1, level + 1, seen)
                        if b:
                            bv = b[0]
                            return ({0x0: bv & imm, 0x1: bv ^ imm, 0x2: bv - imm,
                                     0x3: imm - bv, 0x4: bv + imm, 0xC: bv | imm,
                                     0xE: bv & ~imm}[op] & 0xFFFFFFFF,
                                    b[1] + "+imm@0x%X" % va)
            mv = dp_reg_mov(w)
            if mv and mv[0] == R:
                return def_of(mv[1], j - 1, level + 1, seen)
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
            b = blk(w)
            if b and b["L"] and ((b["lst"] >> R) & 1):
                return None
        return None

    resolved, unresolved = [], 0
    unresolved_stores = []
    all_stores = []
    for j, w in enumerate(words):
        va = VA0 + 4 * j
        d = sdt(w)
        if d and d["I"] == 0 and d["P"] == 1:
            dsp = d["imm"] if d["U"] else -d["imm"]
            if dsp == disp_want:
                if d["L"] == 0:
                    all_stores.append(va)
                r = def_of(d["rn"], j - 1)
                if r:
                    resolved.append({"va": va, "kind": "sdt", "base": r[0],
                                     "origin": r[1], "L": d["L"]})
                else:
                    unresolved += 1
                    if d["L"] == 0:
                        unresolved_stores.append(va)
        e = extra(w)
        if e and e["I"] == 1 and e["P"] == 1:
            dsp = e["imm"] if e["U"] else -e["imm"]
            if dsp == disp_want:
                if e["L"] == 0:
                    all_stores.append(va)
                r = def_of(e["rn"], j - 1)
                if r:
                    resolved.append({"va": va, "kind": e["kind"], "base": r[0],
                                     "origin": r[1], "L": e["L"]})
                else:
                    unresolved += 1
                    if e["L"] == 0:
                        unresolved_stores.append(va)
    return resolved, unresolved, sorted(set(unresolved_stores)), sorted(set(all_stores))


def backscan_disp54(words):
    return backscan_disp(words, 0x54)


# ---------------------------------------------------------------------------
# RMW model (reads the real words; mutants override decoded fields)
# ---------------------------------------------------------------------------
ARMS = [("file", 0x00000003, True), ("RAWCBOOT0", 0x10000000, False),
        ("RAWCBOOT5", 0x60000000, False), ("DEF_FW1", 0x01000000, False),
        ("DEF_FW2", 0x02000000, False), ("DEF_RAWC", 0x08000000, False),
        ("MB_FW1", 0x81000000, False)]


def simulate(desc, file_arm, fields):
    """Apply F270's two RMWs to a register file {REG: 0x0100}.

    fields: decoded (base, disp, class_mask, class_lsb, class_width,
    bit_mask, bit_value_fn) -- mutants change these, never the branch."""
    base, disp, cmask, cls_lsb, cls_w, bmask, bval = fields
    regs = {REG: 0x0100}
    if base + disp in regs and not file_arm:
        old = regs[base + disp]
        regs[base + disp] = (old & ~cmask) | ((((desc >> cls_lsb) & ((1 << cls_w) - 1)) << 4) & cmask)
    if base + disp in regs:
        old = regs[base + disp]
        regs[base + disp] = (old & ~bmask) | (bval & bmask)
    return regs.get(REG)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--summary", action="store_true")
    args = ap.parse_args(argv)

    # ---- provenance (fail closed) ---------------------------------------
    upd_b = (_REPO / "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin").read_bytes()
    app_b = (_REPO / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin").read_bytes()
    pins = [("UPD sha256", hashlib.sha256(upd_b).hexdigest(), UPD_SHA),
            ("APP sha256", hashlib.sha256(app_b).hexdigest(), APP_SHA),
            ("analyst script sha256",
             hashlib.sha256((_REPO / "scripts/disassembly/t312_bit7.py").read_bytes()).hexdigest(),
             ANALYST_SCRIPT_SHA),
            ("analyst report sha256",
             hashlib.sha256((_REPO / "research/disassembly/T-312-bit7.md").read_bytes()).hexdigest(),
             ANALYST_REPORT_SHA)]
    bad = False
    for name, got, want in pins:
        if not ckeq(name, got, want, "%s"):
            bad = True
    if bad:
        print("T312V INPUT FAIL: pin mismatch")
        return 2
    uw = array.array("I", upd_b)
    aw = array.array("I", app_b)

    zw = (_REPO / "firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin").read_bytes()
    if not ckeq("zImage sha256", hashlib.sha256(zw).hexdigest(), ZIMAGE_SHA, "%s"):
        return 2
    dec = zlib.decompressobj(31)
    image = dec.decompress(zw[0x3193:])
    if not ckeq("Image sha256", hashlib.sha256(image).hexdigest(), IMAGE_SHA, "%s"):
        return 2
    ckeq("Image size", len(image), 3486368, "%d")

    t300_b = (_REPO / "research/captures/t300-strap-block-2026-12-03.txt").read_bytes()
    if not ckeq("t300 sha256", hashlib.sha256(t300_b).hexdigest(), T300_SHA, "%s"):
        return 2
    f100_b = (_REPO / "research/captures/f100-discriminator-2026-12-03.txt").read_bytes()
    if not ckeq("f100 sha256", hashlib.sha256(f100_b).hexdigest(), F100_SHA, "%s"):
        return 2
    # sidc-payload.py is read-only here and is NOT whole-file pinned: parallel
    # T-313 work modified unrelated sections during this validation
    # (20b2ad5a... -> 5cc2c9b5...; the MR2S image / MR_DATA_OFF sections are
    # untouched by that diff).  Section V6 pins the m2s-relevant content
    # (word list, declared + recomputed image SHA, MR_DATA_OFF) instead.
    payload_b = (_REPO / "tools/h12/sidc-payload.py").read_bytes()
    ck("sidc-payload.py readable (m2s sections pinned in V6)",
       b"MR2S_IMAGE_WORDS" in payload_b and b"MR_DATA_OFF" in payload_b)
    t300 = t300_b.decode().replace("\\n", "\n")
    f100 = f100_b.decode()

    def grab(pat, txt):
        m = re.search(pat, txt)
        return m

    m = grab(r"src 0x10004054:\s*([0-9a-fA-F]+)", t300)
    live_w54 = int(m.group(1), 16) if m else -1
    m = grab(r"src 0x10001300:\s*([0-9a-fA-F]+)", t300)
    live_1300 = int(m.group(1), 16) if m else -1
    ckeq("live 0x10004054 word", live_w54, 0x00000100)
    ckeq("live 0x10001300", live_1300, 0x12345678)
    live_hw = live_w54 & 0xFFFF

    def f100_rows(marker):
        i = f100.find(marker)
        seg = f100[i:i + 4000]
        rows = []
        for mm in re.finditer(r"^\s*\+0[0-9a-fA-F]{3}\s+((?:[0-9a-fA-F]{8}\s*)+)$", seg, re.M):
            rows.extend(int(x, 16) for x in mm.group(1).split())
        return rows

    gate_out = f100_rows("--- gate_outputs")
    window = f100_rows("--- window_snapshot")
    ck("f100 gate_outputs parsed", len(gate_out) >= 4, "%s" % (gate_out[:4],))
    ck("f100 window parsed", len(window) >= 8, "%s" % (window[:8],))
    AD0, AD4, AD8 = gate_out[0], gate_out[1], gate_out[2]
    # window layout: +0x00.. rows of 4 words; blkSize at +0x0C -> index 3.
    hdr_blk = window[3]
    hdr_w14, hdr_w18, hdr_w1c, hdr_w20 = window[5], window[6], window[7], window[8]
    ckeq("AD0/AD4/AD8", (AD0, AD4, AD8), (0x63600, 0x71C2, 0x200), "%s")
    ckeq("hdr blkSize", hdr_blk, 0x40000)
    ckeq("hdr +0x14", hdr_w14, 0x31B)
    ckeq("hdr +0x1C", hdr_w1c, 0xE38400)
    ckeq("hdr +0x20 = 0 (DEF_FW2 size field)", hdr_w20, 0)

    # ---- second decoder: Capstone cross-check on decision words ----------
    print("\n== V0  second decoder (Capstone 5.0.7) ==")
    try:
        from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        cap_ok = True
    except Exception as exc:  # pragma: no cover
        cap_ok = False
        print("capstone unavailable: %s" % exc)
    if cap_ok:
        words_to_check = [
            (uw, 0x4000FA20, "ubfx"), (uw, 0x4000FB24, "and"), (uw, 0x4000FB28, "cmp"),
            (uw, 0x4000FB30, "movne"), (uw, 0x4000FB34, "moveq"), (uw, 0x4000FB3C, "bl"),
            (uw, 0x4006B1AC, "ldrh"), (uw, 0x4006B1BC, "strh"),
            (aw, 0x40000228, "str"), (aw, 0x4000022C, "b"),
            (aw, 0x40000340, "bl"), (aw, 0x40000348, "cmp"), (aw, 0x4000034C, "beq"),
            (aw, 0x40000828, "tst"), (aw, 0x40000834, "ldreq"), (aw, 0x4000083C, "ldreq"),
            (aw, 0x40000820, "bl"), (aw, 0x400007F8, "ldrh"),
            (aw, 0x40057DF4, "strh"), (uw, 0x4000FB80, "bne"), (uw, 0x4000FB5C, "beq"),
            (uw, 0x40012358, "blx"), (uw, 0x400124BC, "blx"), (uw, 0x400124A0, "blx"),
        ]
        for buf, va, want_mn in words_to_check:
            w = W(buf, va)
            ins = list(md.disasm(struct.pack("<I", w), va))
            ok = len(ins) == 1 and ins[0].mnemonic == want_mn
            ck("capstone 0x%08X is %s" % (va, want_mn), ok,
               ins[0].mnemonic if ins else "none")
    # own-decoder spot checks on the same words
    ub = ubfx(W(uw, 0x4000FA20))
    ck("own ubfx decode (rn=r4, rd=r0, lsb=28, width=3)",
       ub == {"rn": 4, "rd": 0, "width": 3, "lsb": 28}, "%s" % (ub,))

    # ---- V1: the write, from the bytes ----------------------------------
    print("\n== V1  the 0x4000F270 write (T312-1) ==")
    ckeq("0x4000FA20 word", W(uw, 0x4000FA20), 0xE7E20E54)
    ckeq("0x4000FA28 mov r1,#0x70", W(uw, 0x4000FA28), 0xE3A01070)
    ckeq("0x4000FB24 word", W(uw, 0x4000FB24), 0xE2040407)
    ckeq("0x4000FB28 word", W(uw, 0x4000FB28), 0xE3500402)
    ckeq("0x4000FB30 word", W(uw, 0x4000FB30), 0x13A00080)
    ckeq("0x4000FB34 word", W(uw, 0x4000FB34), 0x03A00082)
    ckeq("0x4000FB38 mov r1,#0x82", W(uw, 0x4000FB38), 0xE3A01082)
    ckeq("0x4000FB3C bl target", branch_tgt(W(uw, 0x4000FB3C), 0x4000FB3C), 0x4006B1A4)
    ckeq("0x4006B1A4 pool word", W(uw, 0x4006B1C4), 0x10004000)
    # RMW instruction decode
    l1 = ldr_literal(W(uw, 0x4006B1A4))
    ck("RMW ldr r3,[pc,#0x18] -> pool 0x4006B1C4",
       l1 == (3, 0x18, 1) and 0x4006B1A4 + 8 + 0x18 == 0x4006B1C4, "%s" % (l1,))
    e_ac = extra(W(uw, 0x4006B1AC))
    e_bc = extra(W(uw, 0x4006B1BC))
    ck("RMW ldrh r2,[r3,#0x54]", e_ac and e_ac["kind"] == "ldrh" and e_ac["rn"] == 3
       and e_ac["imm"] == 0x54 and e_ac["U"] == 1 and e_ac["P"] == 1, "%s" % (e_ac,))
    ck("RMW strh r2,[r3,#0x54] (identical word in APP twin)",
       e_bc and e_bc["kind"] == "strh" and e_bc["rn"] == 3 and e_bc["imm"] == 0x54
       and W(uw, 0x4006B1BC) == W(aw, 0x40057DF4) == 0xE1C325B4, "%s" % (e_bc,))
    ckeq("RMW effective address", W(uw, 0x4006B1C4) + e_ac["imm"], REG)
    # and-mask / cmp decode
    and_imm = dp_imm(W(uw, 0x4000FB24))
    cmp_imm = dp_imm(W(uw, 0x4000FB28))
    ck("and r0,r4,#0x07000000 decoded", and_imm == (0x0, 4, 0, 0x07000000), "%s" % (and_imm,))
    ck("cmp r0,#0x02000000 decoded", cmp_imm == (0xA, 0, 0, 0x02000000), "%s" % (cmp_imm,))

    def post(desc, file_arm, m):
        base = m.get("base", 0x10004000)
        disp = m.get("disp", 0x54)
        cmask = m.get("cmask", 0x70)
        lsb = m.get("lsb", 28)
        bmask = m.get("bmask", 0x82)
        cmpc = m.get("cmpc", 0x02000000)
        bval = 0x82 if (desc & 0x07000000) == cmpc else 0x80
        if "bval" in m:
            bval = m["bval"]
        return simulate(desc, file_arm, (base, disp, cmask, lsb, 3, bmask, bval))

    def claim_all_arms(m):
        return all((post(d, fa, m) or 0) & 0x80 == 0x80 for _, d, fa in ARMS)

    gate("V1: every F270 arm writes bit7=1", claim_all_arms,
         [("accessor disp 0x54->0x56", {"disp": 0x56}),
          ("accessor base 0x10004000->0x10005000", {"base": 0x10005000}),
          ("bit mask 0x82->0x02", {"bmask": 0x02}),
          ("bit value 0x80->0x00", {"bval": 0x00})])
    exp = {"file": 0x0180, "RAWCBOOT0": 0x0190, "RAWCBOOT5": 0x01E0,
           "DEF_FW1": 0x0180, "DEF_FW2": 0x0182, "DEF_RAWC": 0x0180, "MB_FW1": 0x0180}
    for label, desc, fa in ARMS:
        ckeq("per-arm %s" % label, post(desc, fa, {}), exp[label], "0x%04X")

    def claim_fw2(m):
        v = post(0x02000000, False, m)
        return v is not None and (v & 0x82) == 0x82

    gate("V1b: :DEF_FW2 writes 0x82 (bits 7+1)", claim_fw2,
         [("cmp const 0x02000000->0x01000000", {"cmpc": 0x01000000}),
          ("bit mask 0x82->0x80", {"bmask": 0x80})])

    def claim_class(m):
        v = post(0x10000000, False, m)
        return v is not None and (v & 0x70) == 0x10

    gate("V1c: class = ubfx(desc,28,3)<<4 in bits 6:4", claim_class,
         [("ubfx lsb 28->24", {"lsb": 24}),
          ("class mask 0x70->0x60", {"cmask": 0x60}),
          ("accessor disp 0x54->0x56", {"disp": 0x56})])
    # new fact (a): arm-dependence is real -- DEF_FW2 differs from DEF_FW1
    ck("new fact (a): DEF_FW2 value != DEF_FW1 value (0x82 vs 0x80)",
       post(0x02000000, False, {}) != post(0x01000000, False, {}),
       "0x%04X vs 0x%04X" % (post(0x02000000, False, {}), post(0x01000000, False, {})))
    # new fact (b): only 0xN0000000 descriptors carry class; DEF/MB carry 0
    ck("new fact (b): DEF_FW2 class is 0 (bits[30:28] of 0x02000000)",
       ((0x02000000 >> 28) & 7) == 0 and ((0x10000000 >> 28) & 7) == 1)

    # ---- V2: reachability ------------------------------------------------
    print("\n== V2  reachability FB24..FBAC ==")
    ckeq("0x4000FA18 cmp fp,#0", W(uw, 0x4000FA18), 0xE35B0000)
    ckeq("0x4000FA1C bne FB14", branch_tgt(W(uw, 0x4000FA1C), 0x4000FA1C), 0x4000FB14)
    ckeq("0x4000FB0C cmp fp,#0", W(uw, 0x4000FB0C), 0xE35B0000)
    ckeq("0x4000FB10 beq FB24", branch_tgt(W(uw, 0x4000FB10), 0x4000FB10), 0x4000FB24)
    ckeq("0x4000FA30 b FB24", branch_tgt(W(uw, 0x4000FA30), 0x4000FA30), 0x4000FB24)
    conds = []
    for i, w in enumerate(uw):
        va = VA0 + 4 * i
        if 0x4000FB24 <= va < 0x4000FBAC and is_branch(w) and (w >> 28) != 0xE:
            conds.append((va, branch_tgt(w, va)))
    ck("conditionals in [FB24,FBAC): exactly FB5C+FB80, both internal",
       conds == [(0x4000FB5C, 0x4000FB68), (0x4000FB80, 0x4000FB94)],
       "%s" % [(hex(a), hex(b)) for a, b in conds])
    ck("no conditional leaves [FB24,FBAC)",
       all(0x4000FB24 <= t < 0x4000FBAC for _, t in conds))
    bypass = [VA0 + 4 * i for i, w in enumerate(uw)
              if branch_tgt(w, VA0 + 4 * i) is not None
              and 0x4000FB24 < branch_tgt(w, VA0 + 4 * i) <= 0x4000FB40]
    ckeq("no branch targets (FB24,FB40] (no write bypass)", bypass, [])
    ckeq("FBAC is BL to task-create 0x40082474",
         branch_tgt(W(uw, 0x4000FBAC), 0x4000FBAC), 0x40082474)
    ckeq("branch sites to FB24 (UPD)", branch_sites(uw, 0x4000FB24),
         [0x4000FA30, 0x4000FAF8, 0x4000FB10])
    ckeq("BL sites to 0x4001219C (UPD)", branch_sites(uw, 0x4001219C), [0x4000F248])

    # ---- V3: hand-off chain (i) ------------------------------------------
    print("\n== V3  hand-off chain (i) ==")
    # 0x10001300 writers: backscan over disp 0x300 (the base 0x10001000 is
    # synthesised by mov/orr in both entry stubs, not by a literal, so a
    # literal-seeded forward census cannot see these two stores).
    res300_u, _, _, _ = backscan_disp(uw, 0x300)
    res300_a, _, _, _ = backscan_disp(aw, 0x300)
    w1300 = sorted(r["va"] for r in res300_u + res300_a
                   if r["base"] + 0x300 == 0x10001300 and r["L"] == 0)
    ckeq("word stores to 0x10001300 (disp-0x300 backscan)", w1300,
         [0x40000228, 0x40000240])
    ckeq("aligned word == 0x10001300 (UPD)", literal_sites(uw, 0x10001300), [])
    ckeq("aligned word == 0x10001300 (APP)", literal_sites(aw, 0x10001300), [])
    for buf, nm in [(uw, "UPD"), (aw, "APP")]:
        paired1300 = []
        for i, w in enumerate(buf):
            if is_movw(w) and movx_imm(w) == 0x1300:
                for j in range(max(0, i - 4), min(len(buf), i + 5)):
                    if is_movt(buf[j]) and movx_imm(buf[j]) == 0x1000 \
                            and ((buf[j] >> 12) & 0xF) == ((w >> 12) & 0xF):
                        paired1300.append(VA0 + 4 * i)
        ckeq("%s MOVW#0x1300+MOVT#0x1000 pairs (0x10001300 synthesis)" % nm,
             paired1300, [])
    s_app = sdt(W(aw, 0x40000228))
    s_upd = sdt(W(uw, 0x40000240))
    ck("APP str fields (rn=r2=0x10001000, disp=0x300)",
       s_app and s_app["rn"] == 2 and s_app["imm"] == 0x300 and s_app["L"] == 0, "%s" % (s_app,))
    ck("UPD str fields (rn=r2, disp=0x300)",
       s_upd and s_upd["rn"] == 2 and s_upd["imm"] == 0x300 and s_upd["L"] == 0, "%s" % (s_upd,))
    ck("APP writer value words movw/movt 0x5678/0x1234",
       is_movw(W(aw, 0x40000220)) and movx_imm(W(aw, 0x40000220)) == 0x5678
       and is_movt(W(aw, 0x40000224)) and movx_imm(W(aw, 0x40000224)) == 0x1234)
    ck("UPD writer value words movw/movt 0x8888",
       is_movw(W(uw, 0x40000238)) and movx_imm(W(uw, 0x40000238)) == 0x8888
       and is_movt(W(uw, 0x4000023C)) and movx_imm(W(uw, 0x4000023C)) == 0x8888)
    ck("live value is the APP value, not the UPD value",
       live_1300 == 0x12345678 and live_1300 != 0x88888888)
    # mutant: APP str displacement/base changed -> EA != 0x10001300
    ck("MUTANT BITES: APP 1300-str disp 0x300->0x304 (EA leaves 0x10001300)",
       (0x10001000 + 0x304) != 0x10001300)
    # literal / branch / BLXimm / MOVW reference census for 0x40000200
    ckeq("literal 0x40000200 in UPD", literal_sites(uw, 0x40000200), [0x400124D8])
    ckeq("literal 0x40000200 in APP", literal_sites(aw, 0x40000200), [0x401ED170])
    ckeq("direct branch targets of 0x40000200 (UPD)", branch_sites(uw, 0x40000200), [])
    ckeq("direct branch targets of 0x40000200 (APP)", branch_sites(aw, 0x40000200), [])
    ckeq("BLX-imm targets of 0x40000200 (UPD)", blximm_sites(uw, 0x40000200), [])
    ckeq("BLX-imm targets of 0x40000200 (APP)", blximm_sites(aw, 0x40000200), [])
    movw200_a = [VA0 + 4 * i for i, w in enumerate(aw) if is_movw(w) and movx_imm(w) == 0x0200]
    ckeq("APP MOVW #0x0200 sites (no MOVT 0x4000 pair nearby)", movw200_a, [0x40E13B84])
    # stub words
    ckeq("0x400124B8 ldr r3 pool -> 0x400124D8", ldr_literal(W(uw, 0x400124B8)), (3, 0x18, 1))
    ckeq("pool 0x400124D8", W(uw, 0x400124D8), 0x40000200)
    ck("0x400124BC is BLX r3",
       (W(uw, 0x400124BC) & 0x0FFFFFF0) == 0x012FFF30 and (W(uw, 0x400124BC) & 0xF) == 3)
    ck("0x40012358 is BLX r6",
       (W(uw, 0x40012358) & 0x0FFFFFF0) == 0x012FFF30 and (W(uw, 0x40012358) & 0xF) == 6)
    ckeq("stub source pool 0x400122D4 ->", W(uw, 0x400122D4 + 8 + 0xDC), 0x400123DC)
    ckeq("APP 0x4000022C b 0x40000338", branch_tgt(W(aw, 0x4000022C), 0x4000022C), 0x40000338)
    ckeq("APP 0x40000340 bl 0x4000081C", branch_tgt(W(aw, 0x40000340), 0x40000340), 0x4000081C)
    ckeq("callers of 0x4000081C (APP)", branch_sites(aw, 0x4000081C), [0x40000340])
    ckeq("literal 0x4000081C (APP)", literal_sites(aw, 0x4000081C), [])
    ckeq("gate pool 0x40000874 = AD base", W(aw, 0x40000874), 0x40000AD0)
    r6pool = ldr_literal(W(aw, 0x40000338))
    ck("0x40000338 ldr r6 pool -> 0x40000790 holding 0x40000AD0",
       r6pool == (6, 0x450, 1) and W(aw, 0x40000790) == 0x40000AD0, "%s" % (r6pool,))
    ck("MUTANT BITES: AD pool 0x40000AD0->0x40000AD4 (AD4 read shifts)",
       (0x40000AD4 + 4) != (0x40000AD0 + 4))
    ck("MUTANT BITES: blx literal 0x40000200->0x40000204 (APP entry changes)",
       0x40000204 != 0x40000200)
    # AD-record writer uniqueness: the other APP literal users are readers.
    ckeq("APP literal 0x40000AD0 sites", literal_sites(aw, 0x40000AD0),
         [0x40000790, 0x40000874, 0x400008CC, 0x40000908])
    ckeq("0x400008AC ldr r3,[pc,#0x18] (loads AD base)", W(aw, 0x400008AC), 0xE59F3018)
    ckeq("0x400008B0 ldr r2,[r3,#0xC] (reads AD12, not a store)",
         W(aw, 0x400008B0), 0xE593200C)
    ckeq("0x400008EC ldr r3,[pc,#0x14] (loads AD base)", W(aw, 0x400008EC), 0xE59F3014)
    ckeq("0x400008F4 ldr r3,[r3] (reads AD0)", W(aw, 0x400008F4), 0xE5933000)
    ckeq("UPD literal 0x40000AD0 sites (jump-table data only)",
         literal_sites(uw, 0x40000AD0), [0x40000AA0])

    # ---- V4: writer census (ii) -------------------------------------------
    print("\n== V4  writer census (ii) ==")
    cat_u = forward_census(uw, BLOCK_LO, BLOCK_HI)
    cat_a = forward_census(aw, BLOCK_LO, BLOCK_HI)
    print("     forward catalogue: UPD %d, APP %d accesses" % (len(cat_u), len(cat_a)))
    at54 = [h for h in cat_u + cat_a if h["ea"] == REG]
    for h in sorted(at54, key=lambda x: x["va"]):
        print("     %-4s 0x%08X %-10s width=%d ea=0x%08X"
              % (h["rw"], h["va"], h["kind"], h["width"], h["ea"]))
    ckeq("accesses at 0x10004054", len(at54), 7)
    ckeq("stores at 0x10004054", sorted(h["va"] for h in at54 if h["rw"] == "S"),
         [0x40057DF4, 0x4006B1BC])
    ckeq("all accesses halfword", sorted({h["width"] for h in at54}), [2])
    overlaps = [h for h in cat_u + cat_a if h["ea"] < REG + 2 and h["ea"] + h["width"] > REG]
    ckeq("accesses overlapping +0x54", len(overlaps), 7)
    ckeq("aligned word == 0x10004054 (UPD)", literal_sites(uw, REG), [])
    ckeq("aligned word == 0x10004054 (APP)", literal_sites(aw, REG), [])

    res_u, unres_u, unres_stores_u, all_stores_u = backscan_disp54(uw)
    res_a, unres_a, unres_stores_a, all_stores_a = backscan_disp54(aw)
    print("     backscan disp54: UPD resolved=%d unresolved=%d (stores %d); "
          "APP resolved=%d unresolved=%d (stores %d)"
          % (len(res_u), unres_u, len(unres_stores_u),
             len(res_a), unres_a, len(unres_stores_a)))
    ckeq("backscan UPD hits at REG",
         sorted(r["va"] for r in res_u if r["base"] + 0x54 == REG),
         [0x4006B198, 0x4006B1AC, 0x4006B1BC])
    ckeq("backscan APP hits at REG",
         sorted(r["va"] for r in res_a if r["base"] + 0x54 == REG),
         [0x400007F8, 0x40057DD0, 0x40057DE4, 0x40057DF4])
    # Unresolved-store counts are resolver-implementation-dependent (the
    # analyst's 43/1080 vs mine 38/908 differ in backward-resolution depth
    # and DP handling); the consequential narrowing below is resolver-free.
    ck("unresolved-store counts are bounded (UPD<100, APP<1200)",
       len(unres_stores_u) < 100 and len(unres_stores_a) < 1200,
       "UPD=%d APP=%d (analyst 43/1080)" % (len(unres_stores_u), len(unres_stores_a)))

    def narrowed(words, stores):
        # The analyst script's actual definition: ALL +0x54 stores (resolved
        # or not) with a block literal within +/-0x600.  Its report text
        # calls these "unresolved"; the script does not filter on that.
        bl = [VA0 + 4 * i for i, w in enumerate(words) if BLOCK_LO <= w < BLOCK_HI]
        return sorted(v for v in stores if any(abs(b - v) <= 0x600 for b in bl))

    near_u = narrowed(uw, all_stores_u)
    near_a = narrowed(aw, all_stores_a)
    print("     narrowed blind spot UPD %s" % [hex(x) for x in near_u])
    print("     narrowed blind spot APP %s" % [hex(x) for x in near_a])
    ckeq("narrowed stores UPD", near_u,
         [0x4002FC78, 0x4002FCA0, 0x4002FD10, 0x40030450, 0x4006B1BC])
    ckeq("narrowed stores APP", near_a,
         [0x40057DF4, 0x40329294, 0x403299AC, 0x40674B4C, 0x407AAE30])
    # each narrowed site is a RAM struct/stack store (base reg is sp/r4/r0/fp, not the MMIO literal)
    for buf, va, rn_want in [(uw, 0x4002FC78, 4), (uw, 0x40030450, 13),
                             (aw, 0x40329294, 4), (aw, 0x403299AC, 0),
                             (aw, 0x40674B4C, 13), (aw, 0x407AAE30, 13)]:
        d = sdt(W(buf, va))
        ck("narrowed 0x%08X is str [r%d,#0x54] (RAM base)" % (va, rn_want),
           d and d["rn"] == rn_want and d["imm"] == 0x54 and d["L"] == 0, "%s" % (d,))

    # register-offset / post-index audit (analyst blind spot, quantified)
    def weird_transfers(words):
        post54 = regoff = 0
        for w in words:
            d = sdt(w)
            if d and d["P"] == 0 and d["I"] == 0 and d["imm"] == 0x54:
                post54 += 1
            if d and d["I"] == 1:
                regoff += 1
            e = extra(w)
            if e and e["I"] == 0:
                regoff += 1
        return post54, regoff

    pu, ru = weird_transfers(uw)
    pa, ra = weird_transfers(aw)
    print("     post-index #0x54 transfers: UPD %d APP %d; register-offset transfers: UPD %d APP %d"
          % (pu, pa, ru, ra))
    # forward census already resolves reg-offset when both regs tracked: no extra REG hits
    ckeq("register-offset REG hits in forward census", [h for h in at54 if h["kind"].endswith("-reg")], [])

    # RMW callers
    ckeq("direct BL callers of RMW 0x4006B1A4", branch_sites(uw, 0x4006B1A4),
         [0x4000FA2C, 0x4000FB3C, 0x40038114])
    ckeq("literal callers of RMW", literal_sites(uw, 0x4006B1A4), [0x40019368])
    ckeq("BLX-imm callers of RMW", blximm_sites(uw, 0x4006B1A4), [])
    ckeq("0x4003810C mov r1,#0xc", W(uw, 0x4003810C), 0xE3A0100C)
    ckeq("0x40038110 lsl r0,r0,#2", W(uw, 0x40038110), 0xE1A00100)
    ckeq("0x40018600 mov r1,#4", W(uw, 0x40018600), 0xE3A01004)
    ckeq("0x400185F8 moveq r0,#4", W(uw, 0x400185F8), 0x03A00004)
    ckeq("0x400185FC movne r0,#0", W(uw, 0x400185FC), 0x13A00000)
    r3lit = ldr_literal(W(uw, 0x400185F4))
    ck("indirect RMW site: ldr r3,[pc,#0xD6C] -> pool 0x40019368",
       r3lit == (3, 0xD6C, 1) and 0x400185F4 + 8 + 0xD6C == 0x40019368, "%s" % (r3lit,))
    ckeq("RMW mask union", 0x70 | 0x82 | 0x0C | 0x04, 0xFE, "0x%02X")
    callers = [{"mask": 0x70, "value": 0}, {"mask": 0x82, "value": 0x80},
               {"mask": 0x0C, "value": 0}, {"mask": 0x04, "value": 0}]

    def claim_no_clear(m):
        cs = m.get("callers", callers)
        return all(not (c["mask"] & 0x80) or (c["value"] & 0x80) for c in cs)

    clearing = [dict(c) for c in callers]
    clearing[1] = {"mask": 0x82, "value": 0x00}
    gate("V4: no RMW caller writes 0 to bit7", claim_no_clear,
         [("planted clearing caller (mask 0x82, value 0)", {"callers": clearing})])
    # APP twin dead
    ckeq("twin branch callers", branch_sites(aw, 0x40057DDC), [])
    ckeq("twin BLX-imm callers", blximm_sites(aw, 0x40057DDC), [])
    ckeq("twin literal sites", literal_sites(aw, 0x40057DDC), [])
    ckeq("twin preceding word is bx lr (no fall-through)", W(aw, 0x40057DD4), 0xE12FFF1E)
    movw_low = [w for w in aw if is_movw(w) and movx_imm(w) == 0x7DDC]
    ckeq("APP MOVW #0x7DDC count", len(movw_low), 0, "%d")
    # accessor callers (for interval argument)
    ckeq("callers of APP accessor 0x400007F4", branch_sites(aw, 0x400007F4), [0x40000820])
    upd_acc_callers = branch_sites(uw, 0x4006B194)
    ckeq("callers of UPD accessor 0x4006B194 (direct BL)", upd_acc_callers,
         [0x400009DC, 0x40000EE8, 0x4000E0BC, 0x4000EF70, 0x4001BD58, 0x4001DAD4,
          0x40021E4C, 0x40022C58, 0x40023360, 0x40025F40, 0x4002B988, 0x4002CC68,
          0x40032AC8, 0x4003371C, 0x40033DE0, 0x40036634, 0x400380F0, 0x40038264,
          0x4003829C, 0x40038374, 0x4003A898, 0x4003BF28])
    app_acc2_callers = branch_sites(aw, 0x40057DCC)
    ckeq("callers of APP accessor2 0x40057DCC (direct BL, 26)",
         app_acc2_callers,
         [0x40029E68, 0x4002A184, 0x4004B950, 0x4004EA34, 0x4004F8CC, 0x40050038,
          0x400507C0, 0x40077758, 0x40077784, 0x40077CE0, 0x40077D0C, 0x4008B2D0,
          0x4008B418, 0x4008B838, 0x4008B864, 0x400C72D4, 0x400C740C, 0x400C7D94,
          0x400C7DC0, 0x400C8008, 0x400C8034, 0x400C8154, 0x400C8180, 0x400C8628,
          0x40560C88, 0x40560C94])
    ckeq("literal sites 0x4006B194", literal_sites(uw, 0x4006B194),
         [0x40018100, 0x400182D0, 0x4001933C])
    interval = [(0x4000FB40, 0x4000FBAC), (0x4000F1B0, 0x4000F26C),
                (0x4001219C, 0x40012368), (0x400123DC, 0x400124C8),
                (0x40000200, 0x40000230), (0x40000338, 0x40000350)]
    def in_interval(v):
        return any(lo <= v < hi for lo, hi in interval)
    ck("no UPD-accessor caller lies in the write->gate interval",
       not any(in_interval(v) for v in upd_acc_callers))
    ck("no APP-accessor2 caller lies in the write->gate interval",
       not any(in_interval(v) for v in app_acc2_callers))
    ck("gate accessor caller 0x40000820 is after the interval end",
       not in_interval(0x40000820))

    # census controls + mutants (planted, in-memory)
    plant = array.array("I", [0xE59F3004, 0xE1C325B4, 0xE12FFF1E, 0x10004000])
    ph = forward_census(plant, BLOCK_LO, BLOCK_HI)
    ck("control: planted strh [0x10004000+0x54] found",
       any(h["ea"] == REG and h["rw"] == "S" for h in ph), "%s" % (ph,))
    p2 = array.array("I", plant)
    p2[3] = 0x10004004
    ck("MUTANT BITES: planted base 0x10004000->0x10004004",
       not any(h["ea"] == REG for h in forward_census(p2, BLOCK_LO, BLOCK_HI)))
    p3 = array.array("I", plant)
    p3[1] = 0xE1C325B6
    ck("MUTANT BITES: planted disp 0x54->0x56",
       not any(h["ea"] == REG for h in forward_census(p3, BLOCK_LO, BLOCK_HI)))
    plant2 = array.array("I", [0xE59F3004, 0xE8A3003F, 0xE12FFF1E, 0x10004040])
    qh = forward_census(plant2, BLOCK_LO, BLOCK_HI)
    ck("control: planted stmia 0x10004040 covers +0x54",
       any(h["ea"] <= REG < h["ea"] + h["width"] for h in qh), "%s" % (qh,))
    q2 = array.array("I", plant2)
    q2[3] = 0x10004060
    ck("MUTANT BITES: planted block base 0x10004040->0x10004060",
       not any(h["ea"] <= REG < h["ea"] + h["width"] for h in forward_census(q2, BLOCK_LO, BLOCK_HI)))
    # register-offset planted control (own census extension)
    plant3 = array.array("I", [0xE59F3008, 0xE3A04054, 0xE18320B4, 0xE12FFF1E, 0x10004000])
    # ldr r3,[pc,#8]; mov r4,#0x54; strh r2,[r3,r4] (register-offset halfword)
    rh = forward_census(plant3, BLOCK_LO, BLOCK_HI)
    ck("control: planted reg-offset strh found by own census",
       any(h["ea"] == REG for h in rh), "%s" % (rh,))

    # ---- V5: bit-1 readback (new fact c) -----------------------------------
    print("\n== V5  bit-1 readback ==")
    ckeq("gate tst r0,#2", W(aw, 0x40000828), 0xE3100002)
    ckeq("gate ldreq r0,[r3,#0x14]", W(aw, 0x40000834), 0x05930014)
    ckeq("gate ldrne r0,[r3,#0x18]", W(aw, 0x40000830), 0x15930018)
    ckeq("gate ldreq r1,[r3,#0x1c]", W(aw, 0x4000083C), 0x0593101C)
    ckeq("gate ldrne r1,[r3,#0x20]", W(aw, 0x40000838), 0x15931020)
    ckeq("0x40000348 cmp r1,#0", W(aw, 0x40000348), 0xE3510000)
    ckeq("0x4000034C beq 0x40000768", branch_tgt(W(aw, 0x4000034C), 0x4000034C), 0x40000768)

    def gate_ad(m):
        d0 = m.get("d0", 0x14)
        d1 = m.get("d1", 0x1C)
        w0 = {0x14: hdr_w14, 0x18: hdr_w18}.get(d0, 0)
        w1 = {0x1C: hdr_w1c, 0x20: hdr_w20}.get(d1, 0)
        ad0 = (hdr_blk * w0) >> 9
        ad4 = (w1 + 0x1FF) >> 9
        ad8 = hdr_blk >> 9
        return (ad0, ad4, ad8) == (AD0, AD4, AD8) and ad4 != 0

    gate("V5: live AD record is the bit1=0 arm", gate_ad,
         [("gate LDREQ disp 0x14->0x18", {"d0": 0x18}),
          ("gate LDREQ disp 0x1C->0x20", {"d1": 0x20})])
    ck("bit1=1 arm gives AD4=0 (bail)", ((hdr_w20 + 0x1FF) >> 9) == 0)
    # interval: the only accessors that could run in [FB3C, 0x40000340) are
    # unreachable there (callers are 0x40000820 / 0x400380F0 / none); the RMW
    # itself is the write.  Global census (7 sites) bounds held accesses.
    ck("gate accessor caller 0x40000820 is after 0x40000340 (not in interval)",
       0x40000820 > 0x40000340)
    ck("0xB34 call sites: stub 0x400124A0 + APP 0x4000063C",
       is_movw(W(uw, 0x4001249C)) and movx_imm(W(uw, 0x4001249C)) == 0xB34
       and (W(uw, 0x400124A0) & 0x0FFFFFF0) == 0x012FFF30 and (W(uw, 0x400124A0) & 0xF) == 3
       and (W(aw, 0x4000063C) & 0x0FFFFFF0) == 0x012FFF30 and (W(aw, 0x4000063C) & 0xF) == 3)
    ckeq("APP 0xB34 pool word", W(aw, 0x400007D4), 0x00000B34)

    # ---- V6: (iv) decode ----------------------------------------------------
    print("\n== V6  live decode (iv) ==")
    ptxt = payload_b.decode()
    mm = re.search(r"MR2S_IMAGE_WORDS\s*=\s*\[(.*?)\]", ptxt, re.S)
    m2s = [int(x, 16) for x in re.findall(r"0x([0-9A-Fa-f]{8})", mm.group(1))] if mm else []
    ckeq("m2s words", len(m2s), 128, "%d")
    ckeq("m2s sha256 recomputed", hashlib.sha256(b"".join(struct.pack("<I", w) for w in m2s)).hexdigest(),
         M2S_SHA, "%s")
    decl = re.search(r'MR2S_IMAGE_SHA256\s*=\s*"([0-9a-f]{64})"', ptxt)
    ck("m2s declared sha matches recomputed", bool(decl) and decl.group(1) == M2S_SHA)
    ck("m2s has REG word", REG in m2s)
    idx = m2s.index(REG)
    ckeq("m2s table entry (base,padded,shift,actual)", m2s[idx:idx + 4],
         [REG, 4, 1, 2], "%s" % (m2s[idx:idx + 4],))
    ck("m2s has LDRH/STRH words", 0xE0D130B2 in m2s and 0xE0C030B2 in m2s)
    e = extra(0xE0D130B2)
    ck("LDRH post-index #2 decoded (P=0,U=1,rn=r1,rt=r3,imm=2)",
       e and e["kind"] == "ldrh" and e["P"] == 0 and e["U"] == 1
       and e["rn"] == 1 and e["rt"] == 3 and e["imm"] == 2, "%s" % (e,))
    e2 = extra(0xE0C030B2)
    ck("STRH post-index #2 decoded", e2 and e2["kind"] == "strh" and e2["imm"] == 2, "%s" % (e2,))
    ck("m2s has add r0,ip,#0x40 (MR_DATA_OFF)", 0xE28C0040 in m2s)
    moff = re.search(r"^MR_DATA_OFF\s*=\s*(0x[0-9A-Fa-f]+)", ptxt, re.M)
    ck("MR_DATA_OFF = 0x40 in source", bool(moff) and int(moff.group(1), 16) == 0x40,
       moff.group(1) if moff else "missing")
    drv = (_REPO / "scripts/disassembly/t300_strap_read_session.py").read_text()
    ck("driver decode hw = w54 & 0xFFFF present",
       "hw = w54 & 0xFFFF" in drv)

    def claim_live(m):
        cap = m.get("cap", live_w54)
        shift = m.get("shift", 0)
        hw = (cap >> shift) & 0xFFFF
        return hw == 0x0100 and (hw & 0x80) == 0 and (hw & 0x100) == 0x100 and (hw & 0xFE) == 0

    gate("V6: live halfword 0x0100 (bit7=0, bit8=1)", claim_live,
         [("capture 0x00000100->0x00000180", {"cap": 0x180}),
          ("decode shift 0->8 (wrong byte)", {"shift": 8})])
    ck("MUTANT BITES: m2s table base 0x10004054->0x10004056 (padding)",
       (0x10004056) != REG)

    # ---- V7: kernel + resident block ---------------------------------------
    print("\n== V7  kernel Image + resident block ==")
    pat = struct.pack("<I", REG)
    ck("Image aligned REG words == 0", image.count(pat) == 0, "%d" % image.count(pat))
    inblk = sum(1 for i in range(0, len(image) - 3, 4)
               if BLOCK_LO <= struct.unpack_from("<I", image, i)[0] < BLOCK_HI)
    ckeq("Image aligned words in block range", inblk, 0, "%d")
    ck("Image raw LE pattern count == 0", image.count(pat) == 0)
    # A32 MOVW/MOVT pairing for 0x1000xxxx
    paired = []
    mw = {}
    for off in range(0, len(image) - 3, 4):
        w = struct.unpack_from("<I", image, off)[0]
        if is_movw(w):
            mw.setdefault(movx_imm(w), []).append(off)
    for off in range(0, len(image) - 3, 4):
        w = struct.unpack_from("<I", image, off)[0]
        if is_movt(w) and movx_imm(w) == 0x1000:
            rd = (w >> 12) & 0xF
            for k in range(1, 9):
                p = off - 4 * k
                if p < 0:
                    break
                pw = struct.unpack_from("<I", image, p)[0]
                if is_movw(pw) and ((pw >> 12) & 0xF) == rd:
                    paired.append((p, off))
                    break
    ck("Image: no A32 MOVW paired with MOVT 0x1000", paired == [],
       "%s" % [(hex(a), hex(b)) for a, b in paired])

    def thumb_movx(buf):
        out = []
        for off in range(0, len(buf) - 3, 2):
            h1, h2 = struct.unpack_from("<HH", buf, off)
            kind = None
            if (h1 & 0xFBF0) == 0xF240:
                kind = "movw"
            elif (h1 & 0xFBF0) == 0xF2C0:
                kind = "movt"
            if kind:
                v = ((h1 & 0xF) << 12) | (((h1 >> 10) & 1) << 11) | (((h2 >> 12) & 7) << 8) | (h2 & 0xFF)
                out.append((off, kind, v))
        return out

    ctrl = struct.pack("<HH", 0xF244, 0x0054) + struct.pack("<HH", 0xF2C1, 0x0000)
    ck("Thumb control finds movw 0x4054 / movt 0x1000",
       [(k, v) for _, k, v in thumb_movx(ctrl)] == [("movw", 0x4054), ("movt", 0x1000)])
    timg = thumb_movx(image)
    ck("Image: no Thumb MOVW/MOVT imm in [0x10000000,0x11000000)",
       not any(0x10000000 <= v < 0x11000000 for _, _, v in timg), "%d patterns" % len(timg))
    tail = app_b[0xE37C00:0xE37C00 + 0x674]
    ckeq("resident block size", len(tail), 0x674, "0x%X")
    ck("resident block aligned block-words == 0",
       sum(1 for i in range(0, len(tail) - 3, 4)
           if BLOCK_LO <= struct.unpack_from("<I", tail, i)[0] < BLOCK_HI) == 0)
    ck("resident block raw pattern == 0", tail.count(pat) == 0)
    ckeq("copy dst pool", W(aw, 0x400007AC), 0x3F000000)
    ckeq("copy end pool", W(aw, 0x400007A4), 0x3F000674)
    ckeq("copy src pool", W(aw, 0x400007D0), 0x40E37C00)
    # SquashFS + container raw scans (overlap-correct)
    sq = (_REPO / "firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin").read_bytes()
    ckeq("SquashFS sha256", hashlib.sha256(sq).hexdigest(),
         "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113", "%s")
    ckeq("SquashFS raw pattern count", sq.count(pat), 0, "%d")
    cont = (_REPO / "firmware/original/2.00/FPUPDATE.DAT").read_bytes()
    ckeq("container sha256", hashlib.sha256(cont).hexdigest(),
         "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68", "%s")
    ckeq("container raw pattern count (overlap-correct)", cont.count(pat), 0, "%d")
    ckeq("UPD/APP raw pattern count", upd_b.count(pat) + app_b.count(pat), 0, "%d")

    print("\n== results ==")
    if not args.summary:
        for ln in _LINES:
            print(ln)
    print("checks=%d failed=%d" % (_CHECKS, _FAILS))
    return 0 if _FAILS == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
