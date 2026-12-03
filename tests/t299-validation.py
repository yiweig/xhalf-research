#!/usr/bin/env python3
"""T-299 independent validation — own decoders, own censuses (read-only).

Validates research/disassembly/T-299-strap-block.md (commit c0fdd89) claim by
claim from the pinned primary bytes.  Nothing is written under firmware/;
the zImage is decompressed in memory only; the container is streamed
read-only.  Exit codes: 0 = all checks passed, 1 = a check failed,
2 = missing/mismatched pinned input.

Method (independent of scripts/disassembly/t299_strap_block.py):
  * own A32 field decoders (branches, LDR-literal, MOVW/MOVT, data-proc,
    single/halfword xfers, LDM/STM, LDRD/STRD, BLX-reg) from scratch;
    xhalf.decode_word/branch_target used only as a second decoder where it
    covers the class (agreement is asserted, disagreement fails).
  * own backward sweep (64-instr window, memoised resolve_before with fixed
    hop depth, SP/LR/PC pruned) + own forward literal-base tracker
    (MMIO-window bases only) + textual literal/MOVW scans.
  * own Thumb-2 MOVW/MOVT decoder (with synthetic round-trip controls).
  * capstone used only to cross-check payload mnemonics (small word set).

Usage: python3 -I tests/t299-validation.py [--summary]
"""

from __future__ import annotations

import hashlib
import json
import struct
import sys
import zlib
from array import array
from pathlib import Path

try:
    import capstone  # payload mnemonic cross-check only
except ImportError:  # pragma: no cover
    print("capstone is required for the payload cross-check", file=sys.stderr)
    raise

_HERE = Path(__file__).resolve()
_REPO = _HERE.parents[1]
sys.path.insert(0, str(_REPO / "scripts" / "analysis"))
import xhalf  # noqa: E402  (second decoder / fail-closed slice loading)

# ---------------------------------------------------------------------------
# Pinned inputs
# ---------------------------------------------------------------------------
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
UPD_SIZE = 666_112
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 14_910_464
ZIMG_SHA = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
ZIMG_SIZE = 2_084_976
ZIMG_GZIP_OFF = 0x3193
IMAGE_SHA = "d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87"
IMAGE_SIZE = 3_486_368
IMAGE_BASE = 0x90008000
CONTAINER_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
CONTAINER = _REPO / "firmware" / "original" / "2.00" / "FPUPDATE.DAT"
INDEX_SHA = "323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5"
INDEX = _REPO / "research" / "tooling" / "firmware-2.00-app-index.json"

VA = 0x40000000
STRAP_LO, STRAP_HI = 0x100040B4, 0x100040C4
W54_LO, W54_HI = 0x10004054, 0x10004056
GATE_LO, GATE_HI = 0x10001300, 0x10001304
STOR_LO, STOR_HI = 0x10004000, 0x10004100
GLOB_LO, GLOB_HI = 0x10001000, 0x10001100
RO_START = 0x9021C000

CHECKS: list[tuple[str, bool, str]] = []


def ck(cid: str, cond: bool, detail: str = "") -> bool:
    CHECKS.append((cid, bool(cond), detail))
    return bool(cond)


# ---------------------------------------------------------------------------
# Own helpers / decoders (A32)
# ---------------------------------------------------------------------------
def ror32(v: int, n: int) -> int:
    n &= 31
    return ((v >> n) | (v << (32 - n))) & 0xFFFFFFFF if n else v & 0xFFFFFFFF


def rd_reg(w: int) -> int:
    return (w >> 12) & 0xF


def rn_reg(w: int) -> int:
    return (w >> 16) & 0xF


def dp_opcode(w: int) -> int:
    return (w >> 21) & 0xF


def is_dp_imm(w: int) -> bool:
    return ((w >> 28) & 0xF) != 0xF and ((w >> 25) & 7) == 1


def is_dp_reg(w: int) -> bool:
    return ((w >> 28) & 0xF) != 0xF and ((w >> 25) & 7) == 0 and ((w >> 4) & 1) == 0


def dp_imm_value(w: int) -> int:
    return ror32(w & 0xFF, ((w >> 8) & 0xF) * 2)


def se26(imm26: int) -> int:
    return imm26 - (1 << 26) if imm26 & (1 << 25) else imm26


def branch_target_own(w: int, va: int) -> int | None:
    """B/BL (cond!=F) and BLX-immediate (cond==F, both H). Own decode."""
    cond = (w >> 28) & 0xF
    if ((w >> 25) & 7) != 5:
        return None
    if cond == 0xF:
        imm = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
    else:
        imm = (w & 0xFFFFFF) << 2
    return (va + 8 + se26(imm)) & 0xFFFFFFFF


def ldr_literal_own(w: int, va: int) -> tuple[int, int] | None:
    """Word LDR-literal (Rt, pool_va). Own decode (cond!=F)."""
    if ((w >> 28) & 0xF) == 0xF:
        return None
    if ((w >> 26) & 3) != 1 or ((w >> 25) & 1) or ((w >> 24) & 1) == 0:
        return None
    if ((w >> 22) & 1) or ((w >> 21) & 1) or ((w >> 20) & 1) == 0:
        return None
    if ((w >> 16) & 0xF) != 0xF:
        return None
    imm = w & 0xFFF
    return (rd_reg(w), va + 8 + (imm if (w >> 23) & 1 else -imm))


def mov16_own(w: int) -> tuple[str, int, int] | None:
    """MOVW/MOVT (kind, Rd, imm16). Own decode."""
    if ((w >> 28) & 0xF) == 0xF or ((w >> 24) & 0xF) != 3:
        return None
    op = (w >> 20) & 0xF
    if op not in (0, 4):
        return None
    return ("movw" if op == 0 else "movt", rd_reg(w), (((w >> 16) & 0xF) << 12) | (w & 0xFFF))


def blx_reg_rm(w: int) -> int | None:
    if (w & 0x0FFFFFF0) == 0x012FFF30:
        return w & 0xF
    return None


def bx_reg_rm(w: int) -> int | None:
    if (w & 0x0FFFFFF0) == 0x012FFF10:
        return w & 0xF
    return None


def is_ldm_stm(w: int) -> bool:
    return ((w >> 28) & 0xF) != 0xF and ((w >> 25) & 7) == 4


def is_ldrd_strd(w: int) -> bool:
    """Extra-space doubleword: 000PUIW0, SH in (10=LDRD, 11=STRD)."""
    if ((w >> 28) & 0xF) == 0xF or ((w >> 25) & 7) != 0:
        return False
    if ((w >> 7) & 1) == 0 or ((w >> 4) & 1) == 0:
        return False
    return ((w >> 20) & 1) == 0 and ((w >> 5) & 3) in (2, 3)


def single_xfer(w: int):
    """Decode single/extra xfer -> dict or None.

    Returns dict(load, mnemonic, rn, rt, offset:int|None, indexed, pc_rel)
    where offset is the immediate displacement for non-indexed forms.
    """
    if ((w >> 28) & 0xF) == 0xF:
        return None
    if ((w >> 26) & 3) == 1:
        i = (w >> 25) & 1
        u = (w >> 23) & 1
        b = (w >> 22) & 1
        l = (w >> 20) & 1
        rn, rt = rn_reg(w), rd_reg(w)
        if i == 0:
            off = (w & 0xFFF) if u else -(w & 0xFFF)
            mn = ("ldr" if l else "str") + ("b" if b else "")
            return dict(load=bool(l), mnemonic=mn, rn=rn, rt=rt,
                        offset=off, indexed=False, pc_rel=(rn == 0xF))
        return dict(load=bool(l), mnemonic=("ldr" if l else "str") + ("b" if b else ""),
                    rn=rn, rt=rt, offset=None, indexed=True, pc_rel=(rn == 0xF))
    if ((w >> 25) & 7) == 0 and ((w >> 7) & 1) == 1 and ((w >> 4) & 1) == 1:
        u = (w >> 23) & 1
        im = (w >> 22) & 1
        l = (w >> 20) & 1
        sh = (w >> 5) & 3
        if sh == 0:
            return None
        rn, rt = rn_reg(w), rd_reg(w)
        if im:
            off = (((w >> 8) & 0xF) << 4) | (w & 0xF)
            off = off if u else -off
            indexed = False
        else:
            off, indexed = None, True
        if sh == 1:
            mn = "ldrh" if l else "strh"
        elif sh == 2:
            mn = "ldrsb" if l else "ldrd"
        else:
            mn = "ldrsh" if l else "strd"
        return dict(load=bool(l) or mn == "ldrd", mnemonic=mn, rn=rn, rt=rt,
                    offset=off, indexed=indexed, pc_rel=(rn == 0xF),
                    double=(mn in ("ldrd", "strd")))
    return None


DP_TEST = (8, 9, 10, 11)  # TST TEQ CMP CMN never write Rd
DP_ALU = (0, 1, 2, 3, 4, 5, 6, 7, 12, 14)  # AND EOR SUB RSB ADD ADC SBC RSC ORR BIC


def writes_reg(w: int, reg: int) -> bool:
    """Conservative: does this word write register `reg`? (own decoder)"""
    if ((w >> 28) & 0xF) == 0xF:
        return (blx_reg_rm(w) is not None or branch_target_own(w, 0) is not None) and reg == 14
    if (is_dp_imm(w) or is_dp_reg(w)):
        if dp_opcode(w) in DP_TEST:
            return False
        return rd_reg(w) == reg
    if ((w >> 25) & 7) == 0 and ((w >> 4) & 1) == 1 and ((w >> 7) & 1) == 1:
        x = single_xfer(w)
        if x is None:
            return False
        if x.get("double"):
            return reg in (x["rt"], (x["rt"] + 1) & 0xF)
        return bool(x["load"]) and x["rt"] == reg
    if ((w >> 26) & 3) == 1:
        x = single_xfer(w)
        return bool(x and x["load"] and x["rt"] == reg)
    if is_ldm_stm(w) and ((w >> 20) & 1):
        return bool((w >> reg) & 1) if reg < 16 else False
    if (w & 0x0FC000F0) == 0x00000090:  # MUL/MLA/MLS
        return rd_reg(w) == reg
    if (w & 0x0FBF0FFF) == 0x010F0000:  # MRS
        return rd_reg(w) == reg
    if blx_reg_rm(w) is not None:
        return reg == 14
    if branch_target_own(w, 0) is not None and ((w >> 24) & 1):
        return reg == 14
    return False


# ---------------------------------------------------------------------------
# Own sweep (backward) + forward literal tracker
# ---------------------------------------------------------------------------
def _w(words, i):
    return words[i]


def resolve_before(words, blob, idx, reg, memo, depth=8):
    """Value of `reg` just before words[idx], or None. Own backward walk."""
    if depth <= 0 or reg in (13, 14, 15):
        return None
    key = (idx, reg)
    if key in memo:
        return memo[key]
    res = None
    j = idx - 1
    lo = max(-1, idx - 49)
    while j > lo:
        w = _w(words, j)
        va = VA + 4 * j
        lit = ldr_literal_own(w, va)
        if lit is not None and lit[0] == reg:
            off = lit[1] - VA
            res = struct.unpack_from("<I", blob, off)[0] if 0 <= off <= len(blob) - 4 else None
            break
        m = mov16_own(w)
        if m is not None and m[1] == reg:
            if m[0] == "movw":
                res = m[2]
            else:
                base = resolve_before(words, blob, j, reg, memo, depth - 1)
                res = None if base is None else (base & 0xFFFF) | (m[2] << 16)
            break
        if is_dp_imm(w) and rd_reg(w) == reg:
            op = dp_opcode(w)
            if op == 13:  # MOV imm
                res = dp_imm_value(w)
                break
            if op == 15:  # MVN imm
                res = (~dp_imm_value(w)) & 0xFFFFFFFF
                break
            if op in DP_ALU and ((w >> 20) & 1) in (0, 1):
                base = resolve_before(words, blob, j, rn_reg(w), memo, depth - 1)
                if base is None:
                    res = None
                else:
                    imm = dp_imm_value(w)
                    res = {"and": base & imm, "eor": base ^ imm,
                           "sub": (base - imm) & 0xFFFFFFFF, "rsb": (imm - base) & 0xFFFFFFFF,
                           "add": (base + imm) & 0xFFFFFFFF, "adc": (base + imm) & 0xFFFFFFFF,
                           "sbc": (base - imm) & 0xFFFFFFFF, "rsc": (imm - base) & 0xFFFFFFFF,
                           "orr": base | imm, "bic": base & (~imm) & 0xFFFFFFFF}[
                        {0: "and", 1: "eor", 2: "sub", 3: "rsb", 4: "add", 5: "adc",
                         6: "sbc", 7: "rsc", 12: "orr", 14: "bic"}[op]]
                    # ADC/SBC ignore carry (approximation only affects odd chains)
                break
        if is_dp_reg(w) and rd_reg(w) == reg and ((w >> 11) & 0x1F) == 0:
            op = dp_opcode(w)
            if op == 13:  # MOV reg (unshifted)
                res = resolve_before(words, blob, j, w & 0xF, memo, depth - 1)
                break
            if op in DP_ALU:
                base = resolve_before(words, blob, j, rn_reg(w), memo, depth - 1)
                src = resolve_before(words, blob, j, w & 0xF, memo, depth - 1)
                if base is None or src is None:
                    res = None
                else:
                    res = {"and": base & src, "eor": base ^ src,
                           "sub": (base - src) & 0xFFFFFFFF, "rsb": (src - base) & 0xFFFFFFFF,
                           "add": (base + src) & 0xFFFFFFFF, "adc": (base + src) & 0xFFFFFFFF,
                           "sbc": (base - src) & 0xFFFFFFFF, "rsc": (src - base) & 0xFFFFFFFF,
                           "orr": base | src, "bic": base & (~src) & 0xFFFFFFFF}[
                        {0: "and", 1: "eor", 2: "sub", 3: "rsb", 4: "add", 5: "adc",
                         6: "sbc", 7: "rsc", 12: "orr", 14: "bic"}[op]]
                break
        if writes_reg(w, reg):
            res = None
            break
        j -= 1
    memo[key] = res
    return res


def _hits(ea, ranges):
    for lo, hi, label in ranges:
        if lo <= ea < hi:
            return label
    return None


def sweep_own(blob, ranges):
    """Path-insensitive backward sweep. Returns (hits, stats).

    hits = (label, va, mnemonic, ea, is_load). Stats count blind spots.
    """
    n = len(blob) // 4
    words = array("I")
    words.frombytes(blob[: n * 4])
    memo: dict = {}
    hits = []
    stats = dict(indexed=0, pc_rel=0, ldm_stm=0, double=0, resolved=0, xfers=0)
    for i in range(n):
        w = words[i]
        if is_ldm_stm(w):
            stats["ldm_stm"] += 1
        if is_ldrd_strd(w):
            stats["double"] += 1
        x = single_xfer(w)
        if x is None:
            continue
        stats["xfers"] += 1
        if x["indexed"]:
            stats["indexed"] += 1
            continue
        if x["pc_rel"]:
            stats["pc_rel"] += 1
            continue
        if x["rn"] in (13, 14, 15):
            continue
        base = resolve_before(words, blob, i, x["rn"], memo)
        if base is None:
            continue
        stats["resolved"] += 1
        ea = (base + x["offset"]) & 0xFFFFFFFF
        label = _hits(ea, ranges)
        if label:
            hits.append((label, VA + 4 * i, x["mnemonic"], ea, bool(x["load"])))
    return hits, stats


def forward_own(blob, ranges):
    """Forward tracker from LDR-literals whose pool value is in the MMIO
    window [0x10000000,0x11000000). Different bias from the backward sweep."""
    n = len(blob) // 4
    words = array("I")
    words.frombytes(blob[: n * 4])
    hits = []
    for i in range(n):
        lit = ldr_literal_own(words[i], VA + 4 * i)
        if lit is None:
            continue
        reg, pool = lit
        off = pool - VA
        if not (0 <= off <= len(blob) - 4):
            continue
        cur = struct.unpack_from("<I", blob, off)[0]
        if not (0x10000000 <= cur < 0x11000000):
            continue
        for j in range(i + 1, min(n, i + 65)):
            w = words[j]
            va = VA + 4 * j
            if branch_target_own(w, va) is not None or blx_reg_rm(w) is not None \
                    or bx_reg_rm(w) is not None:
                break
            x = single_xfer(w)
            if x is not None and x["rn"] == reg and not x["indexed"] and not x["pc_rel"]:
                label = _hits((cur + x["offset"]) & 0xFFFFFFFF, ranges)
                if label:
                    hits.append((label, VA + 4 * j, x["mnemonic"],
                                 (cur + x["offset"]) & 0xFFFFFFFF, bool(x["load"])))
            # update cur when this word redefines reg from a known value
            lit2 = ldr_literal_own(w, va)
            if lit2 is not None and lit2[0] == reg:
                o2 = lit2[1] - VA
                if 0 <= o2 <= len(blob) - 4:
                    cur = struct.unpack_from("<I", blob, o2)[0]
                    continue
                break
            m = mov16_own(w)
            if m is not None and m[1] == reg:
                if m[0] == "movw":
                    cur = m[2]
                else:
                    cur = (cur & 0xFFFF) | (m[2] << 16)
                continue
            if is_dp_imm(w) and rd_reg(w) == reg:
                op = dp_opcode(w)
                if op == 13:
                    cur = dp_imm_value(w)
                    continue
                break
            if writes_reg(w, reg):
                break
    return hits


# ---------------------------------------------------------------------------
# Textual scans (aligned words / byte occurrences / branches / mov16)
# ---------------------------------------------------------------------------
def byte_offsets(blob: bytes, value: int):
    pat = struct.pack("<I", value)
    out, start = [], 0
    while True:
        i = blob.find(pat, start)
        if i < 0:
            return out
        out.append(i)
        start = i + 1


def branch_sites(blob: bytes, target: int, want_link: int | None = None):
    """All (va, word, cond, link) B/BL/BLX-imm sites targeting `target`
    (ALL condition codes — stricter than the original script)."""
    n = len(blob) // 4
    words = array("I")
    words.frombytes(blob[: n * 4])
    out = []
    for i in range(n):
        w = words[i]
        if ((w >> 25) & 7) != 5:
            continue
        t = branch_target_own(w, VA + 4 * i)
        if t == target:
            link = (w >> 24) & 1
            if want_link is None or link == want_link:
                out.append((VA + 4 * i, w, (w >> 28) & 0xF, link))
    return out


def mov16_pairs_window(blob: bytes, lo: int = 0x10000000, hi: int = 0x11000000):
    """MOVW->MOVT pairs (same Rd, <=32B apart) forming [lo,hi)."""
    n = len(blob) // 4
    words = array("I")
    words.frombytes(blob[: n * 4])
    recs = []
    for i in range(n):
        m = mov16_own(words[i])
        if m is not None:
            recs.append((VA + 4 * i, m[0], m[1], m[2]))
    pairs = []
    for va, k, rd, imm in recs:
        if k != "movw":
            continue
        for va2, k2, rd2, imm2 in recs:
            if k2 == "movt" and rd2 == rd and 0 < va2 - va <= 32:
                v = (imm2 << 16) | imm
                if lo <= v < hi:
                    pairs.append((va, va2, v))
    return recs, pairs


# ---------------------------------------------------------------------------
# Thumb-2 MOVW/MOVT (kernel)
# ---------------------------------------------------------------------------
def thumb_mov16(img: bytes, off: int):
    h1 = img[off] | (img[off + 1] << 8)
    if (h1 & 0xFB00) != 0xF200:
        return None
    cls = h1 & 0x00F0
    if cls not in (0x40, 0xC0):
        return None
    h2 = img[off + 2] | (img[off + 3] << 8)
    if h2 & 0x8000:
        return None
    imm = ((h1 & 0xF) << 12) | (((h1 >> 10) & 1) << 11) | (((h2 >> 12) & 7) << 8) | (h2 & 0xFF)
    return ("movw" if cls == 0x40 else "movt", (h2 >> 8) & 0xF, imm)


def thumb_encode(kind: str, rd: int, imm: int):
    """Synthetic encoder for the decoder round-trip control."""
    imm4, i, imm3, imm8 = (imm >> 12) & 0xF, (imm >> 11) & 1, (imm >> 8) & 7, imm & 0xFF
    h1 = 0xF200 | (i << 10) | imm4
    if kind == "movt":
        h1 |= 0x00C0
    else:
        h1 |= 0x0040
    h2 = (imm3 << 12) | (rd << 8) | imm8
    return struct.pack("<HH", h1, h2)


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
def main() -> int:
    summary = "--summary" in sys.argv
    ranges = [(STRAP_LO, STRAP_HI, "strap"), (W54_LO, W54_HI, "w54"),
              (GATE_LO, GATE_HI, "gate"), (STOR_LO, STOR_HI, "stor"),
              (GLOB_LO, GLOB_HI, "glob")]

    # ---- V0 provenance (own hashing + xhalf fail-closed cross-check) --------
    upd = (_REPO / "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin").read_bytes()
    app = (_REPO / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin").read_bytes()
    zimg = (_REPO / "firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin").read_bytes()
    ck("V0.a UPD own size+sha", len(upd) == UPD_SIZE and hashlib.sha256(upd).hexdigest() == UPD_SHA)
    ck("V0.b APP own size+sha", len(app) == APP_SIZE and hashlib.sha256(app).hexdigest() == APP_SHA)
    ck("V0.c zImage own size+sha", len(zimg) == ZIMG_SIZE and hashlib.sha256(zimg).hexdigest() == ZIMG_SHA)
    gz = zimg[ZIMG_GZIP_OFF:]
    d = zlib.decompressobj(31)
    img = d.decompress(gz)
    ck("V0.d gzip magic+eof", gz[:4] == b"\x1f\x8b\x08\x00" and d.eof)
    ck("V0.e Image in-memory size+sha",
       len(img) == IMAGE_SIZE and hashlib.sha256(img).hexdigest() == IMAGE_SHA,
       f"{len(img)}")
    # container streamed hash
    h, n = hashlib.sha256(), 0
    with open(CONTAINER, "rb") as fh:
        while True:
            chunk = fh.read(1 << 22)
            if not chunk:
                break
            h.update(chunk)
            n += len(chunk)
    ck("V0.f container streamed sha", h.hexdigest() == CONTAINER_SHA, f"{n}")
    ck("V0.g APP index pinned", hashlib.sha256(INDEX.read_bytes()).hexdigest() == INDEX_SHA)
    s_upd, s_app = xhalf.load_slice("upd"), xhalf.load_slice("app")
    ck("V0.h xhalf slices agree with own hashes",
       s_upd.sha256 == UPD_SHA and s_app.sha256 == APP_SHA)
    with open(CONTAINER, "rb") as fh:
        chead = fh.read(0x40)

    def wu(va):
        return struct.unpack_from("<I", upd, va - VA)[0]

    def wa(va):
        return struct.unpack_from("<I", app, va - VA)[0]

    def pool_val(blob, va):
        lit = ldr_literal_own(struct.unpack_from("<I", blob, va - VA)[0], va)
        if lit is None:
            return None, None
        off = lit[1] - VA
        return lit, (struct.unpack_from("<I", blob, off)[0] if 0 <= off <= len(blob) - 4 else None)

    def xhalf_agrees(blob_name, va):
        """Second-decoder agreement for classes xhalf covers."""
        blob = upd if blob_name == "upd" else app
        w = struct.unpack_from("<I", blob, va - VA)[0]
        sl = s_upd if blob_name == "upd" else s_app
        try:
            dec = sl.decode_word(va)
        except Exception:
            return False
        mine_b = branch_target_own(w, va)
        if mine_b is not None and dec.target is not None:
            return mine_b == dec.target
        lit = ldr_literal_own(w, va)
        if lit is not None and dec.pool_va is not None:
            return lit[1] == dec.pool_va
        m = mov16_own(w)
        if m is not None and dec.imm16 is not None:
            return m[2] == dec.imm16 and m[1] == dec.rd
        return True  # class only in own decoder; raw-word assert is the check

    # ---- VA stub / dispatch / gate -----------------------------------------
    ck("VA.a pool words [0x400124C8,0x400124DC)",
       [wu(a) for a in range(0x400124C8, 0x400124DC, 4)] ==
       [0x3F00D000, 0x4007E840, 0x4007E8CC, 0x10003000, 0x40000200])
    upd_gate_words = [VA + o for o in byte_offsets(upd, 0x40000200) if o % 4 == 0]
    app_gate_words = [VA + o for o in byte_offsets(app, 0x40000200) if o % 4 == 0]
    ck("VA.b 0x40000200 aligned words: UPD only pool, APP only its pool",
       upd_gate_words == [0x400124D8] and app_gate_words == [0x401ED170],
       f"upd={upd_gate_words} app={app_gate_words}")
    consumers = []
    for va in range(0x400123DC, 0x400124C8, 4):
        lit = ldr_literal_own(wu(va), va)
        if lit is not None:
            consumers.append((va, lit[1]))
    ck("VA.c six LDR-literals in stub+spin, all into its pool",
       len(consumers) == 6 and all(0x400124C8 <= p <= 0x400124D8 for _, p in consumers),
       ";".join(f"{a:#x}->{p:#x}" for a, p in consumers))
    ck("VA.d 0x400124B8 word+pool arithmetic",
       wu(0x400124B8) == 0xE59F3018 and (0x400124B8 + 8 + 0x18) == 0x400124D8
       and (0x400124B8, 0x400124D8) in consumers and xhalf_agrees("upd", 0x400124B8))
    ck("VA.e BLX r3 / BLX r4 / spin words + rm fields",
       wu(0x400124BC) == 0xE12FFF33 and blx_reg_rm(wu(0x400124BC)) == 3
       and wu(0x400124C0) == 0xE12FFF34 and blx_reg_rm(wu(0x400124C0)) == 4
       and wu(0x400124C4) == 0xEAFFFFFE and branch_target_own(wu(0x400124C4), 0x400124C4) == 0x400124C4)
    ck("VA.f guard CMP r4,#0x40000000 (raw + own DP decode)",
       wu(0x400124B0) == 0xE3540101 and dp_opcode(wu(0x400124B0)) == 10
       and rn_reg(wu(0x400124B0)) == 4 and dp_imm_value(wu(0x400124B0)) == 0x40000000
       and ror32(0x01, 2) == 0x40000000)
    ck("VA.g BNE target == 0x400124C0 (skips gate call)",
       wu(0x400124B4) == 0x1A000001 and branch_target_own(wu(0x400124B4), 0x400124B4) == 0x400124C0
       and xhalf_agrees("upd", 0x400124B4))
    ck("VA.h descriptor: pool 0x3F00D000 + ldr r4,[r3,#8] fields",
       pool_val(upd, 0x400123DC)[1] == 0x3F00D000 and xhalf_agrees("upd", 0x400123DC)
       and wu(0x400123E8) == 0xE5934008 and rn_reg(wu(0x400123E8)) == 3
       and rd_reg(wu(0x400123E8)) == 4 and (wu(0x400123E8) & 0xFFF) == 8)
    desc_stores = {0x4001233C: (8, 0), 0x40012340: (5, 4), 0x40012344: (7, 8),
                   0x40012348: (3, 12), 0x40012354: (3, 16)}
    ck("VA.i descriptor stores {a0,a2,a3,..} str [r2,#0/4/8/12/16]",
       all(wu(a) & 0xFFF == off and rd_reg(wu(a)) == rd and rn_reg(wu(a)) == 2
           and ((wu(a) >> 26) & 3) == 1 and ((wu(a) >> 20) & 1) == 0
           for a, (rd, off) in desc_stores.items())
       and wu(0x40012344) == 0xE5827008,  # str r7,[r2,#8]; original label typo E5877008 noted
       ",".join(hex(a) for a, (rd, off) in desc_stores.items()
                if not (wu(a) & 0xFFF == off and rd_reg(wu(a)) == rd and rn_reg(wu(a)) == 2)))
    ck("VA.j thread args -> BL 0x4001219C (raw + branch arithmetic)",
       [wu(a) for a in (0x4000F230, 0x4000F234, 0x4000F238, 0x4000F23C, 0x4000F240,
                        0x4000F244, 0x4000F248)] ==
       [0xE3A03003, 0xE5941004, 0xE5942014, 0xE58D3000, 0xE5940010, 0xE5943018, 0xEB000BD3]
       and branch_target_own(wu(0x4000F248), 0x4000F248) == 0x4001219C
       and xhalf_agrees("upd", 0x4000F248))
    ck("VA.k ctx 0x400A2CB8 + stores (+0/+0x14/+0x18) + entry default",
       pool_val(upd, 0x4000FB2C)[1] == 0x400A2CB8 and xhalf_agrees("upd", 0x4000FB2C)
       and [wu(a) for a in (0x4000FB74, 0x4000FB78, 0x4000FB7C)] == [0xE5864000, 0xE5865014, 0xE5863018]
       and wu(0x4000F278) == 0x03A01101 and wu(0x4000F288) == 0xE58D101C
       and wu(0x4000FB6C) == 0xE59D301C)
    ck("VA.l ctx+4 64KB alloc + str [r1,#4] + thread create 'boot'",
       wu(0x4000F668) == 0xE3A00801 and branch_target_own(wu(0x4000F66C), 0x4000F66C) == 0x4007F6DC
       and wu(0x4000F678) == 0xE5810004
       and branch_target_own(wu(0x4000FBAC), 0x4000FBAC) == 0x40082474
       and wu(0x4000FC68) == 0x4000F1B0 and wu(0x4000FC6C) == 0x400914F0
       and upd[0x914F0:0x914F0 + 5] == b"boot\0")
    ck("VA.m DMA copy: len/src/dst setup + helper pools + BLX r6",
       wu(0x400122C4) == 0xE3A01B02 and dp_imm_value(wu(0x400122C4)) == 0x800
       and pool_val(upd, 0x400122D4)[1] == 0x400123DC and xhalf_agrees("upd", 0x400122D4)
       and pool_val(upd, 0x400122F8)[1] == 0x40068ED0 and wu(0x400122F0) == 0xE3A02B02
       and wu(0x40012358) == 0xE12FFF36 and blx_reg_rm(wu(0x40012358)) == 6
       and pool_val(upd, 0x400122DC)[1] == 0x4007E958 and wu(0x4007E99C) == 0xE3C40101
       and dp_opcode(wu(0x4007E99C)) == 14 and dp_imm_value(wu(0x4007E99C)) == 0x40000000)
    ck("VA.n movw r3,#0x0B34 absolute call (not PC-relative)",
       wu(0x4001249C) == 0xE3003B34 and mov16_own(wu(0x4001249C)) == ("movw", 3, 0x0B34)
       and wu(0x400124A0) == 0xE12FFF33)
    ck("VA.o no branch (any cond) targets 0x40000200 in either slice",
       not branch_sites(upd, 0x40000200) and not branch_sites(app, 0x40000200))
    vec = [branch_target_own(wu(0x40000000 + 4 * i), 0x40000000 + 4 * i) for i in range(8)]
    ck("VA.p vector table exact (own decode; supersedes prose list)",
       vec == [0x40000340, 0x40000248, 0x40000258, 0x40000278, 0x40000288, 0x4000029C, 0x40000304, None],
       str([hex(t) if t else "none" for t in vec]))
    ck("VA.q stub never targeted in place (no branch into stub, sole literal ref)",
       not [t for _, _, _, _ in branch_sites(upd, 0x400123DC)]
       and [VA + o for o in byte_offsets(upd, 0x400123DC) if o % 4 == 0] == [0x400123B8]
       and branch_target_own(wu(0x400009A0), 0x400009A0) == 0x4000F270
       and branch_target_own(wu(0x4000097C), 0x4000097C) == 0x4000F270
       and branch_target_own(wu(0x40009DDC), 0x40009DDC) == 0x4000F270
       and wu(0x40009D98) == 0xE3A04101 and upd[0x8F044:0x8F044 + 9] == b":DEF_FW2\0")
    gate_body = {0x40000200: 0xE3A00201, 0x40000204: 0xE3802A01, 0x40000208: 0xE3A03541,
                 0x4000020C: 0xE3833A01, 0x40000210: 0xE5D31D18, 0x40000214: 0xE3110040,
                 0x40000218: 0x1A000005, 0x4000021C: 0xE5D21304, 0x40000220: 0xE3510000,
                 0x40000224: 0x1A000002, 0x40000228: 0xE3A01004, 0x4000022C: 0xE5C013A0,
                 0x40000230: 0xEAFFFFFC, 0x40000234: 0xE3802A01, 0x40000238: 0xE3081888,
                 0x4000023C: 0xE3481888, 0x40000240: 0xE5821300, 0x40000244: 0xE12FFF1E}
    ck("VA.r gate body 18 words exact",
       all(wu(a) == w for a, w in gate_body.items()))
    ck("VA.s gate auth arms: EAs + branch targets (own decode)",
       dp_imm_value(wu(0x40000208)) == 0x10400000 and (0x10400000 | 0x1000) == 0x10401000
       and branch_target_own(wu(0x40000218), 0x40000218) == 0x40000234
       and branch_target_own(wu(0x40000224), 0x40000224) == 0x40000234
       and branch_target_own(wu(0x40000230), 0x40000230) == 0x40000228
       and mov16_own(wu(0x40000238)) == ("movw", 1, 0x8888)
       and mov16_own(wu(0x4000023C)) == ("movt", 1, 0x8888)
       and wu(0x40000240) == 0xE5821300 and xhalf_agrees("upd", 0x40000238))

    # ---- VB APP stub/gate ---------------------------------------------------
    ck("VB.a APP stub tail + pool exact",
       [wa(a) for a in (0x401ED144, 0x401ED148, 0x401ED14C, 0x401ED150, 0x401ED154, 0x401ED158)] ==
       [0xE3540101, 0x1A000001, 0xE59F301C, 0xE12FFF33, 0xE12FFF34, 0xEAFFFFFE]
       and [wa(a) for a in range(0x401ED15C, 0x401ED174, 4)] ==
       [0x3F00D000, 0x4002A7BC, 0x4002A890, 0x10003000, 0x00000B34, 0x40000200]
       and branch_target_own(wa(0x401ED148), 0x401ED148) == 0x401ED154
       and pool_val(app, 0x401ED14C)[1] == 0x40000200 and xhalf_agrees("app", 0x401ED14C))
    ck("VB.b APP stub not byte-identical to UPD (str vs strh; 0xB34 via ldr)",
       wa(0x401ED0D0) == 0xE5823044 and wu(0x4001243C) == 0xE1C234B4
       and wa(0x401ED130) == 0xE59F3034 and wu(0x4001249C) == 0xE3003B34
       and pool_val(app, 0x401ED070)[1] == 0x3F00D000)
    app_gate = {0x40000200: 0xE3A00201, 0x40000204: 0xE3802A01, 0x40000208: 0xE3803C51,
                0x4000020C: 0xE3A01030, 0x40000210: 0xE5C31004, 0x40000214: 0xE3A0101F,
                0x40000218: 0xE5C01020, 0x4000021C: 0xE5C01021, 0x40000220: 0xE3051678,
                0x40000224: 0xE3411234, 0x40000228: 0xE5821300, 0x4000022C: 0xEA000041}
    ck("VB.c APP gate 12 words + 0x12345678 + b 0x40000338",
       all(wa(a) == w for a, w in app_gate.items())
       and mov16_own(wa(0x40000220)) == ("movw", 1, 0x5678)
       and mov16_own(wa(0x40000224)) == ("movt", 1, 0x1234)
       and branch_target_own(wa(0x4000022C), 0x4000022C) == 0x40000338
       and xhalf_agrees("app", 0x40000220))
    ck("VB.d APP gate continuation reaches 0x10004054 accessor",
       branch_target_own(wa(0x40000340), 0x40000340) == 0x4000081C
       and branch_target_own(wa(0x40000820), 0x40000820) == 0x400007F4)
    ck("VB.e APP stub entry sole aligned literal ref (own copier exists)",
       [VA + o for o in byte_offsets(app, 0x401ED070) if o % 4 == 0] == [0x401EB3F8])

    # ---- VC readers (own censuses) ------------------------------------------
    upd_sweep, upd_stats = sweep_own(upd, ranges)
    app_sweep, app_stats = sweep_own(app, ranges)
    app_fwd = forward_own(app, ranges)
    upd_known = {(0x400009D0, "gate"), (0x4000129C, "gate"),
                 (0x400009EC, "strap"), (0x400009F4, "strap"),
                 (0x40000A00, "strap"), (0x40000A08, "strap"),
                 (0x40000D20, "strap"), (0x40000D24, "strap"),
                 (0x40000F14, "strap"), (0x40000F7C, "strap"),
                 (0x4006B198, "w54"), (0x4006B1AC, "w54"),
                 (0x4006B1BC, "w54")}
    upd_got = {(va, lab) for lab, va, *_ in upd_sweep}
    ck("VC.a UPD control: own sweep finds all 13 hand sites",
       upd_known <= upd_got, "missing=" + str(sorted(f"{v:#x}:{l}" for v, l in upd_known - upd_got)))
    app_all = app_sweep  # backward sweep is the primary APP census
    strap_app = [h for h in app_all if h[0] == "strap"]
    gate_loads = [h for h in app_all if h[0] == "gate" and h[4]]
    gate_stores = [h for h in app_all if h[0] == "gate" and not h[4]]
    w54_app = sorted({(h[1], h[2], h[3]) for h in app_all if h[0] == "w54"})
    ck("VC.b APP strap: zero loads/stores (backward sweep)",
       not strap_app, str(strap_app[:4]))
    ck("VC.c APP gate: zero loads, exactly one store at 0x40000228",
       not gate_loads and [h[1] for h in gate_stores] == [0x40000228],
       f"loads={gate_loads[:2]} stores={[hex(h[1]) for h in gate_stores]}")
    ck("VC.d APP 0x10004054: exactly four sites (documented words)",
       [a for a, *_ in w54_app] == [0x400007F8, 0x40057DD0, 0x40057DE4, 0x40057DF4]
       and [m for _, m, _ in w54_app] == ["ldrh", "ldrh", "ldrh", "strh"],
       str([(hex(a), m) for a, m, _ in w54_app]))
    fwd_w54 = sorted({h[1] for h in app_fwd if h[0] == "w54"})
    fwd_strap = [h for h in app_fwd if h[0] == "strap"]
    ck("VC.e forward tracker agrees on w54, zero strap",
       fwd_w54 == [0x400007F8, 0x40057DD0, 0x40057DE4, 0x40057DF4] and not fwd_strap,
       f"fwd_w54={[hex(x) for x in fwd_w54]}")
    direct_callers = sorted(va for va, _, _, _ in branch_sites(app, 0x40057DCC, want_link=1))
    expect_callers = [0x40029E68, 0x4002A184, 0x4004B950, 0x4004EA34, 0x4004F8CC, 0x40050038,
                      0x400507C0, 0x40077758, 0x40077784, 0x40077CE0, 0x40077D0C, 0x4008B2D0,
                      0x4008B418, 0x4008B838, 0x4008B864, 0x400C72D4, 0x400C740C, 0x400C7D94,
                      0x400C7DC0, 0x400C8008, 0x400C8034, 0x400C8154, 0x400C8180, 0x400C8628,
                      0x40560C88, 0x40560C94]
    ck("VC.f 26 direct BL callers (all-cond scan) exact list",
       direct_callers == expect_callers, f"n={len(direct_callers)}")
    # bit consumption: scan 3 instr after each call for tst/and on r0
    bit_expect = {0x40050038: 1, 0x40077784: None, 0x40077CE0: 1, 0x40077D0C: 1, 0x4008B2D0: 1,
                  0x4008B418: 1, 0x4008B838: 1, 0x4008B864: 1, 0x400C72D4: 1, 0x400C740C: 1,
                  0x400C7D94: 1, 0x400C7DC0: 1, 0x400C8008: 1, 0x400C8034: 1, 0x400C8154: 1,
                  0x400C8180: 1, 0x400C8628: 1, 0x40029E68: 2, 0x4002A184: 2, 0x40560C94: 2,
                  0x4004B950: 4, 0x4004EA34: 4, 0x40560C88: 0x80, 0x400507C0: 0x70, 0x4004F8CC: 0x200}
    def bit_at(caller):
        for k in range(1, 4):
            w = wa(caller + 4 * k)
            if is_dp_imm(w) and dp_opcode(w) in (8, 0) and rn_reg(w) == 0:  # TST/AND(S) r0
                return dp_imm_value(w)
        return None
    bit_ok = all(bit_at(c) == v for c, v in bit_expect.items() if v is not None)
    ck("VC.g caller bit immediates match report table (24 tested, 2 pass-through)",
       bit_ok and wa(0x40077758 + 4) == 0xE1A01005 and wa(0x40077758 + 8) == 0xE1A06000,
       str({hex(c): hex(bit_at(c)) for c in expect_callers if bit_at(c) != bit_expect.get(c)}))
    # indirect callers via literals (report does not claim zero)
    acc_pools = {VA + o for o in byte_offsets(app, 0x40057DCC) if o % 4 == 0}
    indirect = []
    _aw = array("I")
    _aw.frombytes(app[: (len(app) // 4) * 4])
    for i in range(len(_aw)):
        lit = ldr_literal_own(_aw[i], VA + 4 * i)
        if lit is not None and lit[1] in acc_pools:
            if any(j < len(_aw) and blx_reg_rm(_aw[j]) == 3 for j in (i + 1, i + 2)):
                indirect.append(VA + 4 * i)
    ck("VC.h indirect accessor callers via literals (3; total >=29)",
       sorted(indirect) == [0x401EB25C, 0x405EF928, 0x405EFCA0],
       str([hex(x) for x in sorted(indirect)]))
    ck("VC.i write twin 0x40057DDC unreferenced (branches + literals, all-cond)",
       not branch_sites(app, 0x40057DDC)
       and [o for o in byte_offsets(app, 0x40057DDC) if o % 4 == 0] == [])
    # textual literal scans: FULL strap range (original checked a subset).
    # UPD legitimately holds the B9/C1/C4 path-builder literals (VD.e);
    # the zero-claim is APP (all) + UPD (w54/gate only).
    strap_vals = list(range(STRAP_LO, STRAP_HI))
    ck("VC.j no aligned word == strap/w54/gate in APP; none == w54/gate in UPD",
       all(not [o for o in byte_offsets(app, v) if o % 4 == 0] for v in strap_vals + [W54_LO, GATE_LO])
       and all(not [o for o in byte_offsets(upd, v) if o % 4 == 0] for v in [W54_LO, GATE_LO])
       and [VA + o for o in byte_offsets(upd, 0x100040B9) if o % 4 == 0] == [0x40001118]
       and [VA + o for o in byte_offsets(upd, 0x100040C1) if o % 4 == 0] == [0x4000111C]
       and [VA + o for o in byte_offsets(upd, 0x100040C4) if o % 4 == 0] == [0x40001128])
    strap_byte_total = sum(len(byte_offsets(app, v)) for v in strap_vals)
    ck("VC.k byte-occurrence counts (unaligned blind spot quantified)",
       len(byte_offsets(app, GATE_LO)) == 7 and len(byte_offsets(app, W54_LO)) == 0
       and len(byte_offsets(upd, GATE_LO)) == 0 and len(byte_offsets(upd, W54_LO)) == 0
       and all(o % 4 != 0 for v in strap_vals for o in byte_offsets(app, v))
       and strap_byte_total == 26,
       f"app_gate={len(byte_offsets(app, GATE_LO))} strap_byte_total={strap_byte_total}")
    _, app_pairs = mov16_pairs_window(app)
    _, upd_pairs = mov16_pairs_window(upd)
    ck("VC.l MOVW/MOVT window pairs: APP none, UPD only 0x10624DD3 (non-target)",
       app_pairs == [] and upd_pairs == [(0x400800F0, 0x400800F4, 0x10624DD3)],
       f"app={app_pairs[:2]} upd={upd_pairs}")
    # kernel own scan (2-aligned + 4-aligned, full ranges, both pair orders)
    k_targets = [GATE_LO, GATE_LO + 4, W54_LO] + strap_vals
    def k_word_hits(align):
        out = {}
        for off in range(0, len(img) - 3, align):
            v = struct.unpack_from("<I", img, off)[0]
            if v in k_targets:
                out.setdefault(v, []).append(IMAGE_BASE + off)
        return out
    ck("VC.m kernel: no word (4- or 2-aligned) == any target address",
       not k_word_hits(4) and not k_word_hits(2), str(k_word_hits(4)))
    # thumb decoder round-trip controls
    ctrl = all(thumb_mov16(thumb_encode(k, 3, imm), 0) == (k, 3, imm)
               for k, imm in (("movw", 0x5678), ("movw", 0x1300), ("movt", 0x1234), ("movt", 0xFFFF)))
    ck("VC.n thumb decoder synthetic controls", ctrl and thumb_mov16(b"\x00\x00\x00\x00", 0) is None)
    recs = []
    for off in range(0, len(img) - 4, 2):
        r = thumb_mov16(img, off)
        if r is not None:
            recs.append((IMAGE_BASE + off, r[0], r[1], r[2]))
    win = []
    for va, k, rd, imm in recs:
        for va2, k2, rd2, imm2 in recs:
            if rd2 != rd or not (0 < abs(va2 - va) <= 64):
                continue
            if k == "movw" and k2 == "movt" and 0 < va2 - va <= 64:
                v = (imm2 << 16) | imm
                if 0x10000000 <= v < 0x11000000:
                    win.append((va, va2, v))
            if k == "movt" and k2 == "movw" and 0 < va2 - va <= 64:
                v = (imm << 16) | imm2
                if 0x10000000 <= v < 0x11000000:
                    win.append((va2, va, v))
    lows = {0x1300, 0x4054} | {v & 0xFFFF for v in strap_vals}
    ck("VC.o kernel: no MOVW/MOVT pair (either order) in MMIO window; no target low half",
       win == [] and not [r for r in recs if r[3] in lows],
       f"n={len(win)} recs={len(recs)}")
    bases = {}
    for v in (0x10000000, 0x10001000, 0x10400000, 0x10004000):
        hits = [IMAGE_BASE + o for o in byte_offsets(img, v) if o % 4 == 0]
        if hits:
            bases[v] = hits
    ck("VC.p kernel base words all in .rodata; 0x10004000 absent",
       0x10004000 not in bases and all(all(a >= RO_START for a in h) for h in bases.values())
       and len(bases.get(0x10000000, [])) == 11 and len(bases.get(0x10001000, [])) == 5,
       str({hex(k): len(v) for k, v in bases.items()}))
    ck("VC.q rodata bit-mask example at 0x90229114",
       [struct.unpack_from("<I", img, 0x90229114 - IMAGE_BASE + 4 * i)[0] for i in range(4)] ==
       [0x10000000, 0x02000000, 0x00000000, 0x00000080])
    # L1 decode (own field decode of the live values)
    l1 = json.loads((_REPO / "research/captures/l1-map-complete.json").read_text())
    def l1_ok(v, base):
        return ((v >> 20) << 20) == base and (v & 3) == 3 and ((v >> 4) & 1) == 1 \
            and ((v >> 10) & 3) == 1 and ((v >> 15) & 1) == 0 and ((v >> 12) & 7) == 0 \
            and ((v >> 3) & 1) == 0 and ((v >> 2) & 1) == 1 and ((v >> 16) & 1) == 1 \
            and ((v >> 5) & 0xF) == 0
    ck("VC.r L1[0x100..0x104] = Shareable Device, XN/PXN, AP[2:0]=001, identity",
       all(l1_ok(l1[f"0x{i:x}"], i << 20) for i in (0x100, 0x101, 0x102, 0x103, 0x104))
       and [hex(l1[f"0x{i:x}"]) for i in (0x100, 0x104)] == ["0x10010417", "0x10410417"])
    ann = (_REPO / "research/disassembly/T-285-l1-annotation.json").read_text()
    ck("VC.s T-285 annotation carries 0x10010417 + DISC-2 PL0 RW",
       "10010417" in ann.lower() and "PL1 RW / PL0 RW" in ann)

    # ---- VD writers / container / population --------------------------------
    ck("VD.a no store resolves into strap range (either slice, own sweep)",
       not [h for h in upd_sweep if h[0] == "strap" and not h[4]]
       and not [h for h in app_sweep if h[0] == "strap" and not h[4]])
    hdr_words = [struct.unpack_from("<I", chead, o)[0] for o in range(0, 0x40, 4)]
    ck("VD.b container header: magic + 7 fields + trailing zeros, none in strap block",
       chead[:16] == b"SUNP BURN FILE\0\0"
       and hdr_words[4:11] == [0x09E1D16A, 0x000A2C00, 0x000A3C00, 0x08FE3D20,
                                0x082A3D20, 0x09E1C120, 0x09E1CA70]
       and hdr_words[11:] == [0] * 5
       and not any(STOR_LO <= v < STOR_HI for v in hdr_words),
       str([hex(v) for v in hdr_words]))
    with open(CONTAINER, "rb") as fh:
        fh.seek(0x200)
        ck("VD.c embedded UPD/APP/zImage prefixes match slices",
           fh.read(0x20) == upd[:0x20])
        fh.seek(0x8FE3D20)
        ck("VD.c2 embedded APP prefix matches",
           fh.read(0x20) == app[:0x20])
        fh.seek(0x82C3D20)
        ck("VD.c3 embedded zImage prefix matches",
           fh.read(0x20) == zimg[:0x20])
    # streamed container search over key addresses (collect all offsets)
    ckeys = [W54_LO, 0x100040B4, 0x100040B9, 0x100040C1, 0x100040C4, GATE_LO]
    cpats = [(struct.pack("<I", k), k) for k in ckeys]
    chits: dict = {k: [] for k in ckeys}
    CH, OVER = 8 << 20, 3
    prev_end, tail, tail_off = 0, b"", 0
    with open(CONTAINER, "rb") as fh:
        while True:
            chunk = fh.read(CH)
            if not chunk:
                break
            buf = tail + chunk
            for pat, k in cpats:
                start = 0
                while True:
                    i = buf.find(pat, start)
                    if i < 0:
                        break
                    abs_off = tail_off + i
                    if abs_off + 4 > prev_end:
                        chits[k].append(abs_off)
                    start = i + 1
            prev_end += len(chunk)
            if len(buf) > OVER:
                tail_off = prev_end - OVER
                tail = buf[-OVER:]
            else:
                tail = buf
    def in_upd(off):
        return 0x200 <= off < 0xA2C00
    ck("VD.d container: w54/B4 absent; name/ext only UPD pools; gate all unaligned",
       chits[W54_LO] == [] and chits[0x100040B4] == []
       and chits[0x100040B9] == [0x1318] and chits[0x100040C4] == [0x1328]
       and chits[0x100040C1] == [0x131C, 0x9623F52, 0x963481E]
       and len(chits[GATE_LO]) == 13 and all(o % 4 != 0 for o in chits[GATE_LO])
       and in_upd(0x1318) and in_upd(0x131C) and in_upd(0x1328),
       str({hex(k): [hex(x) for x in v] for k, v in chits.items()}))
    ck("VD.e path builder pools B9/C1/C4 (incl. extension bound original omitted)",
       pool_val(upd, 0x40000F0C)[1] == 0x100040B9 and pool_val(upd, 0x40000F10)[1] == 0x100040C1
       and pool_val(upd, 0x40000F70)[1] == 0x100040C1 and pool_val(upd, 0x40000F68)[1] == 0x100040C4
       and wu(0x40000F1C) == 0xE3510000 and branch_target_own(wu(0x40000F24), 0x40000F24) == 0x40000F50
       and branch_target_own(wu(0x40000F44), 0x40000F44) == 0x40000F14
       and [wu(a) for a in (0x40000F94, 0x40000F9C, 0x40000FA4)] == [0xE3A02062, 0xE3A02072, 0xE3A0206E]
       and (0x100040C1 - 0x100040B9) == 8 and (0x100040C4 - 0x100040C1) == 3)

    # ---- VE trustworthy bytes -----------------------------------------------
    def coverage_of(hits):
        cov = set()
        for lab, va, mn, ea, is_load in hits:
            if is_load or lab not in ("stor", "w54"):
                continue
            width = 8 if mn in ("strd",) else 4 if mn == "str" else 2 if mn in ("strh",) else 1
            for b in range(ea - STOR_LO, ea - STOR_LO + width):
                cov.add(b)
        return cov
    cov_u, cov_a = coverage_of(upd_sweep), coverage_of(app_sweep)
    strap_b = set(range(STRAP_LO - STOR_LO, STRAP_HI - STOR_LO))
    ck("VE.a strap bytes uncovered by either slice's stores",
       not (cov_u & strap_b) and not (cov_a & strap_b))
    def gaps(cov):
        out, start = [], None
        for b in range(0x100):
            if b not in cov and start is None:
                start = b
            if b in cov and start is not None:
                out.append((start, b))
                start = None
        if start is not None:
            out.append((start, 0x100))
        return out
    gaps_u, gaps_a = gaps(cov_u), gaps(cov_a)
    ck("VE.b gap maps: [0xAE,0xD0) unwritten in both (incl. strap)",
       (0xAE, 0xD0) in gaps_u and (0xAE, 0xD0) in gaps_a
       and 0x54 in cov_u, f"upd_gaps={gaps_u} app_gaps={gaps_a}")
    w54_stores_u = sorted(h[1] for h in upd_sweep if h[0] == "w54" and not h[4])
    w54_stores_a = sorted(h[1] for h in app_sweep if h[0] == "w54" and not h[4])
    ck("VE.c 0x10004054 stores: UPD 0x4006B1BC only; APP 0x40057DF4 only",
       w54_stores_u == [0x4006B1BC] and w54_stores_a == [0x40057DF4],
       f"upd={w54_stores_u} app={w54_stores_a}")
    rmw_direct = sorted(va for va, _, _, _ in branch_sites(upd, 0x4006B1A4, want_link=1))
    ck("VE.d RMW 0x4006B1A4 callers: 3 direct + 1 indirect (masks 0x70/0x82/0x0C/0x04)",
       rmw_direct == [0x4000FA2C, 0x4000FB3C, 0x40038114]
       and wu(0x4000FA28) == 0xE3A01070 and wu(0x4000FB38) == 0xE3A01082
       and wu(0x4003810C) == 0xE3A0100C and wu(0x40018600) == 0xE3A01004,
      f"direct={[hex(x) for x in rmw_direct]}")
    indirect_rmw = [0x400185F4]
    ck("VE.e indirect RMW caller via literal at 0x400185F4 -> BLX r3 (mask 0x04)",
       pool_val(upd, 0x400185F4)[1] == 0x4006B1A4 and wu(0x40018604) == 0xE12FFF33
       and blx_reg_rm(wu(0x40018604)) == 3)
    gate_stores_u = sorted(h[1] for h in upd_sweep if h[0] == "gate" and not h[4])
    ck("VE.f 0x10001300 writers: UPD 0x40000240, APP 0x40000228 (exactly two)",
       gate_stores_u == [0x40000240] and [h[1] for h in gate_stores] == [0x40000228])
    ck("VE.g UPD is pre-APP (overlap + BSS arithmetic)",
       (0xA2A00 < 0xA2CB8 < 0xE38400) and (0xA3A6C < 0xE38400) and (0x400A2CB8 - VA) < len(app)
       and (0x400A3A6C - VA) < len(app))

    # ---- VF RawCBoot residency ------------------------------------------------
    ck("VF.a RawCBootGet malloc/read/copy/free words + targets",
       wu(0x4001C78C) == 0xE3500005 and wu(0x4001C7EC) == 0xE3A00A01
       and branch_target_own(wu(0x4001C7F0), 0x4001C7F0) == 0x4007F6DC
       and wu(0x4001C824) == 0xE5963000 and wu(0x4001C83C) == 0xE12FFF33
       and wu(0x4001C8C8) == 0xE0000790 and wu(0x4001C904) == 0xE3A02E2A
       and branch_target_own(wu(0x4001C914), 0x4001C914) == 0x400881B4
       and branch_target_own(wu(0x4001C92C), 0x4001C92C) == 0x4007F830)
    ck("VF.b callback base r6 == 0x400A3A6C (pool trace original omitted)",
       pool_val(upd, 0x4001C814)[1] == 0x400A3A6C and xhalf_agrees("upd", 0x4001C814)
       and wu(0x4001C838) == 0xE3A01A01)
    ck("VF.c record geometry 0x40+6*0x2A0==0x1000; copy src idx*0x2A0+0x40",
       (0x40 + 6 * 0x2A0) == 0x1000 and wu(0x4001C910) == 0xE2811040
       and wu(0x4001C908) == 0xE0214792 and wu(0x4001C90C) == 0xE1A00008)
    ck("VF.d NAND registrant: 0x2A0 malloc, RawCBootGet call, free before callback",
       branch_target_own(wu(0x4001BD6C), 0x4001BD6C) == 0x4007F6DC
       and wu(0x4001BD68) == 0xE3A00E2A
       and branch_target_own(wu(0x4001BD84), 0x4001BD84) == 0x4001C78C
       and branch_target_own(wu(0x4001BE30), 0x4001BE30) == 0x4007F830
       and wu(0x4001BE2C) == 0xE1A00004 and wu(0x4001BE44) == 0xE12FFF30
       and 0x4001BE30 < 0x4001BE44)
    ck("VF.e 0x3F000000 shadow: 0x4000B from ctx+4+0x800 (not the record area)",
       wu(0x4000F1F0) == 0xE5941004 and wu(0x4000F1F4) == 0xE3A0043F
       and wu(0x4000F1F8) == 0xE2811B02 and wu(0x4000F1FC) == 0xE3A02901
       and branch_target_own(wu(0x4000F200), 0x4000F200) == 0x400881B4)

    # ---- VG payload load class + admission -------------------------------------
    import importlib.util
    spec = importlib.util.spec_from_file_location("sidc_payload", _REPO / "tools/h12/sidc-payload.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.use_memread_layout_b()
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    def payload_class(words, exec_idx):
        """(own-classifier, capstone) forbidden-class scan over executable words."""
        own_bad, cap_bad = [], []
        for i in exec_idx:
            w = words[i]
            if is_ldm_stm(w) or is_ldrd_strd(w):
                own_bad.append((i, hex(w)))
            try:
                ins = next(md.disasm(struct.pack("<I", w), 0x40000000 + 4 * i))
            except StopIteration:
                cap_bad.append((i, hex(w), "disasm-fail"))
                continue
            mn = ins.mnemonic
            if mn.startswith(("ldm", "stm", "ldrd", "strd")) or mn in ("pop", "push"):
                cap_bad.append((i, hex(w), mn))
        return own_bad, cap_bad
    def packed_sha(words):
        return hashlib.sha256(b"".join(struct.pack("<I", w) for w in words)).hexdigest()
    default_words = list(mod.MR_IMAGE_WORDS)
    ck("VG.a default image (layout-b only) pinned bytes",
       len(default_words) == 93 and packed_sha(default_words) == mod.MR_IMAGE_SHA256)
    # default executable = w0..w84 (w84 is tail ldr pc; w85+ pool/nop)
    own_bad, cap_bad = payload_class(default_words, list(range(85)))
    ck("VG.b default image load class: no LDM/STM/LDRD/STRD (own + capstone)",
       own_bad == [] and cap_bad == [], f"own={own_bad} cap={cap_bad}")
    mod.use_memread_layout_b()
    mod.use_m2_image()
    m2_words = list(mod.MR_IMAGE_WORDS)
    ck("VG.c mode-2 image pinned bytes",
       len(m2_words) == 106 and packed_sha(m2_words) == mod.MR2_IMAGE_SHA256)
    own_bad2, cap_bad2 = payload_class(m2_words, list(range(95)))  # w0..w94 exec, w95+ pool
    ck("VG.d mode-2 image load class: no forbidden class (own + capstone)",
       own_bad2 == [] and cap_bad2 == [], f"own={own_bad2} cap={cap_bad2}")
    # mode-2 copy loop words: post-indexed single LDR/STR
    copy_ldr = single_xfer(m2_words[62])
    copy_str = single_xfer(m2_words[63])
    ck("VG.e mode-2 copy loop is single-register post-indexed LDR/STR",
       m2_words[62] == 0xE4912004 and m2_words[63] == 0xE4802004
       and copy_ldr is not None and copy_ldr["load"] and copy_ldr["offset"] == 4
       and copy_str is not None and not copy_str["load"] and copy_str["offset"] == 4)
    # admission: pool page word + refusal arithmetic (payload + host)
    ck("VG.f mode-2 admission refuses strap addresses (payload + host)",
       m2_words[100] == 0x3F000000 and dp_imm_value(m2_words[35]) == 0x10000
       and mod.MR2_PAGE == 0x3F000000 and mod.MR2_PAGE_LEN == 0x10000 and mod.MR2_MAXLEN == 0x160
       and not strap_admitted(0x10004000) and not strap_admitted(0x10001300)
       and strap_admitted(0x3F000B34),
       "src-0x3F000000 >= 0x10000 -> RES 0xE1")
    mod.use_m2w_image()
    m2w_words = list(mod.MR_IMAGE_WORDS)
    ranges_hex = [(hex(a), hex(b)) for a, b in mod.MR2W_RANGES]
    ck("VG.g m2w image pinned + whitelist excludes strap/gate",
       packed_sha(m2w_words) == mod.MR2W_IMAGE_SHA256
       and not any(a <= 0x10004000 < b or a <= 0x10001300 < b for a, b in mod.MR2W_RANGES)
       and mod.MR2W_IMAGE_LEN == 428,
       str(ranges_hex))
    # m2w table w50..w57 is data between w49 (b copy) and w58 (copy loop);
    # executable = w0..w49 + w58..w95 (tail w94, nop w95, pool w96+)
    own_badw, cap_badw = payload_class(m2w_words, list(range(50)) + list(range(58, 96)))
    ck("VG.h m2w image load class: no forbidden class",
       own_badw == [] and cap_badw == [], f"own={own_badw} cap={cap_badw}")
    ck("VG.i strap read fits mode-2 capacity (0x100B / 0x10B <= 0x160)",
       0x100 <= mod.MR2_MAXLEN and 0x10 <= mod.MR2_MAXLEN)

    # ---- summary --------------------------------------------------------------
    if summary:
        print("== VA stub tail+pool ==")
        print("  pool:", " ".join(f"{wu(a):08x}" for a in range(0x400124C8, 0x400124DC, 4)))
        print("  consumers:", "; ".join(f"{a:#x}->{p:#x}" for a, p in consumers))
        print("== VC APP w54 ==")
        for a, m, ea in w54_app:
            print(f"  {a:#010x} {m} ea={ea:#x}")
        print(f"  direct callers {len(direct_callers)}; indirect {[hex(x) for x in sorted(indirect)]}")
        print(f"  sweep stats APP: {app_stats} UPD: {upd_stats}")
        print("== VE gaps ==")
        print(f"  UPD gaps: {gaps_u}")
        print(f"  APP gaps: {gaps_a}")
        print("== VD container key hits ==")
        for k, v in chits.items():
            print(f"  {k:#010x}: {[hex(x) for x in v]}")
        print("== VG payload ==")
        print(f"  default 93w sha {packed_sha(default_words)[:16]}; "
              f"m2 106w sha {packed_sha(m2_words)[:16]}; m2w 107w sha {packed_sha(m2w_words)[:16]}")

    failed = [c for c in CHECKS if not c[1]]
    for cid, ok, detail in CHECKS:
        if not ok:
            print(f"FAIL {cid}: {detail}")
    print(f"SUMMARY checks={len(CHECKS)} failed={len(failed)}")
    return 1 if failed else 0


def strap_admitted(src: int, ln: int = 0x100) -> bool:
    """Mirror of the mode-2 page check: src in [0x3F000000,0x3F010000) and
    src+ln within the page (unsigned arithmetic as in the payload)."""
    return (src - 0x3F000000) & 0xFFFFFFFF < 0x10000 and (src - 0x3F000000 + ln) & 0xFFFFFFFF <= 0x10000


if __name__ == "__main__":
    sys.exit(main())
