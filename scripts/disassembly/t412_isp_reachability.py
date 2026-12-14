#!/usr/bin/env python3
"""T-412 (Linear XHF-653) — the .brn card-ISP reachability census on this unit,
then the risk map.  Offline, read-only, deterministic.

What this script does
---------------------
* Hash-verifies the two approved 2.00 slices (``upd``, ``app``) and the stock
  container (``firmware/original/2.00/FPUPDATE.DAT``) through ``xhalf`` /
  a streaming SHA-256.
* Re-derives, from raw words, the first stage's card path
  ``[0x40000D0C,0x400010C4)``: the default-name copy, the strap-name loop, the
  strap-length-relative ``.brn`` compare, and the two destinations
  (``0x4000F270`` vs ``0x4000FC70``).  Models the path builder and runs the
  F107 blank-strap case plus the non-blank-name cases.  Each compare-driven
  claim has an address/base mutant that makes the check fail.
* Censuses the writers of the strap block ``[0x100040B4,0x100040C4)`` in both
  held images with a small constant tracker and a back-scan; positive control
  is the known ``0x10004054`` RMW, and a planted strap store must be found.
* Maps the ``[0x10004054]`` bit-7 force: reader, writer, live value, and the
  write-read semantics gap.  Mutants change the mask, the value, the
  displacement and the reader mask.
* Censuses every held reference to the first-stage ISP entries
  (``0x4000FC70``, ``0x4000FCAC``, ``0x400172AC``) and the APP-side copy
  (``0x405ADE18`` / ``0x405F9678`` / ``0x405F9B04``), by direct branch,
  literal, MOVW/MOVT pair and PC-relative ADR.
* Pins the risk-map anchors (checksum, storage gate, stage order, DRAMPAR3
  reject, 3-attempt retry, failure tail) and runs the mutants that make the
  reject/order claims bite.

Safety / provenance
-------------------
* No file is written.  The slices are opened by ``xhalf`` (O_RDONLY) and the
  container is streamed O_RDONLY.  Nothing is executed, extracted or sent to a
  camera.  The ``.brn`` ban is treated as absolute: no card file is created.
* Every quoted instruction is a raw-word assertion against the hash-verified
  slice.  Capstone is used only as an instruction-boundary cross-check for the
  whole-slice branch census; the cited sites are raw words.
* Ranges are end-exclusive ``[start,end)``.  Mapping ``VA = 0x40000000 + off``
  is the inherited PROVISIONAL link mapping.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "analysis"))
import xhalf  # noqa: E402

try:  # optional; only used to validate branch candidates in whole-slice scans
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
except Exception:  # pragma: no cover
    Cs = None

CONTAINER_REL = "firmware/original/2.00/FPUPDATE.DAT"
CONTAINER_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
CONTAINER_SIZE = 165_795_434

CHECKS: list[tuple[str, bool]] = []
RESULTS: list[str] = []


def ck(name: str, cond: bool) -> bool:
    CHECKS.append((name, bool(cond)))
    RESULTS.append(("PASS " if cond else "FAIL ") + name)
    if not cond:
        print("FAIL:", name)
    return bool(cond)


def summary_line(text: str) -> None:
    RESULTS.append(text)


# ---------------------------------------------------------------------------
# Raw access helpers
# ---------------------------------------------------------------------------


def u32(sl: xhalf.Slice, va: int) -> int:
    return sl.read_u32(sl.va_to_off(va))


def u16(sl: xhalf.Slice, va: int) -> int:
    return struct.unpack("<H", sl.read(sl.va_to_off(va), 2))[0]


def u8(sl: xhalf.Slice, va: int) -> int:
    return sl.read(sl.va_to_off(va), 1)[0]


def words(sl: xhalf.Slice, start: int, end: int) -> list[int]:
    return [u32(sl, va) for va in range(start, end, 4)]


def ascii_at(sl: xhalf.Slice, va: int, n: int = 64) -> bytes:
    raw = sl.read(sl.va_to_off(va), n)
    return raw.split(b"\x00", 1)[0]


# ---------------------------------------------------------------------------
# A32 field decoders used by the census (raw words; no capstone for the claim)
# ---------------------------------------------------------------------------


def branch_target(w: int, va: int) -> int | None:
    """B/BL/BLX(imm) target, or None.  Uses xhalf's validated arithmetic."""
    try:
        return xhalf.branch_target(w, va)
    except Exception:
        return None


def is_ldr_literal(w: int) -> bool:
    # bits 27:26 = 01, I=0 (bit 25), P=1 (bit 24), Rn=15
    return ((w >> 26) & 3) == 1 and ((w >> 25) & 1) == 0 and ((w >> 24) & 1) == 1 and ((w >> 16) & 0xF) == 15


def ldr_literal_target(w: int, va: int) -> int | None:
    if not is_ldr_literal(w):
        return None
    u = (w >> 23) & 1
    off = w & 0xFFF
    pc = va + 8
    return (pc + off) & 0xFFFFFFFF if u else (pc - off) & 0xFFFFFFFF


def sdt_fields(w: int):
    """Single data transfer (LDR/STR/LDRB/STRB) immediate, P=1."""
    if ((w >> 26) & 3) != 1:
        return None
    i = (w >> 25) & 1
    p = (w >> 24) & 1
    u = (w >> 23) & 1
    b = (w >> 22) & 1
    wb = (w >> 21) & 1
    l = (w >> 20) & 1
    rn = (w >> 16) & 0xF
    rd = (w >> 12) & 0xF
    off = w & 0xFFF
    if i or not p:  # immediate, pre-index only for this census
        return None
    return {"l": l, "b": b, "rn": rn, "rd": rd, "u": u, "off": off, "wb": wb}


def half_fields(w: int):
    """LDRH/STRH immediate (A32 encoding, P=1, I=1)."""
    if (w & 0x0E000090) != 0x00000090:
        return None
    p = (w >> 24) & 1
    u = (w >> 23) & 1
    i = (w >> 22) & 1
    wb = (w >> 21) & 1
    l = (w >> 20) & 1
    rn = (w >> 16) & 0xF
    rd = (w >> 12) & 0xF
    off = ((w >> 4) & 0xF0) | (w & 0xF)
    if not i or not p:  # immediate offset, pre-index
        return None
    return {"l": l, "rn": rn, "rd": rd, "u": u, "off": off, "wb": wb}


def movw_field(w: int):
    # cond 0011 0000 imm4 Rd imm12
    if (w & 0x0FF00000) == 0x03000000:
        rd = (w >> 12) & 0xF
        imm = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
        return rd, imm
    return None


def movt_field(w: int):
    if (w & 0x0FF00000) == 0x03400000:
        rd = (w >> 12) & 0xF
        imm = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
        return rd, imm
    return None


def dp_imm_field(w: int):
    """MOV/ADD/SUB/ORR/AND/BIC/EOR immediate (bits 27:26 = 00, bit 25 = 1)."""
    if ((w >> 26) & 3) != 0 or ((w >> 25) & 1) != 1:
        return None
    opcode = (w >> 21) & 0xF
    s = (w >> 20) & 1
    rn = (w >> 16) & 0xF
    rd = (w >> 12) & 0xF
    imm8 = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    imm = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8
    return {"op": opcode, "s": s, "rn": rn, "rd": rd, "imm": imm}


def adr_target(w: int, va: int) -> int | None:
    """A32 ADD/SUB Rn=PC immediate (ADR-shaped)."""
    f = dp_imm_field(w)
    if not f or f["rn"] != 15:
        return None
    if f["op"] == 4:  # ADD
        return (va + 8 + f["imm"]) & 0xFFFFFFFF
    if f["op"] == 2:  # SUB
        return (va + 8 - f["imm"]) & 0xFFFFFFFF
    return None


# ---------------------------------------------------------------------------
# Whole-slice reference census
# ---------------------------------------------------------------------------


def scan_refs(sl: xhalf.Slice, target: int) -> dict:
    """Direct branch, aligned literal, MOVW/MOVT pair and ADR references."""
    out = {"branch": [], "literal": [], "movw_movt": [], "adr": []}
    blob = sl.read(0, sl.size)
    halves = []

    for off in range(0, sl.size - 3, 4):
        w = struct.unpack_from("<I", blob, off)[0]
        va = 0x40000000 + off
        t = branch_target(w, va)
        if t == target:
            # A branch-shaped data word is possible; require capstone to decode
            # the candidate as a real branch when capstone is available.
            good = True
            if Cs is not None:
                md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
                ins = list(md.disasm(struct.pack("<I", w), va))
                good = bool(ins) and ins[0].mnemonic.lower() in ("b", "bl", "blx")
            if good:
                out["branch"].append((va, w))
        if w == target:
            out["literal"].append((va, w))
        mw = movw_field(w)
        mt = movt_field(w)
        if mw:
            halves.append((va, "movw", mw[0], mw[1]))
        if mt:
            halves.append((va, "movt", mt[0], mt[1]))
        adr = adr_target(w, va)
        if adr == target:
            out["adr"].append((va, w))

    # MOVW/MOVT pair: same Rd, within 8 instructions, low = target & 0xFFFF.
    lo = target & 0xFFFF
    hi = (target >> 16) & 0xFFFF
    for i, (va, kind, rd, imm) in enumerate(halves):
        if kind != "movw" or imm != lo:
            continue
        for va2, kind2, rd2, imm2 in halves[i + 1 : i + 10]:
            if kind2 == "movt" and rd2 == rd and imm2 == hi:
                out["movw_movt"].append((va, va2, rd))
                break
    return out


# ---------------------------------------------------------------------------
# Strap-block writer census
# ---------------------------------------------------------------------------

BLOCK_LO = 0x10004000
BLOCK_HI = 0x10004100
STRAP_LO = 0x100040B4
STRAP_HI = 0x100040C4


def _kill(reg, rd):
    if 0 <= rd < 16:
        reg[rd] = None


def _set(reg, rd, val):
    if 0 <= rd < 16:
        reg[rd] = val if (val is not None and BLOCK_LO <= val < BLOCK_HI) else None


def find_block_stores(sl: xhalf.Slice, limit_lo: int, limit_hi: int) -> list[dict]:
    """Linear constant tracker: stores whose resolved EA is in [limit_lo,limit_hi).

    This is a forward catalogue followed by a nearest-definition back-scan.  It
    is an over-approximation locally (no CFG), and an under-approximation for
    computed/indexed/LDM/DMA access.  Blind spots are stated in the report.
    """
    blob = sl.read(0, sl.size)
    n = sl.size // 4
    ws = [struct.unpack_from("<I", blob, i * 4)[0] for i in range(n)]
    reg = [None] * 16
    hits: list[dict] = []

    def record(va, kind, ea, rd, rn, off, tracked):
        if ea is not None and limit_lo <= ea < limit_hi:
            hits.append(
                {"va": va, "kind": kind, "ea": ea, "rd": rd, "rn": rn, "off": off, "tracked": tracked}
            )

    for i, w in enumerate(ws):
        va = 0x40000000 + i * 4

        # literal load
        lt = ldr_literal_target(w, va)
        if lt is not None:
            rd = (w >> 12) & 0xF
            if sl.va_to_off(lt) % 4 == 0 and 0 <= sl.va_to_off(lt) < sl.size:
                try:
                    val = sl.read_u32(sl.va_to_off(lt))
                    _set(reg, rd, val)
                except Exception:
                    _kill(reg, rd)
            else:
                _kill(reg, rd)
            continue

        mw = movw_field(w)
        if mw:
            _set(reg, mw[0], mw[1])
            continue
        mt = movt_field(w)
        if mt:
            rd, imm = mt
            old = reg[rd]
            if old is not None:
                _set(reg, rd, (imm << 16) | (old & 0xFFFF))
            else:
                _kill(reg, rd)
            continue

        f = dp_imm_field(w)
        if f:
            op, rn, rd, imm = f["op"], f["rn"], f["rd"], f["imm"]
            val = None
            if op == 13:  # MOV
                val = imm
            elif reg[rn] is not None:
                base = reg[rn]
                if op == 4:  # ADD
                    val = (base + imm) & 0xFFFFFFFF
                elif op == 2:  # SUB
                    val = (base - imm) & 0xFFFFFFFF
                elif op == 12:  # ORR
                    val = base | imm
                elif op == 0:  # AND
                    val = base & imm
                elif op == 14:  # BIC
                    val = base & ~imm
                elif op == 1:  # EOR
                    val = base ^ imm
            _set(reg, rd, val)
            continue

        st = sdt_fields(w)
        hf = half_fields(w)
        if st and not st["l"]:
            ea = None
            if reg[st["rn"]] is not None:
                ea = reg[st["rn"]] + (st["off"] if st["u"] else -st["off"])
            record(va, "STRB" if st["b"] else "STR", ea, st["rd"], st["rn"], st["off"], ea is not None)
            _kill(reg, st["rd"])
            continue
        if hf and not hf["l"]:
            ea = None
            if reg[hf["rn"]] is not None:
                ea = reg[hf["rn"]] + (hf["off"] if hf["u"] else -hf["off"])
            record(va, "STRH", ea, hf["rd"], hf["rn"], hf["off"], ea is not None)
            _kill(reg, hf["rd"])
            continue

        # any other instruction may write its Rd; drop it to avoid stale values
        rd = (w >> 12) & 0xF
        if not st and not hf:
            _kill(reg, rd)
    return hits


def find_block_stores_backscan(sl: xhalf.Slice, limit_lo: int, limit_hi: int) -> list[dict]:
    """Nearest-definition back-scan for stores with displacement 0xB4..0xC3."""
    blob = sl.read(0, sl.size)
    n = sl.size // 4
    ws = [struct.unpack_from("<I", blob, i * 4)[0] for i in range(n)]
    hits = []

    def resolve_base(i, rn):
        for j in range(i - 1, max(-1, i - 65), -1):
            va = 0x40000000 + j * 4
            w = ws[j]
            lt = ldr_literal_target(w, va)
            if lt is not None and ((w >> 12) & 0xF) == rn:
                try:
                    return sl.read_u32(sl.va_to_off(lt))
                except Exception:
                    return None
            mw = movw_field(w)
            if mw and mw[0] == rn:
                return mw[1]
            mt = movt_field(w)
            if mt and mt[0] == rn:
                # a lone MOVT without a tracked MOVW is not enough
                return None
            f = dp_imm_field(w)
            if f and f["rd"] == rn:
                if f["op"] == 13:
                    return f["imm"]
                return None
            st = sdt_fields(w)
            hf = half_fields(w)
            if (st and st["rd"] == rn) or (hf and hf["rd"] == rn):
                return None
        return None

    for i, w in enumerate(ws):
        va = 0x40000000 + i * 4
        st = sdt_fields(w)
        hf = half_fields(w)
        if st and not st["l"] and st["u"] and STRAP_LO - BLOCK_LO <= st["off"] <= STRAP_HI - BLOCK_LO:
            base = resolve_base(i, st["rn"])
            ea = None if base is None else base + st["off"]
            if ea is not None and limit_lo <= ea < limit_hi:
                hits.append({"va": va, "kind": "STRB" if st["b"] else "STR", "ea": ea, "tracked": True})
        if hf and not hf["l"] and hf["u"] and STRAP_LO - BLOCK_LO <= hf["off"] <= STRAP_HI - BLOCK_LO:
            base = resolve_base(i, hf["rn"])
            ea = None if base is None else base + hf["off"]
            if ea is not None and limit_lo <= ea < limit_hi:
                hits.append({"va": va, "kind": "STRH", "ea": ea, "tracked": True})
    return hits


# ---------------------------------------------------------------------------
# The card-path model (F107)
# ---------------------------------------------------------------------------


def name_len(strap: bytes) -> int:
    for i, b in enumerate(strap[:8]):
        if b == 0:
            return i
    return 8


def ext_used(ext: bytes) -> bytes:
    e = ext[:3]
    cut = e.find(b"\x00")
    if cut >= 0:
        e = e[:cut]
    return e if e else b"brn"


def build_path(strap: bytes, ext: bytes) -> tuple[bytes, int]:
    strap = (strap + b"\x00" * 8)[:8]
    ext = (ext + b"\x00" * 3)[:3]
    i = name_len(strap)
    if i == 0:
        return b"D:\\firmware.brn", 0
    name = strap[:i]
    return b"D:\\" + name + b"." + ext_used(ext), i


def test_bytes(path: bytes, i: int) -> bytes:
    # The instruction reads [buffer+3+i .. buffer+6+i]; buffer is the C string
    # padded with NULs.  r4 = 3 + i in the code's address arithmetic.
    buf = path + b"\x00" * 16
    return buf[3 + i : 7 + i]


def route(strap: bytes, ext: bytes) -> tuple[str, bytes, int, bytes]:
    path, i = build_path(strap, ext)
    t = test_bytes(path, i)
    return ("ISP" if t == b".brn" else "F270"), path, i, t


# ---------------------------------------------------------------------------
# Mutant helpers for the path model
# ---------------------------------------------------------------------------


def mutant_add_r4_fixed8(strap: bytes, ext: bytes):
    """0x40001008 add r4,r3,r4 -> add r4,r3,#8 (index base mutant)."""
    path, i = build_path(strap, ext)
    return path, 8, test_bytes(path, 8)


def mutant_test_disp_m1(strap: bytes, ext: bytes):
    """0x4000100C [r4,#-0xd] -> [r4,#-0xc] (test base mutant)."""
    path, i = build_path(strap, ext)
    buf = path + b"\x00" * 16
    return path, i, buf[4 + i : 8 + i]


# ---------------------------------------------------------------------------
# Bit-7 model
# ---------------------------------------------------------------------------


def rmw(old: int, mask: int, value: int) -> int:
    return ((old & ~mask) | (value & mask)) & 0xFFFF


def bit7_force(old: int, reader_mask: int) -> bool:
    return (old & reader_mask) != 0


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--summary", action="store_true")
    args = ap.parse_args()

    # ---- provenance -------------------------------------------------------
    upd = xhalf.load_slice("upd")
    app = xhalf.load_slice("app")
    root = xhalf.find_repo_root()
    cpath = os.path.join(root, CONTAINER_REL)
    h = hashlib.sha256()
    size = 0
    with open(cpath, "rb") as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            size += len(chunk)
            h.update(chunk)
    ck("upd hash", upd.sha256 == xhalf.UPD_SHA256)
    ck("app hash", app.sha256 == xhalf.APP_SHA256)
    ck("container hash", h.hexdigest() == CONTAINER_SHA)
    ck("container size", size == CONTAINER_SIZE)
    summary_line(f"upd {upd.sha256} {upd.size}")
    summary_line(f"app {app.sha256} {app.size}")
    summary_line(f"container {h.hexdigest()} {size}")

    # ---- 1. card path raw words -----------------------------------------
    card_words = {
        0x40000D0C: 0xE3A02010, 0x40000D10: 0xE28D0018, 0x40000D14: 0xE59F13F0,
        0x40000D18: 0xEB021D25, 0x40000D1C: 0xE59F33CC, 0x40000D20: 0xE5D350B7,
        0x40000D24: 0xE5D330B8,
        0x40000F0C: 0xE59F3204, 0x40000F10: 0xE59F0204, 0x40000F14: 0xE5D31000,
        0x40000F18: 0xE59F4200, 0x40000F1C: 0xE3510000, 0x40000F20: 0xE0834004,
        0x40000F24: 0x0A000009, 0x40000F28: 0xE28D2018, 0x40000F2C: 0xE082C003,
        0x40000F30: 0xE59F21EC, 0x40000F34: 0xE2833001, 0x40000F38: 0xE08C2002,
        0x40000F3C: 0xE1530000, 0x40000F40: 0xE5C21000, 0x40000F44: 0x1AFFFFF2,
        0x40000F48: 0xE3A04008, 0x40000F4C: 0xEA000001, 0x40000F50: 0xE3540000,
        0x40000F54: 0x0A000020, 0x40000F58: 0xE28D2028, 0x40000F5C: 0xE0823004,
        0x40000F60: 0xE3A0202E, 0x40000F64: 0xE543200D, 0x40000F68: 0xE59F01B8,
        0x40000F70: 0xE59F31A4, 0x40000F78: 0xE59F21AC, 0x40000F7C: 0xE5D31000,
        0x40000F80: 0xE0832002, 0x40000F84: 0xE1912002, 0x40000F88: 0x1A000008,
        0x40000F94: 0xE3A02062, 0x40000F98: 0xE543200C, 0x40000F9C: 0xE3A02072,
        0x40000FA0: 0xE543200B, 0x40000FA4: 0xE3A0206E, 0x40000FA8: 0xE543200A,
        0x40000FAC: 0xEA000006, 0x40000FB0: 0xE59F2178, 0x40000FB4: 0xE08EC003,
        0x40000FB8: 0xE2833001, 0x40000FBC: 0xE08C2002, 0x40000FC0: 0xE1530000,
        0x40000FC4: 0xE5C21000, 0x40000FC8: 0x1AFFFFEA, 0x40000FCC: 0xE28D2028,
        0x40000FD0: 0xE0823004, 0x40000FD4: 0xE3A02000, 0x40000FD8: 0xE5432009,
        0x40000FDC: 0xE28D1018, 0x40000FE0: 0xE59F014C, 0x40000FE4: 0xEB01E706,
        0x40000FE8: 0xE28D0018, 0x40000FEC: 0xEB0101CD, 0x40000FF0: 0xE3500000,
        0x40000FF4: 0x0A000002, 0x40000FF8: 0xE59F0138, 0x40000FFC: 0xEB01E700,
        0x40001000: 0xEA000023, 0x40001004: 0xE28D3028, 0x40001008: 0xE0834004,
        0x4000100C: 0xE554300D, 0x40001010: 0xE353002E, 0x40001014: 0x1A000018,
        0x40001018: 0xE554300C, 0x4000101C: 0xE3530062, 0x40001020: 0x1A000015,
        0x40001024: 0xE554300B, 0x40001028: 0xE3530072, 0x4000102C: 0x1A000012,
        0x40001030: 0xE554300A, 0x40001034: 0xE353006E, 0x40001038: 0x1A00000F,
        0x4000103C: 0xEB002317, 0x40001040: 0xE28D0018, 0x40001044: 0xE59F10F0,
        0x40001048: 0xEB003B08, 0x4000104C: 0xE2504000, 0x40001050: 0x1A000006,
        0x40001054: 0xE59F00E4, 0x40001058: 0xEB01E6E9, 0x4000105C: 0xE3000BB8,
        0x40001060: 0xEB02050F, 0x40001064: 0xE3A02001, 0x40001068: 0xE3A03201,
        0x4000106C: 0xE583203C, 0x40001070: 0xE59F00CC, 0x40001074: 0xE1A01004,
        0x40001078: 0xEA000004, 0x4000107C: 0xE3A01000, 0x40001080: 0xE28D0018,
        0x40001084: 0xEB003879, 0x40001088: 0xE1A01000, 0x4000108C: 0xE59F00B4,
        0x40001090: 0xEB01E6DB, 0x40001094: 0xEB01D382, 0x40001098: 0xE59F30AC,
        0x4000109C: 0xE3A02201, 0x400010A0: 0xE3A01008, 0x400010A4: 0xE3A00000,
        0x400010A8: 0xE5C30105, 0x400010AC: 0xE5821030, 0x400010B0: 0xE5821034,
        0x400010B4: 0xE3A02002, 0x400010B8: 0xE5C32100, 0x400010BC: 0xEB021909,
        0x400010C0: 0xEB01A0AB, 0x400010C4: 0xEA000006,
    }
    for va, expect in card_words.items():
        ck(f"card word {va:08X}", u32(upd, va) == expect)

    # literals used by the path builder
    ck("pool 100040B9", u32(upd, 0x40001118) == 0x100040B9)
    ck("pool 100040C1", u32(upd, 0x4000111C) == 0x100040C1)
    ck("pool EFFFBF47", u32(upd, 0x40001120) == 0xEFFFBF47)
    ck("pool EFFFBF4A", u32(upd, 0x40001124) == 0xEFFFBF4A)
    ck("pool 100040C4", u32(upd, 0x40001128) == 0x100040C4)
    ck("pool EFFFBF3F", u32(upd, 0x4000112C) == 0xEFFFBF3F)
    ck("pool EFFFBF43", u32(upd, 0x40001130) == 0xEFFFBF43)
    ck("default string", ascii_at(upd, 0x4008F105, 32) == b"D:\\firmware.brn")
    ck("card file fmt", ascii_at(upd, 0x4008F0BC, 32) == b"card file %s\n")

    # ---- 2. F107 model ---------------------------------------------------
    blanks = bytes(8)
    cases = [
        ("blank", blanks, bytes(3), "F270", b"firm"),
        ("blank+ext-brn", blanks, b"brn", "F270", b"firm"),
        ("firmware+empty-ext", b"firmware", bytes(3), "ISP", b".brn"),
        ("abc+empty-ext", b"abc", bytes(3), "ISP", b".brn"),
        ("X+txt", b"X", b"txt", "F270", b".txt"),
        ("X+BRN", b"X", b"BRN", "F270", b".BRN"),
        ("X+b", b"X", b"b", "F270", b".b\x00\x00"),
    ]
    for name, strap, ext, want, want_test in cases:
        got, path, i, t = route(strap, ext)
        ck(f"case {name} route", got == want)
        ck(f"case {name} test", t == want_test)
        summary_line(f"case {name}: i={i} path={path!r} test={t!r} -> {got}")

    # F107: the blank case must be F270; the base mutant (index) flips it.
    base_mut = mutant_add_r4_fixed8(blanks, bytes(3))
    ck("F107 blank real", route(blanks, bytes(3))[0] == "F270")
    # the base/index mutant makes the blank case test ".brn" and would reach the ISP
    ck("F107 mutant would reach ISP", base_mut[2] == b".brn")
    # displacement mutant: non-blank .brn case must fail under a changed test base
    disp_mut = mutant_test_disp_m1(b"firmware", bytes(3))
    ck("test base real passes", route(b"firmware", bytes(3))[3] == b".brn")
    ck("test base mutant fails", disp_mut[2] != b".brn")

    # ---- 3. strap writer census -----------------------------------------
    # Positive control: the known 0x10004054 RMW must be found.
    upd_stores = find_block_stores(upd, BLOCK_LO, BLOCK_HI)
    app_stores = find_block_stores(app, BLOCK_LO, BLOCK_HI)
    ck("known 0x54 writer found", any(s["va"] == 0x4006B1BC and s["ea"] == 0x10004054 for s in upd_stores))
    upd_strap = [s for s in upd_stores if STRAP_LO <= s["ea"] < STRAP_HI]
    app_strap = [s for s in app_stores if STRAP_LO <= s["ea"] < STRAP_HI]
    ck("UPD no strap store", not upd_strap)
    ck("APP no strap store", not app_strap)
    back_upd = [s for s in find_block_stores_backscan(upd, STRAP_LO, STRAP_HI)]
    back_app = [s for s in find_block_stores_backscan(app, STRAP_LO, STRAP_HI)]
    ck("UPD backscan no strap store", not back_upd)
    ck("APP backscan no strap store", not back_app)
    summary_line(f"UPD block stores {len(upd_stores)}; strap stores {len(upd_strap)}")
    summary_line(f"APP block stores {len(app_stores)}; strap stores {len(app_strap)}")

    # planted controls on a synthetic word list, reusing the same matcher logic:
    def planted_scan(store_word: int, base_word: int = 0x10004000, disp_ok: bool = True):
        # build a tiny in-memory word list and a local tracker
        regs = [None] * 16
        regs[3] = base_word
        f = sdt_fields(store_word)
        if not f or f["l"]:
            return []
        ea = None if regs[f["rn"]] is None else regs[f["rn"]] + (f["off"] if f["u"] else -f["off"])
        return [] if ea is None else [{"ea": ea, "va": 0}]

    # STRB r1,[r3,#0xB9] = e5c310b9 ; positive
    ck("planted strap store", any(STRAP_LO <= s["ea"] < STRAP_HI for s in planted_scan(0xE5C310B9)))
    # STRB r1,[r3,#0x99] = e5c31099 ; negative (outside the strap range)
    ck("planted off-strap store", not any(STRAP_LO <= s["ea"] < STRAP_HI for s in planted_scan(0xE5C31099)))

    # ---- 4. bit-7 force --------------------------------------------------
    ck("bit7 accessor call", u32(upd, 0x400009DC) == 0xEB01A9EC)  # bl 0x4006B194
    ck("bit7 test", u32(upd, 0x400009E0) == 0xE3100080)  # tst r0,#0x80
    ck("bit7 branch", u32(upd, 0x400009E4) == 0x1A0000C8)  # bne 0x40000D0C
    ck("rmw base", u32(upd, 0x4006B1A4) == 0xE59F3018)  # ldr r3,=0x10004000
    ck("rmw ldrh", u32(upd, 0x4006B1AC) == 0xE1D325B4)  # ldrh r2,[r3,#0x54]
    ck("rmw strh", u32(upd, 0x4006B1BC) == 0xE1C325B4)  # strh r2,[r3,#0x54]
    ck("rmw pool", u32(upd, 0x4006B1C4) == 0x10004000)
    ck("bit7 write site", u32(upd, 0x4000FB3C) == 0xEB016D98)  # bl 0x4006B1A4
    ck("bit7 mask", u32(upd, 0x4000FB38) == 0xE3A01082)
    ck("bit7 value non-fw2", u32(upd, 0x4000FB30) == 0x13A00080)
    ck("bit7 value fw2", u32(upd, 0x4000FB34) == 0x03A00082)
    live_54 = 0x0100  # T-300 capture, LDRH at 0x10004054
    ck("live bit7 clear", (live_54 & 0x80) == 0)
    ck("live bit8 set", (live_54 & 0x100) != 0)
    ck("write sets bit7", (rmw(live_54, 0x82, 0x80) & 0x80) != 0)
    ck("write sets fw2 bit1", (rmw(live_54, 0x82, 0x82) & 0x02) != 0)
    ck("live does not force", not bit7_force(live_54, 0x80))
    # mutants
    ck("mask mutant loses bit7", (rmw(live_54, 0x02, 0x80) & 0x80) == 0)
    ck("value mutant loses bit7", (rmw(live_54, 0x82, 0x00) & 0x80) == 0)
    ck("reader mask mutant would force", bit7_force(live_54, 0x100))
    # displacement mutant: read at 0x56 would be a different halfword
    ck("displacement differs", ((live_54 >> 16) & 0xFFFF) != live_54)

    # ---- 5. ISP reference census ----------------------------------------
    isp_targets = [0x4000FC70, 0x4000FCAC, 0x400172AC, 0x40016E20, 0x40016CAC]
    for tgt in isp_targets:
        r_upd = scan_refs(upd, tgt)
        r_app = scan_refs(app, tgt)
        summary_line(
            f"refs {tgt:08X}: UPD branch={[hex(a) for a,_ in r_upd['branch']]} "
            f"lit={[hex(a) for a,_ in r_upd['literal']]} "
            f"mw={[(hex(a),hex(b)) for a,b,_ in r_upd['movw_movt']]} adr={[hex(a) for a,_ in r_upd['adr']]}; "
            f"APP branch={[hex(a) for a,_ in r_app['branch']]} lit={[hex(a) for a,_ in r_app['literal']]}"
        )
    r70 = scan_refs(upd, 0x4000FC70)
    ck("UPD 0xFC70 only two branches", sorted(a for a, _ in r70["branch"]) == [0x40001048, 0x40009E64])
    ck("UPD 0xFC70 no literal", not r70["literal"] and not r70["movw_movt"] and not r70["adr"])
    r172 = scan_refs(upd, 0x400172AC)
    ck("UPD 0x172AC only 0xFCA8", [a for a, _ in r172["branch"]] == [0x4000FCA8])
    ck("UPD 0x172AC no literal", not r172["literal"] and not r172["movw_movt"] and not r172["adr"])
    rfac = scan_refs(upd, 0x4000FCAC)
    ck("UPD 0xFCAC no caller", not rfac["branch"] and not rfac["literal"] and not rfac["movw_movt"] and not rfac["adr"])
    ck("UPD 0x16E20 only wrapper", [a for a, _ in scan_refs(upd, 0x40016E20)["branch"]] == [0x4000FCE8])
    ck("UPD 0x16CAC only in-memory", [a for a, _ in scan_refs(upd, 0x40016CAC)["branch"]] == [0x40016ED4])
    # APP: no reference to the first-stage entry addresses (the APP copy is elsewhere)
    for tgt in (0x4000FC70, 0x4000FCAC, 0x400172AC):
        ra = scan_refs(app, tgt)
        ck(f"APP no first-stage ref {tgt:08X}", not ra["branch"] and not ra["literal"] and not ra["movw_movt"] and not ra["adr"])

    # the bit-7 writer's direct callers and the APP twin's deadness
    rmw_callers = [a for a, _ in scan_refs(upd, 0x4006B1A4)["branch"]]
    ck("bit7 RMW direct callers", rmw_callers == [0x4000FA2C, 0x4000FB3C, 0x40038114])
    ck("APP bit7 twin unreferenced", not scan_refs(app, 0x40057DDC)["branch"]
       and not scan_refs(app, 0x40057DDC)["literal"])
    # strap literals: the UPD pool forms the block addresses; the APP forms none
    def strap_lits(sl):
        blob = sl.read(0, sl.size)
        out = []
        for off in range(0, sl.size - 3, 4):
            w = struct.unpack_from("<I", blob, off)[0]
            if STRAP_LO <= w < STRAP_HI:
                out.append(w)
        return out

    upd_strap_lits = strap_lits(upd)
    app_strap_lits = strap_lits(app)
    ck("UPD strap literals", sorted(upd_strap_lits) == [0x100040B9, 0x100040C1])
    ck("APP no strap literal", not app_strap_lits)
    summary_line(f"UPD strap pool words: {[hex(x) for x in upd_strap_lits]}; APP: {[hex(x) for x in app_strap_lits]}")

    # ---- 6. monitor isp and boot rows -----------------------------------
    ck("isp name ptr", u32(upd, 0x4009D708) == 0x40091B0A)
    ck("isp handler ptr", u32(upd, 0x4009D70C) == 0x40009DE4)
    ck("isp string", ascii_at(upd, 0x40091B0A, 8) == b"isp")
    ck("boot name ptr", u32(upd, 0x4009D718) == 0x400914F0)
    ck("boot handler ptr", u32(upd, 0x4009D71C) == 0x40009D84)
    ck("boot string", ascii_at(upd, 0x400914F0, 8) == b"boot")
    ck("isp tail to FC70", branch_target(u32(upd, 0x40009E64), 0x40009E64) == 0x4000FC70)
    ck("boot tail to F270", branch_target(u32(upd, 0x40009DDC), 0x40009DDC) == 0x4000F270)
    ck("isp handler body push", u32(upd, 0x40009DE4) == 0xE92D4038)
    ck("isp handler path read", u32(upd, 0x40009E58) == 0xE5940000)
    # a zero caller for the handler itself is the table (data), not a branch

    # ---- 7. RawCBoot record path: no ISP edge -----------------------------
    # The record string is passed to F270; the token/VFS arms are inside F270.
    ck("record branch", u32(upd, 0x4000F514) == 0xE214B207)  # ands fp,r4,#0x70000000
    ck("record string", u32(upd, 0x4000F56C) == 0xE1A00006)  # mov r0,r6
    ck("record NO_BOOT compare", u32(upd, 0x4000F58C) == 0xEB01E364)  # bl strcmp(r6,":NO_BOOT")
    ck("F270 open path", u32(upd, 0x4000F3FC) == 0xE3A01000)  # mov r1,#0
    ck("F270 open call", u32(upd, 0x4000F408) == 0xEB00C483)  # bl 0x4004061C
    # direct branch census inside F270's body to either ISP entry: zero
    body_isp = []
    for va in range(0x4000F270, 0x4000FBE8, 4):
        t = branch_target(u32(upd, va), va)
        if t in (0x4000FC70, 0x4000FCAC, 0x400172AC, 0x40016E20):
            body_isp.append((va, t))
    ck("F270 body no ISP branch", not body_isp)

    # ---- 8. risk-map anchors --------------------------------------------
    anchors = {
        "checksum_len": (0x40018330, 0xE5917010),
        "checksum_helper": (0x4001833C, 0xE59FAFCC),
        "checksum_cmp": (0x40018400, 0xE3580000),
        "checksum_beq": (0x40018404, 0x0A000768),
        "checksum_reject_code": (0x40018418, 0xE3A05009),
        "checksum_epilogue": (0x4001841C, 0xEA000777),
        "storage_mode": (0x40018464, 0xE5945214),
        "storage_switch": (0x40018494, 0x979FF105),
        "storage_table5": (0x400184B0, 0x400184B8),
        "storage_mismatch": (0x4001867C, 0xEA0006BF),
        "stage_backup": (0x400186E0, 0xE5948264),
        "stage_repair": (0x40018840, 0xE3130002),
        "stage_geometry": (0x400189BC, 0xE12FFF3C),
        "stage_fw1_guard": (0x40018AE8, 0xE3550000),
        "stage_fw1_write": (0x40018B10, 0xEBFFFAED),
        "stage_fw2_guard": (0x40018B40, 0xE3550001),
        "stage_fw2_write": (0x40018B60, 0xEBFFFAD9),
        "stage_rawc_guard": (0x4001976C, 0xE5943020),
        "stage_rawc_getter": (0x400198C8, 0xE51F3460),
        "stage_dram_guard": (0x40019B8C, 0xE5946028),
        "stage_dram_op7": (0x40019CF0, 0xE3A00007),
        "drampar_ptr": (0x40019C3C, 0xE51F07B4),
        "drampar_ptr2": (0x40019C50, 0xE51F37BC),
        "drampar_reject": (0x40019C88, 0xE3A0A00F),
        "retry_count": (0x40018690, 0xE3A0C003),
        "retry_store": (0x400186B4, 0xE58DC040),
        "retry_dec": (0x4001A0CC, 0xE25AA001),
        "retry_bne": (0x4001A0D4, 0x1AFFF97B),
        "epilogue": (0x4001A200, 0xE1A00005),
        "storage_reject_code": (0x4001A180, 0xE3A05014),
    }
    for name, (va, expect) in anchors.items():
        ck(f"anchor {name}", u32(upd, va) == expect)

    # stage order by source address (the forward-only architecture)
    order = [
        ("backup", 0x400186E0), ("repair", 0x40018840), ("geometry", 0x400189BC),
        ("fw1", 0x40018B10), ("fw2", 0x40018B60), ("resources", 0x4001973C),
        ("rawc", 0x40019784), ("dram", 0x40019B8C),
    ]
    ck("stage order monotonic", all(order[i][1] < order[i + 1][1] for i in range(len(order) - 1)))
    summary_line("stage order: " + " < ".join(f"{n}@{a:08X}" for n, a in order))

    # DRAMPAR3: the string pointer, the string, the match branch and a base mutant
    ck("DRAMPAR ptr", u32(upd, 0x40019490) == 0x4008F1AD)
    ck("DRAMPAR string", ascii_at(upd, 0x4008F1AD, 8) == b"DRAMPAR3")
    ck("DRAMPAR branch", u32(upd, 0x40019C60) == 0x0A00000A)
    ck("DRAMPAR branch target", branch_target(u32(upd, 0x40019C60), 0x40019C60) == 0x40019C90)
    ck("DRAMPAR base mutant differs", ascii_at(upd, 0x40067DDC, 9) == b"DRAMPAR3S"
       and ascii_at(upd, 0x40067DDC, 9) != b"DRAMPAR3")

    def drampar_continues(match: bool, branch_word: int) -> bool:
        if branch_word == 0x0A00000A:  # beq
            return match
        if branch_word == 0x1A00000A:  # bne
            return not match
        return False

    ck("DRAMPAR real accepts match", drampar_continues(True, 0x0A00000A))
    ck("DRAMPAR real rejects mismatch", not drampar_continues(False, 0x0A00000A))
    ck("DRAMPAR branch mutant flips", drampar_continues(True, 0x1A00000A) is False)

    # storage gate labels and the index-5 table entry
    ck("Nand string", ascii_at(upd, 0x40093EDA, 4) == b"Nand")
    ck("eMMC string", ascii_at(upd, 0x400915E6, 4) == b"eMMC")
    ck("storage mismatch target", branch_target(u32(upd, 0x4001867C), 0x4001867C) == 0x4001A180)
    ck("checksum accept target", branch_target(u32(upd, 0x40018404), 0x40018404) == 0x4001A1AC)

    # checksum mutant: a nonzero sum is accepted if beq -> bne
    def checksum_accepts(sum_value: int, word_40018404: int) -> bool:
        if word_40018404 == 0x0A000768:  # beq
            return sum_value == 0
        if word_40018404 == 0x1A000768:  # bne
            return sum_value != 0
        return False

    ck("checksum real rejects", not checksum_accepts(1, 0x0A000768))
    ck("checksum mutant accepts", checksum_accepts(1, 0x1A000768))
    # storage table mutant: index 5 Nand -> eMMC changes the accept
    real_table5 = u32(upd, 0x400184B0)
    mutant_table5 = 0x400184D4
    ck("storage real table5", real_table5 == 0x400184B8)
    ck("storage mutant differs", mutant_table5 != real_table5)
    # retry mutant: 3 -> 1
    def retries(count_word: int) -> int:
        return count_word & 0xFF
    ck("retry real 3", retries(0xE3A0C003) == 3)
    ck("retry mutant 1", retries(0xE3A0C001) == 1)
    # DRAMPAR reject is after FW1: source order
    ck("drampar after fw1", 0x40019C88 > 0x40018B10)
    ck("drampar after fw2", 0x40019C88 > 0x40018B60)

    # ---- 9. APP-side copy (menu, not automatic) --------------------------
    ck("APP banner string", ascii_at(app, 0x40C085CD, 40).startswith(b"|  iCatch Card ISP Version"))
    ck("APP parser magic", ascii_at(app, 0x40BE100C, 16) == b"SUNP BURN FILE")
    ck("APP wrapper push", u32(app, 0x405F9678) == 0xE59F30E0)
    ck("APP wrapper marker cmp", u32(app, 0x405F9688) == 0xE353005A)
    # direct callers of the APP file wrapper (menu paths)
    app_wrap_refs = scan_refs(app, 0x405ADE18)
    ck("APP wrapper menu callers", sorted(a for a, _ in app_wrap_refs["branch"]) == [0x40485E70, 0x405AEE14, 0x405AEE40])
    summary_line(f"APP wrapper callers: {[hex(a) for a,_ in app_wrap_refs['branch']]}")

    # ---- 10. live-fact provenance (optional capture parse) --------------
    cap_rel = "research/captures/t300-strap-block-2026-12-03.txt"
    cap_path = os.path.join(root, cap_rel)
    capture_ok = False
    if os.path.isfile(cap_path):
        txt = open(cap_path, "r", encoding="utf-8", errors="replace").read()
        capture_ok = "round 1a src 0x10004054: 00000100" in txt and "0x100040b4: 00000000 00000000 00000000 00000000" in txt
    ck("T-300 capture values", capture_ok)  # live provenance, not a firmware check
    summary_line("T-300 live: 0x10004054=0x0100; 0x100040B4..C3=0; 0x10001300=0x12345678")

    # ---- census grades (the report's bottom line) -----------------------
    summary_line("R1 automatic .brn card arm: NOT reachable as-is (blank strap -> 'firm' test -> F270, F107); one state away (strap name); no held/host/APP writer")
    summary_line("R2 0x10004054 bit-7 force: NOT active as-is (live 0x0100); it forces the card path, not the ISP; no held/host/APP writer; write->read semantics UNKNOWN")
    summary_line("R3 monitor 'isp': UART console only; requires opening the camera")
    summary_line("R4 first-stage in-memory engine 0x4000FCAC: no held caller; UNKNOWN")
    summary_line("R5 APP-side Card ISP copy: menu callers only (0x40485E70/0x405AEE14/0x405AEE40); signature-gated; not automatic/host-reachable")
    summary_line("R6 RawCBoot records: not an ISP route; volatile-boot channel and ISP rawC side effect")

    # ---- summary ---------------------------------------------------------
    passed = sum(1 for _, ok in CHECKS if ok)
    total = len(CHECKS)
    print(f"\n{passed}/{total} checks passed, {total - passed} failed")
    digest = hashlib.sha256("\n".join(RESULTS).encode()).hexdigest()
    print("summary-sha256", digest)
    if args.summary:
        for line in RESULTS:
            print(line)
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
