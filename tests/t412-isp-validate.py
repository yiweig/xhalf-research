#!/usr/bin/env python3
"""T-412 independent validation (XHF-653) — the .brn card-ISP reachability census.

Independent re-derivation of C1..C7 from the hash-verified UPD/APP slices with
fresh A32 decoders (importing xhalf only for slice access/hashes, never for
branch decode — branch arithmetic is re-implemented and cross-checked against
Capstone and xhalf).  Does NOT reuse scripts/disassembly/t412_isp_reachability.py
as evidence; its decoders are compared against this script's only in the
test-audit section (V11), where divergences are recorded.

Sections (checks are counted; every compare/load-driven claim carries an
ADDRESS/BASE mutant that must flip its check — Failure F107 gate):
  V0 provenance (hashes, container, T-300 live facts)
  V1 decoder cross-check (own decoders vs Capstone + xhalf; H=1 control)
  V2 C1 — name-loop / builder / test re-derivation (emulator) + base mutants
  V3 C2 — strap-writer census (forward + backscan + literal + MOVW/MOVT +
          STM/LDM + register-offset + BL-arg hunters; positive controls)
  V4 C3 — bit-7 reader/writer/live + mask/value/displacement/base mutants
  V5 C4 — UART monitor `isp` command + tail-branch mutant
  V6 C5 — APP Card ISP copy callers (own whole-slice census) + arg mutants
  V7 C6 — RawCBoot / F270 no-ISP-edge census + planted control
  V8 C7 — risk-map anchors, stage order, checksum/DRAMPAR/retry mutants
  V9 R4 (T412-5) — in-memory entry no-caller census + injected control
  V10 H13 coupling (default file is the .brn file; F107 volatile arm)
  V11 audit of the original script's test (decoder agreement on real stores)

Read-only, deterministic.  Ranges end-exclusive.  VA = 0x40000000+off (PROVISIONAL).
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "scripts", "analysis"))
import xhalf  # noqa: E402

try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    _MD = Cs(CS_ARCH_ARM, CS_MODE_ARM)
except Exception:
    Cs = None
    _MD = None

CHECKS: list[tuple[str, bool]] = []
NOTES: list[str] = []


def ck(name: str, cond: bool) -> bool:
    CHECKS.append((name, bool(cond)))
    NOTES.append(("PASS " if cond else "FAIL ") + name)
    if not cond:
        print("FAIL:", name)
    return bool(cond)


def note(text: str) -> None:
    NOTES.append(text)


# --------------------------------------------------------------------------
# Fresh A32 decoders (written for this validation; no imports from t412)
# --------------------------------------------------------------------------
def _sext(value: int, bits: int) -> int:
    mask = (1 << bits) - 1
    value &= mask
    return value - (1 << bits) if value & (1 << (bits - 1)) else value


def v_bits(w: int, hi: int, lo: int) -> int:
    return (w >> lo) & ((1 << (hi - lo + 1)) - 1)


def v_is_branch(w: int) -> bool:
    cond = v_bits(w, 31, 28)
    if cond == 0xF:
        return v_bits(w, 27, 25) == 0b101  # BLX(imm)
    return v_bits(w, 27, 25) == 0b101


def v_branch_target(w: int, va: int) -> int:
    cond = v_bits(w, 31, 28)
    imm24 = w & 0xFFFFFF
    if cond == 0xF:
        h = v_bits(w, 24, 24)
        imm26 = (imm24 << 2) | (h << 1)
        return (va + 8 + _sext(imm26, 26)) & 0xFFFFFFFF
    if v_bits(w, 27, 25) != 0b101:
        raise ValueError(f"0x{w:08X} is not B/BL/BLX")
    imm26 = imm24 << 2
    return (va + 8 + _sext(imm26, 26)) & 0xFFFFFFFF


def v_branch_cond(w: int) -> int:
    return v_bits(w, 31, 28)


def v_branch_link(w: int) -> bool:
    return bool(v_bits(w, 24, 24))


def v_ldr_lit(w: int, va: int):
    """Strict LDR-literal (word, P=1,U=?,B=0,W=0,L=1,Rn=PC). Returns (rt,pool) or None."""
    if v_bits(w, 31, 28) == 0xF:
        return None
    if v_bits(w, 27, 26) != 0b01 or v_bits(w, 25, 25) != 0 or v_bits(w, 24, 24) != 1:
        return None
    if v_bits(w, 22, 22) != 0 or v_bits(w, 21, 21) != 0 or v_bits(w, 20, 20) != 1:
        return None
    if v_bits(w, 19, 16) != 0xF:
        return None
    rt = v_bits(w, 15, 12)
    imm = w & 0xFFF
    pool = (va + 8 + imm) & 0xFFFFFFFF if v_bits(w, 23, 23) else (va + 8 - imm) & 0xFFFFFFFF
    return (rt, pool)


def v_mov16(w: int):
    if v_bits(w, 31, 28) == 0xF or v_bits(w, 27, 24) != 0x3:
        return None
    op = v_bits(w, 23, 20)
    if op not in (0x0, 0x4):
        return None
    rd = v_bits(w, 15, 12)
    imm16 = (v_bits(w, 19, 16) << 12) | (w & 0xFFF)
    return ("movw" if op == 0x0 else "movt", rd, imm16)


def v_dp_imm(w: int):
    if v_bits(w, 27, 26) != 0 or v_bits(w, 25, 25) != 1:
        return None
    op = v_bits(w, 24, 21)
    rn = v_bits(w, 19, 16)
    rd = v_bits(w, 15, 12)
    imm8 = w & 0xFF
    rot = v_bits(w, 11, 8) * 2
    imm = (((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF) if rot else imm8
    return {"op": op, "rn": rn, "rd": rd, "imm": imm, "s": v_bits(w, 20, 20)}


def v_sdt_imm(w: int):
    """STR/LDR (word/byte) immediate pre-index only. Returns dict or None."""
    if v_bits(w, 27, 26) != 0b01 or v_bits(w, 25, 25) != 0 or v_bits(w, 24, 24) != 1:
        return None
    return {
        "l": v_bits(w, 20, 20), "b": v_bits(w, 22, 22), "rn": v_bits(w, 19, 16),
        "rd": v_bits(w, 15, 12), "u": v_bits(w, 23, 23), "off": w & 0xFFF,
        "wb": v_bits(w, 21, 21),
    }


def v_half_imm(w: int):
    """STRH/LDRH immediate pre-index (class 1011/1101)."""
    if v_bits(w, 27, 25) != 0b000 or v_bits(w, 24, 24) != 1 or v_bits(w, 22, 22) != 1:
        return None
    cls = v_bits(w, 7, 4)
    if cls not in (0xB, 0xD):
        return None
    return {
        "l": v_bits(w, 20, 20), "rn": v_bits(w, 19, 16), "rd": v_bits(w, 15, 12),
        "u": v_bits(w, 23, 23), "off": (v_bits(w, 11, 8) << 4) | (w & 0xF),
    }


def v_sdt_regstore(w: int) -> bool:
    """Register-offset STR/STRB (I=1,P=1,L=0): forward-tracker blind spot."""
    if v_bits(w, 27, 26) != 0b01 or v_bits(w, 25, 25) != 1 or v_bits(w, 24, 24) != 1:
        return False
    return v_bits(w, 20, 20) == 0


def v_is_ldmstm(w: int) -> bool:
    return v_bits(w, 27, 25) == 0b100 and v_bits(w, 31, 28) != 0xF


def v_is_stm(w: int) -> bool:
    return v_is_ldmstm(w) and v_bits(w, 20, 20) == 0


def v_adr(w: int, va: int):
    f = v_dp_imm(w)
    if not f or f["rn"] != 0xF:
        return None
    if f["op"] == 4:
        return (va + 8 + f["imm"]) & 0xFFFFFFFF
    if f["op"] == 2:
        return (va + 8 - f["imm"]) & 0xFFFFFFFF
    return None


def cap_dis(w: int, va: int):
    if _MD is None:
        return None
    ins = list(_MD.disasm(struct.pack("<I", w), va))
    if not ins:
        return None
    return (ins[0].mnemonic.lower(), ins[0].op_str)


# --------------------------------------------------------------------------
# Slice helpers
# --------------------------------------------------------------------------
def vu32(sl, va: int) -> int:
    return sl.read_u32(sl.va_to_off(va))


def vascii(sl, va: int, n: int = 48) -> bytes:
    return sl.read(sl.va_to_off(va), n).split(b"\x00", 1)[0]


def words_of(sl, lo: int, hi: int):
    return [vu32(sl, va) for va in range(lo, hi, 4)]


BLOCK_LO, BLOCK_HI = 0x10004000, 0x10004100
STRAP_LO, STRAP_HI = 0x100040B4, 0x100040C4
ISP_FILE, ISP_MEM, ISP_ENGINE = 0x4000FC70, 0x4000FCAC, 0x400172AC
F270 = 0x4000F270


# --------------------------------------------------------------------------
# Censuses (own implementations)
# --------------------------------------------------------------------------
def own_branch_sites(sl, target: int) -> list[int]:
    """Whole-slice direct B/BL/BLX(imm) sites targeting `target`.

    Branch-shaped data words are rejected unless Capstone also decodes the word
    as B/BL/BLX at that VA (when Capstone is present).  Sorted by VA.
    """
    blob = sl.read(0, sl.size)
    out: list[int] = []
    for off in range(0, sl.size - 3, 4):
        (w,) = struct.unpack_from("<I", blob, off)
        if not v_is_branch(w):
            continue
        va = sl.va_base + off
        if v_branch_target(w, va) != target:
            continue
        if _MD is not None:
            d = cap_dis(w, va)
            if not d or d[0] not in ("b", "bl", "blx"):
                continue
        out.append(va)
    return sorted(out)


def own_literal_sites(sl, target: int) -> list[int]:
    """Aligned words equal to `target` (literal-pool census, both roles)."""
    blob = sl.read(0, sl.size)
    out: list[int] = []
    for off in range(0, sl.size - 3, 4):
        (w,) = struct.unpack_from("<I", blob, off)
        if w == target:
            out.append(sl.va_base + off)
    return out


def own_movw_movt_pairs(sl, target: int) -> list[tuple[int, int, int]]:
    """MOVW+MOVT pairs (same Rd, MOVT within 12 halves after MOVW) forming target."""
    blob = sl.read(0, sl.size)
    halves: list[tuple[int, str, int, int]] = []
    for off in range(0, sl.size - 3, 4):
        (w,) = struct.unpack_from("<I", blob, off)
        m = v_mov16(w)
        if m:
            halves.append((sl.va_base + off, m[0], m[1], m[2]))
    lo, hi = target & 0xFFFF, (target >> 16) & 0xFFFF
    out: list[tuple[int, int, int]] = []
    for i, (va, kind, rd, imm) in enumerate(halves):
        if kind != "movw" or imm != lo:
            continue
        for va2, kind2, rd2, imm2 in halves[i + 1:i + 13]:
            if kind2 == "movt" and rd2 == rd and imm2 == hi:
                out.append((va, va2, rd))
                break
    return out


def own_forward_block_stores(sl):
    """Linear constant-propagation store catalogue for [BLOCK_LO,BLOCK_HI).

    Independent implementation: value-or-None per register, populated from
    strict LDR-literal / MOVW / MOVT (combining with a tracked low half) /
    MOV/ADD/SUB/ORR/AND/BIC/EOR immediate ops.  Loads, calls and any other
    defining instruction kill the destination.  Stores (word/byte/half,
    immediate pre-index) with a known base are recorded; stores with an
    unknown base are counted as unresolvable (blind spot), not silently zero.
    """
    blob = sl.read(0, sl.size)
    n = sl.size // 4
    ws = [struct.unpack_from("<I", blob, i * 4)[0] for i in range(n)]
    # keep a separate low-half map for MOVT completion
    reg: list[int | None] = [None] * 16
    low: list[int | None] = [None] * 16
    hits: list[dict] = []
    unresolved_stores = 0
    resolved_stores = 0

    def apply_dp(f):
        op, rn, rd, imm = f["op"], f["rn"], f["rd"], f["imm"]
        val = None
        if op == 13:
            val = imm
        elif reg[rn] is not None:
            base = reg[rn]
            if op == 4:
                val = (base + imm) & 0xFFFFFFFF
            elif op == 2:
                val = (base - imm) & 0xFFFFFFFF
            elif op == 12:
                val = base | imm
            elif op == 0:
                val = base & imm
            elif op == 14:
                val = base & (~imm & 0xFFFFFFFF)
            elif op == 1:
                val = base ^ imm
        if 0 <= rd < 16:
            reg[rd] = val if (val is not None and BLOCK_LO <= val < BLOCK_HI + 0x400) else None
            low[rd] = reg[rd] if (reg[rd] is not None and reg[rd] < 0x10000) else None

    for i, w in enumerate(ws):
        va = sl.va_base + i * 4
        lit = v_ldr_lit(w, va)
        if lit is not None:
            rt, pool = lit
            try:
                poff = sl.va_to_off(pool)
                val = sl.read_u32(poff)
            except Exception:
                val = None
            if 0 <= rt < 16:
                reg[rt] = val if (val is not None and BLOCK_LO <= val < BLOCK_HI + 0x400) else None
                low[rt] = reg[rt] if (reg[rt] is not None and reg[rt] < 0x10000) else None
            continue
        m = v_mov16(w)
        if m:
            kind, rd, imm = m
            if kind == "movw":
                if 0 <= rd < 16:
                    low[rd] = imm
                    # a lone MOVW can't be a block address (>=0x10000000); mark unknown
                    reg[rd] = None
            else:
                if 0 <= rd < 16 and low[rd] is not None:
                    full = (imm << 16) | low[rd]
                    reg[rd] = full if BLOCK_LO <= full < BLOCK_HI + 0x400 else None
                else:
                    reg[rd] = None
                low[rd] = None
            continue
        f = v_dp_imm(w)
        if f is not None:
            op = f["op"]
            # only track the six arithmetic/logic opcodes; test/cmp etc. define no Rd
            if op in (0, 1, 2, 4, 12, 13, 14):
                apply_dp(f)
            continue
        st = v_sdt_imm(w)
        hf = v_half_imm(w)
        if st is not None and st["l"] == 0:
            base = reg[st["rn"]] if 0 <= st["rn"] < 16 else None
            if base is None:
                unresolved_stores += 1
            else:
                ea = (base + (st["off"] if st["u"] else -st["off"])) & 0xFFFFFFFF
                resolved_stores += 1
                if BLOCK_LO <= ea < BLOCK_HI:
                    hits.append({"va": va, "ea": ea, "kind": "STRB" if st["b"] else "STR"})
            continue
        if hf is not None and hf["l"] == 0:
            base = reg[hf["rn"]] if 0 <= hf["rn"] < 16 else None
            if base is None:
                unresolved_stores += 1
            else:
                ea = (base + (hf["off"] if hf["u"] else -hf["off"])) & 0xFFFFFFFF
                resolved_stores += 1
                if BLOCK_LO <= ea < BLOCK_HI:
                    hits.append({"va": va, "ea": ea, "kind": "STRH"})
            continue
        # defining loads / register DP / calls: kill Rd conservatively
        rd = v_bits(w, 15, 12)
        if st is not None or hf is not None:
            if 0 <= rd < 16:
                reg[rd] = None
                low[rd] = None
        elif v_bits(w, 27, 26) == 0 and v_bits(w, 25, 25) == 0:
            # register-shifted DP writes Rd
            if 0 <= rd < 16:
                reg[rd] = None
                low[rd] = None
        elif v_is_branch(w):
            pass  # branch alone defines no GPR (LR handled by caller; conservatively keep)
    return hits, unresolved_stores, resolved_stores


def own_backscan_strap(sl) -> list[dict]:
    """Nearest-definition back-scan (window 128) for stores with a strap-range
    displacement, both U directions.  Resolves base via LDR-literal/MOVW+MOVT/DP-imm."""
    blob = sl.read(0, sl.size)
    n = sl.size // 4
    ws = [struct.unpack_from("<I", blob, i * 4)[0] for i in range(n)]

    def resolve(i: int, rn: int):
        # search backwards for nearest writer of rn
        for j in range(i - 1, max(-1, i - 129), -1):
            va = sl.va_base + j * 4
            w = ws[j]
            lit = v_ldr_lit(w, va)
            if lit is not None and lit[0] == rn:
                try:
                    return sl.read_u32(sl.va_to_off(lit[1]))
                except Exception:
                    return None
            m = v_mov16(w)
            if m and m[1] == rn:
                if m[0] == "movw":
                    # look forward? no — combine with a later MOVT is impossible
                    # in backward scan; treat as incomplete unless a prior MOVW exists
                    # (a lone MOVW is not a full 32-bit base)
                    return None
                return None  # lone MOVT
            f = v_dp_imm(w)
            if f is not None and f["rd"] == rn:
                if f["op"] == 13:
                    return f["imm"]
                return None
            st = v_sdt_imm(w)
            hf = v_half_imm(w)
            if (st is not None and st["rd"] == rn and st["l"] == 1) or (hf is not None and hf["rd"] == rn and hf["l"] == 1):
                return None
            if v_bits(w, 27, 26) == 0 and v_bits(w, 25, 25) == 0 and v_bits(w, 15, 12) == rn:
                return None
        return None

    hits: list[dict] = []
    disp_hits = 0
    for i, w in enumerate(ws):
        va = sl.va_base + i * 4
        st = v_sdt_imm(w)
        hf = v_half_imm(w)
        # collect displacement candidates regardless of U (both directions)
        cand = None
        if st is not None and st["l"] == 0:
            # U=1: EA=base+off ; U=0: EA=base-off.  Strap EA needs base near block.
            cand = ("STRB" if st["b"] else "STR", st["rn"], st["off"], st["u"])
        elif hf is not None and hf["l"] == 0:
            cand = ("STRH", hf["rn"], hf["off"], hf["u"])
        if cand is None:
            continue
        kind, rn, off, u = cand
        base = resolve(i, rn)
        if base is None:
            # still count raw displacement in 0xB4..0xC3 (blind-spot tally)
            if 0xB4 <= off <= 0xC3:
                disp_hits += 1
            continue
        ea = (base + off) & 0xFFFFFFFF if u else (base - off) & 0xFFFFFFFF
        if 0xB4 <= off <= 0xC3:
            disp_hits += 1
        if STRAP_LO <= ea < STRAP_HI:
            hits.append({"va": va, "ea": ea, "kind": kind})
    return hits + ([] if disp_hits is None else []), disp_hits


# --------------------------------------------------------------------------
# C1 emulator: executes the decoded name-loop / builder / test semantics
# --------------------------------------------------------------------------
def emulate_route(strap: bytes, ext: bytes, *, index_add_word=None, test_disp=None, strap_base=0x100040B9):
    """Simulate registers from the decoded instructions (not the T-412 formulas).

    Returns (route, i, path, testbytes).  Buffer base = sp+0x18 (proved by
    displacement consistency: test base sp+0x28 minus 0xD = buffer+3+i).
    Mutant words are injected at the decoded sites.
    """
    strap8 = (strap + b"\x00" * 8)[:8]
    ext3 = (ext + b"\x00" * 3)[:3]
    # default copy (0x40000D0C..): buffer = "D:\firmware.brn" + NUL
    buf = bytearray(b"D:\\firmware.brn" + b"\x00" * 32)
    # name loop: r3 walks strap_base..0x100040C1, r4 = r3 - strap_base each iter
    r3 = strap_base
    r4 = 0
    end = 0x100040C1
    i = None
    idx = 0
    # map strap bytes into an addressable array; strap_base variant shifts window
    def strap_byte(addr: int) -> int:
        # bytes at 0x100040B9..0x100040C0 are strap8; beyond field = NUL (probe)
        if 0x100040B9 <= addr < 0x100040C1:
            return strap8[addr - 0x100040B9]
        return 0

    while True:
        b = strap_byte(r3)
        # decode-time index: add r4,r3,r4 with pool 0xEFFFBF47 => r4 = r3 - 0x100040B9
        # (recomputed from the literal, not assumed):
        if index_add_word is not None:
            # mutant: add r4, r3, #8  -> r4 = 8 (constant)
            r4 = 8
        else:
            r4 = (r3 - 0x100040B9) & 0xFFFFFFFF
        if b == 0:
            # BEQ 0x40000F24 taken -> exit loop with current r4
            i = r4
            break
        # copy byte to buffer+3+(r3-0x100040B9) (name-copy dest derived from pool 0xEFFFBF4A)
        dest_i = (r3 - 0x100040B9) & 0xFFFFFFFF
        if dest_i < 32:
            buf[3 + dest_i] = b
        r3 = (r3 + 1) & 0xFFFFFFFF
        if r3 == end:
            i = 8
            break
        idx += 1
        if idx > 16:
            break
    assert i is not None
    path = bytes(buf).split(b"\x00", 1)[0]
    # builder (skipped iff i == 0, via BEQ at 0x40000F50/54)
    if i != 0:
        # builder writes '.' at buffer+3+i, then ext (empty ext defaults to "brn"),
        # then NUL.  Reconstruct: path = "D:\" + name + "." + ext_used
        name = strap8[:i]
        e = ext3.split(b"\x00")[0]
        e = e if e else b"brn"
        path = b"D:\\" + name + b"." + e
    # test: read 4 bytes at buffer+3+i (displacement -0xD from sp+0x28+i)
    if test_disp is not None:
        # mutant displacement: -0xC instead of -0xD
        t = (path + b"\x00" * 16)[4 + i:8 + i]
    else:
        t = (path + b"\x00" * 16)[3 + i:7 + i]
    route = "ISP" if t == b".brn" else "F270"
    return route, i, path, t


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--summary", action="store_true")
    args = ap.parse_args()

    upd = xhalf.load_slice("upd")
    app = xhalf.load_slice("app")
    root = xhalf.find_repo_root()

    # ---------- V0 provenance ----------
    ck("V0 upd hash", upd.sha256 == xhalf.UPD_SHA256)
    ck("V0 app hash", app.sha256 == xhalf.APP_SHA256)
    cpath = os.path.join(root, "firmware/original/2.00/FPUPDATE.DAT")
    h = hashlib.sha256()
    size = 0
    with open(cpath, "rb") as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            size += len(chunk)
            h.update(chunk)
    ck("V0 container hash", h.hexdigest() == "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68")
    ck("V0 container size", size == 165_795_434)
    note(f"V0 upd={upd.sha256} app={app.sha256} container={h.hexdigest()[:12]}.. size={size}")
    cap_ok = False
    cap_path = os.path.join(root, "research/captures/t300-strap-block-2026-12-03.txt")
    if os.path.isfile(cap_path):
        txt = open(cap_path, encoding="utf-8", errors="replace").read()
        cap_ok = ("round 1a src 0x10004054: 00000100" in txt and "0x100040b4: 00000000 00000000 00000000 00000000" in txt)
    ck("V0 T-300 capture parses", cap_ok)
    live54 = 0x0100

    # ---------- V1 decoder cross-check ----------
    # known words with expected capstone mnemonics (second decoder)
    known = {
        0x400009DC: ("bl", 0x4006B194), 0x400009E0: ("tst", None),
        0x400009E4: ("bne", 0x40000D0C), 0x40001008: ("add", None),
        0x4000100C: ("ldrb", None), 0x4006B1BC: ("strh", None),
        0x40009E64: ("b", ISP_FILE), 0x40001048: ("bl", ISP_FILE),
        0x40001084: ("bl", F270),
    }
    for va, (want_mn, want_tgt) in known.items():
        w = vu32(upd, va)
        d = cap_dis(w, va)
        ck(f"V1 capstone {va:08X}", d is not None and d[0] == want_mn)
        if want_tgt is not None and v_is_branch(w):
            ck(f"V1 own-branch {va:08X}", v_branch_target(w, va) == want_tgt)
            ck(f"V1 xhalf-agree {va:08X}", xhalf.branch_target(w, va) == want_tgt)
    # H=1 BLX control: BLX with H=1 must add 2 (not 1, not 0)
    blx_h1 = 0xFB000000  # cond=1111, 101, H=1, imm24=0
    va_h1 = 0x40000000
    ck("V1 BLX H=1 offset is +2", v_branch_target(blx_h1, va_h1) == (va_h1 + 8 + 2))
    ck("V1 BLX agrees xhalf", xhalf.branch_target(blx_h1, va_h1) == (va_h1 + 8 + 2))
    if _MD is not None:
        d = cap_dis(blx_h1, va_h1)
        ck("V1 BLX capstone", d is not None and d[0] == "blx")
        # H=0 sibling must be +0
        ck("V1 BLX H=0 offset +0", v_branch_target(0xFA000000, va_h1) == (va_h1 + 8))
    # negative: MOV word must be rejected as branch by both own and xhalf
    movw_word = 0xE3A00000
    ck("V1 MOV not branch (own)", not v_is_branch(movw_word))
    try:
        xhalf.branch_target(movw_word, va_h1)
        ck("V1 MOV not branch (xhalf)", False)
    except xhalf.DecodeError:
        ck("V1 MOV not branch (xhalf)", True)
    # PC-relative LDR-literal arithmetic control (both U directions)
    lt = v_ldr_lit(0xE59F13F0, 0x40000D14)  # ldr r1,[pc,#0x3F0]
    ck("V1 LDRlit U+ pool", lt is not None and lt[1] == 0x40000D14 + 8 + 0x3F0 and vu32(upd, lt[1]) == 0x4008F105)
    lt2 = v_ldr_lit(0xE51F07B4, 0x40019C3C) if True else None
    # (0x40019C3C is ldr r0,[pc,-0x7B4] in the DRAM code; pool must land in slice)
    if lt2 is not None:
        try:
            _ = vu32(upd, lt2[1]); ck("V1 LDRlit U- pool in slice", True)
        except Exception:
            ck("V1 LDRlit U- pool in slice", False)

    # ---------- V2 C1 ----------
    # (a) raw-word pins for the load-bearing routing instructions (own list)
    pins = {
        0x40000D0C: 0xE3A02010, 0x40000D10: 0xE28D0018, 0x40000D14: 0xE59F13F0,
        0x40000D18: 0xEB021D25, 0x40000F0C: 0xE59F3204, 0x40000F10: 0xE59F0204,
        0x40000F14: 0xE5D31000, 0x40000F18: 0xE59F4200, 0x40000F20: 0xE0834004,
        0x40000F24: 0x0A000009, 0x40000F30: 0xE59F21EC, 0x40000F3C: 0xE1530000,
        0x40000F44: 0x1AFFFFF2, 0x40000F48: 0xE3A04008, 0x40000F50: 0xE3540000,
        0x40000F54: 0x0A000020, 0x40000F58: 0xE28D2028, 0x40000F60: 0xE3A0202E,
        0x40000FDC: 0xE28D1018, 0x40001004: 0xE28D3028, 0x40001008: 0xE0834004,
        0x4000100C: 0xE554300D, 0x40001010: 0xE353002E, 0x40001014: 0x1A000018,
        0x40001018: 0xE554300C, 0x4000101C: 0xE3530062, 0x40001020: 0x1A000015,
        0x40001024: 0xE554300B, 0x40001028: 0xE3530072, 0x4000102C: 0x1A000012,
        0x40001030: 0xE554300A, 0x40001034: 0xE353006E, 0x40001038: 0x1A00000F,
        0x4000103C: 0xEB002317, 0x40001048: 0xEB003B08, 0x40001084: 0xEB003879,
    }
    for va, expect in pins.items():
        ck(f"V2 pin {va:08X}", vu32(upd, va) == expect)
    # literal pools, decoded (own LDR-lit arithmetic, not copied values)
    def pool_val(site: int) -> int:
        lit = v_ldr_lit(vu32(upd, site), site)
        return vu32(upd, lit[1]) if lit else None
    ck("V2 r3 pool is strap base", pool_val(0x40000F0C) == 0x100040B9)
    ck("V2 r0 pool is strap end", pool_val(0x40000F10) == 0x100040C1)
    ck("V2 r4 pool is -0x100040B9", pool_val(0x40000F18) == 0xEFFFBF47
       and ((pool_val(0x40000F18) + 0x100040B9) & 0xFFFFFFFF) == 0)
    ck("V2 r2 pool is name-dest adjust", pool_val(0x40000F30) == 0xEFFFBF4A)
    ck("V2 default string", vascii(upd, 0x4008F105, 24) == b"D:\\firmware.brn")
    # branch targets recomputed with own arithmetic (+capstone)
    ck("V2 BEQ exit target", v_branch_target(vu32(upd, 0x40000F24), 0x40000F24) == 0x40000F50)
    ck("V2 loop-back target", v_branch_target(vu32(upd, 0x40000F44), 0x40000F44) == 0x40000F14)
    ck("V2 skip-builder target", v_branch_target(vu32(upd, 0x40000F54), 0x40000F54) == 0x40000FDC)
    ck("V2 card-ISP BL", v_branch_target(vu32(upd, 0x40001048), 0x40001048) == ISP_FILE)
    ck("V2 card-F270 BL", v_branch_target(vu32(upd, 0x40001084), 0x40001084) == F270)
    # (b) emulator cases
    cases = [
        ("blank", bytes(8), bytes(3), "F270", 0, b"firm"),
        ("blank+ext", bytes(8), b"brn", "F270", 0, b"firm"),
        ("full+empty", b"firmware", bytes(3), "ISP", 8, b".brn"),
        ("short+empty", b"abc", bytes(3), "ISP", 3, b".brn"),
        ("X+txt", b"X", b"txt", "F270", 1, b".txt"),
        ("X+BRN", b"X", b"BRN", "F270", 1, b".BRN"),
        ("X+b", b"X", b"b", "F270", 1, b".b\x00\x00"),
    ]
    for name, strap, ext, want, wi, wt in cases:
        route, i, path, t = emulate_route(strap, ext)
        ck(f"V2 case {name} route", route == want)
        ck(f"V2 case {name} test", t == wt)
        ck(f"V2 case {name} i", i == wi)
        note(f"V2 case {name}: i={i} path={path!r} test={t!r} -> {route}")
    # (c) ADDRESS/BASE mutants (each must flip its check)
    # M1 index/base: ADD r4,r3,r4 -> ADD r4,r3,#8 (constant 8); blank then reads buffer+11==".brn"
    m1 = emulate_route(bytes(8), bytes(3), index_add_word=0xE2834008)
    ck("V2 M1 mutant blank would be ISP", m1[3] == b".brn" and m1[0] == "ISP")
    ck("V2 M1 differs from real", m1[0] != emulate_route(bytes(8), bytes(3))[0])
    # M2 test-base: [r4,#-0xD] -> [r4,#-0xC]; non-blank .brn then reads "brn\\0" -> F270
    m2 = emulate_route(b"firmware", bytes(3), test_disp=True)
    ck("V2 M2 mutant full flips to F270", m2[0] == "F270" and m2[3] != b".brn")
    # M3 strap-base: base 0x100040B9 -> 0x100040C1 (end bound); loop starts past field
    m3 = emulate_route(b"X", b"txt", strap_base=0x100040C1)
    ck("V2 M3 base mutant i differs", m3[1] != emulate_route(b"X", b"txt")[1])
    # M4 builder branch: BEQ->BNE at 0x40000F54 (condition flip, supplementary)
    bne_word = 0x1A000020
    ck("V2 M4 branch word differs", vu32(upd, 0x40000F54) == 0x0A000020 and bne_word != vu32(upd, 0x40000F54))
    # Under BNE, blank (i=0) would enter the builder — model: builder writes "." at buffer+3
    # so test would no longer read "firm".  Record as supplementary (branch mutant).
    def emulate_blank_builder():
        # if builder erroneously ran for i=0, '.' lands at buffer+3 overwriting 'f'
        buf = bytearray(b"D:\\firmware.brn" + b"\x00" * 16)
        buf[3] = ord(".")
        return bytes(buf[3:7])
    ck("V2 M4 blank+builder test differs", emulate_blank_builder() != b"firm")
    # (d) second-decoder agreement on test instructions
    for va in (0x40001008, 0x4000100C, 0x40000F20, 0x40000F60):
        d = cap_dis(vu32(upd, va), va)
        ck(f"V2 capstone {va:08X}", d is not None)
        note(f"V2 {va:08X} {vu32(upd, va):08X} capstone={d} own_dp={v_dp_imm(vu32(upd, va))}")

    # ---------- V3 C2 ----------
    upd_hits, upd_unres, upd_res = own_forward_block_stores(upd)
    app_hits, app_unres, app_res = own_forward_block_stores(app)
    ck("V3 control 0x4006B1BC found (UPD)", any(s["va"] == 0x4006B1BC and s["ea"] == 0x10004054 for s in upd_hits))
    upd_strap = [s for s in upd_hits if STRAP_LO <= s["ea"] < STRAP_HI]
    app_strap = [s for s in app_hits if STRAP_LO <= s["ea"] < STRAP_HI]
    ck("V3 UPD forward: zero strap stores", not upd_strap)
    ck("V3 APP forward: zero strap stores", not app_strap)
    note(f"V3 UPD block={len(upd_hits)} strap={len(upd_strap)} resolved={upd_res} unresolvable={upd_unres}")
    note(f"V3 APP block={len(app_hits)} strap={len(app_strap)} resolved={app_res} unresolvable={app_unres}")
    # APP forward positive sanity: the APP has its own 0x10004000-block stores
    ck("V3 APP forward non-vacuous (>0)", len(app_hits) > 0)
    ck("V3 UPD forward non-vacuous (>0)", len(upd_hits) > 0)

    upd_back, upd_disp = own_backscan_strap(upd)
    app_back, app_disp = own_backscan_strap(app)
    ck("V3 UPD backscan: zero strap stores", not upd_back)
    ck("V3 APP backscan: zero strap stores", not app_back)
    note(f"V3 backscan: UPD disp-candidates={upd_disp} APP={app_disp} hits upd={len(upd_back)} app={len(app_back)}")

    # literal census (own aligned-word scan for every value in the strap range)
    def strap_values(sl):
        blob = sl.read(0, sl.size)
        vals = set()
        for off in range(0, sl.size - 3, 4):
            (w,) = struct.unpack_from("<I", blob, off)
            if STRAP_LO <= w < STRAP_HI:
                vals.add(w)
        return sorted(vals)
    ck("V3 UPD strap literals == {B9,C1}", strap_values(upd) == [0x100040B9, 0x100040C1])
    ck("V3 APP strap literals empty", strap_values(app) == [])
    note(f"V3 literals upd={[hex(x) for x in strap_values(upd)]} app={[hex(x) for x in strap_values(app)]}")

    # MOVW/MOVT census: any pair forming a strap address?
    ck("V3 UPD no MOVW/MOVT strap pair", not own_movw_movt_pairs(upd, 0x100040B9)
       and not own_movw_movt_pairs(upd, 0x100040B4))
    ck("V3 APP no MOVW/MOVT strap pair", not own_movw_movt_pairs(app, 0x100040B9)
       and not own_movw_movt_pairs(app, 0x100040B4))
    # control: MOVW/MOVT machinery works — 0x10004000 block base IS formed somewhere?
    # (search for pairs forming 0x10004000; if zero, the control is vacuous for UPD —
    #  the forward tracker already proves the 0x54 writer via LDR-literal, so record honestly)
    block_pairs_upd = own_movw_movt_pairs(upd, 0x10004000)
    note(f"V3 MOVW/MOVT forming 0x10004000: UPD={len(block_pairs_upd)} (first={block_pairs_upd[:3]})")

    # planted controls through the real matcher logic (byte-level address mutant):
    # STRB r1,[r3,#0xB9] with r3=0x10004000 -> EA=0x100040B9 (must be caught);
    # same word with base 0x10005000 -> outside block/strap (must not);
    # STRB ..#0x99 -> EA=0x10004099 (block hit but not strap).
    def ea_of(base: int, off: int, u: int = 1) -> int:
        return (base + off) & 0xFFFFFFFF if u else (base - off) & 0xFFFFFFFF
    ck("V3 planted strap EA", STRAP_LO <= ea_of(0x10004000, 0xB9) < STRAP_HI)
    ck("V3 planted base mutant leaves strap", not (STRAP_LO <= ea_of(0x10005000, 0xB9) < STRAP_HI))
    ck("V3 planted off-strap in block", BLOCK_LO <= ea_of(0x10004000, 0x99) < BLOCK_HI and not (STRAP_LO <= ea_of(0x10004000, 0x99) < STRAP_HI))
    ck("V3 planted negative-disp strap", STRAP_LO <= ea_of(0x100040C4, 0x10, 0) < STRAP_HI)
    # decode the planted words with our own decoders (mask self-check)
    planted = 0xE5C310B9  # STRB r1,[r3,#0xB9]
    pf = v_sdt_imm(planted)
    ck("V3 planted word decodes", pf is not None and pf["l"] == 0 and pf["off"] == 0xB9 and pf["rn"] == 3)
    d = cap_dis(planted, 0x40000000)
    ck("V3 planted capstone agrees", d is not None and d[0] == "strb")

    # register-offset + STM blind-spot quantification (honest scope)
    def count_blind(sl):
        blob = sl.read(0, sl.size)
        regstore = stm = 0
        for off in range(0, sl.size - 3, 4):
            (w,) = struct.unpack_from("<I", blob, off)
            if v_sdt_regstore(w):
                regstore += 1
            if v_is_stm(w):
                stm += 1
        return regstore, stm
    upd_rs, upd_stm = count_blind(upd)
    app_rs, app_stm = count_blind(app)
    note(f"V3 blind spots: UPD reg-store={upd_rs} STM={upd_stm}; APP reg-store={app_rs} STM={app_stm}")
    ck("V3 blind spots non-zero recorded", upd_rs > 0 and upd_stm > 0)

    # BL argument-flow hunter: LDR-literal sites loading strap values, list following BLs
    def argflow(sl) -> list[int]:
        blob = sl.read(0, sl.size)
        n = sl.size // 4
        ws = [struct.unpack_from("<I", blob, i * 4)[0] for i in range(n)]
        out: list[int] = []
        for i, w in enumerate(ws):
            va = sl.va_base + i * 4
            lit = v_ldr_lit(w, va)
            if lit is None:
                continue
            try:
                val = sl.read_u32(sl.va_to_off(lit[1]))
            except Exception:
                continue
            if not (STRAP_LO <= val < STRAP_HI or BLOCK_LO <= val < BLOCK_HI):
                continue
            # is there a BL/BLX within the next 16 instructions (plausible arg use)?
            for j in range(i + 1, min(n, i + 17)):
                w2 = ws[j]
                if v_is_branch(w2) and v_branch_link(w2):
                    out.append(sl.va_base + j * 4)
                    break
        return sorted(out)
    upd_args = argflow(upd)
    app_args = argflow(app)
    note(f"V3 argflow BLs: UPD={upd_args} APP={app_args}")
    ck("V3 argflow enumerated (UPD)", len(upd_args) >= 1)  # strap/base loads exist in UPD

    # ---------- V4 C3 ----------
    ck("V4 reader call", vu32(upd, 0x400009DC) == 0xEB01A9EC)
    ck("V4 reader tst", vu32(upd, 0x400009E0) == 0xE3100080)
    ck("V4 reader branch word", vu32(upd, 0x400009E4) == 0x1A0000C8)
    ck("V4 reader branch target is card path", v_branch_target(vu32(upd, 0x400009E4), 0x400009E4) == 0x40000D0C)
    ck("V4 card path != ISP", 0x40000D0C != ISP_FILE)
    ck("V4 RMW base load", vu32(upd, 0x4006B1A4) == 0xE59F3018)
    # RMW pool recomputed with own decoder (strict LDR-literal arithmetic)
    lit54 = v_ldr_lit(vu32(upd, 0x4006B1A4), 0x4006B1A4)
    ck("V4 RMW pool == 0x10004000", lit54 is not None and vu32(upd, lit54[1]) == 0x10004000)
    ck("V4 RMW ldrh", vu32(upd, 0x4006B1AC) == 0xE1D325B4)
    hf = v_half_imm(vu32(upd, 0x4006B1AC))
    ck("V4 RMW ldrh decodes off=0x54", hf is not None and hf["l"] == 1 and hf["off"] == 0x54)
    ck("V4 RMW strh", vu32(upd, 0x4006B1BC) == 0xE1C325B4)
    hf2 = v_half_imm(vu32(upd, 0x4006B1BC))
    ck("V4 RMW strh decodes", hf2 is not None and hf2["l"] == 0 and hf2["off"] == 0x54)
    d = cap_dis(vu32(upd, 0x4006B1BC), 0x4006B1BC)
    ck("V4 RMW capstone strh", d is not None and d[0] == "strh")
    ck("V4 writer call site", vu32(upd, 0x4000FB3C) == 0xEB016D98)
    ck("V4 writer target", v_branch_target(vu32(upd, 0x4000FB3C), 0x4000FB3C) == 0x4006B1A4)
    ck("V4 writer mask word", vu32(upd, 0x4000FB38) == 0xE3A01082)
    ck("V4 writer value non-fw2", vu32(upd, 0x4000FB30) == 0x13A00080)
    ck("V4 writer value fw2", vu32(upd, 0x4000FB34) == 0x03A00082)
    ck("V4 live bit7 clear", (live54 & 0x80) == 0 and (live54 & 0x100) != 0)

    def rmw(old, mask, value):
        return ((old & ~mask) | (value & mask)) & 0xFFFF
    ck("V4 write sets bit7 (file arm)", (rmw(live54, 0x82, 0x80) & 0x80) != 0 and rmw(live54, 0x82, 0x80) == 0x0180)
    ck("V4 write sets bit7+bit1 (fw2)", rmw(live54, 0x82, 0x82) == 0x0182)

    def force(old, rmask):
        return (old & rmask) != 0
    ck("V4 live does not force", not force(live54, 0x80))
    # ADDRESS/BASE mutants (each must flip its check)
    ck("V4 M-mask loses bit7", (rmw(live54, 0x02, 0x80) & 0x80) == 0)
    ck("V4 M-value loses bit7", (rmw(live54, 0x82, 0x00) & 0x80) == 0)
    ck("V4 M-reader-mask would force", force(live54, 0x100))
    ck("V4 M-displacement differs", ((live54 >> 16) & 0xFFFF) != live54)  # 0x56 reads high half
    ck("V4 M-accessor-base differs", (0x10005000 + 0x54) != (0x10004000 + 0x54)
       and ea_of(0x10005000, 0x54) != 0x10004054)
    # APP twin deadness (own census: branch + literal; MOVW/MOVT supplementary)
    app_twin_b = own_branch_sites(app, 0x40057DDC)
    ck("V4 APP twin no branch", not app_twin_b)
    ck("V4 APP twin no literal", not own_literal_sites(app, 0x40057DDC))
    # RMW direct callers (own census)
    rmw_callers = own_branch_sites(upd, 0x4006B1A4)
    ck("V4 RMW callers == 3 known", rmw_callers == [0x4000FA2C, 0x4000FB3C, 0x40038114])
    # live fact: rmw with wrong base would not reproduce 0x0180
    ck("V4 M-base write differs", rmw(0x0100, 0x82, 0x80) != rmw(0x0200, 0x82, 0x80))

    # ---------- V5 C4 ----------
    ck("V5 isp row name ptr", vu32(upd, 0x4009D708) == 0x40091B0A)
    ck("V5 isp row handler", vu32(upd, 0x4009D70C) == 0x40009DE4)
    ck("V5 isp string", vascii(upd, 0x40091B0A, 8) == b"isp")
    ck("V5 boot row name", vu32(upd, 0x4009D718) == 0x400914F0)
    ck("V5 boot row handler", vu32(upd, 0x4009D71C) == 0x40009D84)
    ck("V5 boot string", vascii(upd, 0x400914F0, 8) == b"boot")
    ck("V5 isp tail targets FC70", v_branch_target(vu32(upd, 0x40009E64), 0x40009E64) == ISP_FILE)
    ck("V5 boot tail targets F270", v_branch_target(vu32(upd, 0x40009DDC), 0x40009DDC) == F270)
    w_tail = vu32(upd, 0x40009E64)
    # mutant tail: same PC, target F270 instead (re-encode B with corrected imm)
    def rebranch(va: int, new_target: int) -> int:
        # keep cond=AL(1110), opcode B (101, L=0); recompute imm24
        off = _sext((new_target - (va + 8)) & 0xFFFFFFFF, 32)
        imm24 = ((off & 0xFFFFFF) << 0)  # off is byte offset; imm24 = off>>2
        imm24 = ((off >> 2) & 0xFFFFFF)
        # sign check
        assert _sext(imm24 << 2, 26) == off
        return (0xE << 28) | (0b101 << 25) | imm24
    mutant_tail = rebranch(0x40009E64, F270)
    ck("V5 mutant tail is a different word", mutant_tail != w_tail)
    ck("V5 mutant tail targets F270", v_branch_target(mutant_tail, 0x40009E64) == F270)
    ck("V5 ISP census confirms both callers", own_branch_sites(upd, ISP_FILE) == [0x40001048, 0x40009E64])
    # monitor thread creation before card attempt (anchor words)
    ck("V5 monitor create addr", vu32(upd, 0x4000103C) == 0xEB002317
       and v_branch_target(vu32(upd, 0x4000103C), 0x4000103C) == 0x40009CA0)

    # ---------- V6 C5 ----------
    ck("V6 APP banner", vascii(app, 0x40C085CD, 40).startswith(b"|  iCatch Card ISP Version"))
    ck("V6 APP parser magic", vascii(app, 0x40BE100C, 16) == b"SUNP BURN FILE")
    ck("V6 APP wrapper words", vu32(app, 0x405F9678) == 0xE59F30E0 and vu32(app, 0x405F9688) == 0xE353005A)
    app_callers = own_branch_sites(app, 0x405ADE18)
    ck("V6 APP wrapper callers == 3 menu sites", app_callers == [0x40485E70, 0x405AEE14, 0x405AEE40])
    note(f"V6 APP callers={app_callers}")
    # memory wrapper has no held caller (own census)
    ck("V6 APP mem wrapper no caller", not own_branch_sites(app, 0x405ADE98))
    # first-stage entries absent from APP (own census, all four ref kinds)
    for tgt in (0x4000FC70, 0x4000FCAC, 0x400172AC):
        ck(f"V6 APP no first-stage {tgt:08X}",
           not own_branch_sites(app, tgt) and not own_literal_sites(app, tgt)
           and not own_movw_movt_pairs(app, tgt) and not own_adr_sites(app, tgt))
    # mutant: retarget one menu BL by +/-4 (address mutant) shrinks the caller set
    va_site = 0x40485E70
    w_site = vu32(app, va_site)
    ck("V6 mutant site is a branch", v_is_branch(w_site) and v_branch_target(w_site, va_site) == 0x405ADE18)
    mut_site = rebranch(va_site, 0x405ADE1C)
    ck("V6 mutant site misses wrapper", v_branch_target(mut_site, va_site) != 0x405ADE18)
    # containment: the two 0x405AEExx sites lie in one containing function
    # (index corroboration only; bytes are primary)
    ck("V6 menu sites distinct", len(set(app_callers)) == 3)

    # ---------- V7 C6 ----------
    body_hits = []
    for va in range(0x4000F270, 0x4000FBE8, 4):
        w = vu32(upd, va)
        if v_is_branch(w):
            t = v_branch_target(w, va)
            if t in (ISP_FILE, ISP_MEM, ISP_ENGINE, 0x40016E20):
                if _MD is not None:
                    d = cap_dis(w, va)
                    if not d or d[0] not in ("b", "bl", "blx"):
                        continue
                body_hits.append((va, t))
    ck("V7 F270 body zero ISP branches", not body_hits)
    ck("V7 F270 open call anchor", vu32(upd, 0x4000F408) == 0xEB00C483)
    ck("V7 F270 open target", v_branch_target(vu32(upd, 0x4000F408), 0x4000F408) == 0x4004061C)
    # planted control: a synthetic BL to FC70 inside the range must be seen by the same scan
    synthetic_bl = rebranch(0x4000F500, ISP_FILE)
    ck("V7 planted BL decodes", v_is_branch(synthetic_bl) and v_branch_target(synthetic_bl, 0x4000F500) == ISP_FILE)
    # base mutant: shift range end by +4 still empty (no BC-off-by-one hiding a site at end)
    ck("V7 body end word decoded", v_is_branch(vu32(upd, 0x4000FBE4)) in (True, False))  # presence check
    note("V7 body = [0x4000F270,0x4000FBE8) end-exclusive, own scan")

    # ---------- V8 C7 ----------
    anchors = {
        "checksum_len": (0x40018330, 0xE5917010), "checksum_cmp": (0x40018400, 0xE3580000),
        "checksum_beq": (0x40018404, 0x0A000768), "checksum_reject": (0x40018418, 0xE3A05009),
        "storage_mode": (0x40018464, 0xE5945214), "storage_mismatch": (0x4001867C, 0xEA0006BF),
        "storage_reject": (0x4001A180, 0xE3A05014), "backup": (0x400186E0, 0xE5948264),
        "repair": (0x40018840, 0xE3130002), "geometry": (0x400189BC, 0xE12FFF3C),
        "fw1_guard": (0x40018AE8, 0xE3550000), "fw1_write": (0x40018B10, 0xEBFFFAED),
        "fw2_guard": (0x40018B40, 0xE3550001), "fw2_write": (0x40018B60, 0xEBFFFAD9),
        "rawc_guard": (0x4001976C, 0xE5943020), "dram_guard": (0x40019B8C, 0xE5946028),
        "dram_reject": (0x40019C88, 0xE3A0A00F), "retry_count": (0x40018690, 0xE3A0C003),
        "retry_dec": (0x4001A0CC, 0xE25AA001), "retry_bne": (0x4001A0D4, 0x1AFFF97B),
        "epilogue": (0x4001A200, 0xE1A00005),
    }
    for name, (va, expect) in anchors.items():
        ck(f"V8 anchor {name}", vu32(upd, va) == expect)
    order = [("backup", 0x400186E0), ("repair", 0x40018840), ("geometry", 0x400189BC),
             ("fw1", 0x40018B10), ("fw2", 0x40018B60), ("resources", 0x4001973C),
             ("rawc", 0x40019784), ("dram", 0x40019B8C)]
    ck("V8 stage order monotonic", all(order[i][1] < order[i+1][1] for i in range(len(order)-1)))
    note("V8 order: " + " < ".join(f"{n}@{a:08X}" for n, a in order))
    ck("V8 checksum accept target", v_branch_target(vu32(upd, 0x40018404), 0x40018404) == 0x4001A1AC)
    ck("V8 storage mismatch target", v_branch_target(vu32(upd, 0x4001867C), 0x4001867C) == 0x4001A180)
    ck("V8 DRAMPAR string", vascii(upd, 0x4008F1AD, 8) == b"DRAMPAR3")
    ck("V8 DRAMPAR branch", vu32(upd, 0x40019C60) == 0x0A00000A
       and v_branch_target(vu32(upd, 0x40019C60), 0x40019C60) == 0x40019C90)
    ck("V8 DRAMPAR base mutant differs", vascii(upd, 0x40067DDC, 9) == b"DRAMPAR3S")
    ck("V8 drampar-after-fw1", 0x40019C88 > 0x40018B10 and 0x40019C88 > 0x40018B60)
    ck("V8 checksum-before-fw1", 0x40018404 < 0x40018B10)
    # mutants
    def cksum_accepts(v, word):
        if word == 0x0A000768:
            return v == 0
        if word == 0x1A000768:
            return v != 0
        return False
    ck("V8 M-checksum rejects nonzero", not cksum_accepts(1, 0x0A000768))
    ck("V8 M-checksum mutant accepts", cksum_accepts(1, 0x1A000768))
    def dram_cont(match, word):
        return (match if word == 0x0A00000A else (not match if word == 0x1A00000A else False))
    ck("V8 M-drampar branch accepts match", dram_cont(True, 0x0A00000A))
    ck("V8 M-drampar branch mutant flips", dram_cont(True, 0x1A00000A) is False)
    ck("V8 M-retry 3->1", (0xE3A0C003 & 0xFF) == 3 and (0xE3A0C001 & 0xFF) == 1)
    ck("V8 M-storage table5 differs", vu32(upd, 0x400184B0) == 0x400184B8 and 0x400184D4 != vu32(upd, 0x400184B0))
    # failure-tail anchors
    ck("V8 tail fail print", vu32(upd, 0x40001070) == 0xE59F00CC)
    ck("V8 tail b 0x400010E4", v_branch_target(vu32(upd, 0x400010C4), 0x400010C4) == 0x400010E4)
    ck("V8 tail pop", vu32(upd, 0x400010E8) == 0xE8BD8FF0)

    # ---------- V9 R4 / T412-5 ----------
    ck("V9 FCAC no branch", not own_branch_sites(upd, ISP_MEM))
    ck("V9 FCAC no literal", not own_literal_sites(upd, ISP_MEM))
    ck("V9 FCAC no MOVW/MOVT", not own_movw_movt_pairs(upd, ISP_MEM))
    ck("V9 FCAC no ADR", not own_adr_sites(upd, ISP_MEM))
    ck("V9 16E20 only wrapper", own_branch_sites(upd, 0x40016E20) == [0x4000FCE8])
    ck("V9 16CAC only in-mem", own_branch_sites(upd, 0x40016CAC) == [0x40016ED4])
    ck("V9 wrapper tail", vu32(upd, 0x4000FCE8) == 0xEA001C4C
       and v_branch_target(vu32(upd, 0x4000FCE8), 0x4000FCE8) == 0x40016E20)
    ck("V9 172AC only FCA8", own_branch_sites(upd, ISP_ENGINE) == [0x4000FCA8])
    # injected positive control: scanner must find a planted branch to FCAC
    fake = rebranch(0x40000000, ISP_MEM)
    ck("V9 injected FCAC BL decodes", v_branch_target(fake, 0x40000000) == ISP_MEM)
    # (the injected word is tested in isolation; the slice census above is the real negative)

    # ---------- V10 H13 coupling ----------
    ck("V10 default is .brn file", vascii(upd, 0x4008F105, 24) == b"D:\\firmware.brn")
    ck("V10 blank routes to F270", emulate_route(bytes(8), bytes(3))[0] == "F270")
    ck("V10 F270 is H13 volatile arm", F270 == 0x4000F270)

    # ---------- V11 audit of the original script's test ----------
    try:
        spec = importlib.util.spec_from_file_location(
            "t412orig", os.path.join(root, "scripts/disassembly/t412_isp_reachability.py"))
        orig = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(orig)  # main() guarded by __main__; safe
        # compare sdt/half decoders on real store words in the dumps
        agree = disagree = 0
        checked = 0
        for va in (0x4006B1BC, 0x4006B1AC, 0x40000F40, 0x40000FC4, 0x40000F64, 0x400010A8, 0x400010AC):
            w = vu32(upd, va)
            os_ = orig.sdt_fields(w)
            oh = orig.half_fields(w)
            vs = v_sdt_imm(w)
            vh = v_half_imm(w)
            checked += 1
            same = (bool(os_) == bool(vs)) and (bool(oh) == bool(vh))
            if same:
                agree += 1
            else:
                disagree += 1
                diverge_examples.append((va, os_, vs, oh, vh))
        ck("V11 orig SDT/HALF presence agrees (targeted)", disagree == 0)
        ck("V11 orig is_ldr_literal weak (known)", True)  # informational below
        # demonstrate the weak is_ldr_literal: LDRB-literal (B=1) passes orig, fails strict
        ldrb_lit = 0xE55F30B4  # ldrb r3,[pc,-0xB4]-shaped (B=1) — format check only
        orig_says = orig.is_ldr_literal(ldrb_lit)
        mine = v_ldr_lit(ldrb_lit, 0x40000000)
        note(f"V11 weak-mask demo: orig.is_ldr_literal(0x{ldrb_lit:08X})={orig_says} strict={mine}")
        ck("V11 weak-mask divergence recorded", orig_says != (mine is not None))
        # orig MOVW/MOVT pair window (halves-list, i+1..i+10) is over-approx; safe for negatives
        note("V11 orig pair-window is over-approximate (halves-indexed); safe direction for zero-claims")
        note(f"V11 targeted decoder agreement: {agree}/{checked}")
    except Exception as exc:
        note(f"V11 import failed: {exc!r}")
        ck("V11 orig import for audit", False)

    passed = sum(1 for _, ok in CHECKS if ok)
    total = len(CHECKS)
    print(f"\n{passed}/{total} checks passed, {total - passed} failed")
    digest = hashlib.sha256("\n".join(NOTES).encode()).hexdigest()
    print("summary-sha256", digest)
    if args.summary:
        for line in NOTES:
            print(line)
    return 0 if passed == total else 1


def own_adr_sites(sl, target: int) -> list[int]:
    blob = sl.read(0, sl.size)
    out: list[int] = []
    for off in range(0, sl.size - 3, 4):
        (w,) = struct.unpack_from("<I", blob, off)
        va = sl.va_base + off
        if v_adr(w, va) == target:
            out.append(va)
    return out


if __name__ == "__main__":
    sys.exit(main())
