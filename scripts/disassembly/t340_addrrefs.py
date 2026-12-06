#!/usr/bin/env python3
"""T-340 — word-level reference finder for a VA range (MOVW/MOVT, ADR).

Read-only over the hash-pinned 2.00 APP slice via ``xhalf``.  Unlike a
capstone linear sweep, this walks *every* 4-byte-aligned word, so a data word
or an undefined encoding cannot abort the scan.  It covers reference classes
that ``xhalf.Slice.literal_refs`` (LDR-literal pool words) does not:

* MOVW/MOVT immediate pairs (matched by Rd inside a small window), and
* PC-relative ``add/sub Rd, pc, #imm`` (capstone calls an ADR that computes an
  address; the word form is detected directly).

Usage::

    .venv/bin/python3 -u scripts/disassembly/t340_addrrefs.py 0x40CE7A00 0x40CE7B40
    .venv/bin/python3 -u scripts/disassembly/t340_addrrefs.py 0x40BD5900 0x40BD5B00 --start 0x404E0000 --end 0x40600000
"""

from __future__ import annotations

import argparse
import os
import struct
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ANALYSIS_DIR = os.path.normpath(os.path.join(SCRIPT_DIR, "..", "analysis"))
if ANALYSIS_DIR not in sys.path:
    sys.path.insert(0, ANALYSIS_DIR)

import xhalf  # noqa: E402


def _parse_int(text: str) -> int:
    raw = text.strip()
    return int(raw, 16) if raw.lower().startswith("0x") else int(raw, 10)


def _mov16(word: int):
    """Return (kind, rd, imm16) for MOVW/MOVT else None (A32)."""
    if ((word >> 28) & 0xF) == 0xF:
        return None
    if ((word >> 24) & 0xF) != 0x3:
        return None
    op = (word >> 20) & 0xF
    if op not in (0x0, 0x4):
        return None
    rd = (word >> 12) & 0xF
    imm16 = (((word >> 16) & 0xF) << 12) | (word & 0xFFF)
    return ("movw" if op == 0x0 else "movt", rd, imm16)


def _adr(word: int, va: int):
    """Return the ADR target if this word is add/sub Rd, pc, #imm12."""
    if ((word >> 28) & 0xF) == 0xF:
        return None
    # data-processing immediate, I=0
    if ((word >> 26) & 0x3) != 0x0:
        return None
    if (word >> 25) & 0x1:  # I=1 -> register form
        return None
    opcode = (word >> 21) & 0xF
    if opcode not in (0x4, 0x2):  # ADD=0b0100, SUB=0b0010
        return None
    rn = (word >> 16) & 0xF
    if rn != 0xF:
        return None
    imm = word & 0xFFF
    base = va + 8
    target = (base + imm) if opcode == 0x4 else (base - imm)
    return target & 0xFFFFFFFF


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lo", type=_parse_int, help="inclusive target VA low")
    parser.add_argument("hi", type=_parse_int, help="exclusive target VA high")
    parser.add_argument("--start", type=_parse_int, default=0x40000000)
    parser.add_argument("--end", type=_parse_int, default=0x40E38400)
    parser.add_argument("--window", type=int, default=8,
                        help="max instructions between a MOVW and its MOVT partner")
    args = parser.parse_args(argv)

    sl = xhalf.load_slice("app")
    lo = max(0, args.start - xhalf.VA_BASE)
    hi = min(sl.size, args.end - xhalf.VA_BASE)
    blob = sl.read(lo, hi - lo)

    hits = 0
    # MOVW/MOVT pairing: keep the most recent MOVW per Rd within the window.
    pending: dict[int, tuple[int, int, int, int]] = {}
    words = struct.unpack("<%dI" % (len(blob) // 4), blob)
    for index, word in enumerate(words):
        va = args.start + index * 4
        mov = _mov16(word)
        if mov is not None:
            kind, rd, imm16 = mov
            if kind == "movw":
                pending[rd] = (imm16, va, index, word)
            else:
                previous = pending.get(rd)
                if previous is not None and index - previous[2] <= args.window:
                    low, mva, _, _ = previous
                    value = low | (imm16 << 16)
                    if args.lo <= value < args.hi:
                        hits += 1
                        print("MOVW/MOVT 0x%08X..0x%08X -> 0x%08X" % (mva, va, value))
            continue
        adr_target = _adr(word, va)
        if adr_target is not None and args.lo <= adr_target < args.hi:
            hits += 1
            print("ADR       0x%08X -> 0x%08X" % (va, adr_target))
    print("# %d MOVW/MOVT/ADR reference(s) into [0x%08X, 0x%08X), scanned [0x%08X, 0x%08X)"
          % (hits, args.lo, args.hi, args.start, args.end))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
