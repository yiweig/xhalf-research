#!/usr/bin/env python3
"""T-344 — final-pass static checks for the lever-review FSIM draw site.

Read-only over the hash-pinned 2.00 APP slice via ``xhalf``.  Answers the three
bounded T-344 questions with explicit scans and prints the sets/negatives:

  Q1  the draw-callback table at 0x404E40A8: entry count, static-vs-BSS, held
      references to its base/elements, dispatcher/writer.
  Q2  code pointers stored by SnapOneHold_Create (0x404A04F8).
  Q3  review-reachable (2-level) functions that call the layer-0x14 setter,
      intersected with the FSIM vocabulary.

Usage::

    .venv/bin/python3 -u scripts/disassembly/t344_scan.py --check
"""

from __future__ import annotations

import argparse
import struct
import os
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ANALYSIS_DIR = os.path.normpath(os.path.join(SCRIPT_DIR, "..", "analysis"))
if ANALYSIS_DIR not in sys.path:
    sys.path.insert(0, ANALYSIS_DIR)

import xhalf  # noqa: E402

try:
    import capstone
    from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN, Cs
except ImportError as exc:  # pragma: no cover
    raise SystemExit("capstone required (repo venv): %s" % exc)

VA_BASE = xhalf.VA_BASE
CODE_LO, CODE_HI = 0x40000000, 0x40E38400

TABLE_BASE = 0x404E40A8
SNAP_CREATE = (0x404A04F8, 0x404A08B8)
SNAP_KEY_ARM = (0x40420380, 0x40420520)
FILMCAM = [0x404B1538, 0x404B3B60, 0x404B7A5C, 0x404BB734]
LAYER_SETTER = 0x401FF9D4
FSIM_PREVIEW = 0x402294D4
FSIM_SUB = 0x4043B580
FSIM_TABLE = 0x40B957C0


def _md():
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    md.skipdata = True
    return md


def _direct_calls(sl, lo, hi, md):
    off = sl.va_to_off(lo)
    data = sl.read(off, hi - lo)
    out = []
    for i in md.disasm(data, lo):
        if i.id == 0:
            continue
        if i.mnemonic in ("bl", "blx") and i.operands and i.operands[0].type == 2:
            tgt = i.operands[0].imm & 0xFFFFFFFF
            if CODE_LO <= tgt < CODE_HI:
                out.append((i.address, tgt))
    return out


def _call_sites_to(sl, target):
    """Word-level scan for direct BL/BLX(imm) to target (data-safe)."""
    blob = sl._blob()
    out = []
    for off in range(0, len(blob) - 3, 4):
        w = struct.unpack_from("<I", blob, off)[0]
        cond = (w >> 28) & 0xF
        if cond == 0xF and ((w >> 25) & 7) == 5:
            imm = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
        elif cond != 0xF and ((w >> 25) & 7) == 5:
            imm = (w & 0xFFFFFF) << 2
        else:
            continue
        if imm & (1 << 25):
            imm -= 1 << 26
        if ((VA_BASE + off + 8 + imm) & 0xFFFFFFFF) == target:
            out.append(VA_BASE + off)
    return out


def _fn(idx, va):
    rec = idx.by_addr(va)
    return rec["va"] if rec else None


def _regnum(md, reg_id):
    """Capstone register id -> ARM register number (r0=0 .. pc=15)."""
    name = md.reg_name(reg_id)
    if not name:
        return None
    if name == "sp":
        return 13
    if name == "lr":
        return 14
    if name == "pc":
        return 15
    if name.startswith("r") and name[1:].isdigit():
        return int(name[1:])
    return None


def q1(sl, idx):
    print("== Q1: draw-callback table 0x%08X ==" % TABLE_BASE)
    blob = sl._blob()
    entries = []
    va = TABLE_BASE
    while va < CODE_HI:
        v = sl.read_u32(sl.va_to_off(va))
        if CODE_LO <= v < CODE_HI:
            entries.append((va, v))
            va += 4
        else:
            break
    in_image = TABLE_BASE < sl.size + VA_BASE
    print("  entries: %d; in-image (static data): %s" % (len(entries), in_image))
    for i, (a, v) in enumerate(entries):
        rec = idx.by_addr(v)
        print("    [%2d] 0x%08X -> 0x%08X %s" % (i, a, v, (rec or {}).get("name", "")))
    # held references to the base or elements (any aligned word outside the table slots)
    base_refs = [o for o in range(0, len(blob) - 3, 4) if struct.unpack_from("<I", blob, o)[0] == TABLE_BASE]
    elem_vals = {v for a, v in entries}
    elem_refs = []
    for o in range(0, len(blob) - 3, 4):
        w = struct.unpack_from("<I", blob, o)[0]
        if w in elem_vals:
            at = VA_BASE + o
            if not (TABLE_BASE <= at < TABLE_BASE + 4 * len(entries)):
                elem_refs.append((at, w))
    print("  held refs to base: %s" % (base_refs or "NONE"))
    print("  held refs to elements outside the table: %s" % (elem_refs or "NONE"))
    # ADR / MOVW-MOVT into the table
    adr = []
    for o in range(0, len(blob) - 3, 4):
        w = struct.unpack_from("<I", blob, o)[0]
        site = VA_BASE + o
        if ((w >> 28) & 0xF) == 0xF:
            continue
        if ((w >> 26) & 0x3) == 0 and ((w >> 25) & 1) == 0 and ((w >> 21) & 0xF) in (0x4, 0x2) and ((w >> 16) & 0xF) == 0xF:
            imm = w & 0xFFF
            tgt = (site + 8 + imm) if ((w >> 21) & 0xF) == 0x4 else (site + 8 - imm)
            if TABLE_BASE <= tgt < TABLE_BASE + 4 * len(entries):
                adr.append((site, tgt))
    print("  ADR into table: %s" % (adr or "NONE"))
    return entries, base_refs, elem_refs, adr


def q2(sl, idx, md):
    print("\n== Q2: code pointers stored by SnapOneHold_Create ==")
    lo, hi = SNAP_CREATE
    off = sl.va_to_off(lo)
    code_loads = {}
    for k in range((hi - lo) // 4):
        w = struct.unpack_from("<I", sl._blob(), off + 4 * k)[0]
        site = lo + 4 * k
        if ((w >> 28) & 0xF) == 0xF or ((w >> 25) & 7) != 1:
            continue
        if (w >> 24) & 1 or (w >> 22) & 1 or (w >> 21) & 1 or not ((w >> 20) & 1):
            continue
        if ((w >> 16) & 0xF) != 0xF:
            continue
        imm = w & 0xFFF
        pool = site + 8 + (imm if (w >> 23) & 1 else -imm)
        try:
            v = sl.read_u32(sl.va_to_off(pool))
        except Exception:
            continue
        if CODE_LO <= v < CODE_HI:
            code_loads[(w >> 12) & 0xF] = (site, v)
    stores = []
    data = sl.read(off, hi - lo)
    for i in md.disasm(data, lo):
        if i.id == 0:
            continue
        if i.mnemonic in ("str", "strh", "strb"):
            try:
                ops = i.operands
            except Exception:
                continue
            if ops and ops[0].type == 1 and _regnum(md, ops[0].reg) in code_loads:
                rn = _regnum(md, ops[0].reg)
                stores.append((i.address, code_loads[rn][1], i.mnemonic, i.op_str))
    print("  literal-pool code loads: %s" % (code_loads or "NONE"))
    print("  stores of those pointers: %s" % (stores or "NONE"))
    return code_loads, stores


def q3(sl, idx, md):
    print("\n== Q3: review-reachable ∩ layer-0x14 ∩ FSIM vocabulary ==")
    # entry callees
    starts = set()
    for s, t in _direct_calls(sl, *SNAP_KEY_ARM, md):
        f = _fn(idx, t)
        if f:
            starts.add(f)
    for s, t in _direct_calls(sl, *SNAP_CREATE, md):
        f = _fn(idx, t)
        if f:
            starts.add(f)
    for fn in FILMCAM:
        r = idx.by_addr(fn)
        if not r:
            continue
        for s, t in _direct_calls(sl, r["va"], r["end_va"], md):
            f = _fn(idx, t)
            if f:
                starts.add(f)
    A = set()
    level1 = set(starts)
    for f in level1:
        A.add(f)
        r = idx.by_addr(f)
        if not r:
            continue
        for t in idx.callees(f):
            ff = _fn(idx, t)
            if ff:
                A.add(ff)
    print("  review-reachable (2-level) functions: %d" % len(A))

    # layer-0x14 callers
    layer14 = set()
    for site in _call_sites_to(sl, LAYER_SETTER):
        lo = site - 0x20
        data = sl.read(sl.va_to_off(lo), 0x20)
        is14 = False
        for i in md.disasm(data, lo):
            if i.id == 0:
                continue
            if i.address >= site:
                break
            if i.mnemonic in ("mov", "movw") and i.operands and i.operands[0].type == 1 and _regnum(md, i.operands[0].reg) == 0:
                try:
                    if i.operands[1].imm == 0x14:
                        is14 = True
                except Exception:
                    pass
        if is14:
            f = _fn(idx, site)
            if f:
                layer14.add(f)
    print("  layer-0x14 callers: %d" % len(layer14))

    # FSIM vocabulary referencers
    fsim = set()
    for target in (FSIM_PREVIEW, FSIM_SUB):
        for site in _call_sites_to(sl, target):
            f = _fn(idx, site)
            if f:
                fsim.add(f)
    for val in (FSIM_TABLE,):
        for h in sl.literal_refs(val):
            f = _fn(idx, h["va"])
            if f:
                fsim.add(f)
    for off, text in sl.strings(4):
        if "FIC\\FSIM\\" in text:
            for h in sl.literal_refs(VA_BASE + off):
                f = _fn(idx, h["va"])
                if f:
                    fsim.add(f)
    print("  FSIM-vocabulary functions: %s" % (sorted("0x%08X" % f for f in fsim) or "NONE"))

    inter = A & layer14 & fsim
    print("  A ∩ layer14: %s" % (sorted("0x%08X" % f for f in (A & layer14)) or "EMPTY"))
    print("  A ∩ FSIM: %s" % (sorted("0x%08X" % f for f in (A & fsim)) or "EMPTY"))
    print("  A ∩ layer14 ∩ FSIM: %s" % (sorted("0x%08X" % f for f in inter) or "EMPTY"))
    return A, layer14, fsim, inter


def check(sl, idx, md):
    entries, base_refs, elem_refs, adr = q1(sl, idx)
    code_loads, stores = q2(sl, idx, md)
    A, layer14, fsim, inter = q3(sl, idx, md)
    failures = 0
    if len(entries) != 27:
        print("FAIL table entry count expected 27, got %d" % len(entries)); failures += 1
    if base_refs:
        print("FAIL held refs to table base: %s" % base_refs); failures += 1
    if elem_refs:
        print("FAIL held refs to table elements: %s" % elem_refs); failures += 1
    if code_loads or stores:
        print("FAIL SnapOneHold_Create stores code pointers: %s %s" % (code_loads, stores)); failures += 1
    if inter:
        print("NOTE non-empty intersection: %s" % inter)
    print("\n%d failure(s)" % failures)
    return 0 if failures == 0 else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    if not args.check:
        parser.error("choose --check")
    try:
        sl = xhalf.load_slice("app")
    except xhalf.ArtifactError as exc:
        print("t344_scan.py: artifact error: %s" % exc, file=sys.stderr)
        return 1
    print("# slice %s  %d B  sha256 %s" % (sl.name, sl.size, sl.sha256))
    return check(sl, xhalf.FunctionIndex(), _md())


if __name__ == "__main__":
    raise SystemExit(main())
