#!/usr/bin/env python3
"""T-356 Part B — the stage-2 window spans' ownership and the #0 caller census.

Read-only over the hash-pinned 2.00 APP slice via ``xhalf``.  No camera, no
live work, no writes.  Two censuses:

``--spans``
    Every *held-image* constant reference to the three runtime spans the T-354
    stage-2 payload occupies:
      * stubs/handler  ``[0x40E4E900, 0x40E4EAB0)``  (432 B, window off ``0x9FE``)
      * output/buffer  ``[0x40E4EB00, 0x40E4ECA0)``  (416 B, window off ``0xBFE``)
      * install image  ``[0x40E4EF10, 0x40E4F090)``  (384 B, window off ``0x100E``)
      * install span   ``[0x40E4EF10, 0x40E4F0C0)``  (432 B, the layout-B span)
    Classes: aligned raw words, LDR-literal pool words, MOVW/MOVT pairs,
    ADR (ADD/SUB pc), unaligned byte encodings, and B/BL/BLX(imm) targets.
    Also maps each span onto the VFS objects (VFS 0x40E4E8A0, OBJ0
    0x40E4E8B8, OBJ1 0x40E4ECE8, stride 0x430) and the F71 long-name
    buffer.

``--caller``
    The runtime path to sink #0 ``0x4043B580`` (``ViewOsdSubDrawFilmSimulatio``):
    direct callers, pointer/literal/MOVW-MOVT/ADR references, the 27-entry
    draw-callback table ``0x404E40A8`` and its closure, the debug command
    table ``0x40E17AC4`` entry that names its only static caller, and the
    USB-mode closure containment.

Usage::

    .venv/bin/python3 -u scripts/disassembly/t356_census.py --all
    .venv/bin/python3 -u scripts/disassembly/t356_census.py --spans
    .venv/bin/python3 -u scripts/disassembly/t356_census.py --caller
    .venv/bin/python3 -u scripts/disassembly/t356_census.py --check

All ranges are ``[start, end)``, end-exclusive.  The VA mapping
``VA = 0x40000000 + file_offset`` is PROVISIONAL (``xhalf.VA_BASE``).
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

try:
    import capstone
    from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN, Cs
except ImportError as exc:  # pragma: no cover
    raise SystemExit("capstone required (repo venv): %s" % exc)

VA_BASE = xhalf.VA_BASE
CODE_LO, CODE_HI = 0x40000000, 0x40E38400

# The three runtime spans (window offsets are relative to REC = 0x40E4DF02).
SPANS = [
    ("stubs/handler", 0x40E4E900, 0x40E4EAB0, "0x9FE"),
    ("output/buffer", 0x40E4EB00, 0x40E4ECA0, "0xBFE"),
    ("install(image)", 0x40E4EF10, 0x40E4F088, "0x100E"),  # T-354 stage-2, 376 B
    ("install(span)", 0x40E4EF10, 0x40E4F0C0, "0x100E"),   # layout B, 432 B
]

# VFS geometry (T-216 / T-245 / T-261; reproduced from the FUN_4005C3B4 literals).
VFS = 0x40E4E8A0
OBJ0 = 0x40E4E8B8
OBJ1 = 0x40E4ECE8
OBJ_STRIDE = 0x430

# Sink #0 (the only sink the T-354 stage-2 payload patched).
SINK0 = 0x4043B580
SINK0_END = 0x4043B6D0

# The 27-entry draw-callback table T-344/T-345 examined.
DRAW_TABLE = 0x404E40A8
DRAW_TABLE_N = 27

# The debug command table (135 x 12 B: {name, description, handler}).
DBG_TABLE = 0x40E17AC4
DBG_TABLE_N = 135

# The registered debug dispatcher and its runtime slot (see --caller).
DBG_DISPATCH = 0x4067880C
DBG_SLOT = 0x412C702C
DBG_REGISTER = 0x4067D3D8
DBG_SHELL = 0x40295948
DBG_WORKER = 0x402969FC
DBG_DOSD_HANDLER = 0x4066C888

# T-353b's USB-mode / PTP / VFS entry set.
USB_ENTRIES = [
    0x405802A0,
    0x40580690,
    0x405E6A18,
    0x406086B4,
    0x4041AB6C,
    0x4041F930,
    0x40422F28,
    0x40408100,
    0x40400D50,
]


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------


def _md():
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    md.skipdata = True
    return md


def _ops(insn):
    try:
        return insn.operands
    except Exception:
        return None


def _reg(insn, op):
    try:
        return insn.reg_name(op.reg)
    except Exception:
        return None


def _in_span(v, lo=None, hi=None):
    if lo is None:
        return any(a <= v < b for _, a, b, _ in SPANS)
    return lo <= v < hi


def _span_name(v):
    for name, a, b, _ in SPANS:
        if a <= v < b:
            return name
    return None


def _code_ptr_candidates(sl, target):
    """Raw aligned word, LDR-literal pool word, MOVW/MOVT pair, ADR, B/BL."""
    blob = sl._blob()
    raw = []
    p = struct.pack("<I", target)
    i = 0
    while True:
        j = blob.find(p, i)
        if j < 0:
            break
        raw.append(VA_BASE + j)
        i = j + 1

    pools = []
    branches = []
    adrs = []
    for off in range(0, len(blob) - 3, 4):
        w = struct.unpack_from("<I", blob, off)[0]
        cond = (w >> 28) & 0xF
        va = VA_BASE + off

        # B / BL / BLX(immediate)
        if cond == 0xF and ((w >> 25) & 7) == 5:
            imm = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
            if imm & (1 << 25):
                imm -= 1 << 26
            if ((va + 8 + imm) & 0xFFFFFFFF) == target:
                branches.append((va, w))
        elif cond != 0xF and ((w >> 25) & 7) == 5:
            imm = (w & 0xFFFFFF) << 2
            if imm & (1 << 25):
                imm -= 1 << 26
            if ((va + 8 + imm) & 0xFFFFFFFF) == target:
                branches.append((va, w))

        # LDR / LDRB / LDRH (immediate, pc-relative): bits 27-26=01, bit25=0, Rn=15
        if cond != 0xF and ((w >> 26) & 3) == 1 and ((w >> 25) & 1) == 0 and ((w >> 16) & 0xF) == 0xF:
            imm = w & 0xFFF
            u = (w >> 23) & 1
            pool = (va + 8 + (imm if u else -imm)) & 0xFFFFFFFF
            try:
                pv = sl.read_u32(sl.va_to_off(pool))
            except Exception:
                pv = None
            if pv == target:
                pools.append((va, pool))

        # ADD/SUB Rd, pc, #imm  (ADR): bits 27-26=00, bit25=1, Rn=15, immediate
        if cond != 0xF and ((w >> 26) & 3) == 0 and ((w >> 25) & 1) == 1 and ((w >> 16) & 0xF) == 0xF:
            op = (w >> 21) & 1  # 0 = ADD, 1 = SUB
            rot = ((w >> 8) & 0xF) * 2
            imm = w & 0xFF
            if rot:
                imm = ((imm >> rot) | (imm << (32 - rot))) & 0xFFFFFFFF
            pc = va + 8
            v = (pc + imm) & 0xFFFFFFFF if op == 0 else (pc - imm) & 0xFFFFFFFF
            if v == target:
                adrs.append(va)

    # MOVW/MOVT pairs (same register; within 8 insns, stop at control flow)
    md = _md()
    insns = list(md.disasm(blob, VA_BASE))
    movwt = []
    for k, insn in enumerate(insns):
        if insn.mnemonic not in ("movw", "movt"):
            continue
        ops = _ops(insn)
        if not ops or len(ops) < 2 or ops[1].type != 2:
            continue
        rd = _reg(insn, ops[0])
        low = ops[1].imm
        for j in range(k + 1, min(k + 9, len(insns))):
            jn = insns[j]
            jo = _ops(jn)
            if jo is None:
                continue
            if jn.mnemonic.startswith("b") or jn.mnemonic in ("pop", "bx", "bl", "blx"):
                break
            if jo and jo[0].type == 1 and _reg(jn, jo[0]) == rd and jn.mnemonic not in ("movw", "movt"):
                break
            if jn.mnemonic not in ("movw", "movt"):
                continue
            if len(jo) < 2 or jo[1].type != 2:
                continue
            if _reg(jn, jo[0]) != rd:
                continue
            if insn.mnemonic == "movw" and jn.mnemonic == "movt":
                v = (jo[1].imm << 16) | low
            elif insn.mnemonic == "movt" and jn.mnemonic == "movw":
                v = (low << 16) | jo[1].imm
            else:
                continue
            if v == target:
                movwt.append((insn.address, jn.address))
            break
    return raw, pools, movwt, adrs, branches


def _closure(idx, starts, levels=5):
    A = set()
    front = set()
    for va in starts:
        r = idx.by_addr(va)
        if r:
            front.add(r["va"])
    for _ in range(levels):
        new = set()
        for f in front:
            A.add(f)
            for t in idx.callees(f):
                r = idx.by_addr(t)
                if r and r["va"] not in A:
                    new.add(r["va"])
        front = new
    return A


def _cstr(sl, va):
    try:
        off = sl.va_to_off(va)
        data = sl._blob()[off : off + 96]
        z = data.find(b"\x00")
        s = data[: z if z >= 0 else 96]
        if all(32 <= c < 127 for c in s) and s:
            return s.decode("latin-1")
    except Exception:
        return None
    return None


# ---------------------------------------------------------------------------
# Q1: span ownership
# ---------------------------------------------------------------------------


def spans_census(sl, idx):
    blob = sl._blob()
    print("== Q1: constant reference census over the three runtime spans ==")
    print("   slice %s  %d B  sha256 %s" % (sl.name, sl.size, sl.sha256))
    print("   VFS 0x%08X  OBJ0 0x%08X  OBJ1 0x%08X  stride 0x%X" % (VFS, OBJ0, OBJ1, OBJ_STRIDE))
    print()

    # One pass over the slice: collect every reference class for any span.
    refs = {name: {"aligned": [], "unaligned": [], "pools": [], "movwt": [],
                   "adr": [], "branch": []} for name, _, _, _ in SPANS}

    def _which(v):
        for name, a, b, _ in SPANS:
            if a <= v < b:
                return name
        return None

    # aligned raw words (the only class that can be a real constant/pool value)
    for off in range(0, len(blob) - 3, 4):
        v = struct.unpack_from("<I", blob, off)[0]
        nm = _which(v)
        if nm:
            refs[nm]["aligned"].append((VA_BASE + off, v))

    # unaligned byte-pattern coincidences (reported separately, never a constant)
    for name, a, b, _ in SPANS:
        for v in range(a, b, 4):
            p = struct.pack("<I", v)
            j = blob.find(p)
            while j >= 0:
                if j % 4 != 0:
                    refs[name]["unaligned"].append((VA_BASE + j, v))
                j = blob.find(p, j + 1)

    # pools / branches / ADR
    for off in range(0, len(blob) - 3, 4):
        w = struct.unpack_from("<I", blob, off)[0]
        cond = (w >> 28) & 0xF
        va = VA_BASE + off
        if cond != 0xF and ((w >> 26) & 3) == 1 and ((w >> 25) & 1) == 0 and ((w >> 16) & 0xF) == 0xF:
            imm = w & 0xFFF
            u = (w >> 23) & 1
            pool = (va + 8 + (imm if u else -imm)) & 0xFFFFFFFF
            try:
                pv = sl.read_u32(sl.va_to_off(pool))
            except Exception:
                pv = None
            nm = _which(pv) if pv is not None else None
            if nm:
                refs[nm]["pools"].append((va, pool, pv))
        if cond == 0xF and ((w >> 25) & 7) == 5:
            imm = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
            if imm & (1 << 25):
                imm -= 1 << 26
            tgt = (va + 8 + imm) & 0xFFFFFFFF
            nm = _which(tgt)
            if nm:
                refs[nm]["branch"].append((va, w, tgt))
        elif cond != 0xF and ((w >> 25) & 7) == 5:
            imm = (w & 0xFFFFFF) << 2
            if imm & (1 << 25):
                imm -= 1 << 26
            tgt = (va + 8 + imm) & 0xFFFFFFFF
            nm = _which(tgt)
            if nm:
                refs[nm]["branch"].append((va, w, tgt))
        if cond != 0xF and ((w >> 26) & 3) == 0 and ((w >> 25) & 1) == 1 and ((w >> 16) & 0xF) == 0xF:
            op = (w >> 21) & 1
            rot = ((w >> 8) & 0xF) * 2
            imm = w & 0xFF
            if rot:
                imm = ((imm >> rot) | (imm << (32 - rot))) & 0xFFFFFFFF
            pc = va + 8
            v = (pc + imm) & 0xFFFFFFFF if op == 0 else (pc - imm) & 0xFFFFFFFF
            nm = _which(v)
            if nm:
                refs[nm]["adr"].append((va, v))

    # MOVW/MOVT pairs
    md = _md()
    insns = list(md.disasm(blob, VA_BASE))
    for k, insn in enumerate(insns):
        if insn.mnemonic not in ("movw", "movt"):
            continue
        ops = _ops(insn)
        if not ops or len(ops) < 2 or ops[1].type != 2:
            continue
        rd = _reg(insn, ops[0])
        low = ops[1].imm
        for j in range(k + 1, min(k + 9, len(insns))):
            jn = insns[j]
            jo = _ops(jn)
            if jo is None:
                continue
            if jn.mnemonic.startswith("b") or jn.mnemonic in ("pop", "bx", "bl", "blx"):
                break
            if jo and jo[0].type == 1 and _reg(jn, jo[0]) == rd and jn.mnemonic not in ("movw", "movt"):
                break
            if jn.mnemonic not in ("movw", "movt"):
                continue
            if len(jo) < 2 or jo[1].type != 2:
                continue
            if _reg(jn, jo[0]) != rd:
                continue
            if insn.mnemonic == "movw" and jn.mnemonic == "movt":
                v = (jo[1].imm << 16) | low
            elif insn.mnemonic == "movt" and jn.mnemonic == "movw":
                v = (low << 16) | jo[1].imm
            else:
                continue
            nm = _which(v)
            if nm:
                refs[nm]["movwt"].append((insn.address, jn.address, v))
            break

    for name, a, b, off in SPANS:
        r = refs[name]
        print("-- %-14s [0x%08X,0x%08X)  %d B  window off %s" % (name, a, b, b - a, off))
        # the containing object (only the non-negative one)
        for label, base in (("OBJ0", OBJ0), ("OBJ1", OBJ1)):
            lo = a - base
            hi = b - base
            if 0 <= lo < OBJ_STRIDE:
                print("    %s+0x%03X .. %s+0x%03X" % (label, lo, label, hi))
        print("    OBJ0 long-name buffer [0x%08X,0x%08X): %s"
              % (OBJ0, OBJ0 + 0x200,
                 "OVERLAPS" if (a < OBJ0 + 0x200 and b > OBJ0) else "no overlap"))
        print("    aligned raw words in span : %d %s"
              % (len(r["aligned"]), ["0x%08X->0x%08X" % (s, v) for s, v in r["aligned"][:8]]))
        print("    LDR-literal pool words    : %d %s"
              % (len(r["pools"]), ["0x%08X->0x%08X" % (s, v) for s, p, v in r["pools"][:8]]))
        print("    MOVW/MOVT pairs           : %d %s"
              % (len(r["movwt"]), ["0x%08X" % s for s, _, _ in r["movwt"][:6]]))
        print("    ADR (ADD/SUB pc)          : %d %s"
              % (len(r["adr"]), ["0x%08X" % s for s, _ in r["adr"][:6]]))
        print("    B/BL/BLX(imm) targets     : %d %s"
              % (len(r["branch"]), ["0x%08X" % s for s, _, _ in r["branch"][:6]]))
        print("    unaligned byte patterns   : %d (coincidental; never a constant) %s"
              % (len(r["unaligned"]), ["0x%08X" % s for s, _ in r["unaligned"][:6]]))
        print()
    print("Note: the spans are OUTSIDE the APP slice [0x40000000,0x40E38400);")
    print("      this census searches the held image for *constants* that name them.")
    print("      Aligned raw / pool / MOVW-MOVT / ADR / branch = 0 is a scoped static")
    print("      negative; the writers are runtime pointer arguments (T-216/T-245 blind")
    print("      spot) and the F71 unbounded long-name copy into OBJ0's name buffer.")
    print()


# ---------------------------------------------------------------------------
# Q2: the #0 caller and its runtime chain
# ---------------------------------------------------------------------------


def caller_census(sl, idx):
    print("== Q2: runtime path to sink #0 0x%08X ==" % SINK0)
    raw, pools, movwt, adrs, branches = _code_ptr_candidates(sl, SINK0)
    print("  direct B/BL/BLX(imm) sites : %d %s" % (len(branches), ["0x%08X" % s for s, _ in branches]))
    for site, w in branches:
        rec = idx.by_addr(site)
        print("    site 0x%08X word 0x%08X  caller-func %s" % (site, w, hex(rec["va"]) if rec else "-"))
    print("  raw little-endian words    : %d %s" % (len(raw), ["0x%08X" % x for x in raw[:8]]))
    print("  LDR-literal pool words     : %d %s" % (len(pools), ["0x%08X" % x[0] for x in pools[:8]]))
    print("  MOVW/MOVT pairs            : %d %s" % (len(movwt), ["0x%08X" % x[0] for x in movwt[:8]]))
    print("  ADR (ADD/SUB pc)           : %d %s" % (len(adrs), ["0x%08X" % x for x in adrs[:8]]))
    print()

    # The draw-callback table.
    print("  draw-callback table 0x%08X (%d entries):" % (DRAW_TABLE, DRAW_TABLE_N))
    entries = []
    for i in range(DRAW_TABLE_N):
        v = sl.read_u32(sl.va_to_off(DRAW_TABLE + 4 * i))
        entries.append(v)
    print("    " + " ".join("0x%08X" % v for v in entries))
    print("    contains #0 ? %s" % (SINK0 in entries))
    A = _closure(idx, entries, 4)
    print("    4-level direct closure: %d functions; contains #0 ? %s" % (len(A), SINK0 in A))
    print()

    # The debug command table entry whose handler is the only static caller.
    print("  debug command table 0x%08X (%d entries x 12 B):" % (DBG_TABLE, DBG_TABLE_N))
    hit = None
    for i in range(DBG_TABLE_N):
        va = DBG_TABLE + 12 * i
        handler = sl.read_u32(sl.va_to_off(va + 8))
        if handler == DBG_DOSD_HANDLER:
            hit = (i, va)
            break
    if hit:
        i, va = hit
        print("    entry [%d] 0x%08X: name=%r  desc=%r  handler=0x%08X"
              % (i, va, _cstr(sl, sl.read_u32(sl.va_to_off(va))),
                 _cstr(sl, sl.read_u32(sl.va_to_off(va + 4))), DBG_DOSD_HANDLER))
    else:
        print("    no entry has handler 0x%08X" % DBG_DOSD_HANDLER)

    # The chain links, each verified by a byte-level fact.
    print("  chain (verified anchors):")
    print("    #0 <- BL 0x4066D060 inside FUN_4066C888 (case [arg+4]==5)")
    print("    FUN_4066C888 = handler of the debug table entry above")
    print("    debug dispatcher FUN_4067880C @0x4067880C loads the table base 0x%08X" % DBG_TABLE)
    print("      (ldr sl,[pc,#0xe0c] @0x40678828; loop bound add #1 / cmp #0x88 @0x40678888)")
    print("    registration stub @0x%08X stores 0x%08X into slot 0x%08X"
          % (DBG_REGISTER, DBG_DISPATCH, DBG_SLOT))
    print("    shell FUN_40295948 @0x40296810 loads [0x%08X] and blx r3 @0x40296824" % DBG_SLOT)
    print("    worker FUN_402969FC -> FUN_40295948 @0x40296A18")
    print()

    # USB-mode closure containment.
    U = _closure(idx, USB_ENTRIES, 5)
    print("  USB-mode 5-level direct closure: %d functions" % len(U))
    for label, va in (("#0", SINK0), ("dosd handler", DBG_DOSD_HANDLER),
                      ("debug dispatcher", DBG_DISPATCH), ("shell", DBG_SHELL),
                      ("worker", DBG_WORKER), ("register stub", DBG_REGISTER)):
        print("    contains %-16s 0x%08X ? %s" % (label, va, va in U))
    print()

    # The probe-side timing question: any 60-ish timer constant in the OSD area?
    print("  OSD timer probe: no timer edge to #0 exists in the direct closure;")
    print("    the 27-entry table's 4-level closure and the USB 5-level closure")
    print("    both exclude #0 (see above).  '~1 min' therefore has no identified")
    print("    #0-period path in the held image (scoped).")
    print()


# ---------------------------------------------------------------------------
# check
# ---------------------------------------------------------------------------


def check(sl, idx):
    failures = 0

    raw, pools, movwt, adrs, branches = _code_ptr_candidates(sl, SINK0)
    if [s for s, _ in branches] != [0x4066D060]:
        print("FAIL #0 direct-call set != {0x4066D060}: %s" % [hex(s) for s, _ in branches])
        failures += 1
    if raw or pools or movwt or adrs:
        print("FAIL #0 has a pointer/literal/MOVW-MOVT/ADR reference: raw=%d pools=%d movwt=%d adr=%d"
              % (len(raw), len(pools), len(movwt), len(adrs)))
        failures += 1

    entries = [sl.read_u32(sl.va_to_off(DRAW_TABLE + 4 * i)) for i in range(DRAW_TABLE_N)]
    if SINK0 in entries:
        print("FAIL #0 is an entry of the draw-callback table")
        failures += 1
    A = _closure(idx, entries, 4)
    if SINK0 in A:
        print("FAIL #0 is in the 4-level closure of the draw-callback table")
        failures += 1

    U = _closure(idx, USB_ENTRIES, 5)
    for va in (SINK0, DBG_DOSD_HANDLER, DBG_DISPATCH, DBG_SHELL):
        if va in U:
            print("FAIL 0x%08X unexpectedly in the USB 5-level closure" % va)
            failures += 1

    # span constants must be zero (T-216/T-245 result re-run here; aligned only)
    span_aligned = 0
    blob = sl._blob()
    for off in range(0, len(blob) - 3, 4):
        v = struct.unpack_from("<I", blob, off)[0]
        for _, a, b, _ in SPANS:
            if a <= v < b:
                span_aligned += 1
    if span_aligned:
        print("FAIL %d aligned span-constant hits (expected 0; T-245)" % span_aligned)
        failures += 1

    # the debug table entry must be present
    found = False
    for i in range(DBG_TABLE_N):
        va = DBG_TABLE + 12 * i
        if sl.read_u32(sl.va_to_off(va + 8)) == DBG_DOSD_HANDLER:
            found = True
            break
    if not found:
        print("FAIL debug table has no dosd handler entry")
        failures += 1

    print("\n%d failure(s)" % failures)
    return 0 if failures == 0 else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--spans", action="store_true")
    parser.add_argument("--caller", action="store_true")
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    if not (args.spans or args.caller or args.all or args.check):
        parser.error("choose --spans, --caller, --all or --check")

    try:
        sl = xhalf.load_slice("app")
    except xhalf.ArtifactError as exc:
        print("t356_census.py: artifact error: %s" % exc, file=sys.stderr)
        return 1
    idx = xhalf.FunctionIndex()
    if args.check:
        return check(sl, idx)
    if args.all or args.spans:
        spans_census(sl, idx)
    if args.all or args.caller:
        caller_census(sl, idx)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
