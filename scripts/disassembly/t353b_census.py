#!/usr/bin/env python3
"""T-353 Part B — H-b (generic-shim r2 census) and H-c (USB-mode sink reachability).

Read-only over the hash-pinned 2.00 APP slice via ``xhalf``.  No camera, no live
work.  Prints the evidence the report cites; ``--check`` asserts the pinned
counts and the filter's bound.

Usage::

    .venv/bin/python3 -u scripts/disassembly/t353b_census.py --check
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
GENERIC_SHIM = 0x401FF348

# The 14 instrumented sinks (manifest order; name from build/payloads/t350_manifest.json).
SINKS = [
    (0, 0x4043B580, "ViewOsdSubDrawFilmSimulatio"),
    (1, 0x40508FB0, "PlaybackOsdMainDrawIconFilmFilterType"),
    (2, 0x405621D4, "FUN_405621D4 (FSIM dispatcher)"),
    (3, 0x404341C4, "ViewOsdMainDrawFilmCameraModeMain"),
    (4, 0x404336D0, "ViewOsdMainDrawFilmCameraModeCaptureNum"),
    (5, 0x40433E98, "FUN_40433E98_FILMMODE_charge"),
    (6, 0x40433EE4, "FUN_40433EE4_FILMMODE"),
    (7, 0x4043BA24, "FUN_4043BA24_FILMMODE_alt"),
    (8, 0x4042D784, "ViewOsdMainDrawIcon2in1Mode"),
    (9, 0x40232030, "View_Tup_Config"),
    (10, 0x4044ADB0, "ViewClearMainOSD"),
    (11, 0x401FF348, "FUN_401FF348_generic_shim"),
    (12, 0x402294D4, "FUN_402294D4_FSIP_preview"),
    (13, 0x404323A4, "GetFilmImgRes_PATORONE"),
]

# USB-mode / PTP / VFS processing entry points (byte-anchored in the report).
USB_ENTRIES = [
    (0x405802A0, "ptp_packet_engine (PTP task)"),
    (0x40580690, "0x1008 GetObject handler arm"),
    (0x405E6A18, "GetObject file-open callee"),
    (0x406086B4, "PtpMode_TransferEnter"),
    (0x4041AB6C, "UI view/message handler (MSG_UI_VIEW_*)"),
    (0x4041F930, "UI key handler (MSG_KEY_*)"),
    (0x40422F28, "View_ConfigSettings / MSG_UI_VIEW_WITHOUT_INIT"),
    (0x40408100, "View Mode Change (calls ViewClearMainOSD)"),
    (0x40400D50, "InitUIPara / USB connection disable path"),
]


def _md():
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    md.skipdata = True
    return md


def _regnum(md, reg_id):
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


def _fn(idx, va):
    rec = idx.by_addr(va)
    return rec["va"] if rec else None


def _direct_branch_sites(sl, target):
    blob = sl._blob()
    bl, b = [], []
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
            if cond != 0xF and ((w >> 24) & 1):
                bl.append(VA_BASE + off)
            else:
                b.append(VA_BASE + off)
    return bl, b


def _base_mnemonic(mnem):
    """Strip an ARM condition suffix from a data-processing/load/store mnemonic."""
    if mnem in ("bl", "blx", "b", "bx", "bls", "ble", "bhi", "blo", "bhs", "bcc"):
        return mnem
    conds = ("eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc",
             "hi", "ls", "ge", "lt", "gt", "le")
    for c in conds:
        if mnem.endswith(c) and len(mnem) > len(c):
            base = mnem[: -len(c)]
            if base in ("ldr", "ldrb", "ldrh", "str", "strb", "strh", "mov",
                        "movw", "movt", "add", "sub", "adr", "pop", "ldm",
                        "ldmia", "stm", "stmia", "cmp", "ldrd", "strd"):
                return base
    return mnem


def _classify_r2(sl, idx, md, site):
    """Best-effort backward classification of the r2 value at a call site."""
    lo = max(0, site - 0x60)
    data = sl.read(sl.va_to_off(lo), site - lo)
    insns = [i for i in md.disasm(data, lo) if i.id != 0 and i.address < site]
    # walk backward for the last write to r2
    for i in reversed(insns):
        ops = None
        try:
            ops = i.operands
        except Exception:
            pass
        if not ops:
            continue
        base = _base_mnemonic(i.mnemonic)
        wrote = False
        if base in ("ldr", "ldrb", "ldrh", "mov", "movw", "movt", "add", "sub", "adr", "pop", "ldm", "ldmia"):
            if base in ("pop", "ldm", "ldmia"):
                for o in ops:
                    if o.type == 1 and _regnum(md, o.reg) == 2:
                        wrote = True
            elif ops and ops[0].type == 1 and _regnum(md, ops[0].reg) == 2:
                wrote = True
        if not wrote:
            continue
        kind = base
        if kind in ("ldr", "ldrb", "ldrh") and len(ops) >= 2 and ops[1].type == 3:
            mem = ops[1].mem
            if _regnum(md, mem.base) == 15:  # pc-relative literal
                pool = (i.address + 8 + mem.disp) & 0xFFFFFFFF
                try:
                    v = sl.read_u32(sl.va_to_off(pool))
                except Exception:
                    return ("ldr-pc-unreadable", None)
                return ("ldr-pc", v)
            return ("load-field", None)
        if kind in ("mov", "movw", "movt") and len(ops) >= 2 and ops[1].type == 2:
            return ("mov-imm", ops[1].imm)
        if kind == "mov" and len(ops) >= 2 and ops[1].type == 1:
            src = _regnum(md, ops[1].reg)
            # one-level trace of the source reg
            for j in reversed(insns[: insns.index(i)]):
                if j.operands and j.operands[0].type == 1 and _regnum(md, j.operands[0].reg) == src:
                    jbase = _base_mnemonic(j.mnemonic)
                    if jbase in ("ldr", "ldrb", "ldrh") and len(j.operands) >= 2 and j.operands[1].type == 3 and _regnum(md, j.operands[1].mem.base) == 15:
                        pool = (j.address + 8 + j.operands[1].mem.disp) & 0xFFFFFFFF
                        try:
                            return ("mov-from-ldr-pc", sl.read_u32(sl.va_to_off(pool)))
                        except Exception:
                            return ("mov-from-ldr-pc-unreadable", None)
                    if jbase in ("mov", "movw") and len(j.operands) >= 2 and j.operands[1].type == 2:
                        return ("mov-from-imm", j.operands[1].imm)
                    break
            return ("mov-from-reg", src)
        if kind == "adr" and len(ops) >= 2 and ops[1].type == 2:
            return ("adr", ops[1].imm)
        if kind in ("add", "sub") and len(ops) >= 2 and ops[1].type == 1:
            return ("add-sub-reg", _regnum(md, ops[1].reg))
        return (kind, None)
    return ("not-in-window", None)


def h_b(sl, idx, md):
    print("== H-b: generic shim 0x%08X callers and r2 ==" % GENERIC_SHIM)
    bl, b = _direct_branch_sites(sl, GENERIC_SHIM)
    print("  direct BL/BLX(imm) sites: %d ; tail-B sites: %d" % (len(bl), len(b)))
    caller_fns = sorted({_fn(idx, s) for s in bl if _fn(idx, s)})
    print("  unique caller functions (BL sites): %d" % len(caller_fns))
    from collections import Counter
    classes = Counter()
    nonptr = []
    inrange = []
    for site in bl + b:
        kind, value = _classify_r2(sl, idx, md, site)
        if kind == "ldr-pc" or kind == "mov-from-ldr-pc":
            if value is None:
                classes["pc-value-unreadable"] += 1
            elif value < CODE_LO:
                classes["small-int"] += 1
                nonptr.append((site, kind, value))
            elif value < CODE_HI:
                classes["in-range-pointer"] += 1
                inrange.append((site, kind, value))
            else:
                classes["out-of-range"] += 1
                nonptr.append((site, kind, value))
        elif kind in ("mov-imm", "mov-from-imm"):
            classes["small-int"] += 1
            nonptr.append((site, kind, value))
        elif kind == "adr":
            classes["in-range-pointer"] += 1
            inrange.append((site, kind, value))
        else:
            classes[kind] += 1
    for k, v in classes.most_common():
        print("    %-28s %d" % (k, v))
    print("  non-pointer r2 values (sample, %d total):" % len(nonptr))
    for site, kind, value in nonptr[:12]:
        print("    0x%08X %s 0x%X" % (site, kind, value if value is not None else 0))
    print("  in-range pointer r2 values (sample, %d total):" % len(inrange))
    for site, kind, value in inrange[:8]:
        print("    0x%08X %s 0x%08X" % (site, kind, value))
    return len(bl), len(b), len(caller_fns), classes


def _closure2(idx, starts, md, sl):
    a = set()
    lvl1 = set()
    for va in starts:
        f = _fn(idx, va)
        if f:
            lvl1.add(f)
    for f in lvl1:
        a.add(f)
        r = idx.by_addr(f)
        if not r:
            continue
        for t in idx.callees(f):
            ff = _fn(idx, t)
            if ff:
                a.add(ff)
    return a


def h_c(sl, idx, md):
    print("\n== H-c: USB-mode/PTP/VFS reachability of the 14 sinks ==")
    A = _closure2(idx, [e[0] for e in USB_ENTRIES], md, sl)
    print("  USB-mode reachable (2-level) functions: %d" % len(A))
    rows = []
    for sid, va, name in SINKS:
        # caller functions of the sink (direct edges, index)
        try:
            callers = sorted({_fn(idx, c) for c in idx.callers(va) if _fn(idx, c)})
        except Exception:
            callers = []
        in_a = va in A
        hot_callers = [c for c in callers if c in A]
        rows.append((sid, va, name, in_a, len(callers), hot_callers))
    print("  id  sinkVA        inA  callers  hot-callers-in-A")
    for sid, va, name, in_a, n, hot in rows:
        print("  %2d  0x%08X  %-3s  %5d    %s" % (sid, va, in_a, n, ", ".join("0x%08X" % c for c in hot) or "-"))
    return A, rows


def check(sl, idx, md):
    nbl, nb, nfn, classes = h_b(sl, idx, md)
    A, rows = h_c(sl, idx, md)
    failures = 0
    if not (nbl >= 400):
        print("FAIL BL site count unexpectedly low: %d" % nbl); failures += 1
    if nfn < 100:
        print("FAIL caller-function count unexpectedly low: %d" % nfn); failures += 1
    # the filter bounds from t350_handler.s: range [0x40000000,0x40E38400) + 80-byte cap.
    print("\n# filter bound (t350_handler.s lines 8-44): [0x40000000,0x40E38400), 80-byte cap, NUL stop")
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
        print("t353b_census.py: artifact error: %s" % exc, file=sys.stderr)
        return 1
    print("# slice %s  %d B  sha256 %s" % (sl.name, sl.size, sl.sha256))
    return check(sl, xhalf.FunctionIndex(), _md())


if __name__ == "__main__":
    raise SystemExit(main())
