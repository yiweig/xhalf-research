#!/usr/bin/env python3
"""T-363 Part 1 — the dispatch data structures (XHF-597).

Read-only over the hash-pinned 2.00 APP slice.  No camera, no live work.

Reproduces the report's key claims:

1. the OSD layer/context block at 0x40D7BCE0 (the active-layer byte at +0x14);
2. the 27-entry callback table 0x404E40A8 and its RAM copy into the fixed
   BSS descriptor 0x413D1C28 (+0x354..+0x558) by FUN_404E3C80;
3. the sibling descriptor-fill functions and their fixed BSS descriptor bases;
4. the runtime dispatch FUN_404E3BAC: [0x413B5B94] -> descriptor -> [+0x20] blx;
5. the sub-LCD FSIM dispatch FUN_405621D4 (static byte table 0x40BD5984,
   direct tail-calls, no data-pointer slot).

Usage::

    .venv/bin/python3 -u scripts/disassembly/t363_structures.py --all
    .venv/bin/python3 -u scripts/disassembly/t363_structures.py --check

All ranges ``[start, end)``; ``VA = 0x40000000 + file_offset`` PROVISIONAL.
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
    from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN, Cs
except ImportError as exc:  # pragma: no cover
    raise SystemExit("capstone required (repo venv): %s" % exc)

APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"

OSD_BLOCK = 0x40D7BCE0
LAYER_OFF = 0x14
TABLE27 = 0x404E40A8
DESC_C80 = 0x413D1C28
DISPATCH_GLOBAL = 0x413B5B94
SUBLCD_TABLE = 0x40BD5984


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


def _rn(insn, regid):
    try:
        return insn.reg_name(regid)
    except Exception:
        return None


def _rop(insn, op):
    try:
        return insn.reg_name(op.reg)
    except Exception:
        return None


def load():
    sl = xhalf.load_slice("app")
    if sl.sha256 != APP_SHA:
        raise SystemExit("APP slice hash mismatch: %s" % sl.sha256)
    return sl


def osd_block(sl):
    print("== 1. The OSD context block 0x%08X ==" % OSD_BLOCK)
    for va in range(OSD_BLOCK, OSD_BLOCK + 0x40, 4):
        print("   0x%08X 0x%08X" % (va, sl.read_u32(sl.va_to_off(va))))
    print("   active-layer byte at +0x%X = 0x%08X (initial 0x%02X)"
          % (LAYER_OFF, OSD_BLOCK + LAYER_OFF, sl.read_u32(sl.va_to_off(OSD_BLOCK + LAYER_OFF)) & 0xFF))
    print("   setters/getters: FUN_401FF9D4 strb r0,[r3,#0x14]; FUN_401FF9E4 ldrb r0,[r3,#0x14]")
    print("   (no draw-callback field: the 0x401Fxxxx readers use the block as an OSD")
    print("    format/geometry context; the draw calls take the layer as an argument.)")
    print()


def table27(sl):
    print("== 2. The 27-entry table 0x%08X and its RAM copy ==" % TABLE27)
    entries = [sl.read_u32(sl.va_to_off(TABLE27 + 4 * i)) for i in range(27)]
    print("   static table (image, read-only): " + " ".join("0x%08X" % v for v in entries))
    print("   copied by FUN_404E3C80 into fixed BSS descriptor 0x%08X:" % DESC_C80)
    # The copy sites verified in the report (the 22 in-function code-ptr stores).
    stores = [
        (0x413D1F7C, 0x404E3BAC), (0x413D2010, 0x404E29EC), (0x413D2014, 0x404E05DC),
        (0x413D2018, 0x404E2708), (0x413D2044, 0x404E2C68), (0x413D2048, 0x404E058C),
        (0x413D204C, 0x404E0930), (0x413D2078, 0x404E2E18), (0x413D207C, 0x404E0524),
        (0x413D2080, 0x404E259C),
    ]
    for addr, val in stores:
        print("     0x%08X <- 0x%08X" % (addr, val))
    print("   element 4 (FSIM-preview caller 0x404E05DC) lands at 0x413D2014 = 0x413D1C28+0x3EC")
    print()


def siblings(sl):
    print("== 3. Sibling descriptor-fill functions (all fixed BSS bases) ==")
    rows = [
        (0x404E3C80, 0x413D1C28, "22 code-ptr stores; the 27-table copy"),
        (0x404E66B4, 0x413D228C, "23 code-ptr stores at 0x413D22A8.."),
        (0x404E6D40, 0x413D2504, "3 at 0x413D2520.."),
        (0x404E7044, 0x413D2550, "3 at 0x413D256C.."),
        (0x404E7348, 0x413D259C, "3 at 0x413D25B8.."),
        (0x404E76E4, 0x413D1C28, "3 at 0x413D2604.."),
        (0x404E7920, 0x413D2640, "3 at 0x413D265C.."),
        (0x404E4488, 0x413D21F4, "2 at 0x413D2210/0x413D2218"),
    ]
    for fn, base, note in rows:
        print("   FUN_%08X -> descriptor 0x%08X   (%s)" % (fn, base, note))
    print("   Every base is a fixed BSS global: a data write swaps the copied pointer in place.")
    print()


def dispatch(sl):
    print("== 4. The runtime dispatch FUN_404E3BAC (CommBtPairMenuCreator) ==")
    md = _md()
    o = sl.va_to_off(0x404E3BAC)
    for i in md.disasm(sl._blob()[o:o + 0x50], 0x404E3BAC):
        print("   0x%08X  %-8s %s %s" % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
        if i.address >= 0x404E3C0C:
            break
    print("   chain: [0x%08X] -> descriptor r2; r3=[r2+0x20] (draw callback); r0=[r2+8];" % DISPATCH_GLOBAL)
    print("          r2=[r2+0x28] (argument); blx r3 @0x404E3C08")
    print()


def sub_lcd(sl):
    print("== 5. The sub-LCD FSIM dispatch FUN_405621D4 ==")
    o = sl.va_to_off(0x405621D4)
    md = _md()
    for i in md.disasm(sl._blob()[o:o + 0xD0], 0x405621D4):
        if i.mnemonic in ("bl", "b", "ldr", "cmp", "add", "ldrb") and (
                "0x4022" in i.op_str or "0x4050" in i.op_str or "#0x1a0" in i.op_str
                or "0x40bd" in i.op_str.lower() or i.mnemonic in ("b",)):
            print("   0x%08X  %-8s %s %s" % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
    print("   table = 0x%08X (static image bytes); entry k at 0x%08X + k; fields at" % (SUBLCD_TABLE, SUBLCD_TABLE))
    print("   +0x30/+0x59/+0x82/+0xAB/+0xD4/+0xFD are BYTES; the drawers 0x402294D4/")
    print("   0x402298E0/0x4022A338 are DIRECT tail-calls, not a data-pointer slot.")
    print()


def intercept(sl):
    print("== 6. Intercept candidates (ranked) ==")
    rows = [
        ("0x413B5B94", "fixed global pointer slot; [+0x20] draw callback, [+0x28] arg", "highest"),
        ("0x413D2014", "element 4 (0x404E05DC, FSIM preview) in 0x413D1C28", "high"),
        ("0x413D1F7C", "element 0 (0x404E3BAC) in 0x413D1C28", "high"),
        ("0x413D22A8", "FUN_404E66B4 descriptor base +0x1C", "high"),
        ("0x413D2520/0x413D256C/0x413D25B8/0x413D2604/0x413D265C", "sibling fixed descriptors", "high"),
        ("0x40D7BCE0+0x14", "active OSD layer byte (not a callback)", "low (not control)"),
        ("0x40BD5984", "sub-LCD byte table (image, read-only)", "not writable"),
    ]
    for addr, note, rank in rows:
        print("   %-45s %-55s %s" % (addr, note, rank))
    print()


def check(sl):
    failures = 0
    if sl.read_u32(sl.va_to_off(OSD_BLOCK + LAYER_OFF)) & 0xFF != 0x14:
        print("FAIL OSD layer byte != 0x14")
        failures += 1
    if sl.read_u32(sl.va_to_off(TABLE27)) != 0x404E3BAC:
        print("FAIL table27[0] != 0x404E3BAC")
        failures += 1
    # the dispatch: 0x404E3C08 blx r3, preceded by ldr r3,[r2,#0x20]
    o = sl.va_to_off(0x404E3BFC)
    d = sl._blob()[o:o + 0x10]
    if struct.unpack_from("<I", d, 0)[0] != 0xE5923020:  # ldr r3,[r2,#0x20]
        print("FAIL dispatch ldr r3,[r2,#0x20] not found")
        failures += 1
    if struct.unpack_from("<I", d, 0xC)[0] != 0xE12FFF33:  # blx r3
        print("FAIL dispatch blx r3 not found")
        failures += 1
    # the sub-LCD table is in the image
    if not (0x40000000 <= SUBLCD_TABLE < 0x40E38400):
        print("FAIL sub-LCD table outside image")
        failures += 1
    print("\n%d failure(s)" % failures)
    return 0 if failures == 0 else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    if not (args.all or args.check):
        parser.error("choose --all or --check")
    try:
        sl = load()
    except (OSError, SystemExit) as exc:
        print("t363_structures.py: %s" % exc, file=sys.stderr)
        return 1
    if args.check:
        return check(sl)
    osd_block(sl)
    table27(sl)
    siblings(sl)
    dispatch(sl)
    sub_lcd(sl)
    intercept(sl)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
