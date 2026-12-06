#!/usr/bin/env python3
"""T-343 — mechanical evidence check: still-image film-sim parse + display mapping,
and the sub-LCD/OSD layer mechanism.

Read-only.  Verifies the 2.00 APP slice through ``xhalf.load_slice()`` (fails closed
on size/SHA-256) and asserts the exact instruction/data words cited in
``research/disassembly/T-343-sublcd-draw-and-stillparse.md``.

Usage::

    .venv/bin/python3 -u scripts/disassembly/t343_check.py --check
"""

from __future__ import annotations

import argparse
import os
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ANALYSIS_DIR = os.path.normpath(os.path.join(SCRIPT_DIR, "..", "analysis"))
if ANALYSIS_DIR not in sys.path:
    sys.path.insert(0, ANALYSIS_DIR)

import xhalf  # noqa: E402

WORDS = [
    # --- OSD layer/channel selector ----------------------------------------
    (0x401FF9D4, 0xE59F3004, "OSDLib layer setter: ldr r3,[pc,#4]"),
    (0x401FF9D8, 0xE5C30014, "OSDLib layer setter: strb r0,[r3,#0x14] (active layer)"),
    (0x4043B5E0, 0xEBF710FB, "ViewOsdSubDrawFilmSimulatio: bl layer-setter (0x14) at 0x4043B5E0"),
    (0x40229914, 0xE3A00014, "FUN_402298E0 (FT1 filter icons): mov r0,#0x14 (layer)"),
    # --- still file-open orchestrator --------------------------------------
    (0x404471D8, 0xE2103001, "FUN_404470BC: ands r3,r0,#1 (still/video file-type branch)"),
    (0x404471E8, 0xEB045C45, "FUN_404470BC still branch: bl PB_DirectRead_Fuji_MakerNote"),
    (0x4044729C, 0xEB03F876, "FUN_404470BC video branch: bl PB_VideoParse"),
    # --- still MakerNote reader --------------------------------------------
    (0x4055E304, 0xE1D139B6, "PB_DirectRead_Fuji_MakerNote: ldrh r3,[r1,#0x96]"),
    (0x4055E30C, 0x1A000003, "PB_DirectRead_Fuji_MakerNote: bne (file-type guard)"),
    (0x4055E320, 0xEAFFFD0D, "PB_DirectRead_Fuji_MakerNote: b FUN_4055D75C"),
    (0x4055D89C, 0xE59F6A48, "FUN_4055D75C: ldr r6,[pc,#0xa48] -> 0x40E0F51C"),
    (0x4055D8CC, 0xE1E385BE, "FUN_4055D75C: strh r8,[r3,#0x5e]! (clear/default)"),
    (0x4055D8D4, 0xE3012401, "FUN_4055D75C: movw r2,#0x1401 (tag)"),
    (0x4055D8EC, 0xE5C6805C, "FUN_4055D75C: strb r8,[r6,#0x5c] (tag-exists flag)"),
    # --- still display mapping (known-correct reader) ----------------------
    (0x40561F70, 0xE59F3250, "FUN_40561F64: ldr r3,[pc,#0x250] -> 0x40E0F514"),
    (0x40561F74, 0xE5932008, "FUN_40561F64: ldr r2,[r3,#8] -> *(0x40E0F51C)"),
    (0x40561FF0, 0xE1D235BE, "FUN_40561F64: ldrh r3,[r2,#0x5e] (usFilmSimulationMode)"),
    (0x40561FF4, 0xE3530E12, "FUN_40561F64: cmp r3,#0x120"),
    (0x40561FF8, 0x03A03002, "FUN_40561F64: moveq r3,#2"),
    (0x40562000, 0xE3530C02, "FUN_40561F64: cmp r3,#0x200"),
    (0x40562004, 0x03A03001, "FUN_40561F64: moveq r3,#1"),
    (0x4056200C, 0xE3530C06, "FUN_40561F64: cmp r3,#0x600"),
    (0x40562010, 0x03A03003, "FUN_40561F64: moveq r3,#3"),
    (0x40562024, 0xE3530B02, "FUN_40561F64: cmp r3,#0x800"),
    (0x40562028, 0x03A03005, "FUN_40561F64: moveq r3,#5"),
    (0x405621B8, 0x13A03000, "FUN_40561F64: movne r3,#0 (default = index 0)"),
    (0x405621C0, 0xE5C031A0, "FUN_40561F64: strb r3,[r0,#0x1a0] (display index)"),
    (0x40562214, 0xEBFFFF52, "FUN_405621D4: bl FUN_40561F64 (compute index)"),
    (0x4056221C, 0xE5D611A0, "FUN_405621D4: ldrb r1,[r6,#0x1a0] (display index)"),
]

POOL_WORDS = [
    (0x401FF9E0, 0x40D7BCE0, "active OSD layer byte base"),
    (0x4055E2EC, 0x40E0F51C, "still parse/display slot used by FUN_4055D75C"),
    (0x405621C8, 0x40E0F514, "base whose +8 is *(0x40E0F51C)"),
    (0x40545C30, 0x40E0F51C, "PB_VideoParse slot (same functional slot)"),
    (0x4068388C, 0x40E0F520, "debug-dump slot (0x40E0F520)"),
    (0x406839A8, 0x40E0F514, "debug-dump second-half slot"),
    (0x401F16F0, 0xF40000C4, "UI key queue (from T-342)"),
]

# Tag-0x1401 bitfield -> display index, decoded from FUN_40561F64.
TAG_TO_INDEX = [
    (0x0120, 0x02), (0x0200, 0x01), (0x0310, 0x0C),
    (0x0500, 0x08), (0x0501, 0x0A), (0x0502, 0x09), (0x0503, 0x0B),
    (0x0600, 0x03), (0x0700, 0x07), (0x0800, 0x05),
    (0x0A00, 0x06), (0x0B00, 0x04), (0x8000, 0x00),
]


def check(sl: "xhalf.Slice") -> int:
    failures = 0
    for va, expected, note in WORDS:
        actual = sl.read_u32(sl.va_to_off(va))
        ok = actual == expected
        print("%s  0x%08X  0x%08X  %s" % ("PASS" if ok else "FAIL", va, actual, note))
        if not ok:
            print("        expected 0x%08X" % expected)
            failures += 1

    print("\n# data / pool words")
    for va, expected, note in POOL_WORDS:
        actual = sl.read_u32(sl.va_to_off(va))
        ok = actual == expected
        print("%s  0x%08X  0x%08X  %s" % ("PASS" if ok else "FAIL", va, actual, note))
        if not ok:
            failures += 1

    print("\n# tag-0x1401 -> display-index map (decoded at FUN_40561F64)")
    for tag, index in TAG_TO_INDEX:
        print("    0x%04X -> %d" % (tag, index))

    print("\n%d failure(s)" % failures)
    return 0 if failures == 0 else 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    if not args.check:
        parser.error("choose --check")
    try:
        sl = xhalf.load_slice("app")
    except xhalf.ArtifactError as exc:
        print("t343_check.py: artifact error: %s" % exc, file=sys.stderr)
        return 1
    print("# slice %s  %d B  sha256 %s" % (sl.name, sl.size, sl.sha256))
    return check(sl)


if __name__ == "__main__":
    raise SystemExit(main())
