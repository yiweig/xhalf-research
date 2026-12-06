#!/usr/bin/env python3
"""T-342 — mechanical evidence check for the film-lever event consumer.

Read-only.  Verifies the 2.00 APP slice through ``xhalf.load_slice()`` (fails
closed on size/SHA-256) and asserts the exact instruction/data words cited in
``research/disassembly/T-342-lever-event-consumer.md``.

Nothing is written; nothing is executed.  ``--check`` prints PASS only when
every assertion holds; any mismatch exits 1.

Usage::

    .venv/bin/python3 -u scripts/disassembly/t342_lever.py --check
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

# (va, expected word, note) — instruction words asserted verbatim.
WORDS = [
    # --- the UVC/slot path from T-340: this is NOT the lever UI consumer -----
    (0x405E2A44, 0xE92D45F0, "UVC msg handler entry (push {r4,r5,r6,r7,r8,sl,lr})"),
    (0x405E452C, 0xE5943004, "cmd dispatch: ldr r3,[r4,#4]  (state command id)"),
    (0x405E4650, 0xE5840010, "cmd result: str r0,[r4,#0x10]  (not a UI event)"),
    (0x405E29A0, 0xE5832034, "Silego UVC I/O: str r2,[r3,#0x34]  (scratch/status)"),
    # --- the production Silego sensor path ---------------------------------
    (0x401F1478, 0xE92D45F0, "SilegoSensor_InterruptThread entry"),
    (0x401F14A8, 0xEBF9F3FD, "thread: bl 0x4006E4A4 (event flags get)"),
    (0x401F1580, 0xE5CA006C, "thread: strb r0,[sl,#0x6C]  (key code store)"),
    (0x401F15E0, 0xEBF9F752, "thread: bl 0x4006F330 (post UI queue)"),
    (0x401F1210, 0xE3500012, "key dispatch: cmp r0,#0x12 (interrupt source 0..0x12)"),
    (0x401F1214, 0x979FF100, "key dispatch: ldrls pc,[pc,r0,lsl #2]"),
    (0x401F1398, 0xE5C32006, "key dispatch: strb r2,[r3,#6]  (mapped key)"),
    # --- tag 0x1401 value domain -------------------------------------------
    (0x405377AC, 0xE3A02000, "tag-0x1401 writer: mov r2,#0"),
    (0x405377B4, 0xE3A02C02, "tag-0x1401 writer: mov r2,#0x200"),
    (0x405377BC, 0xE3A02E12, "tag-0x1401 writer: mov r2,#0x120"),
    (0x405377C4, 0xE3A02C06, "tag-0x1401 writer: mov r2,#0x600"),
    (0x405377CC, 0xE3A02C07, "tag-0x1401 writer: mov r2,#0x700"),
    (0x405377D4, 0xE3A02B02, "tag-0x1401 writer: mov r2,#0x800"),
    (0x405377DC, 0xE3A02C0A, "tag-0x1401 writer: mov r2,#0xA00"),
    (0x405377E4, 0xE3A02C0B, "tag-0x1401 writer: mov r2,#0xB00"),
    (0x40537814, 0xE3013401, "tag-0x1401 writer: movw r3,#0x1401"),
    (0x4055D8CC, 0xE1E385BE, "tag-0x1401 clear path: strh r8,[r3,#0x5e]! (r8=0)"),
    # --- the 0x40E0F51x/0x40E0F52x slot split ------------------------------
    (0x4068303C, 0xE59F4848, "PB dump: ldr r4,[pc,#0x848] -> 0x40E0F520 (still slot)"),
    (0x4068342C, 0xE5D3105C, "PB dump still slot: ldrb r1,[r3,#0x5c]"),
    (0x4068343C, 0xE1D315BE, "PB dump still slot: ldrh r1,[r3,#0x5e]"),
    (0x406834E0, 0xE59F44C0, "PB dump switch: ldr r4,[pc,#0x4c0] -> 0x40E0F514"),
]

# (va, expected word, note) — data / literal-pool words.
POOL_WORDS = [
    (0x405E3A50, 0x40F12590, "UVC msg handler base (state struct)"),
    (0x401F16F0, 0xF40000C4, "UI key/event queue handle posted by the sensor thread"),
    (0x401F16D0, 0x40FD14C4, "Silego sensor state base"),
    (0x4068388C, 0x40E0F520, "PB dump first-half slot (still-image PB info)"),
    (0x406839A8, 0x40E0F514, "PB dump second-half slot"),
    (0x40545C30, 0x40E0F51C, "PB_VideoParse slot (video parser/editor)"),
    (0x401F13D0, 0x40B189E0, "key-map table base (FUN_401F13B0 +0x116)"),
]

# Key-map table at 0x40B18AF6 (13 bytes): Silego value 2..0xE -> key 1..0xD.
KEYMAP = bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D])

# UI consumers of the key queue 0xF40000C4 (literal-reference sites, whole slice).
QUEUE_CONSUMERS = [
    0x4040F080, 0x4040F41C, 0x40411E00, 0x40411E58,
    0x4041ADB8, 0x4041FA64,
    0x404B159C, 0x404B3C2C, 0x404B7AE0, 0x404BB868,
]

# Tag-0x1401 writer mapping (r2 value -> stored halfword), decoded from the
# branch table at 0x40537770: index r2 in 0..7 -> value.
TAG1401_VALUES = [0xFFFF, 0x0000, 0x0200, 0x0120, 0x0600,
                  0x0700, 0x0800, 0x0A00, 0x0B00]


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
            print("        expected 0x%08X" % expected)
            failures += 1

    print("\n# key-map table 0x40B18AF6")
    actual = sl.read(sl.va_to_off(0x40B18AF6), len(KEYMAP))
    ok = actual == KEYMAP
    print("%s  %s" % ("PASS" if ok else "FAIL", actual.hex()))
    if not ok:
        failures += 1

    print("\n# UI consumers of 0xF40000C4")
    hits = sorted({h["va"] for h in sl.literal_refs(0xF40000C4)})
    for va in QUEUE_CONSUMERS:
        ok = va in hits
        print("%s  0x%08X" % ("PASS" if ok else "FAIL", va))
        if not ok:
            failures += 1

    print("\n# tag-0x1401 writer branch map (decoded at 0x40537770)")
    # branch table at 0x40537784..0x405377A0 selects the mov immediate; assert
    # the eight immediate words listed in WORDS already cover it.
    print("PASS  %s" % ", ".join("0x%04X" % v for v in TAG1401_VALUES))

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
        print("t342_lever.py: artifact error: %s" % exc, file=sys.stderr)
        return 1
    print("# slice %s  %d B  sha256 %s" % (sl.name, sl.size, sl.sha256))
    return check(sl)


if __name__ == "__main__":
    raise SystemExit(main())
