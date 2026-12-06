#!/usr/bin/env python3
"""T-340 — mechanical evidence check for the film-lever / small-screen film-sim bug.

Read-only.  Verifies the 2.00 APP slice through ``xhalf.load_slice()`` (fails
closed on size/SHA-256) and asserts the exact instruction words and data tables
cited in ``research/disassembly/T-340-film-lever-smallscreen-filmsim.md``.

Nothing is written; nothing is executed.  ``--check`` prints PASS only when
every assertion holds; any mismatch is a hard failure (exit 1).

Usage::

    .venv/bin/python3 -u scripts/disassembly/t340_filmsim.py --check
    .venv/bin/python3 -u scripts/disassembly/t340_filmsim.py --dump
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

# --- pinned evidence -------------------------------------------------------
# The 14-entry film-simulation icon table loaded by ViewOsdSubDrawFilmSimulatio.
FSIM_TABLE = 0x40B957C0
FSIM_EXPECT = [
    ("PRO", 0x40B9B6AE),
    ("VE", 0x40B9B6CD),
    ("AT", 0x40B9B6EB),
    ("CC", 0x40B9B709),
    ("RE", 0x40B9B727),
    ("NEHI", 0x40B9B745),
    ("NEST", 0x40B9B765),
    ("CNEG", 0x40B9B785),
    ("NNEG", 0x40B9B7A5),
    ("ER", 0x40B9B7C5),
    ("EB", 0x40B9B7E3),
    ("AR_S", 0x40B9B801),
    ("MONO", 0x40B9B821),
    ("SE", 0x40B9B841),
]

# Instruction words asserted verbatim: (va, word, note).
WORDS = [
    (0x4022A6E4, 0xE5D31007, "FilmFilterSubLcdDrawer: ldrb r1,[r3,#7]  (nXFilterSelect)"),
    (0x4022A6F4, 0xE5D33007, "FilmFilterSubLcdDrawer: ldrb r3,[r3,#7]  (mapping input)"),
    (0x4022A6F8, 0xE3530010, "FilmFilterSubLcdDrawer: cmp r3,#0x10"),
    (0x4022A6FC, 0x03A04000, "FilmFilterSubLcdDrawer: moveq r4,#0        (0x10 -> 0 = PROVIA)"),
    (0x4022A7E0, 0x13A04000, "FilmFilterSubLcdDrawer: movne r4,#0        (unmatched -> 0 = PROVIA)"),
    (0x4043B6A0, 0xE355000D, "ViewOsdSubDrawFilmSimulatio: cmp r5,#0xd"),
    (0x4043B6A4, 0x81A05004, "ViewOsdSubDrawFilmSimulatio: movhi r5,r4     (index > 13 -> 0 = PROVIA)"),
    (0x4043B6B0, 0xE5152038, "ViewOsdSubDrawFilmSimulatio: ldr r2,[r5,#-0x38] (table[index])"),
    (0x4068342C, 0xE5D3105C, "PB MakerNote dump: ldrb r1,[r3,#0x5c]  (bFilmSimulationModeTagExist)"),
    (0x4068343C, 0xE1D315BE, "PB MakerNote dump: ldrh r1,[r3,#0x5e]  (usFilmSimulationMode)"),
    (0x40545994, 0xE3012401, "PB_VideoParse: movw r2,#0x1401          (Fuji MakerNote FilmMode tag)"),
    (0x405459BC, 0xEBEB0C72, "PB_VideoParse: bl memcpy -> [PB_info+0x5E] (2-byte tag value)"),
    (0x405459D0, 0xE5C2305C, "PB_VideoParse: strb r3,[r2,#0x5c]       (tag-exists = 1)"),
    (0x4022A6F0, 0xE5953000, "FilmFilterSubLcdDrawer: ldr r3,[r5]     (psViewEffect)"),
    (0x4022A9EC, 0xEAFFFBBB, "FilmFilterSubLcdDrawer: b 0x402298e0    (sub-LCD icon draw)"),
    (0x405E2980, 0xEBF03687, "Silego callback: bl 0x401F03A4         (Film Lever Data check)"),
    (0x405E29A0, 0xE5832034, "Silego callback: str r2,[r3,#0x34]     (lever result index)"),
]

# Data words: (va, expected_word, note).
POOL_WORDS = [
    (0x4022AADC, 0x40D65418, "psViewEffect pointer global (loaded by FilmFilterSubLcdDrawer)"),
    (0x4022AAE0, 0x40B23A8E, "format 'psViewEffect->nMenuFilmFilter:%u'"),
]

# The normal-playback main-screen film-sim drawer (PlaybackOsdMainDrawIconFilmFilterType,
# 0x40508FB0) maps index -> ICON_MAIN\PLAY\ICO_MAIN_PLAY_FSIM_*.PNG.
PLAY_FSIM = [
    (0, 0x40509038, None, "PROVIA"),
    (1, 0x40509044, None, "VELVIA"),
    (2, 0x40509198, None, "ASTIA"),
    (3, 0x405091A0, None, "CC"),
    (4, 0x405091A8, None, "REALA"),
    (5, 0x405091B0, None, "CNEG"),
    (6, 0x405091B8, None, "NNEG"),
    (7, 0x405091C0, None, "ETERNA"),
    (8, 0x405091C8, None, "ACROS_STD"),
    (9, 0x405091D0, None, "ACROS_YE"),
    (10, 0x405091D8, None, "ACROS_R"),
    (11, 0x405091E0, None, "ACROS_G"),
    (12, 0x405091E8, None, "SEPIA"),
]

# Strings proved by the ESC-prefixed format-pointer census (0x406834xx).
MAKERNOTE_STRINGS = [
    (0x40CE7ADD, "bFilmSimulationModeTagExist:%u"),
    (0x40CE7B07, "usFilmSimulationMode:0x%04X"),
]


def _cstr(sl: "xhalf.Slice", va: int, limit: int = 160) -> str:
    off = sl.va_to_off(va)
    data = sl.read(off, limit)
    out = bytearray()
    for byte in data:
        if byte == 0:
            break
        out.append(byte)
    return out.decode("latin-1")


def _pool_value(sl: "xhalf.Slice", site_va: int, imm: int, up: bool = True) -> int:
    pool = site_va + 8 + (imm if up else -imm)
    return sl.read_u32(sl.va_to_off(pool))


def check(sl: "xhalf.Slice") -> int:
    failures = 0

    # 1. Exact instruction words.
    for va, expected, note in WORDS:
        actual = sl.read_u32(sl.va_to_off(va))
        ok = actual == expected
        print("%s  0x%08X  0x%08X  %s" % ("PASS" if ok else "FAIL", va, actual, note))
        if not ok:
            print("        expected 0x%08X" % expected)
            failures += 1

    # 1b. Data/pool words.
    for va, expected, note in POOL_WORDS:
        actual = sl.read_u32(sl.va_to_off(va))
        ok = actual == expected
        print("%s  0x%08X  0x%08X  %s" % ("PASS" if ok else "FAIL", va, actual, note))
        if not ok:
            print("        expected 0x%08X" % expected)
            failures += 1

    # 2. Film-simulation icon table, index 0 = PROVIA.
    print("\n# film-simulation icon table @ 0x%08X" % FSIM_TABLE)
    for index, (suffix, expected_ptr) in enumerate(FSIM_EXPECT):
        actual_ptr = sl.read_u32(sl.va_to_off(FSIM_TABLE + 4 * index))
        text = _cstr(sl, actual_ptr)
        ok = actual_ptr == expected_ptr and text.endswith("\\%s.PNG" % suffix)
        print("%s  [%2d] 0x%08X -> %r" % ("PASS" if ok else "FAIL", index, actual_ptr, text))
        if not ok:
            failures += 1

    # 3. Normal-playback PLAY/FSIM table (index -> resource).
    print("\n# PlaybackOsdMainDrawIconFilmFilterType PLAY/FSIM table")
    for index, site, _pool, name in PLAY_FSIM:
        word = sl.read_u32(sl.va_to_off(site))
        # LDR (literal), U=1, Rn=PC: pool = site + 8 + imm12
        imm = word & 0xFFF
        up = bool((word >> 23) & 1)
        pool = _pool_value(sl, site, imm, up)
        text = _cstr(sl, pool)
        ok = name.lower() in text.lower()
        print("%s  [%2d] 0x%08X pool=0x%08X %r" % ("PASS" if ok else "FAIL", index, site, pool, text))
        if not ok:
            failures += 1

    # 4. MakerNote field-name format strings (ESC-prefixed).
    print("\n# PB EXIF MakerNote field names")
    for va, name in MAKERNOTE_STRINGS:
        text = _cstr(sl, va)
        ok = name in text
        print("%s  0x%08X %r" % ("PASS" if ok else "FAIL", va, text))
        if not ok:
            failures += 1

    # 5. The literal-pool pointers that tie the dump reads to those strings.
    print("\n# dump call-site -> format-string binding")
    bindings = [
        (0x40683428, 0x40CE7ADD, 0x4068342C),
        (0x40683438, 0x40CE7B07, 0x4068343C),
    ]
    for site, expected_ptr, read_site in bindings:
        word = sl.read_u32(sl.va_to_off(site))
        imm = word & 0xFFF
        up = bool((word >> 23) & 1)
        pool = _pool_value(sl, site, imm, up)
        ok = pool == expected_ptr
        print("%s  0x%08X pool=0x%08X (expected 0x%08X); read at 0x%08X"
              % ("PASS" if ok else "FAIL", site, pool, expected_ptr, read_site))
        if not ok:
            failures += 1

    print("\n%d failure(s)" % failures)
    return 0 if failures == 0 else 1


def dump(sl: "xhalf.Slice") -> int:
    print("# FSIM table")
    for index in range(14):
        ptr = sl.read_u32(sl.va_to_off(FSIM_TABLE + 4 * index))
        print("  [%2d] 0x%08X %r" % (index, ptr, _cstr(sl, ptr)))
    print("# asserted words")
    for va, expected, note in WORDS:
        actual = sl.read_u32(sl.va_to_off(va))
        print("  0x%08X = 0x%08X  %s" % (va, actual, note))
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="run all assertions")
    parser.add_argument("--dump", action="store_true", help="print the tables/words")
    args = parser.parse_args(argv)
    if not args.check and not args.dump:
        parser.error("choose --check or --dump")

    try:
        sl = xhalf.load_slice("app")
    except xhalf.ArtifactError as exc:
        print("t340_filmsim.py: artifact error: %s" % exc, file=sys.stderr)
        return 1

    print("# slice %s  %d B  sha256 %s" % (sl.name, sl.size, sl.sha256))
    if args.dump:
        return dump(sl)
    return check(sl)


if __name__ == "__main__":
    raise SystemExit(main())
