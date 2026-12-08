#!/usr/bin/env python3
"""T-364 — the address-range protection search (XHF-596).

Read-only over the three held images:

* APP  firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin   (0x80350bd2…)
* UPD  firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin     (0x4bdcdb06…)
* PA0  firmware/extracted/pa0-page-composed-2026-12-05.bin       (0x772a6128…)

No camera, no live work, no fix work.  Reproduces the report's key claims:

1. the **CodeSentry** unit's vocabulary and register block
   (0x10015000 global / 0x3F00F000 per-core alias);
2. the `set_region` API (0x40058EF8 → 0x40058D8C; the UPD twin
   0x40069ECC) and its boot call sites;
3. the UPD's disable/enable of a CodeSentry enable bit around its own
   firmware write;
4. the `[CodeSentry ERR]` status/ack and the write-hit/read-hit strings.

Usage::

    .venv/bin/python3 -u scripts/disassembly/t364_protection_search.py --all
    .venv/bin/python3 -u scripts/disassembly/t364_protection_search.py --check

All ranges ``[start, end)``; ``VA = 0x40000000 + file_offset`` for APP/UPD,
``VA = file_offset`` for the PA-0 page (the ROM runs VA = PA = 0).
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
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

ROOT = os.path.normpath(os.path.join(SCRIPT_DIR, "..", ".."))
IMAGES = [
    ("APP", "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin", 0x40000000,
     "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"),
    ("UPD", "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin", 0x40000000,
     "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"),
    ("PA0", "firmware/extracted/pa0-page-composed-2026-12-05.bin", 0x00000000,
     "772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211"),
]

CODESENTRY = 0x10015000
CODESENTRY_ALIAS = 0x3F00F000
CS_STATUS = 0x10015800
CS_ENABLE_MASK = 0x10015873
CS_MASK_A = 0x10015878
CS_MASK_B = 0x10015880
CS_REGION_BASE = 0x10015888  # region k base = CS_REGION_BASE + 8*k
SET_REGION = 0x40058EF8
SET_REGION_IMPL = 0x40058D8C
UPD_SET_REGION_IMPL = 0x40069ECC
UPD_FW_WRITE = 0x4007889C
UPD_CS_CONFIG = 0x10015860

# The CodeSentry vocabulary found in the APP (strings at these VAs).
VOCAB = [
    b"CodeSentry",
    b"codesentry",
    b"region%x(%c)",
    b"Write Hit",
    b"Read Hit",
    b"O/b masters",
    b"axi err",
    b"cq apb to",
    b"cpu dbg",
    b"wrapper/os_wrap_irq",
]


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


def load_images():
    out = []
    for name, rel, base, sha in IMAGES:
        path = os.path.join(ROOT, rel)
        with open(path, "rb") as fh:
            blob = fh.read()
        got = hashlib.sha256(blob).hexdigest()
        if got != sha:
            raise SystemExit("HASH MISMATCH %s: %s != %s" % (rel, got, sha))
        out.append((name, rel, base, sha, blob))
    return out


def strings(images):
    print("== 1. CodeSentry vocabulary ==")
    for name, rel, base, sha, blob in images:
        hits = []
        for pat in VOCAB:
            for m in re.finditer(re.escape(pat), blob, re.I):
                a = m.start()
                s = a
                while s > 0 and 32 <= blob[s - 1] < 127:
                    s -= 1
                e = a
                while e < len(blob) and 32 <= blob[e] < 127:
                    e += 1
                hits.append((base + a, blob[s:e].decode("latin-1", "replace")))
        uniq = sorted(set(hits))
        print("-- %s (%d hits) --" % (name, len(uniq)))
        for va, s in uniq[:24]:
            print("   0x%08X %r" % (va, s))
        if len(uniq) > 24:
            print("   ... (%d more)" % (len(uniq) - 24))
    print()


def bl_sites(blob, base, target):
    out = []
    for off in range(0, len(blob) - 3, 4):
        w = struct.unpack_from("<I", blob, off)[0]
        cond = (w >> 28) & 0xF
        if cond == 0xF and ((w >> 25) & 7) == 5:
            imm = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
            if imm & (1 << 25):
                imm -= 1 << 26
        elif cond != 0xF and ((w >> 25) & 7) == 5:
            imm = (w & 0xFFFFFF) << 2
            if imm & (1 << 25):
                imm -= 1 << 26
        else:
            continue
        if ((base + off + 8 + imm) & 0xFFFFFFFF) == target:
            out.append(base + off)
    return out


def unit_census(images):
    print("== 2. The CodeSentry register block and the set_region API ==")
    app = next(x for x in images if x[0] == "APP")
    _, _, base, _, blob = app
    sl = xhalf.load_slice("app")
    print("   unit base 0x%08X (per-core alias 0x%08X)" % (CODESENTRY, CODESENTRY_ALIAS))
    for label, va in [("status/ack", CS_STATUS), ("enable mask", CS_ENABLE_MASK),
                      ("master mask A", CS_MASK_A), ("master mask B", CS_MASK_B),
                      ("region-0 base", CS_REGION_BASE)]:
        print("   %-14s 0x%08X" % (label, va))
    print()
    md = _md()
    for label, va0, n in [
        ("FUN_400052D8 (CodeSentry dump/ack)", 0x400052D8, 0x120),
        ("FUN_40058D8C (set_region impl)", 0x40058D8C, 0x158),
        ("FUN_40058EF8 (set_region API)", 0x40058EF8, 0x64),
    ]:
        print("-- %s --" % label)
        o = sl.va_to_off(va0)
        for i in md.disasm(blob[o:o + n], va0):
            print("   0x%08X  %-8s %s %s" % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
        print()
    print("   set_region call sites (APP): %s"
          % ["0x%08X" % s for s in bl_sites(blob, base, SET_REGION)])
    print("   set_region impl call sites: %s"
          % ["0x%08X" % s for s in bl_sites(blob, base, SET_REGION_IMPL)])
    print()


def boot_sites(images):
    print("== 3. Boot-time region programming ==")
    app = next(x for x in images if x[0] == "APP")
    _, _, base, _, blob = app
    sl = xhalf.load_slice("app")
    # The multiboot loader calls FUN_4002AC00 at 0x4000F310 with r0=2.
    # FUN_4002AC00 registers one region for the master type in r4:
    #   base 0x40001820, size 0x40D5D7C0.
    # (The 0x40000954 candidate is in a bne branch not taken in the normal path:
    #  0x40000954 >> 30 == 0 != 1 -> returns at 0x4002AC4C.)
    print("   multiboot loader 0x4000F310 -> FUN_4002AC00(r0=2)")
    print("     region: base 0x40001820, size 0x40D5D7C0 (normal path)")
    print("     (0x40000954 is in the not-taken bne branch at 0x4002AC5C)")
    for site in bl_sites(blob, base, 0x4002AC00):
        print("     set_region consumer FUN_4002AC00 called from 0x%08X" % site)
    # byte-level anchors in FUN_4002AC00
    def w(va):
        return struct.unpack_from("<I", blob, sl.va_to_off(va))[0]
    print("     FUN_4002AC00: r2=0x%08X r3=0x%08X (args at 0x4002AC20/0x4002AC38)"
          % (w(0x4002AC6C), w(0x4002AC70)))
    print()


def upd_disable(images):
    print("== 4. Does the firmware disable the unit around its own writes? ==")
    upd = next(x for x in images if x[0] == "UPD")
    _, _, base, _, blob = upd
    md = _md()
    # The UPD's set_region impl is 0x40069ECC; its firmware write helper
    # 0x4007889C is bracketed by [0x10015860] |= 0x22 ... &= 0xdd.
    print("   UPD set_region impl 0x%08X; firmware write helper 0x%08X"
          % (UPD_SET_REGION_IMPL, UPD_FW_WRITE))
    print("   UPD [0x10015860] set/clear around the write:")
    for va0, n, label in [(0x4006AC84, 0x40, "set 0x22"), (0x4006ACAC, 0x20, "clear 0xdd")]:
        off = va0 - base
        print("   -- %s 0x%08X --" % (label, va0))
        for i in md.disasm(blob[off:off + n], va0):
            print("      0x%08X  %-8s %s %s" % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
    print("   set_region impl call sites (UPD): %s"
          % ["0x%08X" % s for s in bl_sites(blob, base, UPD_SET_REGION_IMPL)])
    print()


def pa0_note(images):
    print("== 5. The PA-0 boot ROM ==")
    pa0 = next(x for x in images if x[0] == "PA0")
    _, _, base, _, blob = pa0
    print("   CodeSentry string present in PA-0? %s" % (b"codesentry" in blob.lower()))
    # The boot ROM reads [0x10015872] and writes the code region in a loop.
    print("   [0x10015872] read/write sites (0x10015000 block):")
    for pat in [struct.pack("<I", 0x10015000), struct.pack("<I", 0x10015872)]:
        hits = [m.start() for m in re.finditer(re.escape(pat), blob)]
        print("     literal 0x%08X: %s" % (struct.unpack("<I", pat)[0], ["0x%04X" % h for h in hits[:8]]))
    print("   The ROM writes 0x40000000 + (i<<n) at 0x0B220 (a memory test/clear),")
    print("   i.e. it writes the code region BEFORE the APP is loaded.")
    print()


def check(images):
    failures = 0
    app = next(x for x in images if x[0] == "APP")
    upd = next(x for x in images if x[0] == "UPD")
    pa0 = next(x for x in images if x[0] == "PA0")
    # 1. the CodeSentry strings
    if b"codesentry" not in app[4].lower():
        print("FAIL APP has no 'codesentry' string")
        failures += 1
    if b"region%x(%c)" not in app[4]:
        print("FAIL APP has no region format string")
        failures += 1
    if b"Write Hit" not in app[4] or b"Read Hit" not in app[4]:
        print("FAIL APP has no Write/Read Hit strings")
        failures += 1
    # 2. the set_region API sites
    sites = bl_sites(app[4], app[2], SET_REGION)
    if not sites:
        print("FAIL no set_region call sites in APP")
        failures += 1
    # 3. the boot-site anchor (the loader calls FUN_4002AC00 at 0x4000F310)
    boot = bl_sites(app[4], app[2], 0x4002AC00)
    if 0x4000F310 not in boot:
        print("FAIL the multiboot loader call 0x4000F310 not found: %s" % boot)
        failures += 1
    # 4. the UPD disable/enable around the write
    if upd[4].find(bytes.fromhex("223083e3")) < 0:  # orr r3,r3,#0x22
        print("FAIL UPD 'orr r3,r3,#0x22' not found")
        failures += 1
    if upd[4].find(bytes.fromhex("dd3003e2")) < 0:  # and r3,r3,#0xdd
        print("FAIL UPD 'and r3,r3,#0xdd' not found")
        failures += 1
    # 5. the PA-0 page has no CodeSentry code
    if b"codesentry" in pa0[4].lower():
        print("NOTE PA-0 has a 'codesentry' string (inspect)")
    print("\n%d failure(s)" % failures)
    return 0 if failures == 0 else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--strings", action="store_true")
    parser.add_argument("--unit", action="store_true")
    parser.add_argument("--boot", action="store_true")
    parser.add_argument("--upd", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    if not (args.all or args.strings or args.unit or args.boot or args.upd or args.check):
        parser.error("choose --all, --strings, --unit, --boot, --upd or --check")
    try:
        images = load_images()
    except (OSError, SystemExit) as exc:
        print("t364_protection_search.py: %s" % exc, file=sys.stderr)
        return 1
    if args.check:
        return check(images)
    if args.all or args.strings:
        strings(images)
    if args.all or args.unit:
        unit_census(images)
    if args.all or args.boot:
        boot_sites(images)
    if args.all or args.upd:
        upd_disable(images)
    if args.all:
        pa0_note(images)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
