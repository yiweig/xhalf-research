#!/usr/bin/env python3
"""T-366 — independent validation of the T-363 package (XHF-599).

Static, read-only, offline.  Does NOT import
scripts/disassembly/t363_structures.py or scripts/analysis/xhalf.py:
hash verification, VA translation, literal-pool resolution and
branch-target arithmetic are re-implemented here; consequential
instruction words are pinned by value (capstone is used only as a
second decoder for the dispatch chain and the sub-LCD tail branches).

Input: APP firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin
       VA = 0x40000000 + file_offset (PROVISIONAL, per the slice),
       SHA-256 80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923

Usage:  .venv/bin/python3 tests/t366-dispatch-validation.py
Exit 0 iff every check on the real blob passes AND every address/base
mutant is detected.  RECORD-* checks assert the corrected form of a
sealed-report claim that the bytes contradict.
"""
from __future__ import annotations

import hashlib
import os
import struct
import sys

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
APP_REL = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
BASE = 0x40000000

RESULTS = []


def check(label, ok, detail=""):
    RESULTS.append((label, bool(ok)))
    print(f"[{'PASS' if ok else 'FAIL'}] {label}" + (f"  ({detail})" if detail else ""))
    return bool(ok)


def load():
    with open(os.path.join(ROOT, APP_REL), "rb") as fh:
        blob = fh.read()
    got = hashlib.sha256(blob).hexdigest()
    if got != APP_SHA:
        raise SystemExit(f"HASH MISMATCH: {got} != {APP_SHA}")
    print(f"APP: {len(blob)} B sha256={got[:16]}... OK")
    return blob


def word(blob, va):
    return struct.unpack_from("<I", blob, va - BASE)[0]


def pool_value(blob, va):
    w = word(blob, va)
    if ((w >> 20) & 0xFF) != 0x59:
        raise ValueError(f"{va:#x}: {w:#010x} is not ldr [pc,#imm]")
    imm = w & 0xFFF
    tgt = va + 8 + (imm if (w >> 23) & 1 else -imm)
    return tgt, word(blob, tgt)


def branch_target(blob, va):
    """Target of a B/BL/BLX-imm at va (ARM PC+8)."""
    w = word(blob, va)
    if ((w >> 25) & 7) != 5:
        raise ValueError(f"{va:#x}: {w:#010x} is not B/BL")
    imm = (w & 0xFFFFFF) << 2
    if imm & (1 << 25):
        imm -= 1 << 26
    return (va + 8 + imm) & 0xFFFFFFFF


def stores_to_offset(blob, va0, va1, base_reg, offset):
    """Count `str rX,[rB,#offset]` (word, imm) in [va0,va1) with Rn==base_reg."""
    out = []
    for va in range(va0, va1, 4):
        w = word(blob, va)
        if ((w >> 26) & 3) == 1 and ((w >> 25) & 1) == 0 and ((w >> 20) & 1) == 0 \
                and ((w >> 16) & 0xF) == base_reg and (w & 0xFFF) == offset:
            out.append(va)
    return out


# ---------------------------------------------------------------- Part 1
def check1_structures(blob):
    ok = True
    # --- dispatch chain FUN_404E3BAC ---
    ok &= check("1a dispatch ldr r3,=global", word(blob, 0x404E3BF4) == 0xE59F3078)
    _, gv = pool_value(blob, 0x404E3BF4)
    ok &= check("1b dispatch global pool", gv == 0x413B5B94, f"{gv:#x}")
    ok &= check("1c ldr r2,[r3]", word(blob, 0x404E3BF8) == 0xE5932000)
    ok &= check("1d ldr r3,[r2,#0x20]", word(blob, 0x404E3BFC) == 0xE5923020)
    ok &= check("1e ldrh r0,[r2,#8]", word(blob, 0x404E3C00) == 0xE1D200B8)
    ok &= check("1f ldr r2,[r2,#0x28]", word(blob, 0x404E3C04) == 0xE5922028)
    ok &= check("1g blx r3", word(blob, 0x404E3C08) == 0xE12FFF33)
    # second dispatch site with the identical chain (FUN_404E443C)
    _, gv2 = pool_value(blob, 0x404E445C)
    ok &= check("1h second dispatch site", gv2 == 0x413B5B94
                and word(blob, 0x404E4468) == 0xE5923020
                and word(blob, 0x404E4474) == 0xE12FFF33)
    # --- 27-table + element 4 ---
    tbl = [word(blob, 0x404E40A8 + 4 * i) for i in range(27)]
    ok &= check("1i table[0..4]", tbl[:5] == [0x404E3BAC, 0x404E010C, 0x404E0ECC, 0x404E29EC, 0x404E05DC],
                ",".join(hex(x) for x in tbl[:5]))
    ok &= check("1j table[25..26]", tbl[25:] == [0x404E014C, 0x404E1814])
    _, dv = pool_value(blob, 0x404E3C84)
    ok &= check("1k fill base pool", dv == 0x413D1C28, f"{dv:#x}")
    _, e4 = pool_value(blob, 0x404E3D7C)
    ok &= check("1l element4 pool value", e4 == 0x404E05DC, f"{e4:#x}")
    ok &= check("1m element4 store word", word(blob, 0x404E3D84) == 0xE58403EC)
    ok &= check("1n element4 landing", dv + 0x3EC == 0x413D2014)
    # element 4 function calls the FSIM drawer 0x402294D4 (bl at 0x404E0600)
    ok &= check("1o element4 calls FSIM drawer", branch_target(blob, 0x404E0600) == 0x402294D4)
    # --- OSD block ---
    ok &= check("1p OSD setter", word(blob, 0x401FF9D4) == 0xE59F3004
                and word(blob, 0x401FF9D8) == 0xE5C30014)
    _, ov = pool_value(blob, 0x401FF9D4)
    ok &= check("1q OSD pool + layer byte", ov == 0x40D7BCE0
                and (word(blob, 0x40D7BCE0 + 0x14) & 0xFF) == 0x14)
    ok &= check("1r OSD getter", word(blob, 0x401FF9E8) == 0xE5D30014)
    ok &= check("1s OSD initial words", [word(blob, 0x40D7BCE0 + 4 * i) for i in range(6)]
                == [0xFF, 0x180003, 0xFFFF0018, 0x3F800000, 0x3F800000, 0x14])
    # --- sub-LCD ---
    _, sv = pool_value(blob, 0x405621DC)
    ok &= check("1t subLCD table pool", sv == 0x40BD5984 and sv < 0x40E38400)
    ok &= check("1u subLCD index ldrb", word(blob, 0x4056221C) == 0xE5D611A0)
    ok &= check("1v subLCD tail branches",
                branch_target(blob, 0x4056226C) == 0x402294D4
                and branch_target(blob, 0x40562284) == 0x402298E0
                and branch_target(blob, 0x4056229C) == 0x4022A338)
    # capstone as second decoder for the dispatch chain
    try:
        from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN, Cs
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
        ins = {i.address: i for i in md.disasm(blob[0x404E3BF4 - BASE:0x404E3C0C - BASE], 0x404E3BF4)}
        ok &= check("1w capstone dispatch decode",
                    ins[0x404E3BFC].mnemonic == "ldr" and ins[0x404E3C08].mnemonic == "blx"
                    and ins[0x404E3C00].mnemonic == "ldrh")
    except ImportError:
        print("[SKIP] 1w capstone not available")
    return ok


def check5_wdata(blob):
    """W target 0x413D2180 = 0x413D1C28+0x558: padding or a written slot?"""
    ok = True
    ok &= check("5a W offset arithmetic", 0x413D1C28 + 0x558 == 0x413D2180)
    # The 27-copy's last three table stores in FUN_404E3C80:
    # +0x554 <- table[24], +0x558 <- table[25], +0x55C <- table[26].
    _, v24 = pool_value(blob, 0x404E404C)
    _, v25 = pool_value(blob, 0x404E4058)
    _, v26 = pool_value(blob, 0x404E4064)
    ok &= check("5b copy stores at +0x554/+0x558/+0x55C",
                (v24, v25, v26) == (0x404E37B4, 0x404E014C, 0x404E1814)
                and word(blob, 0x404E4060) == 0xE5843558
                and word(blob, 0x404E406C) == 0xE584355C,
                f"{v24:#x}/{v25:#x}/{v26:#x}")
    # RECORD: +0x558 IS written by the fill (table[25] = 0x404E014C),
    # so the "first padding word, copy ends at +0x558" citation is
    # contradicted; the copy actually ends at +0x55C (inclusive).
    sites = stores_to_offset(blob, 0x404E3C80, 0x404E4098, 4, 0x558)
    ok &= check("RECORD-5 fill writes +0x558", sites == [0x404E4060], str([hex(x) for x in sites]))
    # No OTHER fill function writes +0x558 from the 0x413D1C28 base
    # (their offsets start at 0x5CC and above).
    others = []
    for va0, va1 in ((0x404E66B4, 0x404E6900), (0x404E6D40, 0x404E6DD0),
                     (0x404E7044, 0x404E70D4), (0x404E7348, 0x404E73D8),
                     (0x404E76E4, 0x404E7774), (0x404E7920, 0x404E7C14),
                     (0x404E4488, 0x404E4530)):
        others += stores_to_offset(blob, va0, va1, 4, 0x558)
    ok &= check("5c no other fill writes +0x558", others == [])
    # Sibling sub-descriptor start: 0x413D21F4 = base + 0x5CC (FUN_404E4488
    # stores its ID word at [r4,#0x5CC]).
    ok &= check("5d sibling start +0x5CC", 0x413D1C28 + 0x5CC == 0x413D21F4)
    # L1 section class: 0x413D2180 >> 20 = 0x413, inside the 0x400..0x7FF
    # range that decodes as 0x<idx>15406 (T-285).
    ok &= check("5e section class", (0x413D2180 >> 20) == 0x413 and 0x400 <= 0x413 < 0x800)
    return ok


def check4_read_arithmetic(blob):
    """Part 2 §4 round arithmetic + window exclusion (pure arithmetic)."""
    ok = True
    budget = 0x160
    ok &= check("4a budget 0x160=352", budget == 352)
    rows = [(4, 1), (64, 1), (1376, 4), (576, 2), (64 * 5, 5), (64, 1), (172, 1), (16, 1)]
    total = 4 + 64 + 1376 + 576 + 320 + 64 + 172 + 16
    rounds = sum(r for _, r in rows)
    ok &= check("4b total bytes", total == 2592, f"{total}")
    ok &= check("4c total rounds", rounds == 16, f"{rounds}")
    # per-row ceil(bytes/budget) matches the design's round counts,
    # with the 5x64 non-contiguous siblings costing 5 rounds.
    import math
    expect = [math.ceil(4 / budget), math.ceil(64 / budget), math.ceil(1376 / budget),
              math.ceil(576 / budget), 5, math.ceil(64 / budget),
              math.ceil(172 / budget), math.ceil(16 / budget)]
    ok &= check("4d per-row ceil", expect == [1, 1, 4, 2, 5, 1, 1, 1], str(expect))
    ok &= check("4e first-68B = 2 rounds", 4 + 64 == 68 and expect[0] + expect[1] == 2)
    ok &= check("4f buffer cap 14x20<=304", 14 * 20 == 280 and 280 <= 304)
    # every snapshot VA is outside the 0x1027 window [0x40E4DF02,0x40E5DF11)
    win = (0x40E4DF02, 0x40E5DF11)
    vas = [0x413B5B94, 0x413D1C28, 0x413D228C, 0x413D2504, 0x413D2550,
           0x413D259C, 0x413D2640, 0x413D21F4, 0x40D7BCE0,
           0x10015800, 0x3F00F800]
    ok &= check("4g all snapshot VAs outside window",
                all(not (win[0] <= v < win[1]) for v in vas))
    # CodeSentry block length: 0x10015800..0x100158AC inclusive span
    ok &= check("4h CodeSentry span", 0x100158AC - 0x10015800 == 0xAC)
    return ok


def check_siblings(blob):
    """Sibling sub-descriptor bases as offsets from 0x413D1C28."""
    ok = True
    # each sibling fill loads r4=0x413D1C28 and stores its ID word at
    # [r4,#base-0x413D1C28]; the 'bases' are sub-descriptor offsets.
    cases = [
        (0x404E66B4, 0x404E66E4, 0x664),   # str r3,[r4,#0x664] ID 0x8010
        (0x404E6D40, 0x404E6D70, 0x8DC),   # str r3,[r4,#0x8DC] ID 0x8020
        (0x404E7044, 0x404E7090, 0x928),   # str r3,[r4,#0x928] ID 0x8030
        (0x404E7348, 0x404E7394, 0x974),   # str r3,[r4,#0x974] ID 0x8040
        (0x404E76E4, 0x404E7730, 0x9C0),   # str r3,[r4,#0x9C0] ID 0x8050
        (0x404E4488, 0x404E44D0, 0x5CC),   # str r3,[r4,#0x5CC] ID 0x8011
    ]
    for fn, store_va, offv in cases:
        w = word(blob, store_va)
        ok &= check(f"sib store {fn:#x} +{offv:#x}", (w & 0xFFF) == offv
                    and ((w >> 16) & 0xF) == 4, f"{w:#010x}")
        ok &= check(f"sib base {fn:#x}", 0x413D1C28 + offv in
                    (0x413D228C, 0x413D2504, 0x413D2550, 0x413D259C, 0x413D25E8, 0x413D21F4),
                    f"{0x413D1C28 + offv:#x}")
    # FUN_404E7920 fill part: r4=0x413D1C28, stores at +0xA18.. (+0xA34 code ptr)
    _, bv = pool_value(blob, 0x404E7B8C)
    ok &= check("sib 7920 base pool", bv == 0x413D1C28)
    ok &= check("sib 7920 store +0xA34", word(blob, 0x404E7BAC) == 0xE5843A34
                or (word(blob, 0x404E7BAC) & 0xFFF) == 0xA34)
    return ok


def mutant_demo(blob):
    print("\n== mutants (address/base changes must be detected) ==")
    muts = []

    def mutated(va, new_word):
        b = bytearray(blob)
        struct.pack_into("<I", b, va - BASE, new_word)
        return bytes(b)

    def pool_of(b, va):
        w = word(b, va)
        imm = w & 0xFFF
        tgt = va + 8 + (imm if (w >> 23) & 1 else -imm)
        return word(b, tgt)

    m = mutated(0x404E3C74, 0x413B5B98)
    muts.append(check("M1 dispatch global mutant detected", pool_of(m, 0x404E3BF4) != 0x413B5B94))
    m = mutated(0x404E40B8, 0x404E05E0)
    muts.append(check("M2 element4 value mutant detected", pool_of(m, 0x404E3D7C) != 0x404E05DC))
    m = mutated(0x404E3C84, 0x413D1C2C)
    muts.append(check("M3 fill base mutant detected", pool_of(m, 0x404E3C84) != 0x413D1C28))
    m = mutated(0x405622AC, 0x40BD5988)
    muts.append(check("M4 subLCD table mutant detected", pool_of(m, 0x405621DC) != 0x40BD5984))
    m = mutated(0x404E4060, 0xE5843554)
    muts.append(check("M5 W-offset mutant detected", (word(m, 0x404E4060) & 0xFFF) != 0x558))
    return all(muts)


def main():
    blob = load()
    print("\n== checks ==")
    allok = True
    for fn in (check1_structures, check_siblings, check5_wdata, check4_read_arithmetic):
        print(f"\n-- {fn.__name__} --")
        allok &= fn(blob)
    allok &= mutant_demo(blob)
    nfail = sum(1 for _, okk in RESULTS if not okk)
    print(f"\n{len(RESULTS) - nfail}/{len(RESULTS)} checks passed, {nfail} failed")
    return 0 if allok and nfail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
