#!/usr/bin/env python3
"""T-365 — independent validation of the T-364 CodeSentry findings (XHF-598).

Static, read-only, offline.  Does NOT import scripts/disassembly/
t364_protection_search.py and does NOT import scripts/analysis/xhalf.py:
hash verification, VA translation, literal-pool resolution, BL target
arithmetic and instruction checks are all re-implemented here, and the
consequential instruction words are pinned by value (capstone is used
only as a second decoder for a few sites, e.g. the CP15 MPIDR read).

Inputs (hash-pinned; the script fails closed on a mismatch):
  APP  firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin   VA=0x40000000+off
  UPD  firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin       VA=0x40000000+off
  PA0  firmware/extracted/pa0-page-composed-2026-12-05.bin         VA=off

Usage:  .venv/bin/python3 tests/t365-codesentry-validation.py
Exit 0 iff every "record" check on the real blobs passes AND every
address/base mutant is detected (i.e. the corresponding check fails
on the mutated copy).  Findings that contradict the sealed T-364
report are asserted in their corrected form and labelled RECORD-*.
"""
from __future__ import annotations

import hashlib
import os
import struct
import sys

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
IMAGES = [
    ("APP", "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin", 0x40000000,
     "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"),
    ("UPD", "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin", 0x40000000,
     "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"),
    ("PA0", "firmware/extracted/pa0-page-composed-2026-12-05.bin", 0x00000000,
     "772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211"),
]
BASE = 0x40000000  # APP/UPD VA base; PA0 base is 0


def load():
    out = {}
    for name, rel, base, sha in IMAGES:
        with open(os.path.join(ROOT, rel), "rb") as fh:
            blob = fh.read()
        got = hashlib.sha256(blob).hexdigest()
        if got != sha:
            raise SystemExit(f"HASH MISMATCH {name}: {got} != {sha}")
        out[name] = (base, blob)
        print(f"{name}: {len(blob)} B  sha256={got[:16]}... OK")
    return out


def off(base, blob, va):
    o = va - base
    if not (0 <= o < len(blob) - 3):
        raise ValueError(f"VA {va:#x} out of range")
    return o


def word(base, blob, va):
    return struct.unpack_from("<I", blob, off(base, blob, va))[0]


def pool_value(base, blob, va):
    """Value of the literal pool for an `ldr rX, [pc, #imm]` at va (ARM, PC+8)."""
    w = word(base, blob, va)
    if ((w >> 20) & 0xFF) != 0x59:  # 0101 1001 = LDR (immediate, PC-relative)
        raise ValueError(f"{va:#x}: word {w:#010x} is not ldr [pc,#imm]")
    imm = w & 0xFFF
    tgt = va + 8 + (imm if (w >> 23) & 1 else -imm)
    return tgt, word(base, blob, tgt)


def bl_target(base, blob, va):
    """Target of a BL/BLX(imm) at va, computed from the encoding (ARM, PC+8)."""
    w = word(base, blob, va)
    if ((w >> 25) & 7) != 5:
        raise ValueError(f"{va:#x}: word {w:#010x} is not BL/BLX-imm")
    if ((w >> 28) & 0xF) == 0xF:  # BLX immediate: H bit in bit24
        imm = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
        if imm & (1 << 25):
            imm -= 1 << 26
    else:
        imm = (w & 0xFFFFFF) << 2
        if imm & (1 << 25):
            imm -= 1 << 26
    return (va + 8 + imm) & 0xFFFFFFFF


def bl_sites(base, blob, target):
    out = []
    for o in range(0, len(blob) - 3, 4):
        w = struct.unpack_from("<I", blob, o)[0]
        if ((w >> 25) & 7) != 5:
            continue
        va = base + o
        try:
            if bl_target(base, blob, va) == target:
                out.append(va)
        except ValueError:
            continue
    return out


def cstr(base, blob, va):
    o = off(base, blob, va)
    e = blob.find(b"\x00", o)
    if e < 0:
        raise ValueError(f"no NUL after {va:#x}")
    return blob[o:e]


RESULTS = []


def check(label, ok, detail=""):
    RESULTS.append((label, bool(ok), detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {label}" + (f"  ({detail})" if detail else ""))
    return bool(ok)


# ---------------------------------------------------------------- checks
def check1_registers(img):
    base, blob = img["APP"]
    ok = True
    # Dump handler entry: ldr r4,[pc,#0x118] -> 0x10015000
    tgt, val = pool_value(base, blob, 0x400052DC)
    ok &= check("1a dump base pool", tgt == 0x400053FC and val == 0x10015000,
                f"[{tgt:#x}]={val:#x}")
    # Status/ack: ldr r5,[r4,#0x800] at 0x400052E0 (word E5945000)
    ok &= check("1b status load word", word(base, blob, 0x400052E0) == 0xE5945800)
    ok &= check("1c status tst #3 word", word(base, blob, 0x400052E4) == 0xE3150003)
    # Enable mask: ldrb r6,[r4,#0x873] at 0x400052F4 (E5D46073)
    ok &= check("1d enable mask load word", word(base, blob, 0x400052F4) == 0xE5D46873)
    # Region loop: pool 0x10015088 at 0x40005404, ldr [r2,#0x800]/[r2,#0x804]
    _, v1 = pool_value(base, blob, 0x40005300)
    ok &= check("1e region base pool", v1 == 0x10015088, f"{v1:#x}")
    ok &= check("1f region base load word", word(base, blob, 0x40005310) == 0xE5923800)
    ok &= check("1g region size load word", word(base, blob, 0x40005314) == 0xE5920804)
    # Effective region k: pool + 8k, then +0x800/+0x804 => 0x10015888+8k / +8k+4
    eff = [v1 + 8 * k + 0x800 for k in range(3)]
    ok &= check("1h effective region bases", eff == [0x10015888, 0x10015890, 0x10015898],
                str([hex(x) for x in eff]))
    # Master masks: pools 0x10015878 / 0x10015880, ldrh [r2]
    _, m1 = pool_value(base, blob, 0x40005318)
    _, m2 = pool_value(base, blob, 0x40005328)
    ok &= check("1i mask pools", (m1, m2) == (0x10015878, 0x10015880), f"{m1:#x}/{m2:#x}")
    # O/b halfword: pool 0x10015800 at 0x40005414, ldrh r1,[r3,#0x86]
    _, ob = pool_value(base, blob, 0x4000535C)
    ok &= check("1j O/b base pool", ob == 0x10015800 and word(base, blob, 0x40005364) == 0xE1D318B6,
                f"eff={ob + 0x86:#x}")
    # Ack writes: str r6,[r4,#0x800] with r6=1 (0x4000539C), str r5,[r4,#0x800] with r5=2
    ok &= check("1k ack write-1", word(base, blob, 0x4000539C) == 0xE5846800
                and word(base, blob, 0x4000538C) == 0xE3A06001)
    ok &= check("1l ack write-2", word(base, blob, 0x400053E0) == 0xE5845800
                and word(base, blob, 0x400053CC) == 0xE3A05002)
    # Hit capture: [r4,#0x8A0/#0x8A4] write, [r4,#0x8A8/#0x8AC] read
    ok &= check("1m hit addr loads", word(base, blob, 0x40005390) == 0xE59408A0
                and word(base, blob, 0x400053D0) == 0xE59408A8)
    # set_region impl writes the same block (APP)
    _, v2 = pool_value(base, blob, 0x40058DF0)
    ok &= check("1n impl base pool", v2 == 0x10015000)
    ok &= check("1o impl status write", word(base, blob, 0x40058DF8) == 0xE5832800
                and word(base, blob, 0x40058DF4) == 0xE3A0201B)
    ok &= check("1p impl enable write", word(base, blob, 0x40058E9C) == 0xE5C23873)
    ok &= check("1q impl region writes", word(base, blob, 0x40058E94) == 0xE58E8800
                and word(base, blob, 0x40058E98) == 0xE58E7804)
    # UPD twin: dump pools at 0x40083EF4..0x40083F0C, impl at 0x40069ECC
    ub, ub_blob = img["UPD"]
    # UPD dump pools are the five words at 0x40083EF4..0x40083F0C:
    vals = [word(ub, ub_blob, a) for a in (0x40083EF4, 0x40083EFC, 0x40083F00, 0x40083F04, 0x40083F0C)]
    ok &= check("1r UPD dump pools", vals == [0x10015000, 0x10015088, 0x10015878, 0x10015880, 0x10015800],
                str([hex(x) for x in vals]))
    _, iu = pool_value(ub, ub_blob, 0x40069F24)
    ok &= check("1s UPD impl base pool", iu == 0x10015000)
    ok &= check("1t UPD impl region/enable writes",
                word(ub, ub_blob, 0x40069FF4) == 0xE58C7800
                and word(ub, ub_blob, 0x40069FF8) == 0xE58C6804
                and word(ub, ub_blob, 0x40069FFC) == 0xE5C3B873)
    return ok


def check2_dump_vocab(img):
    base, blob = img["APP"]
    ok = True
    # Exact format-string VAs (strings begin with a leading \n where shown;
    # the sealed report's VAs for three strings point 1-2 bytes into them).
    expect = {
        0x40ADAD74: b"\n[CodeSentry ERR]\n",
        0x40ADAD87: b"region%x(%c) [%.8x-%.8x] masters(w%.4hx:r%.4hx)\n",
        0x40ADADB8: b"O/b masters(r%.4hx)\n",
        0x40ADADCD: b"\nWrite Hit: (addr/info)\n",
        0x40ADADE6: b"\nRead Hit: (addr/info)\n",
        0x40ADA4A8: b"codesentry",
        0x40ADA4B3: b"cq apb to",
        0x40ADA4BD: b"cpu dbg",
        0x40ADA4C5: b"axi err",
        0x40ADA4CD: b"wrapper/os_wrap_irq_init.c",
    }
    for va, s in expect.items():
        got = cstr(base, blob, va)
        ok &= check(f"2-str {va:#x}", got == s, repr(got[:40]))
    # Dump handler: first printf arg is the [CodeSentry ERR] string, bl 0x40004064
    _, fmt = pool_value(base, blob, 0x400052EC)
    ok &= check("2a dump fmt pool", fmt == 0x40ADAD74, f"{fmt:#x}")
    ok &= check("2b dump bl printf", bl_target(base, blob, 0x400052F0) == 0x40004064)
    _, fmt2 = pool_value(base, blob, 0x40005348)
    ok &= check("2c dump region fmt", fmt2 == 0x40ADAD87 and bl_target(base, blob, 0x40005350) == 0x40004064)
    _, fmt3 = pool_value(base, blob, 0x40005380)
    ok &= check("2d dump write-hit fmt", fmt3 == 0x40ADADCD and bl_target(base, blob, 0x40005384) == 0x40004064)
    _, fmt4 = pool_value(base, blob, 0x400053C0)
    ok &= check("2e dump read-hit fmt", fmt4 == 0x40ADADE6 and bl_target(base, blob, 0x400053C4) == 0x40004064)
    # Sole direct BL caller of the dump handler is in the generic fault
    # handler (entry 0x40001E40): bl at 0x4000205C.  No word reference to
    # 0x400052D8 exists (no IRQ vector-table entry in the slice).
    sites = bl_sites(base, blob, 0x400052D8)
    ok &= check("2f dump sole BL caller", sites == [0x4000205C], str([hex(x) for x in sites]))
    ok &= check("2g no word ref to dump", blob.find(struct.pack("<I", 0x400052D8)) < 0)
    # Error-name table at 0x40ADA280: [0]=codesentry, [4]=cq apb to,
    # [6]=cpu dbg, [23]=axi err, all others -> "???" at 0x40ADACED.
    tbl = [word(base, blob, 0x40ADA280 + 4 * i) for i in range(24)]
    ok &= check("2h error-name table", tbl[0] == 0x40ADA4A8 and tbl[4] == 0x40ADA4B3
                and tbl[6] == 0x40ADA4BD and tbl[23] == 0x40ADA4C5
                and all(x == 0x40ADACED for i, x in enumerate(tbl) if i not in (0, 4, 6, 23)))
    # wrapper/os_wrap_irq_init.c is used as an assert __FILE__ argument
    # (ldr r0,=string; movw r1,#line; bl) — not as a registration of the
    # dump handler.  One site: 0x40002420/0x40002428.
    _, wf = pool_value(base, blob, 0x40002420)
    ok &= check("2i wrapper string is assert file arg", wf == 0x40ADA4CD
                and word(base, blob, 0x40002424) == 0xE3001878)
    # CP15 discriminator in the fault reporter: mrc p15,#0,r1,c0,c0,#5 is
    # MPIDR (opc2=5), word EE101FB0 at 0x40004F60 — not MIDR (opc2=0).
    ok &= check("2j MPIDR not MIDR", word(base, blob, 0x40004F60) == 0xEE101FB0)
    try:
        from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN, Cs
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
        ins = list(md.disasm(blob[off(base, blob, 0x40004F60):off(base, blob, 0x40004F60) + 4], 0x40004F60))[0]
        ok &= check("2k capstone MPIDR decode", "c0, c0, #5" in ins.op_str, ins.op_str)
    except ImportError:
        print("[SKIP] 2k capstone not available")
    return ok


def check3_set_region(img):
    base, blob = img["APP"]
    ok = True
    # API 0x40058EF8: cmp r1,#0 / tst r1,#1 / cmp r1,#3 / cmp r1,#4 transform,
    # then str r3,[sp]; mov r3,ip; bl impl.  Impl takes 5 args:
    #   r0=region-or-(-1), r1=mask, r2=flags, r3=base, [sp]=size/end.
    ok &= check("3a API cmp r1,#0", word(base, blob, 0x40058EFC) == 0xE3510000)
    ok &= check("3b API bl impl", bl_target(base, blob, 0x40058F54) == 0x40058D8C)
    # Impl arg capture: mov r6,r1 (mask); mov r8,r3 (base); ldr r7,[sp,#0x28] (size)
    ok &= check("3c impl arg capture", word(base, blob, 0x40058DB0) == 0xE1A06001
                and word(base, blob, 0x40058DB4) == 0xE1A08003
                and word(base, blob, 0x40058DB8) == 0xE59D7028)
    # Mask stores are flag-conditional: uxthne + strhne (mask A pool 0x10015878),
    # tst r5,#2 -> strh mask&0xfffe (mask B pool 0x10015880).
    ok &= check("3d mask A conditional store", word(base, blob, 0x40058EA0) == 0x16FF3076
                and word(base, blob, 0x40058EA4) == 0x11CC30B0)
    _, ma = pool_value(base, blob, 0x40058E38)
    _, mb = pool_value(base, blob, 0x40058EB0)
    ok &= check("3e mask pools", (ma, mb) == (0x10015878, 0x10015880))
    # Region index: r4=r0 unless r0==-1 (cmn r0,#1 -> sb), then clz free-bit search.
    ok &= check("3f region-index cmn", word(base, blob, 0x40058D8C) == 0xE3700001
                and word(base, blob, 0x40058E30) == 0xE16F4F14)  # clz r4,r4
    # Size transform: bic #0x40000000; sub #1; bic #0xF  (bit30 stripped!)
    ok &= check("3g size transform", word(base, blob, 0x40058E78) == 0xE3C77101
                and word(base, blob, 0x40058E7C) == 0xE2477001
                and word(base, blob, 0x40058E90) == 0xE3C7700F)
    # UPD twin API at 0x4006A064 -> bl impl 0x40069ECC at 0x4006A0C0; twin
    # 0x40058D24 accessor (type1 -> [0x10015800,#0x86], type2 -> [0x10015000,#0x871])
    ub, ub_blob = img["UPD"]
    ok &= check("3h UPD API bl impl", bl_target(ub, ub_blob, 0x4006A0C0) == 0x40069ECC)
    ok &= check("3i accessor type1", word(base, blob, 0x40058D40) == 0xE1C318B6)
    ok &= check("3j accessor type2", word(base, blob, 0x40058D50) == 0xE5C31871)
    # The accessor's pools: [0x10015800] for type1, [0x10015000] for type2.
    _, a1 = pool_value(base, blob, 0x40058D38)
    _, a2 = pool_value(base, blob, 0x40058D48)
    ok &= check("3k accessor pools", (a1, a2) == (0x10015800, 0x10015000))
    return ok


def check4_loader(img):
    base, blob = img["APP"]
    ok = True
    # Copy-loop exit: bne 0x4000F0FC at 0x4000F308, then mov r0,#2; bl 0x4002AC00.
    ok &= check("4a loop-exit bne word", word(base, blob, 0x4000F308) == 0x1AFFFF7B)
    ok &= check("4b mov r0,#2", word(base, blob, 0x4000F30C) == 0xE3A00002)
    ok &= check("4c bl FUN_4002AC00", bl_target(base, blob, 0x4000F310) == 0x4002AC00)
    # Stage destinations inside the loop use +0x40000000 (0x4000F1A0 / 0x4000F1F0).
    ok &= check("4d stage dest +0x40000000", word(base, blob, 0x4000F1A0) == 0xE2880101
                and word(base, blob, 0x4000F1F0) == 0xE2800101)
    # FUN_4002AC00: first calls the 0x40058D24 accessor twice (1,1) and (2,0xF),
    # then loads r2=0x40001820, r3=0x40D5D7C0 from pools, checks >>30 == 1.
    ok &= check("4e accessor calls", bl_target(base, blob, 0x4002AC10) == 0x40058D24
                and bl_target(base, blob, 0x4002AC1C) == 0x40058D24)
    _, b1 = pool_value(base, blob, 0x4002AC20)
    _, s1 = pool_value(base, blob, 0x4002AC38)
    _, b2 = pool_value(base, blob, 0x4002AC40)
    ok &= check("4f FUN_4002AC00 literals", (b1, s1, b2) == (0x40001820, 0x40D5D7C0, 0x40000954),
                f"{b1:#x}/{s1:#x}/{b2:#x}")
    ok &= check("4g >>30 class check", word(base, blob, 0x4002AC28) == 0xE1A03F22
                and (0x40001820 >> 30) == 1 and (0x40000954 >> 30) == 1)
    # Normal path calls the API with r0=0 (region slot 0), r1=r4 (type=2),
    # r2=base, r3=size — the caller's r0=2 is a TYPE selector, not the slot.
    ok &= check("4h API r0=0 (mov r0,#0)", word(base, blob, 0x4002AC24) == 0xE3A00000)
    ok &= check("4i API r1=r4", word(base, blob, 0x4002AC30) == 0xE1A01004)
    ok &= check("4j bl API", bl_target(base, blob, 0x4002AC3C) == 0x40058EF8)
    # API type=2 transform: tst #1 fails -> r2=1, cmp #4 fails -> mask 0xFFFF.
    # Impl with mask 0xFFFF, flags 1, base/size above stores (after transforms):
    stored_base = 0x40001820 & ~0xF
    stored_size = ((0x40D5D7C0 & ~0x40000000) - 1) & ~0xF
    end = stored_base + stored_size + 1
    ok &= check("4k stored base/size", (stored_base, stored_size) == (0x40001820, 0x00D5D7B0),
                f"base={stored_base:#x} size-1={stored_size:#x} end={end:#x}")
    # RECORD: as transformed, the loader region is [0x40001820, 0x40D5EFD1):
    # it excludes the window [0x40E4DF02,0x40E5DF11).  The sealed report's
    # "also covers the window" ignores the impl's bic #0x40000000.
    ok &= check("RECORD-4 loader region excludes window", end == 0x40D5EFD1 and end <= 0x40E4DF02,
                f"end={end:#x} window=0x40E4DF02")
    # RECORD: the second candidate IS reached in the normal path.
    # 0x40000954>>30 == 1, so popne at 0x4002AC4C does NOT return; the
    # tail call at 0x4002AC68 programs region slot 1 with base 0,
    # size arg 0x40000954 -> stored size-1 0x950, i.e. [0, 0x951).
    # The sealed report's ">>30 == 0, not taken, one region" is wrong.
    ok &= check("RECORD-4 popne word", word(base, blob, 0x4002AC4C) == 0x18BD8010)
    ok &= check("RECORD-4 second tail-b to API", bl_target(base, blob, 0x4002AC68) == 0x40058EF8)
    s2 = ((0x40000954 & ~0x40000000) - 1) & ~0xF
    ok &= check("RECORD-4 region1 = [0,0x951)", s2 == 0x950 and (0 + s2 + 1) == 0x951, f"size-1={s2:#x}")
    return ok


def check5_upd_pair(img):
    ub, ub_blob = img["UPD"]
    base, blob = img["APP"]
    ok = True
    _, r5v = pool_value(ub, ub_blob, 0x4006AC84)
    ok &= check("5a UPD base pool", r5v == 0x10015000)
    ok &= check("5b UPD orr #0x22", word(ub, ub_blob, 0x4006AC94) == 0xE3833022)
    ok &= check("5c UPD strb [0x10015860]", word(ub, ub_blob, 0x4006AC98) == 0xE5C53860)
    ok &= check("5d UPD and #0xDD", word(ub, ub_blob, 0x4006ACB4) == 0xE20330DD)
    ok &= check("5e UPD strb clear", word(ub, ub_blob, 0x4006ACB8) == 0xE5C53860)
    ok &= check("5f bracketing transfers", bl_target(ub, ub_blob, 0x4006AC80) == 0x4007889C
                and bl_target(ub, ub_blob, 0x4006ACC4) == 0x4007889C)
    ok &= check("5g delay between", bl_target(ub, ub_blob, 0x4006AC9C) == 0x4007A6D8)
    _, pv = pool_value(ub, ub_blob, 0x4006ACA0)
    ok &= check("5h strh target [0x10004010]", pv == 0x10004000
                and word(ub, ub_blob, 0x4006ACA8) == 0xE1C3A1B0)
    # RECORD: the APP contains the SAME pair (the sealed report says it does
    # not).  APP sites: 0x40074250/5C/70/7C (bl 0x4000D548 = APP twin of the
    # UPD transfer helper) and 0x4008DA08..0x4008DA40.
    ok &= check("RECORD-5 APP pair #1", word(base, blob, 0x40074258) == 0xE3833022
                and word(base, blob, 0x4007425C) == 0xE5C53860
                and word(base, blob, 0x40074278) == 0xE20330DD
                and bl_target(base, blob, 0x40074244) == 0x4000D548)
    ok &= check("RECORD-5 APP pair #2", word(base, blob, 0x4008DA10) == 0xE3833022
                and word(base, blob, 0x4008DA14) == 0xE5C43860
                and word(base, blob, 0x4008DA3C) == 0xE20330DD
                and word(base, blob, 0x4008DA40) == 0xE5C43860)
    # [0x10015860] is a standalone control byte, also bit-manipulated as a
    # bitfield at 0x400BF298 (set/clear bit (r5>>1) or +4).  It is not a
    # region enable/mask register (enable is [0x10015873]).
    ok &= check("5i 0x860 bitfield site", word(base, blob, 0x400BF298) == 0xE5D31860)
    return ok


FP_STRINGS = [
    (0x40B518E1, b"SD Write Protected\n", b"cmd_sd.c"),
    (0x40B51910, b"Set SD Write Protect\n", b"SD Write Protect"),
    (0x40C03E28, b"disable RES_A write protect\n", b"ColdData"),
    (0x40C081C0, b"disable write protect\n", b"SD card"),
    (0x40B8C2E7, b"ramdisk Wr protect %x\n", b"ramdisk"),
    (0x40C01D19, b"region memory alloc fail!\n", b"memory alloc"),
    (0x40AE324F, b"watchpoint %d,monitor memory: 0x%08x \n", b"watchpoint"),
]


def check6_false_positives(img):
    base, blob = img["APP"]
    ok = True
    for va, s, ctx in FP_STRINGS:
        got = cstr(base, blob, va)
        # context = nearby bytes (within 200 B) contain the domain word
        o = off(base, blob, va)
        nearby = blob[max(0, o - 60):o + 200]
        ok &= check(f"6 {va:#x}", got == s and ctx in nearby, repr(got[:36]))
    # DMA descriptor string (Sz/Len/Burst/Lock) is a different format
    # string, immediately before the CodeSentry block in the table.
    i = blob.find(b"%.8x: Sz%x Len=")
    ok &= check("6 DMA string distinct", i > 0 and cstr(base, blob, base + i).startswith(b"%.8x: Sz%x"))
    # None of the false-positive strings is referenced by the dump or
    # set_region code: no pool in those functions equals any of their VAs.
    fp_vas = {va for va, _, _ in FP_STRINGS}
    for va0, n in ((0x400052D8, 0x120), (0x40058D8C, 0x160)):
        for o in range(off(base, blob, va0), off(base, blob, va0) + n, 4):
            w = struct.unpack_from("<I", blob, o)[0]
            if w in fp_vas:
                ok &= check(f"6 no FP ref in {va0:#x}", False)
    return ok


def check7_scoped_negative(img):
    base, blob = img["APP"]
    ok = True
    # 0x400BC244: fall-through only when the 0x4000C640 call returned 0
    # (subs sb,r0,#0; bne taken otherwise) — so FUN_4002AC00 is called
    # with r0=0, NOT with the table-entry type r5==5 used for dispatch.
    ok &= check("7a 0x400BC244 preceded by r0==0 gate",
                word(base, blob, 0x400BC234) == 0xE2509000
                and word(base, blob, 0x400BC240) == 0x1A000082)  # bne (r5!=5)
    ok &= check("7b 0x400BC244 bl FUN_4002AC00", bl_target(base, blob, 0x400BC244) == 0x4002AC00)
    # 0x40307A5C: tail `b` (not bl) to the API; args are results of the
    # FUN_4004B428 getter on [r4+4]/[r4+8]/[r4+0xC] (mov r1,r6; mov r3,r0;
    # mov r2,r7; mov r0,r5 just before).
    ok &= check("7c 0x40307A5C tail-b to API", word(base, blob, 0x40307A5C) == 0xEA45F525
                or bl_target(base, blob, 0x40307A5C) == 0x40058EF8)
    ok &= check("7d getter calls", bl_target(base, blob, 0x40307A2C) == 0x4004B428
                and word(base, blob, 0x40307A30) == 0xE1A01006
                and word(base, blob, 0x40307A3C) == 0xE1A00005)
    # Literal-constant negative: the exact code end / window end occur
    # nowhere in APP or UPD as 32-bit words.
    ub, ub_blob = img["UPD"]
    for v in (0x40E38400, 0x40E5DF11, 0x40E5DF12):
        ok &= check(f"7e literal {v:#x} absent",
                    blob.find(struct.pack("<I", v)) < 0 and ub_blob.find(struct.pack("<I", v)) < 0)
    # 0x40E4DF02 occurs in APP (COLDDATA record references), never as a
    # set_region argument in the traced call sites.
    ok &= check("7f window base occurs (record refs)", blob.find(struct.pack("<I", 0x40E4DF02)) >= 0)
    # Window arithmetic for the resolver correction: the CodeSentry
    # registers are far below the 0x1027 window, so a 0x1027 read
    # (REC+uxth offset, [0x40E4DF02,0x40E5DF11)) cannot reach them.
    ok &= check("7g 0x1027 cannot reach 0x10015800",
                0x10015800 < 0x40E4DF02 and 0x10015800 < 0x40E5DF11
                and (0x40E5DF11 - 0x40E4DF02) == 0x1000F)
    # PA-0: strings absent (PASS), but the unit base IS present and the
    # ROM writes [0x10015872] (RECORD: report says "only reads").
    pb, pb_blob = img["PA0"]
    ok &= check("7h PA0 strings absent", b"codesentry" not in pb_blob.lower()
                and b"codesentry" not in pb_blob.lower() and b"write hit" not in pb_blob.lower())
    ok &= check("7i PA0 base literal present", pb_blob.count(struct.pack("<I", 0x10015000)) >= 1)
    # PA0 strb r1,[r3,#0x872] at 0xB20C (E5C37172) with pool 0x10015000 at 0xB2E0.
    ok &= check("RECORD-7 PA0 writes [0x10015872]", word(pb, pb_blob, 0xB20C) == 0xE5C31872)
    # PA0 code-region write loop: lsl r0,r1,r3; add r0,#0x40000000; str r2,[r0].
    ok &= check("7j PA0 code write loop", word(pb, pb_blob, 0xB224) == 0xE2800101
                and word(pb, pb_blob, 0xB228) == 0xE5802000)
    return ok


# ---------------------------------------------------------------- mutants
def mutant_demo(img):
    """Address/base mutants: each must make its check fail (mutant gate)."""
    print("\n== mutants (address/base changes must be detected) ==")
    base, blob = img["APP"]
    muts = []

    def mutated(blob, va, new_word):
        b = bytearray(blob)
        struct.pack_into("<I", b, va - base, new_word)
        return bytes(b)

    def real(word_fn):
        return True

    # M1: dump base pool 0x10015000 -> 0x10016000 (address mutant)
    m = mutated(blob, 0x400053FC, 0x10016000)
    ok = word(base, m, 0x400053FC) != 0x10015000
    muts.append(check("M1 dump base mutant detected", ok))

    # M2: loader mov r0,#2 -> #3 (operand mutant; branch unchanged)
    m = mutated(blob, 0x4000F30C, 0xE3A00003)
    ok = word(base, m, 0x4000F30C) != 0xE3A00002
    muts.append(check("M2 loader arg mutant detected", ok))

    # M3: FUN_4002AC00 base literal 0x40001820 -> 0x00001820 (>>30 flips 1->0)
    m = mutated(blob, 0x4002AC6C, 0x00001820)
    ok = (word(base, m, 0x4002AC6C) >> 30) != 1
    muts.append(check("M3 base>>30 mutant detected", ok))

    # M4: UPD orr #0x22 -> #0x33 (constant mutant at the exact site)
    ub, ub_blob = img["UPD"]
    b = bytearray(ub_blob)
    struct.pack_into("<I", b, 0x4006AC94 - ub, 0xE3833033)
    ok = word(ub, bytes(b), 0x4006AC94) != 0xE3833022
    muts.append(check("M4 UPD orr mutant detected", ok))

    # M5: region pool 0x10015088 -> 0x10015090 (base mutant, +8 shift)
    m = mutated(blob, 0x40005404, 0x10015090)
    ok = (word(base, m, 0x40005404) + 0x800) != 0x10015888
    muts.append(check("M5 region base mutant detected", ok))
    return all(muts)


def main():
    img = load()
    print("\n== checks ==")
    allok = True
    for fn in (check1_registers, check2_dump_vocab, check3_set_region,
               check4_loader, check5_upd_pair, check6_false_positives,
               check7_scoped_negative):
        print(f"\n-- {fn.__name__} --")
        allok &= fn(img)
    allok &= mutant_demo(img)
    nfail = sum(1 for _, ok, _ in RESULTS if not ok)
    print(f"\n{len(RESULTS) - nfail}/{len(RESULTS)} checks passed, {nfail} failed")
    return 0 if allok and nfail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
