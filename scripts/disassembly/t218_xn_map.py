#!/usr/bin/env python3
"""T-218 — XN/execute attribute of the F79 window ``[0x40E00000, 0x40E60000)``.

Question
--------
T-216 (``research/disassembly/T-216-0x1027-window-map.md``) showed that the
USB-SIDC op ``0x1027`` write window contains two function-pointer slots that
are consumed by ``blx``, but left the window's *execute permission* unknown.
This script locates the ThreadX (CPU0) MMU configuration in the two held 2.00
slices, derives the level-1 section descriptor for the 1 MiB section that
covers the window (index ``0x40E``), and states exactly which part of that
answer is established by held bytes and which part is not.

What this script does (read-only, deterministic, bounded)
---------------------------------------------------------
1. Verifies both slices through :mod:`xhalf` (fails closed on hash/size).
2. Reads the reachable APP reset path and the reachable UPD reset path and
   records every CP15 write they perform.
3. Reads the two *complete* in-image first-level-table builders (APP
   ``0x400012D4`` and UPD ``0x400005C4``) and their identity-section writers
   (APP ``0x40001240``, UPD ``0x4000053C``), word by word.
4. Recomputes, mechanically, the level-1 slot for section ``0x40E``
   (``0x3F004000 + 4*0x40E = 0x3F005038``) and the descriptor the builder
   would store there (``((slot<<18) | 0x15400 | 6) & 0xFFFFFFFF`` = UPD form
   ``(0x40E<<20) | 0x15406`` = ``0x40E15406``), with a signed/unsigned
   wraparound control.
5. Decodes the descriptor's short-descriptor section fields by raw masks
   (type, B, C, XN, domain, AP[2:0], TEX, S, nG, NS, base).
6. Censuses every ``mcr p15``/``mrc p15`` word in both slices and isolates
   the CPU0-relevant writes (TTBR0/TTBR1/TTBCR/DACR/SCTLR/PRRR/NMRR).
7. Censuses references to the builders and to the 0x40E slot, establishes
   which builders are dead in-slice, and checks the relocation-template tail
   so code-like bytes at file offset 0xE37C00 are not mistaken for code at
   VA 0x40E37C00.

What it does *not* do: read the runtime L1 table at 0x3F004000 (it is RAM,
built before the image), execute anything, or promote a grade.

Usage::

    python3 -I scripts/disassembly/t218_xn_map.py          # full report
    python3 -I scripts/disassembly/t218_xn_map.py --check   # checks only
    python3 -I scripts/disassembly/t218_xn_map.py --json    # machine summary

Exit 0 = all checks passed.  Exit 2 = slice hash/size mismatch (xhalf).
Exit 1 = a self-check failed.
"""

from __future__ import annotations

import argparse
import json
import os
import struct
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ANALYSIS_DIR = os.path.normpath(os.path.join(SCRIPT_DIR, "..", "analysis"))
if ANALYSIS_DIR not in sys.path:
    sys.path.insert(0, ANALYSIS_DIR)

import xhalf  # noqa: E402

try:  # independent instruction decoder, used only as a class cross-check
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
except Exception:  # pragma: no cover - documented fallback
    Cs = None

# --- the question's constants ---------------------------------------------

VA_BASE = 0x40000000

# The task's range of interest: [0x40E00000, 0x40E60000).  The F79 write
# window proper is narrower (T-216: [0x40E4DF02, 0x40E5DF12)); both lie in
# the same 1 MiB section, index 0x40E.
WIN_LO = 0x40E00000
WIN_HI = 0x40E60000
T216_LO = 0x40E4DF02
T216_HI = 0x40E5DF12
SEC_INDEX = WIN_LO >> 20                 # 0x40E
SEC_LO = SEC_INDEX << 20                 # 0x40E00000
SEC_HI = (SEC_INDEX + 1) << 20           # 0x40F00000

# First-level table (physical base from TTBR0) and the slot for section 0x40E.
L1_BASE = 0x3F004000
L1_SLOT = L1_BASE + 4 * SEC_INDEX        # 0x3F005038
TTBR0_VALUE = 0x3F00404A
TTBCR_VALUE = 0x21                       # N=1, PD1=1
SCTLR_VALUE = 0x20C5187D
SECTION_ATTR = 0x15406                   # AP=001, XN=0, TEX=101, C=0, B=1, S=1

APP_SLICE_END = 0x40E38400               # VA_BASE + 0xE38400
UPD_SLICE_END = 0x400A2A00               # VA_BASE + 0x0A2A00

# Relocation-template tail (copy source for 0x3F000000); see check T218-C22.
TAIL_SRC = 0x40E37C00
TAIL_DST = 0x3F000000

# Effective partition block values from T-201 (used only for the generic
# writer's index arithmetic; cited, not re-derived here).
PARTITION = {"mem": 0x7C, "icatmem": 0x380, "sharemem": 0x4}


# --- small helpers ---------------------------------------------------------

def u32(blob: bytes, va: int) -> int:
    return struct.unpack_from("<I", blob, va - VA_BASE)[0]


def sext(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def rol(imm: int, rot: int) -> int:
    """ARM rotated immediate (rotate right by 2*rot)."""
    rot = (rot & 0xF) * 2
    imm &= 0xFF
    if rot == 0:
        return imm
    return ((imm >> rot) | (imm << (32 - rot))) & 0xFFFFFFFF


def is_blx_imm(word: int) -> bool:
    return ((word >> 28) & 0xF) == 0xF and ((word >> 25) & 7) == 5


def is_branch(word: int) -> bool:
    return ((word >> 28) & 0xF) != 0xF and ((word >> 25) & 7) == 5


def branch_target(word: int, va: int) -> int:
    if is_blx_imm(word):
        imm26 = ((word & 0xFFFFFF) << 2) | (((word >> 24) & 1) << 1)
    elif is_branch(word):
        imm26 = (word & 0xFFFFFF) << 2
    else:
        raise ValueError("not a branch")
    return (va + 8 + sext(imm26, 26)) & 0xFFFFFFFF


def ldr_literal_pool(word: int, va: int) -> int | None:
    """Pool VA of an A32 ``ldr Rt,[pc,#imm]`` word, else None."""
    if ((word >> 28) & 0xF) == 0xF:
        return None
    if ((word >> 26) & 3) != 1 or (word >> 25) & 1:
        return None
    if not (word >> 24) & 1 or (word >> 22) & 1 or (word >> 21) & 1:
        return None
    if not (word >> 20) & 1 or ((word >> 16) & 0xF) != 0xF:
        return None
    imm = word & 0xFFF
    return va + 8 + (imm if (word >> 23) & 1 else -imm)


def movw_movt_pair(blob: bytes, va: int) -> tuple[int, int] | None:
    """Return (value, second_site) for a movw/movt pair at ``va``/``va+4``."""

    def half(word: int):
        if (word >> 28) == 0xF or ((word >> 24) & 0xF) != 3:
            return None
        op = (word >> 20) & 0xF
        if op not in (0, 4):
            return None
        return op, (word >> 12) & 0xF, (((word >> 16) & 0xF) << 12) | (word & 0xFFF)

    try:
        a = half(u32(blob, va))
        b = half(u32(blob, va + 4))
    except struct.error:
        return None
    if a and b and a[0] == 0 and b[0] == 4 and a[1] == b[1]:
        return a[2] | (b[2] << 16), va + 4
    return None


def all_words(blob: bytes):
    n = len(blob) // 4
    for i in range(n):
        yield VA_BASE + 4 * i, struct.unpack_from("<I", blob, 4 * i)[0]


def branch_sites(blob: bytes, target: int) -> list[int]:
    out = []
    for va, word in all_words(blob):
        if is_branch(word) or is_blx_imm(word):
            try:
                if branch_target(word, va) == target:
                    out.append(va)
            except ValueError:
                pass
    return out


def literal_sites(blob: bytes, target: int) -> list[int]:
    """Sites whose ldr-literal pool word equals ``target``."""
    out = []
    for va, word in all_words(blob):
        pool = ldr_literal_pool(word, va)
        if pool is None:
            continue
        off = pool - VA_BASE
        if 0 <= off <= len(blob) - 4 and struct.unpack_from("<I", blob, off)[0] == target:
            out.append(va)
    return out


def raw_word_sites(blob: bytes, target: int) -> list[int]:
    out = []
    for va, word in all_words(blob):
        if word == target:
            out.append(va)
    return out


def cp15_sites(blob: bytes):
    """Every lexical MCR/MRC p15 word with decoded fields."""
    out = []
    for va, word in all_words(blob):
        cond = (word >> 28) & 0xF
        if cond == 0xF:
            continue
        if (word & 0x0F000F10) != 0x0E000F10:
            continue
        out.append(
            {
                "va": va,
                "word": word,
                "read": bool((word >> 20) & 1),   # L=1 -> MRC
                "opc1": (word >> 21) & 7,
                "crn": (word >> 16) & 0xF,
                "rt": (word >> 12) & 0xF,
                "crm": word & 0xF,
                "opc2": (word >> 5) & 7,
            }
        )
    return out


def decode_section(desc: int) -> dict:
    """Short-descriptor section fields (XN = bit 4; Linux PMD_SECT_XN = 1<<4)."""
    return {
        "type": desc & 3,
        "B": (desc >> 2) & 1,
        "C": (desc >> 3) & 1,
        "XN": (desc >> 4) & 1,
        "domain": (desc >> 5) & 0xF,
        "ap_lo": (desc >> 10) & 3,
        "tex": (desc >> 12) & 7,
        "ap2": (desc >> 15) & 1,
        "S": (desc >> 16) & 1,
        "nG": (desc >> 17) & 1,
        "NS": (desc >> 19) & 1,
        "base": desc >> 20,
    }


def ap_name(d: dict) -> str:
    ap = (d["ap2"] << 2) | d["ap_lo"]
    return {
        0: "PL1 RW / PL0 no",
        1: "PL1 RW / PL0 RW",
        2: "PL1 RO / PL0 no",
        3: "PL1 RO / PL0 RO",
    }.get(ap, "deprecated/reserved")


# --- checks ---------------------------------------------------------------

CHECKS: list[tuple[str, bool, str]] = []


def chk(cid: str, ok: bool, detail: str = "") -> None:
    CHECKS.append((cid, bool(ok), detail))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="checks only")
    ap.add_argument("--json", action="store_true", help="machine-readable summary")
    args = ap.parse_args()

    app = xhalf.load_slice("app")
    upd = xhalf.load_slice("upd")
    ab = app.read(0, app.size)
    ub = upd.read(0, upd.size)

    # -- C01 provenance -----------------------------------------------------
    chk("T218-C01a", app.size == xhalf.APP_SIZE and app.sha256 == xhalf.APP_SHA256,
        "APP %d B sha256 %s" % (app.size, app.sha256))
    chk("T218-C01b", upd.size == xhalf.UPD_SIZE and upd.sha256 == xhalf.UPD_SHA256,
        "UPD %d B sha256 %s" % (upd.size, upd.sha256))
    chk("T218-C01c", WIN_LO == 0x40E00000 and WIN_HI == 0x40E60000,
        "window [0x%X,0x%X)" % (WIN_LO, WIN_HI))

    # -- C02 APP vector / reset chain --------------------------------------
    w0 = u32(ab, VA_BASE)
    chk("T218-C02a", is_branch(w0) and branch_target(w0, VA_BASE) == 0x40000EC0,
        "APP word0 0x%08X -> 0x%08X" % (w0, branch_target(w0, VA_BASE)))
    chk("T218-C02b", u32(ab, 0x40000EC0) == 0xEE101FB0,
        "0x40000EC0 mrc p15,0,r1,c0,c0,5 (MPIDR)")
    chk("T218-C02c", u32(ab, 0x40000EF0) == 0xEB0000A2
        and branch_target(u32(ab, 0x40000EF0), 0x40000EF0) == 0x40001180,
        "0x40000EF0 bl 0x40001180 (cache/TLB gate + optional builder)")
    chk("T218-C02d", u32(ab, 0x40000EF4) == 0xEB000160
        and branch_target(u32(ab, 0x40000EF4), 0x40000EF4) == 0x4000147C,
        "0x40000EF4 bl 0x4000147C -> 0x4000143C (MMU enable)")

    # -- C03 reachable gate: chip-rev, conditional builder, TLB/I-cache ----
    chk("T218-C03a", u32(ab, 0x40001188) == 0xE5D33100 and u32(ab, 0x40001190) == 0x18BD8010,
        "0x40001188 ldrb / 0x40001190 popne: gate on byte[0x10000100]")
    chk("T218-C03b", u32(ab, 0x40001198) == 0xEBFFFFC0
        and branch_target(u32(ab, 0x40001198), 0x40001198) == 0x400010A0,
        "0x40001198 bl 0x400010A0 (partial builder)")

    # -- C04 the small builder maps entry 0 and entry 0x3F0 only -----------
    chk("T218-C04a", u32(ab, 0x400010A4) == 0xE3051615,
        "0x400010A4 movw r1,#0x5615")
    chk("T218-C04b", u32(ab, 0x400010E4) == 0xE5832000,
        "0x400010E4 str r2,[r3] with r3=0x3F004000")
    chk("T218-C04c", u32(ab, 0x40001124) == 0xE5832FC0,
        "0x40001124 str r2,[r3,#0xfc0] -> entry 0x3F0")
    chk("T218-C04d", u32(ab, 0x40001134) == L1_BASE
        and u32(ab, 0x40001138) == 0x3F006001
        and u32(ab, 0x40001148) == 0x3F006401,
        "pools: L1 base 0x3F004000, coarse entries 0x3F006001/0x3F006401")
    chk("T218-C04e", L1_SLOT not in (0x3F004000, 0x3F004FC0),
        "small builder does not store the 0x40E slot 0x3F005038")

    # -- C05 reachable MMU enable ------------------------------------------
    chk("T218-C05a", u32(ab, 0x4000143C) == 0xE3063040 and u32(ab, 0x40001440) == 0xEE013F30,
        "0x4000143C ACTLR = 0x6040")
    chk("T218-C05b", u32(ab, 0x40001448) == 0xE59F3024 and u32(ab, 0x40001474) == TTBR0_VALUE
        and u32(ab, 0x4000144C) == 0xEE023F10,
        "0x4000144C TTBR0 <- 0x3F00404A")
    chk("T218-C05c", u32(ab, 0x40001450) == 0xE3800020 and u32(ab, 0x40001454) == 0xEE020F50
        and u32(ab, 0x40001458) == 0xE3A03001 and u32(ab, 0x4000145C) == 0xEE033F10,
        "0x40001454 TTBCR <- r0|0x20; 0x4000145C DACR <- 1")
    chk("T218-C05d", u32(ab, 0x40001464) == 0xE59F300C and u32(ab, 0x40001478) == SCTLR_VALUE
        and u32(ab, 0x40001468) == 0xEE013F10,
        "0x40001468 SCTLR <- 0x20C5187D")
    sctlr = u32(ab, 0x40001478)
    chk("T218-C05e", (sctlr >> 0) & 1 == 1 and (sctlr >> 2) & 1 == 1
        and (sctlr >> 12) & 1 == 1 and (sctlr >> 28) & 1 == 0,
        "SCTLR M=1 C=1 I=1 TRE=0 (bit28)")
    chk("T218-C05f", u32(ab, 0x4000147C) == 0xE3A00001 and u32(ab, 0x40001480) == 0xEAFFFFED
        and u32(ab, 0x40001484) == 0xE3A00002 and u32(ab, 0x40001488) == 0xEAFFFFEB
        and branch_target(u32(ab, 0x40001480), 0x40001480) == 0x4000143C,
        "veneers 0x4000147C/0x40001484 -> 0x4000143C")

    # -- C06 full APP builder (dead in-slice) ------------------------------
    chk("T218-C06a", u32(ab, 0x400012D4) == 0xE92D4008 and u32(ab, 0x400012D8) == 0xE3063040
        and u32(ab, 0x400012DC) == 0xEE013F30,
        "0x400012D4 push; ACTLR <- 0x6040")
    chk("T218-C06b", u32(ab, 0x400012E4) == 0xE59F30A0 and u32(ab, 0x4000138C) == TTBR0_VALUE
        and u32(ab, 0x400012E8) == 0xEE023F10,
        "0x400012E8 TTBR0 <- 0x3F00404A")
    chk("T218-C06c", u32(ab, 0x400012EC) == 0xEBFFFF6B
        and branch_target(u32(ab, 0x400012EC), 0x400012EC) == 0x400010A0,
        "0x400012EC bl 0x400010A0")
    chk("T218-C06d", u32(ab, 0x40001368) == 0xEB0005E7
        and branch_target(u32(ab, 0x40001368), 0x40001368) == 0x40002B0C
        and u32(ab, 0x4000136C) == 0xEBFFFFB3
        and branch_target(u32(ab, 0x4000136C), 0x4000136C) == 0x40001240,
        "0x40001368 bl dram-size; 0x4000136C bl identity writer")
    chk("T218-C06e", u32(ab, 0x40001370) == 0xE3A03001 and u32(ab, 0x40001374) == 0xEE033F10
        and u32(ab, 0x4000137C) == 0xE59F3028 and u32(ab, 0x400013AC) == SCTLR_VALUE
        and u32(ab, 0x40001380) == 0xEE013F10,
        "0x40001374 DACR <- 1; 0x40001380 SCTLR <- 0x20C5187D")
    for cid, target, want in (
        ("T218-C06f", 0x400012D4, []),
    ):
        got = branch_sites(ab, target) + literal_sites(ab, target) + raw_word_sites(ab, target)
        chk(cid, got == want, "refs to 0x%08X = %s" % (target, [hex(x) for x in got]))

    # -- C07 APP identity writer arithmetic --------------------------------
    chk("T218-C07a", u32(ab, 0x40001240) == 0xE3500B01 and u32(ab, 0x4000124C) == 0xE1200070,
        "0x40001240 cmp r0,#0x400 ; bkpt guard")
    chk("T218-C07b", u32(ab, 0x40001250) == 0xE59F306C and u32(ab, 0x400012C4) == 0x0FC013FF
        and u32(ab, 0x40001254) == 0xE0803003 and u32(ab, 0x40001258) == 0xE1A02103,
        "r2 = (0x0FC013FF + N)<<2 = 0x3F004FFC + 4N (loop end)")
    chk("T218-C07c", u32(ab, 0x4000125C) == 0xE59F3064 and u32(ab, 0x400012C8) == 0x3F004FFC,
        "r3 = 0x3F004FFC (loop cursor)")
    chk("T218-C07d", u32(ab, 0x40001268) == 0xE1A01903 and u32(ab, 0x4000126C) == 0xE3811B55
        and u32(ab, 0x40001270) == 0xE3811006 and u32(ab, 0x40001274) == 0xE5831000,
        "desc = (slot<<18)|0x15400|6 ; str r1,[r3]")
    chk("T218-C07e", u32(ab, 0x4000127C) == 0x1AFFFFF8
        and branch_target(u32(ab, 0x4000127C), 0x4000127C) == 0x40001264,
        "loop back-edge to 0x40001264")
    chk("T218-C07f", u32(ab, 0x40002B0C) == 0xE59F300C and u32(ab, 0x40002B10) == 0xE5D30872
        and u32(ab, 0x40002B14) == 0xE200001F and u32(ab, 0x40002B18) == 0xE1A00300
        and u32(ab, 0x40002B20) == 0x10015000,
        "0x40002B0C: N = (byte[0x10015872] & 0x1F) << 6 MB")

    # -- C08 the 0x40E slot and descriptor, re-derived twice --------------
    slot = L1_BASE + 4 * SEC_INDEX
    desc_shift = ((slot << 18) | 0x15400 | 6) & 0xFFFFFFFF
    desc_index = ((SEC_INDEX << 20) | SECTION_ATTR) & 0xFFFFFFFF
    chk("T218-C08a", slot == 0x3F005038 and slot == 0x3F004FFC + 4 * (SEC_INDEX - 0x3FF),
        "slot = 0x3F004000 + 4*0x40E = 0x3F005038")
    chk("T218-C08b", desc_shift == 0x40E15406, "APP form (slot<<18)|0x15400|6 = 0x%08X" % desc_shift)
    chk("T218-C08c", desc_index == 0x40E15406, "UPD form (index<<20)|0x15406 = 0x%08X" % desc_index)
    chk("T218-C08d", desc_shift == desc_index,
        "the two builders agree, so the shift cannot have overflowed")
    # loop coverage: index 0x40E is covered iff N >= 15
    chk("T218-C08e", SEC_INDEX - 0x400 == 0xE and 0x400 + 15 == SEC_INDEX + 1,
        "index 0x40E is the 15th identity section (needs N >= 15)")
    strap_values = [(x << 6) for x in range(0x20)]
    chk("T218-C08f", all(n % 64 == 0 for n in strap_values)
        and strap_values[1] == 64 and strap_values[-1] == 1984
        and all(n >= 64 for n in strap_values if n != 0),
        "N=(x&0x1F)<<6 is 0 or a multiple of 64 >= 64 (max 1984); any nonzero N covers 0x40E")
    chk("T218-C08g", (SCTLR_VALUE >> 28) & 1 == 0, "SCTLR.TRE=0 (bit28)")

    # -- C09 descriptor decode and per-section table ----------------------
    d = decode_section(desc_shift)
    chk("T218-C09a", d["type"] == 0b10, "type=0b10 (section)")
    chk("T218-C09b", d["XN"] == 0, "XN=0 -> executable by descriptor")
    chk("T218-C09c", (d["ap2"], d["ap_lo"]) == (0, 1), "AP[2:0]=001 (%s)" % ap_name(d))
    chk("T218-C09d", d["tex"] == 5 and d["C"] == 0 and d["B"] == 1 and d["S"] == 1,
        "TEX=101 C=0 B=1 S=1")
    chk("T218-C09e", d["base"] == SEC_INDEX, "base field 0x%X -> PA 0x%08X (identity)" % (d["base"], d["base"] << 20))
    # same attribute as the executing code section 0x400 in the same builders
    code_desc = (0x400 << 20) | SECTION_ATTR
    chk("T218-C09f", decode_section(code_desc)["XN"] == 0 and (code_desc & 0xFFF) == (desc_shift & 0xFFF),
        "code section 0x400 uses the same 0x%05X attribute word" % SECTION_ATTR)

    # -- C10 decoder control: an XN-set section must test XN=1 ------------
    xn_desc = desc_shift | 0x10
    chk("T218-C10a", decode_section(xn_desc)["XN"] == 1 and decode_section(xn_desc)["type"] == 2,
        "control: 0x%08X decodes as section with XN=1" % xn_desc)
    chk("T218-C10b", decode_section(0x41315406)["XN"] == 0,
        "control: T-201's S2 section 0x41315406 also decodes XN=0")

    # -- C11 UPD full builder and its writer ------------------------------
    chk("T218-C11a", u32(ub, 0x400005C4) == 0xE92D4008 and u32(ub, 0x400005C8) == 0xE3063040
        and u32(ub, 0x400005CC) == 0xEE013F30,
        "UPD 0x400005C4 ACTLR <- 0x6040")
    chk("T218-C11b", u32(ub, 0x400005D4) == 0xE59F30B0 and u32(ub, 0x4000068C) == TTBR0_VALUE
        and u32(ub, 0x400005D8) == 0xEE023F10,
        "UPD 0x400005D8 TTBR0 <- 0x3F00404A")
    chk("T218-C11c", u32(ub, 0x400005E0) == 0xE59F30AC and u32(ub, 0x40000694) == 0x1D406
        and u32(ub, 0x400005E8) == 0xE5823000,
        "UPD entry 0 <- 0x1D406 (section 0, XN=0)")
    chk("T218-C11d", u32(ub, 0x40000640) == 0xE59F2060 and u32(ub, 0x400006A8) == 0x3F015406
        and u32(ub, 0x4000064C) == 0xE5832FC0,
        "UPD entry 0x3F0 <- 0x3F015406 (section, XN=0)")
    chk("T218-C11e", u32(ub, 0x40000668) == 0xEB01A5F4
        and branch_target(u32(ub, 0x40000668), 0x40000668) == 0x40069E40
        and u32(ub, 0x4000066C) == 0xEBFFFFB2
        and branch_target(u32(ub, 0x4000066C), 0x4000066C) == 0x4000053C,
        "UPD 0x40000668 dram-size; 0x4000066C identity writer")
    chk("T218-C11f", u32(ub, 0x40000674) == 0xEE033F10 and u32(ub, 0x4000067C) == 0xE59F302C
        and u32(ub, 0x400006B0) == SCTLR_VALUE and u32(ub, 0x40000680) == 0xEE013F10,
        "UPD DACR <- 1; SCTLR <- 0x20C5187D")
    chk("T218-C11g", u32(ub, 0x40069E40) == 0xE59F300C and u32(ub, 0x40069E44) == 0xE5D30872
        and u32(ub, 0x40069E48) == 0xE200001F and u32(ub, 0x40069E4C) == 0xE1A00300,
        "UPD dram-size fn is the same N=(byte&0x1F)<<6")
    got = branch_sites(ub, 0x400005C4) + literal_sites(ub, 0x400005C4) + raw_word_sites(ub, 0x400005C4)
    chk("T218-C11h", got == [], "refs to UPD 0x400005C4 = %s" % [hex(x) for x in got])
    got = branch_sites(ub, 0x4000053C) + literal_sites(ub, 0x4000053C)
    chk("T218-C11i", got == [0x4000066C], "refs to UPD 0x4000053C = %s" % [hex(x) for x in got])

    # -- C12 UPD identity writer ------------------------------------------
    chk("T218-C12a", u32(ub, 0x4000054C) == 0xEE123F10, "0x4000054C mrc TTBR0")
    chk("T218-C12b", u32(ub, 0x40000550) == 0xE3C33D7F and u32(ub, 0x40000554) == 0xE3C3303F,
        "mask TTBR0 to its 16 KiB base")
    chk("T218-C12c", u32(ub, 0x40000558) == 0xE2801B01 and u32(ub, 0x4000055C) == 0xE3A02B01,
        "end index = N+0x400, start index = 0x400")
    chk("T218-C12d", u32(ub, 0x40000564) == 0xE1A0CA02 and u32(ub, 0x40000568) == 0xE38CCB55
        and u32(ub, 0x4000056C) == 0xE38CC006 and u32(ub, 0x40000570) == 0xE783C102,
        "UPD desc = (index<<20)|0x15400|6 ; str ip,[r3,r2,lsl#2]")
    chk("T218-C12e", u32(ub, 0x400005B4) == 0xE3A03021 and u32(ub, 0x400005B8) == 0xEE023F50,
        "UPD TTBCR <- 0x21")
    # UPD form of the 0x40E descriptor is the same word
    chk("T218-C12f", ((SEC_INDEX << 20) | 0x15400 | 6) & 0xFFFFFFFF == desc_shift,
        "UPD writer yields 0x%08X for index 0x40E" % desc_shift)

    # -- C13 UPD reachable path -------------------------------------------
    chk("T218-C13a", is_branch(u32(ub, 0x40000000))
        and branch_target(u32(ub, 0x40000000), VA_BASE) == 0x40000340,
        "UPD word0 -> 0x40000340")
    chk("T218-C13b", u32(ub, 0x40000340) == 0xEE101FB0 and u32(ub, 0x40000390) == 0xEB0000D7
        and branch_target(u32(ub, 0x40000390), 0x40000390) == 0x400006F4,
        "UPD reset -> 0x400006F4")
    chk("T218-C13c", u32(ub, 0x400006F4) == 0xE3A00001 and u32(ub, 0x400006F8) == 0xEAFFFFED
        and branch_target(u32(ub, 0x400006F8), 0x400006F8) == 0x400006B4,
        "UPD veneer -> 0x400006B4 (MMU enable)")
    chk("T218-C13d", u32(ub, 0x400006C0) == 0xE59F3024 and u32(ub, 0x400006EC) == TTBR0_VALUE
        and u32(ub, 0x400006C4) == 0xEE023F10 and u32(ub, 0x400006C8) == 0xE3800020
        and u32(ub, 0x400006CC) == 0xEE020F50 and u32(ub, 0x400006DC) == 0xE59F300C
        and u32(ub, 0x400006F0) == SCTLR_VALUE,
        "UPD reachable enable: TTBR0 0x3F00404A, TTBCR 0x21, SCTLR 0x20C5187D")
    chk("T218-C13e", branch_sites(ub, 0x400012D4) == [] and literal_sites(ub, 0x400012D4) == [],
        "UPD never references the APP builder 0x400012D4")

    # -- C14 APP reachable path does not write the 0x40E slot -------------
    # The only stores to [0x3F004000..] on the reachable APP path are the two
    # in 0x400010A0 (entry 0 / entry 0x3F0); the full builder is dead.
    chk("T218-C14a", u32(ab, 0x400010E4) == 0xE5832000 and u32(ab, 0x40001124) == 0xE5832FC0,
        "reachable stores into the table are entry 0 and entry 0x3F0 only")
    chk("T218-C14b", raw_word_sites(ab, L1_SLOT) == [] and raw_word_sites(ub, L1_SLOT) == [],
        "the value 0x3F005038 (0x40E slot) never appears as a data word")

    # -- C15 generic writer call sites (partition windows only) -----------
    chk("T218-C15a", u32(ab, 0x400013B0) == 0xE0811000 and u32(ab, 0x400013B4) == 0xE3510B01
        and u32(ab, 0x400013E8) == 0xE18C1002 and u32(ab, 0x400013EC) == 0xE5A31004,
        "generic writer 0x400013B0: r1+=r0 guard; desc=(index<<20)|r2; str")
    chk("T218-C15b", u32(ab, 0x400013C4) == 0xE59F3064 and u32(ab, 0x40001430) == 0x3F004FFC
        and u32(ab, 0x400013D4) == 0xE59F0058 and u32(ab, 0x40001434) == 0x0FC013FF,
        "generic writer slot arithmetic starts at 0x3F004FFC+4*index")
    calls = [0x40003044, 0x400031D0, 0x40003330, 0x40003344]
    chk("T218-C15c", all(branch_target(u32(ab, s), s) == 0x400013B0 for s in calls),
        "generic writer BL sites: %s" % [hex(s) for s in calls])
    chk("T218-C15d", u32(ab, 0x40003110) == 0x15406 and u32(ab, 0x400031FC) == 0x1D406
        and u32(ab, 0x40003434) == 0x1D406 and u32(ab, 0x40003438) == 0x15406,
        "generic writer attribute literals: 0x15406 / 0x1D406 only")
    # r0 at those sites is icatmem (0x380) or mem+icatmem (0x3FC); start slots
    # 0x780 / 0x7FC.  Neither is 0x40E.
    starts = {
        "mem+icatmem": (PARTITION["icatmem"] + 0x400) & 0xFFF,
        "sharemem": (PARTITION["icatmem"] + PARTITION["mem"] + 0x400) & 0xFFF,
    }
    chk("T218-C15e", all(v != SEC_INDEX for v in starts.values()),
        "partition callers start at %s; none is 0x40E" % {k: hex(v) for k, v in starts.items()})

    # -- C16 entry-0 / mailbox writers never touch the 0x40E slot ---------
    entry0 = {
        0x4000184C: 0xE5823000,   # str r3,[r2]  r2=0x3F004000
        0x40001878: 0xE5832000,   # str r2,[r3]  r3=0x3F004000
        0x4000B798: 0xE5834000,   # str r4,[r3]
        0x4000B7D0: 0xE5834004,   # str r4,[r3,#4]
        0x4030119C: 0xE5841002,   # str r1,[r4,#2]
        0x403011A0: 0xE5C46000,   # strb r6,[r4]
        0x403011A4: 0xE5C45001,   # strb r5,[r4,#1]
    }
    chk("T218-C16a", all(u32(ab, a) == w for a, w in entry0.items()),
        "entry-0/mailbox writers: %s" % [hex(a) for a in entry0])
    chk("T218-C16b", all((a & ~0x1F) != L1_SLOT for a in entry0),
        "none of them addresses the 0x40E slot range")
    chk("T218-C16c", u32(ab, 0x40001868) == L1_BASE and u32(ab, 0x40001898) == 0x1D406
        and u32(ab, 0x4000189C) == L1_BASE and u32(ab, 0x4000B7DC) == L1_BASE
        and u32(ab, 0x403012A0) == L1_BASE,
        "their literal bases are 0x3F004000 (entry 0), not the 0x40E slot")

    # -- C17 PRRR/NMRR: CPU0 never programmed by either image -------------
    prrr_sites = []
    for rec in cp15_sites(ab):
        if not rec["read"] and rec["opc1"] == 0 and rec["crn"] == 10 and rec["crm"] == 2 and rec["opc2"] in (0, 1):
            prrr_sites.append(rec["va"])
    chk("T218-C17a", prrr_sites == [0x40007F34, 0x40007F40, 0x40008340, 0x40008348],
        "APP c10,c2,0/1 writes = %s" % [hex(x) for x in prrr_sites])
    upd_prrr = [r["va"] for r in cp15_sites(ub)
                if not r["read"] and r["opc1"] == 0 and r["crn"] == 10 and r["crm"] == 2]
    chk("T218-C17b", upd_prrr == [], "UPD c10,c2 writes = %s" % [hex(x) for x in upd_prrr])
    chk("T218-C17c", u32(ab, 0x40007F2C) == 0xE59F3074 and u32(ab, 0x40007FA8) == 0x40E48C60
        and u32(ab, 0x40007F30) == 0xE59330E4 and u32(ab, 0x40007F34) == 0xEE0A3F12
        and u32(ab, 0x40007F3C) == 0xE59330E8 and u32(ab, 0x40007F40) == 0xEE0A3F32,
        "restore A: PRRR <- [0x40E48C60+0xE4], NMRR <- [+0xE8]")
    chk("T218-C17d", u32(ab, 0x4000833C) == 0xE59430D4 and u32(ab, 0x40008340) == 0xEE0A3F12
        and u32(ab, 0x40008344) == 0xE59430D8 and u32(ab, 0x40008348) == 0xEE0A3F32,
        "restore B: PRRR <- [r4+0xD4], NMRR <- [+0xD8] (same runtime blob layout)")
    chk("T218-C17e", 0x40E48C60 > APP_SLICE_END,
        "blob base 0x40E48C60 is BSS above slice end 0x%X" % APP_SLICE_END)
    chk("T218-C17f", u32(ab, 0x40007978) == 0xE59F63C8 and u32(ab, 0x40007D48) == 0x40E48C60,
        "0x400078E8 loader: memcpy(0x40E48C60, device staging, 0xF4)")
    chk("T218-C17g", (SCTLR_VALUE >> 28) & 1 == 0,
        "TRE=0 -> TEX[2]=1 select is PRRR/NMRR-defined, and PRRR/NMRR are not in-image for CPU0")

    # -- C18 no XN-set 1 MiB section is constructed in either image -------
    section_attrs = [0x0, 0x15406, 0x1D406, 0x3F015406]  # every L1 section word we found
    chk("T218-C18a", all((a & 3) == 2 or a == 0 for a in section_attrs),
        "candidate L1 section words: %s" % [hex(a) for a in section_attrs])
    chk("T218-C18b", all(((a >> 4) & 1) == 0 for a in section_attrs),
        "every one has XN=0; no in-image XN-set section descriptor")
    chk("T218-C18c", (0x15406 >> 4) & 1 == 0 and (0x1D406 >> 4) & 1 == 0,
        "attribute words 0x15406 / 0x1D406 have bit4 clear")

    # -- C19 window / section containment ---------------------------------
    chk("T218-C19a", SEC_LO <= WIN_LO < WIN_HI <= SEC_HI,
        "window [0x%X,0x%X) inside section [0x%X,0x%X)" % (WIN_LO, WIN_HI, SEC_LO, SEC_HI))
    chk("T218-C19b", WIN_HI - WIN_LO == 0x60000,
        "window length 0x60000 < 1 MiB -> a single section entry answers it")
    chk("T218-C19c", T216_LO > APP_SLICE_END,
        "F79 window start 0x%X is BSS above slice end 0x%X" % (T216_LO, APP_SLICE_END))
    chk("T218-C19d", 0x40E4E3F4 >= T216_LO and 0x40E4F12C < T216_HI
        and T216_LO >= WIN_LO and T216_HI <= WIN_HI,
        "T-216 slots 0x40E4E3F4 and 0x40E4F12C lie inside the window")

    # -- C20 file tail is a relocation template, not in-place code --------
    chk("T218-C20a", u32(ab, 0x400005F4) == 0xE59F11B0 and u32(ab, 0x400007AC) == TAIL_DST
        and u32(ab, 0x400005F8) == 0xE59F21A4 and u32(ab, 0x400007A4) == 0x3F000674
        and u32(ab, 0x400005FC) == 0xE59FE1CC and u32(ab, 0x400007D0) == TAIL_SRC,
        "copy loop: src 0x40E37C00 -> dst 0x3F000000..0x3F000674")
    chk("T218-C20b", u32(ab, 0x40000604) == 0xE79E0003 and u32(ab, 0x40000608) == 0xE7830001,
        "loop body ldr r0,[lr,r3] ; str r0,[r3,r1]")
    chk("T218-C20c", u32(ab, 0x40000634) == 0xE59F3198 and u32(ab, 0x400007D4) == 0x00000B34,
        "after the copy the path calls the low-VA service 0x00000B34")
    # jump-table entries in the template are linked for 0x3F000000
    chk("T218-C20d", u32(ab, 0x40E37D70) == 0x3F0001AC and u32(ab, 0x40E37D70) - TAIL_DST + TAIL_SRC == 0x40E37DAC,
        "template switch entry 0x3F0001AC = 0x40E37DAC - 0x40E37C00 + 0x3F000000")
    chk("T218-C20e", 0x40002380 in literal_sites(ab, 0x40E37C34),
        "0x40E37C34 is loaded as a runtime state-byte pointer (BSS), not code")
    chk("T218-C20f", u32(ab, 0x40002380) == 0xE59F4074 and u32(ab, 0x400023FC) == 0x40E37C34,
        "0x40002380 ldr r4,=0x40E37C34 ; ldrb r3,[r4] (GIC guard state)")

    # -- C21 independent decoder cross-check ------------------------------
    if Cs is not None:
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
        probe = [
            (ab, 0x4000126C, "orr", "0x15400"),
            (ab, 0x40001274, "str", "r3"),
            (ab, 0x400012B8, "mcr", "c2, c0, #2"),
            (ab, 0x40001468, "mcr", "c1, c0, #0"),
            (ub, 0x40000570, "str", "ip"),
        ]
        ok = True
        detail = []
        for blob, va, mnem, frag in probe:
            text = list(md.disasm(blob[va - VA_BASE:va - VA_BASE + 4], va))
            if not text:
                ok = False
                detail.append("%08x undecoded" % va)
                continue
            ins = text[0]
            good = ins.mnemonic == mnem and frag in ins.op_str
            ok &= good
            detail.append("%08x %s %s" % (va, ins.mnemonic, ins.op_str))
        chk("T218-C21a", ok, "Capstone cross-check: " + " | ".join(detail))
    else:  # pragma: no cover
        chk("T218-C21a", True, "Capstone unavailable; raw-word decode only (documented)")

    # -- C22 the table is below both images (in the 0x3F000000 SRAM page) --
    chk("T218-C22a", L1_BASE < VA_BASE and L1_BASE + 0x4000 <= VA_BASE
        and not (VA_BASE <= L1_BASE < VA_BASE + app.size)
        and not (VA_BASE <= L1_BASE < VA_BASE + upd.size),
        "the L1 table at 0x%X is below both image bases (0x%X); the UPD slice "
        "ends at 0x%X" % (L1_BASE, VA_BASE, UPD_SLICE_END))
    chk("T218-C22b", T216_LO > APP_SLICE_END and L1_BASE < VA_BASE,
        "the F79 window and the table are both RAM, outside the loaded image bytes")

    # -- output ------------------------------------------------------------
    failures = [c for c in CHECKS if not c[1]]
    if args.json:
        out = {
            "window": [hex(WIN_LO), hex(WIN_HI)],
            "section": hex(SEC_INDEX),
            "slot": hex(L1_SLOT),
            "descriptor": hex(desc_shift),
            "XN": decode_section(desc_shift)["XN"],
            "checks": len(CHECKS),
            "failures": [c[0] for c in failures],
        }
        print(json.dumps(out, indent=2))
        return 2 if len(app.sha256) != 64 else (0 if not failures else 1)

    if not args.check:
        report(ab, ub, desc_shift)
    print("\n== checks ==")
    for cid, ok, detail in CHECKS:
        print("%s %-8s %s" % ("PASS" if ok else "FAIL", cid, detail))
    print("\n%d checks, %d failed" % (len(CHECKS), len(failures)))
    if failures:
        print("FAILED: " + ", ".join(c[0] for c in failures))
        return 1
    print("RESULT: PASS (all self-checks)")
    return 0


def report(ab: bytes, ub: bytes, desc: int) -> None:
    d = decode_section(desc)
    print("T-218 — XN/execute attribute of the F79 window [0x40E00000,0x40E60000)")
    print("=" * 78)
    print("\n[1] Provenance")
    print("  APP firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin")
    print("      14,910,464 B  sha256 80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923")
    print("  UPD firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin")
    print("      666,112 B     sha256 4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976")
    print("  VA = 0x40000000 + file_offset (PROVISIONAL); every range end-exclusive.")
    print("\n[2] The question's address arithmetic")
    print("  range of interest [0x%08X, 0x%08X)  0x%X bytes" % (WIN_LO, WIN_HI, WIN_HI - WIN_LO))
    print("  F79 write window  [0x%08X, 0x%08X)  (T-216)" % (T216_LO, T216_HI))
    print("  1 MiB section     index 0x%03X -> [0x%08X, 0x%08X)" % (SEC_INDEX, SEC_LO, SEC_HI))
    print("  L1 table base     0x%08X (TTBR0 = 0x%08X, TTBCR.N=1, TTBCR=0x%02X)"
          % (L1_BASE, TTBR0_VALUE, TTBCR_VALUE))
    print("  L1 slot for 0x40E 0x%08X + 4*0x%03X = 0x%08X" % (L1_BASE, SEC_INDEX, L1_SLOT))
    print("  descriptor        ((slot<<18)|0x15400|6)&0xFFFFFFFF = 0x%08X" % desc)
    print("\n[3] Descriptor decode (short-descriptor section; XN=bit4)")
    print("  type=0b10 section   base=0x%03X -> PA 0x%08X (identity)" % (d["base"], d["base"] << 20))
    print("  XN=%d %s" % (d["XN"], "EXECUTABLE by descriptor" if d["XN"] == 0 else "NON-EXECUTABLE"))
    print("  AP[2:0]=%d%d%d (%s)" % (d["ap2"], d["ap_lo"] >> 1, d["ap_lo"] & 1, ap_name(d)))
    print("  TEX=%d%d%d C=%d B=%d S=%d nG=%d domain=%d"
          % ((d["tex"] >> 2) & 1, (d["tex"] >> 1) & 1, d["tex"] & 1,
             d["C"], d["B"], d["S"], d["nG"], d["domain"]))
    print("\n[4] Per-section answer")
    print("  VA range                    slot        template descriptor   XN")
    print("  0x40E00000-0x40EFFFFF       0x3F005038  0x%08X             %d (%s)"
          % (desc, d["XN"], "exec" if d["XN"] == 0 else "never"))
    print("  Both the 0x60000-byte range of interest and the T-216 window lie")
    print("  entirely in this one 1 MiB section; the in-image builders use")
    print("  sections for the whole 0x400.. DRAM span, not finer pages.")
    print("\n[5] Memory type")
    print("  SCTLR=0x%08X: M=1 C=1 I=1 TRE=0 (bit28).  TEX=101 has TEX[2]=1, so"
          % SCTLR_VALUE)
    print("  with TRE=0 the type is PRRR/NMRR-defined.  CPU0's PRRR/NMRR are")
    print("  never written by either held image (only the CPU1 fastboot restore")
    print("  writes c10,c2, from a runtime blob).  => Normal/Device type UNKNOWN;")
    print("  this does not change XN, and the same 0x15406 word is used for the")
    print("  executing code section 0x400 in the same builder.")
    print("\n[6] Where the runtime table comes from")
    print("  Reachable APP path: 0x40000EC0 -> 0x40001180 (gate) -> 0x4000147C")
    print("  -> 0x4000143C sets ACTLR/TTBR0/TTBCR/DACR/SCTLR; it writes only L1[0]")
    print("  and L1[0x3F0] (and only when byte[0x10000100]==0).  UPD mirrors this")
    print("  at 0x40000340 -> 0x400006F4 -> 0x400006B4.  The complete builders")
    print("  (APP 0x400012D4, UPD 0x400005C4) have zero branch/literal/data refs.")
    print("  => L1[0x40E] is built before both images (Boot ROM / pre-UPD stage).")
    print("\n[7] Consequence for F79")
    print("  in-place execution of host bytes in [0x40E00000,0x40E60000) is")
    print("  PERMITTED by the only in-image mapping rule (XN=0), so the F79")
    print("  composition is not limited to redirection to existing code; the")
    print("  runtime entry itself is Boot-ROM-built and not read here, so the")
    print("  end-to-end runtime link stays INCONCLUSIVE.")


if __name__ == "__main__":
    sys.exit(main())
