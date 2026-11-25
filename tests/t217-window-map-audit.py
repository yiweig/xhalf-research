#!/usr/bin/env python3
"""T-217 — independent audit of the T-216 F79 window consumer map.

Question (Linear XHF-384 / T-217): do the consequential T-216 claims (V2 SD
callback slot, V3 VFS slot family, V4 F79 reach arithmetic) and the supporting
census/scoping/decoder claims (V1, V5, V6, V7) reproduce from the raw 2.00
APP slice bytes with an independent implementation + Capstone 5.0.7?

Method (this script is the evidence; the investigator's
``scripts/disassembly/t216_window_map.py`` was run ONLY for output comparison
and is never imported here):

* Slice hash-verified via :mod:`xhalf` (fails closed, exit 2 on mismatch).
* LDR-literal, branch-target, SDR, extra-load/store and divide decoding is
  re-implemented below from the ARM encoding directly (no import from the
  investigator module).
* Capstone (independent decoder) is used as class cross-check at every key
  address.  If Capstone is unavailable the audit FAILS closed (exit 1) rather
  than passing vacuously, because V6 depends on it.
* Negative controls are included (true ``ldr pc`` vs ``udiv`` family,
  register- vs immediate-offset halfword, conditional BLX, BL vs BLX-immediate,
  mul never classified as branch).

Scope limits (stated, not hidden): exact census counts that require the full
path-sensitive dataflow (1,458 tuples / 425 addresses / 325 functions; the
35-175 chase counts in V7) are NOT recomputed here.  V1 instead re-derives the
anchor enumeration exactly and spot-checks anchor sites; V7 spot-checks
load/store/chase patterns at sampled slots.  See ``research/validation/T-217.md``.

Usage::

    python3 tests/t217-window-map-audit.py

Exit 0 = all checks passed.  Exit 1 = at least one check failed.
Exit 2 = slice artifact error (missing / hash / size mismatch).
"""
from __future__ import annotations

import os
import struct
import sys
from collections import defaultdict

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ANALYSIS_DIR = os.path.normpath(os.path.join(SCRIPT_DIR, "..", "scripts", "analysis"))
if ANALYSIS_DIR not in sys.path:
    sys.path.insert(0, ANALYSIS_DIR)

import xhalf  # noqa: E402

try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    _MD = Cs(CS_ARCH_ARM, CS_MODE_ARM)
except Exception as exc:  # documented fail-closed path
    print("FAIL: capstone unavailable (%s) — V6 cannot be independently checked" % exc)
    sys.exit(1)

# ---------------------------------------------------------------------------
# Window constants (independent definitions; same semantics as F79/T-214)
# ---------------------------------------------------------------------------
REC = 0x40E4DF02
WIN_LO = REC
WIN_HI = REC + 0x10000 + 0x10          # [WIN_LO, WIN_HI) per T-216 r0
NEAR = 0x10000
TAIL_LO = 0x40E4F158                   # T-216 claimed-empty tail start
COLDDATA_HI = REC + 0x400              # [REC, REC+0x400) = persisted record

VA_BASE = 0x40000000


# ---------------------------------------------------------------------------
# Independent A32 field decoders (ARM ARM encodings, from the bit patterns)
# ---------------------------------------------------------------------------
def ldr_lit(word: int, va: int):
    """Return (Rt, pool_va) if `word` at `va` is an A32 LDR-literal, else None.

    Encoding: cond != 0xF; bits 27:26 = 0b01; I=0; P=1; B=0; W=0; L=1; Rn=PC.
    pool_va = va + 8 +/- imm12 (U selects direction).
    """
    if ((word >> 28) & 0xF) == 0xF:
        return None
    if ((word >> 26) & 0x3) != 0x1:
        return None
    if (word >> 25) & 0x1:
        return None
    if not ((word >> 24) & 0x1):
        return None
    if (word >> 22) & 0x1:
        return None
    if (word >> 21) & 0x1:
        return None
    if not ((word >> 20) & 0x1):
        return None
    if ((word >> 16) & 0xF) != 0xF:
        return None
    rt = (word >> 12) & 0xF
    imm = word & 0xFFF
    return rt, va + 8 + (imm if (word >> 23) & 1 else -imm)


def _sign_extend(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def branch_target(word: int, va: int):
    """Target of an A32 B/BL (cond != F, bits 27:25 = 101) or BLX-imm
    (cond == F, bits 27:25 = 101).  BLX offset is (imm24<<2)|(H<<1), H=bit24.
    Return None for non-branch words."""
    cond = (word >> 28) & 0xF
    top = (word >> 25) & 0x7
    if top != 0x5:
        return None
    if cond == 0xF:
        imm26 = ((word & 0xFFFFFF) << 2) | (((word >> 24) & 0x1) << 1)
    else:
        imm26 = (word & 0xFFFFFF) << 2
    return (va + 8 + _sign_extend(imm26, 26)) & 0xFFFFFFFF


def is_blx_reg(word: int) -> bool:
    """BLX register: cond 0001 0010 11111111 11110011 Rm (mask 0x0FFFFFF0)."""
    return (word & 0x0FFFFFF0) == 0x012FFF30


def is_bx_reg(word: int) -> bool:
    """BX register: mask 0x0FFFFFF0 == 0x012FFF10."""
    return (word & 0x0FFFFFF0) == 0x012FFF10


def is_div_family(word: int) -> bool:
    """ARMv7 SDIV/UDIV word form: bits 27:24 = 0111, bits 15:12 = 1111,
    bits 7:4 = 0001 (Rd in 19:16, Rm/Rn in 11:8/3:0).  Shares the
    bits 27:26 == 01 space with SDR, so it must be tested BEFORE SDR --
    this overlap is exactly what produced the original ``ldr pc`` misdecode.
    The signed bit is bit 21 (0x0730F010 = SDIV, 0x0710F010 = UDIV in the
    investigator's masked form)."""
    if ((word >> 24) & 0xF) != 0x7:
        return False
    if ((word >> 4) & 0xF) != 0x1:
        return False
    if ((word >> 12) & 0xF) != 0xF:
        return False
    return True


def sdr_fields(word: int):
    """Single-data-transfer fields (bits 27:26 == 01)."""
    return {
        "cond": (word >> 28) & 0xF,
        "i": (word >> 25) & 0x1,
        "p": (word >> 24) & 0x1,
        "u": (word >> 23) & 0x1,
        "b": (word >> 22) & 0x1,
        "w": (word >> 21) & 0x1,
        "l": (word >> 20) & 0x1,
        "rn": (word >> 16) & 0xF,
        "rd": (word >> 12) & 0xF,
        "imm12": word & 0xFFF,
        "rm": word & 0xF,
        "rm_shift": (word >> 7) & 0x1F,
    }


def extra_ls_fields(word: int):
    """Extra load/store fields (halfword/signed/double): nibble bits 7:4 in
    {0xB, 0xD, 0xF}.  Bit 22 is I with I=1 meaning IMMEDIATE offset (opposite
    polarity to SDR).  Immediate value = imm4H[11:8]:imm4L[3:0]."""
    imm4h = (word >> 8) & 0xF
    return {
        "cond": (word >> 28) & 0xF,
        "p": (word >> 24) & 0x1,
        "u": (word >> 23) & 0x1,
        "i": (word >> 22) & 0x1,
        "w": (word >> 21) & 0x1,
        "l": (word >> 20) & 0x1,
        "rn": (word >> 16) & 0xF,
        "rd": (word >> 12) & 0xF,
        "nibble": (word >> 4) & 0xF,
        "imm4h": imm4h,
        "imm4l": word & 0xF,
        "rm": word & 0xF,
    }


# ---------------------------------------------------------------------------
# Slice access
# ---------------------------------------------------------------------------
try:
    SLICE = xhalf.load_slice("app")
except xhalf.ArtifactError as exc:
    print("SLICE ERROR: %s" % exc, file=sys.stderr)
    sys.exit(2)

BLOB = SLICE.read(0, SLICE.size)
UNPACK = struct.Struct("<I").unpack_from


def word_at(va: int) -> int:
    off = va - VA_BASE
    if not (0 <= off and off + 4 <= len(BLOB)):
        raise ValueError("VA 0x%X outside slice" % va)
    return UNPACK(BLOB, off)[0]


def pool_at(va: int):
    """(pool_va, pool_word) for the LDR-literal at `va`; raise if not one."""
    word = word_at(va)
    fields = ldr_lit(word, va)
    if fields is None:
        raise ValueError("0x%X word 0x%08X is not LDR-literal" % (va, word))
    rt, pva = fields
    return pva, word_at(pva)


def cap_at(va: int):
    word = word_at(va)
    for ins in _MD.disasm(BLOB[va - VA_BASE: va - VA_BASE + 4], va):
        return ins.mnemonic, ins.op_str
    return ("?", "?")  # pragma: no cover


def cap_range(va: int, n: int):
    code = BLOB[va - VA_BASE: va - VA_BASE + 4 * n]
    return [(i.address, i.mnemonic, i.op_str) for i in _MD.disasm(code, va)]


# ---------------------------------------------------------------------------
# Check harness
# ---------------------------------------------------------------------------
RESULTS = []  # (check_id, ok, detail)


def check(check_id: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((check_id, bool(ok), detail))
    print("%-18s %s %s" % (check_id, "PASS" if ok else "FAIL", detail))


def words_eq(va: int, expected: list, check_id: str) -> None:
    got = [word_at(va + 4 * i) for i in range(len(expected))]
    ok = got == list(expected)
    detail = ""
    if not ok:
        for i, (g, e) in enumerate(zip(got, expected)):
            if g != e:
                detail = ("first mismatch @0x%X got=0x%08X want=0x%08X"
                          % (va + 4 * i, g, e))
                break
    else:
        detail = "%d words @0x%X exact" % (len(expected), va)
    check(check_id, ok, detail)


# ---------------------------------------------------------------------------
# V1 — anchors
# ---------------------------------------------------------------------------
def anchors():
    out: dict = defaultdict(list)
    n = len(BLOB) & ~3
    for off in range(0, n, 4):
        word = UNPACK(BLOB, off)[0]
        va = VA_BASE + off
        fields = ldr_lit(word, va)
        if fields is None:
            continue
        rt, pva = fields
        poff = pva - VA_BASE
        if 0 <= poff and poff + 4 <= len(BLOB):
            value = UNPACK(BLOB, poff)[0]
            if WIN_LO - NEAR <= value < WIN_HI:
                out[value].append((va, rt))
    return out


def v1():
    print("\n== V1 census machinery (anchors) ==")
    anch = anchors()
    nsites = sum(len(v) for v in anch.values())
    check("T217-V1a-anchors", len(anch) == 209 and nsites == 2368,
          "own sweep: %d distinct pool values, %d sites (want 209/2368)"
          % (len(anch), nsites))
    # Every anchor site must be inside the slice and pool in the band.
    bad = []
    for value, sites in anch.items():
        if not (WIN_LO - NEAR <= value < WIN_HI):
            bad.append(("value", value))
        for va, _rt in sites:
            if not (VA_BASE <= va < VA_BASE + SLICE.size):
                bad.append(("site", va))
    check("T217-V1a-bounds", not bad, "%d out-of-band entries" % len(bad))

    # Spot-check >=10 sites: fixed deterministic sample of 12 anchor values
    # spanning the band (first 6 + last 6 of the sorted anchor set), plus
    # named key bases asserted separately below.
    key_values = [REC, 0x40E4E3E0, 0x40E4E8A0, 0x40E4E570, 0x40E4F158,
                  0x40E58880, 0x40E48AC8]
    ordered = sorted(anch)
    sample = sorted(set(ordered[:6] + ordered[-6:] + key_values))
    covered = 0
    all_ok = True
    for value in sample:
        sites = sorted(anch.get(value, []))
        if not sites:
            check("T217-V1b-site-%08X" % value, False, "value not an anchor")
            all_ok = False
            continue
        va, rt = sites[0]
        word = word_at(va)
        fields = ldr_lit(word, va)
        mnem, _ = cap_at(va)
        pva, pval = pool_at(va)
        # Conditional loads (ldreq etc.) still count: the pool reference is
        # what defines an anchor.  Only the base mnemonic is asserted.
        ok = (fields is not None and fields[0] == rt and pval == value
              and mnem.startswith("ldr"))
        covered += 1
        all_ok = all_ok and ok
        if not ok:
            check("T217-V1b-site-%08X" % value, False,
                  "site 0x%X word 0x%08X cap=%s pool=0x%X"
                  % (va, word, mnem, pval))
    check("T217-V1b-spot10", all_ok and covered >= 10,
          "%d pool values spot-checked (want >=10)" % covered)
    # Negative controls: values outside the band are not followed.
    neg_ok = (0x40D6546F not in anch) and (0x413E3310 not in anch)
    check("T217-V1b-negctl", neg_ok,
          "string/staging constants outside band excluded")
    # Window arithmetic + the 1-byte definition slack (documented, not failed).
    slack = WIN_HI - (REC + 0xFFFF + 0x10)
    check("T217-V1c-arith",
          WIN_HI - WIN_LO == 0x10010 and COLDDATA_HI == 0x40E4E302
          and WIN_HI - TAIL_LO == 60858 and slack == 1,
          "size=0x%X tail=%dB; window end = max-write-end + %dB slack"
          % (WIN_HI - WIN_LO, WIN_HI - TAIL_LO, slack))


# ---------------------------------------------------------------------------
# V2 — 0x40E4E3F4 SD callback
# ---------------------------------------------------------------------------
def v2():
    print("\n== V2 0x40E4E3F4 SD/MMC callback ==")
    # Installer words (exact raw words, no decoder trust).
    words_eq(0x4004B8E0, [0xE59F3004, 0xE5830014, 0xE12FFF1E],
             "T217-V2a-install")
    pva, pval = pool_at(0x4004B8E0)
    mn = [cap_at(v) for v in (0x4004B8E0, 0x4004B8E4, 0x4004B8E8)]
    check("T217-V2a-pool-cap",
          pva == 0x4004B8EC and pval == 0x40E4E3E0
          and mn == [("ldr", "r3, [pc, #4]"), ("str", "r0, [r3, #0x14]"),
                     ("bx", "lr")],
          "pool 0x%X=0x%X cap=%s" % (pva, pval, mn))
    check("T217-V2b-slotmath",
          0x40E4E3E0 + 0x14 == 0x40E4E3F4 and 0x40E4E3F4 - REC == 0x4F2,
          "0x40E4E3E0+0x14=0x40E4E3F4 offset 0x4F2")

    # Sole direct caller: full-slice BL/BLX-imm sweep for target 0x4004B8E0.
    callers = []
    n = len(BLOB) & ~3
    for off in range(0, n, 4):
        word = UNPACK(BLOB, off)[0]
        va = VA_BASE + off
        tgt = branch_target(word, va)
        if tgt == 0x4004B8E0 and ((word >> 24) & 1) == 1:
            callers.append(va)
    check("T217-V2c-solecaller", callers == [0x400BC518],
          "direct BL callers of 0x4004B8E0: %s" % [hex(c) for c in callers])
    w = word_at(0x400BC518)
    check("T217-V2c-callerword",
          w == 0xEBFE3CF0 and branch_target(w, 0x400BC518) == 0x4004B8E0
          and cap_at(0x400BC518)[0] == "bl",
          "0x400BC518 word=0x%08X target=0x%X" %
          (w, branch_target(w, 0x400BC518)))
    words_eq(0x400BC510, [0xE59D3004, 0xE5930000, 0xEBFE3CF0],
             "T217-V2c-callerctx")

    # Consumer A (0x4004EFC0).  Two load sites: guard load @0x4004EF90 and
    # reload @0x4004EFB0; guard is cmp@0x4004EF94 + beq@0x4004EF98 -> 0x4004EFC8.
    words_eq(0x4004EF8C, [0xE59F7A5C, 0xE5973014, 0xE3530000, 0x0A00000A],
             "T217-V2d-A-guard")
    _pv, pv = pool_at(0x4004EF8C)
    check("T217-V2d-A-pool", pv == 0x40E4E3E0, "pool=0x%X" % pv)
    check("T217-V2d-A-beq",
          branch_target(word_at(0x4004EF98), 0x4004EF98) == 0x4004EFC8,
          "beq target 0x%X (past blx)" % branch_target(word_at(0x4004EF98),
                                                      0x4004EF98))
    words_eq(0x4004EFAC, [0xE5D4006D, 0xE5973014, 0xE284104C, 0xE3A02010,
                          0xE3800CFF, 0xE12FFF33],
             "T217-V2d-A-call")
    mn, op = cap_at(0x4004EFC0)
    check("T217-V2d-A-cap", mn == "blx" and op == "r3",
          "cap %s %s" % (mn, op))

    # Consumer B (0x4004F948, blx ip).  Guard @0x4004F91C/0x4004F920.
    words_eq(0x4004F908, [0xE59FA0E0, 0xE59A3018, 0xE21320FF, 0x1A000005,
                          0xE59AC014, 0xE35C0000, 0x0A000025],
             "T217-V2e-B-guard")
    _pv, pv = pool_at(0x4004F908)
    check("T217-V2e-B-pool", pv == 0x40E4E3E0, "pool=0x%X" % pv)
    check("T217-V2e-B-beq",
          branch_target(word_at(0x4004F920), 0x4004F920) == 0x4004F9BC,
          "beq target 0x%X (past blx)" % branch_target(word_at(0x4004F920),
                                                       0x4004F920))
    words_eq(0x4004F938, [0xE5D4006D, 0xE284104C, 0xE1800407, 0xE3A02010,
                          0xE12FFF3C],
             "T217-V2e-B-call")
    mn, op = cap_at(0x4004F948)
    check("T217-V2e-B-cap", mn == "blx" and op == "ip",
          "cap %s %s" % (mn, op))

    # Consumer C (0x4004FE54).  Backward literal @0x4004FE2C (U=0).
    words_eq(0x4004FE2C, [0xE51F7334, 0xE5D4006F, 0xEB008DBB, 0xE5973014,
                          0xE3530000, 0x0A000016],
             "T217-V2f-C-guard")
    pva, pv = pool_at(0x4004FE2C)
    check("T217-V2f-C-pool", pva == 0x4004FB00 and pv == 0x40E4E3E0,
          "pool 0x%X=0x%X (negative-U)" % (pva, pv))
    check("T217-V2f-C-beq",
          branch_target(word_at(0x4004FE40), 0x4004FE40) == 0x4004FEA0,
          "beq target 0x%X (past blx)" % branch_target(word_at(0x4004FE40),
                                                       0x4004FE40))
    words_eq(0x4004FE44, [0xE5D4006D, 0xE284104C, 0xE180040A, 0xE3A02010,
                          0xE12FFF33],
             "T217-V2f-C-call")
    mn, op = cap_at(0x4004FE54)
    check("T217-V2f-C-cap", mn == "blx" and op == "r3",
          "cap %s %s" % (mn, op))

    # Argument-shape fields: r2==0x10 (mov r2,#0x10 = E3A02010) at all three;
    # r0 is [r4,#0x6D] combined with a high byte at #0xFF00 (A) or <<8 (B/C).
    ok = True
    for va in (0x4004EFB8, 0x4004F944, 0x4004FE50):
        fd = sdr_fields(word_at(va))
        # dp_imm: cond AL, opcode MOV(0xD), Rd=2, rotated imm == 0x10
        word = word_at(va)
        imm8 = word & 0xFF
        rot = ((word >> 8) & 0xF) * 2
        imm = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8
        if not (((word >> 21) & 0xF) == 0xD and ((word >> 12) & 0xF) == 2
                and imm == 0x10):
            ok = False
        _ = fd
    check("T217-V2g-args", ok, "r2=0x10 (E3A02010) at all three calls")

    # Object layout spots: flag +0x10, second pointer +0x18, SD string +0x8.
    _p1, pv1 = pool_at(0x4004B8BC)
    words_eq(0x4004B8BC, [0xE59F3018, 0xE3520001, 0xE5930010],
             "T217-V2h-flag")
    _p2, pv2 = pool_at(0x4004B8F0)
    check("T217-V2h-layout",
          pv1 == 0x40E4E3E0 and word_at(0x4004B8F4) == 0xE5830018
          and pv2 == 0x40E4E3E0,
          "flag pools 0x%X/0x%X; +0x18 store word 0x%08X"
          % (pv1, pv2, word_at(0x4004B8F4)))
    _p3, pv3 = pool_at(0x4004EA20)
    _p4, pv4 = pool_at(0x4004EBD4)
    sd = BLOB[0x40D6546F - VA_BASE: 0x40D6546F - VA_BASE + 3]
    check("T217-V2h-sd",
          pv3 == 0x40E4E3E0 and pv4 == 0x40D6546F
          and word_at(0x4004EBD8) == 0xE5843008 and sd == b"SD\x00",
          "r4 base 0x%X, str 0x%X, bytes=%r" % (pv3, pv4, sd))

    # Enclosing functions via the index (evidence, not the dataflow).
    idx = xhalf.FunctionIndex()
    ra = idx.by_addr(0x4004EFC0)
    rb = idx.by_addr(0x4004F948)
    rc = idx.by_addr(0x4004FE54)
    callers = set()
    if ra is not None:
        callers = set(ra["callers"])
    check("T217-V2i-funcs",
          ra is not None and rb is not None
          and ra["va"] == rb["va"] == 0x4004E9DC
          and callers == {0x40022184, 0x400BC48C} and rc is None,
          "A/B in 0x4004E9DC (callers 0x40022184/0x400BC48C); "
          "C unindexed=%s" % (rc is None))


# ---------------------------------------------------------------------------
# V3 — 0x40E4F12C + 0x20k VFS family
# ---------------------------------------------------------------------------
def v3():
    print("\n== V3 0x40E4F12C+0x20k VFS family ==")
    words_eq(0x4005BE34, [0xE59F3080, 0xE584587C, 0xE584388C],
             "T217-V3a-install")
    pva, pv = pool_at(0x4005BE34)
    mn = [cap_at(v) for v in (0x4005BE34, 0x4005BE3C)]
    check("T217-V3a-pool-cap",
          pva == 0x4005BEBC and pv == 0x4005B8E4
          and mn == [("ldr", "r3, [pc, #0x80]"), ("str", "r3, [r4, #0x88c]")],
          "pool 0x%X=0x%X cap=%s" % (pva, pv, mn))

    # r4 provenance: loaded once @0x4005BE04; exact word sequence to the store.
    words_eq(0x4005BE04, [0xE59F4090, 0xE3A01003, 0xE3A02000, 0xE5840010,
                          0xEBFF3A5D, 0xE59F3098, 0xE3A05000, 0xE5843878,
                          0xE3A03E2A, 0xE5843884, 0xE3A03078, 0xE5843888,
                          0xE59F3080],
             "T217-V3b-r4chain")
    pva, pv = pool_at(0x4005BE04)
    check("T217-V3b-r4pool",
          pva == 0x4005BE9C and pv == 0x40E4E8A0
          and 0x40E4E8A0 + 0x88C == 0x40E4F12C
          and 0x40E4F12C - REC == 0x122A,
          "pool 0x%X=0x%X -> slot 0x40E4F12C off 0x122A; note intervening "
          "bl @0x4005BE14 relies on AAPCS callee-saved r4" % (pva, pv))

    # Neighbours: +0x890 <- 0x4005B90C, +0x894 <- 0x4005B72C.
    _pa, va_val = pool_at(0x4005BE40)
    _pb, vb_val = pool_at(0x4005BE4C)
    check("T217-V3c-neighbours",
          va_val == 0x4005B90C and vb_val == 0x4005B72C
          and word_at(0x4005BE48) == 0xE5843890
          and word_at(0x4005BE54) == 0xE5843894,
          "+0x890<=0x%X +0x894<=0x%X" % (va_val, vb_val))

    # Consumer.
    words_eq(0x4005C6A8, [0xE59F20DC, 0xE0822286, 0xE2823E87, 0xE2833008,
                          0xE5934004, 0xE3540000],
             "T217-V3d-cons-head")
    pva, pv = pool_at(0x4005C6A8)
    # add r2,r2,r6,lsl#5 field check: dp_reg, opcode ADD(0x4), Rn=2, Rm=6,
    # shift amount 5, shift type LSL.
    w = word_at(0x4005C6AC)
    dp_ok = (((w >> 21) & 0xF) == 0x4 and ((w >> 16) & 0xF) == 2
             and ((w >> 12) & 0xF) == 2 and ((w >> 7) & 0x1F) == 5
             and ((w >> 5) & 0x3) == 0 and (w & 0xF) == 6)
    check("T217-V3d-cons-index",
          pva == 0x4005C78C and pv == 0x40E4E8A0 and dp_ok,
          "base 0x%X+(r6<<5); add fields ok=%s" % (pv, dp_ok))
    words_eq(0x4005C6D8, [0xE592388C, 0xE3530000, 0x0A00000A, 0xE1A00005,
                          0xE1A01004, 0xE12FFF33],
             "T217-V3d-cons-call")
    check("T217-V3d-cons-beq",
          branch_target(word_at(0x4005C6E0), 0x4005C6E0) == 0x4005C710,
          "beq target 0x%X (past blx)" % branch_target(word_at(0x4005C6E0),
                                                       0x4005C6E0))
    mn, op = cap_at(0x4005C6EC)
    check("T217-V3d-cons-cap", mn == "blx" and op == "r3",
          "cap %s %s" % (mn, op))
    # Slot family arithmetic.
    kmax = (WIN_HI - 4 - 0x40E4F12C) // 0x20
    check("T217-V3d-family",
          0x40E4E8A0 + (0 << 5) + 0x88C == 0x40E4F12C
          and 0x40E4E8A0 + (1 << 5) + 0x88C == 0x40E4F14C
          and kmax == 1903,
          "k=0 -> 0x40E4F12C, k=1 -> 0x40E4F14C, max k fully in window=%d "
          "(report: k <~ 1900)" % kmax)

    # N5 control: the sibling dyn-blx @0x4005BDB0 is a DIFFERENT field outside
    # F79 reach (r3=0x14988 -> 0x40E63228).
    _pc, vc_val = pool_at(0x4005BD94)
    _pd, vd_val = pool_at(0x4005BD98)
    check("T217-V3e-n5",
          vc_val == 0x14988 and vd_val == 0x40E4E8A0
          and word_at(0x4005BD9C) == 0xE7923003
          and 0x40E4E8A0 + 0x14988 == 0x40E63228
          and 0x40E63228 > WIN_HI,
          "0x40E4E8A0+0x14988=0x40E63228 > window hi 0x%X -> unreachable" % WIN_HI)


# ---------------------------------------------------------------------------
# V4 — F79 reach arithmetic
# ---------------------------------------------------------------------------
def v4():
    print("\n== V4 F79 reach ==")
    check("T217-V4a-offsets",
          0x40E4E3F4 - REC == 0x4F2 and 0x40E4F12C - REC == 0x122A,
          "O(SD)=0x4F2 O(VFS)=0x122A")

    def ranges(off, name):
        any_hit = (off - 15, off)
        full = (off - 12, off)
        ok = (full[0] >= 0 and full[1] <= 0xFFFF
              and REC + full[0] >= WIN_LO
              and REC + full[1] + 16 >= REC + off + 4)
        check("T217-V4b-%s" % name, ok,
              "any-hit off [0x%X,0x%X] full-4B [0x%X,0x%X] (uxth max 0xFFFF)"
              % (any_hit[0], any_hit[1], full[0], full[1]))

    ranges(0x4F2, "sd")
    ranges(0x122A, "vfs")
    # Last reachable byte bound: max write end 0x40E5DF11.
    check("T217-V4c-bound",
          REC + 0xFFFF + 16 == 0x40E5DF11,
          "max 0x1027 write covers [0x40E5DF01,0x40E5DF11)")


# ---------------------------------------------------------------------------
# V5 — empty-tail negative (scoped)
# ---------------------------------------------------------------------------
def v5():
    print("\n== V5 92.9% no-reference negative (scoped) ==")
    anch = anchors()
    tail_values = sorted(v for v in anch if TAIL_LO <= v < WIN_HI)
    tail_sites = {v: sorted(va for va, _ in anch[v]) for v in tail_values}
    want = {0x40E4F158: [0x4005BE18],
            0x40E58880: [0x40856C8C, 0x408591B4, 0x408AB5F4]}
    check("T217-V5a-tailpool",
          tail_values == sorted(want) and tail_sites == want,
          "tail pool values=%s sites=%s (report wording 'no constant "
          "reference' must be read as 'no dereference'; values exist)"
          % ([hex(v) for v in tail_values],
             {hex(k): [hex(s) for s in v] for k, v in tail_sites.items()}))

    # Sampled uses are non-deref: stored value / compared constant.
    _pv, pv = pool_at(0x4005BE18)
    mn, op = cap_at(0x4005BE20)
    check("T217-V5b-storeval",
          pv == 0x40E4F158 and word_at(0x4005BE20) == 0xE5843878
          and 0x40E4E8A0 + 0x878 == 0x40E4F118 and mn == "str",
          "0x40E4F158 stored AS VALUE at [0x40E4E8A0,#0x878]->0x40E4F118; "
          "no access AT 0x40E4F158 (cap %s %s)" % (mn, op))
    _pw, pw = pool_at(0x408AB5F4)
    mn, op = cap_at(0x408AB5F8)
    check("T217-V5b-cmpval",
          pw == 0x40E58880 and mn == "cmp",
          "0x40E58880 loaded then cmp (cap %s %s), not a base" % (mn, op))

    # MOVW/MOVT pair scan: no adjacent pair forms a tail address.
    n = len(BLOB) & ~3
    pairs = 0
    hits = []
    prev = None  # (va, kind, rd, imm16) for the immediately preceding word
    for off in range(0, n, 4):
        word = UNPACK(BLOB, off)[0]
        va = VA_BASE + off
        ent = None
        if ((word >> 24) & 0xF) == 0x3 and ((word >> 28) & 0xF) != 0xF:
            op = (word >> 20) & 0xF
            if op in (0x0, 0x4):
                ent = (va, "movw" if op == 0 else "movt",
                       (word >> 12) & 0xF,
                       (((word >> 16) & 0xF) << 12) | (word & 0xFFF))
        if ent is not None:
            if prev is not None and prev[0] == va - 4:
                _pva2, pkind, prd, pimm = prev
                _va2, ekind, erd, eimm = ent
                if prd == erd and {pkind, ekind} == {"movw", "movt"}:
                    pairs += 1
                    if pkind == "movw":
                        value = pimm | (eimm << 16)
                    else:
                        value = eimm | (pimm << 16)
                    if TAIL_LO <= value < WIN_HI:
                        hits.append(value)
            prev = ent
        else:
            prev = None
    check("T217-V5c-movpair", pairs > 100 and not hits,
          "%d adjacent movw/movt pairs scanned, %d form tail addresses"
          % (pairs, len(hits)))

    # NEAR-band census scope: anchors below the window are followed; anchors
    # farther than one window below are NOT seeded at all.
    below = [v for v in anch if v < WIN_LO]
    far = set()
    for off in range(0, n, 4):
        word = UNPACK(BLOB, off)[0]
        fields = ldr_lit(word, VA_BASE + off)
        if fields is not None:
            _rt, pva2 = fields
            poff = pva2 - VA_BASE
            if 0 <= poff and poff + 4 <= len(BLOB):
                v = UNPACK(BLOB, poff)[0]
                if WIN_LO - 0x20000 <= v < WIN_LO - NEAR:
                    far.add(v)
    check("T217-V5d-near",
          len(below) == 163 and min(below) == 0x40E48AC8 and len(far) == 52,
          "NEAR-band anchors below=%d min=0x%X; excluded far-below=%d "
          "(bases >0x10000 below window are invisible to the census)"
          % (len(below), min(below), len(far)))

    # Concrete blind-spot demonstrations inside analysed code.
    check("T217-V5e-blind1",
          word_at(0x4005C6AC) == 0xE0822286,
          "runtime index add r2,r2,r6,lsl#5 @0x4005C6AC (VFS family)")
    words_eq(0x4004EAE4, [0xE1A01006, 0xE3A02C02, 0xEBFEF8BF],
             "T217-V5e-blind2")  # mov r1,r6 (slot ptr as arg) + bl memset


# ---------------------------------------------------------------------------
# V6 — decoder corrections (Capstone independent decoder)
# ---------------------------------------------------------------------------
def v6():
    print("\n== V6 decoder corrections ==")
    # udiv x3: raw words + Capstone + own div-family test.
    sites = [(0x4004BC50, 0xE731F211), (0x40051CE0, 0xE731F416),
             (0x400567F8, 0xE734F411)]
    ok = True
    for va, want in sites:
        word = word_at(va)
        mn, _ = cap_at(va)
        if not (word == want and mn == "udiv" and is_div_family(word)):
            ok = False
            check("T217-V6a-udiv-%08X" % va, False,
                  "word=0x%08X cap=%s divfamily=%s" % (word, mn, is_div_family(word)))
    if ok:
        check("T217-V6a-udiv", True,
              "3/3 words decode udiv per Capstone 5.0.7 + own family test; "
              "not ldr-pc (div shares the bits 27:24=0111 space; SDR test "
              "must come second)")
    # Negative control: true ldr-pc must fail the div-family test.
    _syn_mnem = next(i.mnemonic for i in
                     _MD.disasm((0xE59FF000).to_bytes(4, "little"), 0x40000000))
    check("T217-V6a-negctl",
          _syn_mnem == "ldr" and not is_div_family(0xE59FF000),
          "synthetic E59FF000 cap=%s, not div-family" % _syn_mnem)
    # Halfword I-bit polarity: E1D337B4 is ldrh r3,[r3,#0x74] (immediate).
    w = word_at(0x4051F770)
    fx = extra_ls_fields(w)
    mn, op = cap_at(0x4051F770)
    imm = (fx["imm4h"] << 4) | fx["imm4l"]
    check("T217-V6b-halfword",
          w == 0xE1D337B4 and fx["i"] == 1 and imm == 0x74
          and mn == "ldrh" and op == "r3, [r3, #0x74]",
          "word=0x%08X I=1 imm=0x74 cap=%s %s" % (w, mn, op))
    # Register-offset control (synthesized): I=0 must not read as immediate.
    reg_word = 0xE19330B4
    fx2 = extra_ls_fields(reg_word)
    mn2, op2 = next((i.mnemonic, i.op_str) for i in
                    _MD.disasm(reg_word.to_bytes(4, "little"), 0x40000000))
    check("T217-V6b-negctl",
          fx2["i"] == 0 and mn2 == "ldrh" and op2 == "r3, [r3, r4]",
          "synthetic reg-form cap=%s %s (I=0)" % (mn2, op2))
    # Read chain: REC base + 0x74 -> 0x40E4DF76.
    _pr, pv = pool_at(0x4051F76C)
    check("T217-V6b-chain",
          pv == REC and REC + 0x74 == 0x40E4DF76
          and word_at(0x4051F76C) == 0xE59F300C,
          "pool=0x%X +0x74 -> 0x40E4DF76" % pv)
    # BLX/BX condition encodings + branch classes.
    blx_words = [0xE12FFF33, 0x012FFF33, 0x112FFF33, 0xE12FFF3C]
    ok = all(is_blx_reg(w) for w in blx_words)
    for w in blx_words:
        mn_w, _ = next((i.mnemonic, i.op_str) for i in
                       _MD.disasm(w.to_bytes(4, "little"), 0x40000000))
        if not mn_w.startswith("blx"):
            ok = False
    check("T217-V6c-blxcond", ok,
          "AL+conditional BLX encodings recognised (mask 0x0FFFFFF0)")
    ok = is_bx_reg(0xE12FFF1E) and is_bx_reg(0x012FFF1E)
    check("T217-V6c-bxcond", ok, "BX AL + bxeq encodings recognised")
    blx_imm = 0xFA000000
    check("T217-V6c-blximm",
          branch_target(blx_imm, 0x40000000) == 0x40000008
          and next(i.mnemonic for i in
                   _MD.disasm(blx_imm.to_bytes(4, "little"), 0x40000000)) == "blx",
          "FA000000 -> 0x40000008 (H<<1 form) per both decoders")
    check("T217-V6c-bl-neq",
          branch_target(0xEB000000, 0x40000000) == 0x40000008
          and not is_blx_reg(0xEB000000)
          and not is_blx_reg(0xE0000193),
          "BL distinguished from BLX; mul never classified as branch")


# ---------------------------------------------------------------------------
# V7 — further pointer slots (sampled)
# ---------------------------------------------------------------------------
def v7():
    print("\n== V7 sampled dereference slots ==")
    anch = anchors()
    check("T217-V7d-baseanchors",
          0x40E4E3E0 in anch and 0x40E4E570 in anch,
          "object bases 0x40E4E3E0 + 0x184, 0x40E4E570 (+0/+4/+8) are anchors")

    # Slot 0x40E4E564: installer + first load + callee-arg use of the content.
    _pv, pv = pool_at(0x4004EAAC)
    check("T217-V7a-564",
          pv == 0x40E4E3E0 and word_at(0x4004EAB0) == 0xE5976184
          and word_at(0x4004EACC) == 0xE5870184
          and 0x40E4E3E0 + 0x184 == 0x40E4E564,
          "pool=0x%X; ldr r6,[r7,#0x184] / str r0,[r7,#0x184]" % pv)
    words_eq(0x4004EAE4, [0xE1A01006, 0xE3A02C02],
             "T217-V7a-564use")  # mov r1,r6 (content as memset ptr arg)
    check("T217-V7a-564bl",
          branch_target(word_at(0x4004EAEC), 0x4004EAEC) == 0x4000CDF0,
          "bl @0x4004EAEC -> 0x4000CDF0 (content passed as pointer arg)")

    # Slot 0x40E4E570: store [r4] then load-then-deref.
    _pv, pv = pool_at(0x40051EB0)
    check("T217-V7b-570",
          pv == 0x40E4E570 and word_at(0x40051EBC) == 0xE5840000
          and word_at(0x40051EDC) == 0xE5943000
          and word_at(0x40051EE4) == 0xE5930000,
          "pool=0x%X; str r0,[r4]; ldr r3,[r4]; ldr r0,[r3] (2-step chase)"
          % pv)
    mn = [cap_at(v)[0] for v in (0x40051EBC, 0x40051EDC, 0x40051EE4)]
    check("T217-V7b-570cap", mn == ["str", "ldr", "ldr"], "cap %s" % mn)

    # Slot 0x40E4E574: base+4 store, then write-through dereference.
    _pv, pv = pool_at(0x40052040)
    check("T217-V7c-574",
          pv == 0x40E4E570 and word_at(0x4005204C) == 0xE5850004
          and word_at(0x40052120) == 0xE5975004
          and word_at(0x4005212C) == 0xE585000C
          and 0x40E4E570 + 4 == 0x40E4E574,
          "base=0x%X; str r0,[r5,#4]; ldr r5,[r7,#4]; str r0,[r5,#0xC]" % pv)
    _pq, pq = pool_at(0x40052114)
    check("T217-V7c-574base",
          pq == 0x40E4E570,
          "pool @0x40052114=0x%X" % pq)


def main() -> int:
    print("T-217 window-map audit — %s" % SLICE.path)
    print("slice SHA-256 %s, size %d" % (SLICE.sha256, SLICE.size))
    v1()
    v2()
    v3()
    v4()
    v5()
    v6()
    v7()
    fails = [c for c in RESULTS if not c[1]]
    print("\n%d PASS, %d FAIL" % (len(RESULTS) - len(fails), len(fails)))
    for cid, _ok, detail in fails:
        print("  FAIL %s %s" % (cid, detail))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
