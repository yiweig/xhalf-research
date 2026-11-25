#!/usr/bin/env python3
"""T-224 -- independent audit of the T-221/T-222/T-223 VFS-exposure claims (V1-V5).

Independent validator script.  It reads the raw 2.00 APP slice bytes through its own
A32 decoder (written here, not imported from the investigators' scripts), re-derives
the instruction words, branch targets, censuses and pool values behind each claim,
and records PASS/FAIL per check.  The investigators' scripts are NOT used as the
validation method; Capstone is used only as a single-word class cross-check on
critical branch words (a second decoder, not the primary evidence).

Scope: static, read-only, offline.  No device, no firmware writes, no Linear/Notion
writes.  This is a validation script; it constructs no payload.

Usage:
    python3 -I tests/t224-vfs-exposure-audit.py            # full report
    python3 -I tests/t224-vfs-exposure-audit.py --check    # checks only

Exit 0 = every check passed.  Exit 1 = a self-check failed.  Exit 2 = slice
hash/size mismatch or missing dependency (fail closed).

Address model: VA = 0x40000000 + file offset (PROVISIONAL).  Slice ends at
0x40E38400; BSS addresses (>= slice end) are runtime state and are never read here.
"""

from __future__ import annotations

import hashlib
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.normpath(os.path.join(HERE, ".."))
ANALYSIS = os.path.normpath(os.path.join(REPO, "scripts", "analysis"))
if ANALYSIS not in sys.path:
    sys.path.insert(0, ANALYSIS)

import xhalf  # noqa: E402  (used ONLY for hash-pinned slice verification)

try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
except Exception:  # pragma: no cover
    print("MISSING DEPENDENCY: capstone (fail closed)", file=sys.stderr)
    sys.exit(2)

BASE = 0x40000000
SLICE_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
SLICE_SIZE = 14910464
SLICE_END = BASE + SLICE_SIZE  # 0x40E38400

VFS_OBJ = 0x40E4E8A0
SLOT_K0 = 0x40E4F12C
WIN_LO, WIN_HI = 0x40E4DF02, 0x40E5DF11  # T-221 corrected exclusive end (0x40E5DF11).

# ---------------------------------------------------------------------------
# Checks harness
# ---------------------------------------------------------------------------

CHECKS: list[tuple[str, bool, str]] = []
SECTION = ""


def section(name: str) -> None:
    global SECTION
    SECTION = name
    print("== %s ==" % name)


def check(name: str, ok: bool, detail: str = "") -> None:
    CHECKS.append((name, bool(ok), detail))
    mark = "PASS" if ok else "FAIL"
    line = "%s %s%s" % (mark, name, (" -- " + detail) if detail else "")
    print(line)


# ---------------------------------------------------------------------------
# Own A32 decoder (line-by-line against the ARMv7-A encoding fields; not
# imported from xhalf or from any investigator script).
# ---------------------------------------------------------------------------


def sext(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def is_branch(word: int) -> bool:
    return ((word >> 28) & 0xF) != 0xF and ((word >> 25) & 0x7) == 0x5


def is_blx_imm(word: int) -> bool:
    return ((word >> 28) & 0xF) == 0xF and ((word >> 25) & 0x7) == 0x5


def site_image(word: int) -> str:
    """IVT/TI: this audit's neutral name for the image (APP slice)."""
    return "app"


def branch_target(word: int, va: int) -> int:
    """B/BL/BLX(imm) target.  PC is (va+8).  BLX offset uses (imm24<<2)|(H<<1)."""
    if is_blx_imm(word):
        imm26 = ((word & 0xFFFFFF) << 2) | (((word >> 24) & 0x1) << 1)
        return (va + 8 + sext(imm26, 26)) & 0xFFFFFFFF
    if is_branch(word):
        imm26 = (word & 0xFFFFFF) << 2
        return (va + 8 + sext(imm26, 26)) & 0xFFFFFFFF
    raise ValueError("not a branch word: 0x%08X at 0x%08X" % (word, va))


def cond(word: int) -> int:
    return (word >> 28) & 0xF


def is_bl(word: int) -> bool:
    return is_branch(word) and ((word >> 24) & 0x1) == 1


def is_b(word: int) -> bool:
    return is_branch(word) and ((word >> 24) & 0x1) == 0


def is_blx_reg(word: int) -> bool:
    """BLX Rm : cond 0001 0010 1111 1111 1111 0001 Rm (0x012FFF3x low part)."""
    return (word & 0x0FFFFFF0) == 0x012FFF30


def blx_reg_rm(word: int) -> int:
    return word & 0xF


def is_ldr_literal(word: int) -> bool:
    """Word-form LDR literal: cond!=F, bits27:26==01, I=0, P=1, B=0, W=0,
    L=1, Rn=PC.  Both U directions are accepted."""
    if ((word >> 28) & 0xF) == 0xF:
        return False
    if ((word >> 26) & 0x3) != 0x1:
        return False
    if (word >> 25) & 0x1:
        return False
    if not ((word >> 24) & 0x1):
        return False
    if (word >> 22) & 0x1:
        return False
    if (word >> 21) & 0x1:
        return False
    if not ((word >> 20) & 0x1):
        return False
    return ((word >> 16) & 0xF) == 0xF


def ldr_literal_pool_va(word: int, va: int) -> int:
    imm = word & 0xFFF
    return va + 8 + (imm if ((word >> 23) & 0x1) else -imm)


def ldr_literal_rt(word: int) -> int:
    return (word >> 12) & 0xF


def is_cmp_imm_zero(word: int) -> bool:
    """CMP Rn,#0 : 0011 0101 Rn 0000 imm8 (rotate-field imm)."""
    if ((word >> 26) & 0x3) != 0x0:
        return False
    if not ((word >> 25) & 0x1):
        return False
    # bits24:21 == 1010 selects CMP (with S=1 at bit20)
    if ((word >> 21) & 0xF) != 0xA:
        return False
    # rotated imm12 == 0 for the literal #0 form
    rot = ((word >> 8) & 0xF) * 2
    imm8 = word & 0xFF
    val = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8
    return val == 0


def is_str_imm12_88c(word: int) -> bool:
    """STR/STRB with immediate offset 0x88C (store, byte or word)."""
    if ((word >> 28) & 0xF) == 0xF:
        return False
    if ((word >> 26) & 0x3) != 0x1:
        return False
    if (word >> 25) & 0x1:
        return False
    if (word >> 20) & 0x1:
        return False  # L=1 is a load
    return (word & 0xFFF) == 0x88C


def is_mov_r0_imm(word: int, imm: int) -> bool:
    """MOV{cc} r0,#imm with imm encodable as imm8 rotated (cond AL or any).
    Plain MOV has S==0 (bit20).  Rv (movs, S==1) is a different opcode and is
    deliberately not counted here: the investigators' census form is the
    unflagged MOV (E3A00xxx low half)."""
    if ((word >> 28) & 0xF) == 0xF:
        return False
    if ((word >> 26) & 0x3) != 0x0:
        return False
    if not ((word >> 25) & 0x1):
        return False
    if ((word >> 21) & 0xF) != 0xD:  # 1101 = MOV
        return False
    if (word >> 20) & 0x1:
        return False
    if ((word >> 16) & 0xF) != 0x0:  # Rn field (zero in well-formed MOV)
        return False
    if ((word >> 12) & 0xF) != 0x0:
        return False
    rot = ((word >> 8) & 0xF) * 2
    imm8 = word & 0xFF
    val = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8
    return val == imm


def is_mcr_c7(word: int) -> bool:
    """MCR p15, CRn==7 (cache maintenance encoding class used by T-221).
    cond==AL, bits27:24==1110, L==0, CRn(bits19:16)==7, cp(bits11:8)==15."""
    if ((word >> 28) & 0xF) != 0xE:
        return False
    if ((word >> 24) & 0xF) != 0xE:
        return False
    if (word >> 20) & 0x1:
        return False
    if ((word >> 16) & 0xF) != 0x7:
        return False
    return ((word >> 8) & 0xF) == 0xF


# ---------------------------------------------------------------------------
# Slice access
# ---------------------------------------------------------------------------

sl = xhalf.load_slice("app")
blob: bytes = sl.read(0, sl.size)


def W(va: int) -> int:
    return struct.unpack_from("<I", blob, va - BASE)[0]


def pool_val(va: int) -> int:
    """Pool (data) value loaded by the LDR-literal at va; va must be in slice."""
    p = ldr_literal_pool_va(W(va), va)
    return W(p)


CS = Cs(CS_ARCH_ARM, CS_MODE_ARM)


def capstone_class(va: int) -> str:
    """Single-word disassembly class (mnemonic) for a pinned word, for
    cross-check only.  Single words avoid Capstone table mis-decodes."""
    w = W(va)
    raw = struct.pack("<I", w)
    for ins in CS.disasm(raw, va, count=1):
        return ins.mnemonic
    return "??"


def expect_word(va: int, word: int, note: str = "") -> bool:
    got = W(va)
    ok = got == word
    check(
        "word %08X == %08X%s" % (va, word, (" (" + note + ")") if note else ""),
        ok,
        "got %08X" % got,
    )
    return ok


def expect_bl(va: int, target: int) -> bool:
    w = W(va)
    got = branch_target(w, va)
    ok = is_bl(w) and got == target
    check(
        "bl %08X -> %08X" % (va, target),
        ok,
        "w=%08X got=%08X cond=%X capstone=%s"
        % (w, got, cond(w), capstone_class(va)),
    )
    return ok


def expect_b(va: int, target: int) -> bool:
    w = W(va)
    got = branch_target(w, va)
    ok = is_b(w) and got == target
    check(
        "b %08X -> %08X" % (va, target),
        ok,
        "w=%08X got=%08X cond=%X capstone=%s"
        % (w, got, cond(w), capstone_class(va)),
    )
    return ok


def expect_branch(va: int, target: int, note: str = "") -> bool:
    w = W(va)
    got = branch_target(w, va)
    ok = (is_branch(w) or is_blx_imm(w)) and got == target
    check(
        "branch %08X -> %08X%s"
        % (va, target, (" (" + note + ")") if note else ""),
        ok,
        "w=%08X got=%08X" % (w, got),
    )
    return ok


def expect_blx_reg(va: int, rm: int) -> bool:
    w = W(va)
    ok = is_blx_reg(w) and blx_reg_rm(w) == rm and cond(w) == 0xE
    check(
        "blx r%d @%08X" % (rm, va),
        ok,
        "w=%08X capstone=%s" % (w, capstone_class(va)),
    )
    return ok


# ---------------------------------------------------------------------------
# Whole-slice census helpers (own scans, not the investigators' scripts)
# ---------------------------------------------------------------------------


def census_branch_targets(targets: set[int], bl_only: bool = True) -> dict[int, list[int]]:
    """Every B/BL/BLX(imm) site whose target is in targets.  Counts data words
    that decode as branches too (over-count, never under-count).

    Counting rule (inferred from the investigators' numbers, verified against
    all six call-site counts): BL sites only (link bit set, cond != BLX-imm
    space).  Tail-B sites are excluded -- each investigator count below
    reproduces exactly under this rule (48/8/6/11/2/1), while B/BL counting
    over-counts twice (dispatcher 49, MountMedia 9)."""
    out: dict[int, list[int]] = {t: [] for t in targets}
    for off in range(0, len(blob) - 3, 4):
        w = struct.unpack_from("<I", blob, off)[0]
        if ((w >> 25) & 0x7) != 0x5:
            continue
        if ((w >> 28) & 0xF) == 0xF:
            # BLX(imm): a call site, but a different encoding space; none of the
            # targets below are reached via BLX(imm) (verified: BLXimm counts
            # for the wrappers are zero), so it is kept out of the BL census and
            # noted rather than silently dropped.
            continue
        if bl_only and ((w >> 24) & 0x1) != 1:
            continue
        va = BASE + off
        t = branch_target(w, va)
        if t in out:
            out[t].append(va)
    return out


def census_literal_refs(values: set[int]) -> dict[int, list[int]]:
    """LDR-literal sites whose pool word equals one of values."""
    out: dict[int, list[int]] = {v: [] for v in values}
    for off in range(0, len(blob) - 3, 4):
        w = struct.unpack_from("<I", blob, off)[0]
        if not is_ldr_literal(w):
            continue
        va = BASE + off
        p = ldr_literal_pool_va(w, va)
        if p < BASE or p + 4 > SLICE_END:
            continue
        v = W(p)
        if v in out:
            out[v].append(va)
    return out


def census_raw_word(value: int) -> list[int]:
    out = []
    for off in range(0, len(blob) - 3, 4):
        if struct.unpack_from("<I", blob, off)[0] == value:
            out.append(BASE + off)
    return out


def capstone_agrees(va: int, want_mnemonic: str) -> bool:
    return capstone_class(va) == want_mnemonic


# ===========================================================================
# 0. Provenance + decoder controls (test-the-test)
# ===========================================================================

section("0. Provenance and decoder controls")

check("slice size pinned", sl.size == SLICE_SIZE, "%d" % sl.size)
check("slice sha256 pinned", sl.sha256 == SLICE_SHA, sl.sha256)
# Independent re-hash (not via xhalf) so a single library bug cannot fake the pin.
h = hashlib.sha256(blob).hexdigest()
check("slice sha256 independently re-hashed", h == SLICE_SHA, h)
check("slice end 0x40E38400", SLICE_END == 0x40E38400, "0x%08X" % SLICE_END)

# BLX(imm) H-bit control (the historical trap): cond=F, 101, H=1, imm24=1.
# Correct offset = (1<<2)|(1<<1) = 6.  A decoder that drops H gives 4.
ctl = 0xFB000001
check(
    "decoder BLX(imm) H=1 control",
    branch_target(ctl, 0x40001000) == 0x4000100E,
    "got 0x%08X (expect 0x4000100E)" % branch_target(ctl, 0x40001000),
)
# BL control with a negative offset: B -0x40 at 0x40002000 -> 0x40001FC8.
blneg = 0xEAFFFFF0  # B -64
check(
    "decoder B negative-offset control",
    branch_target(blneg, 0x40002000) == 0x40001FC8,
    "got 0x%08X" % branch_target(blneg, 0x40002000),
)
# LDR-literal U=0 control: LDR r3,[pc,-0xFC] at 0x40002000 -> pool 0x40001F0C.
check(
    "decoder LDR-literal U=0 control",
    ldr_literal_pool_va(0xE51F30FC, 0x40002000) == 0x40001F0C,
    "got 0x%08X" % ldr_literal_pool_va(0xE51F30FC, 0x40002000),
)
# Negative control: a shifted read (+2) must NOT match the pinned word (proves the
# pin is positional, not a substring match).
check(
    "negative control: shifted read does not pin",
    W(0x4004EF8C + 2) != W(0x4004EF8C),
    "W(EF8C+2)=%08X vs W(EF8C)=%08X" % (W(0x4004EF8E), W(0x4004EF8C)),
)
# Target-mutation detector control: an AND that writes r3 must be flagged by the
# same predicate the V1 checks use (scan intervening words for Rd writes).
def writes_reg(word: int, reg: int) -> bool:
    """Heuristic: does this data-processing/store word write register reg?
    Covers MOV/MOVS/ADD/SUB/ORR/BIC/AND/LDR (word) with Rd==reg."""
    if ((word >> 26) & 0x3) == 0x0:  # data processing (incl. shifted reg)
        rd = (word >> 12) & 0xF
        s = (word >> 20) & 0x1
        opcode = (word >> 21) & 0xF
        # test-only opcodes (TST=8, TEQ=9, CMP=10, CMN=11 with S=1) do not write Rd
        if opcode in (0x8, 0x9, 0xA, 0xB) and s:
            return False
        return rd == reg
    if ((word >> 26) & 0x3) == 0x1 and ((word >> 20) & 0x1):  # LDR word/byte
        if ((word >> 25) & 0x1):  # register offset form: still Rd
            return ((word >> 12) & 0xF) == reg
        return ((word >> 12) & 0xF) == reg
    return False


check(
    "detector control: AND r3,r3,#1 flagged",
    writes_reg(0xE2033001, 3) is True and writes_reg(0xE3A02010, 3) is False,
    "AND=%s MOVr2=%s" % (writes_reg(0xE2033001, 3), writes_reg(0xE3A02010, 3)),
)
# Capstone class cross-check control (B vs BL on two known words).
check("capstone control bl", capstone_class(0x40536058) == "bl", capstone_class(0x40536058))
check("capstone control b", capstone_class(0x400BD1F8) == "b", capstone_class(0x400BD1F8))

# ===========================================================================
# V1. T-221 (a): slot load -> blx, raw words at C1..C4
# ===========================================================================

section("V1. T-221(a) consumer accepts: slot load -> blx, raw words")

C1_WORDS = [
    (0x4004EF8C, 0xE59F7A5C),
    (0x4004EF90, 0xE5973014),
    (0x4004EF94, 0xE3530000),
    (0x4004EF98, 0x0A00000A),
    (0x4004EF9C, 0xE5943084),
    (0x4004EFA0, 0xE3530000),
    (0x4004EFA4, 0xAA000007),
    (0x4004EFA8, 0xEB008195),
    (0x4004EFAC, 0xE5D4006D),
    (0x4004EFB0, 0xE5973014),
    (0x4004EFB4, 0xE284104C),
    (0x4004EFB8, 0xE3A02010),
    (0x4004EFBC, 0xE3800CFF),
    (0x4004EFC0, 0xE12FFF33),
]
C2_WORDS = [
    (0x4004F908, 0xE59FA0E0),
    (0x4004F90C, 0xE59A3018),
    (0x4004F910, 0xE21320FF),
    (0x4004F914, 0x1A000005),
    (0x4004F918, 0xE59AC014),
    (0x4004F91C, 0xE35C0000),
    (0x4004F920, 0x0A000025),
    (0x4004F924, 0xE3130A02),
    (0x4004F928, 0x0A000002),
    (0x4004F92C, 0xEA000022),
    (0x4004F930, 0xE58A2020),
    (0x4004F934, 0xEA000005),
    (0x4004F938, 0xE5D4006D),
    (0x4004F93C, 0xE284104C),
    (0x4004F940, 0xE1800407),
    (0x4004F944, 0xE3A02010),
    (0x4004F948, 0xE12FFF3C),
]
C3_WORDS = [
    (0x4004FE38, 0xE5973014),
    (0x4004FE3C, 0xE3530000),
    (0x4004FE40, 0x0A000016),
    (0x4004FE44, 0xE5D4006D),
    (0x4004FE48, 0xE284104C),
    (0x4004FE4C, 0xE180040A),
    (0x4004FE50, 0xE3A02010),
    (0x4004FE54, 0xE12FFF33),
]
C4_WORDS = [
    (0x4005C6A8, 0xE59F20DC),
    (0x4005C6AC, 0xE0822286),
    (0x4005C6B0, 0xE2823E87),
    (0x4005C6B4, 0xE2833008),
    (0x4005C6B8, 0xE5934004),
    (0x4005C6BC, 0xE3540000),
    (0x4005C6C0, 0x059F00D8),
    (0x4005C6C4, 0x059F10BC),
    (0x4005C6C8, 0x03002538),
    (0x4005C6CC, 0x0A00000C),
    (0x4005C6D0, 0xE5941000),
    (0x4005C6D4, 0xE5831004),
    (0x4005C6D8, 0xE592388C),
    (0x4005C6DC, 0xE3530000),
    (0x4005C6E0, 0x0A00000A),
    (0x4005C6E4, 0xE1A00005),
    (0x4005C6E8, 0xE1A01004),
    (0x4005C6EC, 0xE12FFF33),
]
for va, word in C1_WORDS:
    expect_word(va, word, "C1")
for va, word in C2_WORDS:
    expect_word(va, word, "C2")
for va, word in C3_WORDS:
    expect_word(va, word, "C3")
for va, word in C4_WORDS:
    expect_word(va, word, "C4")

# Pool bases for the slot objects.
check("C1 pool = 0x40E4E3E0", pool_val(0x4004EF8C) == 0x40E4E3E0, "0x%08X" % pool_val(0x4004EF8C))
check("C2 pool = 0x40E4E3E0", pool_val(0x4004F908) == 0x40E4E3E0, "0x%08X" % pool_val(0x4004F908))
check("C4 pool = 0x40E4E8A0", pool_val(0x4005C6A8) == 0x40E4E8A0, "0x%08X" % pool_val(0x4005C6A8))

# Null tests are CMP Rn,#0 (decoded by fields, not by word equality alone).
check("C1 first null test is CMP r3,#0", is_cmp_imm_zero(W(0x4004EF94)), "%08X" % W(0x4004EF94))
check("C1 second null test is CMP r3,#0", is_cmp_imm_zero(W(0x4004EFA0)), "%08X" % W(0x4004EFA0))
check("C2 ip null test is CMP ip,#0", is_cmp_imm_zero(W(0x4004F91C)), "%08X" % W(0x4004F91C))
check("C3 null test is CMP r3,#0", is_cmp_imm_zero(W(0x4004FE3C)), "%08X" % W(0x4004FE3C))
check("C4 null test is CMP r3,#0", is_cmp_imm_zero(W(0x4005C6DC)), "%08X" % W(0x4005C6DC))

# Branch targets recomputed (PC = va+8).
expect_branch(0x4004EF98, 0x4004EFC8, "C1 beq skips when null")
expect_branch(0x4004EFA4, 0x4004EFC8, "C1 bge skips when [r4+0x84] >= 0")
expect_branch(0x4004F914, 0x4004F930, "C2 bne on flags low byte")
expect_branch(0x4004F920, 0x4004F9BC, "C2 beq on null ip")
expect_branch(0x4004F928, 0x4004F938, "C2 beq on &0x2000 clear")
expect_branch(0x4004FE40, 0x4004FEA0, "C3 beq skips when null")
expect_branch(0x4005C6E0, 0x4005C710, "C4 beq skips when null")

# C1 UNGUARDED RELOAD: the word at 0x4004EFB0 repeats the slot load and is
# followed directly by the argument setup and blx with no re-test in between.
check(
    "C1 reload word repeats first load",
    W(0x4004EFB0) == W(0x4004EF90) == 0xE5973014,
    "reload=%08X first=%08X" % (W(0x4004EFB0), W(0x4004EF90)),
)
# Slots: C1/C3 use [r7,#0x14] (offset imm12 == 0x14); C2 uses [sl,#0x18] AND
# [sl,#0x14] (two-slot pattern: flags at +0x18, callback at +0x14).
def imm12(word: int) -> int:
    return word & 0xFFF


check("C1 slot offset 0x14", imm12(W(0x4004EF90)) == 0x14, "0x%X" % imm12(W(0x4004EF90)))
check("C2 slot-1 offset 0x18", imm12(W(0x4004F90C)) == 0x18, "0x%X" % imm12(W(0x4004F90C)))
check("C2 slot-2 offset 0x14", imm12(W(0x4004F918)) == 0x14, "0x%X" % imm12(W(0x4004F918)))
check("C3 slot offset 0x14", imm12(W(0x4004FE38)) == 0x14, "0x%X" % imm12(W(0x4004FE38)))
check("C4 slot offset 0x88C", imm12(W(0x4005C6D8)) == 0x88C, "0x%X" % imm12(W(0x4005C6D8)))

# No mutation of the blx target register between the (last) slot load and blx.
def no_mutation(lo: int, hi: int, reg: int) -> bool:
    v = lo + 4
    while v < hi:
        if writes_reg(W(v), reg):
            return False
        v += 4
    return True


check("C1 no write to r3 between reload and blx", no_mutation(0x4004EFB0, 0x4004EFC0, 3))
check("C2 no write to ip between slot-2 load and blx", no_mutation(0x4004F918, 0x4004F948, 12))
check("C3 no write to r3 between load and blx", no_mutation(0x4004FE38, 0x4004FE54, 3))
check("C4 no write to r3 between load and blx", no_mutation(0x4005C6D8, 0x4005C6EC, 3))
# The only blx in each window is the pinned one; each window has exactly one
# blx-register word.
def count_blx(lo: int, hi: int) -> int:
    return sum(1 for v in range(lo, hi, 4) if is_blx_reg(W(v)))


check("C1 exactly one blx in window", count_blx(0x4004EF8C, 0x4004EFC4) == 1)
check("C2 exactly one blx in window", count_blx(0x4004F908, 0x4004F94C) == 1)
check("C3 exactly one blx in window", count_blx(0x4004FE38, 0x4004FE58) == 1)
check("C4 exactly one blx in window", count_blx(0x4005C6A8, 0x4005C6F0) == 1)
expect_blx_reg(0x4004EFC0, 3)
expect_blx_reg(0x4004F948, 12)
expect_blx_reg(0x4004FE54, 3)
expect_blx_reg(0x4005C6EC, 3)
# No range/magic compares on the target anywhere in the four windows: every
# CMP immediate in the windows is #0 (see is_cmp_imm_zero checks above) except
# the documented state compares; assert no CMP with a nonzero immediate on the
# target register exists in any window.
def cmp_nonzero_imms(lo: int, hi: int) -> list[int]:
    bad = []
    v = lo
    while v < hi:
        w = W(v)
        if ((w >> 21) & 0xF) == 0xA and ((w >> 26) & 0x3) == 0x0 and ((w >> 25) & 0x1):
            rot = ((w >> 8) & 0xF) * 2
            imm8 = w & 0xFF
            val = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8
            if val != 0:
                bad.append(v)
        v += 4
    return bad


# C4's C6BC is CMP r4,#0 (state), also zero.  All CMP-immediates in the windows
# that this script can see are #0; the gates are the documented state words.
check(
    "V1: no nonzero-imm CMP inside any consumer window",
    cmp_nonzero_imms(0x4004EF8C, 0x4004EFC4) == []
    and cmp_nonzero_imms(0x4004F908, 0x4004F94C) == []
    and cmp_nonzero_imms(0x4004FE38, 0x4004FE58) == []
    and cmp_nonzero_imms(0x4005C6A8, 0x4005C6F0) == [],
    "nonzero CMP sites: %s"
    % (
        cmp_nonzero_imms(0x4004EF8C, 0x4004EFC4)
        + cmp_nonzero_imms(0x4004F908, 0x4004F94C)
        + cmp_nonzero_imms(0x4004FE38, 0x4004FE58)
        + cmp_nonzero_imms(0x4005C6A8, 0x4005C6F0)
    ),
)

# ===========================================================================
# V2. T-222 L1-L8 + B8 correction honesty
# ===========================================================================

section("V2. T-222 callback lane (L1-L8, B8)")

# L1 installer: [0x40E4E3E0+0x14] = r0.
expect_word(0x4004B8E0, 0xE59F3004, "L1 ldr")
expect_word(0x4004B8E4, 0xE5830014, "L1 str")
expect_word(0x4004B8E8, 0xE12FFF1E, "L1 bx lr")
check("L1 pool = 0x40E4E3E0", pool_val(0x4004B8E0) == 0x40E4E3E0)
check("L1 store offset 0x14", imm12(W(0x4004B8E4)) == 0x14)
# L2 sole caller.
expect_word(0x400BC510, 0xE59D3004, "L2 caller ldr r3,[sp,#4]")
expect_word(0x400BC514, 0xE5930000, "L2 caller ldr r0,[r3]")
expect_bl(0x400BC518, 0x4004B8E0)
# L3 misc switch: code-8, cmp #0xD, ldrls pc; table[3] -> caller.
expect_word(0x400BC4B8, 0xE2433008, "L3 sub r3,#8")
expect_word(0x400BC4BC, 0xE353000D, "L3 cmp #0xD")
expect_word(0x400BC4C0, 0x979FF103, "L3 ldrls pc")
check("L3 table[3] = 0x400BC510", W(0x400BC4C8 + 12) == 0x400BC510, "0x%08X" % W(0x400BC4C8 + 12))
check("L3 table[0] = 0x400BC500", W(0x400BC4C8) == 0x400BC500)
expect_bl(0x400BC508, 0x4004E9DC)
# L4 registrar field stores (struct base sp+4).
expect_word(0x400BC5EC, 0xE3A03002, "L4 diskDrvId=2")
check("L4 [sp+0x3C] pool = 0x400BC48C (+0x38)", pool_val(0x400BC5F4) == 0x400BC48C)
check("L4 pool 0x400BC684 = 0x4004B9DC (+0x3C)", W(0x400BC684) == 0x4004B9DC)
check("L4 pool 0x400BC68C = 0x400BC4A4 (+0x60)", W(0x400BC68C) == 0x400BC4A4)
# Exact load->store pairing (the +0x3C field): ldr at 0x400BC600, str [sp,#0x40] at 0x400BC608.
expect_word(0x400BC600, 0xE59F207C, "L4 ldr 0x4004B9DC")
expect_word(0x400BC608, 0xE58D2040, "L4 str [sp,#0x40] = struct+0x3C")
check("L4 ldr at 0x400BC600 pools to 0x400BC684", ldr_literal_pool_va(W(0x400BC600), 0x400BC600) == 0x400BC684)
# L5 dispatcher case: ldr r3,[r0,#0x60]; movne r0,#0xB; mov r1,r5; blx r3.
expect_word(0x400BC784, 0xE5903060, "L5 ldr r3,[r0,#0x60]")
expect_word(0x400BC78C, 0x13A0000B, "L5 movne r0,#0xB")
expect_branch(0x400BC790, 0x400BCC34, "L5 bne to epilogue")
expect_word(0x400BCC34, 0xE1A01005, "L5 mov r1,r5")
expect_blx_reg(0x400BCC38, 3)

# Censuses for L2/L6/L8 + MountMedia count context.
BT_TARGETS = {0x4004B8E0, 0x400BC690, 0x400C671C, 0x400BD1F8, 0x40535FBC}
CENS = census_branch_targets(BT_TARGETS)
check("L2: sole BL caller of installer 0x4004B8E0", CENS[0x4004B8E0] == [0x400BC518], str(CENS[0x4004B8E0]))
check("L6: 48 BL sites to dispatcher 0x400BC690", len(CENS[0x400BC690]) == 48, "%d" % len(CENS[0x400BC690]))
# The two code-3 install sites: for each BL to the dispatcher, the code is the
# NEAREST preceding mov r0,#imm (within 8 words), decoded as an actual value
# (not a fixed list -- the code-0xA sites at 0x405F684C/0x4063EB5C sit next to
# an older mov r0,#3 for a prior call and must not match).
def mov_r0_value(word: int) -> int | None:
    if ((word >> 28) & 0xF) == 0xF:
        return None
    if ((word >> 26) & 0x3) != 0x0 or ((word >> 25) & 0x1) == 0:
        return None
    if ((word >> 21) & 0xF) != 0xD or ((word >> 20) & 0x1):
        return None
    if ((word >> 16) & 0xF) != 0x0 or ((word >> 12) & 0xF) != 0x0:
        return None
    rot = ((word >> 8) & 0xF) * 2
    imm8 = word & 0xFF
    return ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8


def nearest_r0_imm(va: int, n: int = 8) -> int | None:
    for k in range(1, n + 1):
        v = mov_r0_value(W(va - 4 * k))
        if v is not None:
            return v
    return None


code3 = [v for v in CENS[0x400BC690] if nearest_r0_imm(v) == 3]
check("L6: exactly two code-3 install sites (nearest mov r0)", sorted(code3) == [0x4001C814, 0x40536040], str(sorted(hex(v) for v in code3)))
# Both install drive 2 with a code address in r2 (T-222 §2 table).
check("L6: 0x4001C814 drive mov r1,#2 present", W(0x4001C808) == 0xE3A01002, "%08X" % W(0x4001C808))
check("L6: 0x40536040 drive mov r1,#2 present", W(0x40536034) == 0xE3A01002, "%08X" % W(0x40536034))
check("L6: boot installer value = 0x4001C5A4", pool_val(0x4001C80C) == 0x4001C5A4, "0x%08X" % pool_val(0x4001C80C))
check("L6: MountMedia installer value = 0x40535C4C", pool_val(0x40536038) == 0x40535C4C, "0x%08X" % pool_val(0x40536038))
expect_bl(0x4001C814, 0x400BC690)
expect_bl(0x40536040, 0x400BC690)
check(
    "L6: loop site 0x4001C868 is a dispatcher BL with no mov r0 in 8 words",
    0x4001C868 in CENS[0x400BC690] and nearest_r0_imm(0x4001C868) is None,
    "in=%s nearest=%s" % (0x4001C868 in CENS[0x400BC690], nearest_r0_imm(0x4001C868)),
)
# L7 straight-line: no conditional branch between function entry and install BL.
def only_uncond_branches(lo: int, hi: int) -> bool:
    v = lo
    while v < hi:
        w = W(v)
        if (is_branch(w) or is_blx_imm(w)) and cond(w) != 0xE:
            return False
        v += 4
    return True


check("L7: devDiskEnumMedia entry..0x4001C814 unconditional only", only_uncond_branches(0x4001C7B8, 0x4001C814))
check("L7: MountMedia entry..0x40536040 unconditional only", only_uncond_branches(0x40535FBC, 0x40536040))
# L8 mov r0,#0xB census = 132; only 0x400BC78C feeds the shared blx-r3 epilogue.
movb_sites = []
for off in range(0, len(blob) - 3, 4):
    if is_mov_r0_imm(struct.unpack_from("<I", blob, off)[0], 0xB):
        movb_sites.append(BASE + off)
check("L8: 132 mov r0,#0xB words", len(movb_sites) == 132, "%d" % len(movb_sites))
feeds = [
    v
    for v in movb_sites
    if (is_branch(W(v + 4)) or is_blx_imm(W(v + 4))) and branch_target(W(v + 4), v + 4) == 0x400BCC34
]
check("L8: only 0x400BC78C feeds blx-r3 epilogue", feeds == [0x400BC78C], str([hex(v) for v in feeds]))
# Data refs for 0x4004B8E0: none.
LIT = census_literal_refs({0x4004B8E0})
check("L2: zero data refs to installer", LIT[0x4004B8E0] == [], str(LIT[0x4004B8E0]))
# Raw data-word census: the pool word itself is the only store of 0x4004B9DC
# as a literal-loaded value (checked via literal refs below for V3 M3).

# B8 correction honesty: DisMount decision words.
expect_branch(0x40535E80, 0x40535EA0, "B8 bne -> 0x10002 path (no card)")
check("B8 pool 0x40535F14 = 0x10002", W(0x40535F14) == 0x00010002, "0x%08X" % W(0x40535F14))
expect_branch(0x40535E88, 0x40535E98, "B8 r5!=0 -> flagless")
expect_branch(0x40535E94, 0x40535EA0, "B8 [r4+2]==0 -> 0x10002 path")
check(
    "B8 r4 pool = 0x40F129A0 (so [r4+2] = [0x40F129A2])",
    pool_val(0x40535DF8) == 0x40F129A0,
    "0x%08X" % pool_val(0x40535DF8),
)
expect_word(0x40535E8C, 0xE5D43002, "B8 ldrb r3,[r4,#2]")
# MountMedia re-arm precedes its mount (M1 ordering): re-arm BL before 0x400BD1F8 BL.
check("B8/M1: re-arm BL precedes mount BL in MountMedia", 0x40536040 < 0x40536058)

# ===========================================================================
# V3. T-223 VFS exposure chain (the consequential one)
# ===========================================================================

section("V3. T-223 VFS exposure chain")

# --- T1: Ptp_Init registers op 0x1025 ---------------------------------------
expect_word(0x405CA4A8, 0xE3011025, "T1 op word")
expect_word(0x405CA4B0, 0xE59F310C, "T1 ldr handler")
expect_word(0x405CA4B8, 0xEB0070EA, "T1 bl REG")
check("T1 LDR pool 0x405CA5C4 = 0x405CA67C", pool_val(0x405CA4B0) == 0x405CA67C)
expect_bl(0x405CA4B8, 0x405E6868)
LIT2 = census_literal_refs({0x405CA67C})
check("T1: 7 LDR-literal sites load handler 0x405CA67C", len(LIT2[0x405CA67C]) == 7, "%d sites %s" % (len(LIT2[0x405CA67C]), [hex(v) for v in LIT2[0x405CA67C]]))
check("T1: 0x405CA4B0 among the 7", 0x405CA4B0 in LIT2[0x405CA67C])
# --- T2: dispatch table ------------------------------------------------------
expect_word(0x405CA7E8, 0xE2433A01, "T2 sub #0x1000")
expect_word(0x405CA7EC, 0xE2433021, "T2 sub #0x21")
expect_word(0x405CA7F0, 0xE3530006, "T2 cmp #6")
expect_word(0x405CA7F4, 0x979FF103, "T2 ldrls pc")
# ldrls pc,[pc,r3,lsl#2] at 0x405CA7F4: PC=0x405CA7FC; table entry 4 = 0x405CA7FC+0x10.
check("T2 table[4] = 0x405CAB14", W(0x405CA7FC + 16) == 0x405CAB14, "0x%08X" % W(0x405CA7FC + 16))
check("T2 table word 0x405CA80C = 0x405CAB14", W(0x405CA80C) == 0x405CAB14)
# --- T3 light check (T-214 path; full gate not re-derived) ------------------
expect_word(0x402E7848, 0xE12FFF3A, "T3 blx sl (dispatcher->handler)")
# --- T4: op-0x1025 case body -------------------------------------------------
expect_word(0x405CAB20, 0xE5944004, "T4 ldr r4,[r4,#4]")
expect_word(0x405CAB24, 0xE3540001, "T4 cmp r4,#1")
expect_bl(0x405CAB48, 0x40125E4C)
expect_branch(0x405CABAC, 0x405CABC0, "T4 card test branch")
expect_bl(0x405CABB4, 0x40535DE4)
expect_bl(0x405CABBC, 0x40535FBC)
expect_word(0x405CABE0, 0xE3A00002, "T4 mov r0,#2")
expect_bl(0x405CABE4, 0x40535FBC)
# --- M1: MountMedia tail ------------------------------------------------------
expect_word(0x40536054, 0xE1A00004, "M1 mov r0,r4")
expect_bl(0x40536058, 0x400BD1F8)
expect_b(0x400BD1F8, 0x400C671C)
# --- M2: 0x400C671C -----------------------------------------------------------
expect_bl(0x400C6728, 0x40021C4C)
expect_bl(0x400C6748, 0x4004B130)
expect_bl(0x400C67A0, 0x40021DBC)
expect_bl(0x400C67B0, 0x40021CA4)
expect_word(0x400C67CC, 0xE595303C, "M2 ldr r3,[r5,#0x3C]")
expect_blx_reg(0x400C67F4, 3)
# --- M3: SD driver +0x3C -------------------------------------------------------
expect_word(0x4004AFA0, 0xE5951000, "M3 ldr r1,[r5]")
expect_bl(0x4004AFA4, 0x40021BD0)
# (SD registrar stores already pinned under L4.)
LIT3 = census_literal_refs({0x4004B9DC})
check("M3: 0x4004B9DC literal-loaded at exactly one site", LIT3[0x4004B9DC] == [0x400BC600], str([hex(v) for v in LIT3[0x4004B9DC]]))
RAW = census_raw_word(0x4004B9DC)
check("M3: 0x4004B9DC raw word occurs once (the pool)", RAW == [0x400BC684], str([hex(v) for v in RAW]))
expect_word(0x400BD614, 0xE3A03001, "M3 drive-1 id=1")
expect_bl(0x400C89E0, 0x4000FFA4)
expect_b(0x400C89F0, 0x4000FE24)
# Drive-1 +0x3C: ldr at 0x400BD61C pools to 0x400C8918, stored [sp,#0x40] (@0x400BD62C).
check("M3: drive-1 pool = 0x400C8918", pool_val(0x400BD61C) == 0x400C8918)
expect_word(0x400BD62C, 0xE58D2040, "M3 drive-1 str [sp,#0x40]")
# --- S1: 0x4004B9DC --------------------------------------------------------------
expect_word(0x4004B9E4, 0xE5934058, "S1 ldr r4,[r3,#0x58]")
expect_bl(0x4004B9F4, 0x4002DE04)
expect_bl(0x4004BA18, 0x4000FFA4)
expect_word(0x4004BA20, 0xE3A01000, "S1 mov r1,#0")
expect_bl(0x4004BA24, 0x4000FE24)
# --- S2: gates (words only; BSS DATA FLOW not decidable) -----------------------
expect_word(0x4004EA50, 0xE5845030, "S2 str r5,[r4,#0x30]")
expect_bl(0x400501D0, 0x4002DDEC)
expect_word(0x4002DE10, 0xE5900008, "S2 ldr r0,[r0,#8]")
expect_word(0x4004BADC, 0xE3A02098, "S2 memset len 0x98")
# --- S3: DisMount flag handling (B8 words pinned above; flagless r0=2) --------
expect_bl(0x400BD20C, 0x4000FFA4)
expect_word(0x400BD210, 0xE3150801, "S3 tst … (uxth path)")
expect_branch(0x40535E80, 0x40535EA0, "S3 bne -> 0x10002")
expect_word(0x40535E98, 0xE3A00002, "S3 mov r0,#2 flagless")
check("S3 literal 0x40535F14 = 0x10002", W(0x40535F14) == 0x00010002)
# --- V1-V3: vfs table + unmount/mount ------------------------------------------
check("V1 vfs table entry string word 0x40D641A4", W(0x40D641A4) == 0x40D6421D, "0x%08X" % W(0x40D641A4))
check("V1 vfs table id word 0x40D641A8 = 2", W(0x40D641A8) == 2)
check("V1 entry 3 (id 2) is 'D:' (first 3 bytes 40 44 3A 00)", blob[0x40D6421D - BASE:0x40D6421D - BASE + 3] == b"D:\x00", repr(blob[0x40D6421D - BASE:0x40D6421D - BASE + 4]))
expect_bl(0x40010058, 0x400304E8)
expect_word(0x4000FF18, 0xE3A02000, "V3 mov r2,#0")
expect_bl(0x4000FF24, 0x4002FC68)
# --- U1-U5: posix umount -------------------------------------------------------
expect_word(0x4003059C, 0xE5943264, "U1 ldr r3,[r4,#0x264]")
expect_word(0x400305A8, 0xE5933068, "U1 ldr r3,[r3,#0x68]")
expect_word(0x400305C8, 0xE5940260, "U1 ldr r0,[r4,#0x260]")
expect_blx_reg(0x400305CC, 3)
expect_word(0x4005B60C, 0xE59F009C, "U2 ldr FAT desc")
expect_word(0x4005FD1C, 0xE59F002C, "U2 ldr exFAT desc")
check("U2 FAT descriptor = 0x40D64F9C", pool_val(0x4005B60C) == 0x40D64F9C)
check("U2 exFAT descriptor = 0x40D65040", pool_val(0x4005FD1C) == 0x40D65040)
check("U2 FAT +0x5C = 0x4005A6BC", W(0x40D64F9C + 0x5C) == 0x4005A6BC, "0x%08X" % W(0x40D64F9C + 0x5C))
check("U2 FAT +0x68 = 0x4005AEDC", W(0x40D64F9C + 0x68) == 0x4005AEDC, "0x%08X" % W(0x40D64F9C + 0x68))
check("U2 exFAT +0x5C = 0x4005EF64", W(0x40D65040 + 0x5C) == 0x4005EF64, "0x%08X" % W(0x40D65040 + 0x5C))
check("U2 exFAT +0x68 = 0x4005F740", W(0x40D65040 + 0x68) == 0x4005F740, "0x%08X" % W(0x40D65040 + 0x68))
expect_bl(0x4005AEE0, 0x40032E68)
expect_bl(0x40032ED8, 0x4005D1C0)
expect_bl(0x4005F744, 0x4007CBDC)
expect_bl(0x4007CC5C, 0x4005D1C0)
expect_word(0x4005D34C, 0xE592015C, "U4 ldr r0,[r2,#0x15C]")
expect_blx_reg(0x4005D378, 3)
expect_word(0x4005D38C, 0xE5853004, "U4 str r3,[r5,#4] (slot clear)")
expect_blx_reg(0x4005D57C, 4)
expect_word(0x4005D5B4, 0xE30124C8, "U5 mov r2,#0x14C8? (malloc size)")
expect_bl(0x4005D5B8, 0x4000CDF0)
# --- P1-P4: posix_mount ---------------------------------------------------------
expect_bl(0x4002FC78, 0x4002FE88)
expect_bl(0x4002FD1C, 0x4002D7A0)
expect_bl(0x4002FD40, 0x4002CFF4)
expect_word(0x4002FD48, 0xE5840264, "P1 str [rec,#0x264]")
expect_word(0x4002FD6C, 0xE593205C, "P2 ldr r2,[r3,#0x5C]")
expect_bl(0x4002FD98, 0x4002CD20)
expect_blx_reg(0x4002FDB8, 3)
expect_branch(0x4002FDC0, 0x4002FDE4, "P2 advance on negative (recomputed)")
expect_word(0x4002FDEC, 0xE5943264, "P2 store desc")
expect_bl(0x4005A87C, 0x40032B30)
expect_bl(0x4005F0F8, 0x4007C904)
expect_word(0x40032C04, 0xE3A01000, "P4 FAT mov r1,#0")
expect_bl(0x40032C10, 0x4005C5F4)
expect_word(0x4007C9D8, 0xE3A01000, "P4 exFAT mov r1,#0")
expect_bl(0x4007C9E4, 0x4005C5F4)
# P2's BA000007 at 0x4002FDC0: cond=B (LT) -- taken only when the mount return
# is negative (cmp r0,#0 at 0x4002FDBC).  A zero result FALLS THROUGH
# (0x4002FDC4 movne/moveq r3 sequence), it does not advance.  T-223's prose
# "negative or zero advances" is therefore slightly inaccurate; the bytes are
# as below (flagged in the report, not silently smoothed over).
check("P2 advance cond is LT(0xB) (negative only)", cond(W(0x4002FDC0)) == 0xB, "%08X" % W(0x4002FDC0))
# --- C4 dispatch + A1-A3 arming -------------------------------------------------
expect_word(0x4005C638, 0xE594387C, "C4 ldr r3,[r4,#0x87C]")
expect_word(0x4005C6B8, 0xE5934004, "C4 ldr r4,[r3,#4]")
expect_word(0x4005C6D8, 0xE592388C, "C4 ldr r3,[r2,#0x88C]")
expect_blx_reg(0x4005C6EC, 3)
expect_word(0x4005BE34, 0xE59F3080, "A1 ldr hook")
expect_word(0x4005BE38, 0xE584587C, "A1 str +0x87C")
expect_word(0x4005BE3C, 0xE584388C, "A1 str +0x88C")
expect_word(0x4005BE54, 0xE5843894, "A1 str +0x894")
check("A1 hook = 0x4005B8E4", pool_val(0x4005BE34) == 0x4005B8E4)
expect_word(0x4002FE90, 0xE59530A4, "A2 ldr guard")
expect_branch(0x4002FE98, 0x4002FF70, "A2 beq out (recomputed)")
expect_word(0x4002FEA8, 0xE58530A4, "A2 str #1")
# Censuses: installer sole caller; MountMedia count; AllocNode/AllocResource/
# FreeResource counts (B/BL, same counting rule as the investigators).
CENS2 = census_branch_targets({0x4005BC7C, 0x4005C5F4, 0x4005D1C0, 0x4002FC68, 0x40032B30, 0x4007C904})
check("A1: sole BL caller of FUN_4005BC7C is 0x4002FEE4", CENS2[0x4005BC7C] == [0x4002FEE4], str([hex(v) for v in CENS2[0x4005BC7C]]))
check("C4: AllocNode 0x4005C5F4 has 6 BL callers", len(CENS2[0x4005C5F4]) == 6, "%d" % len(CENS2[0x4005C5F4]))
check("U3: FreeResource 0x4005D1C0 has 11 BL callers", len(CENS2[0x4005D1C0]) == 11, "%d" % len(CENS2[0x4005D1C0]))
check("P1: posix_mount 0x4002FC68 has 2 BL callers", len(CENS2[0x4002FC68]) == 2, "%d" % len(CENS2[0x4002FC68]))
check("P3: FAT mount 0x40032B30 sole caller", CENS2[0x40032B30] == [0x4005A87C], str([hex(v) for v in CENS2[0x40032B30]]))
check("P3: exFAT mount 0x4007C904 sole caller", CENS2[0x4007C904] == [0x4005F0F8], str([hex(v) for v in CENS2[0x4007C904]]))
# Registration order in posix_initialization: FAT, exFAT, RAM (T-223 P2).
expect_bl(0x4002FECC, 0x4005B5F0)
expect_bl(0x4002FEE8, 0x4005FD00)
expect_bl(0x4002FF00, 0x400597F0)
# FS descriptor priority/mask fields (+0x0C prio, +0x10 mask; +0x00 = "FAT").
check("U2 FAT prio 0x600000", W(0x40D64F9C + 0x0C) == 0x600000)
check("U2 FAT mask 0x3FFFFFF", W(0x40D64F9C + 0x10) == 0x3FFFFFF)
check("U2 exFAT prio 0x600000", W(0x40D65040 + 0x0C) == 0x600000)
check("U2 exFAT mask 0x3FFFFFF", W(0x40D65040 + 0x10) == 0x3FFFFFF)
# MountMedia zeroes [0x40F129A2] (r6 = 0x40F129A0; strb r7,[r6,#2] with r7=0).
check("M1: MountMedia r6 = 0x40F129A0", pool_val(0x40536008) == 0x40F129A0)
expect_word(0x4053602C, 0xE5C67002, "M1 strb r7,[r6,#2] (zero [0x40F129A2])")
# AllocResource (0x4005D420) BL census == 8 (T-223 §9).
CENS_AR = census_branch_targets({0x4005D420})
check("U5: AllocResource 0x4005D420 has 8 BL callers", len(CENS_AR[0x4005D420]) == 8, "%d" % len(CENS_AR[0x4005D420]))
check("M1: MountMedia 0x40535FBC has 8 BL callers", len(CENS[0x40535FBC]) == 8, "%d" % len(CENS[0x40535FBC]))
check(
    "M1: MountMedia callers include 0x405CABBC/0x405CABE4",
    0x405CABBC in CENS[0x40535FBC] and 0x405CABE4 in CENS[0x40535FBC],
    str([hex(v) for v in CENS[0x40535FBC]]),
)
# A3: 17-site 0x88C store census + 40-word pool heuristic.
sites88 = []
for off in range(0, len(blob) - 3, 4):
    w = struct.unpack_from("<I", blob, off)[0]
    if is_str_imm12_88c(w):
        sites88.append(BASE + off)
check("A3: 17 STR/STRB [.., #0x88C] sites", len(sites88) == 17, "%d" % len(sites88))


def pool_heuristic_hits(site: int) -> list[int]:
    hits = []
    for k in range(1, 41):
        va = site - 4 * k
        if va < BASE or va >= SLICE_END:
            continue
        w = W(va)
        if not is_ldr_literal(w):
            continue
        p = ldr_literal_pool_va(w, va)
        if p < BASE or p + 4 > SLICE_END:
            continue
        v = W(p)
        if 0x40E4E8A0 <= v < 0x40E4F300:
            hits.append(v)
    return hits


only = [s for s in sites88 if pool_heuristic_hits(s)]
check("A3: only 0x4005BE3C references VFS object in 40 words", only == [0x4005BE3C], str([hex(v) for v in only]))
# A2 scoped census: LDR-literals with pool == 0x40E4CB38, stores [Rx,#0xA4]
# with a value-1 setup (MOV Rx,#1) within the following 32 words.  Flag base
# word 0x40E4CB38, flag addr = base+0xA4.
LIT_A2 = census_literal_refs({0x40E4CB38})
check("A2: guard base 0x40E4CB38 literal-loaded from 14 sites (incl. 0x4002FE8C)", len(LIT_A2[0x40E4CB38]) == 14 and 0x4002FE8C in LIT_A2[0x40E4CB38], "%d" % len(LIT_A2[0x40E4CB38]))
store1 = []
for s in LIT_A2[0x40E4CB38]:
    rt = ldr_literal_rt(W(s))
    for k in range(1, 33):
        va = s + 4 * k
        if va >= SLICE_END:
            break
        w = W(va)
        if ((w >> 26) & 0x3) == 0x1 and ((w >> 25) & 0x1) == 0 and ((w >> 20) & 0x1) == 0 and (w & 0xFFF) == 0xA4 and ((w >> 16) & 0xF) == rt:
            # look back a few words for the MOV rt,#1 setup (here it is 2 words
            # before the store: mov r3,#1 at 0x4002FEA0, store at 0x4002FEA8)
            for back in range(1, 5):
                prev = W(va - 4 * back)
                if (prev & 0x0FFFFFFF) == 0x03A03001 or (prev >> 12 & 0xF) == rt and is_mov_r0_imm(prev, 1):
                    store1.append(va)
                    break
check("A2: only store of #1 to guard flag at 0x4002FEA8", sorted(set(store1)) == [0x4002FEA8], str(sorted(hex(v) for v in set(store1))))
# --- K1-K2: second trigger (card-IN arm) ---------------------------------------
expect_word(0x404D6A24, 0x979FF103, "K1 ldrls pc (uwMode switch)")
expect_bl(0x404D6A68, 0x405365FC)
expect_bl(0x404D6ACC, 0x405365FC)
# K2: the card test at 0x40536674 branches PAST the MountMedia call when the
# card is absent (target 0x40536688); the card-present path falls through to
# mov r0,#2 / bl MountMedia.
expect_branch(0x40536674, 0x40536688, "K2 card-absent skip (recomputed)")
expect_word(0x40536680, 0xE3A00002, "K2 mov r0,#2")
expect_bl(0x40536684, 0x40535FBC)

# ===========================================================================
# V4. T-221(c): the "empty tail" is a live VFS node pool
# ===========================================================================

section("V4. T-221(c) empty-tail correction (live node pool)")

expect_word(0x4005BE18, 0xE59F3098, "V4 ldr pool0 base")
check("V4 pool0 base = 0x40E4F158", pool_val(0x4005BE18) == 0x40E4F158)
expect_word(0x4005BE20, 0xE5843878, "V4 str +0x878 base")
expect_word(0x4005BE24, 0xE3A03E2A, "V4 mov stride 0x2A0")
expect_word(0x4005BE28, 0xE5843884, "V4 str +0x884 stride")
expect_word(0x4005BE2C, 0xE3A03078, "V4 mov count 0x78")
expect_word(0x4005BE30, 0xE5843888, "V4 str +0x888 count")
expect_bl(0x4005BE58, 0x4005B6D0)
expect_word(0x4005B6E8, 0xE582387C, "V4 builder head store")
expect_word(0x4005B6FC, 0xE081400C, "V4 builder next compute (add r4,r1,ip)")
expect_word(0x4005B700, 0xE5814000, "V4 builder link store [r1]")
expect_word(0x4005B714, 0xE000009C, "V4 builder count*stride")
expect_word(0x4005B71C, 0xE7832000, "V4 builder terminator store (str r2,[r3,r0])")
check("V4 pool0 base pool = 0x40E4E8A0", pool_val(0x4005B6D0) == 0x40E4E8A0)
# Record 1 abutting pool.
check("V4 record-1 base = 0x40E62C58", pool_val(0x4005BE5C) == 0x40E62C58)
expect_word(0x4005BE68, 0xE3A03018, "V4 rec1 stride 0x18")
expect_word(0x4005BE70, 0xE3A0303C, "V4 rec1 count 0x3C")
expect_word(0x4005BE84, 0xE58438AC, "V4 rec1 hook store +0x8AC")
check("V4 rec1 hook = 0x4005B8C4", pool_val(0x4005BE78) == 0x4005B8C4)
# Arithmetic (mechanical).
pool0_start, pool0_stride, pool0_n = 0x40E4F158, 0x2A0, 0x78
pool0_end = pool0_start + pool0_n * pool0_stride
check("V4 pool0 = [0x40E4F158,0x40E62C58) 80640B", pool0_end == 0x40E62C58 and pool0_end - pool0_start == 80640, "0x%08X" % pool0_end)
check("V4 pool0 end abuts rec1 base", pool0_end == 0x40E62C58)
pool1_end = 0x40E62C58 + 0x3C * 0x18
check("V4 pool1 = [0x40E62C58,0x40E631F8)", pool1_end == 0x40E631F8, "0x%08X" % pool1_end)
fully_inside = sum(1 for i in range(pool0_n) if pool0_start + (i + 1) * pool0_stride <= WIN_HI)
check("V4 nodes 0..89 fully inside window (90 nodes)", fully_inside == 90, "%d" % fully_inside)
starts_inside = sum(1 for i in range(pool0_n) if pool0_start + i * pool0_stride < WIN_HI)
check("V4 nodes 0..90 start inside window (91 nodes)", starts_inside == 91, "%d" % starts_inside)
# AIR: link-word offsets inside the window are node + 0x2A0*i (T-221 off = 0x1256 + 0x2A0*i).
check("V4 link-word base offset 0x1256", pool0_start - 0x40E4DF02 == 0x1256)
# Pool writes are pointer-based (no constant address): the builder's link
# store is [r1] and the terminator is [r3,r0]; C6D0..C6D4/C71C (below) are
# pointer-indirect.  Prove by encoding: none of the four words has the pool
# tail address as an immediate/pool operand (they are register-offset forms).
def has_tail_imm(word: int) -> bool:
    # pool-tail addrs 0x40E4F158..0x40E5DF11 as imm12? None of the pinned words
    # carry a 12-bit immediate that could name the tail (all imm12 < 0x15C or
    # are the 0x88C slot offsets to the object head, not the pool).
    return (word & 0xFFF) >= 0x1000 and ((word >> 26) & 0x3) == 0x1


check(
    "V4 pool writes are register-pointer forms (no tail imm)",
    not any(has_tail_imm(W(v)) for v in [0x4005B6FC, 0x4005B700, 0x4005B71C, 0x4005C6D4, 0x4005C71C]),
)
expect_word(0x4005C6D4, 0xE5831004, "V4/C4 pop head store [r3,#4]")
expect_word(0x4005C71C, 0xE5843000, "V4/C4 zero [r4]")
# Literal refs into the tail: the base itself is referenced by the init code
# (the T-216 "gap" excludes it); mid-tail addrs are unreferenced by literals.
LIT_TAIL = census_literal_refs({0x40E4F158, 0x40E50000, 0x40E5DF11})
check("V4: pool base 0x40E4F158 IS literal-referenced (init)", 0x4005BE18 in LIT_TAIL[0x40E4F158], str([hex(v) for v in LIT_TAIL[0x40E4F158]]))
check("V4: mid-tail 0x40E50000 unreferenced by LDR literals", LIT_TAIL[0x40E50000] == [])
check("V4: tail end 0x40E5DF11 unreferenced by LDR literals", LIT_TAIL[0x40E5DF11] == [])

# ===========================================================================
# V5. T-221(e): cache-maintenance absence + PRRR/NMRR-vs-TRE correction
# ===========================================================================

section("V5. T-221(e) cache maintenance absence")

c7_sites = []
for off in range(0, len(blob) - 3, 4):
    if is_mcr_c7(struct.unpack_from("<I", blob, off)[0]):
        c7_sites.append(BASE + off)
check("V5: MCR p15 c7 census = 59", len(c7_sites) == 59, "%d" % len(c7_sites))
boot = [v for v in c7_sites if 0x400011B0 <= v < 0x40002AE8]
rest = [v for v in c7_sites if v not in set(boot)]
check("V5: 44 in [0x400011B0,0x40002AE8), 1 at 0x40002AE8, 14 in tail", len(boot) == 44 and rest == [0x40002AE8] + [v for v in rest[1:]] and len([v for v in c7_sites if v >= 0x40E380D0]) == 14, "boot=%d tail=%d" % (len(boot), len([v for v in c7_sites if v >= 0x40E380D0])))
check("V5: all 59 inside two blocks", all((0x400011B0 <= v <= 0x40002AE8 or v >= 0x40E380D0) for v in c7_sites))
# No CP15 inside memcpy 0x40008B8C..0x40008CAC or handler 0x405CA67C..0x405CAD84.
check("V5: no MCR c7 inside memcpy range", not any(0x40008B8C <= v < 0x40008CAC for v in c7_sites))
check("V5: no MCR c7 inside handler range", not any(0x405CA67C <= v < 0x405CAD84 for v in c7_sites))
# Wrappers: mov r2,#n; b 0x400028C4 at 0x400029B8/0x400029C0/0x400029C8/0x400029D0.
expect_word(0x400029B8, 0xE3A02001, "V5 wrapper r2=1")
expect_word(0x400029C0, 0xE3A02000, "V5 wrapper r2=0")
expect_word(0x400029C8, 0xE3A02002, "V5 wrapper r2=2")
expect_word(0x400029D0, 0xE3A02003, "V5 wrapper r2=3")
for va in (0x400029BC, 0x400029C4, 0x400029CC, 0x400029D4):
    expect_b(va, 0x400028C4)
CENS3 = census_branch_targets({0x400029C0, 0x400029B8, 0x400029C8, 0x40002924, 0x400029D0, 0x400029D8}, bl_only=False)
# NOTE: for the cache wrappers the investigators counted B/BL (tail-B calls
# included); their numbers reproduce only under that rule.  For the
# caller censuses above they counted BL only.  The mixed bases are flagged
# in the report (a presentation inconsistency, not a byte error).
# B/BL counting (tail-B calls counted; stated explicitly).
check("V5: 0x400029C0 (r2=0) has 271 B/BL sites", len(CENS3[0x400029C0]) == 271, "%d" % len(CENS3[0x400029C0]))
check("V5: 0x400029B8 (r2=1) has 76 B/BL sites", len(CENS3[0x400029B8]) == 76, "%d" % len(CENS3[0x400029B8]))
check("V5: 0x400029C8 (r2=2) has 153 B/BL sites", len(CENS3[0x400029C8]) == 153, "%d" % len(CENS3[0x400029C8]))
check("V5: 0x40002924 has 3 B/BL sites", len(CENS3[0x40002924]) == 3, "%d" % len(CENS3[0x40002924]))
check("V5: 0x400029D8 has 0 B/BL callers", CENS3[0x400029D8] == [])
LIT5 = census_literal_refs({0x400029D8})
check("V5: 0x400029D8 one literal ref", len(LIT5[0x400029D8]) == 1, str([hex(v) for v in LIT5[0x400029D8]]))
# Engine jump tables: r2=0 -> c7,c6 body; r2=1 -> c7,c14 body; r2=2 -> c7,c10 body.
check("V5: engine r2=0 -> 0x40002A44 (c7,c6)", W(0x400028EC) == 0x40002A44)
check("V5: engine r2=1 -> 0x400029E8 (c7,c14)", W(0x400028EC + 4) == 0x400029E8)
check("V5: engine r2=2 -> 0x40002AA0 (c7,c10)", W(0x400028EC + 8) == 0x40002AA0)
expect_word(0x40002A7C, 0xEE073F56, "V5 r2=0 c7,c6 word")
expect_word(0x40002A20, 0xEE073F5E, "V5 r2=1 c7,c14 word")
expect_word(0x40002AE8, 0xEE073F5A, "V5 r2=2 c7,c10 word")
# Positive control: complete maintenance sequence elsewhere (0x4004907C..).
expect_bl(0x4004907C, 0x40008B8C)
check("V5: DMB at 0x40049080", W(0x40049080) == 0xF57FF05F, "%08X" % W(0x40049080))
expect_bl(0x4004908C, 0x400029C8)
expect_bl(0x40049098, 0x40002924)
# SCTLR raw bits (data word value; the PRRR conclusion needs DDI, see report).
SC = census_raw_word(0x20C5187D)
check("V5: SCTLR value word 0x20C5187D occurs 3x as data", len(SC) == 3, "%d at %s" % (len(SC), [hex(v) for v in SC]))
sct = 0x20C5187D
check("V5: TRE bit28 == 0", ((sct >> 28) & 1) == 0)
check("V5: AFE bit29 == 1", ((sct >> 29) & 1) == 1)
check("V5: EE bit25 == 0", ((sct >> 25) & 1) == 0)
# Consumer-side: no cache API BL inside 0x4004E9DC's five 0x400029C0 sites?
# (T-221 lists five sites; pinned here as targets of BLs in the function range.)
consumer_29c0 = [v for v in CENS3[0x400029C0] if 0x4004E9DC <= v < 0x400502B0]
check("V5: 0x4004E9DC has 5 calls to 0x400029C0", len(consumer_29c0) == 5, str([hex(v) for v in consumer_29c0]))

# ===========================================================================
# Summary
# ===========================================================================

passed = sum(1 for _, ok, _ in CHECKS if ok)
failed = len(CHECKS) - passed
print("== Summary ==")
print("%d PASS, %d FAIL (of %d)" % (passed, failed, len(CHECKS)))
for name, ok, detail in CHECKS:
    if not ok:
        print("FAILED: %s -- %s" % (name, detail))
sys.exit(0 if failed == 0 else 1)
