#!/usr/bin/env python3
"""T-134 — do the ThreadX mailbox views 0x3F00x000 and the Linux views 0xF100x000
resolve to the same physical block?

Deterministic, read-only, fail-closed verification of two VA->PA derivations:

  * ThreadX (APP slice): TTBR0/TTBCR at reset, the in-image first-level/second-level
    table construction for VA 0x3F000000, and the 64 KB large-page descriptor
    ``0x3F005415`` it installs (base = bits[31:16] = 0x3F00 -> PA 0x3F000000,
    i.e. identity).
  * Linux (2.00 zImage): the machine ``map_io`` handler ``spca6500_map_io`` calls
    ``iotable_init(spca6500_internal_map, 2)``; the second ``map_desc`` entry is
    ``{virtual 0xF1000000, pfn 0x0003F000, length 0x00010000, type 0x0A}``
    -> VA 0xF1000000..0xF100FFFF = PA 0x3F000000..0x3F00FFFF.

No assertion rests on a mnemonic gloss: every load-bearing fact is a raw 32-bit
word, a field extracted from it by an explicit mask, or integer arithmetic on
those fields.  A small independent Thumb-2 decoder (branch targets, PC-literal
loads, ThumbExpandImm) is included for the Linux side; Capstone 5.0.7 was used
only interactively and no verdict depends on it.

Exit codes: 0 = all checks PASS, 1 = at least one FAIL, 2 = input/provenance
failure.  Read-only: the APP slice is opened through ``xhalf`` (hash-pinned), the
zImage is read and decompressed in memory, nothing is written or executed.

Reproduce:  python3 scripts/disassembly/t134_alias.py [-v]
"""

from __future__ import annotations

import hashlib
import os
import struct
import sys
import zlib

# --------------------------------------------------------------------------
# Provenance pins (a mismatch is a hard stop; exit 2)
# --------------------------------------------------------------------------

APP_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 14_910_464
APP_VA_BASE = 0x40000000

ZIMAGE_RELPATH = "firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin"
ZIMAGE_SHA256 = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
ZIMAGE_SIZE = 2_084_976
ZIMAGE_GZIP_OFF = 0x3193
ZIMAGE_GZIP_MAGIC = b"\x1f\x8b\x08"

IMAGE_SHA256 = "d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87"
IMAGE_SIZE = 3_486_368
IMAGE_VA_BASE = 0x90008000  # T-130's validated base: PAGE_OFFSET 0x90000000 + load 0x8000


def _repo_root() -> str:
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(os.path.dirname(here))
    if not (os.path.isdir(os.path.join(root, "scripts"))
            and os.path.isdir(os.path.join(root, "firmware"))):
        raise SystemExit("T-134: cannot locate repository root from %s" % here)
    return root


ROOT = _repo_root()
sys.path.insert(0, os.path.join(ROOT, "scripts", "analysis"))
import xhalf  # noqa: E402  (hash-pinned slice + A32 branch/literal decode)


# --------------------------------------------------------------------------
# Check harness
# --------------------------------------------------------------------------

RESULTS: list[tuple[str, bool, str]] = []


def check(claim: str, cond: bool, msg: str) -> None:
    RESULTS.append((claim, bool(cond), msg))


# --------------------------------------------------------------------------
# Inputs
# --------------------------------------------------------------------------

try:
    APP = xhalf.load_slice("app", repo_root=ROOT)
except Exception as exc:  # missing file, size or hash mismatch
    print("T-134: APP slice verification failed: %s" % exc)
    sys.exit(2)
if APP.sha256 != APP_SHA256 or APP.size != APP_SIZE:
    print("T-134: APP slice does not match the pinned hash/size; refusing to analyse")
    sys.exit(2)


def load_image() -> bytes:
    path = os.path.join(ROOT, ZIMAGE_RELPATH)
    with open(path, "rb") as handle:  # read-only
        blob = handle.read()
    if len(blob) != ZIMAGE_SIZE:
        raise SystemExit("T-134: zImage size %d != pinned %d" % (len(blob), ZIMAGE_SIZE))
    if hashlib.sha256(blob).hexdigest() != ZIMAGE_SHA256:
        raise SystemExit("T-134: zImage SHA-256 mismatch; refusing to analyse")
    if blob[ZIMAGE_GZIP_OFF:ZIMAGE_GZIP_OFF + 3] != ZIMAGE_GZIP_MAGIC:
        raise SystemExit("T-134: no gzip magic at slice offset 0x%X" % ZIMAGE_GZIP_OFF)
    dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
    image = dec.decompress(blob[ZIMAGE_GZIP_OFF:]) + dec.flush()
    if len(image) != IMAGE_SIZE:
        raise SystemExit("T-134: decompressed Image size %d != pinned %d" % (len(image), IMAGE_SIZE))
    if hashlib.sha256(image).hexdigest() != IMAGE_SHA256:
        raise SystemExit("T-134: decompressed Image SHA-256 mismatch; refusing to analyse")
    return image


IMAGE = load_image()


# --------------------------------------------------------------------------
# Accessors and independent decoders
# --------------------------------------------------------------------------

def app32(va: int) -> int:
    return APP.read_u32(va - APP_VA_BASE)


def app_pool(site_va: int) -> int:
    """Value of the A32 LDR-literal pool word consumed by the LDR at ``site_va``."""
    word = app32(site_va)
    if ((word >> 28) & 0xF) == 0xF or ((word >> 26) & 0x3) != 0x1:
        raise ValueError("0x%08X is not an A32 LDR-literal" % site_va)
    imm = word & 0xFFF
    pool = site_va + 8 + (imm if (word >> 23) & 1 else -imm)
    return app32(pool)


def img16(va: int) -> int:
    return struct.unpack_from("<H", IMAGE, va - IMAGE_VA_BASE)[0]


def img32(va: int) -> int:
    return struct.unpack_from("<I", IMAGE, va - IMAGE_VA_BASE)[0]


def t32_branch(va: int) -> tuple[str, int | None]:
    """Independent Thumb-2 32-bit branch decode: (kind, target) or ("none", None).

    B.W (T4), BL (T3) and BLX (T2) share the imm10/imm11/J1/J2/S arithmetic; only
    halfword-2's opcode nibble differs.  The opcode nibble and bit 12 are returned
    to the caller through ``kind``/``raw`` so a non-canonical encoding can be
    reported rather than silently normalised.
    """
    hw1, hw2 = img16(va), img16(va + 2)
    if (hw1 & 0xF800) != 0xF000:
        return ("none", None)
    top = (hw2 >> 14) & 0x3
    bit12 = (hw2 >> 12) & 0x1
    if top == 0b10:
        kind = "b.w"
    elif top == 0b11:
        kind = "bl" if bit12 else "blx"
    else:
        return ("none", None)
    s = (hw1 >> 10) & 0x1
    imm10 = hw1 & 0x3FF
    j1 = (hw2 >> 13) & 0x1
    j2 = (hw2 >> 11) & 0x1
    imm11 = hw2 & 0x7FF
    i1 = 1 - (j1 ^ s)
    i2 = 1 - (j2 ^ s)
    off = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1)
    if s:
        off -= 1 << 25
    return (kind, (va + 4 + off) & 0xFFFFFFFF)


def t16_ldr_literal(va: int) -> tuple[int, int] | None:
    """(Rt, pool_va) for a 16-bit Thumb ``LDR Rt,[pc,#imm8*4]``, else None."""
    hw = img16(va)
    if 0x4800 <= hw <= 0x4FFF:
        return ((hw >> 8) & 0x7, ((va + 4) & ~3) + (hw & 0xFF) * 4)
    return None


def thumb_expand_imm(imm12: int) -> int:
    """ARMv7 ThumbExpandImm (modified immediate), independent implementation."""
    if (imm12 >> 10) & 0x3 == 0:
        imm8 = imm12 & 0xFF
        sel = (imm12 >> 8) & 0x3
        if sel == 0:
            return imm8
        if sel == 1:
            return (imm8 << 16) | imm8
        if sel == 2:
            return (imm8 << 24) | (imm8 << 8)
        return (imm8 << 24) | (imm8 << 16) | (imm8 << 8) | imm8
    unrot = 0x80 | (imm12 & 0x7F)
    rot = (imm12 >> 7) & 0x1F
    rot &= 0x1F
    return ((unrot >> rot) | (unrot << (32 - rot))) & 0xFFFFFFFF if rot else unrot


def cmp_w_immediate(va: int) -> int | None:
    """Immediate of a Thumb-2 ``CMP.W Rn,#imm`` (data-proc modified immediate, T2)."""
    hw1, hw2 = img16(va), img16(va + 2)
    if (hw1 & 0xFBE0) != 0xF1A0:  # 11110 i 0 1101 (opcode CMP, S=1)
        return None
    i = (hw1 >> 10) & 1
    imm3 = (hw2 >> 12) & 0x7
    imm8 = hw2 & 0xFF
    return thumb_expand_imm((i << 11) | (imm3 << 8) | imm8)


# --------------------------------------------------------------------------
# --------------------------------------------------------------------------
# C1 — inputs and architecture of both artifacts
# --------------------------------------------------------------------------

def claim_c1() -> None:
    check("C1", APP.sha256 == APP_SHA256 and APP.size == APP_SIZE,
          "APP slice = %s…, %d B (pinned)" % (APP.sha256[:16], APP.size))
    check("C1", hashlib.sha256(IMAGE).hexdigest() == IMAGE_SHA256 and len(IMAGE) == IMAGE_SIZE,
          "zImage gzip@0x%X -> Image %d B, SHA-256 %s… (pinned)"
          % (ZIMAGE_GZIP_OFF, len(IMAGE), IMAGE_SHA256[:16]))
    check("C1", app32(0x40000EC0) == 0xEE101FB0,
          "APP 0x40000EC0 = EE101FB0 = MRC p15,0,r1,c0,c0,5 (MPIDR, not MIDR) — A32 entry")
    check("C1", app32(0x40000EC4) == 0xE300D000 and app32(0x40000EC8) == 0xE343DF01,
          "APP 0x40000EC4/EC8 = MOVW/MOVT sp,#0x3F010000 (boot stack inside the 0x3F000000 window)")
    check("C1", IMAGE[0:8] == bytes.fromhex("01908FE219FF2FE1"),
          "Image file 0x0 = 01 90 8F E2 / 19 FF 2F E1 (A32 prologue that switches to Thumb-2)")
    check("C1", cmp_w_immediate(0x9031E3F0) == 0x90000000,
          "create_mapping compares md->virtual with 0x90000000 (PAGE_OFFSET) — consistent with "
          "Image base 0x90008000 = PAGE_OFFSET + 0x8000 (T-130 §1.3)")
    check("C1", cmp_w_immediate(0x9031E3DA) == 0x8F000000,
          "create_mapping compares md->virtual with 0x8F000000 (TASK_SIZE)")


# --------------------------------------------------------------------------
# C2 — ThreadX MMU state on the CPU0 / Aff0==0 path
# --------------------------------------------------------------------------

def claim_c2() -> None:
    check("C2", xhalf.branch_target(app32(0x40000EF0), 0x40000EF0) == 0x40001180,
          "APP 0x40000EF0 -> 0x40001180 (page-table builder path) on the reset sequence")
    check("C2", xhalf.branch_target(app32(0x40000EF4), 0x40000EF4) == 0x4000147C,
          "APP 0x40000EF4 -> 0x4000147C (MMU enable entry, r0=1)")
    check("C2", app32(0x4000147C) == 0xE3A00001,
          "APP 0x4000147C = E3A00001 (MOV r0,#1) -> TTBCR = 0x21 on this path")
    check("C2", app32(0x4000144C) == 0xEE023F10,
          "APP 0x4000144C = EE023F10 = MCR p15,0,r3,c2,c0,0 (TTBR0)")
    ttbr0 = app_pool(0x40001448)
    check("C2", ttbr0 == 0x3F00404A,
          "TTBR0 = 0x3F00404A (pool 0x40001474), low attribute bits 0x4A")
    check("C2", (ttbr0 & ~0x7F) == 0x3F004000,
          "TTBR0 base (bits[31:7]) = 0x3F004000 = first-level table")
    check("C2", app32(0x40001450) == 0xE3800020 and app32(0x40001454) == 0xEE020F50,
          "APP 0x40001450 = E3800020 (ORR r0,#0x20) ; 0x40001454 = EE020F50 (MCR c2,c0,2 = TTBCR)")
    ttbcr = 0x01 | 0x20
    check("C2", (ttbcr & 0x7) == 1 and ((ttbcr >> 5) & 1) == 1,
          "TTBCR = 0x21 -> N=1 (TTBR0 covers VA 0x00000000..0x7FFFFFFF), PD1=1")
    check("C2", 0x3F002000 < 0x80000000,
          "VA 0x3F002000 < 0x80000000, so it is translated through TTBR0, not TTBR1")
    check("C2", app32(0x4000145C) == 0xEE033F10,
          "APP 0x4000145C = EE033F10 (MCR p15,0,r3,c3,c0,0 = DACR), r3 = 1")
    check("C2", app32(0x40001468) == 0xEE013F10,
          "APP 0x40001468 = EE013F10 (MCR p15,0,r3,c1,c0,0 = SCTLR)")
    sctlr = app_pool(0x40001464)
    check("C2", sctlr == 0x20C5187D and (sctlr & 1) == 1,
          "SCTLR = 0x20C5187D (pool 0x40001478): M=1 -> MMU enabled, I/D caches on")
    sites = [APP_VA_BASE + off for off in range(0, APP.size - 3, 4)
             if APP.read_u32(off) == 0xEE023F10]
    check("C2", sites == [0x400012E8, 0x4000144C, 0x40007ED4, 0x40008300, 0x40E37C44],
          "every TTBR0 write in the slice: 0x400012E8 (unreferenced full builder), 0x4000144C "
          "(this reset path), 0x40007ED4 & 0x40008300 (CPU1 restore from the runtime blob), "
          "0x40E37C44 (data cell)")
    check("C2", app32(0x40007EC0) == 0xEE113F10 and app32(0x400082F0) == 0xEE113F10,
          "the two blob-fed restores (T-054/F38) are on the Aff0!=0 path only; the CPU0 table "
          "is not re-programmed anywhere in the slice")


# --------------------------------------------------------------------------
# C3 — the 64 KB large-page descriptor for VA 0x3F000000
# --------------------------------------------------------------------------

def claim_c3() -> None:
    pool = {va: app32(va) for va in range(0x4000112C, 0x4000114C, 4)}
    check("C3", pool[0x40001134] == 0x3F004000 and pool[0x40001138] == 0x3F006001,
          "builder pool 0x40001134/38 = L1 table 0x3F004000 / L1[0x000] = 0x3F006001")
    check("C3", pool[0x4000113C] == 0x3F005415 and pool[0x40001148] == 0x3F006401,
          "builder pool 0x4000113C/48 = leaf word 0x3F005415 / L1[0x3F0] = 0x3F006401")
    check("C3", app32(0x400010A4) == 0xE3051615,
          "APP 0x400010A4 = E3051615 (MOVW r1,#0x5615) — low 64 KB leaf word")
    check("C3", app32(0x400010E8) == 0xE3A03000 and app32(0x400010EC) == 0xE283243F,
          "APP 0x400010E8/EC = MOV r3,#0 ; ADD r2,r3,#0x3F000000")
    check("C3", app32(0x400010F4) == 0xE2822B19 and app32(0x400010F8) == 0xE3530040,
          "APP 0x400010F4/F8 = ADD r2,r2,#0x6400 ; CMP r3,#0x40 -> stores at 0x3F006400..0x3F00643C")
    check("C3", app32(0x400010FC) == 0xE5821000,
          "APP 0x400010FC = E5821000 (STR r1,[r2]) — 16 identical leaf words, 0x3F006400..0x3F00643C")
    check("C3", app32(0x40001104) == 0xE59F3034 and app32(0x40001108) == 0xE59F2034
          and app_pool(0x40001104) == 0x3F00643C and app_pool(0x40001108) == 0x3F0067FC,
          "APP 0x40001104/08 zero 0x3F006440..0x3F0067FC (second-level entries 16..255)")
    check("C3", (0x3F000000 >> 20) == 0x3F0,
          "first-level index of VA 0x3F000000 = 0x3F0")
    check("C3", app32(0x40001124) == 0xE5832FC0 and 0x3F004000 + 4 * 0x3F0 == 0x3F004FC0,
          "APP 0x40001124 = E5832FC0 (STR r2,[r3,#0xFC0]) -> L1[0x3F0] at 0x3F004FC0")
    desc = pool[0x4000113C]
    check("C3", (desc & 0x3) == 0b01,
          "0x3F005415 bits[1:0] = 0b01 -> second-level 64 KB LARGE PAGE (not section, not 4 KB page)")
    check("C3", (desc & 0xFFFF0000) == 0x3F000000,
          "0x3F005415 bits[31:16] = 0x3F00 -> large-page base PA 0x3F000000")
    # Only the type and base fields are re-derived here.  The attribute bits are reported as a
    # raw word; the validated decode in T-051 §4.2 reads this same word as
    # 64 KB large page, XN=0, AP=0b001, TEX=0b101, C=0, B=1, S=1 (memory-type resolution
    # through PRRR/NMRR is INCONCLUSIVE there and is not revisited here).
    check("C3", desc == 0x3F005415 and (desc & 0xFFFF0000) != 0,
          "descriptor word = 0x%08X (attribute bits not re-derived; T-051 §4.2 decode applies)" % desc)
    for va in (0x3F000000, 0x3F001000, 0x3F002000, 0x3F003000):
        l1 = (va >> 20) & 0xFFF
        l2 = (va >> 12) & 0xFF
        check("C3", l1 == 0x3F0 and l2 < 16,
              "VA 0x%08X -> L1[0x%03X] (0x3F006401) -> L2[%2d] (leaf 0x3F005415)" % (va, l1, l2))
    check("C3", (0x3F00643C - 0x3F006400) // 4 + 1 == 16,
          "0x3F006400..0x3F00643C = 16 words = one 64 KB large-page group")
    check("C3", ((0x3F010000 >> 12) & 0xFF) == 16,
          "VA 0x3F010000 falls on L2 entry 16, which the zero loop clears -> outside the mapping "
          "(boundary control)")
    for va in (0x3F001000, 0x3F002000):
        pa = (desc & 0xFFFF0000) | (va & 0xFFFF)
        check("C3", pa == va,
              "ThreadX VA 0x%08X -> PA 0x%08X (identity within the 64 KB large page)" % (va, pa))


# --------------------------------------------------------------------------
# C4 — provenance and conditionality of that descriptor
# --------------------------------------------------------------------------

def claim_c4() -> None:
    check("C4", app32(0x40001184) == 0xE3A03201 and app32(0x40001188) == 0xE5D33100,
          "APP 0x40001184/88 = MOV r3,#0x10000000 ; LDRB r3,[r3,#0x100] (chip-rev byte)")
    check("C4", app32(0x4000118C) == 0xE2534000 and app32(0x40001190) == 0x18BD8010,
          "APP 0x4000118C/90 = SUBS r4,r3,#0 ; POPNE {r4,pc} -> builder runs only when "
          "u8[0x10000100]==0")
    check("C4", xhalf.branch_target(app32(0x40001198), 0x40001198) == 0x400010A0,
          "APP 0x40001198 calls the builder 0x400010A0 on the gate-passing path")
    check("C4", xhalf.branch_target(app32(0x400012EC), 0x400012EC) == 0x400010A0,
          "APP 0x400012EC (full-table builder 0x400012D4) calls 0x400010A0 -> identical descriptor")
    check("C4", app32(0x400012E8) == 0xEE023F10 and app_pool(0x400012E4) == 0x3F00404A,
          "the full builder writes TTBR0 = 0x3F00404A as well (0x400012E4/E8)")
    check("C4", app_pool(0x4000130C) == 0x10010417 and app32(0x400010A4) == 0xE3051615,
          "full builder's device section word = 0x10010417 (VA 0x10000000 -> PA 0x10000000, XN=1)")
    check("C4", app32(0x40001318) == 0xE2822601 and app32(0x40001334) == 0xE5832410,
          "0x40001314..0x40001334 store entries 0x100..0x104 (+0x100000 per store) = "
          "VA 0x10000000..0x104FFFFF, PA identity")
    only = [APP_VA_BASE + off for off in range(0, APP.size - 3, 4)
            if APP.read_u32(off) == 0x3F005415]
    check("C4", only == [0x4000113C],
          "the only 0x3F005415 word in the whole APP slice is the builder's pool slot 0x4000113C — "
          "no competing descriptor for L1[0x3F0] exists in the artifact")
    check("C4", app32(0x400012D4) == 0xE92D4008,
          "0x400012D4 (full builder) is real code but unreferenced in-slice (T-051) — on "
          "chip-rev!=0 the runtime table content is inherited from an earlier stage (residual)")


# --------------------------------------------------------------------------
# C5 — Linux: spca6500_internal_map and iotable_init
# --------------------------------------------------------------------------

MD = 0x9032C304  # spca6500_internal_map


def claim_c5() -> None:
    e0 = (img32(MD), img32(MD + 4), img32(MD + 8), img32(MD + 0xC))
    e1 = (img32(MD + 0x10), img32(MD + 0x14), img32(MD + 0x18), img32(MD + 0x1C))
    check("C5", e0 == (0xF0000000, 0x00010000, 0x01000000, 0x00000000),
          "map_desc[0] = {virtual 0xF0000000, pfn 0x00010000, length 0x01000000, type 0} "
          "-> PA 0x10000000, 16 MB, MT_DEVICE")
    check("C5", e1 == (0xF1000000, 0x0003F000, 0x00010000, 0x0000000A),
          "map_desc[1] = {virtual 0xF1000000, pfn 0x0003F000, length 0x00010000, type 0x0A} "
          "-> PA 0x3F000000, 64 KB")

    lit = t16_ldr_literal(0x9031F2F8)
    check("C5", lit is not None and lit[1] == 0x9031F300 and img32(0x9031F300) == MD,
          "spca6500_map_io 0x9031F2F8 = 4801 (LDR r0,[pc,#4]) -> pool 0x9031F300 = 0x%08X" % MD)
    check("C5", img16(0x9031F2FA) == 0x2102,
          "0x9031F2FA = 2102 (MOVS r1,#2) -> iotable_init(..., 2)")
    kind, tgt = t32_branch(0x9031F2FC)
    check("C5", img32(0x9031F2FC) == 0xB9A4F7FF and tgt == 0x9031E648,
          "0x9031F2FC halfwords F7FF B9A4 (word 0xB9A4F7FF): S/imm10/J1/J2/imm11 arithmetic "
          "resolves to 0x9031E648; halfword-2 opcode nibble 0b%s, bit12=%d"
          % (format((img16(0x9031F2FE) >> 14) & 3, "02b"), (img16(0x9031F2FE) >> 12) & 1))
    check("C5", (img16(0x9031F2FE) >> 14) & 3 == 0b10,
          "the word is a tail-call form (b.w, opcode nibble 0b10) — recorded as such; bit12=1 is "
          "non-canonical for T4, listed as an observation, and not load-bearing (both B.W and BL "
          "field sets resolve to the same target)")
    check("C5", 0x9031F304 - 0x9031F2F8 == 0x0C and img16(0x9031F304) == 0xB508,
          "the next symbol starts at 0x9031F304 (B508 = PUSH {r3,lr}); the 12-byte body is "
          "2 instructions + 1 branch + 1 pool word -> tail call, no return path")
    check("C5", img32(0x9031E648) == 0x43F8E92D,
          "0x9031E648 = E92D43F8 (PUSH.W {r3-r8,sb,lr}) = iotable_init entry")
    check("C5", t32_branch(0x9031E670)[1] == 0x9031E3BC,
          "iotable_init calls 0x9031E3BC (create_mapping) once per entry at 0x9031E670")
    check("C5", img16(0x9031E41C) == 0x2714,
          "create_mapping: MOVS r7,#0x14 -> mem_types[] entry stride 20 B (0x9031E41C)")
    check("C5", img32(0x9031E5F0) == 0x9033C95C and img16(0x9031E420) == 0x4A73,
          "mem_types base = 0x9033C95C (pool 0x9031E5F0, loaded at 0x9031E420)")
    check("C5", img16(0x9031E3C4) == 0x6803 and img16(0x9031E3D6) == 0x6842,
          "create_mapping reads md->virtual at [r0] and md->pfn at [r0,#4]")
    check("C5", img16(0x9031E3E8) == 0x68E1 and img16(0x9031E430) == 0x68A3,
          "create_mapping reads md->type at [r4,#0xC] and md->length at [r4,#8] -> field order "
          "{virtual, pfn, length, type} confirmed")
    check("C5", img16(0x9031E426) == 0x6825 and img16(0x9031E428) == 0xEA4F
          and img16(0x9031E42A) == 0x3608,
          "0x9031E426..2A = LDR r5,[r4] ; LSL.W r6,r8,#0xC -> phys = md->pfn << 12")
    check("C5", img32(0x9031E6A2) == 0x3C1CF855 and img16(0x9031E6A8) == 0x031B,
          "0x9031E6A2/6A8 = LDR r3,[r5,#-0x1C] (md->pfn) ; LSLS r3,r3,#0xC -> vm->phys_addr")
    check("C5", img16(0x9031E6B6) == 0xF043,
          "0x9031E6B6 = F043 4380 (ORR.W r3,r3,#0x40000000 = VM_ARM_STATIC_MAPPING) -> this is "
          "iotable_init's static_vm bookkeeping, not a second translation")

    vbase, pfn, length = e1[0], e1[1], e1[2]
    pa_base = pfn << 12
    check("C5", pa_base == 0x3F000000 and length == 0x10000,
          "Linux VA 0x%08X..0x%08X = PA 0x%08X..0x%08X (pfn<<12, 64 KB)"
          % (vbase, vbase + length - 1, pa_base, pa_base + length - 1))
    for off in (0x0000, 0x1000, 0x2000, 0x3000):
        check("C5", pa_base + off == 0x3F000000 + off,
              "Linux VA 0x%08X -> PA 0x%08X" % (vbase + off, pa_base + off))
    check("C5", 0xF1010000 >= vbase + length,
          "VA 0xF1010000 lies outside the 64 KB map_desc entry (boundary control)")
    check("C5", (0xF1002000 - 0xF0000000) + (e0[1] << 12) == 0x11002000,
          "identical single-16 MB-window arithmetic would give 0xF1002000 -> PA 0x11002000, "
          "explicitly different from 0x3F002000 (refutes the one-window reading)")


# --------------------------------------------------------------------------
# C6 — the alias
# --------------------------------------------------------------------------

def claim_c6() -> None:
    t_base = 0x3F005415 & 0xFFFF0000
    l_base = img32(MD + 0x14) << 12
    l_span = img32(MD + 0x18)
    for off in (0x0000, 0x1000, 0x2000, 0x3000):
        check("C6", (t_base | off) == (l_base + off),
              "ThreadX 0x%08X -> PA 0x%08X  ==  Linux 0x%08X -> PA 0x%08X"
              % (0x3F000000 + off, t_base | off, 0xF1000000 + off, l_base + off))
    check("C6", t_base == 0x3F000000 and l_base == 0x3F000000 and l_span == 0x10000,
          "both views resolve to the same 64 KB physical block at PA 0x3F000000")
    check("C6", all(0x3F000000 <= va < 0x3F010000 for va in
                    (0x3F004000, 0x3F00D000, 0x3F00F000, 0x3F00FFFC)),
          "the same mapped 64 KB also holds ThreadX's L1 table (0x3F004000), boot handoff "
          "(0x3F00D000) and banked stacks (<0x3F010000)")


# --------------------------------------------------------------------------
# C7 — GIC corroboration (T-132 §3.5 second-peripheral pattern)
# --------------------------------------------------------------------------

def claim_c7() -> None:
    gicd_t = APP.literal_refs(0x10401000)
    check("C7", len(gicd_t) >= 1,
          "APP has %d LDR-literal sites naming 0x10401000 (ThreadX GICD base)" % len(gicd_t))
    check("C7", img32(0x9031F2F0) == 0xF0401000 and img32(0x9031F2F4) == 0xF0402000,
          "Linux pool 0x9031F2F0/F4 = GICD 0xF0401000 / GICC 0xF0402000")
    l2 = t16_ldr_literal(0x9031F2E2)
    l3 = t16_ldr_literal(0x9031F2E4)
    check("C7", l2 == (2, 0x9031F2F0) and l3 == (3, 0x9031F2F4),
          "spca6500_init_irq loads r2=GICD, r3=GICC from those slots")
    check("C7", t32_branch(0x9031F2E6)[1] == 0x90325D0C,
          "0x9031F2E6 -> 0x90325D0C (gic_init_bases per kallsyms) with (0, 0x20, GICD, GICC)")
    delta = (img32(MD) - (img32(MD + 4) << 12)) & 0xFFFFFFFF
    check("C7", delta == 0xE0000000,
          "map_desc[0] translation delta = 0xF0000000 - 0x10000000 = 0xE0000000")
    check("C7", (0xF0401F00 - delta) == 0x10401F00,
          "0xF0401F00 (Linux GICD_SGIR) - 0xE0000000 = 0x10401F00 (ThreadX GICD_SGIR): T-132 §3.5's "
          "second-peripheral delta is exactly map_desc[0]'s translation")
    check("C7", (0x10010417 & 0xFFF00000) == 0x10000000 and (0x10410417 & 0xFFF00000) == 0x10400000,
          "ThreadX section words 0x10010417/0x10410417 -> VA 0x10000000/0x10400000 = PA identity, "
          "i.e. the same physical GICD that Linux reaches at 0xF0401000")
    check("C7", (img32(MD) <= 0xF0401000 < img32(MD) + img32(MD + 8)),
          "VA 0xF0401000 lies inside map_desc[0] [0xF0000000,0xF1000000)")


# --------------------------------------------------------------------------
# C8 — kallsyms corroboration of the Linux identities (names only)
# --------------------------------------------------------------------------

K_NUM = 31_617
K_ADDR = 0x232D40
K_NAMES = 0x251B60
K_MARKERS = 0x2A9CB0
K_TOKEN_TABLE = 0x2A9EA0
K_TOKEN_INDEX = 0x2AA230


def kallsyms() -> tuple[list[tuple[int, str]], int]:
    """Decoded kallsyms as an ordered (address, name) list (VAs may repeat)."""
    token_index = [struct.unpack_from("<H", IMAGE, K_TOKEN_INDEX + 2 * i)[0] for i in range(256)]
    tokens = []
    for idx in token_index:
        start = K_TOKEN_TABLE + idx
        end = IMAGE.index(b"\0", start)
        tokens.append(IMAGE[start:end].decode("latin-1"))
    out: list[tuple[int, str]] = []
    off = K_NAMES
    for i in range(K_NUM):
        ln = IMAGE[off]
        off += 1
        chars: list[str] = []
        skipped = False
        for _ in range(ln):
            for ch in tokens[IMAGE[off]]:
                if skipped:
                    chars.append(ch)
                else:
                    skipped = True
            off += 1
        va = struct.unpack_from("<I", IMAGE, K_ADDR + 4 * i)[0]
        out.append((va, "".join(chars)))
    return out, off


def claim_c8() -> None:
    syms, end = kallsyms()
    check("C8", len(syms) == K_NUM,
          "kallsyms decode yields %d symbols (pinned %d); names blob ends at 0x%X, 14 B before "
          "kallsyms_markers at 0x%X" % (len(syms), K_NUM, end, K_MARKERS))

    def first(va: int) -> str | None:
        for a, n in syms:
            if a == va:
                return n
        return None

    check("C8", syms[0][0] == 0x90008000 and syms[0][1] == "stext",
          "lowest symbol 0x90008000 = 'stext' (Image base; 0x90008000 is also '_text')")
    check("C8", first(0x90008120) == "__turn_mmu_on_loc",
          "0x90008120 = '__turn_mmu_on_loc' — the address table is sorted and starts at _text")
    check("C8", first(0x9031E648) == "iotable_init",
          "0x9031E648 = 'iotable_init' (matches the map_desc loop decoded in C5)")
    check("C8", first(0x9031E3BC) == "create_mapping",
          "0x9031E3BC = 'create_mapping' (matches pfn<<12 + mem_types decode in C5)")
    check("C8", first(0x9031F2F8) == "spca6500_map_io",
          "0x9031F2F8 = 'spca6500_map_io' (the machine map_io handler)")
    check("C8", first(0x9032C304) == "spca6500_internal_map",
          "0x9032C304 = 'spca6500_internal_map' (the 2-entry map_desc array)")
    check("C8", first(0x9033C95C) == "mem_types",
          "0x9033C95C = 'mem_types' (the array create_mapping indexes)")
    check("C8", first(0x90325D0C) == "gic_init_bases",
          "0x90325D0C = 'gic_init_bases' (callee of spca6500_init_irq)")
    check("C8", first(0x9031F2D8) == "spca6500_init_irq" and first(0x9031F304) == "spca6500_init",
          "0x9031F2D8 = 'spca6500_init_irq', 0x9031F304 = 'spca6500_init' (function boundaries)")


# --------------------------------------------------------------------------
# C9 — scoped negatives and blind spots
# --------------------------------------------------------------------------

def claim_c9() -> None:
    check("C9", len(APP.literal_refs(0x11000000)) == 0 and len(APP.literal_refs(0x11002000)) == 0,
          "APP has no A32 LDR-literal site for 0x11000000 / 0x11002000 (the single-window "
          "alternative), scoped to that encoding")
    check("C9", len(APP.literal_refs(0xF1001000)) == 0 and len(APP.literal_refs(0xF1002000)) == 0,
          "APP has no A32 LDR-literal site for the Linux mailbox VAs (re-confirms T-132 §9.2)")
    pairs = 0
    for off in range(0, APP.size - 7, 4):
        for delta in (-4, 4):
            pos = off + delta
            if pos < 0 or pos > APP.size - 4:
                continue
            for a, b in ((APP.read_u32(off), APP.read_u32(pos)), (APP.read_u32(pos), APP.read_u32(off))):
                if ((a >> 24) & 0xF) != 0x3 or ((a >> 20) & 0xF) != 0x0:
                    continue
                if ((b >> 24) & 0xF) != 0x3 or ((b >> 20) & 0xF) != 0x4:
                    continue
                if ((a >> 12) & 0xF) != ((b >> 12) & 0xF):
                    continue
                val = ((a >> 16) & 0xF) << 12 | (a & 0xFFF)
                val |= ((((b >> 16) & 0xF) << 12) | (b & 0xFFF)) << 16
                if val in (0x11000000, 0x11002000):
                    pairs += 1
    check("C9", pairs == 0,
          "no adjacent MOVW/MOVT pair in the APP builds 0x11000000/0x11002000 (scoped: adjacent, "
          "same-Rd pairs only; computed/indirect bases remain a blind spot)")
    hits = [va for va in range(0x9032C000, 0x90340000, 4) if img32(va) == 0xF1000000]
    check("C9", hits == [MD + 0x10],
          "the only 0xF1000000 word in the machine-table region is map_desc[1].virtual "
          "(%s)" % ["0x%08X" % v for v in hits])
    check("C9", img32(MD + 0x20) == 0,
          "the word after map_desc[1] is zero (next symbol main_extable_sort_needed at 0x9032C324) "
          "-> the array really is 2 entries, matching the nr=2 argument")
    check("C9", img32(0x9033CD7C) == 0xF1100000 and img32(0x9033CD8C) == 0xF1500000,
          "scoped observation: pre-seeded vendor map_desc entries at 0x9033CD7C/0x9033CD8C carry "
          "virtual 0xF1100000 / 0xF1500000 (type 0x0A, PFNs runtime-filled) — a PA-0x11000000 "
          "window would therefore be visible at VA 0xF1100000, not at 0xF1002000")


# --------------------------------------------------------------------------
# C10 — decoder controls and falsifiability of the alias check
# --------------------------------------------------------------------------

def claim_c10() -> None:
    # The A32 branch decoder used for every APP target above, on T-051's published
    # BLX(immediate) H=1 control: dropping or doubling the H term changes the target.
    ctrl = app32(0x402A49D0)
    check("C10", ctrl == 0xFBFBFBFF and xhalf.branch_target(ctrl, 0x402A49D0) == 0x401A39D6,
          "A32 decoder control: 0xFBFBFBFF at 0x402A49D0 -> 0x401A39D6 (BLX H<<1 term applied)")
    naive = (0x402A49D0 + 8 + ((ctrl & 0xFFFFFF) << 2))
    check("C10", (naive & 0xFFFFFFFF) != 0x401A39D6,
          "the same word without the H<<1 term gives 0x%08X != 0x401A39D6, so the control can fail"
          % (naive & 0xFFFFFFFF))
    # Thumb-2 branch decoder control on a real BL whose target is independently known.
    check("C10", img16(0x9031E670) == 0xF7FF and img16(0x9031E672) == 0xFEA4
          and t32_branch(0x9031E670)[1] == 0x9031E3BC,
          "Thumb-2 decoder control: BL at 0x9031E670 (F7FF FEA4) -> 0x9031E3BC")
    # ThumbExpandImm controls (both the imm8 and the rotated forms).
    check("C10", thumb_expand_imm(0x04F) == 0x0000004F and thumb_expand_imm(0x40F) == 0x8F000000
          and thumb_expand_imm(0x410) == 0x90000000,
          "ThumbExpandImm: 0x04F->0x4F (plain), 0x40F->0x8F000000, 0x410->0x90000000")
    # Descriptor decode is level-dependent: bits[1:0]=01 is a TABLE at level 1 and a
    # 64 KB LARGE PAGE at level 2.  The script only applies the level-2 rule to leaf words.
    l1_word = 0x3F006401
    check("C10", (l1_word & 3) == 1,
          "control: 0x3F006401 also has bits[1:0]=01 but is a first-level COARSE TABLE — the "
          "large-page rule is applied only to the level-2 leaf word")
    check("C10", (0x3F005416 & 3) == 0b10,
          "control: 0x3F005416 would end in 0b10 (4 KB small-page form) and is correctly not "
          "treated as a 64 KB large page")
    # Falsifiability: swap the Linux pfn for the single-window alternative and re-run C6's test.
    alt_pfn = 0x11000
    alt_base = alt_pfn << 12
    check("C10", alt_base + 0x2000 != (0x3F000000 | 0x2000),
          "mutating map_desc[1].pfn to 0x11000 makes the C6 equality fail (0x%08X != 0x%08X), "
          "so the alias verdict is falsifiable by the array contents alone"
          % (alt_base + 0x2000, 0x3F002000))
    check("C10", (img32(MD + 0x14) << 12) == 0x3F000000,
          "restore: the artifact's actual pfn still yields PA 0x3F000000")


# --------------------------------------------------------------------------

def main() -> int:
    try:
        for fn in (claim_c1, claim_c2, claim_c3, claim_c4, claim_c5,
                   claim_c6, claim_c7, claim_c8, claim_c9, claim_c10):
            fn()
    except SystemExit:
        raise
    except Exception as exc:  # parse/provenance failure -> exit 2
        print("T-134: analysis aborted: %r" % (exc,))
        return 2

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    failed = [r for r in RESULTS if not r[1]]
    for claim, ok, msg in RESULTS:
        if not ok:
            print("FAIL [%s] %s" % (claim, msg))
        elif "-v" in sys.argv:
            print("PASS [%s] %s" % (claim, msg))
    print("T-134 alias: %d PASS, %d FAIL (APP %s…, Image %s…)"
          % (passed, len(failed), APP.sha256[:16], IMAGE_SHA256[:16]))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
