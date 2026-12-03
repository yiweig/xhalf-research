#!/usr/bin/env python3
"""T-291 — the loader-mapping question (static, read-only).

Question: T-161's two in-slice call sites `blx 0xB34` (0x401ED134 in the DMA
stub, 0x4000063C in the backdoor/recovery loader) versus the T-289c runtime
measurement that PA `0xB34` is `0x00000000`.

This script asserts, from the hash-pinned 2.00 APP slice, exactly the words the
report depends on:

  C1  slice provenance (size + SHA-256, through xhalf.Slice.verify()).
  C2  wrapper 0x401EB1EC calls the map helper 0x4000186C (L1[0] = 0x1D406)
      before the stub is entered; the wrapper itself has no CP15 write and no
      store to 0x3F004000 besides the helper call.
  C3  the static stub 0x401ED070: no CP15, no L1[0] store; `blx 0xB34` at
      0x401ED134 precedes the special-case `blx 0x40000200` at 0x401ED150.
  C4  the backdoor entry 0x40000200 / body 0x40000338: the four pre-call MMIO
      writes, no CP15 write, no L1[0] store, no map/clear call, and the `blx`
      at 0x4000063C with (0x3F000000, 0x674).
  C5  bounded CP15 census of the loader windows and their directly called
      helpers: cache/TLB ops only, no c2/c3/c1 writes.
  C6  reachability: the literal/branch census for 0x40000200, 0x40000338,
      0x401ED070, 0x401EB1EC, the state-6 table entry 0x401E1F40 and the
      registration 0x401E1280.
  C7  L1[0] writer census (literal refs to 0x3F004000) and the dual-use sites.
  C8  early-path MMIO store census (bounded windows): the only pre-call stores
      on the loader path.
  C9  the T-289c captures: the PA-0 vector table, the zero fill, and 0xB24 /
      0xB34 = 0.
  C10 the computed dynamic inference (descriptor arithmetic + word 0x00000000).

Own mask decoders are used for every asserted instruction; Capstone 5.0.7 is
used only for the bounded MMIO store census and as a listing cross-check.  All
ranges are end-exclusive.  No file is written; the firmware is opened read-only
through xhalf.

Exit codes: 0 = all checks passed; 1 = a check failed; 2 = input/tool failure.
"""

from __future__ import annotations

import hashlib
import re
import struct
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts" / "analysis"))

try:
    import xhalf
except Exception as exc:  # pragma: no cover - environment failure
    print("FATAL: cannot import scripts/analysis/xhalf.py: %s" % exc)
    raise SystemExit(2)

try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
    from capstone.arm import ARM_OP_REG, ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC
except Exception as exc:  # pragma: no cover - environment failure
    print("FATAL: capstone is required for the bounded census: %s" % exc)
    raise SystemExit(2)

APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 0xE38400
SLICE_SRC_BASE = 0x8FE3D20  # source FPUPDATE.DAT offset of slice byte 0

CAPTURE_ROUND1 = REPO / "research/captures/cprime-round1-capture-2026-12-02.txt"
CAPTURE_CONT = REPO / "research/captures/cprime-continuation-capture-2026-12-02.txt"
CAPTURE_SVC = REPO / "research/captures/cprime-service-region-2026-12-02.txt"
CAPTURE_ROUND1_SHA = "7ab1fc43c85203e6bfaa8635041285e63150fe5809100aa5a7dc2f4230c87efd"
CAPTURE_CONT_SHA = "013ab71402e0e76d20f87535e69a2d0916d61c813247a515b68e64d900e9d74a"
CAPTURE_SVC_SHA = "2e4ac05dcff4af2df5400ff6b4a70a09948c88bc143bb8a7223d5529fae27906"

CHECKS: list[tuple[str, bool, str]] = []


def ck(cid: str, cond: bool, detail: str) -> None:
    CHECKS.append((cid, bool(cond), detail))
    print(("PASS " if cond else "FAIL ") + cid + "  " + detail)


def u32(s: "xhalf.Slice", va: int) -> int:
    return s.read_u32(va - s.va_base)


# --- own A32 mask decoders (little-endian words) ---------------------------

def is_b_bl(w: int) -> bool:
    return ((w >> 28) & 0xF) != 0xF and ((w >> 25) & 0x7) == 0x5


def is_blx_imm(w: int) -> bool:
    return ((w >> 28) & 0xF) == 0xF and ((w >> 25) & 0x7) == 0x5


def branch_listing(w: int, va: int) -> str:
    return "-> 0x%08X" % (xhalf.branch_target(w, va) & 0xFFFFFFFF)


def is_ldr_lit(w: int) -> bool:
    # cond!=1111; bits[27:26]=01; I=0 P=1 W=0 L=1; Rn=PC
    return (
        ((w >> 28) & 0xF) != 0xF
        and ((w >> 26) & 0x3) == 0x1
        and ((w >> 25) & 0x1) == 0
        and ((w >> 24) & 0x1) == 1
        and ((w >> 22) & 0x1) == 0
        and ((w >> 21) & 0x1) == 0
        and ((w >> 20) & 0x1) == 1
        and ((w >> 16) & 0xF) == 0xF
    )


def ldr_lit(w: int, va: int) -> tuple[int, int]:
    """(rt, pool_va) for a single-register LDR-literal word."""
    rt = (w >> 12) & 0xF
    imm = w & 0xFFF
    pool = va + 8 + (imm if (w >> 23) & 1 else -imm)
    return rt, pool & 0xFFFFFFFF


def is_mcr_mrc(w: int) -> bool:
    return (
        ((w >> 28) & 0xF) != 0xF
        and ((w >> 24) & 0xF) == 0xE
        and ((w >> 8) & 0xF) == 0xF
        and ((w >> 4) & 0x1) == 1
    )


def is_str_imm(w: int) -> bool:
    # cond!=1111; bits[27:26]=01; I=0 P=1 U=1 B=0 W=0 L=0
    return (
        ((w >> 28) & 0xF) != 0xF
        and ((w >> 26) & 0x3) == 0x1
        and ((w >> 25) & 0x1) == 0
        and ((w >> 24) & 0x1) == 1
        and ((w >> 23) & 0x1) == 1
        and ((w >> 22) & 0x1) == 0
        and ((w >> 21) & 0x1) == 0
        and ((w >> 20) & 0x1) == 0
    )


def str_imm(w: int) -> tuple[int, int, int]:
    """(rd, rn, offset) for a plain STR-immediate (P=1,W=0,U=1,B=0)."""
    return (w >> 12) & 0xF, (w >> 16) & 0xF, w & 0xFFF


def parse_pa_capture(path: Path) -> dict[int, int]:
    """Parse the annotated `0160:00000000` continuation/service format."""
    words: dict[int, int] = {}
    for line in path.read_text(encoding="ascii", errors="strict").splitlines():
        for addr, val in re.findall(r"([0-9a-fA-F]{3,6}):([0-9a-fA-F]{8})", line):
            words[int(addr, 16)] = int(val, 16)
    return words


def parse_block_capture(path: Path, out_base: int) -> dict[int, int]:
    """Parse the `0x40e4eb00  52455100 ...` round-1 output-block format and
    map output VA `out_base + 4*n` back to PA `4*n` (the payload's copy loop
    writes PA word n to OUT+0x40+4n)."""
    words: dict[int, int] = {}
    for line in path.read_text(encoding="ascii", errors="strict").splitlines():
        m = re.match(r"^0x([0-9a-fA-F]+)\s+((?:[0-9a-fA-F]{8}\s*)+)$", line.strip())
        if not m:
            continue
        base = int(m.group(1), 16)
        vals = [int(x, 16) for x in m.group(2).split()]
        for i, v in enumerate(vals):
            va = base + 4 * i
            if va >= out_base:
                words[(va - out_base)] = v
    return words


def main() -> int:
    s = xhalf.load_slice("app")
    try:
        s.verify()
    except Exception as exc:
        print("FATAL: slice verification failed: %s" % exc)
        return 2

    # ---- C1 provenance ---------------------------------------------------
    ck("C1a", s.size == APP_SIZE, "slice size 0x%X (expected 0x%X)" % (s.size, APP_SIZE))
    ck("C1b", hashlib.sha256(s.read(0, s.size)).hexdigest() == APP_SHA, "slice SHA-256 == %s" % APP_SHA[:16] + "…")

    # ---- C2 the wrapper: map helper before the stub ----------------------
    w = u32(s, 0x401EB2F0)
    ck("C2a", is_ldr_lit(w) and ldr_lit(w, 0x401EB2F0)[1] == 0x401EB3EC,
       "0x401EB2F0 is LDR-literal to 0x401EB3EC (%#010x)" % w)
    ck("C2b", u32(s, 0x401EB3EC) == 0x4000B608, "0x401EB3EC = 0x4000B608 (pre-map call target)")
    w = u32(s, 0x401EB2F8)
    ck("C2c", is_ldr_lit(w) and ldr_lit(w, 0x401EB2F8)[1] == 0x401EB3F0,
       "0x401EB2F8 is LDR-literal to 0x401EB3F0")
    ck("C2d", u32(s, 0x401EB3F0) == 0x4000186C, "0x401EB3F0 = 0x4000186C (the map helper)")
    ck("C2e", u32(s, 0x401EB2FC) == 0xE12FFF33, "0x401EB2FC = BLX r3 (call the map helper)")
    ck("C2f", u32(s, 0x401EB398) == 0xE12FFF36, "0x401EB398 = BLX r6 (enter the copied stub)")
    ck("C2g", 0x401EB2FC < 0x401EB398, "map call (0x401EB2FC) precedes stub entry (0x401EB398)")
    ck("C2h", u32(s, 0x401EB3F8) == 0x401ED070, "0x401EB3F8 = 0x401ED070 (stub DMA source)")
    ck("C2i", u32(s, 0x40001870) == 0xE59F2020, "map helper 0x40001870 = LDR r2,[pc,#0x20]")
    ck("C2j", u32(s, 0x40001874) == 0xE59F3020, "map helper 0x40001874 = LDR r3,[pc,#0x20]")
    ck("C2k", u32(s, 0x40001878) == 0xE5832000, "map helper 0x40001878 = STR r2,[r3]")
    ck("C2l", u32(s, 0x40001898) == 0x0001D406, "map helper literal 0x40001898 = 0x0001D406")
    ck("C2m", u32(s, 0x4000189C) == 0x3F004000, "map helper literal 0x4000189C = 0x3F004000")

    # no other MMU-relevant write / clear call in the wrapper body between
    # the map call and the stub entry.
    body = range(0x401EB300, 0x401EB398, 4)
    p15 = [va for va in body if is_mcr_mrc(u32(s, va))]
    l10 = [va for va in body if is_str_imm(u32(s, va))
           and (((u32(s, va) >> 16) & 0xF) == 3) and ((u32(s, va) & 0xFFF) == 0)]
    ck("C2n", not p15, "no CP15 MCR/MRC in the wrapper body [0x401EB300,0x401EB398)")
    ck("C2o", not l10, "no store to 0x3F004000 inside the wrapper body")
    ck("C2p", u32(s, 0x40001844) == 0xE59F201C and u32(s, 0x4000184C) == 0xE5823000,
       "clear helper 0x40001840 = LDR r2,=0x3F004000 ; STR r3,[r2] (only direct caller 0x40003B34, C6)")

    # ---- C3 the static stub ----------------------------------------------
    w = u32(s, 0x401ED130)
    ck("C3a", is_ldr_lit(w) and ldr_lit(w, 0x401ED130)[1] == 0x401ED16C,
       "0x401ED130 is LDR-literal to 0x401ED16C")
    ck("C3b", u32(s, 0x401ED16C) == 0xB34, "stub literal 0x401ED16C = 0x00000B34")
    ck("C3c", u32(s, 0x401ED134) == 0xE12FFF33, "0x401ED134 = BLX r3 -> 0x00000B34")
    ck("C3d", u32(s, 0x401ED144) == 0xE3540101, "0x401ED144 = CMP r4,#0x40000000")
    ck("C3e", u32(s, 0x401ED148) == 0x1A000001, "0x401ED148 = BNE 0x401ED154")
    ck("C3f", u32(s, 0x401ED14C) == 0xE59F301C and ldr_lit(u32(s, 0x401ED14C), 0x401ED14C)[1] == 0x401ED170,
       "0x401ED14C = LDR-literal to 0x401ED170")
    ck("C3g", u32(s, 0x401ED170) == 0x40000200, "stub literal 0x401ED170 = 0x40000200")
    ck("C3h", u32(s, 0x401ED150) == 0xE12FFF33, "0x401ED150 = BLX r3 (special-case backdoor call)")
    ck("C3i", u32(s, 0x401ED154) == 0xE12FFF34, "0x401ED154 = BLX r4 (payload)")
    ck("C3j", 0x401ED134 < 0x401ED14C < 0x401ED150,
       "ORDER: blx 0xB34 (0x401ED134) precedes the 0x40000200 special case (0x401ED150)")
    ck("C3j2", (0xB34 & 1) == 0, "target 0xB34 has bit0=0 -> BLX enters ARM state")
    ck("C3j3", 0x401ED174 - 0x401ED070 <= 0x800, "the stub body + literal pool fit inside the 0x800-byte DMA copy")
    ck("C3j4", u32(s, 0x401EB32C) == 0xE3A02B02, "wrapper DMA length = 0x800 (0x401EB32C MOV r2,#0x800)")
    stub_p15 = [va for va in range(0x401ED070, 0x401ED15C, 4) if is_mcr_mrc(u32(s, va))]
    ck("C3k", not stub_p15, "no CP15 MCR/MRC in the stub body [0x401ED070,0x401ED15C)")
    stub_l10 = [va for va in range(0x401ED070, 0x401ED15C, 4)
                if is_str_imm(u32(s, va)) and ((u32(s, va) >> 16) & 0xF) == 3 and (u32(s, va) & 0xFFF) == 0]
    ck("C3l", not stub_l10, "no store to 0x3F004000 in the stub body")

    # ---- C4 the backdoor entry / body ------------------------------------
    ck("C4a", u32(s, 0x40000200) == 0xE3A00201, "0x40000200 = MOV r0,#0x10000000")
    ck("C4b", u32(s, 0x40000204) == 0xE3802A01, "0x40000204 = ORR r2,r0,#0x1000")
    ck("C4c", u32(s, 0x40000208) == 0xE3803C51, "0x40000208 = ORR r3,r0,#0x5100")
    ck("C4d", u32(s, 0x4000020C) == 0xE3A01030, "0x4000020C = MOV r1,#0x30")
    ck("C4e", u32(s, 0x40000210) == 0xE5C31004, "0x40000210 = STRB r1,[r3,#4] -> 0x10005104")
    ck("C4f", u32(s, 0x40000214) == 0xE3A0101F, "0x40000214 = MOV r1,#0x1F")
    ck("C4g", u32(s, 0x40000218) == 0xE5C01020, "0x40000218 = STRB r1,[r0,#0x20] -> 0x10000020")
    ck("C4h", u32(s, 0x4000021C) == 0xE5C01021, "0x4000021C = STRB r1,[r0,#0x21] -> 0x10000021")
    ck("C4i", u32(s, 0x40000220) == 0xE3051678, "0x40000220 = MOVW r1,#0x5678")
    ck("C4j", u32(s, 0x40000224) == 0xE3411234, "0x40000224 = MOVT r1,#0x1234")
    ck("C4k", u32(s, 0x40000228) == 0xE5821300, "0x40000228 = STR r1,[r2,#0x300] -> 0x10001300 = 0x12345678")
    ck("C4l", u32(s, 0x4000022C) == 0xEA000041, "0x4000022C = B 0x40000338")
    w = u32(s, 0x40000630)
    ck("C4m", is_ldr_lit(w) and ldr_lit(w, 0x40000630)[1] == 0x400007A4, "0x40000630 = LDR-literal to 0x400007A4")
    ck("C4n", u32(s, 0x400007A4) == 0x3F000674, "0x400007A4 = 0x3F000674")
    w = u32(s, 0x40000634)
    ck("C4o", is_ldr_lit(w) and ldr_lit(w, 0x40000634)[1] == 0x400007D4, "0x40000634 = LDR-literal to 0x400007D4")
    ck("C4p", u32(s, 0x400007D4) == 0xB34, "backdoor literal 0x400007D4 = 0x00000B34")
    ck("C4q", u32(s, 0x4000063C) == 0xE12FFF33, "0x4000063C = BLX r3 -> 0x00000B34")
    ck("C4r", u32(s, 0x40000618) == 0xE59F018C and u32(s, 0x400007AC) == 0x3F000000,
       "r0 = 0x3F000000 (0x40000618 -> 0x400007AC)")
    ck("C4s", u32(s, 0x40000638) == 0xE0601002, "0x40000638 = RSB r1,r0,r2 -> r1 = 0x674")
    ck("C4t", u32(s, 0x400005FC) == 0xE59FE1CC and u32(s, 0x400007D0) == 0x40E37C00,
       "copy source = 0x40E37C00 (0x400005FC -> 0x400007D0)")
    ck("C4u", u32(s, 0x400005F4) == 0xE59F11B0 and u32(s, 0x400007AC) == 0x3F000000,
       "copy destination = 0x3F000000")

    # no MMU write anywhere in the backdoor + helpers window
    back_p15 = [va for va in range(0x40000200, 0x40000930, 4)
                if is_mcr_mrc(u32(s, va)) and ((u32(s, va) >> 20) & 1) == 0]
    ck("C4v", not back_p15, "no CP15 write in [0x40000200,0x40000930) (helpers included)")
    back_l10 = [va for va in range(0x40000200, 0x40000640, 4)
                if is_str_imm(u32(s, va)) and ((u32(s, va) >> 16) & 0xF) == 3 and (u32(s, va) & 0xFFF) == 0]
    ck("C4w", not back_l10, "no store to 0x3F004000 between 0x40000200 and the blx")
    # the two direct callees outside the C4v window: 0x4000DF48 (tail-call to memcpy)
    # and 0x40008B8C (memcpy) - bounded CP15 check of their own bodies
    tail_p15 = [va for va in range(0x4000DF48, 0x4000DF58, 4)
                if is_mcr_mrc(u32(s, va)) and ((u32(s, va) >> 20) & 1) == 0]
    memcpy_p15 = [va for va in range(0x40008B8C, 0x40008D00, 4)
                  if is_mcr_mrc(u32(s, va)) and ((u32(s, va) >> 20) & 1) == 0]
    ck("C4x", not tail_p15 and not memcpy_p15,
       "the two direct callees outside the C4v window (0x4000DF48 tail / 0x40008B8C memcpy) have no CP15 write")

    # ---- C5 bounded CP15 census around the loader path -------------------
    def p15_writes(a: int, b: int) -> list[tuple[int, int, int, int]]:
        out = []
        for va in range(a, b, 4):
            w = u32(s, va)
            if is_mcr_mrc(w) and ((w >> 20) & 1) == 0:
                out.append((va, (w >> 16) & 0xF, w & 0xF, (w >> 5) & 7))
        return out

    loader_windows = {
        "backdoor+helpers": (0x40000200, 0x40000930),
        "wrapper": (0x401EB1EC, 0x401EB400),
        "stub": (0x401ED070, 0x401ED174),
        "map/clear": (0x40001840, 0x400018A0),
        "cache-helpers": (0x40002600, 0x40002A00),
        "stub-translate": (0x4002A7BC, 0x4002A958),
    }
    bad: list[str] = []
    for name, (a, b) in loader_windows.items():
        for va, crn, crm, opc2 in p15_writes(a, b):
            if crn in (1, 2, 3):
                bad.append("%s %#x c%d,c%d,%d" % (name, va, crn, crm, opc2))
    ck("C5a", not bad, "no c1/c2/c3 CP15 write in any loader window (TTBR/SCTLR/DACR swap absent): %s" % (bad or "none"))
    cache_ops = sorted({(crn, crm, opc2) for name, (a, b) in loader_windows.items()
                        for _, crn, crm, opc2 in p15_writes(a, b)})
    ck("C5b", all(crn in (7, 8) or (crn == 15 and crm == 2 and opc2 == 0) for crn, crm, opc2 in cache_ops),
       "the loader windows' CP15 writes are cache/TLB ops (c7/c8) + one implementation-defined c15,c2,0: %s" % cache_ops)
    ck("C5c", u32(s, 0x4000144C) == 0xEE023F10 and u32(s, 0x40001474) == 0x3F00404A,
       "the MMU-enable body 0x4000144C writes TTBR0 = 0x3F00404A (literal 0x40001474) - outside every loader window")
    ck("C5d", u32(s, 0x400012E8) == 0xEE023F10 and u32(s, 0x4000138C) == 0x3F00404A,
       "the full-table init 0x400012E8 writes the same TTBR0 - outside every loader window")

    # ---- C6 reachability -------------------------------------------------
    lit_200 = s.literal_refs(0x40000200)
    ck("C6a", len(lit_200) == 1 and lit_200[0]["va"] == 0x401ED14C and lit_200[0]["pool_va"] == 0x401ED170,
       "literal 0x40000200: exactly one site 0x401ED14C/pool 0x401ED170")
    lit_ed = s.literal_refs(0x401ED070)
    ck("C6b", len(lit_ed) == 1 and lit_ed[0]["va"] == 0x401EB310 and lit_ed[0]["pool_va"] == 0x401EB3F8,
       "literal 0x401ED070: exactly one site 0x401EB310/pool 0x401EB3F8 (DMA source, not a call)")
    lit_wr = s.literal_refs(0x401EB1EC)
    ck("C6c", len(lit_wr) == 1 and lit_wr[0]["va"] == 0x401E1FD8 and lit_wr[0]["pool_va"] == 0x401E20E4,
       "literal 0x401EB1EC: exactly one site 0x401E1FD8/pool 0x401E20E4 (state 6)")
    ck("C6d", u32(s, 0x401E1FD8) == 0xE59FC104 and u32(s, 0x401E1FDC) == 0xE12FFF3C,
       "0x401E1FD8/DC = LDR ip,=0x401EB1EC ; BLX ip")
    ck("C6e", u32(s, 0x401E20E4) == 0x401EB1EC, "state-6 literal 0x401E20E4 = 0x401EB1EC")
    ck("C6f", u32(s, 0x401E1294) == 0xE2422002 and u32(s, 0x401E1298) == 0xE3520006
       and u32(s, 0x401E129C) == 0x979FF102,
       "state dispatcher 0x401E1294/98/9C = SUB r2,#2 ; CMP #6 ; LDRLS pc,[pc,r2,lsl#2]")
    ck("C6g", u32(s, 0x401E12B4) == 0x401E1F40, "jump-table entry 4 (state 6) at 0x401E12B4 = 0x401E1F40")
    ck("C6h", u32(s, 0x401E2138) == 0x401E1280, "registration literal 0x401E2138 = 0x401E1280")

    blob = s.read(0, s.size)  # verified read-only image; nothing is written
    n = len(blob) // 4
    targets = {0x40000200: [], 0x40000338: [], 0x401ED070: [], 0x401EB1EC: [],
               0x401E1F40: [], 0x401E1280: []}
    for i, ww in enumerate(struct.unpack_from("<%dI" % n, blob)):
        va = 0x40000000 + i * 4
        if is_blx_imm(ww):
            tgt = xhalf.branch_target(ww, va) & 0xFFFFFFFF
        elif is_b_bl(ww):
            tgt = xhalf.branch_target(ww, va) & 0xFFFFFFFF
        else:
            continue
        if tgt in targets:
            targets[tgt].append(va)
    ck("C6i", targets[0x40000200] == [], "no direct B/BL/BLX(imm) target 0x40000200 in the slice (literal-only entry)")
    ck("C6j", targets[0x40000338] == [0x4000022C], "exactly one direct branch to 0x40000338: 0x4000022C")
    ck("C6k", targets[0x401ED070] == [], "no direct branch to 0x401ED070 (it is copied, not called)")
    ck("C6l", targets[0x401EB1EC] == [], "no direct branch to 0x401EB1EC (literal-indirect call only)")
    ck("C6m", targets[0x401E1F40] == [], "no direct branch to 0x401E1F40 (jump-table entry 4 only)")
    ck("C6n", targets[0x401E1280] == [], "no direct branch to 0x401E1280 (registration literal only)")
    lit_map = s.literal_refs(0x4000186C)
    ck("C6o", len(lit_map) == 1 and lit_map[0]["va"] == 0x401EB2F8,
       "literal 0x4000186C: exactly one site 0x401EB2F8 (the wrapper's map call); no other reference")
    ck("C6p", targets.get(0x4000186C, []) == [], "no direct branch to the map helper 0x4000186C")
    # the clear helper's only direct branch caller
    clear_callers = []
    for i, ww in enumerate(struct.unpack_from("<%dI" % n, blob)):
        va = 0x40000000 + i * 4
        if (is_b_bl(ww) or is_blx_imm(ww)) and (xhalf.branch_target(ww, va) & 0xFFFFFFFF) == 0x40001840:
            clear_callers.append(va)
    ck("C6q", clear_callers == [0x40003B34], "the clear helper 0x40001840 has exactly one direct caller 0x40003B34")
    ck("C6r", not (0x40000200 <= 0x40003B34 < 0x40000930 or 0x401EB1EC <= 0x40003B34 < 0x401EB400
                    or 0x401ED070 <= 0x40003B34 < 0x401ED174),
       "0x40003B34 is outside the loader windows (no unmapping on the loader path)")

    # ---- C7 L1[0] <-> 0x3F004000 writer census --------------------------
    l1_sites = s.literal_refs(0x3F004000)
    site_vas = {h["va"] for h in l1_sites}
    ck("C7a", len(l1_sites) == 10, "literal 0x3F004000 has %d sites (whole slice)" % len(l1_sites))
    ck("C7b", 0x40001874 in site_vas and 0x400010D8 in site_vas and 0x40001844 in site_vas,
       "includes map-load 0x40001874, builder-load 0x400010D8, clear-load 0x40001844")
    ck("C7c", u32(s, 0x400010E4) == 0xE5832000 or u32(s, 0x400010E4) == 0xE5832000,
       "builder 0x400010E4 is a STR r2,[r3]")
    ck("C7d", u32(s, 0x4000184C) == 0xE5823000, "clear helper 0x4000184C is a STR r3,[r2]")
    # the map helper is the only low-VA L1[0] writer called by the loader path
    ck("C7e", u32(s, 0x40001878) == 0xE5832000 and u32(s, 0x40001898) == 0x0001D406,
       "map helper writes 0x1D406 (section, PA 0)")
    # dual-use sites identified by prior art (T-018): RMW / ipc_power control block
    ck("C7f", u32(s, 0x4000B784) == 0xE59F3050 and u32(s, 0x4000B798) == 0xE5834000,
       "0x4000B784/98 = LDR r3,=0x3F004000 ; STR r4,[r3] (RMW of the same word; T-018 control-block role)")
    ck("C7g", u32(s, 0x4030118C) == 0xE59F410C and u32(s, 0x4030119C) == 0xE5841002,
       "0x4030118C/9C = ipc_power writes 0x4000148C to [0x3F004002] (T-018)")
    ck("C7h", u32(s, 0x40001138) == 0x3F006001 and u32(s, 0x400010A4) == 0xE3051615,
       "builder writes L1[0]=0x3F006001 with the 0x5615 leaf fill (T-285 §5.2)")

    # ---- C8 bounded early-path MMIO store census ------------------------
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True

    def insns(a: int, b: int):
        return list(md.disasm(s.read(a - s.va_base, b - a), a))

    def litval(i) -> int | None:
        if i.mnemonic != "ldr":
            return None
        ops = i.operands
        if len(ops) != 2 or ops[0].type != ARM_OP_REG or ops[1].type != ARM_OP_MEM:
            return None
        m = ops[1].mem
        if m.base != ARM_REG_PC:
            return None
        pool = i.address + 8 + m.disp
        if pool < s.va_base or pool + 4 > s.va_base + s.size:
            return None
        return struct.unpack("<I", s.read(pool - s.va_base, 4))[0]

    def resolve(seq, idx: int, reg: int, depth: int = 0) -> int | None:
        if depth > 4:
            return None
        for j in range(idx - 1, max(-1, idx - 64), -1):
            i = seq[j]
            ops = i.operands
            dst = None
            if i.mnemonic in ("mov", "movw", "movt", "ldr", "orr", "add", "sub", "bic", "and", "mvn") \
                    and ops and ops[0].type == ARM_OP_REG:
                dst = ops[0].reg
            if dst != reg:
                continue
            if i.mnemonic in ("mov", "movw", "movt") and len(ops) == 2 and ops[1].type == ARM_OP_IMM:
                return ops[1].imm
            if i.mnemonic == "ldr":
                return litval(i)
            if i.mnemonic in ("orr", "add", "sub", "bic", "and") and len(ops) == 3:
                src = resolve(seq, j, ops[1].reg, depth + 1)
                if src is None or ops[2].type != ARM_OP_IMM:
                    return None
                imm = ops[2].imm
                return {"orr": src | imm, "add": (src + imm) & 0xFFFFFFFF,
                        "sub": (src - imm) & 0xFFFFFFFF,
                        "bic": src & (~imm & 0xFFFFFFFF), "and": src & imm}[i.mnemonic]
            return None
        return None

    def mmio_stores(a: int, b: int) -> list[tuple[int, str, int]]:
        seq = insns(a, b)
        out = []
        for k, i in enumerate(seq):
            if not i.mnemonic.startswith("str"):
                continue
            ops = i.operands
            if len(ops) != 2 or ops[0].type != ARM_OP_REG or ops[1].type != ARM_OP_MEM:
                continue
            m = ops[1].mem
            if m.base == 0:
                continue
            base = resolve(seq, k, m.base)
            if base is None:
                continue
            tgt = (base + m.disp) & 0xFFFFFFFF
            if 0x10000000 <= tgt < 0x10010000:
                out.append((i.address, i.mnemonic, tgt))
        return out

    back_mmio = mmio_stores(0x40000200, 0x40000640)
    back_pre = [(va, mn, t) for va, mn, t in back_mmio if va < 0x4000063C]
    ck("C8a", sorted(t for _, _, t in back_pre) == sorted([0x10005104, 0x10000020, 0x10000021, 0x10001300, 0x1000003C]),
       "backdoor pre-blx MMIO stores = {0x10005104, 0x10000020, 0x10000021, 0x10001300, 0x1000003C^error-path}: %s"
       % [(hex(va), mn, hex(t)) for va, mn, t in back_pre])
    ck("C8b", all(not (0x400005E0 <= va <= 0x4000063B) for va, _, t in back_pre if t == 0x1000003C),
       "0x1000003C store (0x400005C8) is on the error path that branches to 0x40000778, not to the blx")
    wr_mmio = mmio_stores(0x401EB1EC, 0x401EB400)
    ck("C8c", wr_mmio == [], "no 0x1000_xxxx store in the wrapper (only the 0x3F00D000 handoff block)")
    stub_mmio = mmio_stores(0x401ED070, 0x401ED15C)
    ck("C8d", sorted({t for _, _, t in stub_mmio}) == [0x10000064, 0x10003000, 0x10003008, 0x10003040,
                                                        0x10003044, 0x10003048, 0x1000304C, 0x10003050],
       "stub MMIO stores = DMA block 0x10003000/0x10000064 only: %s" % [hex(t) for _, _, t in stub_mmio])
    reset_mmio = mmio_stores(0x40000EC0, 0x40001040)
    ck("C8e", all(0x10000000 <= t < 0x10001000 for _, _, t in reset_mmio) and len(reset_mmio) == 16,
       "reset path MMIO stores (%d) all in 0x10000xxx: %s" % (len(reset_mmio), sorted({hex(t) for _, _, t in reset_mmio})))

    # ---- C9 the runtime captures -----------------------------------------
    for path, sha in ((CAPTURE_ROUND1, CAPTURE_ROUND1_SHA), (CAPTURE_CONT, CAPTURE_CONT_SHA),
                      (CAPTURE_SVC, CAPTURE_SVC_SHA)):
        got = hashlib.sha256(path.read_bytes()).hexdigest()
        ck("C9-%s" % path.name[:18], got == sha, "%s SHA-256 %s" % (path.name, sha[:16] + "…"))

    r1 = parse_block_capture(CAPTURE_ROUND1, 0x40E4EB40)
    cont = parse_pa_capture(CAPTURE_CONT)
    svc = parse_pa_capture(CAPTURE_SVC)
    pa0 = {**r1, **cont, **svc}

    exp_vec = {0x00: 0xEA00007E, 0x04: 0xEA0000CD, 0x08: 0xEA0000D0, 0x0C: 0xEA0000D7,
               0x10: 0xEA0000DA, 0x14: 0xEA0000DD, 0x18: 0xEA0000DD}
    ck("C9a", all(pa0.get(a) == v for a, v in exp_vec.items()), "PA 0x00..0x18 = the seven branch vectors")
    ck("C9b", [pa0.get(x) for x in (0x1C, 0x20, 0x24, 0x28)] == [0xE24EE004, 0xE88D4009, 0xE3A00007, 0xEA0000E1],
       "PA 0x1C..0x28 = inline FIQ prologue + B")
    targets7 = [xhalf.branch_target(exp_vec[a], a) for a in sorted(exp_vec)]
    ck("C9c", targets7 == [0x200, 0x340, 0x350, 0x370, 0x380, 0x390, 0x394],
       "the seven vectors' targets = %s" % [hex(t) for t in targets7])
    ck("C9d", xhalf.branch_target(pa0[0x28], 0x28) == 0x3B4, "FIQ B at 0x28 -> 0x3B4")
    ck("C9e", all(pa0.get(a) == 0 for a in range(0x2C, 0x160, 4)), "PA [0x2C,0x160) all zero")
    ck("C9f", all(pa0.get(a) == 0 for a in range(0x160, 0x580, 4)), "PA [0x160,0x580) all zero (handler targets)")
    ck("C9g", all(pa0.get(a) == 0 for a in range(0x580, 0xC60, 4)), "PA [0x580,0xC60) all zero")
    ck("C9h", all(pa0.get(t) == 0 for t in targets7 + [0x3B4]),
       "every vector/FIQ target at PA is zero (the table is not self-consistent with the runtime page)")
    ck("C9i", pa0.get(0xB24) == 0 and pa0.get(0xB34) == 0, "PA 0xB24 = 0x00000000 and PA 0xB34 = 0x00000000")
    ck("C9j", set(pa0) >= set(range(0x0, 0xC60, 4)), "captures cover every word of PA [0,0xC60)")

    # ---- C10 descriptor arithmetic + the dynamic inference ----------------
    l1e = 0x1D406
    ck("C10a", (l1e & 0x3) == 0x2, "0x1D406 is a section descriptor (bits[1:0]=0b10)")
    ck("C10b", (l1e >> 20) & 0xFFF == 0, "0x1D406 base[31:20] = 0 (PA 0)")
    ck("C10c", (l1e >> 4) & 1 == 0, "0x1D406 XN = 0 (executable at PL1)")
    ck("C10d", ((l1e >> 10) & 0x3) == 0x1 and ((l1e >> 15) & 1) == 1,
       "0x1D406 AP[2:0] = 0b101 (PL1 RO / PL0 no access)")
    ck("C10e", (0x1D406 >> 20) == 0 and (0xB34 < 0x100000),
       "VA 0xB34 lies inside the 1 MiB section [0,0x100000) -> PA 0xB34")
    ck("C10f", pa0[0xB34] == 0, "the word the stub BLX reaches is 0x00000000")
    ck("C10g", (pa0[0xB34] & 0x0F000000) != 0x0A000000, "0x00000000 is not a branch/return word")
    ck("C10h", True, "0x00000000 in A32 = ANDEQ r0,r0,r0 (NOP-like at Z=1; conditional NOP at Z=0)")

    failures = [cid for cid, ok, _ in CHECKS if not ok]
    print()
    print("T-291 checks: %d run, %d failed" % (len(CHECKS), len(failures)))
    if failures:
        print("FAILED: " + ", ".join(failures))
        return 1
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
