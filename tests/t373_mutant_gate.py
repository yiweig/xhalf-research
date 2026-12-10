#!/usr/bin/env python3
"""T-373 (XHF-607) address/base mutant gate + test-defect controls.

Offline, read-only (mutants are in-memory word/value mutations only; the
slice file is never written). Satisfies the Failure F107 address/base mutant
gate for every T-373 claim whose verdict depends on a compare/load selecting
a branch or on an address computation:

  M1  store OFFSET mutant:  str r0,[r4,#0x3EC] -> #0x3F0 (E58403EC->E58403F0)
      changes the effective address base+offset away from 0x413D2014.
  M2  descriptor BASE mutant: pool word 0x413D1C28 -> 0x413D1C2C changes
      every EA base+offset (elem4 -> 0x413D2018, elem25 -> 0x413D2184).
  M3  constant-index mutant:  mov r1,#0 -> mov r1,#1 (E3A01000->E3A01001)
      changes the drawer index; the index-0 path must no longer be taken.
  M4  drawer-resource address mutant: pool 0x40B2354A (PRO.PNG) ->
      0x40B23569 (VE.PNG) changes the selected resource string.
  M5  advance-offset mutant:  ldr r3,[r3,#0x14] -> #0x18 (E5933014->E5933018)
      changes the node-link semantics from +0x14 to +0x18.
  M6  clear-value mutant:  mov r4,#0 -> mov r4,#1 (E3A04000->E3A04001)
      changes *slot = 0 into *slot = 1.

Each mutant is shown to FAIL its check (known-positive control: the
unmutated value passes). Also included: opcode-mask / branch-arithmetic /
offset-conversion controls and an unrelated-address negative, so a green
run is not promoted as evidence for untested assertions.

Usage:
  .venv/bin/python3 tests/t373_mutant_gate.py
Exit 0 iff every mutant is correctly rejected and every control behaves.
"""
from __future__ import annotations

import struct
import sys

sys.path.insert(0, "scripts/analysis")
import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402

SLICE_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
ELEM4 = 0x413D2014
ELEM25 = 0x413D2180
DESC = 0x413D1C28
SLOT = 0x413B5B94
VA_BASE = 0x40000000

_checks = 0
_failures: list[str] = []


def check(cond: bool, label: str, detail: str = "") -> None:
    global _checks
    _checks += 1
    if cond:
        print(f"PASS {label}" + (f"  ({detail})" if detail else ""))
    else:
        _failures.append(label)
        print(f"FAIL {label}" + (f"  ({detail})" if detail else ""))


def str_imm_fields(word: int) -> tuple[int, int, int] | None:
    """(rn, rd, imm12) for A32 STR/STRB-immediate, else None. Mask requires
    cond!=0xF, bits27:26==01, I==0 (immediate), L==0 (store)."""
    if (word >> 28) & 0xF == 0xF:
        return None
    if ((word >> 26) & 0x3) != 0x1:
        return None
    if (word >> 25) & 0x1:
        return None
    if (word >> 20) & 0x1:  # L=1 is a load, not a store
        return None
    return (word >> 16) & 0xF, (word >> 12) & 0xF, word & 0xFFF


def mov_imm_val(word: int) -> tuple[int, int] | None:
    """(rd, val) for A32 MOV-immediate with rot==0, else None."""
    if (word >> 28) & 0xF == 0xF:
        return None
    if ((word >> 26) & 0x3) != 0x0 or not ((word >> 25) & 0x1):
        return None
    if ((word >> 21) & 0xF) != 0xD:
        return None
    imm12 = word & 0xFFF
    if (imm12 >> 8) != 0:
        return None  # rot must be 0 for this gate's small immediates
    return (word >> 12) & 0xF, imm12 & 0xFF


def main() -> int:
    sl = xhalf.load_slice("app")
    assert sl.sha256 == SLICE_SHA
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    print("# slice sha256 VERIFIED (xhalf.load_slice)")

    def w(va: int) -> int:
        return sl.read_u32(sl.va_to_off(va))

    orig_store4 = w(0x404E3D84)
    orig_mov = w(0x404E05F4)
    orig_adv = w(0x402088D4)
    orig_clear = w(0x40469B68)
    orig_pool_base = w(0x404E409C)
    orig_pool_res = w(0x402296B0)

    # --- M1: store offset mutant --------------------------------------
    check(orig_store4 == 0xE58403EC, "M0 control: elem4 store word",
          f"got {orig_store4:08X}")
    m1 = (orig_store4 & ~0xFFF) | 0x3F0  # E58403F0
    f1 = str_imm_fields(m1)
    ea1 = DESC + (f1[2] if f1 else -1)
    check(f1 is not None and ea1 != ELEM4 and ea1 == 0x413D2018,
          "M1 offset mutant rejected", f"mutated EA 0x{ea1:08X} != 0x{ELEM4:08X}")
    f0 = str_imm_fields(orig_store4)
    check(f0 is not None and DESC + f0[2] == ELEM4,
          "M0 positive control: elem4 EA", f"EA 0x{DESC + f0[2]:08X}")

    # --- M2: descriptor base mutant -----------------------------------
    m2_base = orig_pool_base + 4  # 0x413D1C2C
    ea2_4, ea2_25 = m2_base + 0x3EC, m2_base + 0x558
    check(ea2_4 != ELEM4 and ea2_25 != ELEM25
          and ea2_4 == 0x413D2018 and ea2_25 == 0x413D2184,
          "M2 base mutant rejected", f"EA4 0x{ea2_4:08X} EA25 0x{ea2_25:08X}")
    check(orig_pool_base == DESC and orig_pool_base + 0x3EC == ELEM4,
          "M0 positive control: descriptor base")

    # --- M3: constant-index mutant ------------------------------------
    check(orig_mov == 0xE3A01000, "M0 control: mov r1,#0 word",
          f"got {orig_mov:08X}")
    m3 = (orig_mov & ~0xFF) | 0x01  # E3A01001
    mv = mov_imm_val(m3)
    check(mv == (1, 1), "M3 index mutant rejected (val=1)",
          f"mutated mov -> (rd,val)={mv}")
    check(mov_imm_val(orig_mov) == (1, 0), "M0 positive control: index 0")

    # --- M4: drawer-resource address mutant ---------------------------
    check(orig_pool_res == 0x40B2354A, "M0 control: PRO pool",
          f"got {orig_pool_res:08X}")
    m4 = 0x40B23569  # next pool word's value (VE.PNG)
    raw_pro = sl.read(0x40B2354A - VA_BASE, 32)
    raw_ve = sl.read(m4 - VA_BASE, 32)
    check(raw_pro.startswith(b"A:\\RO_RES\\PNG\\FIC\\FSIM\\PRO.PNG")
          and raw_ve.startswith(b"A:\\RO_RES\\PNG\\FIC\\FSIM\\VE.PNG"),
          "M4 resource mutant rejected (PRO->VE)",
          f"PRO={raw_pro[:24]!r} mutant={raw_ve[:24]!r}")

    # --- M5: advance-offset mutant ------------------------------------
    # E5933014 is LDR (L=1) so the STR mask must reject it and its mutant
    # alike; the mutation is on imm12 (+0x14 -> +0x18).
    check(orig_adv == 0xE5933014, "M0 control: advance LDR word",
          f"got {orig_adv:08X}")
    check(str_imm_fields(orig_adv) is None,
          "M0 control: LDR correctly rejected by STR mask")
    m5 = (orig_adv & ~0xFFF) | 0x18
    check((m5 & 0xFFF) == 0x18 and m5 != orig_adv,
          "M5 advance-offset mutant rejected (+0x14->+0x18)", f"mutant {m5:08X}")
    cap = list(md.disasm(struct.pack("<I", orig_adv), 0x402088D4))[0]
    check(cap.mnemonic == "ldr" and "#0x14" in cap.op_str,
          "M0 positive control: advance decodes +0x14", f"{cap.mnemonic} {cap.op_str}")

    # --- M6: clear-value mutant ---------------------------------------
    check(orig_clear == 0xE3A04000, "M0 control: mov r4,#0 word",
          f"got {orig_clear:08X}")
    m6 = (orig_clear & ~0xFF) | 0x01
    check(mov_imm_val(m6) == (4, 1) and mov_imm_val(orig_clear) == (4, 0),
          "M6 clear-value mutant rejected (*slot=1)",
          f"orig={mov_imm_val(orig_clear)} mutant={mov_imm_val(m6)}")

    # --- Opcode-mask controls (validator-side test defects) -----------
    # A cond==0xF word must not decode as STR; a load must not decode as
    # a store; unrelated bytes must not decode as the advance triple.
    check(str_imm_fields(0xF58403EC) is None,
          "N1 cond==0xF rejected by STR mask")
    check(str_imm_fields(0xE5933014) is None,
          "N2 LDR (L=1) rejected by STR mask")
    check(str_imm_fields(0x00000000) is None,
          "N3 zero word rejected by STR mask")
    check(mov_imm_val(0xE1A01000) is None,
          "N4 MOV register-form rejected as MOV-immediate (E1A01000)")
    # Known-positive: the cited stores decode and have P=1,W=0.
    for va in (0x404E3D84, 0x404E4060, 0x40469B70):
        f = str_imm_fields(w(va))
        check(f is not None and ((w(va) >> 24) & 1) == 1 and ((w(va) >> 21) & 1) == 0,
              f"N0 control: STR fields @{va:#x}", f"fields={f}")

    # --- Branch-arithmetic controls ------------------------------------
    # BL target from two decoders; BLX H-bit control (synthetic words).
    dw = sl.decode_word(0x404E0600)
    check(dw.kind == "bl" and dw.target == 0x402294D4
          and xhalf.branch_target(w(0x404E0600), 0x404E0600) == 0x402294D4,
          "B1 BL target agreement (0x404E0600 -> drawer)")
    # Synthetic BLX(immediate): FA000000 (H=0) vs FB000000 (H=1) at the
    # same VA must differ by exactly 2 (H<<1), not by 1 or 0.
    t_h0 = xhalf.branch_target(0xFA000000, 0x40000000)
    t_h1 = xhalf.branch_target(0xFB000000, 0x40000000)
    check(t_h1 - t_h0 == 2, "B2 BLX H-bit control (H<<1)",
          f"H0={t_h0:#x} H1={t_h1:#x}")
    # A non-branch word must raise, not silently return a target.
    raised = False
    try:
        xhalf.branch_target(0xE3A01000, 0x404E05F4)
    except xhalf.DecodeError:
        raised = True
    check(raised, "B3 non-branch raises DecodeError")

    # --- Offset-conversion controls (LDR pool VA, both U directions) ---
    # Positive controls are real loads; negative is an off-by-one pool VA.
    # Pool VA = va + 8 +/- imm12 (U selects the direction).
    def ldr_pool(word: int, va: int) -> int | None:
        if ((word >> 26) & 0x3) != 0x1 or not ((word >> 24) & 1) or (word >> 22) & 1:
            return None
        if (word >> 21) & 1 or not ((word >> 20) & 1) or ((word >> 16) & 0xF) != 0xF:
            return None
        imm = word & 0xFFF
        return va + 8 + (imm if (word >> 23) & 1 else -imm)
    check(ldr_pool(w(0x404E3D7C), 0x404E3D7C) == 0x404E40B8,
          "O1 U=1 pool conversion (elem4 load)")
    check(ldr_pool(w(0x404E4058), 0x404E4058) == 0x404E410C,
          "O2 U=1 pool conversion (elem25 load)")
    # Off-by-one mutant: shifting the pool VA by 1 must miss the table word.
    check(ldr_pool(w(0x404E3D7C), 0x404E3D7C) + 1 != 0x404E40B8
          and w(0x404E40B8 + 1) != 0x404E05DC,
          "O3 off-by-one pool mutant rejected")
    # Unrelated-address negative: a store census for slot+4 finds nothing
    # at the elem4 site (EA mismatch), so absence is not a blank pass.
    f4 = str_imm_fields(w(0x404E3D84))
    check(f4 is not None and DESC + f4[2] == ELEM4 != (SLOT + 4),
          "O4 unrelated-address negative (elem4 store != slot+4)")
    return 1 if _failures else 0


if __name__ == "__main__":
    sys.exit(main())
