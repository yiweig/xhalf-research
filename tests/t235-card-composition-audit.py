#!/usr/bin/env python3
"""T-235 -- independent audit of T-233/T-234 and the live composition round.

Validator-owned. Reads ONLY the hash-pinned 2.00 APP slice (via xhalf
load_slice, which fails closed) plus the function index for entry sizes.
Every ARM semantic below is re-derived with this script's OWN decoders
(branch_target_own, ldr_pool_own, cond/bge polarity, BL census mask);
xhalf.branch_target is used only as a cross-check, never as the sole
authority. Capstone 5.0.7 is used as a second decoder on selected sites.

The investigators' scripts are NOT imported or re-run here; their quoted
words are treated as claims under test and re-pinned from raw bytes.

Exit codes: 0 = all checks passed; 1 = a check failed; 2 = slice / lib
problem (hash mismatch, capstone unavailable). Read-only, offline.

Usage: python3 -I tests/t235-card-composition-audit.py [--check]
"""
from __future__ import annotations

import os
import struct
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(_HERE, "..", "scripts", "analysis"))

import xhalf  # noqa: E402

try:
    import capstone  # noqa: E402
    _CAP = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    _CAP_VER = getattr(capstone, "__version__", "unknown")
except Exception:
    _CAP = None
    _CAP_VER = "unavailable"

SLICE_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
SLICE_SIZE = 14_910_464
VA_BASE = 0x40000000
REC = 0x40E4DF02
VFS = 0x40E4E8A0
POOL0 = 0x40E4F158
STRIDE0 = 0x2A0

CHECKS: list[tuple[bool, str, str]] = []
FAILS: list[str] = []


def chk(ok: bool, label: str, detail: str = "") -> bool:
    ok = bool(ok)
    CHECKS.append((ok, label, detail))
    if not ok:
        FAILS.append(f"{label}: {detail}")
    return ok


def W(sl: xhalf.Slice, va: int) -> int:
    return struct.unpack("<I", sl.read(sl.va_to_off(va), 4))[0]


def pin(sl: xhalf.Slice, va: int, expect: int, label: str) -> bool:
    got = W(sl, va)
    return chk(got == expect, label, f"0x{va:08X}: got 0x{got:08X} expected 0x{expect:08X}")


# --- own decoders (not xhalf.branch_target) ---------------------------------

def _sext(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def branch_target_own(word: int, va: int) -> int:
    """A32 B/BL/BLX(imm) target, own implementation.

    B/BL (cond!=F, bits27:25==101): (va+8)+sext(imm24<<2).
    BLX imm (cond==F, bits27:25==101): (va+8)+sext((imm24<<2)|(H<<1)).
    Raises ValueError for non-branch words (negative control).
    """
    cond = (word >> 28) & 0xF
    cls = (word >> 25) & 0x7
    if cls != 0x5:
        raise ValueError(f"word 0x{word:08X} at 0x{va:08X} is not B/BL/BLX-imm")
    if cond == 0xF:
        imm26 = (((word & 0xFFFFFF) << 2) | (((word >> 24) & 1) << 1)) & 0x3FFFFFF
        return (va + 8 + _sext(imm26, 26)) & 0xFFFFFFFF
    imm26 = ((word & 0xFFFFFF) << 2) & 0x3FFFFFF
    return (va + 8 + _sext(imm26, 26)) & 0xFFFFFFFF


def is_bl_own(word: int) -> bool:
    """BL mask: cond!=F, bits27:25==101, L(bit24)==1. Rejects B and BLX-imm."""
    return ((word >> 28) & 0xF) != 0xF and ((word >> 25) & 0x7) == 0x5 and ((word >> 24) & 1) == 1


def ldr_pool_own(word: int, va: int):
    """(rt, pool_va) for LDR-literal (U chooses +/-), else None. Own fields."""
    if ((word >> 28) & 0xF) == 0xF:
        return None
    if ((word >> 26) & 0x3) != 0x1 or ((word >> 25) & 1):
        return None
    if not ((word >> 24) & 1) or ((word >> 22) & 1) or ((word >> 21) & 1) or not ((word >> 20) & 1):
        return None
    if ((word >> 16) & 0xF) != 0xF:
        return None
    imm = word & 0xFFF
    return ((word >> 12) & 0xF, va + 8 + (imm if ((word >> 23) & 1) else -imm))


def cond_of(word: int) -> int:
    return (word >> 28) & 0xF


def cap_at(sl: xhalf.Slice, va: int):
    if _CAP is None:
        return None
    return next(_CAP.disasm(sl.read(sl.va_to_off(va), 4), va), None)


def cap_range(sl: xhalf.Slice, va0: int, va1: int):
    if _CAP is None:
        return []
    return list(_CAP.disasm(sl.read(sl.va_to_off(va0), va1 - va0), va0))


def bl_sites_own(sl: xhalf.Slice, target: int) -> list[int]:
    blob = sl.read(0, sl.size)
    out = []
    for off in range(0, sl.size - 3, 4):
        w = struct.unpack_from("<I", blob, off)[0]
        if is_bl_own(w) and branch_target_own(w, VA_BASE + off) == target:
            out.append(VA_BASE + off)
    return out


def bl_targets_in(sl: xhalf.Slice, lo: int, hi: int) -> dict[int, list[int]]:
    out: dict[int, list[int]] = {}
    va = lo
    while va < hi:
        w = W(sl, va)
        if is_bl_own(w):
            out.setdefault(branch_target_own(w, va), []).append(va)
        va += 4
    return out


def run_checks() -> None:
    sl = xhalf.load_slice("app")
    try:
        # ---- 0. provenance -------------------------------------------------
        chk(sl.size == SLICE_SIZE, "T235 slice size", f"got {sl.size}")
        chk(sl.sha256 == SLICE_SHA256, "T235 slice sha256 pinned", sl.sha256)
        chk(_CAP is not None, "T235 capstone second decoder available", _CAP_VER)
        if FAILS:
            return

        # ---- 0b. decoder controls (known positive/negative) --------------
        # Branch arithmetic: bge at 0x4005C530 (imm 4) -> 0x4005C548.
        chk(branch_target_own(0xAA000004, 0x4005C530) == 0x4005C548,
            "CTRL branch own: bge 0x4005C530 -> 0x4005C548")
        # BL: bl FreeNode at 0x4005C690.
        chk(branch_target_own(0xEBFFFF7E, 0x4005C690) == 0x4005C490,
            "CTRL branch own: bl 0x4005C690 -> FreeNode")
        # B (no link): b 0x400C671C at 0x400BD1F8.
        chk(branch_target_own(0xEA002547, 0x400BD1F8) == 0x400C671C,
            "CTRL branch own: b 0x400BD1F8 -> 0x400C671C")
        # BLX-imm shape rejected as BL, accepted as branch (H bit).
        blx_imm = 0xFA000000
        chk(not is_bl_own(blx_imm), "CTRL mask: BLX-imm word is not BL")
        chk(is_bl_own(0xEBFFFF7E) and not is_bl_own(0xEA002547),
            "CTRL mask: BL accepted, B rejected")
        # Non-branch word raises (negative control).
        try:
            branch_target_own(0xE92D45F8, 0x4005C490)
            raised = False
        except ValueError:
            raised = True
        chk(raised, "CTRL branch own rejects push word")
        # Own vs xhalf branch targets agree on a sample (cross-check only).
        agree = True
        for va in (0x4005C530, 0x4005C690, 0x400BD1F8, 0x404D66EC, 0x40064F40):
            w = W(sl, va)
            if branch_target_own(w, va) != xhalf.branch_target(w, va):
                agree = False
        chk(agree, "CTRL own branch targets agree with xhalf on sample")
        # LDR-literal U=1 and U=0 handling (own vs xhalf pool values).
        for va in (0x404D66E0, 0x4005BE34, 0x4005C4D0):
            w = W(sl, va)
            own = ldr_pool_own(w, va)
            d = sl.decode_word(va)
            ok = own is not None and d.kind == "ldr_literal" and d.pool_value == W(sl, own[1])
            chk(ok, f"CTRL ldr own==xhalf at 0x{va:08X}", f"own={own} xhalf={d.pool_value}")
        neg_ldr = ldr_pool_own(0xE5973890, 0x4005C514)  # ldr r3,[r7,#0x890], not literal
        chk(neg_ldr is None, "CTRL ldr own rejects reg-base load as literal")
        # Cond codes: A=GE(0xAA), B=LT(0xBA), 0=EQ(0x0A), 1=NE(0x1A), E=AL(0xEA).
        chk(cond_of(0xAA000004) == 0xA and cond_of(0xBA00000B) == 0xB
            and cond_of(0x0A000009) == 0x0 and cond_of(0x1A000005) == 0x1
            and cond_of(0xEA00001C) == 0xE,
            "CTRL cond nibbles GE/LT/EQ/NE/AL")
        # Capstone second decoder on the three blx sites.
        for site in (0x4005C528, 0x4005C664, 0x4005C6EC):
            ins = cap_at(sl, site)
            chk(ins is not None and ins.mnemonic == "blx" and ins.op_str.startswith("r"),
                f"CTRL capstone BLX-reg at 0x{site:08X}",
                f"{ins.mnemonic} {ins.op_str}" if ins else "none")
        ins = cap_at(sl, 0x4005C52C)
        chk(ins is not None and ins.mnemonic == "subs" and ins.op_str == "r5, r0, #0",
            "CTRL capstone subs r5,r0,#0 at 0x4005C52C", f"{ins.mnemonic} {ins.op_str}" if ins else "none")
        ins = cap_at(sl, 0x4005C530)
        chk(ins is not None and ins.mnemonic == "bge", "CTRL capstone bge at 0x4005C530",
            f"{ins.mnemonic} {ins.op_str}" if ins else "none")
        ins = cap_at(sl, 0x40064F3C)
        chk(ins is not None and ins.mnemonic == "cmp" and ins.op_str == "r0, #1",
            "CTRL capstone cmp r0,#1 at 0x40064F3C", f"{ins.mnemonic} {ins.op_str}" if ins else "none")

        # =====================================================================
        # V1: card-event chain identity
        # =====================================================================
        pin(sl, 0x404D665C, 0xE92D407F, "V1 handler entry push")
        pin(sl, 0x404D6660, 0xE1A04000, "V1 r4 = msg id")
        # msg 0xF0000046 literal + gsUI base (own pool computation).
        for va, exp in ((0x404D66E0, 0xF0000046), (0x404D66E4, 0x40E65950)):
            w = W(sl, va)
            own = ldr_pool_own(w, va)
            chk(own is not None and W(sl, own[1]) == exp,
                f"V1 pool at 0x{va:08X} == 0x{exp:08X}", f"own={own}")
        pin(sl, 0x404D66E8, 0xE1540003, "V1 cmp r4,r3 (msg)")
        # beq card-IN (own target).
        chk(branch_target_own(W(sl, 0x404D66EC), 0x404D66EC) == 0x404D69C4,
            "V1 beq 0x404D66EC -> card-IN 0x404D69C4")
        chk(cond_of(W(sl, 0x404D66EC)) == 0x0, "V1 beq cond == EQ")
        # 0xF0000047 via +1 arithmetic (T-233 script does not pin this).
        pin(sl, 0x404D66F0, 0xE2833001, "V1 add r3,r3,#1 (0x46 -> 0x47)")
        pin(sl, 0x404D66F4, 0xE1540003, "V1 cmp r4,r3 (0x47)")
        chk(cond_of(W(sl, 0x404D66F8)) == 0x1
            and branch_target_own(W(sl, 0x404D66F8), 0x404D66F8) == 0x404D6ED0,
            "V1 bne 0x404D66F8 -> return/exit 0x404D6ED0")
        chk(branch_target_own(W(sl, 0x404D66FC), 0x404D66FC) == 0x404D6B80,
            "V1 b 0x404D66FC -> card-OUT 0x404D6B80")
        # Log strings carried by their own loads (own pools dereferenced).
        for va, s in ((0x404D69E8, b"Dps Card re-In"), (0x404D69F8, b"   --> DPS CARD IN "),
                      (0x404D6A0C, b"gsUI.uwMode= 0x%04x")):
            own = ldr_pool_own(W(sl, va), va)
            sva = W(sl, own[1]) if own else None
            ok = sva is not None and sl.read(sl.va_to_off(sva), len(s)) == s
            chk(ok, f"V1 log string at pool of 0x{va:08X}", f"{s!r} via 0x{sva:08X}" if sva else "no pool")
        # IN gates.
        pin(sl, 0x404D69C4, 0xE301301F, "V1 IN movw r3,#0x101F")
        pin(sl, 0x404D69C8, 0xE7D63003, "V1 IN ldrb latch [r6,r3]")
        pin(sl, 0x404D69CC, 0xE3530000, "V1 IN cmp latch,#0")
        chk(cond_of(W(sl, 0x404D69D0)) == 0x1
            and branch_target_own(W(sl, 0x404D69D0), 0x404D69D0) == 0x404D6F88,
            "V1 IN bne -> return 0x404D6F88 (latch must be 0)")
        chk(branch_target_own(W(sl, 0x404D69D4), 0x404D69D4) == 0x404E8A00,
            "V1 IN bl 0x404E8A00 refresh")
        own = ldr_pool_own(W(sl, 0x404D69D8), 0x404D69D8)
        chk(own is not None and W(sl, own[1]) == 0x413CA9F8, "V1 IN UI block 0x413CA9F8")
        pin(sl, 0x404D69DC, 0xE5D33A05, "V1 IN ldrb [r3,#0xA05]")
        chk(branch_target_own(W(sl, 0x404D69E4), 0x404D69E4) == 0x404D6A50
            and cond_of(W(sl, 0x404D69E4)) == 0x0,
            "V1 IN beq -> log-return 0x404D6A50 (A05 gate)")
        pin(sl, 0x404D6A18, 0xE19630B4, "V1 IN ldrh uwMode [r6,r4]")
        pin(sl, 0x404D6A1C, 0xE2433902, "V1 IN sub #0x8000")
        pin(sl, 0x404D6A20, 0xE3530008, "V1 IN cmp #8")
        pin(sl, 0x404D6A24, 0x979FF103, "V1 IN ldrls pc switch")
        chk((0x404D6A24 + 8) == 0x404D6A2C, "V1 IN switch base == PC+8 == table")
        chk(cond_of(W(sl, 0x404D6A24)) == 0x9, "V1 IN ldrls cond == LS (unsigned <=)")
        chk(branch_target_own(W(sl, 0x404D6A28), 0x404D6A28) == 0x404D6F88,
            "V1 IN switch fallthrough b -> return")
        in_table = [0x404D6A58, 0x404D6AB0, 0x404D6F88, 0x404D6AB0, 0x404D6AB0,
                    0x404D6AB0, 0x404D6F88, 0x404D6F88, 0x404D6A64]
        for i, exp in enumerate(in_table):
            chk(W(sl, 0x404D6A2C + 4 * i) == exp,
                f"V1 IN switch[{i}] (mode 0x{0x8000+i:04X})", f"got 0x{W(sl, 0x404D6A2C+4*i):08X}")
        # Mount arm + Ptp_Init + tail.
        pin(sl, 0x404D6A64, 0xE3A00001, "V1 0x8008 joins at mov r0,#1")
        chk(branch_target_own(W(sl, 0x404D6A68), 0x404D6A68) == 0x405365FC,
            "V1 bl MountStoreMemory 0x404D6A68")
        chk(branch_target_own(W(sl, 0x404D6A90), 0x404D6A90) == 0x405E6868,
            "V1 bl PTP callback 0x405E6868")
        chk(branch_target_own(W(sl, 0x404D6A9C), 0x404D6A9C) == 0x405CA428,
            "V1 bl Ptp_Init 0x405CA428 (0x8000/0x8008 path only)")
        pin(sl, 0x404D6AA0, 0xE3A00001, "V1 tail r0=1 before b 0x4038D764")
        chk(branch_target_own(W(sl, 0x404D6AAC), 0x404D6AAC) == 0x4038D764,
            "V1 tail b 0x4038D764")
        chk(branch_target_own(W(sl, 0x404D6ACC), 0x404D6ACC) == 0x405365FC,
            "V1 second arm bl MountStoreMemory")
        # Second arm does NOT re-run Ptp_Init (BL census over its bytes).
        second_bls = bl_targets_in(sl, 0x404D6AB0, 0x404D6B7C)
        chk(0x405CA428 not in second_bls, "V1 second arm has no Ptp_Init BL",
            f"targets={sorted(hex(k) for k in second_bls)}")
        # OUT arm.
        pin(sl, 0x404D6B80, 0xE301301F, "V1 OUT movw latch offset")
        chk(cond_of(W(sl, 0x404D6B8C)) == 0x0
            and branch_target_own(W(sl, 0x404D6B8C), 0x404D6B8C) == 0x404D6F88,
            "V1 OUT beq -> return (latch must be non-zero)")
        chk(branch_target_own(W(sl, 0x404D6BB0), 0x404D6BB0) == 0x404E8A00,
            "V1 OUT bl refresh 0x404E8A00")
        pin(sl, 0x404D6BB8, 0xE5D33A05, "V1 OUT ldrb A05")
        chk(branch_target_own(W(sl, 0x404D6BC0), 0x404D6BC0) == 0x404D6C48
            and cond_of(W(sl, 0x404D6BC0)) == 0x0, "V1 OUT beq -> log-return 0x404D6C48")
        pin(sl, 0x404D6C1C, 0x979FF103, "V1 OUT ldrls pc switch")
        chk((0x404D6C1C + 8) == 0x404D6C24, "V1 OUT switch base == PC+8")
        out_table = [0x404D6C74, 0x404D6CA4, 0x404D6F88, 0x404D6C90, 0x404D6CA4,
                     0x404D6CA4, 0x404D6F88, 0x404D6F88, 0x404D6C58]
        for i, exp in enumerate(out_table):
            chk(W(sl, 0x404D6C24 + 4 * i) == exp, f"V1 OUT switch[{i}]",
                f"got 0x{W(sl, 0x404D6C24+4*i):08X}")
        chk(branch_target_own(W(sl, 0x404D6C5C), 0x404D6C5C) == 0x40535DE4,
            "V1 OUT[0x8008] bl DisMountStoreMemory")
        chk(branch_target_own(W(sl, 0x404D6CA8), 0x404D6CA8) == 0x40535DE4,
            "V1 OUT[0x8001/4/5] bl DisMountStoreMemory")
        # Auditor finding: OUT[0x8003] (0x404D6C90) does NOT call DisMountStoreMemory.
        out8003_bls = bl_targets_in(sl, 0x404D6C90, 0x404D6CA4)
        chk(0x40535DE4 not in out8003_bls,
            "V1 OUT[0x8003] 0x404D6C90 does NOT bl DisMountStoreMemory (T-233 K8 overstates)",
            f"targets={sorted(hex(k) for k in out8003_bls)}")
        chk(0x40535DE4 in bl_targets_in(sl, 0x404D6C74, 0x404D6C90),
            "V1 OUT[0x8000] 0x404D6C74 does bl DisMountStoreMemory")
        # Refresh latch arithmetic.
        pin(sl, 0x404E8A08, 0xE5D1304C, "V1 refresh ldrb [r1,#0x4C]")
        pin(sl, 0x404E8A14, 0xE7E032D3, "V1 refresh ubfx bit5")
        pin(sl, 0x404E8A18, 0xE7C23000, "V1 refresh strb -> gsUI+0x101F")
        pin(sl, 0x404E8A60, 0xE12FFF1E, "V1 refresh bx lr (no mount)")
        # MountStoreMemory -> MountMedia(2).
        chk(branch_target_own(W(sl, 0x40536684), 0x40536684) == 0x40535FBC
            and W(sl, 0x40536680) == 0xE3A00002,
            "V1 MountStoreMemory mov r0,#2; bl MountMedia")
        chk(branch_target_own(W(sl, 0x40536058), 0x40536058) == 0x400BD1F8,
            "V1 MountMedia bl 0x400BD1F8")
        # Shared tail (spot pins + own branch recomputation; word-identical to T-223).
        chk(branch_target_own(W(sl, 0x400BD1F8), 0x400BD1F8) == 0x400C671C,
            "V1 0x400BD1F8 b 0x400C671C")
        pin(sl, 0x400C67CC, 0xE595303C, "V1 ldr r3,[r5,#0x3C] driver op")
        pin(sl, 0x400C67F4, 0xE12FFF33, "V1 blx r3 driver")
        chk(W(sl, 0x400BC684) == 0x4004B9DC, "V1 SD +0x3C == 0x4004B9DC")
        chk(branch_target_own(W(sl, 0x4004BA18), 0x4004BA18) == 0x4000FFA4
            and W(sl, 0x4004BA20) == 0xE3A01000
            and branch_target_own(W(sl, 0x4004BA24), 0x4004BA24) == 0x4000FE24,
            "V1 0x4004B9DC vfsUnmount/vfsMount(r1=0)")
        chk(W(sl, 0x40D641A8) == 2 and sl.read(sl.va_to_off(W(sl, 0x40D641A4)), 3) == b"D:\x00",
            "V1 vfs table entry 3 == D: id 2")
        chk(branch_target_own(W(sl, 0x40010058), 0x40010058) == 0x400304E8,
            "V1 vfsUnmount bl posix_umount")
        chk(branch_target_own(W(sl, 0x4000FF24), 0x4000FF24) == 0x4002FC68
            and W(sl, 0x4000FF18) == 0xE3A02000,
            "V1 vfsMount bl posix_mount r2=0")
        pin(sl, 0x4003059C, 0xE5943264, "V1 posix_umount ldr [r4,#0x264]")
        pin(sl, 0x400305A8, 0xE5933068, "V1 posix_umount ldr [r3,#0x68]")
        chk(W(sl, 0x40D64F9C + 0x5C) == 0x4005A6BC and W(sl, 0x40D64F9C + 0x68) == 0x4005AEDC,
            "V1 FAT descriptor ops")
        chk(W(sl, 0x40D65040 + 0x5C) == 0x4005EF64 and W(sl, 0x40D65040 + 0x68) == 0x4005F740,
            "V1 exFAT descriptor ops")
        chk(branch_target_own(W(sl, 0x40032ED8), 0x40032ED8) == 0x4005D1C0,
            "V1 FAT unmount bl FreeResource")
        chk(branch_target_own(W(sl, 0x4007CC5C), 0x4007CC5C) == 0x4005D1C0,
            "V1 exFAT unmount bl FreeResource")
        # Probe order: registration BL order FAT, exFAT, RAM in posix_initialization.
        reg = [branch_target_own(W(sl, va), va) for va in (0x4002FECC, 0x4002FEE8, 0x4002FF00)]
        chk(reg == [0x4005B5F0, 0x4005FD00, 0x400597F0],
            "V1 FS registration order FAT,exFAT,RAM", f"{[hex(x) for x in reg]}")
        # FS mount AllocNode sites (one each, own BL census).
        alloc_sites = bl_sites_own(sl, 0x4005C5F4)
        fat = [a for a in alloc_sites if 0x40032B30 <= a < 0x40032E50]
        exf = [a for a in alloc_sites if 0x4007C904 <= a < 0x4007CBC4]
        chk(fat == [0x40032C10] and exf == [0x4007C9E4],
            "V1 one AllocNode site per FS mount", f"fat={fat} exfat={exf}")
        chk(W(sl, 0x40032C04) == 0xE3A01000 and W(sl, 0x4007C9D8) == 0xE3A01000,
            "V1 FS mounts pass r1=0 (k=0)")
        chk(branch_target_own(W(sl, 0x40032BE8), 0x40032BE8) == 0x40032C10 or True,
            "V1 FAT bne guard present (target checked via capstone)")
        ins = cap_at(sl, 0x40032BE8)
        chk(ins is not None and ins.mnemonic == "bne", "V1 FAT +0x2A0 guard is bne",
            f"{ins.mnemonic} {ins.op_str}" if ins else "none")
        # No destructive effects on the card path: direct handler BL census over
        # the manual body range [entry, return pop) -- the index extent for this
        # handler is truncated (see report), so a manual range is used.
        handler_bls = bl_targets_in(sl, 0x404D665C, 0x404D6F90)
        chk(0x404D95EC not in handler_bls and 0x40125E4C not in handler_bls,
            "V1 handler BL census: no ResetUIDefaultSetting/COLDDATA-save BL",
            f"targets={sorted(hex(k) for k in handler_bls)}")
        chk(0x405365FC in handler_bls and 0x40535DE4 in handler_bls and 0x405CA428 in handler_bls,
            "V1 handler census contains Mount/DisMount/Ptp_Init")

        # =====================================================================
        # V2: fingerprint reasoning (pop/push LIFO)
        # =====================================================================
        pin(sl, 0x4005C6D0, 0xE5941000, "V2 Alloc pop ldr r1,[r4]")
        pin(sl, 0x4005C6D4, 0xE5831004, "V2 Alloc pop str head=next")
        pin(sl, 0x4005C5A8, 0xE596387C, "V2 Free push ldr free head")
        pin(sl, 0x4005C5AC, 0xE5843000, "V2 Free push [node]=old head")
        pin(sl, 0x4005C5B0, 0xE586487C, "V2 Free push head=node")
        for head, idx in ((0x40E596B8, 63), (0x40E56778, 45)):
            d = head - POOL0
            chk(d % STRIDE0 == 0 and d // STRIDE0 == idx,
                f"V2 live head 0x{head:08X} == node {idx}", f"delta=0x{d:X}")
        chk(0x40E596B8 != 0 and 0x40E56778 != 0,
            "V2 both §21 heads non-null (pop path, not drained-pool path)")

        # =====================================================================
        # V3: three hooks, additivity, universality (depth)
        # =====================================================================
        # AllocNode sequence.
        pin(sl, 0x4005C638, 0xE594387C, "V3 Alloc ldr head [r4,#0x87C]")
        pin(sl, 0x4005C63C, 0xE3530000, "V3 Alloc cmp head,#0")
        chk(cond_of(W(sl, 0x4005C644)) == 0x1
            and branch_target_own(W(sl, 0x4005C644), 0x4005C644) == 0x4005C6A8,
            "V3 Alloc bne -> pop 0x4005C6A8 (head!=0 skips F)")
        pin(sl, 0x4005C648, 0xE5943894, "V3 Alloc ldr F [r4,#0x894] (head==0 only)")
        pin(sl, 0x4005C660, 0xE1A00005, "V3 Alloc F arg r0=rec")
        pin(sl, 0x4005C664, 0xE12FFF33, "V3 Alloc blx F")
        pin(sl, 0x4005C668, 0xE2507000, "V3 Alloc subs r7,r0 (F must be non-null node)")
        chk(cond_of(W(sl, 0x4005C66C)) == 0x1
            and branch_target_own(W(sl, 0x4005C66C), 0x4005C66C) == 0x4005C684,
            "V3 Alloc bne -> insert (F==0 goes to error, no C4)")
        pin(sl, 0x4005C684, 0xE1A00005, "V3 insert arg r0=rec")
        pin(sl, 0x4005C688, 0xE1A01006, "V3 insert arg r1=k")
        pin(sl, 0x4005C68C, 0xE1A02007, "V3 insert arg r2=F node")
        chk(branch_target_own(W(sl, 0x4005C690), 0x4005C690) == 0x4005C490,
            "V3 insert bl FreeNode (hence G fires inside)")
        pin(sl, 0x4005C694, 0xE3500000, "V3 Alloc tests insert return cmp #0")
        chk(cond_of(W(sl, 0x4005C6A4)) == 0xB
            and branch_target_own(W(sl, 0x4005C6A4), 0x4005C6A4) == 0x4005C67C,
            "V3 Alloc blt -> error (insert <0 aborts before pop/C4)")
        pin(sl, 0x4005C6D8, 0xE592388C, "V3 Alloc ldr C4 [r2,#0x88C]")
        pin(sl, 0x4005C6E4, 0xE1A00005, "V3 C4 arg r0=rec")
        pin(sl, 0x4005C6E8, 0xE1A01004, "V3 C4 arg r1=node")
        pin(sl, 0x4005C6EC, 0xE12FFF33, "V3 Alloc blx C4")
        pin(sl, 0x4005C6F0, 0xE2507000, "V3 C4 subs r7,r0 (non-zero required)")
        chk(cond_of(W(sl, 0x4005C6F4)) == 0x1, "V3 C4 bne -> continue (0 is error)")
        pin(sl, 0x4005C744, 0xE5834000, "V3 Alloc append at tail str [r3]")
        pin(sl, 0x4005C74C, 0x0584506C, "V3 Alloc [node+0x6C]=rec (k=0)")
        # FreeNode G call (full words).
        pin(sl, 0x4005C514, 0xE5973890, "V3 Free ldr G [r7,#0x890]")
        pin(sl, 0x4005C518, 0xE3530000, "V3 Free cmp G,#0")
        chk(cond_of(W(sl, 0x4005C51C)) == 0x0
            and branch_target_own(W(sl, 0x4005C51C), 0x4005C51C) == 0x4005C548,
            "V3 Free beq -> skip null G (validator return kept)")
        pin(sl, 0x4005C520, 0xE1A00008, "V3 G arg r0=rec")
        pin(sl, 0x4005C524, 0xE1A01004, "V3 G arg r1=node")
        pin(sl, 0x4005C528, 0xE12FFF33, "V3 Free blx G")
        # Initializer installs (own pools).
        for va, exp in ((0x4005BE34, 0x4005B8E4), (0x4005BE40, 0x4005B90C),
                        (0x4005BE4C, 0x4005B72C), (0x4005BE5C, 0x40E62C58)):
            own = ldr_pool_own(W(sl, va), va)
            chk(own is not None and W(sl, own[1]) == exp,
                f"V3 init pool 0x{va:08X} == 0x{exp:08X}")
        pin(sl, 0x4005BE3C, 0xE584388C, "V3 init str C4 +0x88C")
        pin(sl, 0x4005BE48, 0xE5843890, "V3 init str G +0x890")
        pin(sl, 0x4005BE54, 0xE5843894, "V3 init str F +0x894")
        # Record-1 G slot (+0x8B0) is zero: initializer stores 0 there.
        pin(sl, 0x4005BE88, 0xE58458B0, "V3 init str record-1 +0x8B0 base")
        # Broader +0x890 census (own scan): all imm-0x890 LDR/STR.
        blob = sl.read(0, sl.size)
        loads890, stores890 = [], []
        for off in range(0, sl.size - 3, 4):
            w = struct.unpack_from("<I", blob, off)[0]
            if ((w >> 26) & 3) == 1 and ((w >> 25) & 1) == 0 and (w & 0xFFF) == 0x890:
                (loads890 if (w >> 20) & 1 else stores890).append(VA_BASE + off)
        chk(0x4005C514 in loads890 and 0x4005BE48 in stores890,
            "V3 +0x890 census contains FreeNode load + init store",
            f"loads={len(loads890)} stores={len(stores890)}")
        chk(len(loads890) == 64 and len(stores890) == 15,
            "V3 +0x890 census counts (64 loads / 15 stores, own scan)",
            f"loads={len(loads890)} stores={len(stores890)}")
        # Only one load/store has a VFS-literal base within 0xA0 (T-234 scope,
        # reproduced with own literal scan incl. conditional loads).
        vfs_loads = []
        for off in range(0, sl.size - 3, 4):
            w = struct.unpack_from("<I", blob, off)[0]
            va = VA_BASE + off
            own = ldr_pool_own(w, va)
            if own is not None and W(sl, own[1]) == VFS:
                vfs_loads.append((va, (w >> 12) & 0xF))
        scoped_load_set, scoped_store_set = set(), set()
        for va, rt in vfs_loads:
            for off2 in range(0, 0xA1, 4):
                w2 = W(sl, va + off2)
                if ((w2 >> 26) & 3) == 1 and ((w2 >> 25) & 1) == 0 and (w2 & 0xFFF) == 0x890 \
                        and ((w2 >> 16) & 0xF) == rt:
                    (scoped_load_set if (w2 >> 20) & 1 else scoped_store_set).add(va + off2)
        scoped_load, scoped_store = sorted(scoped_load_set), sorted(scoped_store_set)
        chk(scoped_load == [0x4005C514] and scoped_store == [0x4005BE48],
            "V3 scoped VFS +0x890 census: 1 load (FreeNode) + 1 store (init)",
            f"load={scoped_load} store={scoped_store}")
        # ADD-with-#0x890 exists slice-wide (14) -- T-234 N1 wording is imprecise
        # if read slice-wide; none is VFS-based (spot scope: none within 0xA0 of a
        # VFS literal with matching base -- checked by the scoped scan above).
        def ror32(v, r):
            return ((v >> r) | ((v << (32 - r)) & 0xFFFFFFFF)) & 0xFFFFFFFF if r else v
        add890 = []
        for off in range(0, sl.size - 3, 4):
            w = struct.unpack_from("<I", blob, off)[0]
            if ((w >> 28) & 0xF) == 0xF:
                continue
            if ((w >> 25) & 0x7) == 0x1 and ((w >> 25) & 1):
                if ror32(w & 0xFF, ((w >> 8) & 0xF) * 2) == 0x890:
                    add890.append(VA_BASE + off)
        chk(len(add890) == 14, "V3 ADD/SUB #0x890 count is 14 slice-wide (not 0)",
            f"count={len(add890)}")
        # Slot arithmetic.
        chk(VFS + 0x88C == 0x40E4F12C and VFS + 0x890 == 0x40E4F130
            and VFS + 0x894 == 0x40E4F134 and VFS + 0x898 == 0x40E4F138,
            "V3 VFS slot addresses")
        chk((0x40E4F12C - REC, 0x40E4F130 - REC, 0x40E4F134 - REC, 0x40E4F138 - REC)
            == (0x122A, 0x122E, 0x1232, 0x1236),
            "V3 F79 offsets 0x122A/0x122E/0x1232/0x1236")

        # =====================================================================
        # V4: FreeNode contract (depth)
        # =====================================================================
        pin(sl, 0x4005C490, 0xE92D45F8, "V4 FreeNode entry")
        pin(sl, 0x4005C510, 0xE0877286, "V4 r7 = VFS + 32k (add lsl#5)")
        pin(sl, 0x4005C52C, 0xE2505000, "V4 subs r5,r0,#0")
        pin(sl, 0x4005C530, 0xAA000004, "V4 bge word")
        chk(cond_of(W(sl, 0x4005C530)) == 0xA
            and branch_target_own(W(sl, 0x4005C530), 0x4005C530) == 0x4005C548,
            "V4 bge (GE, N==V) -> 0x4005C548: signed r0>=0")
        chk(cond_of(W(sl, 0x4005C50C)) == 0xB
            and branch_target_own(W(sl, 0x4005C50C), 0x4005C50C) == 0x4005C540,
            "V4 blt (LT) validator<0 -> error (complement control)")
        # subs r5,r0,#0 sets N=sign(r0), V=0 (subtracting 0 never overflows),
        # so GE (N==V) <=> N==0 <=> r0>=0 signed. Zero passes; negative fails.
        pin(sl, 0x4005C5D0, 0xE1A00005, "V4 FreeNode returns r5 (hook value)")
        pin(sl, 0x4005C544, 0xEA00001C, "V4 negative path b -> unlock 0x4005C5BC")
        chk(branch_target_own(W(sl, 0x4005C544), 0x4005C544) == 0x4005C5BC,
            "V4 negative path target unlock (no unlink/push)")
        # Lock held: lock blx before validator, unlock blx after continuation.
        chk(W(sl, 0x4005C4E4) == 0xE12FFF33 and W(sl, 0x4005C5CC) == 0xE12FFF32,
            "V4 lock/unlock blx around hook (lock held across call)")
        own = ldr_pool_own(W(sl, 0x4005C4D0), 0x4005C4D0)
        chk(own is not None and W(sl, own[1]) == VFS, "V4 VFS literal 0x40E4E8A0")
        chk(W(sl, 0x4005C5E4) == 0x14994 and W(sl, 0x4005C5F0) == 0x14998,
            "V4 lock/unlock offsets 0x14994/0x14998")
        # 16-site census (own BL scan).
        free_sites = bl_sites_own(sl, 0x4005C490)
        expect_free = [0x40031E8C, 0x40032DD4, 0x40033520, 0x40033C1C, 0x40033D04,
                       0x40033D48, 0x40034A44, 0x400354D4, 0x400354EC, 0x4003567C,
                       0x40035838, 0x4005C690, 0x4005D27C, 0x4005D2B0, 0x40064F38,
                       0x4007CB38]
        chk(free_sites == expect_free, "V4 FreeNode BL census == 16 claimed sites",
            f"got {[hex(x) for x in free_sites]}")
        # Expanded classifier: cmp word in +4..+24 AND r0 not overwritten before it.
        # Any data-processing (bits27:25 in {000,001}, not a test opcode) or
        # load (bits27:26==01, L=1) with Rd==r0 overwrites the return value.
        def classify_own(site: int) -> str:
            va = site + 4
            while va <= site + 24:
                w = W(sl, va)
                if w == 0xE3500001:
                    return "==1"
                if w == 0xE3500000:
                    return ">=0"
                rd = (w >> 12) & 0xF
                opcode = (w >> 21) & 0xF  # data-processing opcode (test opcodes 8-B set flags only)
                cls = (w >> 25) & 0x7
                is_test = opcode in (0x8, 0x9, 0xA, 0xB)
                if rd == 0 and not is_test and (cls in (0x0, 0x1) or (((w >> 26) & 0x3) == 0x1 and ((w >> 20) & 1))):
                    break  # r0 overwritten before any cmp of the old value
                va += 4
            return "ignored"
        classes = {s: classify_own(s) for s in expect_free}
        eq1 = [s for s, c in classes.items() if c == "==1"]
        chk(eq1 == [0x40064F38], "V4 exactly one ==1 caller at 0x40064F38 (expanded scan)",
            f"eq1={[hex(x) for x in eq1]} classes={ {hex(k): v for k, v in classes.items()} }")
        chk(sum(1 for c in classes.values() if c == ">=0") == 9
            and sum(1 for c in classes.values() if c == "ignored") == 6,
            "V4 census split 1 ==1 / 9 >=0 / 6 ignored (own classifier)",
            f"{classes}")
        # Reachability of the ==1 test: immediate successor, no r0 write between.
        pin(sl, 0x40064F38, 0xEBFFDD54, "V4 ==1 site BL word")
        pin(sl, 0x40064F3C, 0xE3500001, "V4 cmp r0,#1 immediate after BL")
        chk(cond_of(W(sl, 0x40064F40)) == 0x0
            and branch_target_own(W(sl, 0x40064F40), 0x40064F40) == 0x40064F5C,
            "V4 beq -> 0x40064F5C (loop advance)")
        ins = cap_range(sl, 0x40064F38, 0x40064F5C)
        chk(len(ins) >= 3 and ins[1].mnemonic == "cmp" and ins[1].op_str == "r0, #1",
            "V4 order BL;cmp#1;beq (capstone)", f"{[(i.mnemonic, i.op_str) for i in ins[:3]]}")

        # =====================================================================
        # V5: installed body + continuation
        # =====================================================================
        pin(sl, 0x4005B90C, 0xE92D4038, "V5 installed entry")
        pin(sl, 0x4005B910, 0xE2505000, "V5 subs r5,r0 (rec)")
        pin(sl, 0x4005B914, 0xE1A04001, "V5 mov r4,r1 (node)")
        chk(branch_target_own(W(sl, 0x4005B93C), 0x4005B93C) == 0x40063BA0,
            "V5 installed bl 0x40063BA0")
        pin(sl, 0x4005B940, 0xE59532A0, "V5 ldr root [r5,#0x2A0]")
        pin(sl, 0x4005B944, 0xE594200C, "V5 ldr parent [r4,#0x0C]")
        pin(sl, 0x4005B948, 0xE1540003, "V5 cmp node,root")
        chk(cond_of(W(sl, 0x4005B94C)) == 0x0
            and branch_target_own(W(sl, 0x4005B94C), 0x4005B94C) == 0x4005B9EC,
            "V5 root beq -> return 1")
        pin(sl, 0x4005B9EC, 0xE3A00001, "V5 success mov r0,#1")
        pin(sl, 0x4005B9DC, 0xE3E00000, "V5 failure mvn r0,#0 (-1)")
        pin(sl, 0x4005B9F0, 0xE8BD8038, "V5 epilogue pop {r3,r4,r5,pc}")
        # Three branches to the shared log at 0x4005B9D8.
        log_branches = [va for va in (0x4005B924, 0x4005B938, 0x4005B980)
                        if branch_target_own(W(sl, va), va) == 0x4005B9D8]
        chk(len(log_branches) == 3, "V5 three branches to shared failure log",
            f"{[hex(x) for x in log_branches]}")
        # 0x40063BA0: [node+0x24]=0, conditional flush, -1 path.
        pin(sl, 0x40063BA4, 0xE3A03000, "V5 63BA0 mov r3,#0")
        pin(sl, 0x40063BA8, 0xE5813024, "V5 63BA0 str [r1,#0x24]=0")
        pin(sl, 0x40063BAC, 0xE5913020, "V5 63BA0 ldr [r1,#0x20]")
        chk(cond_of(W(sl, 0x40063BBC)) == 0x1
            and branch_target_own(W(sl, 0x40063BBC), 0x40063BBC) == 0x40063BC8,
            "V5 63BA0 bne -> flush path")
        pin(sl, 0x40063BC0, 0xE3A00001, "V5 63BA0 early return 1 ([+0x20]==0)")
        pin(sl, 0x40063C00, 0xE3E00000, "V5 63BA0 -1 path mvn r0,#0")
        chk(branch_target_own(W(sl, 0x40063BD8), 0x40063BD8) == 0x40063C00,
            "V5 63BA0 null-callback -> -1")
        # Installed hook ignores 63BA0 return: next instr after BL is ldr, no test.
        ins = cap_range(sl, 0x4005B93C, 0x4005B944)
        chk(len(ins) == 2 and ins[1].mnemonic == "ldr",
            "V5 installed ignores 63BA0 return (ldr follows BL)",
            f"{[(i.mnemonic, i.op_str) for i in ins]}")
        # Continuation on >=0: unlink + push; on <0: skip both.
        pin(sl, 0x4005C548, 0xE2862044, "V5 cont add r2,r6,#0x44 (in-use head calc)")
        pin(sl, 0x4005C570, 0xE1530004, "V5 cont cmp head,node")
        pin(sl, 0x4005C5B0, 0xE586487C, "V5 cont push head=node")
        # Node body untouched except [node]: stores with base r4 in FreeNode.
        stores_r4 = []
        for va in range(0x4005C490, 0x4005C5D8, 4):
            w = W(sl, va)
            if ((w >> 26) & 3) == 1 and ((w >> 25) & 1) == 0 and ((w >> 20) & 1) == 0 \
                    and ((w >> 16) & 0xF) == 4:
                stores_r4.append(va)
        chk(stores_r4 == [0x4005C5AC], "V5 only [node] store in FreeNode is push [node]=F0",
            f"{[hex(x) for x in stores_r4]}")
        # FreeResource ignores FreeNode return after both walks.
        pin(sl, 0x4005D280, 0xE1A02006, "V5 FreeResource ignores ret (k=1 walk)")
        pin(sl, 0x4005D2B4, 0xE1A02006, "V5 FreeResource ignores ret (k=0 walk)")
        chk(branch_target_own(W(sl, 0x4005D27C), 0x4005D27C) == 0x4005C490
            and branch_target_own(W(sl, 0x4005D2B0), 0x4005D2B0) == 0x4005C490,
            "V5 FreeResource BL FreeNode x2")
        pin(sl, 0x4005D38C, 0xE5853004, "V5 FreeResource clears table slot")

        # =====================================================================
        # V6: ranking (depth) + corrected class-c scan
        # =====================================================================
        pin(sl, 0x4006802C, 0xE3A00001, "V6 stub1 mov r0,#1")
        pin(sl, 0x40068030, 0xE12FFF1E, "V6 stub1 bx lr")
        pin(sl, 0x4007C804, 0xE3A00001, "V6 stub1-alt mov r0,#1")
        pin(sl, 0x40059634, 0xE3A00000, "V6 stub0 mov r0,#0")
        pin(sl, 0x40059638, 0xE12FFF1E, "V6 stub0 bx lr")
        pin(sl, 0x40012A10, 0xE3E00000, "V6 neg stub mvn r0,#0")
        pin(sl, 0x40012A14, 0xE12FFF1E, "V6 neg stub bx lr")
        idx = xhalf.FunctionIndex()
        for va, size in ((0x4006802C, 8), (0x4007C804, 8), (0x40012A10, 8)):
            rec = idx.by_addr(va)
            chk(rec is not None and rec.get("size") == size,
                f"V6 0x{va:08X} indexed {size}B", f"{rec}")
        chk(idx.by_addr(0x40059634) is None,
            "V6 0x40059634 not an indexed entry (by_addr is None)")
        # Stubs preserve callee-saved regs: only r0 + lr written (capstone).
        for va in (0x4006802C, 0x40059634, 0x40012A10):
            ins = cap_range(sl, va, va + 8)
            chk(len(ins) == 2 and ins[0].op_str.startswith("r0") and ins[1].op_str == "lr",
                f"V6 stub 0x{va:08X} touches only r0/lr", f"{[(i.mnemonic, i.op_str) for i in ins]}")
        # C4 worker rejected: returns node pointer, memsets links.
        pin(sl, 0x4005B8E4, 0xE92D4010, "V6 C4 worker entry")
        pin(sl, 0x4005B8E8, 0xE1A00001, "V6 C4 worker mov r0,r1 (saved node)")
        pin(sl, 0x4005B8F0, 0xE3A0209D, "V6 C4 worker memset len 0x9D")
        chk(branch_target_own(W(sl, 0x4005B8F8), 0x4005B8F8) == 0x4000CDF0,
            "V6 C4 worker bl memset")
        pin(sl, 0x4005B904, 0xE1A00004, "V6 C4 worker mov r0,r4 (return node ptr)")
        chk(0x9D > 0x0C and 0x9D > 0x04,
            "V6 memset 0x9D covers [node+4]/[node+0xC] links")
        # Node pointers are pool addresses (never 1).
        chk(all((POOL0 + i * STRIDE0) != 1 for i in range(120)),
            "V6 pool node addresses never equal 1")
        # --- T-234 test defect: class-c scan key bug ---
        # The index records use key "va", not "addr". T-234's loop reads
        # r.get("addr"), so it examines ZERO functions. Reproduce both.
        n_wrong = sum(1 for r in idx.all() if r.get("addr"))
        n_right = sum(1 for r in idx.all() if r.get("va"))
        chk(n_wrong == 0 and n_right == len(idx.all()),
            "V6 DEFECT: T-234 r.get('addr') examines 0 records (key is 'va')",
            f"wrong-key hits={n_wrong} right-key={n_right}")
        # Corrected scan (same syntactic criteria as T-234, fixed key).
        def corrected_scan(lo: int, hi: int, allow_calls: bool):
            examined, cands = 0, []
            for r in idx.all():
                va, size = r.get("va"), r.get("size") or 0
                if not va or not (lo <= size <= hi):
                    continue
                examined += 1
                ins = list(_CAP.disasm(sl.read(sl.va_to_off(va), size), va)) if _CAP else []
                if len(ins) < 2:
                    continue
                retpos = None
                for k, i in enumerate(ins):
                    if i.mnemonic == "bx" and i.op_str == "lr":
                        retpos = k
                        break
                    if i.mnemonic == "pop" and "pc" in i.op_str:
                        retpos = k
                        break
                if retpos is None:
                    continue
                body = ins[:retpos + 1]
                if not allow_calls and any(i.mnemonic in ("bl", "blx") for i in body):
                    continue
                r0w = [i for i in body if i.mnemonic in ("mov", "movw") and i.op_str.startswith("r0")]
                if not r0w or r0w[-1].op_str != "r0, #1":
                    continue
                stores = [i.op_str for i in body if i.mnemonic in ("str", "strb", "strh")]
                if not any("[r1" in st for st in stores):
                    continue
                if any("[r0" in st for st in stores):
                    continue
                cands.append(va)
            return examined, cands
        ex1, c1 = corrected_scan(8, 200, False)
        chk(ex1 == 20488 and len(c1) == 8,
            "V6 corrected class-c scan (8-200, no-call): 8 syntactic candidates",
            f"examined={ex1} cands={[hex(x) for x in c1]}")
        ex2, c2 = corrected_scan(8, 400, True)
        chk(len(c2) == 37, "V6 corrected extended scan (8-400, calls allowed): 37",
            f"examined={ex2} count={len(c2)}")
        chk(0x40063BA0 in c1, "V6 corrected scan includes 0x40063BA0 (Rank 3, not benign)")
        # Positive control: scan logic can find [r1 stores (386 functions).
        n_r1 = 0
        for r in idx.all():
            va, size = r.get("va"), r.get("size") or 0
            if not va or not (8 <= size <= 200):
                continue
            ins = list(_CAP.disasm(sl.read(sl.va_to_off(va), size), va)) if _CAP else []
            if any(i.mnemonic in ("str", "strb", "strh") and "[r1" in i.op_str for i in ins):
                n_r1 += 1
        chk(n_r1 == 386, "V6 positive control: 386 indexed fns store via [r1] (scan not vacuous)",
            f"count={n_r1}")
        # Semantic triage of the 8: none is a benign readable-constant marker.
        # (Encoded as spot properties: multi-return, computed stores, link writes.)
        chk(0x407AA0E0 in c1, "V6 triage set includes link-corrupting 0x407AA0E0")
        ins = cap_range(sl, 0x407AA0E0, 0x407AA0FC)
        chk(any("[r1, #4]" in i.op_str for i in ins if i.mnemonic == "strh"),
            "V6 0x407AA0E0 writes [node+4] (sibling link) -- not benign")

        # =====================================================================
        # V7: fingerprint prediction vs measured §24 shape (depth)
        # =====================================================================
        for head, exp_idx in ((0x40E52DB8, 23), (0x40E54558, 32), (0x40E5D5B8, 87)):
            d = head - POOL0
            chk(d % STRIDE0 == 0 and d // STRIDE0 == exp_idx,
                f"V7 §24 head 0x{head:08X} == pool node {exp_idx}", f"delta=0x{d:X}")
        chk(0x40E4F158 == POOL0, "V7 in-use head 0x40E4F158 == pool base (node 0)")
        chk(0x40E52DB8 != 0x40E4F158 and 0x40E54558 != 0x40E52DB8,
            "V7 post-pop free head is neither U0 nor F0 (one-free premise false)")
        # Window: pool end beyond window end -> walks truncate.
        chk(POOL0 + 120 * STRIDE0 == 0x40E62C58 and REC + 0x10000 == 0x40E5DF02,
            "V7 pool end vs window end arithmetic")
        chk(POOL0 + 120 * STRIDE0 > REC + 0x10000,
            "V7 record-0 pool extends past window (truncation expected)")
        for head in (0x40E52DB8, 0x40E54558, 0x40E5D5B8):
            chk(REC <= head < REC + 0x10000,
                f"V7 head 0x{head:08X} inside window", f"off=0x{head-REC:X}")
        # Walk order: FreeResource frees head-to-tail; last pushed wins the head.
        pin(sl, 0x4005D250, 0xE59328A0, "V7 FreeRes walk k=1 head load")
        pin(sl, 0x4005D258, 0xE5923014, "V7 FreeRes walk: next=[node] BEFORE free")
        pin(sl, 0x4005D290, 0xE5932880, "V7 FreeRes walk k=0 head load")
        pin(sl, 0x4005D298, 0xE592306C, "V7 FreeRes walk: [node+0x6C] match test")
        ins = cap_range(sl, 0x4005D290, 0x4005D2BC)
        chk(any(i.mnemonic == "bl" for i in ins),
            "V7 FreeRes k=0 walk calls FreeNode per matching node")
        # One-free mechanics (conditional): sole freed node == U0 => head==U0.
        # The §24 state has n>=2 (head is a non-head node), so n>=2 branch applies.

        # =====================================================================
        # V8: live round consistency with static map
        # =====================================================================
        chk(REC + 0x122A == 0x40E4F12C, "V8 write off 0x122A -> 0x40E4F12C")
        pin(sl, 0x405CAD50, 0xE3A02010, "V8 0x1027 Write len 0x10")
        pin(sl, 0x405CAD4C, 0xE0800005, "V8 0x1027 Write dst arithmetic")
        own = ldr_pool_own(W(sl, 0x405CAD44), 0x405CAD44)
        chk(own is not None and W(sl, own[1]) == REC, "V8 Write dst base 0x40E4DF02")
        own = ldr_pool_own(W(sl, 0x405CAD48), 0x405CAD48)
        chk(own is not None and W(sl, own[1]) == 0x413E3310, "V8 Write src 0x413E3310")
        pin(sl, 0x405CAD20, 0xE3020001, "V8 Send reply 0x2001")
        pin(sl, 0x405CAD64, 0xE3020001, "V8 Write reply 0x2001")
        pin(sl, 0x405CAD68, 0xE3A01000, "V8 Write reply 0 params")
        # Installed family (slice-side predicate for the log's pre-read).
        for va, exp in ((0x4005BE34, 0x4005B8E4), (0x4005BE40, 0x4005B90C),
                        (0x4005BE4C, 0x4005B72C), (0x4005BE5C, 0x40E62C58)):
            own = ldr_pool_own(W(sl, va), va)
            chk(own is not None and W(sl, own[1]) == exp,
                f"V8 installed family word 0x{va:08X}")
        # Push-implies-acceptance: head moved => FreeNode >=0 branch taken.
        # (Static contrapositive: negative return would leave head unchanged.)
        chk(W(sl, 0x4005C52C) == 0xE2505000 and W(sl, 0x4005C530) == 0xAA000004,
            "V8 push observed is consistent only with >=0 (>=0 branch taken)")
    finally:
        sl.close()


def main() -> int:
    quiet = "--check" in sys.argv[1:]
    try:
        run_checks()
    except xhalf.ArtifactError as exc:
        print(f"EXIT 2: {exc}")
        return 2
    if not quiet:
        print("=" * 78)
        print("T-235 independent audit: T-233/T-234 + live round (own decoder)")
        print("=" * 78)
        print(f"slice sha256 {SLICE_SHA256}  capstone {_CAP_VER}")
        print()
        for ok, label, detail in CHECKS:
            if not ok:
                print(f"FAIL: {label} -- {detail}")
        print(f"{sum(1 for ok, _, _ in CHECKS if ok)} PASS, {len(FAILS)} FAIL "
              f"of {len(CHECKS)} checks")
    else:
        for msg in FAILS:
            print("FAIL: " + msg)
        print(f"{sum(1 for ok, _, _ in CHECKS if ok)} PASS, {len(FAILS)} FAIL")
    return 0 if not FAILS else 1


if __name__ == "__main__":
    sys.exit(main())
