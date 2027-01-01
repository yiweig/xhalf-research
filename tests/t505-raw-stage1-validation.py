#!/usr/bin/env python3
"""T-505 (Linear XHF-763): Independent Validation of T-503 & T-504 + Stage-1 Mode-2 Patch Emulation.

Pure Tier-0 offline validation written from scratch (imports NO investigator scripts).
Uses primary firmware bytes + Capstone 5.0.7 + manual A32 bit-level decoders + Unicorn 2.1.4.
No device/USB/SD-card access, no image files built, no edits to firmware/original/.
"""

from __future__ import annotations

import hashlib
import random
import struct
import sys
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from capstone import CS_ARCH_ARM, CS_MODE_ARM, Cs
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, Uc, UcError
from unicorn.arm_const import (
    UC_ARM_REG_CPSR,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_R11,
    UC_ARM_REG_R12,
    UC_ARM_REG_SP,
)

# ---------------------------------------------------------------------------
# Pinned primary inputs
# ---------------------------------------------------------------------------

ROOT = Path(__file__).resolve().parents[1]
APP_PATH = ROOT / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
APP_SIZE = 14_910_464  # 0xE38400
APP_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
BASE = 0x40000000
CONTAINER_APP_OFF = 0x08FE3D20

COLDDATA_PATH = ROOT / "research/captures/colddata-backup-2026-12-02.bin"
COLDDATA_SIZE = 1024
COLDDATA_SHA256 = "9657f8000efe79d4566f4060b142a4f8265cd6e0ee6959c3d37e7c997fbaf036"

T503_PATH = ROOT / "research/disassembly/T-503-single-shot-raw-arming-and-cdsp-path.md"
T503_SHA256 = "2901d8dcaf9e06cadb0db98df98dcdc7ba425d5d7ae099763203a9b39e117374"
T504_PATH = ROOT / "research/disassembly/T-504-builtin-raw-writer-safety-and-format.md"
T504_SHA256 = "b8d956eb04395a31dc42295f8aaa778f9aa5206b0095bbe5e75a786f9546ad83"

# Candidate 5-word in-place Stage-1 Mode-2 .RAW patch (RAM copy only; no image written)
PATCH_WORDS: Dict[int, Tuple[int, int, str]] = {
    # VA: (stock_word, patch_word, expected_disasm)
    0x4049F1D8: (0xEB01E5D3, 0xEA000001, "b #0x4049f1e4"),
    0x4049F1E8: (0xEB02015F, 0xEB020008, "bl #0x4051f210"),
    0x4051F254: (0xE1D337B4, 0xE3A03002, "mov r3, #2"),
    0x4051F450: (0xE3A01001, 0xEA000007, "b #0x4051f474"),
    0x4051F604: (0xE1D337B4, 0xE3A03002, "mov r3, #2"),
}

# ---------------------------------------------------------------------------
# Test harness
# ---------------------------------------------------------------------------

PASS_CNT = 0
FAIL_CNT = 0


def check(cond: bool, label: str, detail: str = "") -> bool:
    global PASS_CNT, FAIL_CNT
    if cond:
        PASS_CNT += 1
        print(f"  [PASS] {label}" + (f" — {detail}" if detail else ""))
        return True
    FAIL_CNT += 1
    print(f"  [FAIL] {label}" + (f" — {detail}" if detail else ""))
    return False


# ---------------------------------------------------------------------------
# Fresh A32 bit-level decoders (no external helpers imported)
# ---------------------------------------------------------------------------


def u32(buf: bytes, va: int) -> int:
    off = va - BASE
    return struct.unpack_from("<I", buf, off)[0]


def cstr(buf: bytes, va: int, max_len: int = 128) -> bytes:
    off = va - BASE
    end = buf.find(b"\x00", off, off + max_len)
    if end == -1:
        end = off + max_len
    return buf[off:end]


def decode_branch(pc: int, word: int) -> Optional[Tuple[str, int, int]]:
    """Decode A32 B / BL / BLX(imm). Returns (kind, target_va, cond) or None."""
    cond = (word >> 28) & 0xF
    if cond == 0xF:
        # BLX(imm): 1111 101 H imm24
        if (word & 0xFE000000) == 0xFA000000:
            imm24 = word & 0xFFFFFF
            if imm24 & 0x800000:
                imm24 -= 0x1000000
            h = (word >> 24) & 1
            return ("BLX", (pc + 8 + (imm24 << 2) + (h << 1)) & 0xFFFFFFFF, cond)
        return None
    if ((word >> 25) & 0x7) == 0x5:
        imm24 = word & 0xFFFFFF
        if imm24 & 0x800000:
            imm24 -= 0x1000000
        link = (word >> 24) & 1
        return ("BL" if link else "B", (pc + 8 + (imm24 << 2)) & 0xFFFFFFFF, cond)
    return None


def decode_ldr_pc(buf: bytes, pc: int, word: int) -> Optional[Tuple[int, int, int]]:
    """Decode A32 LDR Rt, [pc, #±imm12]. Returns (rt, pool_va, pool_val) or None."""
    if (word >> 28) == 0xF:
        return None
    # bits [27:26]=01, I(25)=0, B(22)=0, L(20)=1, Rn(19:16)=15
    if (word & 0x0E5F0000) != 0x041F0000:
        return None
    u = (word >> 23) & 1
    rt = (word >> 12) & 0xF
    imm12 = word & 0xFFF
    pool_va = pc + 8 + (imm12 if u else -imm12)
    if not (BASE <= pool_va <= BASE + len(buf) - 4):
        return None
    return (rt, pool_va, u32(buf, pool_va))


def decode_mov_imm(word: int) -> Optional[Tuple[int, int]]:
    """Decode A32 MOV Rd, #rot_imm8 or MOVW Rd, #imm16. Returns (rd, val) or None."""
    if (word >> 28) == 0xF:
        return None
    # MOV Rd, #imm: bits[27:21]=0011101, Rn=0
    if (word & 0x0FEF0000) == 0x03A00000:
        rd = (word >> 12) & 0xF
        rot = ((word >> 8) & 0xF) * 2
        imm8 = word & 0xFF
        val = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8
        return (rd, val)
    # MOVW Rd, #imm16: bits[27:20]=00110000
    if (word & 0x0FF00000) == 0x03000000:
        rd = (word >> 12) & 0xF
        imm16 = ((word >> 4) & 0xF000) | (word & 0xFFF)
        return (rd, imm16)
    return None


def decode_ldr_str_imm(word: int) -> Optional[Tuple[str, int, int, int]]:
    """Decode A32 LDR/STR/LDRB/STRB/LDRH/STRH [Rn, #±imm] (non-PC). Returns (op, rt, rn, signed_off)."""
    if (word >> 28) == 0xF:
        return None
    # Word/byte imm offset: bits[27:25]=010
    if (word & 0x0E000000) == 0x04000000:
        u = (word >> 23) & 1
        b = (word >> 22) & 1
        l = (word >> 20) & 1
        rn = (word >> 16) & 0xF
        rt = (word >> 12) & 0xF
        imm = word & 0xFFF
        op = ("LDR" if l else "STR") + ("B" if b else "")
        return (op, rt, rn, imm if u else -imm)
    # Halfword imm offset: bits[27:25]=000, bit22=1, bits[7:4]=1011
    if (word & 0x0E4000F0) == 0x004000B0:
        u = (word >> 23) & 1
        l = (word >> 20) & 1
        rn = (word >> 16) & 0xF
        rt = (word >> 12) & 0xF
        imm = ((word >> 4) & 0xF0) | (word & 0xF)
        op = "LDRH" if l else "STRH"
        return (op, rt, rn, imm if u else -imm)
    return None


def scan_whole_image_refs(words: Tuple[int, ...], targets: Set[int]) -> Dict[int, List[Tuple[int, str]]]:
    """Single-pass whole-image A32 B/BL/BLX(imm)/PTR scanner for a set of target VAs."""
    out: Dict[int, List[Tuple[int, str]]] = {t: [] for t in targets}
    for i, w in enumerate(words):
        pc = BASE + (i << 2)
        if w in targets:
            out[w].append((pc, "PTR"))
        br = decode_branch(pc, w)
        if br is not None:
            kind, tgt, _ = br
            if tgt in targets:
                out[tgt].append((pc, kind))
    return out


def disasm_one(md: Cs, word: int, va: int) -> str:
    ins = next(md.disasm(struct.pack("<I", word), va))
    return f"{ins.mnemonic} {ins.op_str}".strip()


# ---------------------------------------------------------------------------
# Section 0: Input Provenance & Decoder Mutant Gates
# ---------------------------------------------------------------------------


def validate_inputs_and_mutants(app: bytes, colddata: bytes, md: Cs) -> None:
    print("\n=== Section 0: Input Provenance & Address/Base Mutant Gates ===")
    check(len(app) == APP_SIZE, "APP slice size", f"{len(app)} B")
    check(hashlib.sha256(app).hexdigest() == APP_SHA256, "APP slice SHA-256")
    check(len(colddata) == COLDDATA_SIZE, "COLDDATA backup size", f"{len(colddata)} B")
    check(hashlib.sha256(colddata).hexdigest() == COLDDATA_SHA256, "COLDDATA backup SHA-256")
    cd_74 = struct.unpack_from("<H", colddata, 0x74)[0]
    check(cd_74 == 0x0000, "COLDDATA backup u16@+0x74 == 0x0000", f"{cd_74:#06x}")
    check(hashlib.sha256(T503_PATH.read_bytes()).hexdigest() == T503_SHA256, "T-503 report SHA-256")
    check(hashlib.sha256(T504_PATH.read_bytes()).hexdigest() == T504_SHA256, "T-504 report SHA-256")

    # Mutant Gate 1: Branch decoder on real BL 0x4015F1DC at 0x40160AC4 + mutated target word
    w_bl = u32(app, 0x40160AC4)
    br_ok = decode_branch(0x40160AC4, w_bl)
    br_mut = decode_branch(0x40160AC4, w_bl + 1)  # +4 bytes target address mutant
    check(
        br_ok == ("BL", 0x4015F1DC, 0xE) and br_mut == ("BL", 0x4015F1E0, 0xE) and br_mut[1] != 0x4015F1DC,
        "Mutant Gate 1 (branch address mutant)",
        f"real={br_ok[1]:#x}, mutant={br_mut[1]:#x}",
    )

    # Mutant Gate 2: Synthetic BLX(imm) detection
    # blx #(pc+8+4+2): 0xFB000001
    blx_dec = decode_branch(0x40001000, 0xFB000001)
    check(blx_dec == ("BLX", 0x4000100E, 0xF), "Mutant Gate 2 (synthetic BLX_imm decode)", str(blx_dec))

    # Mutant Gate 3: Literal pool base-address mutant on 0x404A5EB0 (loads 0x40E6592C)
    w_ldr = u32(app, 0x404A5EB0)
    lp_ok = decode_ldr_pc(app, 0x404A5EB0, w_ldr)
    mut_buf = bytearray(app[0x4A5E00:0x4A6000])
    # Flip pool word at 0x404A5FD4 (offset 0x1D4 in slice) from 0x40E6592C -> 0x40E65930
    struct.pack_into("<I", mut_buf, 0x1D4, 0x40E65930)
    lp_mut_val = struct.unpack_from("<I", mut_buf, (lp_ok[1] - 0x404A5E00))[0]
    check(
        lp_ok == (3, 0x404A5FD4, 0x40E6592C) and lp_mut_val == 0x40E65930 and lp_mut_val != 0x40E6592C,
        "Mutant Gate 3 (literal-pool base address mutant)",
        f"real={lp_ok[2]:#x}, mutant={lp_mut_val:#x}",
    )

    # Mutant Gate 4: Offset mutant on ldrh r3, [r3, #0x74] at 0x4051F254
    w_ldrh = u32(app, 0x4051F254)
    ls_ok = decode_ldr_str_imm(w_ldrh)
    # Mutate offset 0x74 -> 0x76 (low nibble 4 -> 6)
    ls_mut = decode_ldr_str_imm((w_ldrh & ~0xF) | 0x6)
    check(
        ls_ok == ("LDRH", 3, 3, 0x74) and ls_mut == ("LDRH", 3, 3, 0x76) and ls_mut[3] != 0x74,
        "Mutant Gate 4 (memory offset mutant)",
        f"real={ls_ok}, mutant={ls_mut}",
    )


# ---------------------------------------------------------------------------
# Section 1: T-503 Q1 (0x4015F1DC Bank-A -> Bank-B sync)
# ---------------------------------------------------------------------------


def validate_t503_q1(app: bytes, words: Tuple[int, ...], refs: Dict[int, List[Tuple[int, str]]], md: Cs) -> None:
    print("\n=== Section 1: T-503 Q1 (0x4015F1DC Bank-A -> Bank-B Sync) ===")
    # Check bankA (r5) and bankB (r4) calls
    check(decode_branch(0x4015F1FC, u32(app, 0x4015F1FC))[:2] == ("BL", 0x4012C7C8), "0x4015F1FC calls bankA getter 0x4012C7C8")
    check(disasm_one(md, u32(app, 0x4015F200), 0x4015F200) == "mov r5, r0", "0x4015F200 stores bankA in r5")
    check(decode_branch(0x4015F208, u32(app, 0x4015F208))[:2] == ("BL", 0x4012C7D8), "0x4015F208 calls bankB getter 0x4012C7D8")
    check(disasm_one(md, u32(app, 0x4015F210), 0x4015F210) == "mov r4, r0", "0x4015F210 stores bankB in r4")

    # Verify exact memcpy(dst=r4, src=r5, len=0x2A8)
    check(disasm_one(md, u32(app, 0x4015F34C), 0x4015F34C) == "mov r1, r5", "memcpy src r1 = r5 (bankA)")
    check(disasm_one(md, u32(app, 0x4015F360), 0x4015F360) == "mov r0, r4", "memcpy dst r0 = r4 (bankB)")
    check(decode_mov_imm(u32(app, 0x4015F364)) == (2, 0x2A8), "memcpy len r2 = 0x2A8")
    check(decode_branch(0x4015F37C, u32(app, 0x4015F37C))[:2] == ("BL", 0x40008B8C), "0x4015F37C calls memcpy 0x40008B8C")

    # Extract all loads from [r4, #off] in [0x4015F330, 0x4015F37C) and all stores to [r4, #off] in [0x4015F380, 0x4015F3C0)
    saved_offs = set()
    for va in range(0x4015F330, 0x4015F37C, 4):
        dec = decode_ldr_str_imm(u32(app, va))
        if dec and dec[0].startswith("LDR") and dec[2] == 4:
            saved_offs.add(dec[3])
    restored_offs = set()
    for va in range(0x4015F380, 0x4015F3C0, 4):
        dec = decode_ldr_str_imm(u32(app, va))
        if dec and dec[0].startswith("STR") and dec[2] == 4:
            restored_offs.add(dec[3])

    expected_9 = {0x48, 0x4C, 0x70, 0x74, 0x78, 0x7C, 0xB0, 0xB4, 0x22F}
    check(saved_offs == expected_9, "Exact 9 bankB saved offsets", str(sorted(hex(x) for x in saved_offs)))
    check(restored_offs == expected_9, "Exact 9 bankB restored offsets", str(sorted(hex(x) for x in restored_offs)))
    check(
        0x140 < 0x2A8 and 0x148 < 0x2A8 and 0x140 not in restored_offs and 0x148 not in restored_offs,
        "+0x140 & +0x148 copied from bankA to bankB (not restored)",
    )

    # Check post-copy [r4, #0x210] is the ONLY bankB store in [0x4015F3C0, 0x4015F3FC)
    post_stores = set()
    for va in range(0x4015F3C0, 0x4015F3FC, 4):
        dec = decode_ldr_str_imm(u32(app, va))
        if dec and dec[0].startswith("STR") and dec[2] == 4:
            post_stores.add(dec[3])
    check(post_stores == {0x210}, "Post-copy bankB stores touch only +0x210", str([hex(x) for x in post_stores]))

    # Whole-image caller census of 0x4015F1DC
    c_f1dc = refs[0x4015F1DC]
    exp_f1dc = [(0x40160AC4, "BL"), (0x40160D80, "BL"), (0x40160DF8, "BL"), (0x40194F24, "BL"), (0x401A648C, "BL")]
    check(c_f1dc == exp_f1dc, "Whole-image 0x4015F1DC census (5 BL, 0 B/BLX/PTR)", str([(hex(a), k) for a, k in c_f1dc]))

    # Whole-image #0x2A8 -> memcpy (0x40008B8C) census
    sites_2a8 = []
    sites_2a8_memcpy = []
    for i, w in enumerate(words):
        mv = decode_mov_imm(w)
        if mv and mv[1] == 0x2A8:
            va = BASE + (i << 2)
            sites_2a8.append(va)
            for j in range(1, 9):
                if i + j < len(words):
                    br = decode_branch(BASE + ((i + j) << 2), words[i + j])
                    if br and br[0] == "BL" and br[1] == 0x40008B8C:
                        sites_2a8_memcpy.append((va, BASE + ((i + j) << 2)))
                        break
    check(len(sites_2a8) == 18, "Whole-image MOV Rd, #0x2A8 total count", f"{len(sites_2a8)} sites")
    check(
        sites_2a8_memcpy == [(0x4012C480, 0x4012C488), (0x4015F364, 0x4015F37C), (0x401609D8, 0x401609DC)],
        "Whole-image #0x2A8 -> memcpy sites (exact 3)",
        str([(hex(a), hex(b)) for a, b in sites_2a8_memcpy]),
    )


# ---------------------------------------------------------------------------
# Section 2: T-503 Q2 (0x404A5EAC 4 OR-conditions & Shutter Flow + Adversarial)
# ---------------------------------------------------------------------------


def validate_t503_q2(app: bytes, words: Tuple[int, ...], refs: Dict[int, List[Tuple[int, str]]], md: Cs) -> None:
    print("\n=== Section 2: T-503 Q2 (0x404A5EAC 4 OR-Conditions & Shutter Flow) ===")
    # Check 0x40185858 -> 0x401AD970 slots 0 & 1
    check(decode_branch(0x40185858, u32(app, 0x40185858))[:2] == ("B", 0x401AD970), "0x40185858 tail-branches to 0x401AD970")
    check(decode_ldr_str_imm(u32(app, 0x401AD9F4)) == ("STR", 4, 0, 0x140), "0x401AD970 slot 0 stores bankA+0x140")
    check(decode_ldr_str_imm(u32(app, 0x401AD9FC)) == ("STR", 4, 0, 0x148), "0x401AD970 slot 1 stores bankA+0x148")

    # 4 OR-conditions in 0x404A5EAC all branch to 0x404A5F10
    lp1 = decode_ldr_pc(app, 0x404A5EB0, u32(app, 0x404A5EB0))
    check(lp1[2] == 0x40E6592C and decode_branch(0x404A5EC4, u32(app, 0x404A5EC4)) == ("B", 0x404A5F10, 0x9),
          "Cond 1: FilmCam [0x40E6592C+2] in {6,7} -> bls 0x404A5F10")
    lp2 = decode_ldr_pc(app, 0x404A5EC8, u32(app, 0x404A5EC8))
    check(lp2[2] == 0x40D65430 and decode_ldr_str_imm(u32(app, 0x404A5ED0)) == ("LDRB", 3, 3, 0x68)
          and decode_branch(0x404A5ED8, u32(app, 0x404A5ED8)) == ("B", 0x404A5F10, 0x0),
          "Cond 2: NR OFF [[0x40D65430]+0x68] == 0 -> beq 0x404A5F10")
    lp3 = decode_ldr_pc(app, 0x404A5EDC, u32(app, 0x404A5EDC))
    check(lp3[2] == 0x413AD268 and decode_ldr_str_imm(u32(app, 0x404A5EE0)) == ("LDRH", 3, 3, 0x0)
          and decode_branch(0x404A5EE8, u32(app, 0x404A5EE8)) == ("B", 0x404A5F10, 0x0),
          "Cond 3: nShutSec *(u16*)0x413AD268 == 0 -> beq 0x404A5F10")
    lp4 = decode_ldr_pc(app, 0x404A5EEC, u32(app, 0x404A5EEC))
    check(lp4[2] == 0x40E65950 and decode_mov_imm(u32(app, 0x404A5EF0)) == (3, 0x1008)
          and decode_branch(0x404A5F00, u32(app, 0x404A5F00)) == ("B", 0x404A5F10, 0x0),
          "Cond 4: (gsUI.uwMode & 0xF000) == 0xE000 -> beq 0x404A5F10")

    # Arm path at 0x404A5F10..1C vs clear fallthrough at 0x404A5F04..08
    check(
        decode_mov_imm(u32(app, 0x404A5F10)) == (0, 0)
        and decode_mov_imm(u32(app, 0x404A5F14)) == (1, 1)
        and decode_ldr_pc(app, 0x404A5F18, u32(app, 0x404A5F18))[2] == 0x4049F0C8
        and decode_branch(0x404A5F1C, u32(app, 0x404A5F1C))[:2] == ("BL", 0x40185858),
        "0x404A5F10..1C arms bankA+0x148 = 0x4049F0C8 (ViewCB_RawData)",
    )
    check(
        decode_mov_imm(u32(app, 0x404A5F04)) == (0, 0)
        and decode_branch(0x404A5F08, u32(app, 0x404A5F08))[:2] == ("BL", 0x404A5D74),
        "Fallthrough (all 4 false) calls 0x404A5D74(0) to clear bankA+0x148",
    )

    # Shutter chain: 0x4041F97C -> 0x40420EE8 bl 0x404A6004 -> 0x404A61F0 bl 0x404A5EAC -> 0x40420F24 bl 0x40412A7C -> sp5kModeSet(0x13)
    check(disasm_one(md, u32(app, 0x4041F97C), 0x4041F97C) == "cmp r0, #0xf0000001", "MSG_KEY_SNAP2 check at 0x4041F97C")
    check(decode_branch(0x40420EE8, u32(app, 0x40420EE8))[:2] == ("BL", 0x404A6004), "0x40420EE8 calls 0x404A6004")
    check(decode_branch(0x404A61F0, u32(app, 0x404A61F0))[:2] == ("BL", 0x404A5EAC), "0x404A61F0 calls 0x404A5EAC")
    check(decode_branch(0x404A6218, u32(app, 0x404A6218))[:2] == ("B", 0x404A0124), "0x404A6218 tails into View_ConfigCapParameter!")
    check(decode_branch(0x40420F24, u32(app, 0x40420F24))[:2] == ("BL", 0x40412A7C), "0x40420F24 calls 0x40412A7C")
    check(
        decode_mov_imm(u32(app, 0x40412DD4)) == (0, 0x13)
        and decode_branch(0x40412DD8, u32(app, 0x40412DD8))[:2] == ("BL", 0x4018381C),
        "0x40412DD4..D8 invokes sp5kModeSet(0x13)",
    )

    # Adversarial check: inspect all 41 callers of 0x40185858; prove 0 pass r1==0,
    # and prove neither 0x404A0124, 0x4049FF5C, nor 0x40412A7C writes slot 1 (+0x148)
    c_858 = refs[0x40185858]
    check(len(c_858) == 41, "0x40185858 direct caller count == 41", f"{len(c_858)}")
    r1_zero_callers = []
    slot1_callers = []
    for va, kind in c_858:
        r1_val = None
        for back in range(1, 9):
            mv = decode_mov_imm(u32(app, va - 4 * back))
            if mv and mv[0] == 1:
                r1_val = mv[1]
                break
        if r1_val == 0:
            r1_zero_callers.append(va)
        if r1_val == 1:
            slot1_callers.append(va)
    check(len(r1_zero_callers) == 0, "Zero direct callers of 0x40185858 pass r1==0 (wb_CB)")
    check(
        0x40412C88 not in slot1_callers and 0x4049FF6C not in slot1_callers and 0x4049FF7C not in slot1_callers,
        "Adversarial: 0x40412A7C (r1=0x12) and 0x4049FF5C (r1=0xe/0xf) do NOT clear bankA+0x148",
        f"slot1_callers={[hex(x) for x in slot1_callers]}",
    )

    # Adversarial sequencing finding: nShutSec (0x40449248) callers
    c_nshut = refs[0x40449248]
    check(
        c_nshut == [(0x404A0188, "BL"), (0x404BFE0C, "BL")],
        "Adversarial: 0x40449248 (nShutSec) called at 0x404A0188 (AFTER 0x404A5EAC) and 0x404BFE0C (pre-snap/AE)",
        str([(hex(a), k) for a, k in c_nshut]),
    )


# ---------------------------------------------------------------------------
# Section 3: T-503 Q3 (3 Gates in 0x40193FF8, CFG, 0x401617CC, State Tables)
# ---------------------------------------------------------------------------


def validate_t503_q3(app: bytes, refs: Dict[int, List[Tuple[int, str]]], md: Cs) -> None:
    print("\n=== Section 3: T-503 Q3 (3 Gates in 0x40193FF8 & CDSP 0x0285) ===")
    # Gate 1
    check(
        decode_ldr_str_imm(u32(app, 0x40194644)) == ("LDR", 3, 5, 0x140)
        and decode_branch(0x4019464C, u32(app, 0x4019464C)) == ("B", 0x40194D58, 0x0),
        "Gate 1: [bankB+0x140]==0 -> beq 0x40194D58",
    )

    # Exhaustive branch audit of [0x40194D58, 0x40194E54): prove NO branch skips past 0x40194E54
    outside_branches = []
    for va in range(0x40194D58, 0x40194E54, 4):
        br = decode_branch(va, u32(app, va))
        if br and br[0] == "B":
            if br[1] < 0x40194D58 or br[1] > 0x40194E54:
                outside_branches.append((va, br[1]))
    check(
        len(outside_branches) == 0,
        "Exhaustive CFG proof: 0 branches in [0x40194D58, 0x40194E54) skip Gate 2 (0x40194E54)",
        f"outside={outside_branches}",
    )

    # Gate 2 & Gate 3
    check(
        decode_ldr_str_imm(u32(app, 0x40194E54)) == ("LDR", 2, 5, 0x148)
        and decode_branch(0x40194E60, u32(app, 0x40194E60)) == ("B", 0x40194FDC, 0x0),
        "Gate 2: [bankB+0x148]==0 -> beq 0x40194FDC",
    )
    check(
        decode_ldr_pc(app, 0x40194E64, u32(app, 0x40194E64))[2] == 0x40F81764
        and decode_ldr_str_imm(u32(app, 0x40194E6C)) == ("LDR", 6, 3, 0xC4)
        and decode_branch(0x40194E78, u32(app, 0x40194E78)) == ("B", 0x40194FDC, 0x1)
        and decode_branch(0x40194EBC, u32(app, 0x40194EBC))[:2] == ("BL", 0x4016F04C),
        "Gate 3: [[0x40F81764]+0xC4]!=0 -> bne 0x40194FDC; else bl 0x4016F04C",
    )

    # Inside 0x4016F04C: [bankA+0x239] selects [bankA+0x148] vs [bankB+0x148], then blx r5
    check(
        decode_branch(0x4016F064, u32(app, 0x4016F064))[:2] == ("BL", 0x4012C7C8)
        and decode_branch(0x4016F0B8, u32(app, 0x4016F0B8))[:2] == ("BL", 0x4012C7D8)
        and decode_ldr_str_imm(u32(app, 0x4016F130)) == ("LDRB", 3, 10, 0x239)
        and decode_ldr_str_imm(u32(app, 0x4016F140)) == ("LDR", 5, 10, 0x148)
        and decode_ldr_str_imm(u32(app, 0x4016F144)) == ("LDR", 5, 6, 0x148)
        and disasm_one(md, u32(app, 0x4016F174), 0x4016F174) == "blx r5",
        "0x4016F04C dispatches [bankA+0x148] or [bankB+0x148] via blx r5 (both synced to 0x4049F0C8)",
    )

    # 0x401617CC (raw_rdy): [bankB+0xD8]!=1 path -> 0x40161ACC..EC emits 0x285 yuvTrigNum times
    check(
        decode_ldr_str_imm(u32(app, 0x4016189C)) == ("LDR", 3, 0, 0xD8)
        and decode_branch(0x401618A4, u32(app, 0x401618A4)) == ("B", 0x40161974, 0x1)
        and decode_ldr_str_imm(u32(app, 0x40161A78)) == ("LDR", 2, 4, 0x228)
        and decode_mov_imm(u32(app, 0x40161AD8)) == (1, 0x285)
        and decode_branch(0x40161ADC, u32(app, 0x40161ADC))[:2] == ("BL", 0x40190784),
        "0x401617CC (raw_rdy) normal path ([bankB+0xD8]!=1) emits 0x0285 yuvTrigNum times",
    )

    # Verify ACTUAL state table alignment (catching T-503's 4-byte offset error!)
    # Capture table base literal is 0x40D73234 (referenced at 0x4015E900), NOT 0x40D73230
    check(
        len(refs[0x40D73234]) > 0 and len(refs[0x40D73230]) == 0,
        "Correction to T-503: Capture FSM table starts at 0x40D73234 (NOT 0x40D73230)",
        f"refs(0x40D73234)={[hex(a) for a, _ in refs[0x40D73234]]}",
    )
    cap_0 = struct.unpack_from("<4I", app, 0x40D73234 - BASE)
    cap_5 = struct.unpack_from("<4I", app, 0x40D73284 - BASE)
    check(cap_0 == (0x0100, 0x0180, 0x401608B0, 0x0101), "Capture FSM[0] @0x40D73234 = {0x100, 0x180, 0x401608B0, 0x101}")
    check(cap_5 == (0x0104, 0x0185, 0x401617CC, 0xFFFFFFFE), "Capture FSM[5] @0x40D73284 = {0x104, 0x185, 0x401617CC, 0xFFFFFFFE}")

    # CDSP table base literal is 0x40D7379C (NOT 0x40D737A8!)
    check(
        len(refs[0x40D7379C]) > 0 and len(refs[0x40D737A8]) == 0,
        "Correction to T-503: CDSP FSM table starts at 0x40D7379C (entries +4 B from T-503 VAs)",
        f"refs(0x40D7379C)={[hex(a) for a, _ in refs[0x40D7379C]]}",
    )
    cdsp_1 = struct.unpack_from("<4I", app, 0x40D737AC - BASE)
    check(cdsp_1 == (0x0202, 0x0285, 0x40193FF8, 0xFFFFFFFE), "CDSP FSM[1] @0x40D737AC = {0x202, 0x285, 0x40193FF8, 0xFFFFFFFE}")

    # 0x0185 emitters in capture_action.c
    check(
        decode_mov_imm(u32(app, 0x4015DC10)) == (1, 0x185)
        and decode_branch(0x4015DC1C, u32(app, 0x4015DC1C))[:2] == ("B", 0x40190784),
        "0x0185 primary emitter at 0x4015DC10 (EV_CAP_RGB_DONE IRQ)",
    )


# ---------------------------------------------------------------------------
# Section 4: T-503 Q4 (Continuation to JPEG & 0x0382 vs 0x0385 Correction)
# ---------------------------------------------------------------------------


def validate_t503_q4(app: bytes, refs: Dict[int, List[Tuple[int, str]]], md: Cs) -> None:
    print("\n=== Section 4: T-503 Q4 (Continuation to JPEG & 0x0382 vs 0x0385) ===")
    check(disasm_one(md, u32(app, 0x4049F2E0), 0x4049F2E0) == "mov r0, #0", "ViewCB_RawData returns r0 = 0")
    check(disasm_one(md, u32(app, 0x40194EC4), 0x40194EC4) == "mov r7, r0", "0x40193FF8 captures r7 = ret")
    check(
        disasm_one(md, u32(app, 0x4019513C), 0x4019513C) == "tst r7, #1"
        and disasm_one(md, u32(app, 0x40195150), 0x40195150) == "tst r7, #2"
        and disasm_one(md, u32(app, 0x40195164), 0x40195164) == "tst r7, #4"
        and decode_branch(0x40195168, u32(app, 0x40195168)) == ("B", 0x40195360, 0x0),
        "r7 == 0 skips LSC-redo via 0x40195168 beq 0x40195360",
    )
    check(
        decode_branch(0x4019539C, u32(app, 0x4019539C)) == ("B", 0x401953B0, 0x0)
        and decode_branch(0x401953B4, u32(app, 0x401953B4))[:2] == ("BL", 0x401655E8)
        and decode_mov_imm(u32(app, 0x401953BC)) == (3, 0x223)
        and decode_mov_imm(u32(app, 0x401953C4)) == (1, 0x288)
        and decode_branch(0x401953C8, u32(app, 0x401953C8))[:2] == ("BL", 0x40190784),
        "fp==0 path returns buf (0x401655E8), sets state 0x223, emits 0x0288",
    )
    # CDSP table entries for 0x288 and 0x289 (corrected VAs: 0x40D737CC and 0x40D737DC)
    cdsp_3 = struct.unpack_from("<4I", app, 0x40D737CC - BASE)
    cdsp_4 = struct.unpack_from("<4I", app, 0x40D737DC - BASE)
    check(cdsp_3 == (0x0223, 0x0288, 0x4019374C, 0xFFFFFFFE), "CDSP FSM[3] @0x40D737CC = {0x223, 0x288, 0x4019374C, 0xFFFFFFFE}")
    check(cdsp_4 == (0x0224, 0x0289, 0x40190F58, 0xFFFFFFFE), "CDSP FSM[4] @0x40D737DC = {0x224, 0x289, 0x40190F58, 0xFFFFFFFE}")

    # 0x40190F58 (cdspTrigJpg) emits 0x0382 (at 0x40191100 and 0x40191094)
    check(
        decode_mov_imm(u32(app, 0x40191100)) == (1, 0x382)
        and decode_branch(0x40191104, u32(app, 0x40191104))[:2] == ("BL", 0x40190784),
        "0x40190F58 (cdspTrigJpg) emits 0x0382 at 0x40191100..04",
    )

    # CATCH & CORRECT T-503 conflation of 0x0382 and 0x0385!
    check(len(refs[0x40D73350]) == 4, "JPEG FSM table base is 0x40D73350", f"{len(refs[0x40D73350])} refs")
    jpg_382 = struct.unpack_from("<4I", app, 0x40D73370 - BASE)
    jpg_385 = struct.unpack_from("<4I", app, 0x40D733A0 - BASE)
    check(
        jpg_382 == (0x0302, 0x0382, 0x4016CB44, 0x0303) and jpg_385 == (0x0305, 0x0385, 0x4016D110, 0x0306),
        "Correction to T-503 Q4: 0x0382 -> 0x4016CB44 (NOT 0x4016D110); 0x0385 -> 0x4016D110 (jpgEncode)",
        f"0x382->{jpg_382[2]:#x}, 0x385->{jpg_385[2]:#x}",
    )


# ---------------------------------------------------------------------------
# Section 5: T-504 Audit, 0x40E4DF76 Census, 12-bit Layout, & DCF Pairing
# ---------------------------------------------------------------------------


def validate_t504_and_dcf(app: bytes, words: Tuple[int, ...], refs: Dict[int, List[Tuple[int, str]]], md: Cs) -> None:
    print("\n=== Section 5: T-504 Built-in .RAW Writer, Census, 12-bit Layout & DCF Pairing ===")
    # 0x4051892C and 0x4051F76C and 0x4051F210 callers
    check(
        decode_ldr_pc(app, 0x4051892C, u32(app, 0x4051892C))[2] == 0x40E4DF02
        and decode_ldr_str_imm(u32(app, 0x40518930)) == ("LDRB", 0, 3, 0x74),
        "0x4051892C reads u8@[0x40E4DF76]",
    )
    check(
        decode_ldr_pc(app, 0x4051F76C, u32(app, 0x4051F76C))[2] == 0x40E4DF02
        and decode_ldr_str_imm(u32(app, 0x4051F770)) == ("LDRH", 3, 3, 0x74)
        and decode_branch(0x4051F77C, u32(app, 0x4051F77C))[:2] == ("B", 0x4051F210),
        "0x4051F76C checks u16@[0x40E4DF76] != 0 -> b 0x4051F210",
    )
    check(
        refs[0x4051892C] == [(0x4049F1D8, "BL"), (0x4049F1F0, "BL"), (0x4049F220, "BL"),
                             (0x4049FBA0, "BL"), (0x4049FBB8, "BL"), (0x4049FC30, "BL")],
        "0x4051892C exact 6 callers (ViewCB_RawData + View_RawDPCProcess)",
    )
    check(
        refs[0x4051F76C] == [(0x4049F1E8, "BL"), (0x4049F230, "BL"),
                             (0x4049FBB0, "BL"), (0x4049FC40, "BL"),
                             (0x40521870, "BL"), (0x405218BC, "BL")],
        "0x4051F76C exact 6 callers (+ Clbt_RawData)",
    )
    check(refs[0x4051F210] == [(0x4051F77C, "B")], "0x4051F210 has ONLY 1 direct caller (0x4051F77C)")
    check(refs[0x405216F0] == [], "Clbt_RawData (0x405216F0) has 0 direct refs")

    # 0x4051B340 bitmask 0x874 & return 0
    check(
        decode_mov_imm(u32(app, 0x4051B444)) == (3, 0x874)
        and disasm_one(md, u32(app, 0x4051B62C), 0x4051B62C) == "mov r0, #0",
        "0x4051B340 uses bitmask 0x874 ({2,4,5,6,11}) and returns 0 otherwise",
    )

    # ClbtClacRawSnr unconditional call, heap leak (alloc 0x4006F450, 0 frees 0x4006F454), unguarded open
    check(
        decode_branch(0x4051F458, u32(app, 0x4051F458))[:2] == ("BL", 0x400BBF50)
        and decode_branch(0x4051F464, u32(app, 0x4051F464))[:2] == ("BL", 0x4051E3A8)
        and decode_branch(0x4051F470, u32(app, 0x4051F470))[:2] == ("BL", 0x400BBF50),
        "0x4051F210 unconditionally calls sp5kSystemCfgSet(0x16,1) + ClbtClacRawSnr + sp5kSystemCfgSet(0x16,0)",
    )
    snr_allocs = []
    snr_frees = []
    for va in range(0x4051E3A8, 0x4051F210, 4):
        br = decode_branch(va, u32(app, va))
        if br and br[1] == 0x4006F450:
            snr_allocs.append(va)
        if br and br[1] == 0x4006F454:
            snr_frees.append(va)
    check(snr_allocs == [0x4051E55C] and snr_frees == [], "ClbtClacRawSnr leaks heap: 1 alloc (0x4051E55C), 0 frees")
    # Check unguarded open at 0x4051EA98: next instruction directly uses r0 as fd without cmp/beq
    check(
        decode_branch(0x4051EA98, u32(app, 0x4051EA98))[:2] == ("BL", 0x4013F4AC)
        and decode_branch(0x4051EAA8, u32(app, 0x4051EAA8))[:2] == ("BL", 0x401408E8)
        and all(decode_branch(va, u32(app, va)) is None for va in range(0x4051EA9C, 0x4051EAA8, 4)),
        "ClbtClacRawSnr opens _SNR.TXT (0x4051EA98) and writes (0x4051EAA8) without checking fd==0",
    )

    # _16b.RAW flag & Mode 3 footer + unguarded NULL deref at 0x4051F648..4C
    check(
        decode_ldr_pc(app, 0x4051F498, u32(app, 0x4051F498))[2] == 0x413D36C4
        and decode_ldr_str_imm(u32(app, 0x4051F49C)) == ("LDRB", 3, 3, 0x258)
        and decode_branch(0x4051F4A4, u32(app, 0x4051F4A4)) == ("B", 0x4051F6F8, 0x0),
        "_16b.RAW branch gated on u8@[0x413D36C4+0x258] (0 -> skips to 0x4051F6F8)",
    )
    check(
        decode_ldr_pc(app, 0x4051F614, u32(app, 0x4051F614))[2] == 0x41311ED8
        and decode_ldr_str_imm(u32(app, 0x4051F648)) == ("LDR", 3, 4, 0x14)
        and decode_ldr_str_imm(u32(app, 0x4051F64C)) == ("LDR", 2, 3, 0x0)
        and decode_mov_imm(u32(app, 0x4051F680)) == (2, 0x74)
        and decode_branch(0x4051F68C, u32(app, 0x4051F68C))[:2] == ("BL", 0x401408E8)
        and decode_mov_imm(u32(app, 0x4051F698)) == (2, 0x374)
        and decode_branch(0x4051F69C, u32(app, 0x4051F69C))[:2] == ("BL", 0x401408E8),
        "Mode 3 footer: 0x41311ED8 (0x74 + 0x374 = 0x3E8 B) + unguarded NULL deref at 0x4051F648..4C",
    )

    # Zero COLDDATA/NVRAM/NAND writes across all audited routines
    forbidden_targets = {0x40125E4C, 0x4015B818, 0x4015B928}
    audited_ranges = [
        (0x4049F0C8, 0x4049F2EC),  # ViewCB_RawData
        (0x4051F210, 0x4051F710),  # .RAW writer
        (0x4051B340, 0x4051B640),  # OpenCalib50Mode
        (0x402CE16C, 0x402CE1E8),  # 0x402CE16C
        (0x405B3528, 0x405B35E0),  # DP_FixDefPix
    ]
    bad_calls = []
    for lo, hi in audited_ranges:
        for va in range(lo, hi, 4):
            br = decode_branch(va, u32(app, va))
            if br and br[1] in forbidden_targets:
                bad_calls.append((va, br[1]))
    check(len(bad_calls) == 0, "Zero NVRAM/NAND flash calls in audited Mode-2 path")

    # Complete whole-image 0x40E4DF76 (0x40E4DF02 + 0x74) reader/writer census
    check(len(refs[0x40E4DF76]) == 0, "Zero direct 0x40E4DF76 literal pool entries in whole image")
    readers, writers = set(), set()
    # Find all LDR Rt, [pc, #imm] loading 0x40E4DF02, then scan forward in function window for [Rt, #0x74]
    for i, w in enumerate(words):
        pc = BASE + (i << 2)
        lp = decode_ldr_pc(app, pc, w)
        if lp and lp[2] == 0x40E4DF02:
            reg = lp[0]
            # Track reg (and simple mov rX, reg) up to 96 instructions forward until reg overwritten or pop {..., pc}
            tracked = {reg}
            for j in range(1, 96):
                va = pc + 4 * j
                if va >= BASE + len(app):
                    break
                wj = words[i + j]
                ls = decode_ldr_str_imm(wj)
                if ls:
                    op, rt, rn, off = ls
                    if rn in tracked and off == 0x74:
                        if op.startswith("LDR"):
                            readers.add(va)
                        else:
                            writers.add(va)
                    if op.startswith("LDR") and rt in tracked and rn != rt:
                        tracked.discard(rt)
                # simple mov rd, rm
                if (wj & 0x0FEF0FF0) == 0x01A00000:
                    rd = (wj >> 12) & 0xF
                    rm = wj & 0xF
                    if rm in tracked:
                        tracked.add(rd)
                    elif rd in tracked:
                        tracked.discard(rd)
                # pop {..., pc} or bx lr terminates function scan
                if wj == 0xE12FFF1E or ((wj & 0x0FFF8000) == 0x08BD8000):
                    break
    exp_readers = {
        0x40518930, 0x4051BE60, 0x4051F254, 0x4051F604, 0x4051F770,
        0x40521858, 0x40521860, 0x40521888, 0x405D7B5C, 0x405DAB64,
    }
    exp_writers = {0x4051D418, 0x405D7B64, 0x405D7B78, 0x405DB550, 0x405E3E7C}
    check(readers == exp_readers, "Whole-image 0x40E4DF76 readers (exact 10)", str(sorted(hex(x) for x in readers)))
    check(writers == exp_writers, "Whole-image 0x40E4DF76 writers (exact 5)", str(sorted(hex(x) for x in writers)))

    # 12-bit LE packed Bayer layout verification in Unicorn 2.1.4 (0x405B2F7C read & 0x405B2F3C write)
    mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    code_base = 0x405B2000
    mu.mem_map(code_base, 0x2000)
    mu.mem_write(code_base, app[code_base - BASE:code_base - BASE + 0x2000])
    buf_va = 0x42000000
    mu.mem_map(buf_va, 0x10000)
    sp_va = 0x43000000
    mu.mem_map(sp_va - 0x4000, 0x4000)
    rng = random.Random(20270101)
    W, H = 16, 8
    grid = [[rng.randint(0, 0xFFF) for _ in range(W)] for _ in range(H)]
    # Pin boundary cases on row 0
    grid[0][0], grid[0][1], grid[0][2], grid[0][3] = 0x000, 0xFFF, 0xA5A, 0x5A5
    # Pack expected little-endian 12-bit pairs
    packed = bytearray()
    for y in range(H):
        for x in range(0, W, 2):
            p0, p1 = grid[y][x], grid[y][x + 1]
            packed.append(p0 & 0xFF)
            packed.append(((p0 >> 8) & 0xF) | ((p1 & 0xF) << 4))
            packed.append((p1 >> 4) & 0xFF)
    mu.mem_write(buf_va, bytes(packed))
    read_mismatches = 0
    ret_addr = code_base + 0x1FFC
    for y in range(H):
        for x in range(W):
            mu.reg_write(UC_ARM_REG_R0, buf_va)
            mu.reg_write(UC_ARM_REG_R1, x)
            mu.reg_write(UC_ARM_REG_R2, y)
            mu.reg_write(UC_ARM_REG_R3, W)
            mu.reg_write(UC_ARM_REG_SP, sp_va - 0x100)
            mu.reg_write(UC_ARM_REG_LR, ret_addr)
            mu.emu_start(0x405B2F7C, ret_addr)
            got = mu.reg_read(UC_ARM_REG_R0)
            if got != grid[y][x]:
                read_mismatches += 1
    # Test 0x405B2F3C (write) into zeroed buffer and compare exact bytes against packed
    mu.mem_write(buf_va, bytes(len(packed)))
    for y in range(H):
        for x in range(W):
            mu.reg_write(UC_ARM_REG_R0, buf_va)
            mu.reg_write(UC_ARM_REG_R1, x)
            mu.reg_write(UC_ARM_REG_R2, y)
            mu.reg_write(UC_ARM_REG_R3, W)
            # 5th arg (pixel value) on stack [sp]
            mu.reg_write(UC_ARM_REG_SP, sp_va - 0x100)
            mu.mem_write(sp_va - 0x100, struct.pack("<I", grid[y][x]))
            mu.reg_write(UC_ARM_REG_LR, ret_addr)
            mu.emu_start(0x405B2F3C, ret_addr)
    written = bytes(mu.mem_read(buf_va, len(packed)))
    check(
        read_mismatches == 0 and written == bytes(packed),
        "Unicorn 12-bit LE packed Bayer layout (0x405B2F7C read & 0x405B2F3C write, 128 pixels)",
        f"read_mismatches={read_mismatches}, bytes_match={written == bytes(packed)}",
    )

    # DCF pairing & collision check from primary bytes
    dcf_exts = []
    for i in range(10):
        p = u32(app, 0x40D79BB4 + i * 4)
        dcf_exts.append(cstr(app, p).decode("ascii"))
    check("RAW" not in dcf_exts and dcf_exts[0] == "JPG", "DCF extension table 0x40D79BB4 excludes .RAW", str(dcf_exts))
    # Verify T1 DCF vtable (0x40D7978C) entries
    check(
        u32(app, 0x40D7978C + 0x3C) == 0x401D1420
        and u32(app, 0x40D7978C + 0x40) == 0x401D2734
        and u32(app, 0x40D7978C + 0x50) == 0x401D0FDC
        and u32(app, 0x40D7978C + 0x70) == 0x401D08A0,
        "DCF Table 1 (0x40D7978C): next_filename=0x401D1420, add_file=0x401D2734, max_file=0x401D0FDC, max_dir=0x401D08A0",
    )
    # Verify 0x401CDA00 early-return on existing dir & 0x401D285C self-heal in add_file
    check(
        decode_branch(0x401CDA50, u32(app, 0x401CDA50)) == ("B", 0x401CDAB0, 0x0)
        and decode_branch(0x401D2860, u32(app, 0x401D2860)) == ("B", 0x401D2898, 0x1),
        "DCF empty-card edge case: 0x401CDA00 returns early if dir exists on FAT; 0x401D285C..94 self-heals dirEntry",
    )
    # Verify 0x4051F3F0 4-byte null-termination (9999 rollover truncates 10000 -> 1000)
    check(
        decode_ldr_str_imm(u32(app, 0x4051F3F0)) == ("STRB", 6, 13, 0xF0),
        "0x4051F3F0 writes NUL at sp+0xF0 (4-char file number cap; wFileNum==9999 -> '1000')",
    )


# ---------------------------------------------------------------------------
# Section 6: Unicorn 2.1.4 Emulation of 5-Word In-Place Patch + Multiboot Check
# ---------------------------------------------------------------------------


def run_emulation_case(
    app: bytes,
    patch_map: Dict[int, int],
    entry_va: int,
    *,
    calib_ret: int = 0,
    open_ret: int = 0x1234,
    colddata_74: int = 0,
    w_file_num: int = 41,
    dir_num: int = 100,
    W: int = 4000,
    H: int = 3000,
    bitmode: int = 2,
    buf_va: int = 0x42000000,
    dark_flag: int = 0,
) -> Dict[str, object]:
    """Run fresh Unicorn 2.1.4 emulation of ViewCB_RawData or View_RawDPCProcess."""
    mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)

    # Map entire APP slice [0x40000000, 0x40E39000) + .bss/RAM [0x40E39000, 0x41400000) + stack [0x43000000, 0x43010000)
    app_map_size = (len(app) + 0xFFF) & ~0xFFF
    mu.mem_map(BASE, app_map_size)
    patched_app = bytearray(app)
    for va, word in patch_map.items():
        struct.pack_into("<I", patched_app, va - BASE, word)
    mu.mem_write(BASE, bytes(patched_app))

    ram_start = BASE + app_map_size
    ram_size = 0x41400000 - ram_start
    mu.mem_map(ram_start, ram_size)

    # Stack & descriptor memory
    stack_base = 0x43000000
    mu.mem_map(stack_base, 0x10000)
    sp_init = stack_base + 0x8000
    raw_desc_va = stack_base + 0xC000
    # raw_desc: [0]=W, [4]=H, [0x13]=CFA (1 -> SENSOR_FIRST_PIXEL_RG)
    mu.mem_write(raw_desc_va, struct.pack("<IIIIBBBB", W, H, 0, 0, 0, 0, 0, 1))

    # Populate runtime globals read by ViewCB_RawData, View_RawDPCProcess, 0x4051F210
    # COLDDATA u16@[0x40E4DF76]
    mu.mem_write(0x40E4DF76, struct.pack("<H", colddata_74))
    # FilmCam [0x40E6592C+2] = 0 (not FilmCam)
    mu.mem_write(0x40E6592C + 2, b"\x00")
    # nShutSec u16@[0x413AD268] = 0 (<1s)
    mu.mem_write(0x413AD268, struct.pack("<H", 0))
    # DCF globals: [0x40E65950+0xF8C] = 1 (SD), [0x40E65950+0xF94] = dir_num, 0x40E66901 = "_FUJI", 0x40E66907 = "DSCF"
    mu.mem_write(0x40E65950 + 0xF8C, b"\x01")
    mu.mem_write(0x40E65950 + 0xF94, struct.pack("<H", dir_num))
    mu.mem_write(0x40E66901, b"_FUJI\x00")
    mu.mem_write(0x40E66907, b"DSCF\x00")
    # [0x413D36C4+0x258] = 0 (_16b.RAW off)
    mu.mem_write(0x413D36C4 + 0x258, b"\x00")
    # Pointer globals for View_RawDPCProcess / ViewCB_RawData tail checks
    ptr_block = stack_base + 0xD000
    for ptr_va, slot in [(0x40D65430, 0), (0x40D65424, 0x200), (0x40D6541C, 0x400)]:
        mu.mem_write(ptr_va, struct.pack("<I", ptr_block + slot))
    # [0x40E7AF10] = 0 (profiling inactive)
    mu.mem_write(0x40E7AF10, struct.pack("<I", 0))

    # For View_RawDPCProcess (5th arg on stack)
    mu.mem_write(sp_init, struct.pack("<I", dark_flag))

    log: Dict[str, object] = {
        "opens": [],
        "writes": [],
        "closes": [],
        "calls": [],
        "prints": [],
        "entered_f210": False,
        "forbidden": [],
    }

    def read_uc_cstr(va: int, limit: int = 160) -> str:
        raw = bytes(mu.mem_read(va, limit))
        return raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")

    def ret_stub(ret_val: Optional[int] = None) -> None:
        if ret_val is not None:
            mu.reg_write(UC_ARM_REG_R0, ret_val & 0xFFFFFFFF)
        mu.reg_write(UC_ARM_REG_PC, mu.reg_read(UC_ARM_REG_LR))

    # Hook OS/VFS/DCF/printf/callee boundaries; let real firmware memset(0x4000CDF0),
    # sprintf(0x4000CEB0), strcat(0x400595B8), 0x4051892C, 0x4051F76C, 0x4051F210 execute natively!
    def hook_code(uc: Uc, address: int, size: int, user_data: object) -> None:
        if address == 0x4051F210:
            log["entered_f210"] = True
            return
        if address in (0x4051E3A8, 0x400BBF50, 0x4006F450, 0x402B390C):
            log["forbidden"].append(address)
            ret_stub(0)
            return
        if address == 0x4000CD00:  # tick getter
            ret_stub(1234)
            return
        if address == 0x40004064:  # printf
            fmt = read_uc_cstr(uc.reg_read(UC_ARM_REG_R0))
            log["prints"].append(fmt)
            ret_stub(0)
            return
        if address in (0x400410BC, 0x400410CC):  # log helpers
            ret_stub(0)
            return
        if address == 0x4051B340:  # OpenCalib50Mode
            log["calls"].append(("0x4051B340", uc.reg_read(UC_ARM_REG_R0)))
            ret_stub(calib_ret)
            return
        if address == 0x40534998:  # DCF max key getter(u16* dir, u32* file)
            p_dir = uc.reg_read(UC_ARM_REG_R0)
            p_file = uc.reg_read(UC_ARM_REG_R1)
            uc.mem_write(p_dir, struct.pack("<H", dir_num))
            uc.mem_write(p_file, struct.pack("<I", w_file_num))
            log["calls"].append(("0x40534998", w_file_num))
            ret_stub(0)
            return
        if address == 0x40535430:  # DirMake/Change(drive, path)
            path = read_uc_cstr(uc.reg_read(UC_ARM_REG_R1))
            log["calls"].append(("0x40535430", uc.reg_read(UC_ARM_REG_R0), path))
            ret_stub(0)
            return
        if address == 0x4013F4AC:  # vfsOpen(path, flags)
            path = read_uc_cstr(uc.reg_read(UC_ARM_REG_R0))
            flags = uc.reg_read(UC_ARM_REG_R1)
            log["opens"].append((path, flags))
            ret_stub(open_ret)
            return
        if address == 0x401408E8:  # vfsWrite(fd, buf, len)
            fd = uc.reg_read(UC_ARM_REG_R0)
            buf = uc.reg_read(UC_ARM_REG_R1)
            length = uc.reg_read(UC_ARM_REG_R2)
            log["writes"].append((fd, buf, length))
            ret_stub(length)
            return
        if address == 0x4013F604:  # vfsClose(fd)
            log["closes"].append(uc.reg_read(UC_ARM_REG_R0))
            ret_stub(0)
            return
        if address == 0x402CE16C:  # 3A/WB subsample
            log["calls"].append(("0x402CE16C", uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1)))
            ret_stub(0)
            return
        if address == 0x405B3528:  # DP_FixDefPix
            log["calls"].append(("0x405B3528", uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1)))
            ret_stub(0)
            return
        if address in (0x4006A074, 0x40126930):  # sleep / timestamp
            log["calls"].append((hex(address), uc.reg_read(UC_ARM_REG_R0)))
            ret_stub(0)
            return

    mu.hook_add(UC_HOOK_CODE, hook_code)

    # Sentinel callee-saved registers
    sentinels = {
        UC_ARM_REG_R4: 0xDEAD0004,
        UC_ARM_REG_R5: 0xDEAD0005,
        UC_ARM_REG_R6: 0xDEAD0006,
        UC_ARM_REG_R7: 0xDEAD0007,
        UC_ARM_REG_R8: 0xDEAD0008,
        UC_ARM_REG_R9: 0xDEAD0009,
        UC_ARM_REG_R10: 0xDEAD000A,
        UC_ARM_REG_R11: 0xDEAD000B,
    }
    for reg, val in sentinels.items():
        mu.reg_write(reg, val)

    sentinel_lr = stack_base + 0xF000
    mu.mem_write(sentinel_lr, struct.pack("<I", 0xE1A00000))  # nop
    mu.reg_write(UC_ARM_REG_R0, 0)
    mu.reg_write(UC_ARM_REG_R1, buf_va)
    mu.reg_write(UC_ARM_REG_R2, bitmode)
    mu.reg_write(UC_ARM_REG_R3, raw_desc_va)
    mu.reg_write(UC_ARM_REG_SP, sp_init)
    mu.reg_write(UC_ARM_REG_LR, sentinel_lr)

    log["uc_error"] = None
    try:
        mu.emu_start(entry_va, sentinel_lr, count=200_000)
    except UcError as exc:
        log["uc_error"] = str(exc)

    log["r0"] = mu.reg_read(UC_ARM_REG_R0)
    log["pc"] = mu.reg_read(UC_ARM_REG_PC)
    log["sp_ok"] = mu.reg_read(UC_ARM_REG_SP) == sp_init
    log["callee_saved_ok"] = all(mu.reg_read(reg) == val for reg, val in sentinels.items())
    return log


def validate_patch_emulation_and_stages(app: bytes, md: Cs) -> None:
    print("\n=== Section 6: Candidate 5-Word Patch Emulation (Unicorn 2.1.4) & Multiboot Stages ===")

    # Verify exact stock words & patched instruction disassembly
    patch_map: Dict[int, int] = {}
    for va, (stock_w, patch_w, exp_asm) in PATCH_WORDS.items():
        actual_stock = u32(app, va)
        got_asm = disasm_one(md, patch_w, va)
        check(
            actual_stock == stock_w and got_asm == exp_asm,
            f"Patch site {va:#010x}: stock={stock_w:#010x} -> patch={patch_w:#010x} ({got_asm})",
        )
        patch_map[va] = patch_w

    # Case A1: Normal shot (0x4051B340 == 0, COLDDATA+0x74 == 0)
    res_a = run_emulation_case(app, patch_map, 0x4049F0C8, calib_ret=0, open_ret=0x1234, colddata_74=0)
    exp_len = 3000 * (3 * 4000 // 2)  # 18,000,000 bytes
    call_names = [c[0] for c in res_a["calls"]]
    check(res_a["pc"] == 0x4300F000 and res_a["r0"] == 0, "Case A: returns cleanly with r0 == 0")
    check(res_a["sp_ok"] and res_a["callee_saved_ok"], "Case A: preserves SP and all callee-saved regs {r4..r11}")
    check(
        res_a["opens"] == [("D:\\DCIM\\100_FUJI\\DSCF0042.RAW", 0x25)],
        "Case A: opens exact path D:\\DCIM\\100_FUJI\\DSCF0042.RAW with flags 0x25",
        str(res_a["opens"]),
    )
    check(
        res_a["writes"] == [(0x1234, 0x42000000, exp_len)],
        f"Case A: single vfsWrite(fd=0x1234, buf=0x42000000, len={exp_len}) with NO Mode-3 footer",
        str(res_a["writes"]),
    )
    check(res_a["closes"] == [0x1234], "Case A: closes fd 0x1234")
    check(res_a["forbidden"] == [], "Case A: NEVER calls ClbtClacRawSnr / 0x400BBF50 / malloc / 0x402B390C")
    check(
        "0x402CE16C" in call_names and "0x405B3528" in call_names
        and call_names.index("0x402CE16C") < call_names.index("0x405B3528"),
        "Case A: STILL calls 0x402CE16C then 0x405B3528 (DP_FixDefPix) afterwards",
        str(call_names),
    )

    # Case A2 (defensive): COLDDATA+0x74 == 3 -> patch word 5 STILL skips Mode-3 footer & NULL deref
    # Note: because 0x4049F220 checks stock 0x4051892C == 3, ViewCB_RawData invokes 0x4051F210 twice
    # (pre-DPC + post-DPC) when COLDDATA+0x74==3, but BOTH invocations skip the Mode-3 footer (0x74/0x374)!
    res_a3 = run_emulation_case(app, patch_map, 0x4049F0C8, calib_ret=0, open_ret=0x1234, colddata_74=3)
    check(
        res_a3["uc_error"] is None
        and res_a3["writes"] == [(0x1234, 0x42000000, exp_len), (0x1234, 0x42000000, exp_len)]
        and res_a3["forbidden"] == []
        and res_a3["r0"] == 0,
        "Case A2 (defensive COLDDATA+0x74==3): patch word 5 skips Mode-3 footer & NULL deref (0 footer writes; note 0x4049F220 causes 2nd Mode-2 write if COLDDATA+0x74==3)",
        str(res_a3["writes"]),
    )

    # Case B: Calibration abort (0x4051B340 == 1)
    res_b = run_emulation_case(app, patch_map, 0x4049F0C8, calib_ret=1, open_ret=0x1234, colddata_74=0)
    check(
        res_b["r0"] == 0 and res_b["sp_ok"] and res_b["callee_saved_ok"]
        and not res_b["entered_f210"] and res_b["opens"] == [] and res_b["writes"] == []
        and [c[0] for c in res_b["calls"]] == ["0x4051B340"],
        "Case B (0x4051B340==1): aborts cleanly, 0 opens/writes, returns 0",
    )

    # Case C: Open failure (0x4013F4AC == 0)
    res_c = run_emulation_case(app, patch_map, 0x4049F0C8, calib_ret=0, open_ret=0, colddata_74=0)
    c_names = [c[0] for c in res_c["calls"]]
    check(
        res_c["r0"] == 0 and res_c["sp_ok"] and res_c["callee_saved_ok"]
        and res_c["opens"] == [("D:\\DCIM\\100_FUJI\\DSCF0042.RAW", 0x25)]
        and res_c["writes"] == [] and res_c["closes"] == []
        and any("Fail to Open Path3" in p for p in res_c["prints"])
        and "0x402CE16C" in c_names and "0x405B3528" in c_names,
        "Case C (open fail): no write/close, logs error, STILL runs 0x402CE16C & 0x405B3528, returns 0",
    )

    # Case D: View_RawDPCProcess (0x4049FAA8) with stock COLDDATA+0x74 == 0
    res_d = run_emulation_case(app, patch_map, 0x4049FAA8, calib_ret=0, open_ret=0x1234, colddata_74=0, dark_flag=1)
    d_names = [c[0] for c in res_d["calls"]]
    check(
        res_d["pc"] == 0x4300F000 and res_d["sp_ok"] and res_d["callee_saved_ok"]
        and not res_d["entered_f210"] and res_d["opens"] == [] and res_d["writes"] == []
        and "0x405B3528" in d_names,
        "Case D (View_RawDPCProcess, COLDDATA+0x74==0): NEVER calls 0x4051F210, 0 file I/O, runs DP_FixDefPix",
    )

    # Unicorn Mutant Controls (each MUST violate Case A invariants)
    m1_map = {k: v for k, v in patch_map.items() if k != 0x4051F254}
    res_m1 = run_emulation_case(app, m1_map, 0x4049F0C8, calib_ret=0, open_ret=0x1234, colddata_74=0)
    check(res_m1["opens"] == [] and res_m1["writes"] == [], "Unicorn Mutant M1 (omit 0x4051F254): fails to write (proves word 3 required)")

    m2_map = {k: v for k, v in patch_map.items() if k != 0x4051F450}
    res_m2 = run_emulation_case(app, m2_map, 0x4049F0C8, calib_ret=0, open_ret=0x1234, colddata_74=0)
    check(0x4051E3A8 in res_m2["forbidden"] and 0x400BBF50 in res_m2["forbidden"],
          "Unicorn Mutant M2 (omit 0x4051F450): trips ClbtClacRawSnr & 0x400BBF50 (proves word 4 required)")

    m3_map = dict(patch_map)
    m3_map[0x4049F1E8] = 0xEB020009  # bl #0x4051F214 (misses push prologue -> corrupts stack/regs)
    res_m3 = run_emulation_case(app, m3_map, 0x4049F0C8, calib_ret=0, open_ret=0x1234, colddata_74=0)
    check(
        res_m3["uc_error"] is not None or not (res_m3["sp_ok"] and res_m3["callee_saved_ok"] and res_m3["pc"] == 0x4300F000),
        "Unicorn Mutant M3 (0x4049F1E8 target +4 B): fails cleanly as expected",
        f"uc_error={res_m3['uc_error']}",
    )

    m4_map = {k: v for k, v in patch_map.items() if k != 0x4051F604}
    res_m4 = run_emulation_case(app, m4_map, 0x4049F0C8, calib_ret=0, open_ret=0x1234, colddata_74=3)
    footer_lens = [w[2] for w in res_m4["writes"] if w[2] in (0x74, 0x374)]
    check(
        len(footer_lens) >= 2 and 0x402B390C in res_m4["forbidden"],
        "Unicorn Mutant M4 (omit 0x4051F604 w/ COLDDATA+0x74==3): attempts Mode-3 footer writes (proves word 5 defense)",
        f"footer_lens={[hex(x) for x in footer_lens]}",
    )

    # Multiboot 6-stage table check (freshly decoded from APP [0xB00, 0xBC0))
    t = struct.unpack_from("<32I", app, 0xB00)
    rows = [t[8 + 4 * k:11 + 4 * k] for k in range(6)]
    hole = (0x4C59, 0x56D1)
    stage_ids = (9, 11, 23, 28, 29, 32)
    stage_ranges: List[List[Tuple[int, int]]] = [
        [(0x100, rows[0][0]), (hole[1], rows[0][1]), (t[5], hole[0]),
         (t[6], rows[0][2]), (t[2], t[3]), (t[3], APP_SIZE // 0x200)]
    ]
    for k in range(1, 6):
        stage_ranges.append(list(zip(rows[k - 1], rows[k])) + ([hole] if k == 1 else []))

    expected_words = list(struct.unpack_from("<6I", app, 0xB94))
    computed_words = [sum(sum(app[s * 0x200:e * 0x200]) for s, e in sr) & 0xFFFF for sr in stage_ranges]
    check(
        computed_words == expected_words,
        "Fresh 6-stage multiboot table reproduces all 6 stock sums [0x40000B94..0x40000BA8]",
        str([hex(x) for x in computed_words]),
    )

    # Check exact stage membership, .text CodeSentry region 0, and .bss exclusion for all 5 patch addresses
    bss_lo = BASE + t[7]
    bss_hi = BASE + ((t[11] + 63) & ~63)
    check((bss_lo, bss_hi) == (0x40E37C00, 0x40E68880), "Decoded .bss zeroed range == [0x40E37C00, 0x40E68880)")

    stage_hits: Dict[int, List[int]] = {}
    for va in sorted(PATCH_WORDS.keys()):
        off = va - BASE
        sec = off // 0x200
        owners = [sid for sid, sr in zip(stage_ids, stage_ranges) if any(s <= sec < e for s, e in sr)]
        stage_hits[va] = owners
        in_text = 0x40001820 <= va < 0x40D5EFD0
        not_bss = not (bss_lo <= va < bss_hi)
        not_stock_zero = u32(app, va) != 0
        check(
            len(owners) == 1 and in_text and not_bss and not_stock_zero,
            f"Patch {va:#010x}: stage {owners[0]}, in .text [0x40001820,0x40D5EFD0), non-.bss, non-zero stock word",
            f"sector={sec:#x}",
        )
    print(f"  [INFO] Patch stage summary: { {hex(k): v for k, v in stage_hits.items()} }")


def main() -> int:
    app = APP_PATH.read_bytes()
    colddata = COLDDATA_PATH.read_bytes()
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)

    validate_inputs_and_mutants(app, colddata, md)

    words = struct.unpack_from(f"<{len(app) // 4}I", app, 0)
    targets = {
        0x4015F1DC,
        0x40185858,
        0x40449248,
        0x40D73230,
        0x40D73234,
        0x40D73350,
        0x40D7379C,
        0x40D737A8,
        0x4051892C,
        0x4051F76C,
        0x4051F210,
        0x405216F0,
        0x40E4DF76,
    }
    refs = scan_whole_image_refs(words, targets)

    validate_t503_q1(app, words, refs, md)
    validate_t503_q2(app, words, refs, md)
    validate_t503_q3(app, refs, md)
    validate_t503_q4(app, refs, md)
    validate_t504_and_dcf(app, words, refs, md)
    validate_patch_emulation_and_stages(app, md)

    print(f"\nSUMMARY: {PASS_CNT} PASS, {FAIL_CNT} FAIL")
    return 0 if FAIL_CNT == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
