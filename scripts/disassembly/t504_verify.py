#!/usr/bin/env python3
"""T-504 (XHF-762) offline verification script for ViewCB_RawData & built-in .RAW writer.

Read-only static verification + Unicorn 2.1.4 unit emulation of 0x405B2F7C / 0x405B2F3C.
Exits 0 if all checks PASS, 1 on any FAIL, 2 on input hash mismatch.
"""

from __future__ import annotations

import hashlib
import random
import struct
import sys
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_ARM, Cs
from unicorn import UC_ARCH_ARM, UC_MODE_ARM, Uc
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_SP,
)

ROOT = Path(__file__).resolve().parents[2]
BIN_PATH = ROOT / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
CD_PATH = ROOT / "research/captures/colddata-backup-2026-12-02.bin"

EXPECTED_BIN_SIZE = 14_910_464
EXPECTED_BIN_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
EXPECTED_CD_SIZE = 1024
EXPECTED_CD_SHA256 = "9657f8000efe79d4566f4060b142a4f8265cd6e0ee6959c3d37e7c997fbaf036"

BASE_VA = 0x40000000
CONTAINER_DELTA = 0x08FE3D20

PASS_COUNT = 0
FAIL_COUNT = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASS_COUNT, FAIL_COUNT
    if cond:
        PASS_COUNT += 1
        print(f"PASS: {name}" + (f" ({detail})" if detail else ""))
    else:
        FAIL_COUNT += 1
        print(f"FAIL: {name}" + (f" ({detail})" if detail else ""))


def sha256_file(path: Path) -> tuple[int, str]:
    h = hashlib.sha256()
    size = 0
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            size += len(chunk)
            h.update(chunk)
    return size, h.hexdigest()


def u32(data: bytes, va: int) -> int:
    return struct.unpack_from("<I", data, va - BASE_VA)[0]


def cstr(data: bytes, va: int) -> str:
    off = va - BASE_VA
    end = data.find(b"\x00", off, off + 512)
    if end == -1:
        raise ValueError(f"Unterminated string at 0x{va:08X}")
    return data[off:end].decode("ascii", errors="strict")


def decode_branch_target(va: int, word: int) -> tuple[str, int, int] | None:
    """Independent manual A32 B/BL/BLX-imm decoder."""
    if (word & 0xFE000000) == 0xFA000000:
        imm24 = word & 0xFFFFFF
        if imm24 & 0x800000:
            imm24 -= 0x1000000
        h = ((word >> 24) & 1) << 1
        return ("BLX_imm", 0xE, va + 8 + (imm24 << 2) + h)
    if (word & 0x0E000000) == 0x0A000000:
        imm24 = word & 0xFFFFFF
        if imm24 & 0x800000:
            imm24 -= 0x1000000
        cond = (word >> 28) & 0xF
        kind = "BL" if (word & 0x0F000000) == 0x0B000000 else "B"
        return (kind, cond, va + 8 + (imm24 << 2))
    return None


def decode_ldr_pc_pool(data: bytes, va: int, word: int) -> tuple[int, int, int] | None:
    """Independent manual A32 LDR Rt, [pc, #+/-imm12] decoder -> (rt, pool_va, value)."""
    if (word & 0x0F7F0000) in (0x051F0000, 0x059F0000):
        u = (word >> 23) & 1
        imm = word & 0xFFF
        rt = (word >> 12) & 0xF
        pool_va = va + 8 + (imm if u else -imm)
        off = pool_va - BASE_VA
        if 0 <= off <= len(data) - 4:
            return (rt, pool_va, struct.unpack_from("<I", data, off)[0])
    return None


def decode_mem_imm_offset(word: int) -> tuple[str, int, int] | None:
    """Independent manual A32 LDR/STR/LDRB/STRB/LDRH/STRH immediate-offset decoder -> (op, rn, signed_off)."""
    if (word & 0x0E000000) == 0x04000000:
        p = (word >> 24) & 1
        u = (word >> 23) & 1
        b = (word >> 22) & 1
        l = (word >> 20) & 1
        rn = (word >> 16) & 0xF
        imm12 = word & 0xFFF
        if p == 0 and ((word >> 21) & 1) == 1:
            return None  # LDRT/STRT
        op = ("LDR" if l else "STR") + ("B" if b else "")
        return (op, rn, imm12 if u else -imm12)
    if (word & 0x0E400090) == 0x00400090:
        u = (word >> 23) & 1
        l = (word >> 20) & 1
        sh = (word >> 5) & 0x3
        rn = (word >> 16) & 0xF
        imm8 = ((word >> 4) & 0xF0) | (word & 0xF)
        if sh == 1:
            op = "LDRH" if l else "STRH"
        elif sh == 2 and l == 1:
            op = "LDRSB"
        elif sh == 3 and l == 1:
            op = "LDRSH"
        else:
            return None
        return (op, rn, imm8 if u else -imm8)
    return None


def main() -> int:
    # 0. Hash gate
    if not BIN_PATH.is_file() or not CD_PATH.is_file():
        print("ERROR: Missing required input file(s)")
        return 2
    b_size, b_sha = sha256_file(BIN_PATH)
    c_size, c_sha = sha256_file(CD_PATH)
    if (b_size, b_sha) != (EXPECTED_BIN_SIZE, EXPECTED_BIN_SHA256) or (c_size, c_sha) != (
        EXPECTED_CD_SIZE,
        EXPECTED_CD_SHA256,
    ):
        print(f"ERROR: Input hash/size mismatch: bin=({b_size}, {b_sha}), cd=({c_size}, {c_sha})")
        return 2

    data = BIN_PATH.read_bytes()
    cd = CD_PATH.read_bytes()
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)

    check("Input main-app size & SHA-256", True, f"{b_size} B, {b_sha[:12]}...")
    check("Input colddata backup size & SHA-256", True, f"{c_size} B, {c_sha[:12]}...")
    cd_74 = struct.unpack_from("<H", cd, 0x74)[0]
    check("COLDDATA backup u16@+0x74 (0x40E4DF76) is 0", cd_74 == 0, f"value=0x{cd_74:04X}")

    # Helper to verify instruction via both Capstone and manual words
    def assert_insn(va: int, expected_word: int, expected_mnem: str, label: str) -> None:
        w = u32(data, va)
        insns = list(md.disasm(data[va - BASE_VA : va - BASE_VA + 4], va))
        ok = (w == expected_word) and bool(insns) and insns[0].mnemonic == expected_mnem
        got = f"0x{w:08X} ({insns[0].mnemonic} {insns[0].op_str})" if insns else f"0x{w:08X}"
        check(label, ok, f"@0x{va:08X}: {got}")

    def assert_bl(va: int, target: int, label: str, expected_kind: str = "BL") -> None:
        w = u32(data, va)
        dec = decode_branch_target(va, w)
        insns = list(md.disasm(data[va - BASE_VA : va - BASE_VA + 4], va))
        ok = (
            dec is not None
            and dec[0] == expected_kind
            and dec[2] == target
            and bool(insns)
            and insns[0].mnemonic.startswith(expected_kind.lower().split("_")[0])
        )
        check(label, ok, f"@0x{va:08X} -> 0x{dec[2]:08X}" if dec else f"@0x{va:08X} not branch")

    # 1. Negative / mutant controls for decoders (including base/address mutant gate)
    sample_bl_va = 0x4049F1D8
    sample_bl_word = u32(data, sample_bl_va)
    check(
        "Mutant gate: branch decoder rejects changed target offset",
        decode_branch_target(sample_bl_va, sample_bl_word ^ 0x10)[2] != 0x4051892C,
    )
    sample_ldr_va = 0x4051892C
    sample_ldr_word = u32(data, sample_ldr_va)
    dec_ldr = decode_ldr_pc_pool(data, sample_ldr_va, sample_ldr_word)
    dec_ldr_mut = decode_ldr_pc_pool(data, sample_ldr_va, sample_ldr_word ^ 0x4)
    check(
        "Mutant gate: LDR pool decoder rejects changed base/pool offset",
        dec_ldr is not None and dec_ldr[2] == 0x40E4DF02 and (dec_ldr_mut is None or dec_ldr_mut[2] != 0x40E4DF02),
    )
    sample_mem_va = 0x40518930
    sample_mem_word = u32(data, sample_mem_va)
    dec_mem = decode_mem_imm_offset(sample_mem_word)
    dec_mem_mut = decode_mem_imm_offset(sample_mem_word ^ 0x2)
    check(
        "Mutant gate: mem-offset decoder rejects changed offset/base",
        dec_mem == ("LDRB", 3, 0x74) and dec_mem_mut != ("LDRB", 3, 0x74),
    )

    # 2. ViewCB_RawData (0x4049F0C8..0x4049F2EC)
    assert_insn(0x4049F0C8, 0xE92D4070, "push", "ViewCB_RawData prologue")
    assert_insn(0x4049F130, 0xE3540000, "cmp", "ViewCB_RawData bitmode==0 (8-bit)")
    assert_insn(0x4049F144, 0xE3540004, "cmp", "ViewCB_RawData bitmode==4 (16-bit)")
    assert_insn(0x4049F154, 0xE0823003, "add", "ViewCB_RawData 12-bit 3*W")
    assert_insn(0x4049F158, 0xE1A030A3, "lsr", "ViewCB_RawData 12-bit 3*W/2 stride")
    check("ViewCB_RawData CFA table 0x4049F174", [u32(data, 0x4049F174 + 4 * i) for i in range(4)] == [0x4049F184, 0x4049F194, 0x4049F19C, 0x4049F1AC])
    assert_bl(0x4049F1CC, 0x4051B340, "ViewCB_RawData calls 0x4051B340")
    assert_insn(0x4049F1D0, 0xE3500000, "cmp", "ViewCB_RawData checks 0x4051B340 return == 0")
    assert_insn(0x4049F1D4, 0x1A000041, "bne", "ViewCB_RawData aborts before saving if != 0")
    assert_bl(0x4049F1D8, 0x4051892C, "ViewCB_RawData mode==1 check")
    assert_bl(0x4049F1E8, 0x4051F76C, "ViewCB_RawData mode 1/2 save gate")
    assert_bl(0x4049F1F0, 0x4051892C, "ViewCB_RawData mode==2 check")
    assert_bl(0x4049F20C, 0x402CE16C, "ViewCB_RawData calls 0x402CE16C")
    assert_bl(0x4049F21C, 0x405B3528, "ViewCB_RawData calls DP_FixDefPix (0x405B3528)")
    assert_bl(0x4049F220, 0x4051892C, "ViewCB_RawData mode==3 check")
    assert_bl(0x4049F230, 0x4051F76C, "ViewCB_RawData mode 3 save gate")
    assert_bl(0x4049F2B4, 0x4006A074, "ViewCB_RawData tail sleep 0x4006A074(3, 0x12C)")
    assert_bl(0x4049F2C4, 0x40126930, "ViewCB_RawData tail perf timestamp 0x40126930(0xB,1,1)")
    assert_insn(0x4049F2E8, 0xE8BD8070, "pop", "ViewCB_RawData epilogue")

    # 3. 0x4051892C and 0x4051F76C internals & whole-image caller census
    assert_insn(0x4051892C, 0xE59F3004, "ldr", "0x4051892C loads 0x40E4DF02")
    check("0x40518938 pool == 0x40E4DF02", u32(data, 0x40518938) == 0x40E4DF02)
    assert_insn(0x40518930, 0xE5D30074, "ldrb", "0x4051892C ldrb [r3, #0x74]")
    assert_insn(0x4051F76C, 0xE59F300C, "ldr", "0x4051F76C loads 0x40E4DF02")
    check("0x4051F780 pool == 0x40E4DF02", u32(data, 0x4051F780) == 0x40E4DF02)
    assert_insn(0x4051F770, 0xE1D337B4, "ldrh", "0x4051F76C ldrh [r3, #0x74]")
    assert_bl(0x4051F77C, 0x4051F210, "0x4051F76C tail-branches to 0x4051F210", expected_kind="B")

    watch_targets = {0x4051892C, 0x4051F76C, 0x4051F210, 0x4049F0C8, 0x4049FAA8, 0x405216F0}
    br_callers: dict[int, list[int]] = {t: [] for t in watch_targets}
    word_refs: dict[int, list[int]] = {t: [] for t in watch_targets}
    cold_ldrs: list[tuple[int, int]] = []
    cold_other_words: set[int] = set()

    for off in range(0, len(data), 4):
        va = BASE_VA + off
        w = struct.unpack_from("<I", data, off)[0]
        if w in watch_targets:
            word_refs[w].append(va)
        if 0x40E4DF00 <= w <= 0x40E4E302 and w != 0x40E4DF02:
            cold_other_words.add(w)
        dec = decode_branch_target(va, w)
        if dec and dec[2] in watch_targets:
            br_callers[dec[2]].append(va)
        pl = decode_ldr_pc_pool(data, va, w)
        if pl and pl[2] == 0x40E4DF02:
            cold_ldrs.append((va, pl[0]))

    check(
        "0x4051892C whole-image callers == 6 (ViewCB_RawData + View_RawDPCProcess)",
        br_callers[0x4051892C] == [0x4049F1D8, 0x4049F1F0, 0x4049F220, 0x4049FBA0, 0x4049FBB8, 0x4049FC30]
        and word_refs[0x4051892C] == [],
        f"branches={[hex(x) for x in br_callers[0x4051892C]]}",
    )
    check(
        "0x4051F76C whole-image callers == 6 (ViewCB_RawData + View_RawDPCProcess + Clbt_RawData)",
        br_callers[0x4051F76C] == [0x4049F1E8, 0x4049F230, 0x4049FBB0, 0x4049FC40, 0x40521870, 0x405218BC]
        and word_refs[0x4051F76C] == [],
        f"branches={[hex(x) for x in br_callers[0x4051F76C]]}",
    )
    check(
        "0x4051F210 whole-image callers == [0x4051F77C]",
        br_callers[0x4051F210] == [0x4051F77C] and word_refs[0x4051F210] == [],
    )
    check(
        "ViewCB_RawData whole-image refs == [0x404A5D8C, 0x404A5FE4, 0x4060F640]",
        br_callers[0x4049F0C8] == [] and word_refs[0x4049F0C8] == [0x404A5D8C, 0x404A5FE4, 0x4060F640],
    )
    check(
        "View_RawDPCProcess whole-image callers == [0x4049FDD8, 0x4049FF24]",
        br_callers[0x4049FAA8] == [0x4049FDD8, 0x4049FF24] and word_refs[0x4049FAA8] == [],
    )
    check(
        "Clbt_RawData (0x405216F0) has 0 direct branch/word refs",
        br_callers[0x405216F0] == [] and word_refs[0x405216F0] == [],
    )
    check("Zero literal word 0x40E4DF76 anywhere in image", 0x40E4DF76 not in cold_other_words)

    # 4. Whole-image census of 0x40E4DF02 + 0x74 accesses (check nearest preceding LDR to rn)
    actual_df76_readers: list[int] = []
    actual_df76_writers: list[int] = []
    for off in range(0, len(data), 4):
        va = BASE_VA + off
        w = struct.unpack_from("<I", data, off)[0]
        m = decode_mem_imm_offset(w)
        if m and m[2] == 0x74 and m[1] not in (13, 15):
            op, rn, _ = m
            # Walk backward up to 0x200 bytes to find the nearest LDR writing rn
            found_cold = False
            for kva in range(va - 4, max(BASE_VA - 4, va - 0x200), -4):
                kw = u32(data, kva)
                pl = decode_ldr_pc_pool(data, kva, kw)
                if pl and pl[0] == rn:
                    found_cold = (pl[2] == 0x40E4DF02)
                    break
                km = decode_mem_imm_offset(kw)
                if km and km[0] in ("LDR", "LDRB", "LDRH") and ((kw >> 12) & 0xF) == rn:
                    # rn was loaded from a pointer/struct (e.g. [0x40D65424]), not literal 0x40E4DF02
                    break
            if found_cold:
                if op.startswith("LDR"):
                    actual_df76_readers.append(va)
                else:
                    actual_df76_writers.append(va)

    expected_readers = [
        0x40518930,  # getter
        0x4051BE60,  # debug COLDDATA print
        0x4051F254,  # raw writer mode 1 check
        0x4051F604,  # raw writer mode 3 footer check
        0x4051F770,  # gate 0x4051F76C
        0x40521858,  # Clbt_RawData printf
        0x40521860,  # Clbt_RawData mode 2 check
        0x40521888,  # Clbt_RawData mode 3 check
        0x405D7B5C,  # WB calib save/restore
        0x405DAB64,  # InitClbtData table copy
    ]
    expected_writers = [
        0x4051D418,  # shell DPC command
        0x405D7B64,  # WB calib set = 2
        0x405D7B78,  # WB calib restore
        0x405DB550,  # Clbt item select
        0x405E3E7C,  # HCE debug handler
    ]
    check(
        "Complete 0x40E4DF76 reader census (10 sites)",
        actual_df76_readers == expected_readers,
        f"found={[hex(x) for x in actual_df76_readers]}",
    )
    check(
        "Complete 0x40E4DF76 writer census (5 sites)",
        actual_df76_writers == expected_writers,
        f"found={[hex(x) for x in actual_df76_writers]}",
    )

    # 5. 0x4051B340, 0x402CE16C, 0x405B3528 checks
    assert_insn(0x4051B360, 0xE5D6322E, "ldrb", "0x4051B340 checks [0x413D36C4+0x22e]")
    assert_insn(0x4051B428, 0xE5D63218, "ldrb", "0x4051B340 checks item [0x413D36C4+0x218]")
    assert_insn(0x4051B444, 0xE3003874, "movw", "0x4051B340 item mask == 0x874 ({2,4,5,6,11})")
    assert_insn(0x4051B62C, 0xE3A00000, "mov", "0x4051B340 normal return == 0")
    assert_insn(0x4051B634, 0xE3A00002, "mov", "0x4051B340 calib return == 2")

    assert_bl(0x402CE1BC, 0x402B68A8, "0x402CE16C calls 0x402B68A8 (WB/AE sampling)")
    assert_bl(0x402CE1DC, 0x402CDAD8, "0x402CE16C optional debug raw write 0x402CDAD8")
    assert_insn(0x405B3574, 0xE3540002, "cmp", "DP_FixDefPix bitmode==2 -> DP_FixDefPix12bit")
    assert_bl(0x405B3598, 0x405B2FAC, "DP_FixDefPix tail-branches to DP_FixDefPix12bit", expected_kind="B")
    assert_bl(0x405B345C, 0x405B2F3C, "DP_FixDefPix12bit writes corrected pixels in place via 0x405B2F3C")

    # 6. Built-in .RAW writer 0x4051F210..0x4051F710 audit
    assert_insn(0x4051F214, 0xE24DDE16, "sub", "0x4051F210 stack sub 0x160")
    check("0x4051F710 == 'D:\\\\DCIM\\\\RAW.RAW'", cstr(data, u32(data, 0x4051F710)) == "D:\\DCIM\\RAW.RAW")
    check("0x4051F714 == 'D:\\\\DCIM\\\\'", cstr(data, u32(data, 0x4051F714)) == "D:\\DCIM\\")
    check("0x4051F74C == '.RAW'", cstr(data, u32(data, 0x4051F74C)) == ".RAW")
    assert_insn(0x4051F254, 0xE1D337B4, "ldrh", "0x4051F210 direct ldrh [0x40E4DF76] mode 1 check")
    assert_bl(0x4051F270, 0x4013F4AC, "0x4051F210 mode 1 open(O_RDONLY=0x10)")
    assert_bl(0x4051F284, 0x4013F598, "0x4051F210 mode 1 fread raw pixels")
    assert_bl(0x4051F2D8, 0x402B3418, "0x4051F210 mode 1 parses 0x74-byte header via 0x402B3418")
    assert_bl(0x4051F34C, 0x40534998, "0x4051F210 mode 2/3 queries DCF max key 0x40534998")
    assert_bl(0x4051F3BC, 0x40535430, "0x4051F210 mode 2/3 mkdir/chdir via 0x40535430")
    assert_insn(0x4051F3DC, 0xE2872001, "add", "0x4051F210 mode 2/3 uses wFileNum + 1")
    assert_bl(0x4051F458, 0x400BBF50, "0x4051F210 calls sp5kSystemCfgSet(0x16, 1) VFP on")
    assert_bl(0x4051F464, 0x4051E3A8, "0x4051F210 calls ClbtClacRawSnr unconditionally")
    assert_bl(0x4051F470, 0x400BBF50, "0x4051F210 calls sp5kSystemCfgSet(0x16, 0) VFP off")
    assert_insn(0x4051F478, 0xE3A01025, "mov", "0x4051F210 open flags == 0x25")
    assert_bl(0x4051F47C, 0x4013F4AC, "0x4051F210 opens .RAW file")
    assert_insn(0x4051F49C, 0xE5D33258, "ldrb", "0x4051F210 _16b.RAW gate [0x413D36C4+0x258]")
    assert_bl(0x4051F4F0, 0x405B2F7C, "0x4051F210 _16b loop calls 0x405B2F7C pixel reader")
    assert_insn(0x4051F510, 0xE1A02202, "lsl", "0x4051F210 _16b shifts 12-bit pixel << 4")
    assert_bl(0x4051F5F0, 0x401408E8, "0x4051F210 writes stride*H raw bytes")
    assert_insn(0x4051F604, 0xE1D337B4, "ldrh", "0x4051F210 direct ldrh [0x40E4DF76] mode 3 check")
    assert_insn(0x4051F618, 0xE1C533B0, "strh", "0x4051F210 mode 3 writes W to 0x41311ED8+0x30")
    assert_insn(0x4051F620, 0xE1C533B2, "strh", "0x4051F210 mode 3 writes H to 0x41311ED8+0x32")
    assert_insn(0x4051F628, 0xE1C533B4, "strh", "0x4051F210 mode 3 writes stride to 0x41311ED8+0x34")
    assert_insn(0x4051F630, 0xE5C53036, "strb", "0x4051F210 mode 3 writes CFA to 0x41311ED8+0x36")
    assert_bl(0x4051F63C, 0x402B390C, "0x4051F210 mode 3 calls 0x402B390C (OB flag)")
    assert_insn(0x4051F648, 0xE5943014, "ldr", "0x4051F210 mode 3 loads desc+0x14 (NULL in ViewCB_RawData!)")
    assert_insn(0x4051F680, 0xE3A02074, "mov", "0x4051F210 mode 3 footer chunk 1 == 0x74")
    assert_bl(0x4051F68C, 0x401408E8, "0x4051F210 mode 3 writes 0x74 bytes from 0x41311ED8")
    assert_insn(0x4051F698, 0xE3A02FDD, "mov", "0x4051F210 mode 3 footer chunk 2 == 0x374")
    assert_bl(0x4051F69C, 0x401408E8, "0x4051F210 mode 3 writes 0x374 bytes from 0x41311ED8")

    # 7. ClbtClacRawSnr (0x4051E3A8..0x4051F210) leak & _SNR.TXT check
    snr_allocs = []
    snr_frees = []
    for va in range(0x4051E3A8, 0x4051F210, 4):
        dec = decode_branch_target(va, u32(data, va))
        if dec:
            if dec[2] == 0x4006F450:
                snr_allocs.append(va)
            elif dec[2] == 0x4006F454:
                snr_frees.append(va)
    check(
        "ClbtClacRawSnr calls alloc (0x4006F450) and NEVER calls free (0x4006F454)",
        snr_allocs == [0x4051E55C] and snr_frees == [],
        f"allocs={[hex(x) for x in snr_allocs]}, frees={snr_frees}",
    )
    check("0x4051ECA8 == '_SNR.TXT'", cstr(data, u32(data, 0x4051ECA8)) == "_SNR.TXT")
    assert_bl(0x4051EA98, 0x4013F4AC, "ClbtClacRawSnr opens _SNR.TXT")
    assert_bl(0x4051EAA8, 0x401408E8, "ClbtClacRawSnr writes raw block binary bytes to _SNR.TXT")

    # 8. Unit test & Unicorn emulation of 0x405B2F7C (read 12-bit) and 0x405B2F3C (write 12-bit)
    # Emulate actual bytes [0x405B2F3C, 0x405B2FAC) in Unicorn!
    CODE_ADDR = 0x405B2F00
    BUF_ADDR = 0x41000000
    STACK_ADDR = 0x42000000
    SENTINEL_LR = 0x40000000

    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    uc.mem_map(CODE_ADDR & ~0xFFF, 0x2000)
    uc.mem_map(BUF_ADDR, 0x10000)
    uc.mem_map(STACK_ADDR - 0x1000, 0x2000)
    uc.mem_map(SENTINEL_LR, 0x1000)
    uc.mem_write(CODE_ADDR, data[CODE_ADDR - BASE_VA : 0x405B2FAC - BASE_VA])

    rng = random.Random(20270101)
    W, H = 16, 6  # even Bayer width
    pixels = [[rng.randrange(0, 4096) for _ in range(W)] for _ in range(H)]

    # Pack according to documented 12-bit LE packed format:
    # pair (p0, p1) -> 3 bytes: B0 = p0 & 0xFF, B1 = ((p0 >> 8) & 0xF) | ((p1 & 0xF) << 4), B2 = (p1 >> 4) & 0xFF
    packed = bytearray()
    for row in pixels:
        for x in range(0, W, 2):
            p0, p1 = row[x], row[x + 1]
            packed.append(p0 & 0xFF)
            packed.append(((p0 >> 8) & 0xF) | ((p1 & 0xF) << 4))
            packed.append((p1 >> 4) & 0xFF)
    uc.mem_write(BUF_ADDR, bytes(packed))

    read_mismatches = 0
    for y in range(H):
        for x in range(W):
            uc.reg_write(UC_ARM_REG_R0, BUF_ADDR)
            uc.reg_write(UC_ARM_REG_R1, x)
            uc.reg_write(UC_ARM_REG_R2, y)
            uc.reg_write(UC_ARM_REG_R3, W)
            uc.reg_write(UC_ARM_REG_SP, STACK_ADDR)
            uc.reg_write(UC_ARM_REG_LR, SENTINEL_LR)
            uc.emu_start(0x405B2F7C, SENTINEL_LR)
            got = uc.reg_read(UC_ARM_REG_R0)
            if got != pixels[y][x]:
                read_mismatches += 1
    check(
        f"Unicorn emulation of 0x405B2F7C matches 12-bit LE packed spec on {W}x{H}={W*H} pixels",
        read_mismatches == 0,
        f"mismatches={read_mismatches}",
    )

    # Also test 0x405B2F3C (12-bit write) round-trip
    write_mismatches = 0
    for y in range(H):
        for x in range(W):
            new_val = (pixels[y][x] ^ 0xA55) & 0xFFF
            uc.reg_write(UC_ARM_REG_R0, BUF_ADDR)
            uc.reg_write(UC_ARM_REG_R1, x)
            uc.reg_write(UC_ARM_REG_R2, y)
            uc.reg_write(UC_ARM_REG_R3, W)
            uc.mem_write(STACK_ADDR, struct.pack("<I", new_val))
            uc.reg_write(UC_ARM_REG_SP, STACK_ADDR)
            uc.reg_write(UC_ARM_REG_LR, SENTINEL_LR)
            uc.emu_start(0x405B2F3C, SENTINEL_LR)
            pixels[y][x] = new_val
    for y in range(H):
        for x in range(W):
            uc.reg_write(UC_ARM_REG_R0, BUF_ADDR)
            uc.reg_write(UC_ARM_REG_R1, x)
            uc.reg_write(UC_ARM_REG_R2, y)
            uc.reg_write(UC_ARM_REG_R3, W)
            uc.reg_write(UC_ARM_REG_SP, STACK_ADDR)
            uc.reg_write(UC_ARM_REG_LR, SENTINEL_LR)
            uc.emu_start(0x405B2F7C, SENTINEL_LR)
            if uc.reg_read(UC_ARM_REG_R0) != pixels[y][x]:
                write_mismatches += 1
    check(
        f"Unicorn emulation of 0x405B2F3C write + 0x405B2F7C read-back on {W*H} pixels",
        write_mismatches == 0,
        f"mismatches={write_mismatches}",
    )

    # 9. Bounded safety check: zero calls to COLDDATA save (0x40125E4C) or NAND flash (0x4015B818 / 0x4015B928)
    # and zero COLDDATA stores in [0x4051F210, 0x4051F710), [0x4051E3A8, 0x4051F210), [0x4051B340, 0x4051B640),
    # [0x402CE16C, 0x402CE1E8), [0x405B3528, 0x405B35E0)
    regions = [
        ("0x4051F210", 0x4051F210, 0x4051F710),
        ("0x4051E3A8", 0x4051E3A8, 0x4051F210),
        ("0x4051B340", 0x4051B340, 0x4051B640),
        ("0x402CE16C", 0x402CE16C, 0x402CE1E8),
        ("0x405B3528", 0x405B3528, 0x405B35E0),
    ]
    forbidden_targets = {0x40125E4C, 0x4015B818, 0x4015B928}
    bad_calls = []
    bad_cold_refs = []
    for name, s, e in regions:
        for va in range(s, e, 4):
            w = u32(data, va)
            dec = decode_branch_target(va, w)
            if dec and dec[2] in forbidden_targets:
                bad_calls.append((name, hex(va), hex(dec[2])))
            pl = decode_ldr_pc_pool(data, va, w)
            if pl and 0x40E4DF02 <= pl[2] < 0x40E4E302:
                # only 0x4051F210 reads 0x40E4DF02+0x74; verify no STR into it nearby
                for k in range(va + 4, min(e, va + 40), 4):
                    m = decode_mem_imm_offset(u32(data, k))
                    if m and m[1] == pl[0] and m[0].startswith("STR"):
                        bad_cold_refs.append((name, hex(k)))
    check(
        "Zero calls to COLDDATA/NAND writers (0x40125E4C/0x4015B818/0x4015B928) in audited functions",
        bad_calls == [],
        f"hits={bad_calls}",
    )
    check(
        "Zero stores via 0x40E4DF02..0x40E4E302 pool loads in audited functions",
        bad_cold_refs == [],
        f"hits={bad_cold_refs}",
    )

    print(f"\nSUMMARY: {PASS_COUNT} PASS, {FAIL_COUNT} FAIL")
    return 0 if FAIL_COUNT == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
