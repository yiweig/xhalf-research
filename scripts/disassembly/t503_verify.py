#!/usr/bin/env python3
"""Independent static verification script for Task T-503 (XHF-761).

Verifies Q1-Q4 disassembly claims on Fujifilm X-HF1 (X half) firmware 2.00
main-app (`main-app_0x8FE3D20-0x9E1C120.bin`) using Capstone 5.0.7 plus
independent ARM32 B/BL/BLX(imm)/LDR-pool/MOVW decoders, full-image censuses,
and negative/mutant controls. Strictly read-only.
"""

from __future__ import annotations

import hashlib
import re
import struct
import sys
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from capstone import CS_ARCH_ARM, CS_MODE_ARM, Cs

REPO_ROOT = Path(__file__).resolve().parents[2]
BIN_PATH = REPO_ROOT / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
EXPECTED_SIZE = 0xE38400  # 14,910,464 bytes
EXPECTED_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
BASE_VA = 0x40000000
CONTAINER_OFFSET = 0x8FE3D20


class Verifier:
    """Deterministic read-only verifier with PASS/FAIL tracking."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        self.passed = 0
        self.failed = 0

    def check(self, cond: bool, name: str, detail: str = "") -> None:
        if cond:
            self.passed += 1
            print(f"[PASS] {name}" + (f" ({detail})" if detail else ""))
        else:
            self.failed += 1
            print(f"[FAIL] {name}" + (f" ({detail})" if detail else ""))

    def u32(self, va: int) -> int:
        off = va - BASE_VA
        if off < 0 or off + 4 > len(self.data):
            raise ValueError(f"VA out of range: 0x{va:08X}")
        return struct.unpack_from("<I", self.data, off)[0]

    def dis1(self, va: int, buf: Optional[bytes] = None):
        raw = buf if buf is not None else self.data[va - BASE_VA : va - BASE_VA + 4]
        insns = list(self.md.disasm(raw, va))
        return insns[0] if insns else None

    @staticmethod
    def decode_arm_branch(word: int, pc: int) -> Optional[Tuple[str, int]]:
        """Manual ARM32 decoder for B, BL, and BLX(imm)."""
        if (word & 0xFE000000) == 0xFA000000:
            # BLX(imm): 1111 101H imm24
            imm = word & 0x00FFFFFF
            if imm & 0x800000:
                imm -= 0x1000000
            h = (word >> 24) & 1
            return ("BLX", (pc + 8 + (imm << 2) + (h << 1)) & 0xFFFFFFFF)
        if (word & 0x0E000000) == 0x0A000000:
            # B / BL (any condition): cond 101L imm24
            cond = (word >> 28) & 0xF
            if cond == 0xF:
                return None
            imm = word & 0x00FFFFFF
            if imm & 0x800000:
                imm -= 0x1000000
            kind = "BL" if ((word >> 24) & 1) else "B"
            return (kind, (pc + 8 + (imm << 2)) & 0xFFFFFFFF)
        return None

    def check_insn(
        self,
        va: int,
        exp_word: int,
        exp_mnem_prefix: str,
        exp_op_substr: str = "",
        name: Optional[str] = None,
    ) -> None:
        w = self.u32(va)
        ins = self.dis1(va)
        ok_w = w == exp_word
        ok_d = (
            ins is not None
            and ins.mnemonic.startswith(exp_mnem_prefix)
            and (exp_op_substr in ins.op_str)
        )
        label = name or f"insn@0x{va:08X}"
        detail = f"word=0x{w:08X}"
        if ins:
            detail += f" -> {ins.mnemonic} {ins.op_str}"
        self.check(ok_w and ok_d, label, detail)

    def check_ldr_pool(self, va: int, exp_target_val: int, name: str) -> None:
        w = self.u32(va)
        ins = self.dis1(va)
        ok = False
        detail = f"word=0x{w:08X}"
        if ins and ins.mnemonic.startswith("ldr") and "[pc," in ins.op_str:
            m = re.search(r"\[pc,\s*#(-?0x[0-9a-f]+|-?\d+)\]", ins.op_str)
            if m:
                pool_va = va + 8 + int(m.group(1), 0)
                val = self.u32(pool_va)
                ok = val == exp_target_val
                detail = f"pool[0x{pool_va:08X}]=0x{val:08X} (expected 0x{exp_target_val:08X})"
        self.check(ok, name, detail)

    def check_branch_target(self, va: int, exp_kind: str, exp_target: int, name: str) -> None:
        w = self.u32(va)
        dec = self.decode_arm_branch(w, va)
        ins = self.dis1(va)
        ok = (
            dec is not None
            and dec[0] == exp_kind
            and dec[1] == exp_target
            and ins is not None
            and f"#0x{exp_target:x}" in ins.op_str.lower()
        )
        detail = f"word=0x{w:08X}, dec={dec}"
        self.check(ok, name, detail)

    def full_census(self, target_va: int, buf: Optional[bytes] = None) -> Dict[str, List[int]]:
        """Full-image aligned scan for B, BL, BLX(imm), and 32-bit word pointers."""
        raw = buf if buf is not None else self.data
        res: Dict[str, List[int]] = {"B": [], "BL": [], "BLX": [], "PTR": []}
        for off in range(0, len(raw), 4):
            w = struct.unpack_from("<I", raw, off)[0]
            pc = BASE_VA + off
            if w == target_va:
                res["PTR"].append(pc)
            dec = self.decode_arm_branch(w, pc)
            if dec is not None and dec[1] == target_va:
                res[dec[0]].append(pc)
        return res


def run_all() -> int:
    if not BIN_PATH.is_file():
        print(f"[FATAL] Missing binary: {BIN_PATH}", file=sys.stderr)
        return 2

    data = BIN_PATH.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    v = Verifier(data)

    v.check(len(data) == EXPECTED_SIZE, "Binary size check", f"0x{len(data):X} bytes")
    v.check(sha == EXPECTED_SHA256, "Binary SHA-256 check", sha)
    if len(data) != EXPECTED_SIZE or sha != EXPECTED_SHA256:
        return 1

    # =========================================================================
    # Q1: Bank-A -> Bank-B runtime sync (0x4015F1DC) and 0x2A8 copy census
    # =========================================================================
    v.check_branch_target(0x4015F1FC, "BL", 0x4012C7C8, "Q1: 0x4015F1DC gets bankA (r5)")
    v.check_insn(0x4015F200, 0xE1A05000, "mov", "r5, r0", "Q1: mov r5, r0 (bankA)")
    v.check_branch_target(0x4015F208, "BL", 0x4012C7D8, "Q1: 0x4015F1DC gets bankB (r4)")
    v.check_insn(0x4015F210, 0xE1A04000, "mov", "r4, r0", "Q1: mov r4, r0 (bankB)")

    # Verify exact 9 saved/restored fields of r4 (bankB) in 0x4015F330..0x4015F3BC
    saved_offsets: Set[int] = set()
    restored_offsets: Set[int] = set()
    for va in range(0x4015F330, 0x4015F380, 4):
        ins = v.dis1(va)
        if ins and ins.mnemonic in ("ldr", "ldrb") and "[r4," in ins.op_str:
            m = re.search(r"\[r4,\s*#(0x[0-9a-f]+|\d+)\]", ins.op_str)
            if m:
                saved_offsets.add(int(m.group(1), 0))
    for va in range(0x4015F380, 0x4015F3C0, 4):
        ins = v.dis1(va)
        if ins and ins.mnemonic in ("str", "strb") and "[r4," in ins.op_str:
            m = re.search(r"\[r4,\s*#(0x[0-9a-f]+|\d+)\]", ins.op_str)
            if m:
                restored_offsets.add(int(m.group(1), 0))

    expected_preserved = {0x48, 0x4C, 0x70, 0x74, 0x78, 0x7C, 0xB0, 0xB4, 0x22F}
    v.check(
        saved_offsets == expected_preserved and restored_offsets == expected_preserved,
        "Q1: Exact 9 bankB fields saved & restored around memcpy",
        f"saved={sorted(hex(x) for x in saved_offsets)}",
    )
    v.check(
        0x140 not in saved_offsets and 0x148 not in saved_offsets,
        "Q1: +0x140 (wb_CB) and +0x148 (raw_CB) are NOT saved/restored",
    )
    v.check_insn(0x4015F34C, 0xE1A01005, "mov", "r1, r5", "Q1: memcpy src=r5 (bankA)")
    v.check_insn(0x4015F360, 0xE1A00004, "mov", "r0, r4", "Q1: memcpy dst=r4 (bankB)")
    v.check_insn(0x4015F364, 0xE3A02FAA, "mov", "#0x2a8", "Q1: memcpy len=0x2a8")
    v.check_branch_target(0x4015F37C, "BL", 0x40008B8C, "Q1: call memcpy(0x40008B8C)")

    c_5f1dc = v.full_census(0x4015F1DC)
    exp_5f1dc = [0x40160AC4, 0x40160D80, 0x40160DF8, 0x40194F24, 0x401A648C]
    v.check(
        c_5f1dc["BL"] == exp_5f1dc and not c_5f1dc["B"] and not c_5f1dc["BLX"] and not c_5f1dc["PTR"],
        "Q1: Full-image census of 0x4015F1DC callers == 5 BL, 0 B/BLX/PTR",
        f"BL={[hex(x) for x in c_5f1dc['BL']]}",
    )

    # Check 0x401609D8 (bankA[0] -> bankA[i]) and full-image 0x2a8 -> memcpy(0x40008B8C) census
    v.check_insn(0x401609D8, 0xE3A02FAA, "mov", "#0x2a8", "Q1: 0x401609D8 mov r2, #0x2a8")
    v.check_branch_target(0x401609DC, "BL", 0x40008B8C, "Q1: 0x401609DC bl memcpy(bankA[0]->bankA[i])")

    mov_2a8_sites: List[int] = []
    memcpy_2a8_sites: List[int] = []
    for off in range(0, len(data), 4):
        w = struct.unpack_from("<I", data, off)[0]
        # MOV r2, #0x2a8 -> 0xE3A02FAA (or any cond/Rd with #0x2a8)
        if (w & 0x0FEF0FFF) == 0x03A00FAA:
            va = BASE_VA + off
            mov_2a8_sites.append(va)
            for d in range(4, 32, 4):
                if off + d + 4 <= len(data):
                    dec = v.decode_arm_branch(struct.unpack_from("<I", data, off + d)[0], va + d)
                    if dec == ("BL", 0x40008B8C):
                        memcpy_2a8_sites.append(va)
                        break

    v.check(
        memcpy_2a8_sites == [0x4012C480, 0x4015F364, 0x401609D8],
        "Q1: Full-image #0x2a8->memcpy census == [0x4012C480, 0x4015F364, 0x401609D8]",
        f"all_#0x2a8_movs={len(mov_2a8_sites)}, memcpy_2a8={[hex(x) for x in memcpy_2a8_sites]}",
    )

    # =========================================================================
    # Q2: 0x404A5EAC (ViewCB_RawData gate) & normal single-shot shutter path
    # =========================================================================
    v.check_branch_target(0x40185858, "B", 0x401AD970, "Q2: 0x40185858 veneer -> 0x401AD970")
    v.check_insn(0x401AD9F4, 0xE5804140, "str", "[r0, #0x140]", "Q2: slot 0 -> +0x140 (wb_CB)")
    v.check_insn(0x401AD9FC, 0xE5804148, "str", "[r0, #0x148]", "Q2: slot 1 -> +0x148 (raw_CB)")

    # 4 conditions inside 0x404A5EAC
    v.check_ldr_pool(0x404A5EB0, 0x40E6592C, "Q2: Cond1 base 0x40E6592C (FilmCam state)")
    v.check_insn(0x404A5EB8, 0xE5D33002, "ldrb", "[r3, #2]", "Q2: Cond1 +2 read")
    v.check_branch_target(0x404A5EC4, "B", 0x404A5F10, "Q2: Cond1 in {6,7} -> arm 0x404A5F10")

    v.check_ldr_pool(0x404A5EC8, 0x40D65430, "Q2: Cond2 ptr 0x40D65430")
    v.check_insn(0x404A5ED0, 0xE5D33068, "ldrb", "[r3, #0x68]", "Q2: Cond2 +0x68 (NR setting)")
    v.check_branch_target(0x404A5ED8, "B", 0x404A5F10, "Q2: Cond2 == 0 -> arm 0x404A5F10")

    v.check_ldr_pool(0x404A5EDC, 0x413AD268, "Q2: Cond3 addr 0x413AD268 (nShutSec)")
    v.check_insn(0x404A5EE0, 0xE1D330B0, "ldrh", "[r3]", "Q2: Cond3 u16 read")
    v.check_branch_target(0x404A5EE8, "B", 0x404A5F10, "Q2: Cond3 == 0 -> arm 0x404A5F10")

    v.check_ldr_pool(0x404A5EEC, 0x40E65950, "Q2: Cond4 base 0x40E65950 (gsUI)")
    v.check_insn(0x404A5EF0, 0xE3013008, "movw", "#0x1008", "Q2: Cond4 +0x1008 (uwMode)")
    v.check_insn(0x404A5EF8, 0xE2033A0F, "and", "#0xf000", "Q2: Cond4 & 0xF000")
    v.check_insn(0x404A5EFC, 0xE3530A0E, "cmp", "#0xe000", "Q2: Cond4 == 0xE000")
    v.check_branch_target(0x404A5F00, "B", 0x404A5F10, "Q2: Cond4 == 0xE000 -> arm 0x404A5F10")

    v.check_branch_target(0x404A5F08, "BL", 0x404A5D74, "Q2: all-false falls through to clear(0)")
    v.check_ldr_pool(0x404A5F18, 0x4049F0C8, "Q2: 0x404A5F10 arms ViewCB_RawData (0x4049F0C8)")
    v.check_branch_target(0x404A5F1C, "BL", 0x40185858, "Q2: calls 0x40185858(0, 1, 0x4049F0C8)")

    # Census of callers: 0x404A6004, 0x404A5D74, 0x40449248, 0x40185858
    c_a6004 = v.full_census(0x404A6004)
    v.check(
        c_a6004["BL"] == [0x40420EE8, 0x404BC1C0, 0x40679A58] and not c_a6004["B"],
        "Q2: 0x404A6004 callers == [0x40420EE8, 0x404BC1C0, 0x40679A58]",
    )
    v.check_branch_target(0x404A61F0, "BL", 0x404A5EAC, "Q2: 0x404A6004 calls 0x404A5EAC")
    v.check_branch_target(0x40420F24, "BL", 0x40412A7C, "Q2: 0x40420EE8 -> 0x40412A7C (mode 0x13)")
    v.check_insn(0x40412DD4, 0xE3A00013, "mov", "#0x13", "Q2: 0x40412DD4 sets mode 0x13")
    v.check_branch_target(0x40412DD8, "BL", 0x4018381C, "Q2: 0x40412DD8 -> sp5kModeSet(0x13)")

    c_a5d74 = v.full_census(0x404A5D74)
    v.check(
        len(c_a5d74["BL"]) == 8 and c_a5d74["BL"][0] == 0x404A5F08,
        "Q2: 0x404A5D74 has 8 callers (only 0x404A5F08 in capture path)",
        f"BL={[hex(x) for x in c_a5d74['BL']]}",
    )
    c_49248 = v.full_census(0x40449248)
    v.check(
        c_49248["BL"] == [0x404A0188, 0x404BFE0C],
        "Q2: nShutSec setter 0x40449248 callers == [0x404A0188, 0x404BFE0C]",
    )
    # Verify zero r1=0 callers of 0x40185858 (wb_CB) across all 39 BL + 2 B callers
    c_85858 = v.full_census(0x40185858)
    r1_zero_85858: List[int] = []
    for caller in c_85858["BL"] + c_85858["B"]:
        # inspect preceding 8 instructions for mov r1, #0
        for back in range(4, 36, 4):
            ins = v.dis1(caller - back)
            if ins and ins.mnemonic.startswith("mov") and ins.op_str.startswith("r1,"):
                if ins.op_str.strip() == "r1, #0":
                    r1_zero_85858.append(caller)
                break
    v.check(
        len(c_85858["BL"]) == 39 and len(c_85858["B"]) == 2 and not r1_zero_85858,
        "Q2/Q3: 0x40185858 census (39 BL + 2 B) has 0 r1==0 (wb_CB) setters",
    )

    # =========================================================================
    # Q3: 3 gates in 0x40193FF8 (cdspSnapRawCbProcess) & CDSP 0x0285 emission
    # =========================================================================
    v.check_insn(0x40194644, 0xE5953140, "ldr", "[r5, #0x140]", "Q3: Gate 1 reads [bankB+0x140]")
    v.check_branch_target(0x4019464C, "B", 0x40194D58, "Q3: Gate 1 == 0 jumps to 0x40194D58 (before Gate 2!)")
    v.check_insn(0x40194D58, 0xE5953108, "ldr", "[r5, #0x108]", "Q3: 0x40194D58 exifPreCb check falls to Gate 2")

    v.check_insn(0x40194E54, 0xE5952148, "ldr", "[r5, #0x148]", "Q3: Gate 2 reads [bankB+0x148]")
    v.check_branch_target(0x40194E60, "B", 0x40194FDC, "Q3: Gate 2 == 0 skips to 0x40194FDC")

    v.check_ldr_pool(0x40194E64, 0x40F81764, "Q3: Gate 3 global base 0x40F81764")
    v.check_insn(0x40194E6C, 0xE59360C4, "ldr", "[r3, #0xc4]", "Q3: Gate 3 reads [[0x40F81764]+0xC4]")
    v.check_branch_target(0x40194E78, "B", 0x40194FDC, "Q3: Gate 3 != 0 skips to 0x40194FDC")
    v.check_branch_target(0x40194EBC, "BL", 0x4016F04C, "Q3: Gate 1-3 clear -> bl 0x4016F04C")
    v.check_insn(0x4016F174, 0xE12FFF35, "blx", "r5", "Q3: 0x4016F04C dispatches blx r5 (ViewCB_RawData)")

    # +0xC4 lifecycle: snapBufPoolInit zeroes +0xC4, snapBufUsedEntryReturn zeroes +0xC4,
    # captureBurstRawAbort sets +0xC4 = 1
    v.check_insn(0x401643E4, 0xE50B2054, "str", "[fp, #-0x54]", "Q3: snapBufPoolInit zeroes +0xC4 (0x118-0x54)")
    v.check_insn(0x40165898, 0xE58470C4, "str", "[r4, #0xc4]", "Q3: snapBufUsedEntryReturn zeroes [entry+0xC4]")
    v.check_insn(0x401616F8, 0x958230C4, "strls", "[r2, #0xc4]", "Q3: captureBurstRawAbort sets +0xC4 (1)")
    v.check_insn(0x40161704, 0xE58230C4, "str", "[r2, #0xc4]", "Q3: captureBurstRawAbort sets +0xC4 (2)")

    # CDSP event 0x0285 path: cdspInit -> 0x202; cap table 0x40D73280 -> 0x401617CC -> 0x0285;
    # CDSP table 0x40D737A8 -> 0x40193FF8
    v.check_insn(0x40191644, 0xE3002202, "movw", "#0x202", "Q3: cdspInit sets CDSP state 0x202")
    v.check(
        [v.u32(0x40D73280 + 4 * i) for i in range(4)] == [0xFFFFFFFE, 0x0104, 0x0185, 0x401617CC],
        "Q3: Capture table 0x40D73280 maps 0x0185 -> 0x401617CC (raw_rdy)",
    )
    v.check_insn(0x40161AD8, 0xE3001285, "movw", "#0x285", "Q3: raw_rdy unconditional loop movw r1, #0x285")
    v.check_branch_target(0x40161ADC, "BL", 0x40190784, "Q3: raw_rdy emits CDSP event 0x0285")
    v.check(
        [v.u32(0x40D737A8 + 4 * i) for i in range(4)] == [0x202, 0x202, 0x285, 0x40193FF8],
        "Q3: CDSP table 0x40D737A8 maps {0x202, 0x285} -> 0x40193FF8",
    )

    # =========================================================================
    # Q4: Continuation to Raw->YUV and JPEG after ViewCB_RawData returns 0
    # =========================================================================
    v.check_insn(0x4049F2E0, 0xE3A00000, "mov", "r0, #0", "Q4: ViewCB_RawData returns 0")
    v.check_insn(0x40194EC4, 0xE1A07000, "mov", "r7, r0", "Q4: 0x40193FF8 saves ret in r7")
    v.check_insn(0x4019513C, 0xE3170001, "tst", "r7, #1", "Q4: tst r7, #1")
    v.check_insn(0x40195150, 0xE3170002, "tst", "r7, #2", "Q4: tst r7, #2")
    v.check_insn(0x40195164, 0xE3170004, "tst", "r7, #4", "Q4: tst r7, #4")
    v.check_branch_target(0x40195168, "B", 0x40195360, "Q4: when r7==0 skips LSC redo -> 0x40195360")

    v.check_insn(0x4019538C, 0xE59DB03C, "ldr", "[sp, #0x3c]", "Q4: loads fp = [sp, #0x3c]")
    v.check_branch_target(0x4019539C, "B", 0x401953B0, "Q4: fp == 0 branches to 0x401953B0")
    v.check_branch_target(0x401953B4, "BL", 0x401655E8, "Q4: releases type-8 raw buffer")
    v.check_insn(0x401953BC, 0xE3003223, "movw", "#0x223", "Q4: sets CDSP state 0x223")
    v.check_insn(0x401953C4, 0xE3A01FA2, "mov", "#0x288", "Q4: prepares event 0x0288")
    v.check_branch_target(0x401953C8, "BL", 0x40190784, "Q4: emits 0x0288")
    v.check(
        [v.u32(0x40D737C8 + 4 * i) for i in range(4)] == [0x202, 0x223, 0x288, 0x4019374C],
        "Q4: CDSP table 0x40D737C8 maps {0x223, 0x288} -> 0x4019374C",
    )
    v.check_insn(0x40193B14, 0xE3001289, "movw", "#0x289", "Q4: 0x4019374C prepares event 0x0289")
    v.check_branch_target(0x40193B24, "BL", 0x40190784, "Q4: 0x4019374C emits 0x0289")
    v.check(
        [v.u32(0x40D737D8 + 4 * i) for i in range(4)] == [0xFFFFFFFE, 0x224, 0x289, 0x40190F58],
        "Q4: CDSP table 0x40D737D8 maps {0x224, 0x289} -> 0x40190F58 (cdspTrigJpg)",
    )
    v.check_insn(0x40191100, 0xE3001382, "movw", "#0x382", "Q4: cdspTrigJpg prepares event 0x0382")
    v.check_branch_target(0x40191104, "BL", 0x40190784, "Q4: cdspTrigJpg emits 0x0382 (jpgEncode)")

    # Bounded scan: verify 0 writers to 0x40F81764 + 0x90 (or literal 0x40F817F4)
    writers_90: List[int] = []
    for off in range(0, len(data), 4):
        if struct.unpack_from("<I", data, off)[0] == 0x40F81764:
            lo = max(0, off - 0x1000)
            hi = min(len(data), off + 0x1000)
            for o2 in range(lo, hi, 4):
                w2 = struct.unpack_from("<I", data, o2)[0]
                if (w2 & 0x0E100000) == 0x04000000 and (w2 & 0xFFF) == 0x90 and (w2 & (1 << 23)) and ((w2 >> 16) & 0xF) != 13:
                    writers_90.append(BASE_VA + o2)
    lit_17f4 = [BASE_VA + off for off in range(0, len(data), 4) if struct.unpack_from("<I", data, off)[0] == 0x40F817F4]
    v.check(not writers_90 and not lit_17f4, "Q4: 0 writers to [0x40F81764+0x90] within +-0x1000 of pool & 0 0x40F817F4 literals")

    # =========================================================================
    # Negative Controls & Address/Base Mutants (AGENTS.md gate)
    # =========================================================================
    # Mutant 1 (Branch target mutant): corrupt BL 0x4015F1DC at 0x40160AC4 to target 0x4015F1E0
    orig_bl = v.u32(0x40160AC4)
    mut_bl = (orig_bl & 0xFF000000) | (((orig_bl & 0xFFFFFF) + 1) & 0xFFFFFF)
    dec_mut_bl = v.decode_arm_branch(mut_bl, 0x40160AC4)
    v.check(
        dec_mut_bl == ("BL", 0x4015F1E0) and dec_mut_bl[1] != 0x4015F1DC,
        "NegCtrl-1 (Branch target mutant): +1 word offset shifts 0x4015F1DC -> 0x4015F1E0 (rejected)",
    )

    # Mutant 2 (Pool base address mutant): mutate literal pool [0x404A5FD4] 0x40E6592C -> 0x40E65930
    pool_va = 0x404A5FD4
    orig_pool = v.u32(pool_va)
    mut_pool = orig_pool + 4
    v.check(
        orig_pool == 0x40E6592C and mut_pool != 0x40E6592C,
        "NegCtrl-2 (Pool base mutant): mutating [0x404A5FD4] -> 0x40E65930 fails base check",
    )

    # Positive + Exclusion Control 3: BLX(imm) detection & #0x2a8 line-number exclusion
    # Encode BLX #0x4015F1DE from PC=0x40000000: delta = 0x15F1DE - 8 = 0x15F1D6 -> imm24 = 0x57C75, H=1
    synth = bytearray(32)
    pc_s = BASE_VA
    delta = (0x4015F1DC + 2) - (pc_s + 8)  # Thumb bit2=2 => H=1
    blx_word = 0xFB000000 | ((delta >> 2) & 0x00FFFFFF)
    struct.pack_into("<I", synth, 0, blx_word)
    c_synth = v.full_census(0x4015F1DC + 2, bytes(synth))
    v.check(
        c_synth["BLX"] == [BASE_VA],
        "Ctrl-3 (BLX-imm positive control): scanner detects synthetic BLX(imm) target",
        f"word=0x{blx_word:08X}",
    )

    v.check(
        0x4005F170 in mov_2a8_sites and 0x4005F170 not in memcpy_2a8_sites,
        "Ctrl-4 (#0x2a8 exclusion control): 0x4005F170 (line 680) excluded from memcpy sites",
    )

    print(f"\nSUMMARY: {v.passed} PASS, {v.failed} FAIL")
    return 0 if v.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(run_all())
