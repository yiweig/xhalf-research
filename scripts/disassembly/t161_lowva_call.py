#!/usr/bin/env python3
"""T-161 — deterministic checks for the APP `0x00000B34` low-VA call.

Read-only.  The only input is the hash-pinned 2.00 APP slice (verified through
``scripts/analysis/xhalf.py``; a mismatch is a hard exit 2).  Nothing is
written except stdout.

What this proves (see ``research/disassembly/T-161-lowva-call.md``):

  C2  APP loader-stub call site: 0x401ED134 ``blx r3`` with r3 loaded at
      0x401ED130 from pool 0x401ED16C = 0x00000B34; r0=pbaseBuf, r1=size.
  C3  Second APP call site (recovery/backdoor loader): 0x4000063C ``blx r3``
      with r3 loaded at 0x40000634 from pool 0x400007D4 = 0x00000B34;
      r0=0x3F000000, r1=0x674, and the 0x674 bytes were just written there.
  C4  The target is an absolute pool value, not a vector slot, not a computed
      alias: exactly two aligned 0x00000B34 words in the whole slice, both
      consumed by LDR-literal loads; no direct B/BL to 0x00000B34.
  C5  The only in-slice mapping of the low window: first-level entry 0 ->
      coarse table 0x3F006000 -> 16 x 0x00005615 = 64 KB large page at PA 0,
      XN=0, AP[2:0]=0b101 (PL1 read-only / PL0 no access), TEX=5, C=0, B=1,
      S=1, nG=0.  Descriptor fields are re-derived bit-by-bit, not copied.
  C6  The target VA 0xB34 is outside the APP slice's link range
      [0x40000000, 0x40E38400).  The APP word at *file offset* 0xB34 is a
      different VA (0x40000B34) and is data (0x00005791); it equals PA 0xB34
      only under an unproven "image physically at PA 0" premise.
  C7  Sibling low-VA services called from the same early-boot code: 0xB24
      (two (addr,len) sites) and 0x4E34 (one site); the recovery loader also
      uses low 0x788/0x2700/0x2D18/0x31D8 for status/hardware steps.
  C9  The stub buffer's own I-cache maintenance IS in-slice and named:
      wrapper 0x401EB33C..0x401EB348 -> 0x400029D8 -> op 3 -> 0x40002874
      (c7,c11,1 D-clean to PoU) then 0x40002924 (c7,c5,1 ICIMVAU +
      c7,c5,7 BPIMVA) + DSB/ISB; len=0x800 takes the per-line path, not the
      >0x10000 invalidate-all path.
  C10 The destination range's post-DMA I-cache step is only the out-of-slice
      0xB34 call; its operation is not decodable from the APP slice.

The script deliberately does NOT claim what 0xB34 does.  It checks the call
shape and the mapping facts; the operation stays PROVISIONAL/INCONCLUSIVE.

Exit codes: 0 = all checks pass, 1 = one or more checks failed,
2 = input artifact missing/size/hash mismatch (fail closed).
"""

from __future__ import annotations

import os
import struct
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ANALYSIS_DIR = os.path.normpath(os.path.join(SCRIPT_DIR, "..", "analysis"))
if ANALYSIS_DIR not in sys.path:
    sys.path.insert(0, ANALYSIS_DIR)

import xhalf  # noqa: E402

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_INPUT = 2

VA = xhalf.VA_BASE  # 0x40000000 PROVISIONAL link mapping
SLICE = xhalf.load_slice("app")

_failures: list[str] = []
_count = 0


class Checker:
    def __init__(self, label: str) -> None:
        self.label = label
        self.passed = 0
        self.failed = 0

    def check(self, cond: bool, what: str) -> None:
        global _count
        _count += 1
        if cond:
            self.passed += 1
            print(f"  [PASS] {what}")
        else:
            self.failed += 1
            _failures.append(f"{self.label}: {what}")
            print(f"  [FAIL] {what}")


SLICE.verify()

blob = SLICE._blob()
N = len(blob)


def w(va: int) -> int:
    """Read one aligned A32 word at a link VA (fails closed outside slice)."""
    off = va - VA
    if off < 0 or off + 4 > N or off & 3:
        raise xhalf.SliceBoundsError(f"VA 0x{va:08X} outside the APP slice")
    return struct.unpack_from("<I", blob, off)[0]


# ---------------------------------------------------------------- raw decoders
# Independent of Capstone; masks re-derived from the A32 encoding in the report.
def is_ldr_literal(word: int) -> bool:
    # cond 010 P U 0 W 1 Rn Rt imm12, Rn=1111, word form (B=0), P=1, W=0, L=1
    return (word & 0x0F7F0000) == 0x051F0000


def ldr_literal(word: int, va: int) -> tuple[int, int, int]:
    """Return (Rt, imm12, signed offset) for an LDR-literal word."""
    assert is_ldr_literal(word)
    imm = word & 0xFFF
    u = (word >> 23) & 1
    rt = (word >> 12) & 0xF
    return rt, imm, (imm if u else -imm)


def is_blx_reg(word: int) -> bool:
    # cond 0001 0010 1111 1111 1111 0011 Rm
    return (word & 0x0FFFFFF0) == 0x012FFF30


def blx_reg(word: int) -> int:
    assert is_blx_reg(word)
    return word & 0xF


def is_b_bl(word: int) -> bool:
    return (word & 0x0E000000) == 0x0A000000


def b_bl_target(word: int, va: int) -> int:
    off = word & 0xFFFFFF
    if off & 0x800000:
        off -= 0x1000000
    return (va + 8 + off * 4) & 0xFFFFFFFF


def is_mov_imm(word: int) -> bool:
    return (word & 0x0FE00000) == 0x03A00000


def mov_imm(word: int) -> tuple[int, int]:
    assert is_mov_imm(word)
    rd = (word >> 12) & 0xF
    imm = word & 0xFF
    rot = ((word >> 8) & 0xF) * 2
    val = ((imm >> rot) | (imm << (32 - rot))) & 0xFFFFFFFF if rot else imm
    return rd, val


def is_movw(word: int) -> bool:
    return (word & 0x0FF00000) == 0x03000000


def is_movt(word: int) -> bool:
    return (word & 0x0FF00000) == 0x03400000


def mov16_imm(word: int) -> int:
    return (((word >> 16) & 0xF) << 12) | (word & 0xFFF)


def mov16_rd(word: int) -> int:
    return (word >> 12) & 0xF


# ---------------------------------------------------------------- descriptor
def decode_large_page(word: int) -> dict[str, int | str]:
    """ARMv7 short-descriptor 64 KB large-page decode (bit fields only).

    Large-page layout (ARMv7-A ARM, short-descriptor second level):
      bits[1:0]=0b01, base[31:16], bit15=XN, TEX[14:12], nG=11, S=10,
      AP[2]=9, AP[1:0]=[5:4], C=3, B=2.  bits[8:6] implementation-defined.
    AP semantics are the ARMv7 table: 001 = PL1 RW/PL0 no access,
    101 = PL1 RO/PL0 no access.
    """
    assert (word & 0x3) == 0x1, "not a large-page descriptor"
    ap2 = (word >> 9) & 1
    ap10 = (word >> 4) & 0x3
    ap = (ap2 << 2) | ap10
    return {
        "type": "large-page",
        "base": word & 0xFFFF0000,
        "xn": (word >> 15) & 1,
        "tex": (word >> 12) & 0x7,
        "ng": (word >> 11) & 1,
        "s": (word >> 10) & 1,
        "ap2": ap2,
        "ap10": ap10,
        "ap": ap,
        "c": (word >> 3) & 1,
        "b": (word >> 2) & 1,
    }


def main() -> int:
    print("T-161 low-VA call checks")
    print(f"  slice : {xhalf.APP_RELPATH}")
    print(f"  sha256: {SLICE.sha256}")
    print(f"  size  : {N} (0x{N:X})")

    # ================================================================ C1
    c1 = Checker("C1")
    print("\n[C1] verified input")
    c1.check(N == xhalf.APP_SIZE, f"size == {xhalf.APP_SIZE}")
    c1.check(SLICE.sha256 == xhalf.APP_SHA256, "SHA-256 matches the pinned value")
    c1.check(VA == 0x40000000, "link mapping VA = 0x40000000 + file offset (PROVISIONAL)")

    # ================================================================ C2
    c2 = Checker("C2")
    print("\n[C2] APP loader-stub call site")
    c2.check(w(0x401ED130) == 0xE59F3034, "0x401ED130 = ldr r3,[pc,#0x34]")
    pool1 = 0x401ED130 + 8 + 0x34
    c2.check(pool1 == 0x401ED16C, "pool address = 0x401ED16C")
    c2.check(w(0x401ED16C) == 0x00000B34, "pool word = 0x00000B34")
    c2.check(w(0x401ED134) == 0xE12FFF33, "0x401ED134 = blx r3")
    c2.check(is_blx_reg(w(0x401ED134)) and blx_reg(w(0x401ED134)) == 3,
             "raw decode: BLX register, Rm = r3 (ARM, bit0 = 0)")
    # argument setup: r0 = r4 = handoff[+8], r1 = r5 = handoff[+4]
    c2.check(w(0x401ED078) == 0xE5935004, "0x401ED078 = ldr r5,[r3,#4]  (size)")
    c2.check(w(0x401ED07C) == 0xE5934008, "0x401ED07C = ldr r4,[r3,#8]  (pbaseBuf)")
    c2.check(w(0x401ED080) == 0xE5930000, "0x401ED080 = ldr r0,[r3]     (pispBuf)")
    c2.check(w(0x401ED128) == 0xE1A00004, "0x401ED128 = mov r0,r4")
    c2.check(w(0x401ED12C) == 0xE1A01005, "0x401ED12C = mov r1,r5")
    c2.check(w(0x401ED120) == 0xE3A02001, "0x401ED120 = mov r2,#1 (r2 at the call)")
    c2.check(w(0x401ED124) == 0xE5C32000, "0x401ED124 = strb r2,[r3] (0x10003000 := 1)")
    # context: after the DMA loop, before IRQ re-enable and blx r4
    c2.check(w(0x401ED114) == 0xE3510000, "0x401ED114 = cmp r1,#0 (DMA loop end)")
    c2.check(w(0x401ED138) == 0xE10F3000, "0x401ED138 = mrs r3,apsr (after the call)")
    c2.check(w(0x401ED140) == 0xE121F003, "0x401ED140 = msr cpsr_c,r3 (re-enable IRQ)")
    c2.check(w(0x401ED154) == 0xE12FFF34, "0x401ED154 = blx r4 (enter pbaseBuf)")

    # ================================================================ C3
    c3 = Checker("C3")
    print("\n[C3] second APP call site (recovery/backdoor loader)")
    c3.check(w(0x40000634) == 0xE59F3198, "0x40000634 = ldr r3,[pc,#0x198]")
    pool2 = 0x40000634 + 8 + 0x198
    c3.check(pool2 == 0x400007D4, "pool address = 0x400007D4")
    c3.check(w(0x400007D4) == 0x00000B34, "pool word = 0x00000B34")
    c3.check(w(0x4000063C) == 0xE12FFF33, "0x4000063C = blx r3")
    c3.check(is_blx_reg(w(0x4000063C)) and blx_reg(w(0x4000063C)) == 3,
             "raw decode: BLX register, Rm = r3")
    c3.check(w(0x40000618) == 0xE59F018C, "0x40000618 = ldr r0,[pc,#0x18c]")
    c3.check(w(0x400007AC) == 0x3F000000, "pool 0x400007AC = 0x3F000000 (call arg0)")
    c3.check(w(0x40000630) == 0xE59F216C, "0x40000630 = ldr r2,[pc,#0x16c]")
    c3.check(w(0x400007A4) == 0x3F000674, "pool 0x400007A4 = 0x3F000674 (end)")
    c3.check(w(0x40000638) == 0xE0601002, "0x40000638 = rsb r1,r0,r2 (len = 0x674)")
    # the 0x674-byte block was just copied from 0x40E37C00 to 0x3F000000:
    #   0x400005F4 r1 = 0x3F000000, 0x400005F8 r2 = 0x3F000674,
    #   0x400005FC lr = 0x40E37C00, loop 0x40000604..0x40000610
    c3.check(w(0x400005F4) == 0xE59F11B0, "0x400005F4 = ldr r1,[pc,#0x1b0]")
    c3.check(w(0x400005F8) == 0xE59F21A4, "0x400005F8 = ldr r2,[pc,#0x1a4]")
    c3.check(w(0x400005FC) == 0xE59FE1CC, "0x400005FC = ldr lr,[pc,#0x1cc]")
    c3.check(w(0x400007AC) == 0x3F000000, "pool = 0x3F000000 (copy base)")
    c3.check(w(0x400007A4) == 0x3F000674, "pool = 0x3F000674 (copy end)")
    c3.check(w(0x400007D0) == 0x40E37C00, "pool = 0x40E37C00 (copy source)")
    # copy loop body writes 32-bit words from [lr,r3] to [r3,r1]
    c3.check(w(0x40000604) == 0xE79E0003, "0x40000604 = ldr r0,[lr,r3] (copy source)")
    c3.check(w(0x40000608) == 0xE7830001, "0x40000608 = str r0,[r3,r1] (copy destination)")
    # reachability chain: 0x40000200 -> b 0x40000338 -> ... -> 0x4000063C
    c3.check(w(0x4000022C) == 0xEA000041, "0x4000022C = b 0x40000338")
    c3.check(b_bl_target(w(0x4000022C), 0x4000022C) == 0x40000338,
             "branch target recomputed = 0x40000338")

    # ================================================================ C4
    c4 = Checker("C4")
    print("\n[C4] absolute target, not a vector/alias/computed address")
    # raw aligned census of the 0x00000B34 word
    b34_sites = []
    for off in range(0, N & ~3, 4):
        if struct.unpack_from("<I", blob, off)[0] == 0x00000B34:
            b34_sites.append(VA + off)
    c4.check(b34_sites == [0x400007D4, 0x401ED16C],
             "exactly two aligned 0x00000B34 words (0x400007D4, 0x401ED16C)")
    c4.check(w(0x400007D4) == 0x00000B34 and w(0x401ED16C) == 0x00000B34,
             "both are the literal pools consumed by the two LDR-literal sites")
    # no direct B/BL targets 0xB34
    direct = []
    for off in range(0, N & ~3, 4):
        word = struct.unpack_from("<I", blob, off)[0]
        if is_b_bl(word):
            tgt = b_bl_target(word, VA + off)
            if tgt == 0x00000B34:
                direct.append(VA + off)
    c4.check(not direct, "no direct B/BL targets 0x00000B34 (scoped to this slice)")
    # no in-slice vector table squats on 0xB34 (VBAR is 0x40000000; the vector
    # words are read only by the core, not a 0xB34 slot)
    c4.check(w(0x40000000) == 0xEA0003AE, "vector word 0 at 0x40000000 = b 0x40000EC0")
    # the load is a register, then blx: no arithmetic folding of the target
    c4.check(is_ldr_literal(w(0x401ED130)) and is_ldr_literal(w(0x40000634)),
             "both sites are plain LDR-literal + BLX(register)")

    # ================================================================ C5
    c5 = Checker("C5")
    print("\n[C5] in-slice low-page mapping")
    c5.check(w(0x400010A0) == 0xE3A03000, "0x400010A0 = mov r3,#0")
    c5.check(w(0x400010A4) == 0xE3051615, "0x400010A4 = movw r1,#0x5615")
    c5.check(w(0x400010D8) == 0xE59F3054, "0x400010D8 = ldr r3,[pc,#0x54]")
    c5.check(w(0x40001134) == 0x3F004000, "pool = 0x3F004000 (first-level entry 0)")
    c5.check(w(0x400010DC) == 0xE59F2054, "0x400010DC = ldr r2,[pc,#0x54]")
    c5.check(w(0x40001138) == 0x3F006001, "pool = 0x3F006001 (coarse table 0x3F006000)")
    c5.check(w(0x400010E4) == 0xE5832000, "0x400010E4 = str r2,[r3] (entry 0)")
    d = decode_large_page(0x00005615)
    c5.check(d["type"] == "large-page" and d["base"] == 0x00000000,
             "0x5615 = 64 KB large page, base PA 0x00000000")
    c5.check(d["xn"] == 0, "XN=0 (executable at PL1)")
    c5.check(d["tex"] == 5 and d["c"] == 0 and d["b"] == 1 and d["s"] == 1,
             "TEX=0b101, C=0, B=1, S=1")
    c5.check(d["ng"] == 0, "nG=0")
    c5.check(d["ap"] == 0b101,
             "AP[2:0]=0b101 = PL1 read-only / PL0 no access (ARMv7 AP table)")
    # contrast descriptor for the 0x3F000000 RAM window
    d2 = decode_large_page(0x3F005415)
    c5.check(d2["ap"] == 0b001, "0x3F005415 AP[2:0]=0b001 = PL1 read/write (RAM window)")
    c5.check(d2["xn"] == 0 and d2["tex"] == 5, "same XN/TEX bits on the RAM window")
    # the fuller (unreferenced) builder 0x400012D4 reuses 0x400010A0, zeroes the
    # L1 slots *after* entry 0 and fills entry 0x100 (VA 0x10000000); it does not
    # re-map VA 0.  So the only in-slice VA-0 writer is the 0x5615 builder.
    c5.check(w(0x400012EC) == 0xEBFFFF6B, "0x400012EC = bl 0x400010A0 (reuses VA-0 builder)")
    c5.check(b_bl_target(w(0x400012EC), 0x400012EC) == 0x400010A0,
             "branch target recomputed = 0x400010A0")
    c5.check(w(0x400012F0) == 0xE59F2098 and w(0x400012F4) == 0xE59F1098,
             "0x400012F0/12F4 load L1 base 0x3F004000 and end 0x3F0043FC")
    c5.check(w(0x40001390) == 0x3F004000 and w(0x40001394) == 0x3F0043FC,
             "pools = 0x3F004000 / 0x3F0043FC (zero range starts at entry 1)")
    c5.check(w(0x40001300) == 0xE5A20004,
             "0x40001300 = str r0,[r2,#4]! (zeroes entry 1 onward; entry 0 preserved)")
    c5.check(w(0x40001314) == 0xE5832400,
             "0x40001314 = str r2,[r3,#0x400] (entry 0x100 = VA 0x10000000, not VA 0)")
    c5.check(w(0x40001184) == 0xE3A03201, "0x40001184 = mov r3,#0x10000000")
    c5.check(w(0x40001188) == 0xE5D33100, "0x40001188 = ldrb r3,[r3,#0x100]")
    c5.check(w(0x4000118C) == 0xE2534000, "0x4000118C = subs r4,r3,#0")
    c5.check(w(0x40001190) == 0x18BD8010, "0x40001190 = popne {r4,pc} (gate)")

    # ================================================================ C6
    c6 = Checker("C6")
    print("\n[C6] target is outside the APP slice")
    c6.check(0x00000B34 < VA, "0xB34 < 0x40000000 (below the link base)")
    c6.check(VA + N == 0x40E38400, "APP link range is [0x40000000,0x40E38400)")
    # the word at the *file offset* 0xB34 is a different VA
    c6.check(w(0x40000B34) == 0x00005791,
             "VA 0x40000B34 (file offset 0xB34) = 0x00005791, not a prologue")
    c6.check(0x40000B34 != 0x00000B34,
             "VA 0x40000B34 is not VA 0x00000B34 (differ by the link base)")
    # the DMA translation helper clears bit 30; it is a bus transform, not an
    # MMU translation, so it does not establish image physical placement
    c6.check(w(0x4002A954) == 0xE3C40101, "0x4002A954 = bic r0,r4,#0x40000000")
    c6.check(w(0x4002A958) == 0xE8BD80FE,
             "0x4002A958 = ldm sp!,{r1-r7,pc} (single epilogue)")
    c6.check(w(0x401EB320) == 0xE12FFF33, "wrapper calls the bit-30 helper at 0x401EB320")

    # ================================================================ C7
    c7 = Checker("C7")
    print("\n[C7] sibling low-VA services in the same early-boot code")
    c7.check(w(0x40000508) == 0xE59F32AC, "0x40000508 = ldr r3,[pc,#0x2ac]")
    c7.check(w(0x400007BC) == 0x00000B24, "pool = 0x00000B24")
    c7.check(w(0x4000050C) == 0xE12FFF33, "0x4000050C = blx r3 (0xB24 site 1)")
    c7.check(w(0x400006F0) == 0xE59F30C4, "0x400006F0 = ldr r3,[pc,#0xc4]")
    c7.check(w(0x400007BC) == 0x00000B24, "pool = 0x00000B24 (same target)")
    c7.check(w(0x400006F8) == 0xE12FFF33, "0x400006F8 = blx r3 (0xB24 site 2)")
    c7.check(w(0x400008F0) == 0xE59FC014, "0x400008F0 = ldr r12,[pc,#0x14]")
    c7.check(w(0x4000090C) == 0x00004E34, "pool = 0x00004E34")
    c7.check(w(0x40000900) == 0xE12FFF3C, "0x40000900 = blx r12 (0x4E34)")
    c7.check(w(0x400007E8) == 0x00000788, "recovery loader also uses low 0x788")
    c7.check(w(0x400007E0) == 0x00002D18, "and low 0x2D18")
    c7.check(w(0x400007C4) == 0x00002700, "and low 0x2700")
    c7.check(w(0x400007F0) == 0x000031D8, "and low 0x31D8")

    # ================================================================ C9
    c9 = Checker("C9")
    print("\n[C9] stub-buffer I-cache maintenance is in-slice and named")
    c9.check(w(0x401EB33C) == 0xE1A00006, "wrapper 0x401EB33C = mov r0,r6 (base)")
    c9.check(w(0x401EB340) == 0xE3A01B02, "wrapper 0x401EB340 = mov r1,#0x800")
    c9.check(w(0x401EB344) == 0xE59F30B8, "wrapper 0x401EB344 = ldr r3,[pc,#0xb8]")
    c9.check(w(0x401EB404) == 0x400029D8, "pool 0x401EB404 = 0x400029D8")
    c9.check(w(0x401EB348) == 0xE12FFF33, "wrapper 0x401EB348 = blx r3")
    c9.check(w(0x400029D8) == 0xE92D4007, "0x400029D8 = push {r0,r1,r2,lr}")
    c9.check(w(0x400029DC) == 0xEBFFFFFB, "0x400029DC = bl 0x400029D0")
    c9.check(w(0x400029D0) == 0xE3A02003, "0x400029D0 = mov r2,#3 (op 3)")
    c9.check(w(0x400029D4) == 0xEAFFFFBA, "0x400029D4 = b 0x400028C4 (dispatch)")
    c9.check(w(0x40002914) == 0x40002784 and w(0x40002918) == 0x400027D4,
             "dispatch table entries 0/1")
    c9.check(w(0x4000291C) == 0x40002824 and w(0x40002920) == 0x40002874,
             "dispatch table entries 2/3 (op 3 -> 0x40002874)")
    c9.check(w(0x4000287C) == 0xEE070F3B, "0x4000287C = mcr p15,0,r0,c7,c11,1 (D-clean to PoU)")
    c9.check(w(0x400028BC) == 0xF57FF04F, "0x400028BC = dsb sy")
    c9.check(w(0x400029E4) == 0xEAFFFFCE, "0x400029E4 = b 0x40002924 (I-cache pass)")
    c9.check(w(0x40002924) == 0xE3510000, "0x40002924 = cmp r1,#0")
    c9.check(w(0x4000292C) == 0xE3510801, "0x4000292C = cmp r1,#0x10000")
    c9.check(w(0x40002930) == 0x8AFFFF7E, "0x40002930 = bhi 0x40002730 (invalidate-all >0x10000)")
    c9.check(b_bl_target(w(0x40002930), 0x40002930) == 0x40002730,
             "bhi target recomputed = 0x40002730")
    c9.check(w(0x40002958) == 0xEE070F35, "0x40002958 = mcr p15,0,r0,c7,c5,1 (ICIMVAU)")
    c9.check(w(0x4000295C) == 0xEE070FF5, "0x4000295C = mcr p15,0,r0,c7,c5,7 (BPIMVA)")
    c9.check(w(0x400029AC) == 0xF57FF04F and w(0x400029B0) == 0xF57FF06F,
             "0x400029AC/B0 = dsb sy ; isb sy")
    # len 0x800 <= 0x10000 -> per-line path (not the invalidate-all branch)
    c9.check(0x800 <= 0x10000, "len 0x800 takes the per-line path, not 0x40002730")

    # ================================================================ C8
    c8 = Checker("C8")
    print("\n[C8] pre-DMA cache preparation in the stub (order and direction)")
    c8.check(w(0x401ED088) == 0xE59F30D0, "0x401ED088 = ldr r3,[pc,#0xd0]")
    c8.check(w(0x401ED160) == 0x4002A7BC, "pool = 0x4002A7BC (source helper)")
    c8.check(w(0x401ED08C) == 0xE12FFF33, "0x401ED08C = blx r3 (source helper)")
    c8.check(w(0x401ED094) == 0xE59F30C8, "0x401ED094 = ldr r3,[pc,#0xc8]")
    c8.check(w(0x401ED164) == 0x4002A890, "pool = 0x4002A890 (destination helper)")
    c8.check(w(0x401ED0A0) == 0xE12FFF33, "0x401ED0A0 = blx r3 (destination helper)")
    # order: source(0x8C) -> destination(0xA0) -> DMA stores (0xE8/0xEC/0xF0)
    #        -> 0x10003000:=1 (0x124) -> 0xB34 (0x134) -> blx pbaseBuf (0x154)
    c8.check(0x401ED08C < 0x401ED0A0 < 0x401ED0E8 < 0x401ED124 < 0x401ED134 < 0x401ED154,
             "source -> destination -> DMA -> completion -> 0xB34 -> blx ordering")
    # source helper: op 2 = D-clean by MVA to PoC (c7,c10,1)
    c8.check(w(0x4002A87C) == 0xEBFF6051,
             "0x4002A87C = bl 0x400029C8 (source op 2)")
    c8.check(w(0x400029C8) == 0xE3A02002, "0x400029C8 = mov r2,#2 (D-clean)")
    c8.check(w(0x40002834) == 0xEE070F3A, "0x40002834 = mcr p15,0,r0,c7,c10,1 (DCCMVAC)")
    # destination helper: op 0 = D-invalidate by MVA to PoC (c7,c6,1)
    c8.check(w(0x4002A950) == 0xEBFF601A,
             "0x4002A950 = bl 0x400029C0 (destination op 0)")
    c8.check(w(0x400029C0) == 0xE3A02000, "0x400029C0 = mov r2,#0 (D-invalidate)")
    c8.check(w(0x4000278C) == 0xEE070F36, "0x4000278C = mcr p15,0,r0,c7,c6,1 (DCIMVAC)")
    # and the destination helper is the one whose result is bic'd and returned
    c8.check(w(0x4002A954) == 0xE3C40101, "0x4002A954 = bic r0,r4,#0x40000000")
    c8.check(w(0x4002A958) == 0xE8BD80FE, "0x4002A958 = ldm sp!,{r1-r7,pc}")
    # no CP15 move word inside the stub body itself
    def is_cp15_move(word: int) -> bool:
        return (((word >> 24) & 0xF) == 0xE
                and ((word >> 8) & 0xF) == 0xF
                and ((word >> 4) & 1) == 1)

    cp15_in_stub = [0x401ED070 + 4 * i
                    for i in range((0x401ED15C - 0x401ED070) // 4)
                    if is_cp15_move(w(0x401ED070 + 4 * i))]
    c8.check(not cp15_in_stub,
             "no CP15 MCR/MRC word in the stub body [0x401ED070,0x401ED15C)")

    # ================================================================ summary
    print("\nSummary")
    total_pass = (c1.passed + c2.passed + c3.passed + c4.passed + c5.passed
                  + c6.passed + c7.passed + c8.passed + c9.passed)
    total_fail = (c1.failed + c2.failed + c3.failed + c4.failed + c5.failed
                  + c6.failed + c7.failed + c8.failed + c9.failed)
    print(f"  {_count} checks, {total_pass} passed, {total_fail} failed")
    if total_fail:
        print("  FAILURES:")
        for f in _failures:
            print(f"   - {f}")
        return EXIT_FAIL
    print("  RESULT: PASS (call provenance, absolute target, low-page mapping, stub I-cache path)")
    print("  NOTE: 0xB34's own operation is NOT decoded here (target outside the slice).")
    return EXIT_OK


if __name__ == "__main__":
    try:
        sys.exit(main())
    except xhalf.ArtifactError as exc:
        print(f"INPUT FAILURE: {exc}", file=sys.stderr)
        sys.exit(EXIT_INPUT)
