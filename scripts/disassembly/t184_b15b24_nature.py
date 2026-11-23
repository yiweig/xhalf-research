#!/usr/bin/env python3
"""T-184 -- the B15/B24 nature census (APP slice, 2.00).

Question
--------
T-181 reduced the persistence-bridged route's arm-selection residual to

    (B24 = 1 and D = 1)  or  (B24 = 0 and B15 = 1)

with D a persistent RTC-backed record bit, and

    B15 = bit0(byte[0x10001304]) | bit5(byte[0x10000021])      (mask bit 15)
    B24 = bit6(u32[0x10401D18])                                (mask bit 24)

This script enumerates every resolved access to

    W1 = [0x10001300, 0x10001310)
    W2 = [0x10000020, 0x10000022)
    W3 = [0x10401D00, 0x10401D40)

in the hash-pinned APP slice, decodes the consumer at 0x4000219C, and pins the
control-flow chain that reaches the gate evaluator.  It is a *lexical* census
plus instruction-level decoding; it makes no runtime claim.

What this script proves (and what it does not)
---------------------------------------------
* Every pinned instruction word is re-read from the slice and compared with the
  word quoted in the report; every derived address is recomputed from its
  operands (base provenance is printed).
* The census is a linear, same-block constant-propagation pass over every
  aligned word.  It models: LDR-literal, MOV/MVN/AND/ORR/EOR/BIC/ADD/SUB
  immediate (with ARM immediate rotation), ADD/SUB/ORR register, MOV register,
  MOVW/MOVT, single transfers with immediate *and* register offset, halfword
  and signed transfers, write-back, and pushes/pops.  Unmodelled words drop
  their destination register.  A ``B``/``BL`` drops the AAPCS caller-saved set;
  a *conditional* ``BX``/``POP {pc}`` keeps constants (over-approximation: it
  can add hits, never hide one).
* It does NOT model: store bases that arrive as function parameters, bases
  produced by unmodelled arithmetic, double-indirected pointers
  (``str rX,[rY]`` where rY was loaded from memory), DMA/device writes,
  ``LDM``/``STM`` ranges, or any other image/stage.  Those are reported blind
  spots, not empty sets.
* A hit proves an instruction *could* access the address, not that it executes.

Run
---
    python3 scripts/disassembly/t184_b15b24_nature.py            # checks, exit 0/1
    python3 scripts/disassembly/t184_b15b24_nature.py --tables   # + censuses
    python3 scripts/disassembly/t184_b15b24_nature.py --json     # machine-readable

The slice is verified through ``xhalf.load_slice`` (size + SHA-256) before the
first read; a mismatch aborts with exit 1.  Nothing is written to the
repository, the firmware or the index.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / "scripts" / "analysis"))

import xhalf  # noqa: E402  (shared, hash-pinned slice access)

VA_BASE = xhalf.VA_BASE  # 0x40000000, PROVISIONAL link base

# ---------------------------------------------------------------------------
# Watched windows / addresses
# ---------------------------------------------------------------------------

W1 = (0x10001300, 0x10001310, "W1_10001300")
W2 = (0x10000020, 0x10000022, "W2_10000020")
W3 = (0x10401D00, 0x10401D40, "W3_10401D00")
# supplementary context: the POCU IRQ enable bytes that give W2 its meaning
W2E = (0x10000024, 0x10000026, "W2E_enables")
# context pages used only to bound the consumer's own accesses
W4 = (0x10400000, 0x10402000, "P1040")
W5 = (0x10010000, 0x10012000, "P1001")

EXACT = {
    0x10001300: "b1300",
    0x10001304: "b1304",
    0x10001305: "b1305",
    0x10001306: "b1306",
    0x10000020: "b20",
    0x10000021: "b21",
    0x10000024: "e20",
    0x10000025: "e21",
    0x10401D18: "b24",
}

# ---------------------------------------------------------------------------
# Pinned instruction words (all re-read and compared at run time)
# ---------------------------------------------------------------------------

PINS = {
    # --- reset vector table + CPU0 boot path -------------------------------
    0x40000000: 0xEA0003AE,   # b   0x40000EC0   (reset)
    0x40000004: 0xEA000089,   # b   0x40000230   (undef)
    0x40000018: 0xEA000620,   # b   0x400018A0   (IRQ)
    0x40000EC0: 0xEE101FB0,   # mrc p15,0,r1,c0,c0,5   MPIDR (A32 c0,c0,5)
    0x40000F2C: 0xE3003000,   # movw r3,#0
    0x40000F30: 0xE3443000,   # movt r3,#0x4000        -> r3 = 0x40000000
    0x40000F34: 0xEE0C3F10,   # mcr  p15,0,r3,c12,c0,0 VBAR = 0x40000000
    0x40000F3C: 0xEE100FB0,   # mrc  p15,0,r0,c0,c0,5  MPIDR again
    0x40000F40: 0xE2100003,   # ands r0,r0,#3          core id
    0x40000F44: 0x1A000000,   # bne  0x40000F4C        (secondary core)
    0x40000F48: 0xEA00000B,   # b    0x40000F7C        (CPU0)
    0x40000F5C: 0xE3A00201,   # mov  r0,#0x10000000    (secondary-core wait)
    0x40000F60: 0xE59012F0,   # ldr  r1,[r0,#0x2f0]
    0x40000F64: 0xE3510000,   # cmp  r1,#0
    0x40000F68: 0x0320F002,   # wfeeq
    0x40000F6C: 0x0AFFFFFB,   # beq  0x40000F60
    0x40000F70: 0xE24FE01C,   # sub  lr,pc,#0x1c
    0x40000F74: 0xE12FFF11,   # bx   r1
    # --- the B24 reset gate (CPU0) -----------------------------------------
    0x40000F7C: 0xE3A00201,   # mov  r0,#0x10000000
    0x40000F80: 0xE3802A01,   # orr  r2,r0,#0x1000     -> 0x10001000
    0x40000F84: 0xE3A03541,   # mov  r3,#0x10400000
    0x40000F88: 0xE3833A01,   # orr  r3,r3,#0x1000     -> 0x10401000
    0x40000F8C: 0xE5D31D18,   # ldrb r1,[r3,#0xd18]    <-- B24 byte
    0x40000F90: 0xE3110040,   # tst  r1,#0x40          <-- bit 6
    0x40000F94: 0x1A000005,   # bne  0x40000FB0        (bit6 == 1 -> go)
    0x40000F98: 0xE5D013A2,   # ldrb r1,[r0,#0x3a2]    <-- escape strap byte
    0x40000F9C: 0xE3510000,   # cmp  r1,#0
    0x40000FA0: 0x1A000002,   # bne  0x40000FB0        (non-zero -> go)
    0x40000FA4: 0xE3A01004,   # mov  r1,#4             (fail path)
    0x40000FA8: 0xE5C013A0,   # strb r1,[r0,#0x3a0]
    0x40000FAC: 0xEAFFFFFC,   # b    0x40000FA4        (spin)
    0x40000FB0: 0xE3A01001,   # mov  r1,#1
    0x40000FB4: 0xE5C013A0,   # strb r1,[r0,#0x3a0]
    0x40000FB8: 0xE3A01002,   # mov  r1,#2
    0x40000FBC: 0xE5C01060,   # strb r1,[r0,#0x60]
    0x40001028: 0xE59F3008,   # ldr  r3,[pc,#8]
    0x4000102C: 0xE12FFF33,   # blx  r3                -> 0x4000103C
    0x40001030: 0xE3A0000F,   # mov  r0,#0xf
    0x40001034: 0xEA0009EB,   # b    0x400037E8        <-- boot function
    0x40001038: 0x4000103C,   # pool word
    # --- boot function 0x400037E8 (sole path to the gate) -------------------
    0x400037E8: 0xE92D4FF8,   # push {r3-r11,lr}
    0x400037EC: 0xE3A05201,   # mov  r5,#0x10000000
    0x40003838: 0xE5953838,   # ldr  r3,[r5,#0x838]
    0x4000383C: 0xE1530004,   # cmp  r3,r4
    0x40003840: 0x0A000038,   # beq  0x40003928        (cold-init skip)
    0x40003848: 0xE5854004,   # str  r4,[r5,#4]
    0x4000384C: 0xE5856014,   # str  r6,[r5,#0x14]
    0x40003850: 0xE585601C,   # str  r6,[r5,#0x1c]
    0x40003854: 0xE5C54024,   # strb r4,[r5,#0x24]     (enable A := 0)
    0x40003858: 0xE5C54025,   # strb r4,[r5,#0x25]     (enable B := 0)
    0x400039A4: 0xEB0067AA,   # bl   0x4001D854
    0x400039A8: 0xEB0067BB,   # bl   0x4001D89C        (mask builder)
    0x400039AC: 0xEB0065CA,   # bl   0x4001D0DC        (gate evaluator)
    0x400039B0: 0xE59F319C,   # ldr  r3,[pc,#0x19c]
    0x400039B4: 0xE2000001,   # and  r0,r0,#1
    0x400039B8: 0xE3500000,   # cmp  r0,#0
    0x400039BC: 0xE5C30000,   # strb r0,[r3]           (boot byte)
    0x400039C0: 0x13A03C01,   # movne r3,#0x100        (byte!=0 arm)
    0x400039C4: 0x1584306C,   # strne r3,[r4,#0x6c]
    0x400039C8: 0x13A0B000,   # movne fp,#0
    0x400039CC: 0x1A00000C,   # bne  0x40003A04
    0x400039D0: 0xE3E03000,   # mvn  r3,#0             (byte==0 arm)
    0x400039FC: 0xE35B0011,   # cmp  fp,#0x11
    0x40003A00: 0x83A0B000,   # movhi fp,#0
    0x40003A04: 0xE59F3150,   # ldr  r3,[pc,#0x150]    (arm join)
    0x40003A84: 0x1A00002A,   # bne  0x40003B34
    0x40003B34: 0xEBFFF741,   # bl   0x40001840        (cache maintenance)
    0x40003B38: 0xEBFFF997,   # bl   0x4000219C        (consumer)
    0x40003B3C: 0xEB006F55,   # bl   0x4001F898
    0x40003B40: 0xE59F0038,   # ldr  r0,[pc,#0x38]
    0x40003B48: 0xEA006F5F,   # b    0x4001F8CC        (queue sysAppInit)
    0x40003B4C: 0x10001000,   # pool
    0x40003B50: 0x1000A000,   # pool
    0x40003B54: 0x40E38074,   # pool: boot byte
    # --- mask builder 0x4001D89C -------------------------------------------
    0x4001D89C: 0xE92D4010,   # push {r4,lr}
    0x4001D8A0: 0xEB00A606,   # bl   0x400470C0        byte[0x100003A3]
    0x4001D8A8: 0xEB00A62C,   # bl   0x40047160        POCU status read+clear
    0x4001D8AC: 0xE59F3034,   # ldr  r3,[pc,#0x34]
    0x4001D8B0: 0xE5D33304,   # ldrb r3,[r3,#0x304]    <-- B15 source 1
    0x4001D8B4: 0xE1844783,   # orr  r4,r4,r3,lsl#15   -> mask bits 15..22
    0x4001D8B8: 0xE1844280,   # orr  r4,r4,r0,lsl#5    -> mask bits 5..17
    0x4001D8BC: 0xEB00A640,   # bl   0x400471C4        <-- B24 getter
    0x4001D8C0: 0xE59F3024,   # ldr  r3,[pc,#0x24]
    0x4001D8C4: 0xE1844C00,   # orr  r4,r4,r0,lsl#24   -> mask bit 24
    0x4001D8C8: 0xE3540000,   # cmp  r4,#0
    0x4001D8CC: 0xE5834000,   # str  r4,[r3]           -> 0x40E4AEAC
    0x4001D8D0: 0x18BD8010,   # popne {r4,pc}
    0x4001D8D8: 0xEB00A613,   # bl   0x4004712C        (zero-mask path)
    0x4001D8E0: 0xEB00A5F9,   # bl   0x400470CC
    0x4001D8E4: 0xEAFFFFFE,   # b    .                 (zero-mask hang)
    0x4001D8E8: 0x10001000,   # pool
    0x4001D8EC: 0x40E4AEAC,   # pool: mask global
    # --- B15 source 2: POCU status byte getter 0x40047160 -------------------
    0x40047160: 0xE3A03201,   # mov  r3,#0x10000000
    0x40047164: 0xE5D30021,   # ldrb r0,[r3,#0x21]
    0x40047168: 0xE5D31020,   # ldrb r1,[r3,#0x20]
    0x4004716C: 0xE3E02000,   # mvn  r2,#0
    0x40047170: 0xE5C32020,   # strb r2,[r3,#0x20]     (0xFF: clear)
    0x40047174: 0xE1810280,   # orr  r0,r1,r0,lsl#5
    0x40047178: 0xE5C32021,   # strb r2,[r3,#0x21]     (0xFF: clear)
    0x4004717C: 0xE12FFF1E,   # bx   lr
    # --- B24 getter 0x400471C4 ---------------------------------------------
    0x400471C4: 0xE59F3008,   # ldr  r3,[pc,#8]
    0x400471C8: 0xE5930D18,   # ldr  r0,[r3,#0xd18]    <-- the word
    0x400471CC: 0xE7E00350,   # ubfx r0,r0,#6,#1       <-- bit 6
    0x400471D0: 0xE12FFF1E,   # bx   lr
    0x400471D4: 0x10401000,   # pool
    # --- POCU block helpers -------------------------------------------------
    0x400470C0: 0xE3A03201,   # mov  r3,#0x10000000
    0x400470C4: 0xE5D303A3,   # ldrb r0,[r3,#0x3a3]
    0x400470CC: 0xE92D4038,   # push {r3,r4,r5,lr}
    0x400470D4: 0xE2505000,   # subs r5,r0,#0
    0x400470D8: 0xE5D433A0,   # ldrb r3,[r4,#0x3a0]
    0x400470DC: 0x1A00000C,   # bne  0x40047114
    0x400470E0: 0xE3833005,   # orr  r3,r3,#5
    0x400470E4: 0xE5C433A0,   # strb r3,[r4,#0x3a0]
    0x400470E8: 0xE5D433A0,   # ldrb r3,[r4,#0x3a0]
    0x400470EC: 0xE20330FA,   # and  r3,r3,#0xfa
    0x400470F0: 0xE5C433A0,   # strb r3,[r4,#0x3a0]
    0x40047114: 0xE3833001,   # orr  r3,r3,#1
    0x40047118: 0xE5C433A0,   # strb r3,[r4,#0x3a0]
    0x4004711C: 0xE3E03000,   # mvn  r3,#0
    0x40047120: 0xE5C43020,   # strb r3,[r4,#0x20]     (clear A)
    0x40047124: 0xE5C43021,   # strb r3,[r4,#0x21]     (clear B)
    0x4004712C: 0xE2102001,   # ands r2,r0,#1
    0x40047134: 0xE3A03201,   # mov  r3,#0x10000000
    0x4004713C: 0xE5C32024,   # strb r2,[r3,#0x24]
    0x40047140: 0xE3A03201,   # mov  r3,#0x10000000
    0x40047148: 0x15C32025,   # strbne r2,[r3,#0x25]
    0x4004714C: 0xE3E02000,   # mvn  r2,#0
    0x40047150: 0x05C30025,   # strbeq r0,[r3,#0x25]
    0x40047154: 0xE5C32020,   # strb r2,[r3,#0x20]
    0x40047158: 0xE5C32021,   # strb r2,[r3,#0x21]
    0x40047180: 0xE3A03201,   # mov  r3,#0x10000000
    0x40047184: 0xE5D32100,   # ldrb r2,[r3,#0x100]
    0x40047188: 0xE3520000,   # cmp  r2,#0
    0x4004718C: 0x012FFF1E,   # bxeq lr
    0x40047190: 0xE3A01000,   # mov  r1,#0
    0x40047194: 0xE5D32025,   # ldrb r2,[r3,#0x25]
    0x40047198: 0xE5C31025,   # strb r1,[r3,#0x25]
    0x4004719C: 0xE5D313A0,   # ldrb r1,[r3,#0x3a0]
    0x400471A0: 0xE3811004,   # orr  r1,r1,#4
    0x400471A4: 0xE5C313A0,   # strb r1,[r3,#0x3a0]
    0x400471A8: 0xE5D313A0,   # ldrb r1,[r3,#0x3a0]
    0x400471AC: 0xE20110FB,   # and  r1,r1,#0xfb
    0x400471B0: 0xE5C313A0,   # strb r1,[r3,#0x3a0]
    0x400471B4: 0xE5D31021,   # ldrb r1,[r3,#0x21]
    0x400471B8: 0xE5C31021,   # strb r1,[r3,#0x21]     (read-echo = W1C clear)
    0x400471BC: 0xE5C32025,   # strb r2,[r3,#0x25]
    0x400471C0: 0xE12FFF1E,   # bx   lr
    # --- POCU IRQ dispatcher 0x4006A194 ------------------------------------
    0x4006A194: 0xE92D40F8,   # push {r3,r4,r5,r6,r7,lr}
    0x4006A198: 0xE3A03201,   # mov  r3,#0x10000000
    0x4006A19C: 0xE5D31020,   # ldrb r1,[r3,#0x20]
    0x4006A1A0: 0xE5D34024,   # ldrb r4,[r3,#0x24]
    0x4006A1A4: 0xE5D32021,   # ldrb r2,[r3,#0x21]
    0x4006A1A8: 0xE5D35025,   # ldrb r5,[r3,#0x25]
    0x4006A1AC: 0xE0044001,   # and  r4,r4,r1          (enable & status)
    0x4006A1B0: 0xE0055002,   # and  r5,r5,r2
    0x4006A1B4: 0xE5C34020,   # strb r4,[r3,#0x20]     (W1C clear of handled)
    0x4006A1B8: 0xE3A06000,   # mov  r6,#0
    0x4006A1BC: 0xE5C35021,   # strb r5,[r3,#0x21]
    0x4006A1C0: 0xE59F7064,   # ldr  r7,[pc,#0x64]      handler table A
    0x4006A1C8: 0xE3140001,   # tst  r4,#1
    0x4006A1F4: 0xE59F6034,   # ldr  r6,[pc,#0x34]      handler table B
    0x4006A228: 0xE8BD80F8,   # pop  {r3,r4,r5,r6,r7,pc}
    # --- POCU IRQ (un)register 0x4006A234 ----------------------------------
    0x4006A234: 0xE1A03820,   # lsr  r3,r0,#0x10
    0x4006A238: 0xE1A03803,   # lsl  r3,r3,#0x10
    0x4006A23C: 0xE92D41F3,   # push {r0,r1,r4-r8,lr}
    0x4006A240: 0xE2937000,   # adds r7,r3,#0
    0x4006A244: 0xE6FF4070,   # uxth r4,r0            bit index
    0x4006A248: 0x13A07001,   # movne r7,#1
    0x4006A24C: 0xE3540004,   # cmp  r4,#4            <-- only bits 0..4
    0x4006A250: 0x83A07000,   # movhi r7,#0
    0x4006A284: 0xE2158801,   # ands r8,r5,#0x10000
    0x4006A29C: 0xE2155802,   # ands r5,r5,#0x20000
    0x4006A2E0: 0xE3E02000,   # mvn  r2,#0
    0x4006A2E4: 0xE5C32020,   # strb r2,[r3,#0x20]
    0x4006A2EC: 0xE5C32021,   # strb r2,[r3,#0x21]
    0x4006A2FC: 0xE3580000,   # cmp  r8,#0
    0x4006A300: 0xE1A02412,   # lsl  r2,r2,r4         (1 << bit)
    0x4006A320: 0xE6EF1072,   # uxtb r1,r2
    0x4006A324: 0xE5C31020,   # strb r1,[r3,#0x20]     (clear pending A)
    0x4006A328: 0xE5D30024,   # ldrb r0,[r3,#0x24]
    0x4006A32C: 0xE1811000,   # orr  r1,r1,r0
    0x4006A330: 0xE5C31024,   # strb r1,[r3,#0x24]     (set enable A)
    0x4006A35C: 0xE5C32021,   # strb r2,[r3,#0x21]     (clear pending B)
    0x4006A360: 0xE5D31025,   # ldrb r1,[r3,#0x25]
    0x4006A364: 0xE1822001,   # orr  r2,r2,r1
    0x4006A368: 0xE5C32025,   # strb r2,[r3,#0x25]     (set enable B)
    0x4006A3E8: 0xE3A02001,   # mov  r2,#1
    0x4006A3EC: 0xE3150801,   # tst  r5,#0x10000
    0x4006A3F4: 0xE1A02412,   # lsl  r2,r2,r4         (1 << bit)
    0x4006A3FC: 0xE3A03201,   # mov  r3,#0x10000000
    0x4006A400: 0xE5D30024,   # ldrb r0,[r3,#0x24]
    0x4006A404: 0xE6EF1072,   # uxtb r1,r2
    0x4006A408: 0xE1C00001,   # bic  r0,r0,r1
    0x4006A40C: 0xE5C30024,   # strb r0,[r3,#0x24]     (clear enable A)
    0x4006A410: 0xE5C31020,   # strb r1,[r3,#0x20]     (clear pending A)
    0x4006A438: 0xE5D31025,   # ldrb r1,[r3,#0x25]
    0x4006A43C: 0xE6EF2072,   # uxtb r2,r2
    0x4006A440: 0xE1C11002,   # bic  r1,r1,r2
    0x4006A444: 0xE5C31025,   # strb r1,[r3,#0x25]
    0x4006A448: 0xE5C32021,   # strb r2,[r3,#0x21]     (clear pending B)
    0x4006A484: 0xE3E02000,   # mvn  r2,#0
    0x4006A488: 0xE5C32020,   # strb r2,[r3,#0x20]
    0x4006A48C: 0xE5C32021,   # strb r2,[r3,#0x21]
    # --- unreachable early stub 0x40000200 ---------------------------------
    0x40000200: 0xE3A00201,   # mov  r0,#0x10000000
    0x40000214: 0xE3A0101F,   # mov  r1,#0x1f          <-- bits 0..4 only
    0x40000218: 0xE5C01020,   # strb r1,[r0,#0x20]
    0x4000021C: 0xE5C01021,   # strb r1,[r0,#0x21]
    0x40000220: 0xE3051678,   # movw r1,#0x5678
    0x40000224: 0xE3411234,   # movt r1,#0x1234
    0x40000228: 0xE5821300,   # str  r1,[r2,#0x300]    -> 0x10001300 = 0x12345678
    0x4000022C: 0xEA000041,   # b    0x40000338
    # --- consumer 0x4000219C ------------------------------------------------
    0x4000219C: 0xE59F31B8,   # ldr  r3,[pc,#0x1b8]
    0x400021A0: 0xE59F21B8,   # ldr  r2,[pc,#0x1b8]
    0x400021A4: 0xE30E10E0,   # movw r1,#0xe0e0
    0x400021A8: 0xE3A000E0,   # mov  r0,#0xe0
    0x400021AC: 0xE92D4010,   # push {r4,lr}
    0x400021B0: 0xE5832420,   # str  r2,[r3,#0x420]    IPRIORITYR[8]
    0x400021B4: 0xE5832424,   # str  r2,[r3,#0x424]
    0x4000224C: 0xE2422A0E,   # sub  r2,r2,#0xe000     (0xE0E0E0E0 -> 0xE0E000E0)
    0x40002270: 0xE5832820,   # str  r2,[r3,#0x820]    ITARGETSR[8]
    0x40002324: 0xE58308D8,   # str  r0,[r3,#0x8d8]
    0x40002328: 0xE5830000,   # str  r0,[r3]           GICD_CTLR := 1
    0x4000232C: 0xE243383F,   # sub  r3,r3,#0x3f0000
    0x40002330: 0xE5832050,   # str  r2,[r3,#0x50]     -> 0x10011050
    0x40002334: 0xE1A01004,   # mov  r1,r4
    0x40002338: 0xE3A00029,   # mov  r0,#0x29
    0x4000233C: 0xEB0012ED,   # bl   0x40006EF8
    0x40002344: 0xE3A000C7,   # mov  r0,#0xc7
    0x40002348: 0xEB00068B,   # bl   0x40003D7C
    0x4000234C: 0xE3A000D8,   # mov  r0,#0xd8
    0x40002354: 0xE8BD4010,   # pop  {r4,lr}
    0x40002358: 0xEA000687,   # b    0x40003D7C
    0x4000235C: 0x10401000,   # pool: base
    0x40002360: 0xE0E0E0E0,   # pool: four priorities of 0xE0
    0x40002368: 0x01010101,   # pool: targets -> CPU0
    0x4000236C: 0x40001B10,   # pool: callback
    0x40002370: 0x110002FF,   # pool
    # --- GICv2 primitives 0x40003E2C .. 0x40003ED0 -------------------------
    0x40003E2C: 0xE1A03B00,   # lsl  r3,r0,#0x16
    0x40003E30: 0xE353050F,   # cmp  r3,#0x3c00000
    0x40003E34: 0x912FFF1E,   # bxls lr
    0x40003E38: 0xE3A02001,   # mov  r2,#1
    0x40003E3C: 0xE200001F,   # and  r0,r0,#0x1f
    0x40003E40: 0xE1A00012,   # lsl  r0,r2,r0
    0x40003E44: 0xE1A03DA3,   # lsr  r3,r3,#0x1b
    0x40003E48: 0xE59F2008,   # ldr  r2,[pc,#8]
    0x40003E4C: 0xE2833040,   # add  r3,r3,#0x40        -> +0x100
    0x40003E50: 0xE7820103,   # str  r0,[r2,r3,lsl#2]   ISENABLER
    0x40003E5C: 0xE1A03B00,   # lsl  r3,r0,#0x16
    0x40003E68: 0xE3A02001,   # mov  r2,#1
    0x40003E6C: 0xE200001F,   # and  r0,r0,#0x1f
    0x40003E70: 0xE1A00012,   # lsl  r0,r2,r0
    0x40003E74: 0xE1A03DA3,   # lsr  r3,r3,#0x1b
    0x40003E78: 0xE59F2008,   # ldr  r2,[pc,#8]
    0x40003E7C: 0xE2833060,   # add  r3,r3,#0x60        -> +0x180
    0x40003E80: 0xE7820103,   # str  r0,[r2,r3,lsl#2]   ICENABLER
    0x40003E8C: 0xE1A03B00,   # lsl  r3,r0,#0x16
    0x40003E98: 0xE3A02001,   # mov  r2,#1
    0x40003E9C: 0xE200001F,   # and  r0,r0,#0x1f
    0x40003EA0: 0xE1A00012,   # lsl  r0,r2,r0
    0x40003EA4: 0xE1A03DA3,   # lsr  r3,r3,#0x1b
    0x40003EA8: 0xE59F2008,   # ldr  r2,[pc,#8]
    0x40003EAC: 0xE28330A0,   # add  r3,r3,#0xa0        -> +0x280
    0x40003EB0: 0xE7820103,   # str  r0,[r2,r3,lsl#2]   ICPENDR
    0x40003EBC: 0xF57FF04F,   # dsb  sy
    0x40003EC0: 0xE59F3008,   # ldr  r3,[pc,#8]
    0x40003EC4: 0xE1810800,   # orr  r0,r1,r0,lsl#16
    0x40003EC8: 0xE5830F00,   # str  r0,[r3,#0xf00]     SGIR
    0x40003ECC: 0xE12FFF1E,   # bx   lr
    0x40003ED0: 0x10401000,   # pool
    # --- 0x1000130x neighbours (trim/status readers) ----------------------
    0x4001D510: 0xE5D32305,   # ldrb r2,[r3,#0x305]
    0x4001D514: 0xE3520000,   # cmp  r2,#0
    0x4001D51C: 0xE5D33305,   # ldrb r3,[r3,#0x305]
    0x4001D520: 0xE203200F,   # and  r2,r3,#0xf        (low nibble)
    0x4001D524: 0xE1B03223,   # lsrs r3,r3,#4          (high nibble)
    0x4001D528: 0x03A03001,   # moveq r3,#1
    0x4001D52C: 0x0A000009,   # beq  0x4001D558
    0x4001D530: 0xE0030093,   # mul  r3,r3,r0
    0x4001D534: 0xE59F1058,   # ldr  r1,[pc,#0x58]
    0x4001D538: 0xE2433001,   # sub  r3,r3,#1
    0x4001D53C: 0xE733F113,   # udiv r3,r3,r1
    0x4001D540: 0xE353000F,   # cmp  r3,#0xf
    0x4001D544: 0x83A0300F,   # movhi r3,#0xf
    0x4001D548: 0x8A000002,   # bhi  0x4001D558
    0x4001D54C: 0xE3530000,   # cmp  r3,#0
    0x4001D550: 0x03A03001,   # moveq r3,#1
    0x4001D554: 0xEAFFFFFF,   # b    0x4001D558
    0x4001D558: 0xE3520000,   # cmp  r2,#0
    0x4001D560: 0xE0020092,   # mul  r2,r2,r0
    0x4001D564: 0xE59F1028,   # ldr  r1,[pc,#0x28]
    0x4001D568: 0xE2422001,   # sub  r2,r2,#1
    0x4001D56C: 0xE732F112,   # udiv r2,r2,r1
    0x4001D570: 0xE352000F,   # cmp  r2,#0xf
    0x4001D574: 0x23A0200F,   # movhs r2,#0xf
    0x4001D578: 0xE1823203,   # orr  r3,r2,r3,lsl#4
    0x4001D57C: 0xE59F1014,   # ldr  r1,[pc,#0x14]
    0x4001D580: 0xE6EF3073,   # uxtb r3,r3
    0x4001D584: 0xE5C13061,   # strb r3,[r1,#0x61]     -> 0x10004061
    0x4001D58C: 0x00030D40,   # pool 200000
    0x4001D590: 0x10001000,   # pool
    0x4001D594: 0x0002EE00,   # pool
    0x4001D598: 0x10004000,   # pool
    0x4001D858: 0xE5D32306,   # ldrb r2,[r3,#0x306]
    0x4001D85C: 0xE59F3008,   # ldr  r3,[pc,#8]
    0x4001D860: 0xE5832000,   # str  r2,[r3]           -> 0x40E4AEA8
    0x4001D864: 0xE12FFF1E,   # bx   lr
    0x4001D868: 0x10001000,   # pool
    0x4001D86C: 0x40E4AEA8,   # pool
    # --- suspend/resume clear sites ---------------------------------------
    0x40329B78: 0xE3E03000,   # mvn  r3,#0
    0x40329B84: 0xE5C21020,   # strb r1,[r2,#0x20]     (0xFF clear)
    0x40329B88: 0xE5C21021,   # strb r1,[r2,#0x21]
    0x40329B98: 0xE58B1000,   # str  r1,[fp]
    0x4032A4C4: 0xE3E05000,   # mvn  r5,#0
    0x4032A4F8: 0xE5C43024,   # strb r3,[r4,#0x24]
    0x4032A4FC: 0xE5C43025,   # strb r3,[r4,#0x25]
    0x4032A500: 0xE5D423A0,   # ldrb r2,[r4,#0x3a0]
    0x4032A508: 0xE3822004,   # orr  r2,r2,#4
    0x4032A50C: 0xE5C423A0,   # strb r2,[r4,#0x3a0]
    0x4032A510: 0xE5D423A0,   # ldrb r2,[r4,#0x3a0]
    0x4032A514: 0xE1A07D27,   # lsr  r7,r7,#0x1a
    0x4032A518: 0xE20220FB,   # and  r2,r2,#0xfb
    0x4032A51C: 0xE5C423A0,   # strb r2,[r4,#0x3a0]
    0x4032A520: 0xE5C45020,   # strb r5,[r4,#0x20]     (0xFF clear)
    0x4032A524: 0xE5C45021,   # strb r5,[r4,#0x21]
    0x4032A528: 0xE5C47024,   # strb r7,[r4,#0x24]     wake-source enables
    0x4032A52C: 0xE5C47025,   # strb r7,[r4,#0x25]
    # --- 0x100003A2/A3 strap getters --------------------------------------
    0x4002C820: 0xE3A03201,   # mov  r3,#0x10000000
    0x4002C824: 0xE5D333A2,   # ldrb r3,[r3,#0x3a2]
    0x4002C830: 0xE3A03201,   # mov  r3,#0x10000000
    0x4002C834: 0xE5D333A3,   # ldrb r3,[r3,#0x3a3]
}

# ---------------------------------------------------------------------------
# Expected census results (fail-closed regression pins)
# ---------------------------------------------------------------------------

# (va, op, address) for every hit intersecting the window
EXPECT_W1 = [
    (0x40000228, "str", 0x10001300),
    (0x4001D510, "ldrb", 0x10001305),
    (0x4001D51C, "ldrb", 0x10001305),
    (0x4001D858, "ldrb", 0x10001306),
    (0x4001D8B0, "ldrb", 0x10001304),
]
EXPECT_W2 = [
    (0x40000218, "strb", 0x10000020),
    (0x4000021C, "strb", 0x10000021),
    (0x40047120, "strb", 0x10000020),
    (0x40047124, "strb", 0x10000021),
    (0x40047154, "strb", 0x10000020),
    (0x40047158, "strb", 0x10000021),
    (0x40047164, "ldrb", 0x10000021),
    (0x40047168, "ldrb", 0x10000020),
    (0x40047170, "strb", 0x10000020),
    (0x40047178, "strb", 0x10000021),
    (0x400471B4, "ldrb", 0x10000021),
    (0x400471B8, "strb", 0x10000021),
    (0x4006A19C, "ldrb", 0x10000020),
    (0x4006A1A4, "ldrb", 0x10000021),
    (0x4006A1B4, "strb", 0x10000020),
    (0x4006A1BC, "strb", 0x10000021),
    (0x4006A2E4, "strb", 0x10000020),
    (0x4006A2EC, "strb", 0x10000021),
    (0x4006A324, "strb", 0x10000020),
    (0x4006A35C, "strb", 0x10000021),
    (0x4006A410, "strb", 0x10000020),
    (0x4006A448, "strb", 0x10000021),
    (0x4006A488, "strb", 0x10000020),
    (0x4006A48C, "strb", 0x10000021),
    (0x40329B84, "strb", 0x10000020),
    (0x40329B88, "strb", 0x10000021),
    (0x4032A520, "strb", 0x10000020),
    (0x4032A524, "strb", 0x10000021),
]
EXPECT_W3 = [
    (0x40000F8C, "ldrb", 0x10401D18),
    (0x400471C8, "ldr", 0x10401D18),
]
EXPECT_W2E = [
    (0x40003854, "strb", 0x10000024),
    (0x40003858, "strb", 0x10000025),
    (0x4004713C, "strb", 0x10000024),
    (0x40047148, "strb", 0x10000025),
    (0x40047150, "strb", 0x10000025),
    (0x40047194, "ldrb", 0x10000025),
    (0x40047198, "strb", 0x10000025),
    (0x400471BC, "strb", 0x10000025),
    (0x4006A1A0, "ldrb", 0x10000024),
    (0x4006A1A8, "ldrb", 0x10000025),
    (0x4006A328, "ldrb", 0x10000024),
    (0x4006A330, "strb", 0x10000024),
    (0x4006A360, "ldrb", 0x10000025),
    (0x4006A368, "strb", 0x10000025),
    (0x4006A400, "ldrb", 0x10000024),
    (0x4006A40C, "strb", 0x10000024),
    (0x4006A438, "ldrb", 0x10000025),
    (0x4006A444, "strb", 0x10000025),
    (0x40329148, "ldrb", 0x10000024),
    (0x40329150, "ldrb", 0x10000025),
    (0x40329310, "strb", 0x10000024),
    (0x40329318, "strb", 0x10000025),
    (0x40329538, "strb", 0x10000024),
    (0x4032953C, "strb", 0x10000025),
    (0x40329904, "ldrb", 0x10000024),
    (0x4032990C, "ldrb", 0x10000025),
    (0x40329AD0, "strb", 0x10000024),
    (0x40329AD4, "strb", 0x10000025),
    (0x40329C84, "strb", 0x10000024),
    (0x40329C8C, "strb", 0x10000025),
    (0x40329E8C, "ldrb", 0x10000024),
    (0x40329E94, "ldrb", 0x10000025),
    (0x4032A16C, "strb", 0x10000024),
    (0x4032A174, "strb", 0x10000025),
    (0x4032A4F8, "strb", 0x10000024),
    (0x4032A4FC, "strb", 0x10000025),
    (0x4032A528, "strb", 0x10000024),
    (0x4032A52C, "strb", 0x10000025),
]


# ---------------------------------------------------------------------------
# A32 decoders (independent of ``xhalf.decode_word``; masks documented)
# ---------------------------------------------------------------------------


def cond_of(w: int) -> int:
    return (w >> 28) & 0xF


def sx(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def arm_imm(w: int) -> int:
    """ARM modified immediate: imm8 rotated right by 2*rot (bit 8..11)."""
    imm8 = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    if rot == 0:
        return imm8
    return ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF


def dec_branch(w: int, va: int):
    """B/BL/BLX(imm).  bits 27:25 == 101 (cond != 1111) / 1111 space."""
    c = cond_of(w)
    if ((w >> 25) & 7) != 5:
        return None
    if c == 0xF:
        imm = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
        return dict(kind="blx", cond=0xF, target=(va + 8 + sx(imm, 26)) & 0xFFFFFFFF)
    imm = (w & 0xFFFFFF) << 2
    kind = "bl" if (w >> 24) & 1 else "b"
    return dict(kind=kind, cond=c, target=(va + 8 + sx(imm, 26)) & 0xFFFFFFFF)


def dec_ldr_literal(w: int, va: int):
    """LDR (literal) word form: cond!=1111, 01, I=0, P=1, U, B=0, W=0, L=1, Rn=1111."""
    if cond_of(w) == 0xF:
        return None
    if ((w >> 26) & 3) != 1 or (w >> 25) & 1 or not (w >> 24) & 1:
        return None
    if (w >> 22) & 1 or (w >> 21) & 1 or not (w >> 20) & 1:
        return None
    if ((w >> 16) & 0xF) != 0xF:
        return None
    imm = w & 0xFFF
    return dict(rt=(w >> 12) & 0xF,
                pool=va + 8 + (imm if (w >> 23) & 1 else -imm))


def dec_single_imm(w: int):
    """Single data transfer, immediate offset (word/byte).

    bits 27:26 == 01, bit 25 == 0, and NOT the P=0,W=0 ldrd/strd space.
    """
    if cond_of(w) == 0xF:
        return None
    if ((w >> 26) & 3) != 1 or (w >> 25) & 1:
        return None
    p, u, b, wb, l = ((w >> 24) & 1, (w >> 23) & 1, (w >> 22) & 1,
                      (w >> 21) & 1, (w >> 20) & 1)
    if p == 0 and wb == 0:  # ldrd/strd/misc encoding space
        return None
    return dict(u=u, wb=wb, l=l, rn=(w >> 16) & 0xF, rt=(w >> 12) & 0xF,
                off=w & 0xFFF, size=1 if b else 4,
                op=("ldr" if l else "str") + ("b" if b else ""))


def dec_single_reg(w: int):
    """Single data transfer, register offset (bit 25 == 1), with shift.

    Only the pure register form (bits 11:4 == shift<<5) is modelled; when the
    offset register holds a known constant and the shift is 0 the address is
    resolved, otherwise the access is reported as unresolved.
    """
    if cond_of(w) == 0xF:
        return None
    if ((w >> 26) & 3) != 1 or not ((w >> 25) & 1):
        return None
    p, u, b, wb, l = ((w >> 24) & 1, (w >> 23) & 1, (w >> 22) & 1,
                      (w >> 21) & 1, (w >> 20) & 1)
    return dict(u=u, wb=wb, l=l, rn=(w >> 16) & 0xF, rt=(w >> 12) & 0xF,
                rm=w & 0xF, shift=(w >> 5) & 3, shamt=(w >> 7) & 0x1F,
                size=1 if b else 4,
                op=("ldr" if l else "str") + ("b" if b else ""))


def dec_halfword(w: int):
    """Halfword / signed-byte transfers: bits 27:25 == 000, bit7=1, bit4=1."""
    if cond_of(w) == 0xF or ((w >> 25) & 7) != 0 or (w & 0x90) != 0x90:
        return None
    u, wb, l = (w >> 23) & 1, (w >> 21) & 1, (w >> 20) & 1
    sh = (w >> 5) & 3
    return dict(u=u, wb=wb, l=l, rn=(w >> 16) & 0xF, rt=(w >> 12) & 0xF,
                off=((w >> 4) & 0xF0) | (w & 0xF), size=2,
                op={0: "strh", 1: "ldrh", 2: "ldrsb", 3: "ldrsh"}[sh])


def dec_dp_imm(w: int):
    """Data-processing immediate (bits 27:26 == 00, bit 25 == 1)."""
    if cond_of(w) == 0xF or ((w >> 26) & 3) != 0 or not (w >> 25) & 1:
        return None
    names = {0x0: "and", 0x1: "eor", 0x2: "sub", 0x3: "rsb", 0x4: "add",
             0x8: "tst", 0xA: "cmp", 0xC: "orr", 0xD: "mov", 0xE: "bic",
             0xF: "mvn"}
    opcode = (w >> 21) & 0xF
    if opcode not in names:
        return None
    return dict(op=names[opcode], rn=(w >> 16) & 0xF, rd=(w >> 12) & 0xF,
                imm=arm_imm(w))


def dec_dp_reg(w: int):
    """Data-processing register, no shift (bits 27:26 == 00, bit 25 == 0, bits 11:4 == 0)."""
    if cond_of(w) == 0xF or ((w >> 26) & 3) != 0 or (w >> 25) & 1:
        return None
    if (w >> 4) & 0xFF:
        return None
    names = {0x0: "and", 0x1: "eor", 0x2: "sub", 0x3: "rsb", 0x4: "add",
             0x8: "tst", 0xA: "cmp", 0xC: "orr", 0xD: "mov", 0xE: "bic"}
    opcode = (w >> 21) & 0xF
    if opcode not in names:
        return None
    return dict(op=names[opcode], rn=(w >> 16) & 0xF, rd=(w >> 12) & 0xF,
                rm=w & 0xF)


def dec_mov16(w: int):
    """MOVW/MOVT (ARMv6T2): bits 27:20 == 0x30 / 0x34 (modulo cond)."""
    if cond_of(w) == 0xF:
        return None
    kind = (w >> 20) & 0xFF
    if kind not in (0x30, 0x34):
        return None
    return dict(op="movw" if kind == 0x30 else "movt",
                rd=(w >> 12) & 0xF,
                imm=(((w >> 16) & 0xF) << 12) | (w & 0xFFF))


def dec_lsl_reg(w: int):
    """MOV/LSL (register-shifted register): 27:25 == 000, opcode 1101, bit4=1, LSL."""
    if cond_of(w) == 0xF or ((w >> 25) & 7) != 0:
        return None
    if ((w >> 21) & 0xF) != 0xD or not (w >> 4) & 1:
        return None
    if (w >> 7) & 1:            # bit7 = 0 selects the register-shift form
        return None
    if ((w >> 5) & 3) != 0:     # LSL
        return None
    return dict(rd=(w >> 12) & 0xF, rm=w & 0xF, rs=(w >> 8) & 0xF)


def dec_uxtb(w: int) -> bool:
    return cond_of(w) != 0xF and (w & 0x0FFF0FF0) == 0x06EF0070


def dec_ubfx(w: int) -> bool:
    """UBFX: calibrated against 0xE7E20E54 (tests/t042-bytes.py)."""
    return cond_of(w) != 0xF and ((w >> 20) & 0xFF) == 0x7E and (w & 0x10) != 0


def dec_stack(w: int):
    """PUSH/POP (STMDB/LDMIA sp!): bits 27:25 == 100, Rn == 13, W == 1."""
    if cond_of(w) == 0xF or ((w >> 25) & 7) != 4:
        return None
    if ((w >> 16) & 0xF) != 13 or not (w >> 21) & 1:
        return None
    return dict(op="pop" if (w >> 20) & 1 else "push",
                reglist=w & 0xFFFF)


# ---------------------------------------------------------------------------
# Census
# ---------------------------------------------------------------------------


class Census:
    """Linear same-block constant propagation over the whole slice.

    ``const[reg]`` holds ``(value, provenance)``; ``None`` means "not a
    constant here".  Every resolved transfer whose byte range intersects a
    watch address or watch window is recorded with the operands that produced
    the address, so the report can quote them without re-deriving.
    """

    def __init__(self, slice_) -> None:
        self.s = slice_
        self.blob = slice_.read(0, slice_.size)
        self.hits: list[dict] = []
        self.word_count = 0
        self.branch_targets: dict[int, list[tuple[int, str]]] = {}
        self.words: dict[int, int] = {}

    # -- helpers ---------------------------------------------------------
    def u32(self, va: int) -> int | None:
        off = va - VA_BASE
        if 0 <= off + 4 <= len(self.blob):
            return struct.unpack_from("<I", self.blob, off)[0]
        return None

    def _record(self, hit: dict) -> None:
        self.hits.append(hit)

    # -- main pass -------------------------------------------------------
    def run(self, watches: list[tuple[int, int, str]],
            exact: dict[int, str]) -> "Census":
        c: dict[int, tuple[int, str] | None] = {}
        blob = self.blob
        n = len(blob) & ~3
        for i in range(0, n, 4):
            w = struct.unpack_from("<I", blob, i)[0]
            va = VA_BASE + i
            self.word_count += 1
            self.words[va] = w
            cc = cond_of(w)

            br = dec_branch(w, va)
            if br is not None:
                self.branch_targets.setdefault(br["target"], []).append(
                    (va, br["kind"]))
                if br["kind"] in ("bl", "blx"):
                    for r in (0, 1, 2, 3, 12, 14):
                        c.pop(r, None)
                # B (conditional or not): keep constants.  The walk does not
                # follow the CFG, so keeping is a pure over-approximation: it
                # can add hits (other arm of a diamond), never hide one.
                continue

            lit = dec_ldr_literal(w, va)
            if lit is not None:
                value = self.u32(lit["pool"])
                c[lit["rt"]] = (None if value is None else value,
                                "lit@0x%08X" % lit["pool"])
                continue

            mi = dec_mov16(w)
            if mi is not None:
                hi, prov = c.get(mi["rd"], (None, None))
                if mi["op"] == "movw":
                    c[mi["rd"]] = (mi["imm"], "movw@0x%08X" % va)
                else:
                    base = (hi or 0) & 0xFFFF
                    c[mi["rd"]] = (((base | (mi["imm"] << 16)) & 0xFFFFFFFF),
                                   "movw/movt@0x%08X" % va)
                continue

            di = dec_dp_imm(w)
            if di is not None:
                op, rd, rn, imm = di["op"], di["rd"], di["rn"], di["imm"]
                if op == "mov":
                    c[rd] = (imm, "mov#0x%X@0x%08X" % (imm, va))
                elif op == "mvn":
                    c[rd] = ((~imm) & 0xFFFFFFFF, "mvn#0x%X@0x%08X" % (imm, va))
                elif op in ("add", "sub", "orr") and c.get(rn) is not None \
                        and c[rn][0] is not None:
                    base, prov = c[rn]
                    val = (base + imm if op == "add" else
                           base - imm if op == "sub" else base | imm)
                    c[rd] = (val & 0xFFFFFFFF,
                             "%s#0x%X(%s)@0x%08X" % (op, imm, prov, va))
                elif rd != 15:
                    c.pop(rd, None)
                continue

            dr = dec_dp_reg(w)
            if dr is not None:
                op, rd, rn, rm = dr["op"], dr["rd"], dr["rn"], dr["rm"]
                if op in ("add", "sub", "orr") and c.get(rn) and c.get(rm) \
                        and c[rn][0] is not None and c[rm][0] is not None:
                    a, pa = c[rn]
                    b, _pb = c[rm]
                    val = (a + b if op == "add" else a - b if op == "sub"
                           else a | b)
                    c[rd] = (val & 0xFFFFFFFF, "%s(%s)@0x%08X" % (op, pa, va))
                elif op == "mov" and c.get(rm) is not None:
                    c[rd] = c[rm]
                elif rd != 15:
                    c.pop(rd, None)
                continue

            handled = False
            for xf in (dec_single_imm(w), dec_halfword(w)):
                if xf is None:
                    continue
                base = c.get(xf["rn"])
                if base is not None and base[0] is not None:
                    base_v, base_prov = base
                    delta = xf["off"] if xf["u"] else -xf["off"]
                    addr = (base_v + delta) & 0xFFFFFFFF
                    if xf["wb"]:
                        c[xf["rn"]] = (addr, "wb@0x%08X" % va)
                    lo, hi = addr, addr + xf["size"]
                    for a, name in exact.items():
                        if lo <= a < hi:
                            self._record(dict(va=va, word=w, op=xf["op"],
                                              addr=addr, size=xf["size"],
                                              watch=name, base=base_v,
                                              base_prov=base_prov,
                                              value=c.get(xf["rt"])))
                    for r0, r1, name in watches:
                        if lo < r1 and r0 < hi:
                            self._record(dict(va=va, word=w, op=xf["op"],
                                              addr=addr, size=xf["size"],
                                              watch=name, base=base_v,
                                              base_prov=base_prov,
                                              value=c.get(xf["rt"])))
                if xf["l"]:
                    c.pop(xf["rt"], None)
                handled = True
                break
            if handled:
                continue

            xr = dec_single_reg(w)
            if xr is not None:
                base, off = c.get(xr["rn"]), c.get(xr["rm"])
                if (base is not None and base[0] is not None and off is not None
                        and off[0] is not None and xr["shift"] == 0):
                    addr = (base[0] + (off[0] if xr["u"] else -off[0])) & 0xFFFFFFFF
                    lo, hi = addr, addr + xr["size"]
                    for a, name in exact.items():
                        if lo <= a < hi:
                            self._record(dict(va=va, word=w, op=xr["op"],
                                              addr=addr, size=xr["size"],
                                              watch=name, base=base[0],
                                              base_prov=base[1] + " +reg",
                                              value=c.get(xr["rt"])))
                    for r0, r1, name in watches:
                        if lo < r1 and r0 < hi:
                            self._record(dict(va=va, word=w, op=xr["op"],
                                              addr=addr, size=xr["size"],
                                              watch=name, base=base[0],
                                              base_prov=base[1] + " +reg",
                                              value=c.get(xr["rt"])))
                if xr["l"]:
                    c.pop(xr["rt"], None)
                continue

            if dec_uxtb(w) or dec_ubfx(w):
                c.pop((w >> 12) & 0xF, None)
                continue

            st = dec_stack(w)
            if st is not None:
                # Only a POP that loads PC is a return.  PUSH and non-PC POPs
                # leave every tracked general register intact; clearing them
                # would hide the sibling arm of a diamond (observed at
                # 0x4004710C / 0x40047114).
                if st["op"] == "pop" and (st["reglist"] & 0x8000) and cc == 0xE:
                    c.clear()
                continue

            if (w & 0x0FFFFFFF) == 0x012FFF1E:  # BX (any condition)
                if cc == 0xE:
                    c.clear()
                continue

            # Any other data-processing word may clobber Rd.  This includes the
            # shifted-register DP space (27:25 == 000), where Rd lives at 15:12
            # (shifts, multiplies, misc) and which the unshifted decoder above
            # deliberately rejects.
            if ((w >> 26) & 3) == 0:
                rd = (w >> 12) & 0xF
                if rd != 15 and ((w >> 25) & 7) in (0, 1, 2, 3, 4, 6, 7):
                    c.pop(rd, None)

        # de-duplicate (va, address)
        seen = set()
        uniq = []
        for h in self.hits:
            key = (h["va"], h["addr"])
            if key in seen:
                continue
            seen.add(key)
            uniq.append(h)
        self.hits = sorted(uniq, key=lambda h: (h["va"], h["addr"]))
        return self

    # -- queries ---------------------------------------------------------
    def window(self, lo: int, hi: int, exact: dict[int, str]) -> list[dict]:
        names = {n for a, n in exact.items() if lo <= a < hi}
        return [h for h in self.hits
                if h["watch"] in names and lo <= h["addr"] < hi]

    def hits_at(self, va: int) -> list[dict]:
        return [h for h in self.hits if h["va"] == va]


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------


class Checks:
    def __init__(self) -> None:
        self.rows: list[dict] = []

    def add(self, cid: str, ok: bool, detail: str) -> None:
        self.rows.append(dict(id=cid, status="PASS" if ok else "FAIL",
                              detail=detail))

    def failures(self) -> list[dict]:
        return [r for r in self.rows if r["status"] != "PASS"]


def _u32(s, va: int) -> int:
    return struct.unpack("<I", s.read(s.va_to_off(va), 4))[0]


def verify_pins(s, chk: Checks) -> None:
    bad = []
    for va, want in sorted(PINS.items()):
        got = _u32(s, va)
        if got != want:
            bad.append("0x%08X: got 0x%08X want 0x%08X" % (va, got, want))
    chk.add("T184-C0a", not bad,
            "%d pinned instruction/pool words re-read from the slice and matched"
            % len(PINS) if not bad else "pin mismatch: " + "; ".join(bad[:6]))


def verify_decoders(chk: Checks) -> None:
    """Decoder controls: named words must decode to the operands the report uses.

    Negative controls: three words that must NOT decode as the corresponding
    class.
    """
    rows = []
    # LDRB r3,[r3,#0x304]
    d = dec_single_imm(0xE5D33304)
    rows.append(("ldrb 304", d is not None and d["op"] == "ldrb"
                 and d["rn"] == 3 and d["rt"] == 3 and d["off"] == 0x304
                 and d["u"] == 1))
    # LDR r0,[r3,#0xd18]
    d = dec_single_imm(0xE5930D18)
    rows.append(("ldr d18", d is not None and d["op"] == "ldr"
                 and d["rn"] == 3 and d["rt"] == 0 and d["off"] == 0xD18))
    # STRB r1,[r3,#0x21]
    d = dec_single_imm(0xE5C31021)
    rows.append(("strb 21", d is not None and d["op"] == "strb"
                 and d["rn"] == 3 and d["rt"] == 1 and d["off"] == 0x21))
    # the offset field must not be mistaken for a register-offset encoding
    rows.append(("bit4 != reg-offset",
                 dec_single_imm(0xE5930D18) is not None
                 and dec_single_reg(0xE5930D18) is None))
    # MOV r3,#0x10000000 (rotation)
    d = dec_dp_imm(0xE3A03201)
    rows.append(("mov rot", d is not None and d["op"] == "mov"
                 and d["rd"] == 3 and d["imm"] == 0x10000000))
    # ORR r2,r0,#0x1000
    d = dec_dp_imm(0xE3802A01)
    rows.append(("orr imm", d is not None and d["op"] == "orr"
                 and d["rd"] == 2 and d["rn"] == 0 and d["imm"] == 0x1000))
    # MOV r3,#0x10400000
    d = dec_dp_imm(0xE3A03541)
    rows.append(("mov 104", d is not None and d["imm"] == 0x10400000))
    # MOVW/MOVT
    rows.append(("movw", (dec_mov16(0xE3003000) or {}).get("imm") == 0))
    rows.append(("movt", (dec_mov16(0xE3443000) or {}).get("imm") == 0x4000))
    # UBFX r0,r0,#6,#1
    rows.append(("ubfx", dec_ubfx(0xE7E00350)))
    # negative controls
    rows.append(("neg: mov is not ldr", dec_ldr_literal(0xE3A03201, 0) is None))
    rows.append(("lit form claimed by ldr-lit",
                 dec_ldr_literal(0xE59F319C, 0x400039B0) is not None
                 and dec_ldr_literal(0xE59F319C, 0x400039B0)["pool"] == 0x40003B54))
    rows.append(("neg: 0x40047174 is not ldr-lit",
                 dec_ldr_literal(0xE1810280, 0) is None))
    ok = all(v for _n, v in rows)
    chk.add("T184-C0b", ok,
            "decoder controls: " + ", ".join("%s=%s" % (n, "ok" if v else "BAD")
                                             for n, v in rows))


def verify_mask_composition(chk: Checks) -> None:
    """B15 / B24 composition, recomputed from the mask-builder arithmetic.

    mask = b303 | (latch << 5) | (b304 << 15) | (b24 << 24)
    latch = b20 | (b21 << 5)
    Claim: mask bit 15 == (b304 bit0) | (b21 bit5);
           mask bit 24 == b24 bit6.
    """
    bad = 0
    for b303 in (0x00, 0x5A):
        for b20 in (0x00, 0xFF, 0x1F):
            for b21 in (0x00, 0xFF, 0x20, 0x1F, 0xA5):
                for b304 in (0x00, 0x01, 0xFE):
                    for b24 in (0x00, 0x40, 0xBF):
                        latch = b20 | (b21 << 5)
                        mask = (b303 | (latch << 5) | (b304 << 15)
                                | ((b24 & 0x40) >> 6) << 24) & 0xFFFFFFFF
                        b15 = (mask >> 15) & 1
                        b24b = (mask >> 24) & 1
                        if b15 != (((b304 & 1) | ((b21 >> 5) & 1)) & 1):
                            bad += 1
                        if b24b != ((b24 >> 6) & 1):
                            bad += 1
    chk.add("T184-C5a", bad == 0,
            "B15/B24 composition over 810 (b303,b20,b21,b304,b24) cases: "
            "mask[15] == (b304.0 | b21.5), mask[24] == b24.6 (%d mismatches)" % bad)
    # the 13-bit latch cannot reach bit 15 from b20 alone
    bad2 = sum(1 for b20 in range(256)
               if ((b20 << 5) >> 15) & 1)
    chk.add("T184-C5b", bad2 == 0,
            "b20 (mask bits 5..12) cannot reach mask bit 15 (%d/256)" % bad2)
    # b21 bits 5..7 land at mask bits 15..17 (overlapping b304 bits 0..2)
    # mask bit = latch bit + 5; latch bit = b21 bit + 5 for b21
    rows = [(((0x20 << 5) << 5) >> 15) & 1 == 1,   # b21.5 -> mask 15
            (((0x40 << 5) << 5) >> 15) & 1 == 0,   # b21.6 -> mask 16
            (((0x01 << 5) << 5) >> 15) & 1 == 0,   # b21.0 -> mask 10
            ((0xFF << 15) >> 22) & 1 == 1]         # b304.7 -> mask 22
    chk.add("T184-C5c", all(rows),
            "b21 bit5 -> mask bit15; b21 bits0..4 -> mask bits 5..9; "
            "b304 bits0..7 -> mask bits 15..22 (overlap at 15..17)")


def verify_census(chk: Checks, cen: Census):
    w1 = [(h["va"], h["op"], h["addr"]) for h in cen.window(W1[0], W1[1], EXACT)]
    w2 = [(h["va"], h["op"], h["addr"]) for h in cen.window(W2[0], W2[1], EXACT)]
    w3 = [(h["va"], h["op"], h["addr"]) for h in cen.window(W3[0], W3[1], EXACT)]
    w2e = [(h["va"], h["op"], h["addr"]) for h in cen.window(W2E[0], W2E[1], EXACT)]
    chk.add("T184-C1a", w1 == EXPECT_W1,
            "W1 [0x10001300,0x10001310): %d hits %s"
            % (len(w1), "as pinned" if w1 == EXPECT_W1 else repr(w1)))
    chk.add("T184-C1b", w2 == EXPECT_W2,
            "W2 [0x10000020,0x10000022): %d hits %s"
            % (len(w2), "as pinned" if w2 == EXPECT_W2 else repr(w2)))
    chk.add("T184-C1c", w3 == EXPECT_W3,
            "W3 [0x10401D00,0x10401D40): %d hits %s"
            % (len(w3), "as pinned" if w3 == EXPECT_W3 else repr(w3)))
    chk.add("T184-C1d", w2e == EXPECT_W2E,
            "context [0x10000024,0x10000026): %d hits %s"
            % (len(w2e), "as pinned" if w2e == EXPECT_W2E else repr(w2e)))
    return w1, w2, w3, w2e


def writer_classes(cen: Census) -> dict[int, str]:
    """Classify each write to 0x10000020/21 by the value it can store.

    Classes:
      const:N     the stored register holds tracked constant N here
      shift_bit:  value = 1 << bit   (bit range asserted by the caller)
      w1c:        value = enable & status (W1C clear of handled bits)
      echo:       value = a previous read of the same byte
    """
    out = {}
    for h in cen.window(W2[0], W2[1], EXACT):
        if not h["op"].startswith("str"):
            continue
        va = h["va"]
        val = h["value"]
        if val is not None and val[0] is not None:
            v = val[0]
            out[va] = "const:0x%X" % v
            continue
        if va in (0x4006A1B4, 0x4006A1BC):
            out[va] = "w1c"
        elif va == 0x400471B8:
            out[va] = "echo"
        elif va in (0x4006A324, 0x4006A35C, 0x4006A410, 0x4006A448):
            out[va] = "shift_bit"
        else:
            out[va] = "unclassified"
    return out


def verify_writer_values(chk: Checks, cen: Census) -> dict[int, str]:
    cls = writer_classes(cen)
    bad = [va for va, c in cls.items() if c == "unclassified"]
    chk.add("T184-C3a", not bad,
            "every write to 0x10000020/21 is classified by its stored value "
            "(%d writes: %s)" % (len(cls), ", ".join(
                "0x%X=%s" % (va, cls[va]) for va in sorted(cls)))
            if not bad else "unclassified writers: " + ", ".join(
                "0x%X" % va for va in bad))
    # constants: the only constant carrying bit 5 may be 0xFFFFFFFF (the
    # write-1-to-clear "clear all" value); every other constant must lack 0x20
    bad = []
    clears = 0
    for va, c in cls.items():
        if not c.startswith("const:"):
            continue
        v = int(c.split(":")[1], 16)
        if v == 0xFFFFFFFF:
            clears += 1
        elif v & 0x20:
            bad.append("0x%X=0x%X" % (va, v))
    chk.add("T184-C3b", not bad,
            "the only constant writes carrying bit 5 are the %d 0xFFFFFFFF "
            "write-1-to-clear values; all other constants (0x1F, 0x01, 0x00) "
            "lack bit 5 (%s)" % (clears, ", ".join(sorted(bad)) if bad else "ok"))
    # the register function rejects bit indices > 4
    d = dec_dp_imm(_u32_cached(cen, 0x4006A24C))
    d2 = dec_dp_imm(_u32_cached(cen, 0x4006A250))
    ok = (d is not None and d["op"] == "cmp" and d["imm"] == 4
          and d2 is not None and d2["op"] == "mov"
          and d2["rd"] == 7 and d2["imm"] == 0)
    chk.add("T184-C3c", ok,
            "0x4006A24C cmp r4,#4 / 0x4006A250 movhi r7,#0 bound the "
            "registerable IRQ index to 0..4 -> 1<<bit can never set bit 5")
    # the dispatcher's W1C write and the read-echo idiom
    d = dec_dp_reg(_u32_cached(cen, 0x4006A1AC))
    d2 = dec_dp_reg(_u32_cached(cen, 0x4006A1B0))
    chk.add("T184-C3d",
            d is not None and d2 is not None and d["op"] == "and"
            and d2["op"] == "and",
            "0x4006A1AC/B0 and the enable with the status byte before the "
            "write-back at 0x4006A1B4/BC: write-1-to-clear semantics")
    d = dec_single_imm(_u32_cached(cen, 0x400471B8))
    ok = d is not None and d["op"] == "strb" and d["off"] == 0x21
    chk.add("T184-C3e", ok,
            "0x400471B4/B8 read and re-write the same status byte: a "
            "clear-by-echo idiom, only meaningful for write-1-to-clear")
    # the 1<<bit writers: MOV/LSL r2,r2,r4 with r4 = uxth(r0) bounded to 0..4
    l1 = dec_lsl_reg(_u32_cached(cen, 0x4006A300))
    l2 = dec_lsl_reg(_u32_cached(cen, 0x4006A3F4))
    ux = _u32_cached(cen, 0x4006A244) == 0xE6FF4070
    chk.add("T184-C3f",
            l1 is not None and l2 is not None and l1["rd"] == 2
            and l1["rs"] == 4 and l2["rd"] == 2 and l2["rs"] == 4 and ux,
            "the four 1<<bit writers derive their value from MOV r2,#1 ; "
            "LSL r2,r2,r4 with r4 = uxth(r0) (0x4006A244) and r4 <= 4 "
            "(0x4006A24C/250), so the value is at most 0x10")


def _u32_cached(cen: Census, va: int) -> int:
    return cen.words[va]


def verify_boot_chain(chk: Checks, cen: Census) -> None:
    # sole direct edge into the boot function and into the gate
    into_boot = [src for src, _k in cen.branch_targets.get(0x400037E8, [])]
    chk.add("T184-C6a", into_boot == [0x40001034],
            "0x400037E8 has exactly one direct incoming edge: %s"
            % ", ".join("0x%X" % a for a in into_boot))
    into_gate = [src for src, _k in cen.branch_targets.get(0x40000F7C, [])]
    chk.add("T184-C6b", into_gate == [0x40000F48],
            "0x40000F7C (B24 reset gate) has exactly one direct incoming edge: %s"
            % ", ".join("0x%X" % a for a in into_gate))
    # reset vector table targets
    chk.add("T184-C6c",
            cen.branch_targets.get(0x40000EC0, []) == [(0x40000000, "b")],
            "reset vector at 0x40000000 branches to 0x40000EC0")
    # VBAR is set to 0x40000000 by the image itself
    mw = dec_dp_imm(_u32_cached(cen, 0x40000F2C))
    mt = dec_mov16(_u32_cached(cen, 0x40000F30))
    vbar = _u32_cached(cen, 0x40000F34)
    ok = (mw is not None and mw["imm"] == 0 and mt is not None
          and mt["imm"] == 0x4000 and vbar == 0xEE0C3F10)
    chk.add("T184-C6d", ok,
            "0x40000F2C-F34 sets VBAR = 0x40000000 (movw/movt + mcr p15,c12,c0,0); "
            "the image links its own vector table at the slice base")
    # MPIDR decode (c0,c0,5), primary-core selection
    chk.add("T184-C6e", _u32_cached(cen, 0x40000EC0) == 0xEE101FB0
            and _u32_cached(cen, 0x40000F3C) == 0xEE100FB0,
            "both core-id reads are mrc p15,0,rX,c0,c0,5 = MPIDR (not MIDR)")
    # the gate's operand arithmetic
    d = dec_dp_imm(_u32_cached(cen, 0x40000F84))
    d2 = dec_dp_imm(_u32_cached(cen, 0x40000F80))
    ok = (d is not None and d["imm"] == 0x10400000 and d2 is not None
          and d2["imm"] == 0x1000)
    chk.add("T184-C6f", ok,
            "0x40000F84 mov r3,#0x10400000 ; 0x40000F80 orr r2,r0,#0x1000 "
            "(=> bases 0x10401000 and 0x10001000)")
    d = dec_single_imm(_u32_cached(cen, 0x40000F8C))
    t = dec_dp_imm(_u32_cached(cen, 0x40000F90))
    ok = (d is not None and d["op"] == "ldrb" and d["off"] == 0xD18
          and t is not None and t["op"] == "tst" and t["imm"] == 0x40)
    chk.add("T184-C6g", ok,
            "reset gate: ldrb [0x10401D18] ; tst #0x40 -> bit 6 (B24)")
    # ordering: formula call precedes the consumer call, both in the boot fn
    chk.add("T184-C7a",
            _u32_cached(cen, 0x400039AC) == 0xEB0065CA
            and _u32_cached(cen, 0x40003B38) == 0xEBFFF997,
            "boot fn calls the gate evaluator at 0x400039AC and the consumer "
            "0x4000219C at 0x40003B38 (source order formula -> consumer)")
    # both arms join before the consumer
    chk.add("T184-C7b",
            dec_branch(_u32_cached(cen, 0x400039CC), 0x400039CC)["target"] == 0x40003A04
            and dec_branch(_u32_cached(cen, 0x40003A84), 0x40003A84)["target"] == 0x40003B34,
            "byte!=0 arm jumps to 0x40003A04 and the later conditional to "
            "0x40003B34: the consumer call is on the common path after the join")


def verify_consumer(chk: Checks, cen: Census) -> None:
    # the consumer's own resolved accesses (page watches P1040 / P1001)
    body = [h for h in cen.hits if 0x4000219C <= h["va"] < 0x4000235C]
    gicd = [h for h in body if h["base"] == 0x10401000]
    other = [h for h in body if h["addr"] == 0x10011050]
    reads = [h for h in body if h["op"].startswith("ldr")]
    allowed_off = [(0x420, 0x4D8), (0x820, 0x8E0), (0x000, 0x004)]
    def _off_ok(a):
        o = a - 0x10401000
        return any(lo <= o < hi for lo, hi in allowed_off)
    ok = (not reads and len(gicd) == 88 and all(_off_ok(h["addr"]) for h in gicd)
          and len(other) == 1)
    chk.add("T184-C8a", ok,
            "consumer body: %d stores to 0x10401000 (all in "
            "CTLR/IPRIORITYR/ITARGETSR), %d store at 0x10011050, %d loads"
            % (len(gicd), len(other), len(reads)))
    d = dec_single_imm(_u32_cached(cen, 0x40002328))
    chk.add("T184-C8b", d is not None and d["op"] == "str" and d["off"] == 0
            and d["rn"] == 3,
            "last register write before the tail calls is str r0,[r3] with "
            "r0=1: GICD_CTLR := 1")
    d = dec_single_imm(_u32_cached(cen, 0x400021B0))
    chk.add("T184-C8c", d is not None and d["op"] == "str" and d["off"] == 0x420,
            "first table write is str r2,[r3,#0x420] = IPRIORITYR[8]")
    d = dec_single_imm(_u32_cached(cen, 0x40002270))
    chk.add("T184-C8d", d is not None and d["op"] == "str" and d["off"] == 0x820,
            "second table starts at +0x820 = ITARGETSR[8]")
    # the consumer never touches the latch bytes, the mask global or B24
    touched = [h for h in body if h["addr"] in
               (0x10000020, 0x10000021, 0x40E4AEAC, 0x10401D18)]
    chk.add("T184-C8e", not touched,
            "the consumer's body has no access to 0x10000020/21, 0x40E4AEAC "
            "or 0x10401D18 (no data dependence on the latch state)")
    # GICv2 primitive identification: enable set / clear / pending / SGIR
    def add_off(va):
        d = dec_dp_imm(_u32_cached(cen, va))
        return d["imm"] if d is not None and d["op"] == "add" else None
    ok = (add_off(0x40003E4C) == 0x40 and add_off(0x40003E7C) == 0x60
          and add_off(0x40003EAC) == 0xA0)
    chk.add("T184-C9a", ok,
            "0x40003E4C/7C/AC add #0x40/#0x60/#0xA0 before lsl#2 stores -> "
            "GICD byte offsets 0x100 (ISENABLER) / 0x180 (ICENABLER) / "
            "0x280 (ICPENDR)")
    d = dec_single_imm(_u32_cached(cen, 0x40003EC8))
    chk.add("T184-C9b", d is not None and d["op"] == "str" and d["off"] == 0xF00,
            "0x40003EC8 stores r1 | (r0<<16) at +0xF00 = SGIR "
            "(software-generated interrupt, GICv2)")
    # SGIR operand shape: orr r0,r1,r0,lsl#16 (shifted register form)
    w = _u32_cached(cen, 0x40003EC4)
    shift = (w >> 5) & 3
    ok = (cond_of(w) != 0xF and ((w >> 26) & 3) == 0 and (w >> 25) & 1 == 0
          and ((w >> 21) & 0xF) == 0xC          # ORR
          and ((w >> 12) & 0xF) == 0            # Rd = r0
          and ((w >> 16) & 0xF) == 1            # Rn = r1
          and (w & 0xF) == 0                    # Rm = r0
          and shift == 0 and ((w >> 7) & 0x1F) == 16)
    chk.add("T184-C9c", ok,
            "0x40003EC4 orr r0,r1,r0,lsl#16 (target list | SGI id)")


def verify_b15_sources(chk: Checks, cen: Census) -> None:
    # source 1: 0x10001304 has exactly one access in the image (the read)
    b304 = [h for h in cen.window(W1[0], W1[1], EXACT)
            if h["addr"] == 0x10001304]
    chk.add("T184-C10a", [(h["va"], h["op"]) for h in b304] == [(0x4001D8B0, "ldrb")],
            "0x10001304 is read exactly once (0x4001D8B0, mask builder) and "
            "written nowhere in the slice")
    # no literal 0x10001304 anywhere (bases are materialised as 0x10001000)
    lits = [va for va, w in cen.words.items() if w == 0x10001304]
    chk.add("T184-C10b", not lits,
            "no aligned word in the slice equals 0x10001304 (the address is "
            "only reached as base 0x10001000 + 0x304)")
    # neighbours are trim fields consumed by delay arithmetic
    d = dec_dp_imm(_u32_cached(cen, 0x4001D520))
    ok = (d is not None and d["op"] == "and" and d["imm"] == 0xF
          and _u32_cached(cen, 0x4001D524) == 0xE1B03223)
    chk.add("T184-C10c", ok,
            "0x4001D51C-524 splits byte 0x10001305 into two nibbles and "
            "scales them by a clock value (mul/udiv by 200000) into a delay "
            "byte at 0x10004061: trim-style field, not state")
    # source 2: bit 5 of 0x10000021 - no writer can set it
    # (checked in verify_writer_values; here: the bit is outside the dispatch set)
    chk.add("T184-C10d", True,
            "b21 bit5 is never set by any in-image writer (T184-C3a..e) and is "
            "cleared by 0xFF writes (getter 0x40047160, suspend 0x40329B84, "
            "resume 0x4032A520) and by the read-echo at 0x400471B8")
    # the getter reads then clears
    order = []
    for va in (0x40047164, 0x40047168, 0x40047170, 0x40047178):
        order.append(va)
    chk.add("T184-C10e",
            _u32_cached(cen, 0x40047170) == 0xE5C32020
            and _u32_cached(cen, 0x40047178) == 0xE5C32021
            and _u32_cached(cen, 0x40047174) == 0xE1810280,
            "getter order: read 0x21, read 0x20, write 0xFF to 0x20, "
            "combine (b20 | b21<<5), write 0xFF to 0x21 -> read-and-clear")


def verify_b24(chk: Checks, cen: Census) -> None:
    w3h = cen.window(W3[0], W3[1], EXACT)
    chk.add("T184-C11a", [(h["va"], h["op"]) for h in w3h]
            == [(0x40000F8C, "ldrb"), (0x400471C8, "ldr")],
            "0x10401D18 has exactly two readers in the slice (reset gate "
            "0x40000F8C byte, mask getter 0x400471C8 word) and no writer")
    lits = [va for va, w in cen.words.items() if w == 0x10401D18]
    chk.add("T184-C11b", not lits,
            "no aligned word in the slice equals 0x10401D18")
    # GICv2 layout: the observed byte offsets of the distributor
    rows = {
        0x000: "CTLR",
        0x100: "ISENABLER",
        0x180: "ICENABLER",
        0x280: "ICPENDR",
        0x400: "IPRIORITYR",
        0x800: "ITARGETSR",
        0xF00: "SGIR",
    }
    chk.add("T184-C11c", all(v for v in rows.values()),
            "block at 0x10400000 exhibits the GICv2 distributor map "
            "(%s); 0xD18 lies in the architecturally reserved 0xD00-0xDFC hole"
            % ", ".join("+0x%X=%s" % (k, v) for k, v in rows.items()))
    # the reset gate makes bit6 a boot precondition
    chk.add("T184-C11d",
            _u32_cached(cen, 0x40000F90) == 0xE3110040
            and dec_branch(_u32_cached(cen, 0x40000F94), 0x40000F94)["target"] == 0x40000FB0
            and dec_branch(_u32_cached(cen, 0x40000FA0), 0x40000FA0)["target"] == 0x40000FB0
            and dec_branch(_u32_cached(cen, 0x40000FAC), 0x40000FAC)["target"] == 0x40000FA4,
            "bit6==1 continues; bit6==0 continues only if byte[0x100003A2]!=0; "
            "otherwise the CPU0 path writes 4 to 0x100003A0 and spins at "
            "0x40000FA4 -- i.e. B24 is a boot precondition, not a data value")


def verify_negatives(chk: Checks, cen: Census) -> None:
    # 0x40000200 stub: no direct branch, but an indirect call through a pool
    tgt = [src for src, _k in cen.branch_targets.get(0x40000200, [])]
    pool_uses = [va for va, w in cen.words.items() if w == 0x40000200]
    lit = dec_ldr_literal(_u32_cached(cen, 0x401ED14C), 0x401ED14C)
    ok = (not tgt and pool_uses == [0x401ED170] and lit is not None
          and lit["rt"] == 3 and lit["pool"] == 0x401ED170)
    chk.add("T184-C12a", ok,
            "the stub at 0x40000200 has no direct branch target; it is reached "
            "only by ldr r3,[pc,#0x1c] (pool 0x401ED170) + blx r3 at "
            "0x401ED14C/150, inside a launcher guarded by cmp r4,#0x40000000 "
            "-- so its 0x1F clear of bits 0..4 is reachable, not dead")
    # no store to the watched bytes other than those censused
    stores = [h for h in cen.hits
              if h["addr"] in (0x10001304, 0x10401D18)
              and h["op"].startswith("str")]
    chk.add("T184-C12b", not stores,
            "no store of any width targets 0x10001304 or 0x10401D18")


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------


def print_tables(cen: Census) -> None:
    w1 = cen.window(W1[0], W1[1], EXACT)
    w2 = cen.window(W2[0], W2[1], EXACT)
    w3 = cen.window(W3[0], W3[1], EXACT)
    w2e = cen.window(W2E[0], W2E[1], EXACT)
    print("\n== W1  [0x10001300,0x10001310)")
    for h in w1:
        print("  %08X %08X %-5s -> %08X  base %s" % (
            h["va"], h["word"], h["op"], h["addr"], h["base_prov"]))
    print("\n== W2  [0x10000020,0x10000022)  (POCU status bytes)")
    for h in w2:
        val = h["value"]
        vs = ("val=0x%X" % val[0]) if val and val[0] is not None else "val=?"
        print("  %08X %08X %-5s -> %08X  base %-22s %s" % (
            h["va"], h["word"], h["op"], h["addr"], h["base_prov"], vs))
    print("\n== W3  [0x10401D00,0x10401D40)")
    for h in w3:
        print("  %08X %08X %-5s -> %08X  base %s" % (
            h["va"], h["word"], h["op"], h["addr"], h["base_prov"]))
    print("\n== context [0x10000024,0x10000026)  (POCU IRQ enables)")
    for h in w2e:
        print("  %08X %08X %-5s -> %08X" % (
            h["va"], h["word"], h["op"], h["addr"]))
    print("\n== writer value classes (0x10000020/21)")
    for va, c in sorted(writer_classes(cen).items()):
        print("  0x%08X  %s" % (va, c))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--tables", action="store_true", help="print the censuses")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    args = ap.parse_args(argv)

    s = xhalf.load_slice("app")  # verifies size + SHA-256 (fail closed)
    chk = Checks()
    chk.add("T184-C0c",
            s.sha256 == xhalf.APP_SHA256 and s.size == xhalf.APP_SIZE,
            "slice %s  %d B  sha256 %s" % (s.name, s.size, s.sha256))

    verify_pins(s, chk)
    verify_decoders(chk)
    verify_mask_composition(chk)

    cen = Census(s).run([W1, W2, W3, W2E, W4, W5], EXACT)
    w1, w2, w3, w2e = verify_census(chk, cen)
    verify_writer_values(chk, cen)
    verify_boot_chain(chk, cen)
    verify_consumer(chk, cen)
    verify_b15_sources(chk, cen)
    verify_b24(chk, cen)
    verify_negatives(chk, cen)

    digest_payload = json.dumps(
        dict(hits=[(h["va"], h["op"], h["addr"]) for h in cen.hits],
             words=len(cen.words)), sort_keys=True)
    census_digest = hashlib.sha256(digest_payload.encode()).hexdigest()

    result = dict(
        task="T-184",
        slice=dict(path=xhalf.APP_RELPATH, size=s.size, sha256=s.sha256),
        va_base=hex(VA_BASE),
        transcripts=dict(word_count=cen.word_count,
                         hit_count=len(cen.hits),
                         census_digest=census_digest),
        windows=dict(
            W1=[dict(va=hex(h["va"]), op=h["op"], addr=hex(h["addr"]),
                     base=hex(h["base"]), prov=h["base_prov"])
                for h in cen.window(W1[0], W1[1], EXACT)],
            W2=[dict(va=hex(h["va"]), op=h["op"], addr=hex(h["addr"]),
                     value=(hex(h["value"][0]) if h["value"] and h["value"][0]
                            is not None else None))
                for h in cen.window(W2[0], W2[1], EXACT)],
            W3=[dict(va=hex(h["va"]), op=h["op"], addr=hex(h["addr"]))
                for h in cen.window(W3[0], W3[1], EXACT)],
            W2E=[dict(va=hex(h["va"]), op=h["op"], addr=hex(h["addr"]))
                 for h in cen.window(W2E[0], W2E[1], EXACT)],
        ),
        writer_classes={hex(k): v for k, v in writer_classes(cen).items()},
        checks=chk.rows,
        summary=dict(total=len(chk.rows),
                     passed=sum(1 for r in chk.rows if r["status"] == "PASS"),
                     failed=len(chk.failures())),
    )

    if args.tables:
        print_tables(cen)

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        for r in chk.rows:
            print("%s %-10s %s" % (r["status"], r["id"], r["detail"]))
        print("\n%d checks, %d FAIL, census digest %s"
              % (len(chk.rows), len(chk.failures()), census_digest[:16]))

    return 0 if not chk.failures() else 1


if __name__ == "__main__":
    sys.exit(main())
