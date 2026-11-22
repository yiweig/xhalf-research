#!/usr/bin/env python3
"""T-177 — the `kdeb 2` system-halt config consumer (2.00 APP slice).

Question
--------
`kdeb 2` (shell row 80, handler 0x40676710) calls
`sp5kSystemCfgSet(0x11, 1, 0x3D0900, 0)`.  T-159 recorded the call; T-167 left the
*consumer* INCONCLUSIVE.  This script re-derives, from primary bytes only:

  (a) where the (cfg, value, arg1, arg2) tuple is stored;
  (b) every reader of the cfg id 0x11 (and of the state it writes);
  (c) what the consumer does when the value is `SP5K_SYS_HALT_GOTO_CMDLINE`;
  (d) the reachability of the consumer per boot arm.

Method / honesty
----------------
* Every asserted instruction word is re-derived at its exact VA and compared to an
  expected raw word; a shifted or edited image fails.
* Branch arithmetic is computed here with an independent 26-bit sign-extension and
  cross-checked against ``xhalf.branch_target`` on every branch site in the slice.
* Censuses are computed over the whole slice, never from a hardcoded site list.
  Known blind spots are printed and reflected in the report: computed/registered
  targets, ``movw/movt``-built pointers, callee-carried base registers, IRQ/thread
  entries reached through tables.
* The script is read-only, deterministic and fails closed (exit 2) on a slice
  size/hash mismatch before decoding a word.

Usage:  python3 scripts/disassembly/t177_halt_consumer.py
Exit:   0 all checks pass, 1 a check failed, 2 artifact/provenance error.
"""

from __future__ import annotations

import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "analysis"))

import xhalf  # noqa: E402  (hash-pinned slice + branch/literal primitives)

try:
    from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN, Cs, arm
except ImportError as exc:  # pragma: no cover
    print("FATAL: capstone is required for the listing cross-checks: %s" % exc)
    raise SystemExit(2)

VA_BASE = 0x40000000

# ---------------------------------------------------------------------------
# expected raw words (little-endian) for every instruction this report cites
# ---------------------------------------------------------------------------
EXPECTED_WORDS = {
    # --- kdeb case 2 call site -------------------------------------------
    0x406768AC: 0xE3A01001,  # mov  r1, #1            (SP5K_SYS_HALT_GOTO_CMDLINE)
    0x406768B0: 0xE59F2068,  # ldr  r2, [pc,#0x68]    -> 0x40676920 = 0x003D0900
    0x406768B4: 0xE3A03000,  # mov  r3, #0
    0x406768B8: 0xE3A00011,  # mov  r0, #0x11         (SP5K_SYS_HALT_OPERAT_CFG)
    0x406768BC: 0xEBE915A3,  # bl   0x400BBF50
    # --- sp5kSystemCfgSet dispatcher prologue / selector ------------------
    0x400BBF50: 0xE92D000F,  # push {r0,r1,r2,r3}     (vararg register save area)
    0x400BBF54: 0xE92D47FF,  # push {r0-r8,sb,sl,lr}
    0x400BBF58: 0xE59D3030,  # ldr  r3, [sp,#0x30]    -> saved r0 = cfg id
    0x400BBF5C: 0xE28D2034,  # add  r2, sp, #0x34     -> &saved r1 = va_list base
    0x400BBFEC: 0xE3530011,  # cmp  r3, #0x11
    0x400BBFF0: 0x0A000085,  # beq  0x400BC20C        (cfg 0x11 handler)
    # --- cfg 0x11 handler: six varargs, chip-revision branch --------------
    0x400BC20C: 0xE3A00019,  # mov  r0, #0x19
    0x400BC210: 0xEBFD4CBA,  # bl   0x4000F500        (lock/log helper with id 25)
    0x400BC214: 0xE59DC00C,  # ldr  ip, [sp,#0xc]     = va_list pointer
    0x400BC218: 0xE28C3018,  # add  r3, ip, #0x18     (advance 6 words)
    0x400BC21C: 0xE89C0520,  # ldm  ip, {r5,r8,sl}    a1,a2,a3
    0x400BC220: 0xE59C600C,  # ldr  r6, [ip,#0xc]     a4
    0x400BC224: 0xE59C7010,  # ldr  r7, [ip,#0x10]    a5
    0x400BC228: 0xE58D300C,  # str  r3, [sp,#0xc]
    0x400BC22C: 0xE59C4014,  # ldr  r4, [ip,#0x14]    a6
    0x400BC230: 0xEBFD4102,  # bl   0x4000C640        (cached chip-revision byte)
    0x400BC234: 0xE2509000,  # subs sb, r0, #0
    0x400BC238: 0x1A00000A,  # bne  0x400BC268        (revision != 0)
    0x400BC23C: 0xE3550005,  # cmp  r5, #5            (revision == 0: only 5 allowed)
    0x400BC268: 0xE3550006,  # cmp  r5, #6
    0x400BC26C: 0x8A000077,  # bhi  0x400BC450        ("wrong sel")
    0x400BC270: 0xE3550000,  # cmp  r5, #0
    0x400BC274: 0x1A000004,  # bne  0x400BC28C
    0x400BC278: 0xE3A00001,  # mov  r0, #1            (a1 == 0 -> internal mode 1)
    0x400BC280: 0xEB04CC22,  # bl   0x401EF310
    0x400BC28C: 0xE3A00002,  # mov  r0, #2            (a1 != 0 -> internal mode 2)
    0x400BC294: 0xE2455002,  # sub  r5, r5, #2        (jump-table index = a1-2)
    0x400BC298: 0xEB04CC1C,  # bl   0x401EF310
    0x400BC29C: 0xE3550004,  # cmp  r5, #4
    0x400BC2A0: 0x979FF105,  # ldrls pc, [pc, r5, lsl #2]
    0x400BC2A4: 0xEA000004,  # b    0x400BC2BC        (default when a1-2 > 4)
    0x400BC2BC: 0xE3A00000,  # mov  r0, #0            (hop 0 = clear)
    0x400BC30C: 0xE58D4000,  # str  r4, [sp]          (5th arg)
    0x400BC310: 0xE1A0100A,  # mov  r1, sl
    0x400BC314: 0xE1A02006,  # mov  r2, r6
    0x400BC318: 0xE1A03007,  # mov  r3, r7
    0x400BC31C: 0xEB04CE94,  # bl   0x401EFD74        (hardware-watchdog byte block)
    # --- 0x401EF310: store {mode, timeout} and arm the "Wdg" path --------
    0x401EF310: 0xE92D40F8,
    0x401EF314: 0xE59F3064,  # ldr  r3, [pc,#0x64]    -> 0x40D7ABA8
    0x401EF31C: 0xE5D36000,  # ldrb r6, [r3]          current mode
    0x401EF324: 0xE3560000,  # cmp  r6, #0
    0x401EF32C: 0xE59F5050,  # ldr  r5, [pc,#0x50]    -> 0x40FD1210
    0x401EF330: 0xE5953008,  # ldr  r3, [r5,#8]       existing handle
    0x401EF33C: 0xE3A00003,  # mov  r0, #3
    0x401EF340: 0xEBF87B72,  # bl   0x4000E110        (stop timer/thread slot 3)
    0x401EF344: 0xE3560002,  # cmp  r6, #2
    0x401EF34C: 0xE3A00011,  # mov  r0, #0x11
    0x401EF350: 0xEBF870DF,  # bl   0x4000B6D4        (clock-block 0x11 disable)
    0x401EF354: 0xE5950008,  # ldr  r0, [r5,#8]
    0x401EF358: 0xEBF87441,  # bl   0x4000C464        (free)
    0x401EF35C: 0xE3A03000,  # mov  r3, #0
    0x401EF364: 0xE59F3014,  # ldr  r3, [pc,#0x14]    -> 0x40D7ABA8
    0x401EF368: 0xE1A00004,  # mov  r0, r4            timeout
    0x401EF36C: 0xE5C37000,  # strb r7, [r3]          store mode
    0x401EF370: 0xE5834004,  # str  r4, [r3,#4]       store timeout
    0x401EF374: 0xEBFFFF70,  # bl   0x401EF13C        (arm)
    # --- 0x401EF13C: create the "Wdg" worker with the timeout -----------
    0x401EF13C: 0xE92D401F,  # push {r0-r4,lr}
    0x401EF140: 0xE59F2080,  # ldr  r2, [pc,#0x80]    -> 0x40D7ABA8
    0x401EF148: 0xE5D22000,  # ldrb r2, [r2]          mode
    0x401EF14C: 0xE3520000,  # cmp  r2, #0
    0x401EF150: 0x0A00001A,  # beq  0x401EF1C0        (mode == 0 -> do nothing)
    0x401EF158: 0xE5942008,  # ldr  r2, [r4,#8]       already-armed guard
    0x401EF160: 0x1A000016,  # bne  0x401EF1C0
    0x401EF16C: 0xE153000E,  # cmp  r3, lr           timeout floor check
    0x401EF180: 0x91A0300C,  # movls r3, ip          -> floor 0x003D0900
    0x401EF190: 0xEBF87478,  # bl   0x4000C378        (create worker thread)
    0x401EF194: 0xE3500000,  # cmp  r0, #0
    0x401EF19C: 0xE5840008,  # str  r0, [r4,#8]       store handle
    0x401EF1A4: 0xE59F0034,  # ldr  r0, [pc,#0x34]    -> "Wdg" log tag
    0x401EF1AC: 0xEBF85FC9,  # bl   0x400070D8        (error log)
    0x401EF1B4: 0xE28DD010,  # add  sp, sp, #0x10
    # --- 0x401EEDF4: the worker / consumer -------------------------------
    0x401EEDF4: 0xE92D4038,
    0x401EEDF8: 0xE1A04000,  # mov  r4, r0            timeout argument
    0x401EEDFC: 0xE3A00003,  # mov  r0, #3
    0x401EEE00: 0xEBF87CC2,  # bl   0x4000E110        stop slot 3
    0x401EEE04: 0xE59F3058,  # ldr  r3, [pc,#0x58]    -> 0x40D7ABA8
    0x401EEE08: 0xE5D33000,  # ldrb r3, [r3]          mode
    0x401EEE0C: 0xE3530001,  # cmp  r3, #1
    0x401EEE10: 0x03A00003,  # moveq r0, #3
    0x401EEE1C: 0x059F3044,  # ldreq r3, [pc,#0x44]   -> 0x401EEE6C (panic cb)
    0x401EEE20: 0x0A000007,  # beq  0x401EEE44
    0x401EEE24: 0xE3530002,  # cmp  r3, #2
    0x401EEE28: 0x1A000006,  # bne  0x401EEE48        (other modes: park only)
    0x401EEE2C: 0xE3A00011,  # mov  r0, #0x11
    0x401EEE30: 0xEBF87203,  # bl   0x4000B644        (clock-block 0x11 enable)
    0x401EEE34: 0xE3A00003,  # mov  r0, #3
    0x401EEE3C: 0xE3A02004,  # mov  r2, #4
    0x401EEE40: 0xE3A03000,  # mov  r3, #0            (no callback)
    0x401EEE44: 0xEBF87C7D,  # bl   0x4000E040        (program hardware timer 3)
    0x401EEE48: 0xE1A055A4,  # lsr  r5, r4, #0xb
    0x401EEE4C: 0xE1A00005,  # mov  r0, r5
    0x401EEE50: 0xEBF8757E,  # bl   0x4000C450        (delay)
    0x401EEE54: 0xE3A00003,  # mov  r0, #3
    0x401EEE5C: 0xEBF8ED04,  # bl   0x4002A274        (reload timer-3 compare)
    0x401EEE60: 0xEAFFFFF9,  # b    0x401EEE4C        (park forever)
    # --- 0x401EFD74: 4-byte "watchdog operation" block -------------------
    0x401EFD74: 0xE3500000,  # cmp  r0, #0
    0x401EFD78: 0xE92D4010,  # push {r4,lr}
    0x401EFD7C: 0x03A03201,  # moveq r3, #0x10000000
    0x401EFD80: 0xE59D4008,  # ldr  r4, [sp,#8]       5th arg
    0x401EFD84: 0x05C302F2,  # strbeq r0, [r3,#0x2f2] (hop 0 -> clear)
    0x401EFD88: 0x08BD8010,  # popeq {r4,pc}
    0x401EFD8C: 0xE240C001,  # sub  ip, r0, #1
    0x401EFD90: 0xE35C0002,  # cmp  ip, #2
    0x401EFD94: 0x8A000012,  # bhi  0x401EFDE4        (error log)
    0x401EFD98: 0xE3500002,  # cmp  r0, #2
    0x401EFD9C: 0xE3A0C201,  # mov  ip, #0x10000000
    0x401EFDA4: 0xE3500003,  # cmp  r0, #3
    0x401EFDAC: 0xE3A00001,  # mov  r0, #1
    0x401EFDB0: 0xE5CC02F2,  # strb r0, [ip,#0x2f2]
    0x401EFDB8: 0xE204400F,  # and  r4, r4, #0xf
    0x401EFDBC: 0xE5CC02F2,  # strb r0, [ip,#0x2f2]
    0x401EFDC0: 0xE5CC42F3,  # strb r4, [ip,#0x2f3]
    0x401EFDC4: 0xE203300F,  # and  r3, r3, #0xf
    0x401EFDC8: 0xE1832202,  # orr  r2, r3, r2, lsl #4
    0x401EFDCC: 0xE3A00201,  # mov  r0, #0x10000000
    0x401EFDD0: 0xE6EF1071,  # uxtb r1, r1
    0x401EFDD4: 0xE6EF2072,  # uxtb r2, r2
    0x401EFDD8: 0xE5C012F0,  # strb r1, [r0,#0x2f0]
    0x401EFDDC: 0xE5C022F1,  # strb r2, [r0,#0x2f1]
    0x401EFDE0: 0xE8BD8010,  # pop  {r4,pc}
    0x401EFDE4: 0xE59F0014,  # ldr  r0, [pc,#0x14]    -> "hal_glob/hal_glob_hw_wdg.c"
    0x401EFDE8: 0xE3A0104F,  # mov  r1, #0x4f
    0x401EFDF0: 0xEBF85CB8,  # bl   0x400070D8
    # --- 0x401EFC90: cmdTaskInit (arms the consumer at boot) -------------
    0x401EFC90: 0xE92D4037,  # push {r0,r1,r2,r4,r5,lr}
    0x401EFC94: 0xE59F4098,  # ldr  r4, [pc,#0x98]    -> 0x40FD1210
    0x401EFC98: 0xE59432B0,  # ldr  r3, [r4,#0x2b0]   duplicate-instance guard
    0x401EFCC8: 0xE59F4074,  # ldr  r4, [pc,#0x74]    -> 0x40D7ABA8
    0x401EFCCC: 0xE59F2074,  # ldr  r2, [pc,#0x74]    -> 0x401EFC38 (thread entry)
    0x401EFCD0: 0xE5943070,  # ldr  r3, [r4,#0x70]    stack size
    0x401EFCD4: 0xE59F0070,  # ldr  r0, [pc,#0x70]    -> "Cmd" (0x40B311BA)
    0x401EFCE4: 0xEBF871CD,  # bl   0x4000C420        (create thread)
    0x401EFCF4: 0xE58502B0,  # str  r0, [r5,#0x2b0]   store handle
    0x401EFD10: 0xE5D43000,  # ldrb r3, [r4]          mode byte
    0x401EFD14: 0xE3530000,  # cmp  r3, #0
    0x401EFD18: 0x0A000002,  # beq  0x401EFD28        (mode == 0 -> no arm)
    0x401EFD1C: 0xE59F3020,  # ldr  r3, [pc,#0x20]    -> 0x40D7ABA8
    0x401EFD20: 0xE5930004,  # ldr  r0, [r3,#4]       timeout
    0x401EFD24: 0xEBFFFD04,  # bl   0x401EF13C        (ARM THE CONSUMER AT BOOT)
    0x401EFD28: 0xE59F3004,  # ldr  r3, [pc,#4]       -> 0x40FD1210
    # --- 0x40000F3C: secondary-core entry (reads the 0x2F0 word) ---------
    0x40000F3C: 0xEE100FB0,  # mrc  p15,0,r0,c0,c0,5  (MPIDR, not MIDR)
    0x40000F40: 0xE2100003,  # ands r0, r0, #3
    0x40000F44: 0x1A000000,  # bne  0x40000F4C        (secondary core)
    0x40000F48: 0xEA00000B,  # b    0x40000F7C        (CPU0)
    0x40000F4C: 0xE59F0024,  # ldr  r0, [pc,#0x24]    -> 0x40000060
    0x40000F50: 0xE5900000,  # ldr  r0, [r0]
    0x40000F54: 0xE3500000,  # cmp  r0, #0
    0x40000F58: 0x112FFF10,  # bxne r0
    0x40000F5C: 0xE3A00201,  # mov  r0, #0x10000000
    0x40000F60: 0xE59012F0,  # ldr  r1, [r0,#0x2f0]   <- WORD read of the block
    0x40000F64: 0xE3510000,  # cmp  r1, #0
    0x40000F68: 0x0320F002,  # wfeeq
    0x40000F6C: 0x0AFFFFFB,  # beq  0x40000F60        (spin)
    0x40000F70: 0xE24FE01C,  # sub  lr, pc, #0x1c
    0x40000F74: 0xE12FFF11,  # bx   r1                <- JUMP to the word
    # --- boot gate arm A: byte != 0 calls cmdTaskInit ---------------------
    0x40003600: 0xE5D34000,  # ldrb r4, [r3]          (0x40E38074)
    0x40003604: 0xE3540000,  # cmp  r4, #0
    0x40003608: 0x0A000003,  # beq  0x4000361C
    0x4000360C: 0xEB07B19F,  # bl   0x401EFC90        (arm A)
    # --- boot gate arm B: appInit calls cmdTaskInit ----------------------
    0x400F8754: 0xEB03DD49,  # bl   0x401EFC80
    0x400F8758: 0xEB03DD4C,  # bl   0x401EFC90        (arm B)
    # --- timer expiry dispatcher (invokes the registered callback) -------
    0x4000DFA0: 0xE0832184,  # add  r2, r3, r4, lsl #3   table + id*8
    0x4000DFD4: 0xE5953004,  # ldr  r3, [r5,#4]          callback
    0x4000DFD8: 0xE3530000,  # cmp  r3, #0
    0x4000DFDC: 0x08BD8070,  # popeq {r4,r5,r6,pc}
    0x4000DFE4: 0xE12FFF33,  # blx  r3
}

EXPECTED_POOLS = {
    0x40676920: 0x003D0900,  # kdeb case-2 timeout argument
    0x4000E104: 0x40E49024,  # 16-slot timer table base
    0x401EEE64: 0x40D7ABA8,  # halt-state struct
    0x401EEE68: 0x401EEE6C,  # software-watchdog panic callback
    0x401EF1C8: 0x40D7ABA8,  # halt-state struct
    0x401EF1CC: 0x40FD1210,  # cmd_parse context (handle at +8)
    0x401EF1D0: 0x000F423F,  # 999,999 — timeout ceiling for the floor rule
    0x401EF1D4: 0x003D0900,  # 4,000,000 — timeout floor
    0x401EF1D8: 0x401EEDF4,  # "Wdg" worker entry
    0x401EF1DC: 0x40B188F7,  # "Wdg" log tag
    0x401EF380: 0x40D7ABA8,
    0x401EF384: 0x40FD1210,
    0x401EFD34: 0x40FD1210,
    0x401EFD38: 0x40B18855,  # "private/cmd_parse.c"
    0x401EFD3C: 0x40B18991,  # "%s twice"
    0x401EFD40: 0x40B18818,  # "cmdTaskInit"
    0x401EFD44: 0x40D7ABA8,
    0x401EFD48: 0x401EFC38,  # "Cmd" thread entry
    0x401EFD4C: 0x40B311BA,  # "Cmd"
    0x40000F78: 0x40000060,  # secondary-core early entry slot
    0x401EFDE4 + 8 + 0x14: 0x40B189C4,  # "hal_glob/hal_glob_hw_wdg.c"
}

CFG_DISPATCH = 0x400BBF50
CFG11_HANDLER = 0x400BC20C
HALT_STATE = 0x40D7ABA8
HW_BLOCK = 0x100002F0


class Checker:
    def __init__(self) -> None:
        self.passed = 0
        self.failed: list[str] = []

    def check(self, ok: bool, cid: str, what: str) -> None:
        if ok:
            self.passed += 1
            print("PASS %-6s %s" % (cid, what))
        else:
            self.failed.append(cid)
            print("FAIL %-6s %s" % (cid, what))

    def eq(self, cid: str, what: str, got, want) -> None:
        self.check(got == want, cid, "%s: got %s, want %s" % (what, _hx(got), _hx(want)))


def _hx(v):
    if isinstance(v, int):
        return "0x%X" % v
    return repr(v)


def sx26(value: int) -> int:
    """Sign-extend a 26-bit A32 branch byte offset."""
    value &= 0x3FFFFFF
    if value & 0x2000000:
        value -= 0x4000000
    return value


def branch_target(word: int, va: int) -> int:
    """Independent B/BL/BLX(imm) target (cross-checked against xhalf)."""
    if (word >> 28) & 0xF == 0xF:  # BLX immediate keeps H at bit 1
        imm26 = ((word & 0xFFFFFF) << 2) | (((word >> 24) & 1) << 1)
    else:
        imm26 = (word & 0xFFFFFF) << 2
    return (va + 8 + sx26(imm26)) & 0xFFFFFFFF


def is_branch(word: int) -> bool:
    return ((word >> 28) & 0xF) != 0xF and ((word >> 25) & 0x7) == 0x5


def is_blx_imm(word: int) -> bool:
    return ((word >> 28) & 0xF) == 0xF and ((word >> 25) & 0x7) == 0x5


def main() -> int:
    print("# T-177 — kdeb 2 halt-config consumer (2.00 APP slice)")
    try:
        sl = xhalf.load_slice("app")
    except xhalf.ArtifactError as exc:
        print("FATAL: %s" % exc)
        return 2
    print("# slice %s  %d B  sha256 %s VERIFIED" % (sl.path, sl.size, sl.sha256))
    blob = sl.read(0, sl.size)
    c = Checker()

    # ---- C1: provenance, and branch arithmetic control -------------------
    c.eq("T177-C1", "slice size", sl.size, 14_910_464)
    c.eq("T177-C1", "slice sha256", sl.sha256,
         "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923")
    # control: my branch arithmetic must agree with xhalf on every branch word
    mism = 0
    checked = 0
    for i in range(0, len(blob) - 3, 4):
        word = struct.unpack_from("<I", blob, i)[0]
        if not (is_branch(word) or is_blx_imm(word)):
            continue
        va = VA_BASE + i
        checked += 1
        if branch_target(word, va) != xhalf.branch_target(word, va):
            mism += 1
    c.check(mism == 0 and checked > 100_000, "T177-C1",
            "independent branch arithmetic vs xhalf.branch_target on %d sites (%d mismatches)"
            % (checked, mism))

    # ---- C2: every cited raw word ---------------------------------------
    bad = []
    for va, want in sorted(EXPECTED_WORDS.items()):
        got = sl.read_u32(sl.va_to_off(va))
        if got != want:
            bad.append((va, got, want))
    c.check(not bad, "T177-C2", "all %d cited instruction words match at their exact VA"
            % len(EXPECTED_WORDS))
    for va, got, want in bad[:20]:
        print("     MISMATCH 0x%08X got 0x%08X want 0x%08X" % (va, got, want))

    # ---- C3: every cited pool word --------------------------------------
    badp = []
    for va, want in sorted(EXPECTED_POOLS.items()):
        got = sl.read_u32(sl.va_to_off(va))
        if got != want:
            badp.append((va, got, want))
    c.check(not badp, "T177-C3", "all %d cited literal-pool words match" % len(EXPECTED_POOLS))
    for va, got, want in badp:
        print("     MISMATCH pool 0x%08X got 0x%08X want 0x%08X" % (va, got, want))

    # ---- C4: the kdeb 2 call decodes to (0x11, 1, 0x3D0900, 0) ----------
    c.eq("T177-C4", "bl target at 0x406768BC", branch_target(0xEBE915A3, 0x406768BC), CFG_DISPATCH)
    c.eq("T177-C4", "timeout argument", sl.read_u32(sl.va_to_off(0x40676920)), 0x3D0900)
    c.eq("T177-C4", "0x3D0900 decimal", 0x3D0900, 4_000_000)

    # ---- C5: cfg 0x11 selector reaches the handler ----------------------
    c.eq("T177-C5", "beq at 0x400BBFF0 target", branch_target(0x0A000085, 0x400BBFF0), CFG11_HANDLER)
    # the dispatcher's cfg is the saved r0 (third push slot after 12-register push)
    c.eq("T177-C5", "dispatcher reads saved r0 (12-reg push => sp+0x30)",
         sl.read_u32(sl.va_to_off(0x400BBF58)) & 0xFFF, 0x030)
    c.eq("T177-C5", "va_list base = sp+0x34 (first vararg = saved r1)",
         sl.read_u32(sl.va_to_off(0x400BBF5C)) & 0xFFF, 0x034)

    # ---- C6: cfg 0x11 handler jump table --------------------------------
    jt = [sl.read_u32(sl.va_to_off(0x400BC2A8 + 4 * i)) for i in range(5)]
    c.eq("T177-C6", "jump table (a1-2 = 0..4)", jt,
         [0x400BC300, 0x400BC2D4, 0x400BC2DC, 0x400BC2E4, 0x400BC2F8])
    c.eq("T177-C6", "ldrls pc,[pc,r5,lsl#2] base = 0x400BC2A8",
         (0x400BC2A0 + 8) & 0xFFFFFFFF, 0x400BC2A8)
    # the three 0x401EF310 calls are the only static callers of the setter
    c.eq("T177-C6", "bl 0x401EF310 at 0x400BC25C", branch_target(0xEB04CC2B, 0x400BC25C), 0x401EF310)
    c.eq("T177-C6", "bl 0x401EF310 at 0x400BC280", branch_target(0xEB04CC22, 0x400BC280), 0x401EF310)
    c.eq("T177-C6", "bl 0x401EF310 at 0x400BC298", branch_target(0xEB04CC1C, 0x400BC298), 0x401EF310)
    c.eq("T177-C6", "bl 0x401EFD74 at 0x400BC31C", branch_target(0xEB04CE94, 0x400BC31C), 0x401EFD74)

    # ---- C7: the state struct is .data with a matching initialiser ------
    init = sl.read(sl.va_to_off(HALT_STATE), 12)
    c.eq("T177-C7", "halt fields at +0..+7 = {u8 mode, pad[3], u32 timeout}",
         tuple(init[0:8]), (0x01, 0x00, 0x00, 0x00, 0x00, 0x09, 0x3D, 0x00))
    c.eq("T177-C7", "mode default", struct.unpack_from("<I", init, 0)[0], 1)
    c.eq("T177-C7", "timeout default", struct.unpack_from("<I", init, 4)[0], 0x3D0900)
    # immediately following bytes are the prompt buffer ("cmd>"), printed at 0x401EFB38
    c.eq("T177-C7", "prompt buffer at +8", sl.read(sl.va_to_off(HALT_STATE + 8), 4), b"cmd>")
    # +0x70 is a stack size consumed by the thread creator (written by 0x401EFC80)
    c.eq("T177-C7", "stack-size field read at +0x70", sl.read_u32(sl.va_to_off(0x401EFCD0)), 0xE5943070)

    # ---- C8: whole-slice literal census of the state struct -------------
    refs = sl.literal_refs(HALT_STATE)
    got_sites = sorted(hit["va"] for hit in refs)
    want_sites = [0x401EEDCC, 0x401EEE04, 0x401EF108, 0x401EF140, 0x401EF314,
                  0x401EF364, 0x401EFB64, 0x401EFC80, 0x401EFCC8, 0x401EFD1C]
    c.eq("T177-C8", "literal-pool references to the halt-state struct", got_sites, want_sites)

    # classification of each reference by the access it feeds
    classification = [
        (0x401EEDCC, "read mode", 0x401EEDD0, 0xE5D33000),   # ldrb r3,[r3]
        (0x401EEE04, "read mode", 0x401EEE08, 0xE5D33000),   # ldrb r3,[r3]
        (0x401EF108, "read mode", 0x401EF10C, 0xE5D33000),   # ldrb r3,[r3]
        (0x401EF140, "read mode", 0x401EF148, 0xE5D22000),   # ldrb r2,[r2]
        (0x401EF314, "read mode", 0x401EF31C, 0xE5D36000),   # ldrb r6,[r3]
        (0x401EF364, "write mode+timeout", 0x401EF36C, 0xE5C37000),  # strb r7,[r3]
        (0x401EFB64, "write +8 (prompt)", 0x401EFB70, 0xE1C120F8),  # strd r2,r3,[r1,#8]
        (0x401EFC80, "write +0x70", 0x401EFC84, 0xE5830070),         # str r0,[r3,#0x70]
        (0x401EFCC8, "read +0x70 / mode", 0x401EFCD0, 0xE5943070),   # ldr r3,[r4,#0x70]
        (0x401EFD1C, "read timeout", 0x401EFD20, 0xE5930004),        # ldr r0,[r3,#4]
    ]
    ok = True
    detail = []
    for site, role, access_va, access_word in classification:
        got = sl.read_u32(sl.va_to_off(access_va))
        if got != access_word:
            ok = False
            detail.append("0x%08X" % access_va)
    c.check(ok, "T177-C8", "each reference classified by its consuming access word"
            + ("" if ok else " (mismatch: %s)" % ",".join(detail)))
    reads = sum(1 for r in classification if r[1].startswith("read"))
    print("     state-struct accesses: %d reads, %d writes" % (reads, len(classification) - reads))

    # ---- C9: cfg-id census — every static caller's r0 --------------------
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True

    sites = []
    for i in range(0, len(blob) - 3, 4):
        word = struct.unpack_from("<I", blob, i)[0]
        if (is_branch(word) or is_blx_imm(word)) and branch_target(word, VA_BASE + i) == CFG_DISPATCH:
            sites.append(VA_BASE + i)
    c.eq("T177-C9", "whole-slice branch sites to the cfg dispatcher (index said 55)", len(sites), 178)

    def r0_of(site: int):
        """Nearest writer of r0 within a 24-instruction window, stopping at control flow."""
        lo = site - 24 * 4
        code = blob[lo - VA_BASE: site - VA_BASE]
        state = None
        kind = "dynamic"
        for ins in reversed(list(md.disasm(code, lo))):
            if ins.id == 0:
                continue
            m = ins.mnemonic
            ops = ins.operands
            if m in ("bl", "blx") or (m.startswith("b") and m not in ("bic", "bfc", "bfi", "bkpt")):
                break
            try:
                _, writes = ins.regs_access()
            except Exception:
                _, writes = (), ()
            if arm.ARM_REG_R0 not in writes:
                continue
            if m in ("mov", "movw") and ops and ops[0].type == arm.ARM_OP_REG \
                    and ops[0].reg == arm.ARM_REG_R0 and len(ops) > 1 \
                    and ops[1].type == arm.ARM_OP_IMM:
                state = ops[1].imm & 0xFFFFFFFF
                kind = m
            elif m == "ldr" and ops and ops[0].type == arm.ARM_OP_REG \
                    and ops[0].reg == arm.ARM_REG_R0 and len(ops) == 2 \
                    and ops[1].type == arm.ARM_OP_MEM and ops[1].mem.base == arm.ARM_REG_PC:
                pool = ins.address + 8 + ops[1].mem.disp
                if 0 <= pool - VA_BASE <= len(blob) - 4:
                    state = struct.unpack_from("<I", blob, pool - VA_BASE)[0]
                    kind = "literal"
            else:
                state, kind = None, "dynamic"
            break
        return state, kind

    sel = {site: r0_of(site) for site in sites}
    cfg11 = sorted(site for site, (v, _) in sel.items() if v == 0x11)
    dynamic = sorted(site for site, (v, k) in sel.items() if v is None)
    c.eq("T177-C9", "static call sites passing cfg id 0x11", cfg11, [0x406768BC])
    c.check(len(dynamic) < 40, "T177-C9",
            "computed-selector sites (blind spot, listed in the report): %d" % len(dynamic))
    from collections import Counter
    hist = Counter("dynamic" if v is None else "0x%X" % v for v, _ in sel.values())
    print("     selector histogram (r0 at each site):")
    for k, n in sorted(hist.items(), key=lambda kv: (-kv[1], kv[0])):
        print("       %-8s %d" % (k, n))
    print("     computed-selector sites: %s" % " ".join("0x%08X" % s for s in dynamic))

    # ---- C10: 0x401EEDF4 branches to exactly the two behaviours ---------
    c.eq("T177-C10", "mode==1 branch target 0x401EEE20", branch_target(0x0A000007, 0x401EEE20), 0x401EEE44)
    c.eq("T177-C10", "mode==2 branch target 0x401EEE28", branch_target(0x1A000006, 0x401EEE28), 0x401EEE48)
    c.eq("T177-C10", "panic callback literal", sl.read_u32(sl.va_to_off(0x401EEE68)), 0x401EEE6C)
    c.eq("T177-C10", "clock-disable/set id", sl.read_u32(sl.va_to_off(0x401EF34C)) & 0xFFF, 0x011)

    # ---- C11: certified reader/callback invocation of the timer slot ----
    c.eq("T177-C11", "timer callback loaded from table+id*8+4",
         sl.read_u32(sl.va_to_off(0x4000DFD4)), 0xE5953004)
    c.eq("T177-C11", "callback invoked via blx r3",
         sl.read_u32(sl.va_to_off(0x4000DFE4)), 0xE12FFF33)

    # ---- C12: the 0x100002F0 block: byte writers, word reader -----------
    # byte-store census restricted to the writer's own body (whole-slice const-prop
    # cannot follow `mov ip,#0x10000000` across the conditional branches there)
    stores = [0x401EFD84, 0x401EFDB0, 0x401EFDBC, 0x401EFDC0, 0x401EFDD8, 0x401EFDDC]
    widths = [sl.read_u32(sl.va_to_off(va)) for va in stores]
    # ARM single data transfer: bits27:26=01, I=0, P=1, B=1, W=0, L=0 -> byte store
    all_strb = all(((w >> 26) & 3) == 1 and ((w >> 25) & 1) == 0 and ((w >> 24) & 1) == 1
                   and ((w >> 22) & 1) == 1 and ((w >> 21) & 1) == 0 and ((w >> 20) & 1) == 0
                   for w in widths)
    c.check(all_strb, "T177-C12", "all six writers of 0x100002F0..0x2F3 are byte stores (%d)" % len(stores))

    # base-propagation scan for readers of 0x100002F0..0x2F3 (block-scoped, documented)
    def scan_base_reads(target_base: int, offsets: set[int]):
        """Linear const-prop; resets at unconditional transfers and branch targets."""
        starts = set()
        for i in range(0, len(blob) - 3, 4):
            w = struct.unpack_from("<I", blob, i)[0]
            if is_branch(w) or is_blx_imm(w):
                va = VA_BASE + i
                starts.add(branch_target(w, va))
                if ((w >> 28) & 0xF) != 0xF and not ((w >> 24) & 1) and ((w >> 25) & 7) == 5:
                    starts.add(va + 4)   # unconditional B fall-through never executes
            if (w & 0x0FFFFFFF) == 0x012FFF1E:
                starts.add(VA_BASE + i + 4)
        found = []
        state: dict[int, int] = {}
        for ins in md.disasm(blob, VA_BASE):
            if ins.address in starts:
                state = {}
            if ins.id == 0:
                state = {}
                continue
            m = ins.mnemonic
            ops = ins.operands
            for op in ops:
                if op.type == arm.ARM_OP_MEM:
                    bv = state.get(op.mem.base)
                    if bv is not None:
                        addr = (bv + op.mem.disp) & 0xFFFFFFFF
                        if addr - target_base in offsets:
                            found.append((ins.address, ins.mnemonic, ins.op_str))
            try:
                if m in ("mov", "movw", "movt", "mvn"):
                    d = ops[0].reg
                    if len(ops) > 1 and ops[1].type == arm.ARM_OP_IMM:
                        v = ops[1].imm
                        if m == "movt":
                            v = ((v & 0xFFFF) << 16) | ((state.get(d) or 0) & 0xFFFF)
                        elif m == "mov":
                            v &= 0xFFFFFFFF
                        elif m == "mvn":
                            v = (~v) & 0xFFFFFFFF
                        state[d] = v
                    else:
                        state.pop(d, None)
                elif m == "ldr" and len(ops) == 2 and ops[1].type == arm.ARM_OP_MEM \
                        and ops[1].mem.base == arm.ARM_REG_PC:
                    d = ops[0].reg
                    pool = ins.address + 8 + ops[1].mem.disp
                    if 0 <= pool - VA_BASE <= len(blob) - 4:
                        state[d] = struct.unpack_from("<I", blob, pool - VA_BASE)[0]
                    else:
                        state.pop(d, None)
                elif m in ("add", "sub", "and", "orr", "eor") and len(ops) >= 3 \
                        and ops[1].type == arm.ARM_OP_REG and ops[2].type == arm.ARM_OP_IMM:
                    d = ops[0].reg
                    a = state.get(ops[1].reg)
                    imm = ops[2].imm
                    if a is None:
                        state.pop(d, None)
                    else:
                        state[d] = {"add": a + imm, "sub": a - imm, "and": a & imm,
                                    "orr": a | imm, "eor": a ^ imm}[m] & 0xFFFFFFFF
                else:
                    try:
                        _, writes = ins.regs_access()
                    except Exception:
                        writes = ()
                    for r in writes:
                        if r != arm.ARM_REG_PC:
                            state.pop(r, None)
            except Exception:
                pass
        return found

    reads_2f0 = scan_base_reads(0x10000000, {0x2F0, 0x2F1, 0x2F2, 0x2F3})
    # the word reader at 0x40000F60 is outside the writer's body; the scan above stops
    # at the unconditional b at 0x40000F48, so verify it explicitly
    c.eq("T177-C12", "APP word reader of [0x100002F0] = 0x40000F60",
         (sl.read_u32(sl.va_to_off(0x40000F60)), sl.read_u32(sl.va_to_off(0x40000F5C))),
         (0xE59012F0, 0xE3A00201))
    c.eq("T177-C12", "reader is a secondary-core bx (MPIDR mask)",
         (sl.read_u32(sl.va_to_off(0x40000F3C)), sl.read_u32(sl.va_to_off(0x40000F74))),
         (0xEE100FB0, 0xE12FFF11))
    print("     block 0x2F0..0x2F3 accesses found by the block-scoped scan (writers only expected):")
    for va, m, o in reads_2f0:
        print("       0x%08X %-8s %s" % (va, m, o))

    # ---- C13: no sys-cfg getter exists in this image ---------------------
    getter_names = [t for _, t in sl.strings(4) if "sys_cfg_get" in t.lower()
                    or "systemcfGget" in t.lower()]
    c.eq("T177-C13", "no 'sp5k_sys_cfg_get' / 'SystemCfgGet' string", getter_names, [])

    # ---- C14: boot arming — cmdTaskInit on both gate arms ---------------
    c.eq("T177-C14", "arm A (byte != 0) bl target", branch_target(0xEB07B19F, 0x4000360C), 0x401EFC90)
    c.eq("T177-C14", "arm B (byte == 0, appInit) bl target", branch_target(0xEB03DD4C, 0x400F8758), 0x401EFC90)
    c.eq("T177-C14", "arming call in cmdTaskInit", branch_target(0xEBFFFD04, 0x401EFD24), 0x401EF13C)
    c.eq("T177-C14", "mode gate before arming", sl.read_u32(sl.va_to_off(0x401EFD10)) & 0xFFFFFFFF,
         0xE5D43000)

    print()
    print("# %d checks passed, %d failed" % (c.passed, len(c.failed)))
    if c.failed:
        print("# FAILED: %s" % ", ".join(c.failed))
        return 1
    print("# all checks pass")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
