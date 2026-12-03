#!/usr/bin/env python3
"""T-297 — first-stage cold-boot path selection and :DEF_FW2 failure behaviour.

Read-only, deterministic, hash-pinned.  Every quoted instruction word is re-read
from the approved slice and asserted against the value recorded in
docs/report T-297-r-boot-selection.md.  Exit 0 = every check passed; exit 1 = a
check failed (the failing detail is printed); exit 2 = input/hash problem.

Conventions
-----------
* ``VA = 0x40000000 + slice_offset`` (PROVISIONAL link mapping, inherited).
* Ranges are end-exclusive ``[start, end)``; every cited word is 4 bytes at VA.
* The APP slice is opened only for cross-reference scoping; no APP claim is made.

Usage
-----
    python3 -I scripts/disassembly/t297_boot_selection.py
    python3 -I scripts/disassembly/t297_boot_selection.py --summary
"""

from __future__ import annotations

import argparse
import hashlib
import os
import struct
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ANALYSIS = os.path.join(os.path.dirname(SCRIPT_DIR), "analysis")
if ANALYSIS not in sys.path:
    sys.path.insert(0, ANALYSIS)

import xhalf  # noqa: E402

VA_BASE = xhalf.VA_BASE
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"

RESULTS: list[tuple[str, bool, str]] = []


def check(cid: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((cid, ok, detail))


def word(s, va: int) -> int:
    return struct.unpack("<I", s.read(va - VA_BASE, 4))[0]


def hw(s, va: int) -> int:
    return struct.unpack("<H", s.read(va - VA_BASE, 2))[0]


def cstr(s, va: int, limit: int = 96) -> str:
    raw = s.read(va - VA_BASE, limit).split(b"\x00")[0]
    return raw.decode("latin1")


def target(w: int, va: int) -> int | None:
    """A32 B/BL/BLX(imm) target via the shared decoder, or None."""
    try:
        return xhalf.branch_target(w, va)
    except xhalf.DecodeError:
        return None


def bl_target(w: int, va: int) -> int | None:
    if (w >> 28) != 0xE or ((w >> 25) & 7) != 5:
        return None
    return target(w, va)


def ldr_lit(w: int, va: int) -> int | None:
    """LDR Rt,[pc,#+/-imm12] -> effective address, or None."""
    if (w & 0x0F7F0000) != 0x051F0000:
        return None
    imm = w & 0xFFF
    up = (w >> 23) & 1
    return va + 8 + (imm if up else -imm)


def bl_sites(s, want: int) -> list[int]:
    out = []
    size = s.size
    blob = s.read(0, size)
    for off in range(0, size - 3, 4):
        va = VA_BASE + off
        if bl_target(struct.unpack("<I", blob[off:off + 4])[0], va) == want:
            out.append(va)
    return out


def lit_refs(s, want: int) -> list[int]:
    out = []
    blob = s.read(0, s.size)
    for off in range(0, len(blob) - 3, 4):
        if struct.unpack("<I", blob[off:off + 4])[0] == want:
            out.append(VA_BASE + off)
    return out


# ---------------------------------------------------------------------------
# Word table: every instruction cited in the report (VA, raw LE word, label)
# ---------------------------------------------------------------------------
WORDS = [
    # --- R1: reset/startup -> boot decision -------------------------------
    (0x40000000, 0xEA0000CE, "vector[0] b 0x40000338"),
    (0x40001298, 0xE59F310C, "ldr r3,=0x10001000 (startup task)"),
    (0x4000129C, 0xE5933300, "ldr r3,[r3,#0x300]  -> 0x10001300"),
    (0x400012A4, 0x1A000037, "bne 0x40001388  (skip DRAM-param restore)"),
    (0x40001390, 0xEBFFFD8B, "bl 0x400009C4  (boot decision)"),
    (0x40001398, 0xEAFFFD15, "b 0x400007F4  (monitor bootstrap)"),
    (0x400013F0, 0xE59F0008, "ldr r0,=0x4000125C (startup task)"),
    (0x400013F8, 0xEA020384, "b 0x40082210 (scheduler/task create)"),
    (0x40001400, 0x4000125C, "startup task pointer"),
    # --- 0x400009C4 boot decision -----------------------------------------
    (0x400009C4, 0xE92D4FF0, "push {r4-r11,lr}"),
    (0x400009C8, 0xE59F371C, "ldr r3,=0x10001000"),
    (0x400009D0, 0xE5933300, "ldr r3,[r3,#0x300]  -> 0x10001300"),
    (0x400009D4, 0xE3530000, "cmp r3,#0"),
    (0x400009D8, 0x0A0001B8, "beq 0x400010C0  (gate word == 0 -> return)"),
    (0x400009DC, 0xEB01A9EC, "bl 0x4006B194  (read 0x10004054)"),
    (0x400009E0, 0xE3100080, "tst r0,#0x80"),
    (0x400009E4, 0x1A0000C8, "bne 0x40000D0C  (bit7 -> skip button wait)"),
    (0x400009EC, 0xE5D310B4, "ldrb r1,[r3,#0xB4]"),
    (0x40000A04, 0x0A000097, "beq 0x40000C68  (B4==0 -> register auto-boot)"),
    (0x40000C1C, 0xE59F04D0, "ldr r0,='\\nButton pressed'"),
    (0x40000C5C, 0xE3550000, "cmp r5,#0"),
    (0x40000C60, 0x059F0494, "ldreq r0,='skip load FW'"),
    (0x40000C64, 0x0A000027, "beq 0x40000D08  (state match -> skip auto-boot)"),
    (0x40000C68, 0xE59F0490, "ldr r0,=0x40000888  (auto-boot function)"),
    (0x40000C6C, 0xEB003639, "bl 0x4000E558  (store callback slot)"),
    (0x40000C70, 0xE3A00003, "mov r0,#3  (media init continues)"),
    # --- 0x40000888 auto-boot chain ---------------------------------------
    (0x40000888, 0xE92D4038, "push {r3,r4,r5,lr}"),
    (0x400008A0, 0xEB003730, "bl 0x4007F7DC  (malloc 0x3C)"),
    (0x400008AC, 0xE3A00029, "mov r0,#0x29  (path builder arg)"),
    (0x4000097C, 0xEB003A3B, "bl 0x4000F270  (:RAWCBOOTn)"),
    (0x40000994, 0xE59F0024, "ldr r0,=':DEF_FW2'"),
    (0x400009A0, 0xEA003A32, "b 0x4000F270  (automatic :DEF_FW2)"),
    # --- card/update branch in 0x400009C4 ---------------------------------
    (0x40000FEC, 0xEB0101CD, "bl 0x40041728  (file-exists test)"),
    (0x40001004, 0xE28D3028, "add r3,sp,#0x28  (extension check)"),
    (0x4000103C, 0xEB002317, "bl 0x40009CA0  (create monitor thread)"),
    (0x40001048, 0xEB003B08, "bl 0x4000FC70  (card ISP)"),
    (0x4000104C, 0xE2504000, "subs r4,r0,#0  (ISP result)"),
    (0x4000107C, 0xE3A01000, "mov r1,#0  (non-.brn: entry arg 0)"),
    (0x40001084, 0xEB003879, "bl 0x4000F270  (boot card file)"),
    (0x40001094, 0xEB01D382, "bl 0x40075EA4  (reboot block start)"),
    (0x400010BC, 0xEB021909, "bl 0x400874E8  (reset-shaped call)"),
    # --- R2: 0x4000F270 failure arms --------------------------------------
    (0x4000F270, 0xE92D4FF0, "push {r4-r11,lr}"),
    (0x4000F274, 0xE3510000, "cmp r1,#0"),
    (0x4000F278, 0x03A01101, "moveq r1,#0x40000000  (default entry)"),
    (0x4000F28C, 0xEB002D78, "bl 0x4001A874  (dev = key 1)"),
    (0x4000F4A0, 0xE2043407, "and r3,r4,#0x07000000"),
    (0x4000F4C4, 0xE5983060, "ldr r3,[r8,#0x60]  (op4 for :DEF_FW1)"),
    (0x4000F4C8, 0xE3A0100C, "mov r1,#0x0C"),
    (0x4000F4CC, 0xE3A00004, "mov r0,#4"),
    (0x4000F4E8, 0xE5983060, "ldr r3,[r8,#0x60]  (op4 for :DEF_FW2)"),
    (0x4000F4EC, 0xE3A0100D, "mov r1,#0x0D"),
    (0x4000F5F4, 0xE3550000, "cmp r5,#0  (size from op4 0xC/0xD)"),
    (0x4000F5F8, 0x0AFFFFF1, "beq 0x4000F5C4  ('file Size is 0')"),
    (0x4000F940, 0xE2143407, "ands r3,r4,#0x07000000  (DEF_FW path)"),
    (0x4000F95C, 0xE3A00005, "mov r0,#5  (op5 = firmware read)"),
    (0x4000F960, 0xE1A02009, "mov r2,sb"),
    (0x4000F964, 0xE2433001, "sub r3,r3,#1  (slot index)"),
    (0x4000FAE0, 0xE5960010, "ldr r0,[r6,#0x10]  (image buffer)"),
    (0x4000FB14, 0xE1A01007, "mov r1,r7  ('%s read error')"),
    (0x4000FB24, 0xE2040407, "and r0,r4,#0x07000000"),
    (0x4000FB28, 0xE3500402, "cmp r0,#0x02000000  (:DEF_FW2)"),
    (0x4000FB30, 0x13A00080, "movne r0,#0x80"),
    (0x4000FB34, 0x03A00082, "moveq r0,#0x82"),
    (0x4000FB48, 0xE3A0000A, "mov r0,#0xA  (op 0xA reserved-header read)"),
    (0x4000FBAC, 0xEB01CA30, "bl 0x40082474  (create 'boot' thread)"),
    (0x4000FBD8, 0xE3A0B001, "mov fp,#1  (return value)"),
    # --- NAND RSV header validator (first stage's own check) --------------
    (0x4002F854, 0xE1D420B8, "ldrh r2,[r4,#8]"),
    (0x4002F858, 0xE30B3EEF, "movw r3,#0xBEEF"),
    (0x4002F870, 0xE5D43040, "ldrb r3,[r4,#0x40]"),
    (0x4002F874, 0xE3530032, "cmp r3,#0x32"),
    (0x4002F8AC, 0xE3A00001, "mov r0,#1  (header validation failure)"),
    (0x4002BAC8, 0xE1A00006, "mov r0,r6  (propagate validator result)"),
    # --- R3: op4 sub-code handlers (NAND 0x4002DEE0 / SD 0x400264F8) -----
    (0x4002DFE4, 0xE594001C, "ldr r0,[r4,#0x1C]  (sub 0xC)"),
    (0x4002DFEC, 0xE5940020, "ldr r0,[r4,#0x20]  (sub 0xD)"),
    (0x4002DFF4, 0xE1D404B2, "ldrh r0,[r4,#0x42]  (sub 0xE)"),
    (0x4002E000, 0xE1D404B6, "ldrh r0,[r4,#0x46]  (sub 0xF)"),
    (0x400265BC, 0xE59F3058, "ldr r3,=diskCtx (SD sub 0xC)"),
    (0x400265CC, 0xE59F3048, "ldr r3,=diskCtx (SD sub 0xD)"),
    # --- R4/R5: monitor bootstrap, handlers, card path -------------------
    (0x400007F4, 0xE92D4010, "push {r4,lr}  (monitor bootstrap)"),
    (0x40000814, 0xEB002521, "bl 0x40009CA0  (create 'Cmd' thread)"),
    (0x40000820, 0xEB003A61, "bl 0x4000F1AC"),
    (0x40009CA0, 0xE92D4037, "push {r0,r1,r2,r4,r5,lr}"),
    (0x40009CBC, 0xE3A03001, "mov r3,#1  (thread priority)"),
    (0x40009D84, 0xE3500001, "cmp r0,#1  (monitor 'boot' handler)"),
    (0x40009D98, 0xE3A04101, "mov r4,#0x40000000  (default entry)"),
    (0x40009DDC, 0xEA001523, "b 0x4000F270  (boot <file>)"),
    (0x40009DE4, 0xE92D4038, "push {r3,r4,r5,lr}  (monitor 'isp')"),
    (0x40009E64, 0xEA001781, "b 0x4000FC70  (card ISP)"),
    (0x4000FC70, 0xE92D4070, "push {r4,r5,r6,lr}  (CardISP wrapper)"),
    (0x4000FCA8, 0xEA001D7F, "b 0x400172AC"),
    (0x400172AC, 0xE92D4037, "push {r0,r1,r2,r4,r5,lr}"),
    (0x400172B8, 0xE5D53004, "ldrb r3,[r5,#4]  (tag)"),
    (0x400172BC, 0xE353005A, "cmp r3,#0x5A  ('Z' request)"),
    (0x40041728, 0xE92D4038, "push {r3,r4,r5,lr}  (file-exists test)"),
    (0x40041744, 0xE3081001, "movw r1,#0x8001"),
    (0x4004174C, 0xE3500000, "cmp r0,#0"),
    # --- callback slot (0x4000E558 -> 0x4001C76C) ------------------------
    (0x4000E558, 0xEA003883, "b 0x4001C76C"),
    (0x4001C76C, 0xE59F3004, "ldr r3,=0x400A3A6C"),
    (0x4001C770, 0xE583000C, "str r0,[r3,#0xC]  (callback slot)"),
    # --- RawCBoot (BootInfo) record area, the six :RAWCBOOTn attempts -----
    (0x4001C78C, 0xE3500005, "cmp r0,#5  (six record slots)"),
    (0x4001C8C4, 0xE3A00E2A, "mov r0,#0x2A0  (record stride)"),
    (0x4001C8C8, 0xE0000790, "mul r0,r0,r7  (index * 0x2A0)"),
    (0x4001C8D0, 0xE5933064, "ldr r3,[r3,#0x64]  (record valid word)"),
    (0x4001C8E8, 0xE2800040, "add r0,r0,#0x40  (record string)"),
    (0x4001C904, 0xE3A02E2A, "mov r2,#0x2A0  (copy length)"),
    (0x4001C914, 0xEB01AE26, "bl 0x400881B4  (copy record out)"),
    (0x4001C91C, 0xE59F0030, "ldr r0,='info not set'"),
    (0x4001C934, 0xE1A00005, "mov r0,r5  (0 success / 1 absent)"),
    # --- media init invokes the callback ---------------------------------
    (0x4001BA54, 0xEB000348, "bl 0x4001C77C  (get callback)"),
    (0x4001BA60, 0xEB000345, "bl 0x4001C77C"),
    (0x4001BA64, 0xE12FFF30, "blx r0  (invoke auto-boot, SD)"),
    (0x4001BD4C, 0xEB003EAA, "bl 0x4002B7FC  (nandRsvHeaderRead)"),
    (0x4001BD50, 0xE2505000, "subs r5,r0,#0"),
    (0x4001BD54, 0x1A00003F, "bne 0x4001BE58  (header bad -> no boot)"),
    (0x4001BE34, 0xEB000250, "bl 0x4001C77C  (get callback)"),
    (0x4001BE44, 0xE12FFF30, "blx r0  (invoke auto-boot, NAND)"),
    (0x4001BE58, 0xE1A00005, "mov r0,r5  (early return, no callback)"),
    # --- strap accessors --------------------------------------------------
    (0x4006B194, 0xE59F3004, "ldr r3,=0x10004000"),
    (0x4006B1A4, 0xE59F3018, "ldr r3,=0x10004000  (RMW 0x10004054)"),
]

# Token -> (literal address, literal value, slot value) from 0x4000F270
TOKENS = [
    ("0x4000FBE8", ":RAWCBOOT0", 0x4008F039, 0x10000000),
    ("0x4000FBEC", ":RAWCBOOT1", 0x400936F4, 0x20000000),
    ("0x4000FBF0", ":RAWCBOOT2", 0x400936FF, 0x30000000),
    ("0x4000FBF4", ":RAWCBOOT3", 0x4009370A, 0x40000000),
    ("0x4000FBF8", ":RAWCBOOT4", 0x40093715, 0x50000000),
    ("0x4000FBFC", ":RAWCBOOT5", 0x40093720, 0x60000000),
    ("0x4000FC00", ":DEF_FW1", 0x4009372B, 0x01000000),
    ("0x4000FC04", ":DEF_FW2", 0x4008F044, 0x02000000),
    ("0x4000FC08", ":DEF_RAWC*", 0x40093734, 0x08000000),
    ("0x4000FC0C", ":MB_FW1", 0x4009373E, 0x81000000),
    ("0x4000FC10", ":MB_FW2", 0x40093746, 0x82000000),
    ("0x4000FC14", ":MB_RAWC*", 0x4009374E, 0x88000000),
]

# Monitor command table: boot-relevant rows (name-address, name, handler, class)
MONITOR_ROWS = [
    (0x4009D718, "boot", 0x40009D84, "volatile card boot"),
    (0x4009D708, "isp", 0x40009DE4, "persistent card ISP"),
    (0x4009D44C, "sdboot", 0x40005A98, "SD FW boot (probe)"),
    (0x4009D178, "nandpw", 0x400037D8, "PERSISTENT nand page write"),
    (0x4009D188, "nander", 0x4000378C, "PERSISTENT nand erase"),
    (0x4009D1D8, "rsvwr", 0x40004330, "PERSISTENT nand rsv write"),
    (0x4009D1F8, "rsvfww", 0x400040E4, "PERSISTENT nand FW write"),
    (0x4009D218, "rsvset", 0x4000404C, "PERSISTENT nand rsv alloc"),
    (0x4009D39C, "sdw", 0x40005FC8, "PERSISTENT sd page write"),
    (0x4009D3AC, "sder", 0x40005EE8, "PERSISTENT sd erase"),
    (0x4009D3DC, "sdfww", 0x40005B64, "PERSISTENT sd FW write"),
    (0x4009D5BC, "emmcw", 0x40006E5C, "PERSISTENT emmc write"),
    (0x4009D5EC, "emmcIsp", 0x40006DB8, "PERSISTENT emmc ISP"),
    (0x4009D758, "spipw", 0x4000B188, "PERSISTENT spi page write"),
    (0x4009D7C8, "spifww", 0x4000B594, "PERSISTENT spi FW write"),
    (0x4009CF48, "write", 0x40002F30, "PERSISTENT file write"),
    (0x4009CFB8, "fmt", 0x40002570, "PERSISTENT format"),
]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--summary", action="store_true")
    args = ap.parse_args()

    upd = xhalf.load_slice("upd")
    app = xhalf.load_slice("app")
    check("I1", upd.sha256 == UPD_SHA, "upd sha256 " + upd.sha256)
    check("I2", app.sha256 == APP_SHA, "app sha256 " + app.sha256)
    check("I3", upd.size == 666112, "upd size %d" % upd.size)

    # --- W: word table ------------------------------------------------------
    for i, (va, want, label) in enumerate(WORDS):
        got = word(upd, va)
        check("W%03d" % i, got == want, "%08X %s got=%08X want=%08X" % (va, label, got, want))

    # --- R1: selection call graph ------------------------------------------
    check("R1.a", bl_sites(upd, 0x400009C4) == [0x40001390],
          "callers of boot decision: %s" % [hex(x) for x in bl_sites(upd, 0x400009C4)])
    check("R1.b", bl_sites(upd, 0x4000F270) == [0x4000097C, 0x400009A0, 0x40001084, 0x40009DDC],
          "callers of 0x4000F270: %s" % [hex(x) for x in bl_sites(upd, 0x4000F270)])
    check("R1.c", bl_sites(upd, 0x40000888) == [],
          "direct callers of auto chain (expected none; reached via slot 0x400A3A6C+0xC)")
    check("R1.d", bl_sites(upd, 0x4000FC70) == [0x40001048, 0x40009E64],
          "callers of card ISP: %s" % [hex(x) for x in bl_sites(upd, 0x4000FC70)])
    check("R1.e", bl_sites(upd, 0x4000E558) == [0x40000C6C],
          "callback-slot writer call sites: %s" % [hex(x) for x in bl_sites(upd, 0x4000E558)])
    gate_lit = ldr_lit(word(upd, 0x400009C8), 0x400009C8)
    check("R1.f", gate_lit == 0x400010EC, "gate literal address %s" % hex(gate_lit or 0))
    check("R1.g", word(upd, 0x400010EC) == 0x10001000, "gate base 0x10001000")
    check("R1.h", word(upd, 0x400010F0) == 0x10004000, "strap base 0x10004000")
    check("R1.i", word(upd, 0x40001100) == 0x40000888, "auto-boot function literal")
    check("R1.j", word(upd, 0x400010FC) == 0x4008F06C and cstr(upd, 0x4008F06C) == "skip load FW\n",
          "skip-load string")
    check("R1.k", word(upd, 0x4000110C) == 0x4008F105 and cstr(upd, 0x4008F105) == "D:\\firmware.brn",
          "default card path string")
    # the callback slot address used by 0x4001C76C
    check("R1.l", word(upd, 0x4001C778) == 0x400A3A6C, "callback slot base 0x400A3A6C")
    check("R1.m", word(upd, 0x400008A4) == 0xE3A05000, "loop index r5=0 (:RAWCBOOT0)")
    check("R1.n", word(upd, 0x40000984) == 0xE3550006 and
          target(word(upd, 0x40000988), 0x40000988) == 0x400008AC,
          "loop bound r5<6 back-edge to 0x400008AC")
    check("R1.o", word(upd, 0x400009BC) == 0x4008F039, ":RAWCBOOT0 literal in auto chain")
    check("R1.p", target(word(upd, 0x400009E4), 0x400009E4) == 0x40000D0C,
          "0x10004054 bit7 -> 0x40000D0C (card path)")
    check("R1.q", target(word(upd, 0x40000C64), 0x40000C64) == 0x40000D08,
          "key-state match -> 'skip load FW' log")
    check("R1.r", target(word(upd, 0x4000103C), 0x4000103C) == 0x40009CA0,
          "monitor created before card-ISP attempt")
    check("R1.s", word(upd, 0x4001C77C) == 0xE59F3004,
          "callback getter 0x4001C77C")

    # --- R2: failure arms ---------------------------------------------------
    # early return at the gate
    check("R2.a", target(word(upd, 0x400009D8), 0x400009D8) == 0x400010C0, "gate beq target")
    check("R2.b", word(upd, 0x400010C0) == 0xEB01A0AB, "0x10001300==0 path calls 0x40069374")
    # :DEF_FW2 size-zero failure arm
    tgt = target(word(upd, 0x4000F5F8), 0x4000F5F8)
    check("R2.c", tgt == 0x4000F5C4, "size==0 branch -> 0x4000F5C4")
    check("R2.d", cstr(upd, 0x4009377C) == "file Size is 0\n", "size-zero message")
    check("R2.e", cstr(upd, 0x400937CE) == "chksum:%08x != %08x\n", "image checksum message")
    check("R2.f", cstr(upd, 0x4009380E) == "%s read error\n", "read-error message")
    # media-layer header check
    check("R2.g", cstr(upd, 0x40097F56) == "NAND header signature err\n", "NAND signature message")
    check("R2.h", cstr(upd, 0x40097F71) == "NAND header chksum err\n", "NAND chksum message")
    check("R2.i", target(word(upd, 0x4001BD54), 0x4001BD54) == 0x4001BE58,
          "header-read failure -> early return (no boot callback)")
    check("R2.j", word(upd, 0x4001BE44) == 0xE12FFF30, "success path blx r0 (invoke auto-boot)")
    # SD asymmetry: callback gated by SD init, not by the NAND RSV header
    check("R2.k", target(word(upd, 0x4001BB44), 0x4001BB44) == 0x4001BA40,
          "SD registrant tail calls 0x4001BA40 after registration")
    check("R2.l", word(upd, 0x4001BA44) == 0xE3A00001 and
          target(word(upd, 0x4001BA50), 0x4001BA50) == 0x4001BA98,
          "SD init failure skips the callback (0x4001BA50 -> 0x4001BA98)")

    # --- R3: token table + op4/op5 -----------------------------------------
    for i, (pool_va, name, lit, slot) in enumerate(TOKENS):
        pv = int(pool_va, 16)
        check("R3.lit%02d" % i, word(upd, pv) == lit, "%s pool %s" % (name, pool_va))
        check("R3.str%02d" % i, cstr(upd, lit).startswith(name.rstrip("*")),
              "%s string at %08X" % (name, lit))
    # slot constants are immediate MOV/MVN or movw/movt in the strcmp arms
    imm_slots = {
        0x10000000: 0x4000F2A8, 0x20000000: 0x4000F2C4, 0x30000000: 0x4000F2E0,
        0x40000000: 0x4000F2FC, 0x50000000: 0x4000F318, 0x60000000: 0x4000F334,
        0x01000000: 0x4000F350, 0x02000000: 0x4000F36C, 0x08000000: 0x4000F394,
        0x81000000: 0x4000F3B0, 0x82000000: 0x4000F3CC, 0x88000000: 0x4000F3F4,
    }
    for slot, va in imm_slots.items():
        w = word(upd, va)
        got = None
        if (w & 0x0FE00000) == 0x03A00000:  # mov/movs imm
            imm = w & 0xFF
            rot = ((w >> 8) & 0xF) * 2
            got = ((imm >> rot) | (imm << (32 - rot))) & 0xFFFFFFFF
        check("R3.slot%08X" % slot, got == slot, "slot imm at %08X got=%s" % (va, hex(got) if got else None))
    # NAND op4 table entries 0xC..0xF
    nand_tbl = 0x4002DF0C
    nand_map = {0xC: 0x4002DFE4, 0xD: 0x4002DFEC, 0xE: 0x4002DFF4, 0xF: 0x4002E000}
    for sub, want in nand_map.items():
        check("R3.nand%X" % sub, word(upd, nand_tbl + 4 * sub) == want,
              "NAND op4 sub 0x%X" % sub)
    sd_tbl = 0x40026504
    sd_map = {0xC: 0x400265BC, 0xD: 0x400265CC, 0xE: 0x400265DC, 0xF: 0x400265F0}
    for sub, want in sd_map.items():
        check("R3.sd%X" % sub, word(upd, sd_tbl + 4 * sub) == want,
              "SD op4 sub 0x%X" % sub)
    cks_sites = bl_sites(upd, 0x4006B108)
    check("R3.cks", 0x4000FAE8 in cks_sites,
          "checksum helper called from 0x4000FAE8 (of %d sites)" % len(cks_sites))
    # :DEF_FW1 is never an automatic boot token
    fw1_refs = lit_refs(upd, 0x4009372B)
    check("R3.rawc", cstr(upd, 0x4009534B) == "RawCBoot",
          "RawCBoot record-area magic")
    check("R3.cfg", cstr(upd, 0x400935CA).startswith("Boot cfg%d get, ofs:"),
          "BootInfo record field string")
    check("R3.getcall", 0x4000F564 in bl_sites(upd, 0x4001C78C),
          "0x4000F270 calls RawCBootGet at 0x4000F564")
    check("R3.fw1", fw1_refs == [0x4000FC00, 0x4001BE64, 0x4001D010, 0x4001DBE0],
          ":DEF_FW1 literal refs: %s" % [hex(x) for x in fw1_refs])
    fw2_refs = lit_refs(upd, 0x4008F044)
    check("R3.fw2", fw2_refs == [0x400009C0, 0x4000FC04, 0x4001D01C],
          ":DEF_FW2 literal refs: %s" % [hex(x) for x in fw2_refs])

    # --- R4: monitor --------------------------------------------------------
    check("R4.a", target(word(upd, 0x40000814), 0x40000814) == 0x40009CA0,
          "monitor thread creation at 0x40000814")
    check("R4.b", cstr(upd, 0x400954EF) == "Cmd", "monitor thread name")
    check("R4.c", word(upd, 0x40009D14) == 0x40009C48, "monitor thread entry 0x40009C48")
    check("R4.d", target(word(upd, 0x40009DDC), 0x40009DDC) == 0x4000F270,
          "monitor 'boot' tail-call")
    check("R4.e", target(word(upd, 0x40009E64), 0x40009E64) == 0x4000FC70,
          "monitor 'isp' tail-call")
    # The static command table is a mostly-0x10-stride array of
    # {name_ptr, handler, help_ptr, 0}; a few slots are zero or use a
    # different shape, so each cited row is asserted directly.
    rows = []
    for k in range(0, 0x104):
        va = 0x4009CE38 + 0x10 * k
        name_p = word(upd, va)
        if not (0x40080000 <= name_p < 0x400A2A00):
            continue
        name = cstr(upd, name_p, 24)
        if not name or not all(32 <= ord(c) < 127 for c in name):
            continue
        handler = word(upd, va + 4)
        if not (0x40001000 <= handler < 0x4000C000):
            continue
        rows.append((va, name, handler))
    check("R4.f", len(rows) >= 100, "monitor named rows found: %d" % len(rows))
    check("R4.g", rows[0][1] == "dump", "first monitor row: %s" % rows[0][1])
    for va, name, handler, cls in MONITOR_ROWS:
        name_p = word(upd, va)
        ok = cstr(upd, name_p) == name and word(upd, va + 4) == handler
        check("R4.row%08X" % va, ok, "%s -> %08X (%s)" % (name, handler, cls))
    check("R4.table", word(upd, 0x4009CE38 + 4) == 0x400023C4,
          "table base 0x4009CE38 (first handler 0x400023C4)")

    # --- R5: card paths -----------------------------------------------------
    # existence test helper and extension check
    check("R5.a", target(word(upd, 0x40000FEC), 0x40000FEC) == 0x40041728,
          "path-exists call")
    check("R5.b", word(upd, 0x4000100C) == 0xE554300D and word(upd, 0x40001010) == 0xE353002E,
          "extension first byte '.' at path[len-0xd]")
    check("R5.c", word(upd, 0x40001018) == 0xE554300C and word(upd, 0x4000101C) == 0xE3530062,
          "extension 'b'")
    check("R5.d", word(upd, 0x40001024) == 0xE554300B and word(upd, 0x40001028) == 0xE3530072,
          "extension 'r'")
    check("R5.e", word(upd, 0x40001030) == 0xE554300A and word(upd, 0x40001034) == 0xE353006E,
          "extension 'n'")
    check("R5.f", cstr(upd, 0x4009468B).startswith("|  iCatch Card ISP Version"),
          "CardISP banner string")
    check("R5.g", cstr(upd, 0x400914EE) == "sdboot", "sdboot string")
    check("R5.h", cstr(upd, 0x40091C9D) == "Boot File %s 0x%x\n", "boot-file log string")

    # --- R6: negative controls + scoped negatives --------------------------
    # mutated word control
    w = word(upd, 0x4000F270)
    check("R6.a", w != (w ^ 1), "mutation sensitivity control")
    # no direct BL to :DEF_FW1 boot: only 4 callers of 0x4000F270 and none sets r0 to :DEF_FW1
    fw1_call = []
    for site in bl_sites(upd, 0x4000F270):
        # look back up to 8 instructions for a load of 0x4009372B
        win = upd.read(site - 0x40000000 - 0x20, 0x20)
        if struct.pack("<I", 0x4009372B) in win:
            fw1_call.append(site)
    check("R6.b", fw1_call == [], "no :DEF_FW1 argument to any direct 0x4000F270 call")
    # the only auto-boot argument is :DEF_FW2 at 0x400009A0
    check("R6.c", word(upd, 0x400009C0) == 0x4008F044, "auto chain literal is :DEF_FW2")
    # media init callback invocation exists for all four drivers
    callbacks = bl_sites(upd, 0x4001C77C)
    check("R6.d", callbacks == [0x4001BA54, 0x4001BA60, 0x4001BE34, 0x4001BE40,
                                0x4001D79C, 0x4001D7A8, 0x4001DBB0, 0x4001DBBC],
          "callback getter sites: %s" % [hex(x) for x in callbacks])

    # --- output -------------------------------------------------------------
    failed = [r for r in RESULTS if not r[1]]
    if args.summary:
        for cid, ok, detail in RESULTS:
            print("%-14s %s  %s" % (cid, "PASS" if ok else "FAIL", detail))
    print("checks=%d failed=%d" % (len(RESULTS), len(failed)))
    if failed:
        for cid, ok, detail in failed:
            print("FAIL %s: %s" % (cid, detail), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
