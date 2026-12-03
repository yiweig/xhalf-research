#!/usr/bin/env python3
"""T-297 independent validation — first-stage cold-boot path selection map.

Validator: independent validator for T-297 (Linear XHF-505).
Re-derives the load-bearing claims of research/disassembly/T-297-r-boot-selection.md
(report SHA-256 72db39f6bd48deca80af171f78f8ab13d734c1b77d8a5ff4ada339a962abcbbe)
from the primary bytes with independent commands/decoders (xhalf slice gate +
xhalf.branch_target; raw-word assertions written by the validator from its own
Capstone-assisted probing, not copied from scripts/disassembly/t297_boot_selection.py).

Read-only, deterministic, hash-pinned.  The UPD slice is opened O_RDONLY through
xhalf.Slice; no firmware is modified, executed, or written.  No device, no USB.

Usage:
    python3 -I tests/t297-validation.py            # full suite
    python3 -I tests/t297-validation.py --summary  # per-check listing

Conventions: VA = 0x40000000 + slice_offset (PROVISIONAL, inherited).
Ranges are end-exclusive [start, end).  A32 little-endian.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import struct
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(SCRIPT_DIR)
ANALYSIS = os.path.join(REPO_ROOT, "scripts", "analysis")
if ANALYSIS not in sys.path:
    sys.path.insert(0, ANALYSIS)

import xhalf  # noqa: E402

VA_BASE = xhalf.VA_BASE
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
CAPBIN_SHA = "9638e9a249651e78a0dc58d74f61856db6f95c87a6f10ff0744e9f91f55cc6dd"

RESULTS: list[tuple[str, bool, str]] = []


def check(cid: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((cid, ok, detail))


def word(s, va: int) -> int:
    return struct.unpack("<I", s.read(va - VA_BASE, 4))[0]


def cstr(s, va: int, limit: int = 96) -> str:
    raw = s.read(va - VA_BASE, limit).split(b"\x00")[0]
    return raw.decode("latin1")


def btarget(w: int, va: int) -> int | None:
    """B/BL/BLX(imm) target via the shared decoder (any condition code)."""
    if ((w >> 25) & 7) != 5:
        return None
    try:
        return xhalf.branch_target(w, va)
    except xhalf.DecodeError:
        return None


def is_bl(w: int) -> bool:
    """True if A32 BL (bits 27..25 == 101, bit 24 == 1, any condition)."""
    return ((w >> 25) & 7) == 5 and ((w >> 24) & 1) == 1


def branch_sites(s, want: int, bl_only: bool = False) -> list[int]:
    out = []
    blob = s.read(0, s.size)
    for off in range(0, len(blob) - 3, 4):
        w = struct.unpack("<I", blob[off : off + 4])[0]
        if bl_only and not is_bl(w):
            continue
        if btarget(w, VA_BASE + off) == want:
            out.append(VA_BASE + off)
    return out


def lit_refs(s, want: int) -> list[int]:
    out = []
    blob = s.read(0, s.size)
    for off in range(0, len(blob) - 3, 4):
        if struct.unpack("<I", blob[off : off + 4])[0] == want:
            out.append(VA_BASE + off)
    return out


def rot_imm(w: int) -> int | None:
    """ARM rotated 8-bit immediate (MOV/MVN constant operand), or None."""
    if (w & 0x0FE00000) != 0x03A00000:
        return None
    imm = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    if rot == 0:
        return imm
    return ((imm >> rot) | (imm << (32 - rot))) & 0xFFFFFFFF


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--summary", action="store_true")
    args = ap.parse_args()

    upd = xhalf.load_slice("upd")
    app = xhalf.load_slice("app")
    check("I1", upd.sha256 == UPD_SHA, "upd sha256 " + upd.sha256)
    check("I2", app.sha256 == APP_SHA, "app sha256 " + app.sha256)
    check("I3", upd.size == 666112, "upd size %d" % upd.size)
    check("I4", app.size == 14910464, "app size %d" % app.size)

    # ------------------------------------------------------------------
    # CLAIM A — automatic boot mechanism
    # ------------------------------------------------------------------
    # Callback-slot store chain.
    check("A1", word(upd, 0x40000C6C) == 0xEB003639
          and btarget(word(upd, 0x40000C6C), 0x40000C6C) == 0x4000E558,
          "0x40000C6C bl -> 0x4000E558")
    check("A2", word(upd, 0x4000E558) == 0xEA003883
          and btarget(word(upd, 0x4000E558), 0x4000E558) == 0x4001C76C,
          "0x4000E558 b -> 0x4001C76C")
    check("A3", word(upd, 0x4001C76C) == 0xE59F3004
          and word(upd, 0x4001C778) == 0x400A3A6C
          and word(upd, 0x4001C770) == 0xE583000C,
          "0x4001C76C ldr base=0x400A3A6C; str r0,[r3,#0xC]")
    check("A4", word(upd, 0x4001C77C) == 0xE59F3004
          and word(upd, 0x4001C780) == 0xE593000C,
          "getter 0x4001C77C / ldr r0,[r3,#0xC]")
    # Media-init invocation (getter BLs + BLX).
    getters = branch_sites(upd, 0x4001C77C)
    check("A5", getters == [0x4001BA54, 0x4001BA60, 0x4001BE34, 0x4001BE40,
                            0x4001D79C, 0x4001D7A8, 0x4001DBB0, 0x4001DBBC],
          "getter sites: %s" % [hex(x) for x in getters])
    check("A6", word(upd, 0x4001BA64) == 0xE12FFF30
          and word(upd, 0x4001BE44) == 0xE12FFF30
          and word(upd, 0x4001D7AC) == 0xE12FFF30
          and word(upd, 0x4001DBC0) == 0xE12FFF30,
          "blx r0 at SD/NAND/eMMC/SPI invoke sites")
    check("A7", branch_sites(upd, 0x40000888) == [],
          "no direct branch site to auto chain 0x40000888 (slot only)")
    # Auto chain 0x40000888.
    check("A8", word(upd, 0x400008A4) == 0xE3A05000, "r5=0 at 0x400008A4")
    check("A9", word(upd, 0x4000097C) == 0xEB003A3B
          and btarget(word(upd, 0x4000097C), 0x4000097C) == 0x4000F270,
          "loop bl -> 0x4000F270 at 0x4000097C")
    check("A10", word(upd, 0x40000984) == 0xE3550006
          and btarget(word(upd, 0x40000988), 0x40000988) == 0x400008AC,
          "loop bound r5<6, back-edge to 0x400008AC")
    check("A11", word(upd, 0x400009C0) == 0x4008F044
          and cstr(upd, 0x4008F044) == ":DEF_FW2",
          "tail literal :DEF_FW2")
    check("A12", word(upd, 0x400009A0) == 0xEA003A32
          and btarget(word(upd, 0x400009A0), 0x400009A0) == 0x4000F270,
          "tail b -> 0x4000F270 at 0x400009A0")
    check("A13", rot_imm(word(upd, 0x40000998)) == 0x40000000,
          "tail entry arg 0x40000000 at 0x40000998")
    # Loop builds ":RAWCBOOT" + digit (last byte += r5).
    check("A14", word(upd, 0x400009BC) == 0x4008F039
          and cstr(upd, 0x4008F039) == ":RAWCBOOT0",
          "loop template :RAWCBOOT0")
    check("A15", word(upd, 0x40000970) == 0xE0833005
          and word(upd, 0x40000974) == 0xE7C43000,
          "last byte += r5 (add / strb)")
    # Built string is ":RAWCBOOTn" — no drive prefix is prepended.
    check("A16", word(upd, 0x40000950) == 0xE59F1064
          and word(upd, 0x40000954) == 0xE1A00004,
          "strcpy(r4, ':RAWCBOOT0') at 0x40000950 (r1/r0 setup)")
    # Early-exit gate that the report elides: 0x4000ED70 nonzero skips slot,
    # ":NO_BOOT" match aborts via free+return.
    check("A17", word(upd, 0x400008B8) == 0xEB00392C
          and btarget(word(upd, 0x400008B8), 0x400008B8) == 0x4000ED70
          and btarget(word(upd, 0x400008C0), 0x400008C0) == 0x40000980,
          "slot gate 0x4000ED70; nonzero -> increment at 0x40000980")
    check("A18", word(upd, 0x400009A8) == 0x4008F027
          and cstr(upd, 0x4008F027) == ":NO_BOOT"
          and btarget(word(upd, 0x400008E0), 0x400008E0) == 0x4000E564,
          ":NO_BOOT abort -> 0x4000E564 (free+return) at 0x400008E0")
    # RawCBootGet.
    check("A19", word(upd, 0x4001C78C) == 0xE3500005, "RawCBootGet cmp r0,#5")
    check("A20", word(upd, 0x4001C8C4) == 0xE3A00E2A
          and word(upd, 0x4001C8C8) == 0xE0000790,
          "record stride mov #0x2A0 / mul index*0x2A0")
    check("A21", word(upd, 0x4001C8E8) == 0xE2800040
          and word(upd, 0x4001C904) == 0xE3A02E2A
          and word(upd, 0x4001C914) == 0xEB01AE26,
          "record string +0x40; copy length 0x2A0")
    check("A22", upd.read(0x4009534B - VA_BASE, 16) == b"RawCBoot\x00chksum ",
          "magic bytes at 0x4009534B")
    check("A23", 0x4000F564 in branch_sites(upd, 0x4001C78C),
          "0x4000F270 calls RawCBootGet at 0x4000F564")
    check("A24", word(upd, 0x4000F550) == 0xE1A05E2B
          and word(upd, 0x4000F554) == 0xE2455001,
          "record index = (fp>>28)-1")

    # ------------------------------------------------------------------
    # CLAIM B — failure suppression
    # ------------------------------------------------------------------
    check("B1", word(upd, 0x4002F854) == 0xE1D420B8
          and word(upd, 0x4002F858) == 0xE30B3EEF
          and word(upd, 0x4002F870) == 0xE5D43040
          and word(upd, 0x4002F874) == 0xE3530032,
          "validator: ldrh [+8], movw #0xBEEF, ldrb [+0x40], cmp #0x32")
    check("B2", word(upd, 0x4002F8AC) == 0xE3A00001,
          "validator failure returns 1 at 0x4002F8AC")
    check("B3", word(upd, 0x4002B9D8) == 0xEB000F95
          and btarget(word(upd, 0x4002B9D8), 0x4002B9D8) == 0x4002F834
          and word(upd, 0x4002B9DC) == 0xE2506000,
          "nandRsvHeaderRead bl validator at 0x4002B9D8; result->r6")
    check("B4", word(upd, 0x4002BAC8) == 0xE1A00006,
          "outer returns r6 at 0x4002BAC8")
    check("B5", word(upd, 0x4001BD4C) == 0xEB003EAA
          and btarget(word(upd, 0x4001BD4C), 0x4001BD4C) == 0x4002B7FC
          and word(upd, 0x4001BD50) == 0xE2505000
          and btarget(word(upd, 0x4001BD54), 0x4001BD54) == 0x4001BE58,
          "caller 0x4001BD44: bl headerRead; nonzero -> 0x4001BE58")
    check("B6", word(upd, 0x4001BE58) == 0xE1A00005,
          "early return mov r0,r5 at 0x4001BE58 (no callback)")
    check("B7", word(upd, 0x4001BA44) == 0xE3A00001
          and btarget(word(upd, 0x4001BA50), 0x4001BA50) == 0x4001BA98,
          "SD gate: mov r0,#1; bne 0x4001BA98 skips callback")
    check("B8", cstr(upd, 0x40097F56) == "NAND header signature err\n"
          and cstr(upd, 0x40097F71) == "NAND header chksum err\n",
          "validator messages")

    # ------------------------------------------------------------------
    # CLAIM C — card continuation / row-6 scrutiny
    # ------------------------------------------------------------------
    check("C1", word(upd, 0x40000C70) == 0xE3A00003, "0x40000C70 mov r0,#3")
    check("C2", word(upd, 0x40000E30) == 0xE3A00003,
          "second media-init round at 0x40000E30")
    check("C3", word(upd, 0x40000ED4) == 0xE3A00002
          and btarget(word(upd, 0x40000ED8), 0x40000ED8) == 0x4000E5A4,
          "SD detect 0x4000E5A4(2) at 0x40000ED4")
    check("C4", word(upd, 0x400010C8) == 0xE3A00005
          and btarget(word(upd, 0x400010CC), 0x400010CC) == 0x4000E5A4
          and word(upd, 0x400010D4) == 0xA3A03047,
          "SD detect 0x4000E5A4(5); drive 'G' (0x47) write at 0x400010D4")
    check("C5", word(upd, 0x40001118) == 0x100040B9
          and word(upd, 0x4000111C) == 0x100040C1
          and word(upd, 0x40001128) == 0x100040C4,
          "strap literals B9 / C1 / C4")
    check("C6", word(upd, 0x4000110C) == 0x4008F105
          and cstr(upd, 0x4008F105) == "D:\\firmware.brn",
          "default path string")
    check("C7", btarget(word(upd, 0x40000F24), 0x40000F24) == 0x40000F50,
          "first strap byte zero -> skip name build (0x40000F24)")
    check("C8", btarget(word(upd, 0x40000F54), 0x40000F54) == 0x40000FDC,
          "r4==0 -> skip extension build (0x40000F50)")
    check("C9", word(upd, 0x40000F60) == 0xE3A0202E
          and word(upd, 0x40000F94) == 0xE3A02062
          and word(upd, 0x40000F9C) == 0xE3A02072
          and word(upd, 0x40000FA4) == 0xE3A0206E,
          "default ext '.'/'b'/'r'/'n' writes")
    check("C10", word(upd, 0x40000FEC) == 0xEB0101CD
          and btarget(word(upd, 0x40000FEC), 0x40000FEC) == 0x40041728,
          "existence test bl -> 0x40041728")
    check("C11", btarget(word(upd, 0x40000FF4), 0x40000FF4) == 0x40001004
          and btarget(word(upd, 0x40001000), 0x40001000) == 0x40001094,
          "exists -> extension check; absent -> reboot block")
    check("C12", btarget(word(upd, 0x40001014), 0x40001014) == 0x4000107C
          and btarget(word(upd, 0x40001038), 0x40001038) == 0x4000107C,
          ".brn mismatch -> volatile branch at 0x4000107C")
    check("C13", btarget(word(upd, 0x4000103C), 0x4000103C) == 0x40009CA0
          and btarget(word(upd, 0x40001048), 0x40001048) == 0x4000FC70,
          ".brn -> monitor create + card ISP")
    check("C14", word(upd, 0x4000107C) == 0xE3A01000
          and btarget(word(upd, 0x40001084), 0x40001084) == 0x4000F270,
          "non-.brn -> 0x4000F270(path, 0)")
    check("C15", btarget(word(upd, 0x40001094), 0x40001094) == 0x40075EA4
          and btarget(word(upd, 0x400010BC), 0x400010BC) == 0x400874E8,
          "reboot block bl 0x40075EA4 / bl 0x400874E8")
    check("C16", word(upd, 0x400010A8) == 0xE5C30105
          and word(upd, 0x400010AC) == 0xE5821030
          and word(upd, 0x400010B8) == 0xE5C32100,
          "reboot writes [0x10005105]=0,[0x10000030]=8,[0x10005100]=2")

    # ------------------------------------------------------------------
    # CLAIM D/E — token table, op mapping, field tie
    # ------------------------------------------------------------------
    tokens = [
        (0x4000FBE8, 0x4008F039, ":RAWCBOOT0", 0x10000000, 0x4000F2A8),
        (0x4000FBEC, 0x400936F4, ":RAWCBOOT1", 0x20000000, 0x4000F2C4),
        (0x4000FBF0, 0x400936FF, ":RAWCBOOT2", 0x30000000, 0x4000F2E0),
        (0x4000FBF4, 0x4009370A, ":RAWCBOOT3", 0x40000000, 0x4000F2FC),
        (0x4000FBF8, 0x40093715, ":RAWCBOOT4", 0x50000000, 0x4000F318),
        (0x4000FBFC, 0x40093720, ":RAWCBOOT5", 0x60000000, 0x4000F334),
        (0x4000FC00, 0x4009372B, ":DEF_FW1", 0x01000000, 0x4000F350),
        (0x4000FC04, 0x4008F044, ":DEF_FW2", 0x02000000, 0x4000F36C),
        (0x4000FC08, 0x40093734, ":DEF_RAWC", 0x08000000, 0x4000F394),
        (0x4000FC0C, 0x4009373E, ":MB_FW1", 0x81000000, 0x4000F3B0),
        (0x4000FC10, 0x40093746, ":MB_FW2", 0x82000000, 0x4000F3CC),
        (0x4000FC14, 0x4009374E, ":MB_RAWC", 0x88000000, 0x4000F3F4),
    ]
    for i, (pool, lit, name, slot, imm_va) in enumerate(tokens):
        check("DE.tok%02d" % i,
              word(upd, pool) == lit and cstr(upd, lit).startswith(name)
              and rot_imm(word(upd, imm_va)) == slot,
              "%s pool=%s slot=%08X" % (name, hex(pool), slot))
    check("DE.op4a", word(upd, 0x4000F4A0) == 0xE2043407
          and word(upd, 0x4000F4C8) == 0xE3A0100C
          and word(upd, 0x4000F4EC) == 0xE3A0100D,
          "DEF slot demux: op4 subs 0xC (FW1) / 0xD (FW2)")
    check("DE.op5", word(upd, 0x4000F95C) == 0xE3A00005
          and word(upd, 0x4000F964) == 0xE2433001,
          "op5 read; slot index = bits-1")
    check("DE.ck", word(upd, 0x4000FAE0) == 0xE5960010
          and btarget(word(upd, 0x4000FAE8), 0x4000FAE8) == 0x4006B108
          and btarget(word(upd, 0x4000FAF8), 0x4000FAF8) == 0x4000FB24,
          "checksum compare; match -> success path")
    check("DE.fw1refs", lit_refs(upd, 0x4009372B)
          == [0x4000FC00, 0x4001BE64, 0x4001D010, 0x4001DBE0],
          ":DEF_FW1 literal refs")
    check("DE.fw2refs", lit_refs(upd, 0x4008F044)
          == [0x400009C0, 0x4000FC04, 0x4001D01C],
          ":DEF_FW2 literal refs")
    # NAND op4 table [0x4002DF0C + 4*sub].
    check("DE.nand", word(upd, 0x4002DF0C + 4 * 0xC) == 0x4002DFE4
          and word(upd, 0x4002DF0C + 4 * 0xD) == 0x4002DFEC
          and word(upd, 0x4002DF0C + 4 * 0xE) == 0x4002DFF4
          and word(upd, 0x4002DF0C + 4 * 0xF) == 0x4002E000,
          "NAND op4 dispatch table 0xC..0xF")
    check("DE.nandh", word(upd, 0x4002DFE4) == 0xE594001C
          and word(upd, 0x4002DFEC) == 0xE5940020
          and word(upd, 0x4002DFF4) == 0xE1D404B2
          and word(upd, 0x4002DFF8) == 0xE1D434B4
          and word(upd, 0x4002E000) == 0xE1D404B6
          and word(upd, 0x4002E004) == 0xE1D434B8
          and word(upd, 0x4002E008) == 0xE0800003
          and word(upd, 0x4002E00C) == 0xE6FF0070,
          "NAND handlers [ctx+0x1C]/[+0x20]/(u16 sums, uxth)")
    check("DE.sd", word(upd, 0x40026504 + 4 * 0xC) == 0x400265BC
          and word(upd, 0x40026504 + 4 * 0xD) == 0x400265CC
          and word(upd, 0x40026504 + 4 * 0xE) == 0x400265DC
          and word(upd, 0x40026504 + 4 * 0xF) == 0x400265F0,
          "SD op4 dispatch table 0xC..0xF")
    check("DE.sdh", word(upd, 0x400265C4) == 0xE593001C
          and word(upd, 0x400265D4) == 0xE5930020
          and word(upd, 0x400265E4) == 0xE1D304B2
          and word(upd, 0x400265E8) == 0xE1D334B4
          and word(upd, 0x400265F8) == 0xE1D304B6
          and word(upd, 0x400265FC) == 0xE1D334B8,
          "SD handlers: [diskCtx+0x1C]/[+0x20]/(u16 sums)")
    # Captured header tension.
    capbin = os.path.join(REPO_ROOT, "research", "captures",
                          "f100-discriminator-2026-12-03.bin")
    with open(capbin, "rb") as fh:
        cap = fh.read()
    check("DE.capsha", hashlib.sha256(cap).hexdigest() == CAPBIN_SHA,
          "capture bin sha256")
    win = 0x14  # window snapshot offset
    check("DE.cap1C", struct.unpack("<I", cap[win + 0x1C: win + 0x20])[0]
          == 0xE38400, "captured +0x1C = 0xE38400")
    check("DE.cap20", struct.unpack("<I", cap[win + 0x20: win + 0x24])[0] == 0,
          "captured +0x20 = 0")
    check("DE.capmagic",
          cap[win:win + 8] == b"NAND RSV"
          and struct.unpack("<H", cap[win + 8:win + 10])[0] == 0xBEEF
          and cap[win + 0x40] == 0x32,
          "magic / sig 0xBEEF / byte[0x40]=0x32")

    # ------------------------------------------------------------------
    # Route-table evidence (row 2 thread, row 5 banner, monitor table)
    # ------------------------------------------------------------------
    check("D.r2a", word(upd, 0x4000FC68) == 0x4000F1B0
          and cstr(upd, 0x400914F0) == "boot",
          "boot thread entry 0x4000F1B0 / name 'boot'")
    check("D.r2b", branch_sites(upd, 0x4001219C) == [0x4000F248],
          "boot thread bl -> 0x4001219C (sole branch site)")
    check("D.r5", cstr(upd, 0x4009468B).startswith("|  iCatch Card ISP Version"),
          "Card ISP banner at 0x4009468B")
    check("D.r5b", cn_drv := word(upd, 0x4000FCA8) == 0xEA001D7F
          and btarget(word(upd, 0x4000FCA8), 0x4000FCA8) == 0x400172AC
          and word(upd, 0x400172BC) == 0xE353005A,
          "cardISP wrapper -> 0x400172AC; 'Z' tag check")
    check("D.rsv", btarget(word(upd, 0x40004108), 0x40004108) == 0x4002B260
          and btarget(word(upd, 0x40004124), 0x40004124) == 0x4002B0E4,
          "rsvfww handler calls 0x4002B260 / 0x4002B0E4")
    rows = [
        (0x4009D718, "boot", 0x40009D84), (0x4009D708, "isp", 0x40009DE4),
        (0x4009D44C, "sdboot", 0x40005A98), (0x4009D178, "nandpw", 0x400037D8),
        (0x4009D188, "nander", 0x4000378C), (0x4009D1D8, "rsvwr", 0x40004330),
        (0x4009D1F8, "rsvfww", 0x400040E4), (0x4009D218, "rsvset", 0x4000404C),
        (0x4009D39C, "sdw", 0x40005FC8), (0x4009D3AC, "sder", 0x40005EE8),
        (0x4009D3DC, "sdfww", 0x40005B64), (0x4009D5BC, "emmcw", 0x40006E5C),
        (0x4009D5EC, "emmcIsp", 0x40006DB8), (0x4009D758, "spipw", 0x4000B188),
        (0x4009D7C8, "spifww", 0x4000B594), (0x4009CF48, "write", 0x40002F30),
        (0x4009CFB8, "fmt", 0x40002570),
    ]
    for va, name, handler in rows:
        check("D.row%08X" % va,
              cstr(upd, word(upd, va)) == name and word(upd, va + 4) == handler,
              "%s -> %08X" % (name, handler))

    # ------------------------------------------------------------------
    # CLAIM F — entry, skips, failure arms, monitor
    # ------------------------------------------------------------------
    check("F1", branch_sites(upd, 0x400009C4, bl_only=True) == [0x40001390],
          "sole BL caller of decision: 0x40001390")
    check("F2", word(upd, 0x4000129C) == 0xE5933300
          and word(upd, 0x400012A4) == 0x1A000037
          and btarget(word(upd, 0x400012A4), 0x400012A4) == 0x40001388,
          "startup: ldr [base,#0x300]; bne -> 0x40001388")
    check("F3", btarget(word(upd, 0x400009D8), 0x400009D8) == 0x400010C0
          and word(upd, 0x400010C0) == 0xEB01A0AB
          and btarget(word(upd, 0x400010C4), 0x400010C4) == 0x400010E4,
          "gate zero -> 0x400010C0 (bl 0x40069374, return)")
    check("F4", btarget(word(upd, 0x40001398), 0x40001398) == 0x400007F4,
          "startup b -> 0x400007F4 monitor bootstrap")
    check("F5", btarget(word(upd, 0x40000814), 0x40000814) == 0x40009CA0,
          "bootstrap bl -> 0x40009CA0 at 0x40000814")
    check("F6", word(upd, 0x40009D14) == 0x40009C48
          and cstr(upd, 0x400954EF) == "Cmd",
          "monitor thread entry 0x40009C48 / 'Cmd'")
    check("F7", word(upd, 0x400009E0) == 0xE3100080
          and btarget(word(upd, 0x400009E4), 0x400009E4) == 0x40000D0C,
          "strap bit7 tst; bne -> 0x40000D0C")
    check("F8", word(upd, 0x400009EC) == 0xE5D310B4
          and btarget(word(upd, 0x40000A04), 0x40000A04) == 0x40000C68,
          "ldrb B4; ==0 -> register (0x40000C68)")
    check("F9", word(upd, 0x40000C5C) == 0xE3550000
          and word(upd, 0x40000C60) == 0x059F0494
          and btarget(word(upd, 0x40000C64), 0x40000C64) == 0x40000D08,
          "key match -> 0x40000D08 ('skip load FW')")
    check("F10", word(upd, 0x40000D08) == 0xEB01E7BD
          and btarget(word(upd, 0x40000D08), 0x40000D08) == 0x4007AC04,
          "skip-log bl printf at 0x40000D08")
    check("F11", word(upd, 0x4000F5F4) == 0xE3550000
          and btarget(word(upd, 0x4000F5F8), 0x4000F5F8) == 0x4000F5C4,
          "size-zero arm -> 0x4000F5C4")
    check("F12", btarget(word(upd, 0x4000FB10), 0x4000FB10) == 0x4000FB24
          and word(upd, 0x4000FB14) == 0xE1A01007,
          "read-error arm at 0x4000FB0C")
    check("F13", word(upd, 0x40009D98) == 0xE3A04101
          and btarget(word(upd, 0x40009DDC), 0x40009DDC) == 0x4000F270,
          "monitor boot: default entry; tail b -> 0x4000F270")
    check("F14", btarget(word(upd, 0x40009E64), 0x40009E64) == 0x4000FC70,
          "monitor isp: tail b -> 0x4000FC70")

    # ------------------------------------------------------------------
    # CLAIM G — writer negative (refuted by validator's own scan)
    # ------------------------------------------------------------------
    check("G1", word(upd, 0x40000240) == 0xE5821300,
          "WRITER: str r1,[r2,#0x300] at 0x40000240")
    check("G2", word(upd, 0x40000200) == 0xE3A00201
          and word(upd, 0x40000204) == 0xE3802A01,
          "writer base: mov r0,#0x10000000; orr r2,r0,#0x1000 (=0x10001000)")
    check("G3", word(upd, 0x40000238) == 0xE3081888
          and word(upd, 0x4000023C) == 0xE3481888,
          "writer value: movw/movt r1,#0x8888 -> 0x88888888")
    check("G4", word(upd, 0x400124D8) == 0x40000200,
          "writer referenced from table at 0x400124D8 (no BL site)")
    check("G5", branch_sites(upd, 0x40000200) == [],
          "no direct branch site to writer (indirect dispatch)")
    check("G6", lit_refs(upd, 0x10001300) == [] and lit_refs(app, 0x10001300) == [],
          "no aligned literal equals 0x10001300 in either slice "
          "(hence literal-only scans miss the writer)")

    # ------------------------------------------------------------------
    failed = [r for r in RESULTS if not r[1]]
    if args.summary:
        for cid, ok, detail in RESULTS:
            print("%-12s %s  %s" % (cid, "PASS" if ok else "FAIL", detail))
    print("checks=%d failed=%d" % (len(RESULTS), len(failed)))
    for cid, ok, detail in failed:
        print("FAIL %s: %s" % (cid, detail), file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
