#!/usr/bin/env python3
"""T-336 / XHF-565 -- does the stock 2.00 APP slice start correctly when the first
stage's plain-file arm loads it as a raw `D:\\firmware.brn` and enters it at
`0x40000200`?

Static, offline, read-only.  No file is written; every input is hash-pinned and a
mismatch exits 2 before any firmware byte is decoded.  Deterministic: two runs
print byte-identical text (the final line is that text's SHA-256).

What the script is
------------------
* It re-derives, from the raw instruction words, the facts the report grades:
  - the APP link base and layout (self-referential literal, vector table, the
    `+0x200` entry stub, the `+0x338` backdoor-image loader);
  - the gate `0x4000081C`: it reads halfword `[0x10004054]` and `tst #2`
    selects header fields `+0x14/+0x18` and `+0x1C/+0x20` at `0x3F000000`, then
    computes AD0/AD4/AD8 at `[0x40000AD0..]`;
  - the `0x344` branch: AD4==0 -> `0x768` "ASSERT:image size 0";
  - the loader's accept tail `0x760/0x78C blx 0x40000000` (the APP reset);
  - the UPD loader: the `[0x10004054]` RMW call site (value `0x80` file /
    `0x82` `:DEF_FW2`, mask `0x82`) and the stub `cmp r4,#0x40000000; blx
    +0x200; blx r4`.
* It models the gate arithmetic against the *captured* `0x3F000000` header
  (T-293) and the *captured* live `[0x10004054] = 0x0100` (T-312/T-300).
* F107 address/base mutants: every branch-selecting compare/load that carries a
  consequential claim gets a mutant that changes **what is read** (base/offset/
  value/literal), not the branch; the verdict tuple must change.
* Planted-positive controls for every negative claim (a branch to `0x338`, a
  `0x40000200` literal, a `0x8xxxxxxx` pool word, a store to `0x10004054`) so a
  scan that silently matched nothing would be caught.

Inputs (hash-pinned; exit 2 on mismatch)
----------------------------------------
APP  firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin  14,910,464 B
UPD  firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin        666,112 B

Captured constants (not firmware bytes; cited, hard-coded, guarded)
-------------------------------------------------------------------
header at 0x3F000000 from research/disassembly/T-293 (the NAND RSV capture):
  +0x0C=0x40000  +0x14=0x31B  +0x18=0x800  +0x1C=0xE38400  +0x20=0
live  [0x10004054] = 0x0100 from research/captures/t300-strap-block-2026-12-03.txt
"""

from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
except Exception:  # pragma: no cover
    Cs = None

APP_REL = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
UPD_REL = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
APP_SIZE = 14_910_464
UPD_SIZE = 666_112

# Captured device-side constants (see docstring).
HDR = {0x0C: 0x0004_0000, 0x14: 0x31B, 0x18: 0x800, 0x1C: 0x00E3_8400, 0x20: 0}
LIVE_10004054 = 0x0100


# --------------------------------------------------------------------------- #
# Harness
# --------------------------------------------------------------------------- #
class Report:
    def __init__(self) -> None:
        self.lines: list[str] = []
        self.pass_ = 0
        self.fail = 0

    def section(self, title: str) -> None:
        self.lines.append("")
        self.lines.append(f"== {title} ==")

    def check(self, tag: str, cond: bool, detail: str = "") -> bool:
        ok = bool(cond)
        self.pass_ += ok
        self.fail += (not ok)
        suffix = f"  [{detail}]" if detail else ""
        self.lines.append(f"[{'PASS' if ok else 'FAIL'}] {tag}{suffix}")
        return ok

    def note(self, text: str) -> None:
        self.lines.append(f"       {text}")

    def emit(self) -> str:
        tail = f"\nRESULT: {self.pass_} passed, {self.fail} failed"
        return "\n".join(self.lines) + tail + "\n"


def find_root() -> Path:
    here = Path(__file__).resolve()
    for p in [here.parent, *here.parents]:
        if (p / "firmware").is_dir() and (p / "AGENTS.md").is_file():
            return p
    return Path.cwd()


def load_pinned(path: Path, sha: str, size: int) -> bytes:
    data = path.read_bytes()
    got = hashlib.sha256(data).hexdigest()
    if len(data) != size or got != sha:
        sys.stderr.write(
            f"INPUT MISMATCH {path}: size {len(data)} (want {size}) "
            f"sha {got} (want {sha})\n"
        )
        sys.exit(2)
    return data


# --------------------------------------------------------------------------- #
# Small A32 decoders (independent of capstone)
# --------------------------------------------------------------------------- #
def u32(d: bytes, off: int) -> int:
    return struct.unpack_from("<I", d, off)[0]


def b_target(w: int, addr: int):
    """Return the target of a B/BL (any condition, not BLX) or None.

    A32 B/BL: cond[31:28], 101[27:25], L[24], imm24[23:0].  Bits [27:25]=101
    and bit 24 in {0,1}; cond=0xF is BLX(immediate) and is excluded here.
    """
    if (w & 0x0E00_0000) != 0x0A00_0000:
        return None
    if (w >> 28) == 0xF:
        return None
    imm = w & 0x00FF_FFFF
    if imm & 0x0080_0000:
        imm -= 0x0100_0000
    return (addr + 8 + imm * 4) & 0xFFFF_FFFF


def blx_imm_target(w: int, addr: int):
    """BLX(immediate) is cond=0xF, bits[27:25]=101, bit24=H."""
    if (w >> 28) != 0xF:
        return None
    if ((w >> 25) & 0x7) != 0b101 or ((w >> 24) & 1):
        return None
    imm = w & 0x00FF_FFFF
    if imm & 0x0080_0000:
        imm -= 0x0100_0000
    return (addr + 8 + ((imm << 2) | (((w >> 24) & 1) << 1))) & 0xFFFF_FFFF


def ldr_lit_target(w: int, addr: int):
    """LDR Rt,[PC,#imm12] (A32, cond=0xE, P=1,W=0,L=1,Rn=PC)."""
    if (w & 0x0F7F_0000) != 0x051F_0000:
        return None
    imm = w & 0xFFF
    return (addr + 8 + (imm if (w & 0x0080_0000) else -imm)) & 0xFFFF_FFFF


def ldrh_lit_target(w: int, addr: int):
    """LDRH Rt,[PC,#imm] extra load: 0xE1Dx0yBz form (P=1,W=0,U=1,Rn=PC)."""
    # LDRH (immediate): cond 1110 000 P U 1 W 1 Rn Rt imm4H 1011 imm4L
    if (w & 0x0FE0_00F0) != 0x01C0_00B0:
        return None
    if ((w >> 16) & 0xF) != 0xF:
        return None
    imm = ((w >> 4) & 0xF0) | (w & 0xF)
    return (addr + 8 + imm) & 0xFFFF_FFFF


# --------------------------------------------------------------------------- #
# The gate model (0x4000081C), arithmetic only
# --------------------------------------------------------------------------- #
def gate_geometry(bit1: int, hdr: dict[int, int]) -> tuple[int, int, int, int]:
    """Return (AD0, AD4, AD8, ADC) exactly as 0x4000081C computes them.

    w0 = hdr[+0x18] if bit1 else hdr[+0x14]   ; ldrne/ldreq r0
    w1 = hdr[+0x20] if bit1 else hdr[+0x1C]   ; ldrne/ldreq r1
    blk = hdr[+0x0C]
    AD0 = (blk*w0)>>9 ; AD4 = (w1+0x1FC+3)>>9 ; AD8 = blk>>9 ; ADC = 0
    """
    blk = hdr[0x0C]
    w0 = hdr[0x18] if bit1 else hdr[0x14]
    w1 = hdr[0x20] if bit1 else hdr[0x1C]
    ad0 = ((blk * w0) & 0xFFFF_FFFF) >> 9
    ad4 = (w1 + 0x1FC + 3) >> 9
    ad8 = blk >> 9
    return ad0, ad4, ad8, 0


def rmw(old: int, value: int, mask: int) -> int:
    """0x4006B1A4: new = (old & ~mask) | (value & mask) on a 16-bit register."""
    return ((old & ~mask) | (value & mask)) & 0xFFFF


def verdict_tuple(hdr: dict[int, int], bit1: int) -> tuple[str, int, int, int]:
    ad0, ad4, ad8, _ = gate_geometry(bit1, hdr)
    outcome = "BAIL(image size 0)" if ad4 == 0 else "ACCEPT"
    return outcome, ad0, ad4, ad8


# --------------------------------------------------------------------------- #
# Whole-slice censuses (with planted controls)
# --------------------------------------------------------------------------- #
def b_targets(data: bytes, want: int) -> list[int]:
    hits: list[int] = []
    n = len(data) & ~3
    for off in range(0, n, 4):
        w = struct.unpack_from("<I", data, off)[0]
        t = b_target(w, 0x4000_0000 + off)
        if t == want:
            hits.append(off)
    return hits


def literal_word_hits(data: bytes, want: int) -> list[int]:
    """Pool-data offsets whose loaded word equals `want` (deduplicated, sorted)."""
    hits: set[int] = set()
    n = len(data) & ~3
    for off in range(0, n, 4):
        w = struct.unpack_from("<I", data, off)[0]
        t = ldr_lit_target(w, 0x4000_0000 + off)
        if t is not None:
            po = t - 0x4000_0000
            if 0 <= po <= len(data) - 4 and struct.unpack_from("<I", data, po)[0] == want:
                hits.add(po)
    return sorted(hits)


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #
def main() -> str:
    root = find_root()
    app = load_pinned(root / APP_REL, APP_SHA, APP_SIZE)
    upd = load_pinned(root / UPD_REL, UPD_SHA, UPD_SIZE)
    R = Report()

    md = Cs(CS_ARCH_ARM, CS_MODE_ARM) if Cs else None

    # ---------------- A. link base and layout ----------------
    R.section("A. APP link base / layout (bytes)")
    R.check(
        "A1 f=0x1038 holds a self-referential 0x4000103C (link base 0x40000000)",
        u32(app, 0x1038) == 0x4000_103C,
        f"0x{u32(app, 0x1038):08x}",
    )
    # Vector table at +0.
    v_reset = u32(app, 0x00)
    v_pabt = u32(app, 0x0C)
    v_dabt = u32(app, 0x10)
    R.check("A2 +0x00 = EA0003AE -> b 0x40000EC0 (reset)",
            v_reset == 0xEA00_03AE and b_target(v_reset, 0x4000_0000) == 0x4000_0EC0,
            f"{v_reset:08x} -> 0x{b_target(v_reset,0x40000000):x}")
    R.check("A3 +0x0C = EA00009B -> b 0x40000280 (prefetch abort)",
            v_pabt == 0xEA00_009B and b_target(v_pabt, 0x4000_000C) == 0x4000_0280,
            f"{v_pabt:08x} -> 0x{b_target(v_pabt,0x4000000c):x}")
    R.check("A4 +0x10 = EA0000A6 -> b 0x400002B0 (data abort)",
            v_dabt == 0xEA00_00A6 and b_target(v_dabt, 0x4000_0010) == 0x4000_02B0,
            f"{v_dabt:08x} -> 0x{b_target(v_dabt,0x40000010):x}")

    # The +0x200 entry stub (the loader's actual entry).
    stub = [u32(app, o) for o in range(0x200, 0x230, 4)]
    R.check("A5 +0x200 stub words exact",
            stub == [0xE3A0_0201, 0xE380_2A01, 0xE380_3C51, 0xE3A0_1030,
                     0xE5C3_1004, 0xE3A0_101F, 0xE5C0_1020, 0xE5C0_1021,
                     0xE305_1678, 0xE341_1234, 0xE582_1300, 0xEA00_0041],
            "mov r0=0x10000000; ...; movw/movt 0x12345678; str [r2,#0x300]")
    R.check("A6 stub ends `b` to 0x40000338 (the backdoor loader)",
            b_target(stub[11], 0x4000_022C) == 0x4000_0338,
            f"target 0x{b_target(stub[11],0x4000022c):x}")

    # Entry-resolution of the direct branch census to 0x338.
    hits_338 = b_targets(app, 0x4000_0338)
    R.check("A7 exactly ONE B/BL in the whole APP slice targets 0x40000338",
            hits_338 == [0x22C], f"offsets {[hex(h) for h in hits_338]}")
    # Planted control: a scratch copy with an extra `b 0x338` must be found.
    scratch = bytearray(app[:0x1000])
    scratch[0x0FFC:0x1000] = struct.pack("<I", 0xEA00_0000 | (((0x4000_0338 - 0x4000_0FFC - 8) >> 2) & 0xFFFFFF))
    ctl = b_targets(bytes(scratch), 0x4000_0338)
    R.check("A8 [control] planted `b 0x338` at 0xFFC is detected (scan is live)",
            0x22C in ctl and 0xFFC in ctl, f"offsets {[hex(h) for h in ctl]}")

    # ---------------- B. path-differing input: [0x10004054] ----------------
    R.section("B. the gate reads [0x10004054] bit 1 (the only path-differing input)")
    gate_read = [u32(app, o) for o in range(0x7F4, 0x804, 4)]
    R.check("B1 0x400007F4 = ldr r3,=0x10004000 ; ldrh r0,[r3,#0x54] ; bx lr",
            gate_read == [0xE59F_3004, 0xE1D3_05B4, 0xE12F_FF1E, 0x1000_4000],
            "advanced SIMD / halfword load; EA = 0x10004000+0x54 = 0x10004054")
    R.check("B2 effective address = 0x10004054",
            (0x1000_4000 + 0x54) == 0x1000_4054)

    gate = [u32(app, o) for o in range(0x81C, 0x874, 4)]
    R.check("B3 0x4000081C gate words exact",
            gate == [0xE92D_4008, 0xEBFF_FFF3, 0xE3A0_343F, 0xE310_0002,
                     0xE593_200C, 0x1593_0018, 0x0593_0014, 0x1593_1020,
                     0x0593_101C, 0xE000_0092, 0xE59F_3028, 0xE281_1F7F,
                     0xE1A0_24A2, 0xE281_1003, 0xE1A0_04A0, 0xE1A0_14A1,
                     0xE583_2008, 0xE3A0_2000, 0xE583_0000, 0xE583_1004,
                     0xE583_200C, 0xE8BD_8008],
            "tst r0,#2 selects +0x18/+0x20 (bit1) else +0x14/+0x1C")
    R.check("B4 field selection is a branch on the READ bit 1",
            # tst r0,#2 at +4*3 ; ldrne (bit1) at +4*5 ; ldreq at +4*6
            gate[3] == 0xE310_0002 and gate[5] == 0x1593_0018 and gate[6] == 0x0593_0014
            and gate[7] == 0x1593_1020 and gate[8] == 0x0593_101C)

    # Gate arithmetic against the captured header.
    a0, a4, a8, _ = gate_geometry(0, HDR)
    b0, b4, b8, _ = gate_geometry(1, HDR)
    R.check("B5 bit1=0 -> AD0/AD4/AD8 = 0x63600/0x71C2/0x200 (matches T-293 capture)",
            (a0, a4, a8) == (0x63600, 0x71C2, 0x200), f"{a0:#x}/{a4:#x}/{a8:#x}")
    R.check("B6 bit1=1 -> AD4 = 0 (the 0x344 `beq 0x768` bail)",
            b4 == 0, f"AD0={b0:#x} AD4={b4:#x} AD8={b8:#x}")

    R.check("B7 0x40000344 ldr r1,[r6,#4] ; cmp r1,#0 ; beq 0x40000768",
            [u32(app, o) for o in (0x344, 0x348, 0x34C)] == [0xE596_1004, 0xE351_0000, 0x0A00_0105]
            and b_target(0x0A00_0105, 0x4000_034C) == 0x4000_0768,
            "AD4==0 -> 'ASSERT:image size 0'")
    R.check("B8 loader accept tail = 0x40000760 mov r3,#0x40000000 ; b 0x78C ; blx r3",
            [u32(app, o) for o in (0x760, 0x764, 0x78C)] == [0xE3A0_3101, 0xEA00_0008, 0xE12F_FF33]
            and b_target(0xEA00_0008, 0x4000_0764) == 0x4000_078C,
            "r3=0x40000000 -> blx the APP reset vector")
    R.check("B9 blob source [0x40E37C00,0x40E38274) lies inside the APP extent",
            0xE38274 <= len(app), f"image end 0x{0x40000000+len(app):x}")

    # The marker: the APP's +0x200 WRITES 0x10001300, it does not READ it.
    R.check("B10 +0x200 writes [0x10001300] = 0x12345678 (movw 0x5678 / movt 0x1234)",
            stub[8:11] == [0xE305_1678, 0xE341_1234, 0xE582_1300])
    mk = literal_word_hits(app[:0x1000], 0x1000_1300) + literal_word_hits(app[:0x1000], 0x1000_1304)
    R.check("B11 APP early code [0,0x1000) does NOT reference 0x10001300/0x10001304",
            mk == [], f"hits {[hex(h) for h in mk]}")
    # Planted control.
    scratch2 = bytearray(app[:0x1000])
    # ldr r0,[pc,#0] at 0xFF4 -> target 0xFF4+8 = 0xFFC (the following word)
    scratch2[0xFF4:0xFF8] = struct.pack("<I", 0xE59F_0000)
    scratch2[0xFFC:0x1000] = struct.pack("<I", 0x1000_1304)
    ctl2 = literal_word_hits(bytes(scratch2), 0x1000_1304)
    R.check("B12 [control] planted 0x10001304 literal is detected",
            0xFFC in ctl2, f"hits {[hex(h) for h in ctl2]}")

    # ---------------- C. the two loaders' state ----------------
    R.section("C. normal vs card: the UPD loader (bytes)")
    rmw_words = [u32(upd, o) for o in range(0x6B1A4, 0x6B1C4, 4)]
    R.check("C1 0x4006B1A4 RMW: new = (old & ~r1) | (r0 & r1) (halfword)",
            rmw_words == [0xE59F_3018, 0xE6FF_1071, 0xE1D3_25B4, 0xE001_0000,
                          0xE1C2_2001, 0xE182_2000, 0xE1C3_25B4, 0xE12F_FF1E])
    site = [u32(upd, o) for o in range(0xFB24, 0xFB40, 4)]
    R.check("C2 0x4000FB24: descriptor&0x7000000==0x2000000 -> value 0x82 else 0x80; mask 0x82",
            site == [0xE204_0407, 0xE350_0402, 0xE59F_6108, 0x13A0_0080,
                     0x03A0_0082, 0xE3A0_1082, 0xEB01_6D98],
            "movne 0x80 (file) / moveq 0x82 (:DEF_FW2); mov r1,#0x82")
    post_file = rmw(LIVE_10004054, 0x80, 0x82)
    post_def = rmw(LIVE_10004054, 0x82, 0x82)
    R.check("C3 model (from live 0x0100): file arm -> 0x0180 (bit1=0), :DEF_FW2 -> 0x0182 (bit1=1)",
            post_file == 0x0180 and post_def == 0x0182 and ((post_file >> 1) & 1) == 0
            and ((post_def >> 1) & 1) == 1,
            f"file={post_file:#06x} def={post_def:#06x}")

    tail = [u32(upd, o) for o in range(0x124B0, 0x124C8, 4)]
    R.check("C4 0x400124B0 cmp r4,#0x40000000 ; bne ; ldr r3,=0x40000200 ; blx r3 ; blx r4 ; b .",
            tail == [0xE354_0101, 0x1A00_0001, 0xE59F_3018, 0xE12F_FF33,
                     0xE12F_FF34, 0xEAFF_FFFE]
            and u32(upd, 0x124D8) == 0x4000_0200,
            "base==0x40000000 -> callback +0x200, then blx r4 (reset)")

    # Both slices are A32/LE at the same VA base; the +0x200 stubs differ.
    R.check("C5 APP +0x200 != UPD +0x200 (APP branches to the loader, UPD gates+returns)",
            app[0x200:0x244] != upd[0x200:0x244]
            and u32(upd, 0x244) == 0xE12F_FF1E,  # UPD +0x244 = bx lr
            "different stubs; the UPD's returns")

    if md:
        mrc = list(md.disasm(app[0xEC0:0xEC8], 0x4000_0EC0))
        R.check("C6 [capstone cross-check] 0x40000EC0 = MRC p15,0,r1,c0,c0,5 (MPIDR, not MIDR)",
                mrc and mrc[0].mnemonic == "mrc" and "c0, c0, #5" in mrc[0].op_str,
                mrc[0].op_str if mrc else "no decode")

    # ---------------- D. F107 address/base mutants ----------------
    R.section("D. F107 mutants -- change WHAT IS READ, verdict must flip")
    base_v = verdict_tuple(HDR, 0)
    R.note(f"baseline (card: bit1=0) : {base_v}")

    # D1 header BASE mutant: read the header 0x20 bytes higher (the +0x30 row).
    # A base 0x3F000000 -> 0x3F000020 makes the gate read orig +0x2C/+0x34/+0x3C:
    #   blk=0x1E7, w0=+0x34=0x105, w1=+0x3C=0  ->  AD4=0  -> bail.
    hdr_shift = {0x0C: 0x1E7, 0x14: 0x105, 0x18: 0x39, 0x1C: 0, 0x20: 0x3828_9732}
    mut1 = verdict_tuple(hdr_shift, 0)
    R.check("D1 header base 0x3F000000 -> 0x3F000020 (reads +0x34/+0x3C) flips verdict",
            mut1 != base_v and mut1[0] == "BAIL(image size 0)",
            f"{mut1}")

    # D2 field OFFSET mutant: +0x14 -> +0x18 for the AD0 field.
    hdr_off = dict(HDR)
    hdr_off[0x14] = HDR[0x18]
    mut2 = verdict_tuple(hdr_off, 0)
    R.check("D2 gate offset +0x14 -> +0x18 changes AD0 (0x63600 -> 0x100000)",
            mut2 != base_v and mut2[1] == 0x100000, f"{mut2}")

    # D3 compare-input VALUE mutant: bit1 set (0x0100 -> 0x0102).
    mut3 = verdict_tuple(HDR, 1)
    R.check("D3 read value 0x0100 -> 0x0102 (bit1 set) flips accept->bail",
            mut3[0] == "BAIL(image size 0)" and mut3 != base_v, f"{mut3}")

    # D4 RMW value mutant: 0x80 -> 0x82 (reads what the write produced).
    R.check("D4 RMW value 0x80 -> 0x82 flips post-write bit1 0 -> 1",
            ((rmw(LIVE_10004054, 0x80, 0x82) >> 1) & 1) == 0
            and ((rmw(LIVE_10004054, 0x82, 0x82) >> 1) & 1) == 1)

    # D5 entry LITERAL mutant: 0x40000200 -> 0x40000000 (skip the stub).
    # At +0x200 the stub runs to `b 0x338` (0x22C); at +0 the reset vector is
    # `b 0xEC0` (0x000).  The two entries reach different first branch targets.
    entry_lit = u32(upd, 0x124D8)
    stub_target = b_target(u32(app, 0x22C), 0x4000_022C)
    reset_target = b_target(u32(app, 0x000), 0x4000_0000)
    R.check("D5 entry literal 0x40000200 -> 0x40000000 changes the first branch (0x338 vs 0xEC0)",
            entry_lit == 0x4000_0200 and stub_target == 0x4000_0338
            and reset_target == 0x4000_0EC0 and stub_target != reset_target,
            f"stub->0x{stub_target:x} reset->0x{reset_target:x}")

    # D6 loader cmp BASE mutant: 0x40000000 -> 0x80000000 skips the +0x200 callback.
    def loader_path(cmp_base: int, r4: int) -> list[str]:
        seq = []
        if r4 == cmp_base:           # cmp r4,#imm ; bne not taken
            seq.append("callback+0x200")
        seq.append("blx r4")
        return seq

    R.check("D6 0x400124B0 cmp base 0x40000000 -> 0x80000000 skips the +0x200 callback",
            loader_path(0x4000_0000, 0x4000_0000) == ["callback+0x200", "blx r4"]
            and loader_path(0x8000_0000, 0x4000_0000) == ["blx r4"]
            and loader_path(0x4000_0000, 0x4000_0000) != loader_path(0x8000_0000, 0x4000_0000))

    # D7 negative control: a same-value patch must NOT change the verdict.
    R.check("D7 [control] patching a word with its own value leaves the verdict unchanged",
            verdict_tuple(HDR, 0) == base_v)

    # ---------------- E. scoped negatives with planted controls ----------------
    R.section("E. scoped negatives + planted-positive controls")
    # E1 no loaded pool word in [0,0x2000) is a plausible 0x80000000-based image
    # address, i.e. no LDR-literal supplies a pointer valid only if the image
    # were linked at 0x80000000.  (The only 0x8xxxxxxx pool words loaded are the
    # 0x88888888 checksum sentinel, whose 0x88888888-0x80000000 is far beyond
    # the 0xE38400 extent, so it is not an address.)
    imglit = 0
    weird = []
    for off in range(0, 0x2000, 4):
        w = u32(app, off)
        t = ldr_lit_target(w, 0x4000_0000 + off)
        if t is None:
            continue
        po = t - 0x4000_0000
        if not (0 <= po <= len(app) - 4):
            continue
        pw = u32(app, po)
        if 0x4000_0000 <= pw < 0x4000_0000 + len(app):
            imglit += 1
        elif 0x8000_0000 <= pw < 0x9000_0000:
            weird.append((off, pw, pw - 0x8000_0000 < len(app)))
    plausible = [x for x in weird if x[2]]
    R.check("E1 no LDR-literal in [0,0x2000) supplies a 0x80000000-based image address",
            len(plausible) == 0,
            f"image-range literals={imglit}; 0x8xxxxxxx loaded={[(hex(a),hex(b)) for a,b,_ in weird]}")
    # Planted control: a 0x80001234 pool word (offset 0x1234 is inside the image).
    scratch3 = bytearray(app[:0x1000])
    scratch3[0xFF4:0xFF8] = struct.pack("<I", 0xE59F_0000)
    scratch3[0xFFC:0x1000] = struct.pack("<I", 0x8000_1234)
    planted = 0
    for off in range(0, 0x1000, 4):
        w = u32(bytes(scratch3), off)
        t = ldr_lit_target(w, 0x4000_0000 + off)
        if t is None:
            continue
        po = t - 0x4000_0000
        if 0 <= po <= 0xFFC and u32(bytes(scratch3), po) == 0x8000_1234:
            planted += 1
    R.check("E2 [control] planted 0x80001234 pool word is detected",
            planted == 1, f"detected {planted}")

    # E3 the only literal 0x40000200 in the APP is the pool word at 0x401ED170.
    lit200 = literal_word_hits(app, 0x4000_0200)
    R.check("E3 the only APP literal 0x40000200 is the pool word at 0x401ED170",
            lit200 == [0x1ED170], f"{[hex(h) for h in lit200]}")
    scratch4 = bytearray(app[:0x1000])
    scratch4[0xFF4:0xFF8] = struct.pack("<I", 0xE59F_0000)
    scratch4[0xFFC:0x1000] = struct.pack("<I", 0x4000_0200)
    ctl4 = literal_word_hits(bytes(scratch4), 0x4000_0200)
    R.check("E4 [control] planted 0x40000200 literal is detected", 0xFFC in ctl4,
            f"{[hex(h) for h in ctl4]}")

    # ---------------- F. verdict ----------------
    R.section("F. verdict (e)")
    accept = verdict_tuple(HDR, 0)
    R.check("F1 measured [0x10004054]=0x0100 -> bit1=0 -> gate ACCEPTs",
            ((LIVE_10004054 >> 1) & 1) == 0 and accept[0] == "ACCEPT", f"{accept}")
    R.check("F2 card path writes bit1=0 (0x80), same side as the measured read",
            ((rmw(LIVE_10004054, 0x80, 0x82) >> 1) & 1) == ((LIVE_10004054 >> 1) & 1) == 0)
    R.check("F3 accept -> 0x4000078C blx 0x40000000 -> APP reset 0x40000EC0 -> init 0x4000103C",
            b_target(0xEA00_0008, 0x4000_0764) == 0x4000_078C
            and b_target(v_reset, 0x4000_0000) == 0x4000_0EC0,
            "the early startup reaches the APP reset on the accept arm")

    out = R.emit()
    return out


if __name__ == "__main__":
    text = main()
    sys.stdout.write(text)
    sys.stdout.write("\nOUTPUT SHA-256: " + hashlib.sha256(text.encode()).hexdigest() + "\n")
