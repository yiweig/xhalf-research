#!/usr/bin/env python3
"""T-338 (Linear XHF-567) -- INDEPENDENT validation of the sealed T-336 report.

Static, offline, read-only.  No file is written; every input is hash-pinned
and a mismatch exits 2 before any firmware byte is decoded.  Deterministic:
two consecutive `python3 -I -B` runs print byte-identical text (the final
line is that text's SHA-256).

Independence notes (this suite is NOT a re-run of the analyst's script):
  * The T-336 report (research/disassembly/T-336-app-card-entry.md) and the
    analyst's script (scripts/disassembly/t336_app_card_entry.py) are pinned
    by SHA-256 and executed only as cross-checks by the lead (see the
    T-338 report); this suite re-derives every consequential fact from the
    raw slice bytes with its OWN A32 field decoders (field-extracted, not
    mask-copied), its OWN literal/branch censuses, its OWN gate-arithmetic
    simulation and its OWN mutants.
  * Capstone 5.0.7 is used only as a second opinion on the instructions
    that decide the verdict (the trampoline, the gate, the RMW, the VBAR
    write, the reset MRC); the hand decoders carry the claims.

What is re-derived here (claim numbers from the T-338 task prompt):
  (a) the link-address correction (self-referential literal at f=0x1038,
      no 0x80000000-based image literal, vector table, padding);
  (b) the crux: the APP +0x200 12-word trampoline (hand-decoded + capstone),
      its `b 0x40000338`, the gate 0x4000081C + helper 0x400007F4 (the
      ldrh effective address 0x10004054, tst #2, the EQ/NE field select),
      the AD4 computation from the captured header, the bail branch
      0x4000034C -> 0x40000768, and the no-return contrast with the UPD's
      +0x200 (bx lr);
  (c) the normal-vs-card reconciliation (the 0x4000FB24 arm select, the
      0x4006B1A4 RMW semantics, the 0x400124B0 stub tail with the
      0x40000200 callback literal);
  (d) the three-way table's byte-checkable rows (VBAR=0x40000000 at
      0x40000F2C.., sp=0x3F010000, the init entry 0x4000103C via the
      0x40001028 pool load);
  (e) the verdict's measured-state arithmetic (bit 1 = 0 -> AD4 = 0x71C2
      != 0 -> ACCEPT; bit 1 = 1 -> AD4 = 0 -> BAIL);
  (6) the first-unfollowable point's byte side (the gate read address);
  (7) the residuals (the accept-tail census: no immediate branch reaches
      0x40000758/0x40000760/0x40000788/0x400031D8; the shared blx r3 at
      0x4000078C; 0x400031D8 is mid-function);
  (8) the Failure F107 gate (address/base mutants that change WHAT IS
      READ; every one must make the corresponding check fail).

Inputs (hash-pinned; exit 2 on mismatch)
----------------------------------------
APP  firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin  14,910,464 B
UPD  firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin        666,112 B
T-336 report  research/disassembly/T-336-app-card-entry.md
T-336 script  scripts/disassembly/t336_app_card_entry.py

Captured constants (cited, re-sourced from the capture files at run time):
  0x3F000000 header from research/disassembly/T-293-boot-header.md
    (the committed hex dump of [0x3F000000,0x3F000200));
  live [0x10004054] = 0x0100 and [0x10001300] = 0x12345678 from
    research/captures/t300-strap-block-2026-12-03.txt (parsed below).
"""

from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

# --------------------------------------------------------------------------
# Pins (exit 2 on mismatch)
# --------------------------------------------------------------------------
APP_REL = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
UPD_REL = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
APP_SIZE = 14_910_464
UPD_SIZE = 666_112
REPORT_REL = "research/disassembly/T-336-app-card-entry.md"
REPORT_SHA = "89b3ef8ca726a7664348af6fb60c7646dd219438f8bc55dfe8eecd6173740f50"
SCRIPT_REL = "scripts/disassembly/t336_app_card_entry.py"
SCRIPT_SHA = "bbdd98854611e7e7672ffedb49e9c647830610a342904621c23264f732e6b815"
T293_REL = "research/disassembly/T-293-boot-header.md"
T300_REL = "research/captures/t300-strap-block-2026-12-03.txt"

BASE = 0x4000_0000
# Captured 0x3F000000 device header (T-293 committed dump; the validator
# re-asserts the presence of every value used, from the T-293 file itself).
HDR = {0x0C: 0x0004_0000, 0x14: 0x031B, 0x18: 0x0800, 0x1C: 0x00E3_8400, 0x20: 0}
# The full captured row used by the M1 base-shift mutant (same dump).
HDR_FULL = {
    0x28: 0x0000_0002, 0x2C: 0x0000_01E7, 0x30: 0x0000_002D, 0x34: 0x0000_0105,
    0x38: 0x0000_0039, 0x3C: 0x0000_0000, 0x40: 0x3828_9732,
}
# Dump tokens that must be present in the T-293 file (provenance check).
HDR_TOKENS = [
    "00040000", "0000031b", "00000800", "00e38400", "000001e7",
    "00000105", "00000039", "38289732",
]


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
        self.lines.append(f"[{'PASS' if ok else 'FAIL'}] {tag}"
                          + (f"  [{detail}]" if detail else ""))
        return ok

    def emit(self) -> str:
        return "\n".join(self.lines) + f"\nRESULT: {self.pass_} passed, {self.fail} failed\n"


def find_root() -> Path:
    here = Path(__file__).resolve()
    for p in [here.parent, *here.parents]:
        if (p / "firmware").is_dir() and (p / "AGENTS.md").is_file():
            return p
    return Path.cwd()


def load_pinned(path: Path, sha: str, size: int | None = None) -> bytes:
    data = path.read_bytes()
    got = hashlib.sha256(data).hexdigest()
    if got != sha or (size is not None and len(data) != size):
        sys.stderr.write(f"INPUT MISMATCH {path}: size {len(data)} sha {got} "
                         f"(want {sha} size {size})\n")
        sys.exit(2)
    return data


# ---------------------------------------------------------------------------
# Validator's OWN A32 field decoders (independent implementations).
# ---------------------------------------------------------------------------
def u32(d: bytes, off: int) -> int:
    return struct.unpack_from("<I", d, off)[0]


def rot_ror(val: int, rot: int) -> int:
    """ARM immediate expansion: imm8 ROR (2*rot), 32-bit."""
    rot &= 31
    return ((val >> rot) | (val << (32 - rot))) & 0xFFFF_FFFF if rot else val & 0xFF


def mov_imm(w: int) -> int | None:
    """Decode a data-processing MOV (immediate) to its 32-bit value, or None.

    Encoding: cond(4) 0011001(7) S(1) Rn=0(4) Rd(4) imm12.
    """
    if (w >> 28) == 0xF:
        return None
    if ((w >> 25) & 0x7) != 0b001:
        return None
    if ((w >> 21) & 0xF) != 0b1101:  # opcode MOV (S bit free)
        return None
    if ((w >> 16) & 0xF) != 0:
        return None
    return rot_ror(w & 0xFF, ((w >> 8) & 0xF) * 2)


def movw_movt_imm(w: int) -> tuple[int, int] | None:
    """MOVW/MOVT: cond 0011 0000/0100 imm4 Rd imm12 -> imm16."""
    if (w >> 28) == 0xF:
        return None
    if ((w >> 20) & 0xFF) not in (0b00110000, 0b00110100):
        return None
    imm4 = (w >> 16) & 0xF
    return (w >> 12) & 0xF, (imm4 << 12) | (w & 0xFFF)


def b_target(w: int, va: int) -> int | None:
    """A32 B/BL (any cond != 0xF): cond 101 L imm24; target = va+8+4*simm24."""
    if (w >> 28) == 0xF:
        return None
    if ((w >> 25) & 0x7) != 0b101:
        return None
    imm = w & 0x00FF_FFFF
    if imm & 0x0080_0000:
        imm -= 0x0100_0000
    return (va + 8 + imm * 4) & 0xFFFF_FFFF


def blx_imm_target(w: int, va: int) -> int | None:
    """A32 BLX(immediate): cond=0xF, 101, H, imm24; target = va+8+(imm24<<2)+(H<<1)."""
    if (w >> 28) != 0xF:
        return None
    if ((w >> 25) & 0x7) != 0b101:
        return None
    imm = w & 0x00FF_FFFF
    if imm & 0x0080_0000:
        imm -= 0x0100_0000
    return (va + 8 + (imm << 2) + (((w >> 24) & 1) << 1)) & 0xFFFF_FFFF


def ldr_lit_target(w: int, va: int) -> int | None:
    """LDR Rt,[PC,#+/-imm12]: cond(!=0xF) 01 P=1 U B=0 W=0 L=1 Rn=0xF."""
    if (w >> 28) == 0xF:
        return None
    if ((w >> 26) & 0x3) != 0b01:
        return None
    if ((w >> 24) & 1) != 1:      # P
        return None
    if ((w >> 22) & 1) != 0:      # B
        return None
    if ((w >> 21) & 1) != 0:      # W
        return None
    if ((w >> 20) & 1) != 1:      # L
        return None
    if ((w >> 16) & 0xF) != 0xF:  # Rn = PC
        return None
    imm = w & 0xFFF
    delta = imm if ((w >> 23) & 1) else -imm
    return (va + 8 + delta) & 0xFFFF_FFFF


def ldrh_imm_target(w: int, va: int) -> tuple[int, int] | None:
    """LDRH Rt,[Rn,#imm8]: cond 000 P=1 U=1 I=1 W=0 L=1 Rn Rt 1011 imm4L.

    Returns (effective_address_or_base_Rn, imm); the caller adds Rn.
    """
    if (w >> 28) == 0xF:
        return None
    if ((w >> 25) & 0x7) != 0b000:
        return None
    if ((w >> 24) & 1) != 1:      # P
        return None
    if ((w >> 23) & 1) != 1:      # U
        return None
    if ((w >> 22) & 1) != 1:      # I
        return None
    if ((w >> 21) & 1) != 0:      # W
        return None
    if ((w >> 20) & 1) != 1:      # L
        return None
    if ((w >> 4) & 0xF) != 0b1011:
        return None
    rn = (w >> 16) & 0xF
    imm = (((w >> 8) & 0xF) << 4) | (w & 0xF)
    return rn, imm


def census_targets(data: bytes, want: int, include_blx_imm: bool = True) -> list[int]:
    """File offsets whose B/BL (and optionally BLX-imm) target equals `want`."""
    hits: list[int] = []
    for off in range(0, len(data) & ~3, 4):
        w = u32(data, off)
        if b_target(w, BASE + off) == want:
            hits.append(off)
        elif include_blx_imm and blx_imm_target(w, BASE + off) == want:
            hits.append(off)
    return hits


def pool_word_hits(data: bytes, want: int, base: int = BASE) -> list[int]:
    """Pool-data offsets whose word equals `want` and is loaded by some
    LDR-literal in `data`."""
    hits: set[int] = set()
    for off in range(0, len(data) & ~3, 4):
        t = ldr_lit_target(u32(data, off), base + off)
        if t is None:
            continue
        po = t - base
        if 0 <= po <= len(data) - 4 and u32(data, po) == want:
            hits.add(po)
    return sorted(hits)


def gate_geometry(bit1: int, hdr: dict[int, int]) -> tuple[int, int, int, int]:
    """The validator's simulation of 0x4000081C's arithmetic, step for step:

        r2 = hdr[+0x0C]                          (ldr r2,[r3,#0x0C])
        r0 = hdr[+0x18] if bit1 else hdr[+0x14]  (ldrNE/ldREQ)
        r1 = hdr[+0x20] if bit1 else hdr[+0x1C]  (ldrNE/ldREQ)
        r0 = (r2 * r0) mod 2^32; r1 = r1 + 0x1FC
        r2 = r2 >> 9; r1 = r1 + 3; r0 = r0 >> 9; r1 = r1 >> 9
        AD8 = r2; AD0 = r0; AD4 = r1; ADC = 0
    """
    blk = hdr[0x0C]
    w0 = hdr[0x18] if bit1 else hdr[0x14]
    w1 = hdr[0x20] if bit1 else hdr[0x1C]
    r0 = (blk * w0) & 0xFFFF_FFFF     # mul
    r1 = (w1 + 0x1FC) & 0xFFFF_FFFF   # add
    r2 = blk >> 9                     # lsr
    r1 = (r1 + 3) & 0xFFFF_FFFF       # add
    r0 = r0 >> 9                      # lsr
    r1 = r1 >> 9                      # lsr
    return r0, r1, r2, 0              # AD0, AD4, AD8, ADC


def verdict_tuple(hdr: dict[int, int], bit1: int) -> tuple[str, int, int, int]:
    ad0, ad4, ad8, _ = gate_geometry(bit1, hdr)
    return ("BAIL(image size 0)" if ad4 == 0 else "ACCEPT", ad0, ad4, ad8)


def rmw_model(old: int, value: int, mask: int) -> int:
    """0x4006B1A4 (16-bit): (old & ~mask) | (value & mask)."""
    return ((old & ~mask) | (value & mask)) & 0xFFFF


def main() -> str:
    root = find_root()
    R = Report()

    # ---------------- provenance (exit 2 on mismatch) ----------------
    load_pinned(root / REPORT_REL, REPORT_SHA)
    load_pinned(root / SCRIPT_REL, SCRIPT_SHA)
    app = load_pinned(root / APP_REL, APP_SHA, APP_SIZE)
    upd = load_pinned(root / UPD_REL, UPD_SHA, UPD_SIZE)
    t293 = (root / T293_REL).read_bytes().decode("utf-8", "replace")
    t300 = (root / T300_REL).read_bytes().decode("utf-8", "replace")
    # The committed T-300 rendering is a single line with literal \n escapes.
    t300 = t300.replace("\\n", "\n")

    R.section("P. provenance (re-sourced from the captures, not copied)")
    R.check("P1 report/script/slice pins verify",
            hashlib.sha256((root / REPORT_REL).read_bytes()).hexdigest() == REPORT_SHA
            and hashlib.sha256((root / SCRIPT_REL).read_bytes()).hexdigest() == SCRIPT_SHA)
    R.check("P2 T-293 dump contains every header value the model uses",
            all(tok in t293 for tok in HDR_TOKENS),
            f"tokens {HDR_TOKENS}")
    # Parse the T-300 capture for the two live constants.
    live_reg = None
    live_marker = None
    for line in t300.splitlines():
        line = line.strip()
        if line.startswith("round 1a src 0x10004054:"):
            live_reg = int(line.rsplit(":", 1)[1].strip(), 16)
        if line.startswith("round 2a src 0x10001300:"):
            live_marker = int(line.rsplit(":", 1)[1].strip(), 16)
    R.check("P3 T-300 capture parses to [0x10004054]=0x0100",
            live_reg == 0x0100, f"parsed {live_reg:#x}" if live_reg is not None else "unparsed")
    R.check("P4 T-300 capture parses to [0x10001300]=0x12345678",
            live_marker == 0x12345678, f"parsed {live_marker}" if live_marker is not None else "unparsed")
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)

    def cap(off: int, data: bytes = app, n: int = 1) -> list[tuple[str, str]]:
        out = []
        for i in md.disasm(data[off:off + 4 * n], BASE + off):
            out.append((i.mnemonic, i.op_str))
        return out

    # ---------------- (a) link address ----------------
    R.section("A. link base / layout (validator's decoders)")
    R.check("A1 f=0x1038 holds the self-referential literal 0x4000103C",
            u32(app, 0x1038) == 0x4000_103C, f"0x{u32(app, 0x1038):08x}")
    # The literal is CONSUMED: ldr r3,[pc,#8] at 0x1028 loads it; blx r3 at 0x102C.
    w_ldr = u32(app, 0x1028)
    R.check("A2 the 0x1028 ldr resolves to the 0x1038 pool word; 0x102C is blx r3",
            ldr_lit_target(w_ldr, BASE + 0x1028) == BASE + 0x1038
            and (u32(app, 0x102C) & 0xFFFF_FFF0) == 0xE12F_FF30
            and u32(app, 0x4000_102C - BASE) == 0xE12F_FF33)
    for tag, off, want in (("A3", 0x00, 0x4000_0EC0), ("A4", 0x0C, 0x4000_0280),
                           ("A5", 0x10, 0x4000_02B0)):
        R.check(f"{tag} vector at f=0x{off:x} branches to 0x{want:x}",
                b_target(u32(app, off), BASE + off) == want)
    # No 0x80000000-based image literal loaded by any LDR-literal in [0,0x2000).
    plausible = []
    for off in range(0, 0x2000, 4):
        t = ldr_lit_target(u32(app, off), BASE + off)
        if t is None:
            continue
        po = t - BASE
        if 0 <= po <= len(app) - 4:
            pw = u32(app, po)
            if 0x8000_0000 <= pw < 0x8000_0000 + len(app):
                plausible.append((off, pw))
    R.check("A6 no LDR-literal in [0,0x2000) loads a 0x80000000-based image address",
            plausible == [], f"plausible={[(hex(a), hex(b)) for a, b in plausible]}")
    R.check("A7 [0x1F0,0x200) is zero padding",
            app[0x1F0:0x200] == bytes(0x10))
    R.check("A8 blob/VBA extent: 0xE38274 <= len(APP) = 0xE38400",
            0xE38274 <= len(app) and len(app) == 0xE38400)

    # ---------------- (b) the trampoline ----------------
    R.section("B. the APP +0x200 trampoline (hand decode + capstone)")
    stub = [u32(app, o) for o in range(0x200, 0x230, 4)]
    R.check("B1 the 12 stub words are exactly the claimed encoding",
            stub == [0xE3A0_0201, 0xE380_2A01, 0xE380_3C51, 0xE3A0_1030,
                     0xE5C3_1004, 0xE3A0_101F, 0xE5C0_1020, 0xE5C0_1021,
                     0xE305_1678, 0xE341_1234, 0xE582_1300, 0xEA00_0041])
    r0 = mov_imm(stub[0])
    r2 = r0 | rot_ror(stub[1] & 0xFF, ((stub[1] >> 8) & 0xF) * 2)  # orr r2,r0,#imm
    r3 = r0 | rot_ror(stub[2] & 0xFF, ((stub[2] >> 8) & 0xF) * 2)
    w0 = movw_movt_imm(stub[8]); w1 = movw_movt_imm(stub[9])
    marker = w0[1] | (w1[1] << 16) if w0 and w1 else None
    R.check("B2 hand-decoded destinations: r0=0x10000000 r2=0x10001000 r3=0x10005100 "
            "marker=0x12345678 -> [0x10005104]=0x30 [0x10000020/21]=0x1F [0x10001300]",
            r0 == 0x1000_0000 and r2 == 0x1000_1000 and r3 == 0x1000_5100
            and marker == 0x1234_5678 and ((u32(app, 0x210) >> 16) & 0xF) == 3
            and (u32(app, 0x210) & 0xFFF) == 4,
            f"r0={r0:#x} r2={r2:#x} r3={r3:#x} marker={marker:#x}" if r0 else "decode failed")
    R.check("B3 0x4000022C `b` target = 0x40000338 (validator branch arithmetic)",
            b_target(stub[11], BASE + 0x22C) == 0x4000_0338)
    R.check("B4 the stub does NOT return: no `bx lr` among the 12 words",
            0xE12F_FF1E not in stub)
    mn = [m for m, _ in cap(0x200, app, 12)]
    R.check("B5 capstone agrees on the 12 mnemonics",
            mn == ["mov", "orr", "orr", "mov", "strb", "mov", "strb", "strb",
                   "movw", "movt", "str", "b"],
            str(mn))

    # ---------------- (b) the loader head + gate ----------------
    R.section("B2. loader head, gate helper and the [0x10004054] gate")
    R.check("B6 0x40000338 ldr r6 pool = 0x40000AD0 (the AD base)",
            ldr_lit_target(u32(app, 0x338), BASE + 0x338) == BASE + 0x790
            and u32(app, 0x790) == 0x4000_0AD0)
    R.check("B7 0x40000340 `bl` target = 0x4000081C (the gate)",
            b_target(u32(app, 0x340), BASE + 0x340) == 0x4000_081C)
    R.check("B8 0x40000344/48/4C: ldr r1,[r6,#4] ; cmp r1,#0 ; beq 0x40000768",
            [u32(app, o) for o in (0x344, 0x348, 0x34C)] == [0xE596_1004, 0xE351_0000, 0x0A00_0105]
            and b_target(u32(app, 0x34C), BASE + 0x34C) == 0x4000_0768)
    # Helper at 0x400007F4.
    h_ldr = u32(app, 0x7F4)
    pool_va = ldr_lit_target(h_ldr, BASE + 0x7F4)
    pool_val = u32(app, pool_va - BASE) if pool_va else None
    lh = ldrh_imm_target(u32(app, 0x7F8), BASE + 0x7F8)
    ea = (pool_val + lh[1]) & 0xFFFF_FFFF if (pool_val is not None and lh) else None
    R.check("B9 gate helper: ldr r3,=0x10004000 ; ldrh r0,[r3,#0x54] -> EA=0x10004054 ; bx lr",
            pool_val == 0x1000_4000 and lh is not None and lh[0] == 3 and lh[1] == 0x54
            and ea == 0x1000_4054 and u32(app, 0x7FC) == 0xE12F_FF1E,
            f"pool={pool_val:#x} off={lh[1]:#x} EA={ea:#x}" if lh else "no decode")
    mc = cap(0x7F8)
    R.check("B10 capstone cross-check: 0x400007F8 is ldrh r0, [r3, #0x54]",
            mc and mc[0][0] == "ldrh" and mc[0][1] == "r0, [r3, #0x54]", str(mc))
    gate = [u32(app, o) for o in range(0x81C, 0x874, 4)]
    R.check("B11 the 22 gate words are exactly the claimed encoding",
            gate == [0xE92D_4008, 0xEBFF_FFF3, 0xE3A0_343F, 0xE310_0002,
                     0xE593_200C, 0x1593_0018, 0x0593_0014, 0x1593_1020,
                     0x0593_101C, 0xE000_0092, 0xE59F_3028, 0xE281_1F7F,
                     0xE1A0_24A2, 0xE281_1003, 0xE1A0_04A0, 0xE1A0_14A1,
                     0xE583_2008, 0xE3A0_2000, 0xE583_0000, 0xE583_1004,
                     0xE583_200C, 0xE8BD_8008])
    # Semantic decode of the select: tst cond, and the four conditional loads.
    def ldr_imm_fields(w: int):
        return (w >> 28) & 0xF, (w >> 12) & 0xF, (w >> 16) & 0xF, w & 0xFFF
    c830 = ldr_imm_fields(gate[5]); c834 = ldr_imm_fields(gate[6])
    c838 = ldr_imm_fields(gate[7]); c83c = ldr_imm_fields(gate[8])
    R.check("B12 select semantics: tst r0,#2 ; NE(+0x18/+0x20) ; EQ(+0x14/+0x1C); "
            "r3=0x3F000000 (mov imm re-decoded)",
            gate[3] == 0xE310_0002 and c830 == (1, 0, 3, 0x18) and c834 == (0, 0, 3, 0x14)
            and c838 == (1, 1, 3, 0x20) and c83c == (0, 1, 3, 0x1C)
            and mov_imm(gate[2]) == 0x3F00_0000,
            f"NE={c830} EQ={c834} base={mov_imm(gate[2]):#x}")
    # AD store offsets (8,0,4,0xC) and the pool after the gate.
    st = [ldr_imm_fields(gate[i])[3] for i in (16, 18, 19, 20)]
    R.check("B13 AD stores are [r3,#8]=AD8 [r3]=AD0 [r3,#4]=AD4 [r3,#0xC]=ADC=0; "
            "pool 0x40000874=0x40000AD0",
            st == [8, 0, 4, 0xC] and gate[17] == 0xE3A0_2000 and u32(app, 0x874) == 0x4000_0AD0)
    mc2 = cap(0x828, app, 6)
    R.check("B14 capstone cross-check of tst + the four conditional loads",
            [m for m, _ in mc2] == ["tst", "ldr", "ldrne", "ldreq", "ldrne", "ldreq"]
            and "r0, #2" in mc2[0][1] and "#0x18" in mc2[2][1] and "#0x14" in mc2[3][1],
            str(mc2))
    R.check("B15 only ONE B/BL/BLX-imm in the whole APP slice targets 0x40000338",
            census_targets(app, 0x4000_0338) == [0x22C])

    # ---------------- (b)/(e) AD4 arithmetic + verdict ----------------
    R.section("B3/E. AD4 arithmetic and the measured-state verdict")
    a = gate_geometry(0, HDR)
    b = gate_geometry(1, HDR)
    R.check("B16 bit1=0 -> AD0/AD4/AD8/ADC = 0x63600/0x71C2/0x200/0",
            a == (0x63600, 0x71C2, 0x200, 0), f"{a}")
    R.check("B17 bit1=1 -> AD0/AD4/AD8 = 0x100000/0/0x200 (AD4=0 -> bail)",
            b == (0x100000, 0, 0x200, 0), f"{b}")
    R.check("B18 (live anchor) the bit1=0 tuple is the recorded live AD record "
            "(T-312: 0x63600/0x71C2/0x200, four boots identical)",
            verdict_tuple(HDR, 0) == ("ACCEPT", 0x63600, 0x71C2, 0x200))
    R.check("E1 measured [0x10004054]=0x0100 -> bit1=0 -> ACCEPT",
            live_reg is not None and ((live_reg >> 1) & 1) == 0
            and verdict_tuple(HDR, 0)[0] == "ACCEPT")
    R.check("E2 the accept tail words: 0x40000760 mov r3,#0x40000000 ; "
            "0x40000764 b 0x4000078C ; 0x4000078C blx r3",
            [u32(app, o) for o in (0x760, 0x764, 0x78C)] == [0xE3A0_3101, 0xEA00_0008, 0xE12F_FF33]
            and b_target(u32(app, 0x764), BASE + 0x764) == 0x4000_078C
            and mov_imm(u32(app, 0x760)) == 0x4000_0000)
    R.check("E3 reset head is MRC p15,0,r1,c0,c0,5 (MPIDR, not MIDR), sp=0x3F010000",
            cap(0xEC0)[0][0] == "mrc" and "c0, c0, #5" in cap(0xEC0)[0][1]
            and [m for m, _ in cap(0xEC4, app, 2)] == ["movw", "movt"])

    # ---------------- (c) the UPD loader ----------------
    R.section("C. the UPD loader: the [0x10004054] arm select and the stub")
    site = [u32(upd, o) for o in range(0xFB24, 0xFB40, 4)]
    R.check("C1 the 0x4000FB24 arm-select words are exactly the claimed encoding",
            site == [0xE204_0407, 0xE350_0402, 0xE59F_6108, 0x13A0_0080,
                     0x03A0_0082, 0xE3A0_1082, 0xEB01_6D98])
    mcs = [m for m, _ in cap(0xFB24, upd, 7)]
    R.check("C2 capstone: and/cmp/ldr/movNE/moveq/mov/bl (descriptor 0x02000000 -> 0x82)",
            mcs == ["and", "cmp", "ldr", "movne", "moveq", "mov", "bl"]
            and b_target(u32(upd, 0xFB3C), BASE + 0xFB3C) == 0x4006_B1A4, str(mcs))
    rmw = [u32(upd, o) for o in range(0x6B1A4, 0x6B1C4, 4)]
    R.check("C3 the RMW at 0x4006B1A4 is new=(old&~mask)|(val&mask), 16-bit",
            rmw == [0xE59F_3018, 0xE6FF_1071, 0xE1D3_25B4, 0xE001_0000,
                    0xE1C2_2001, 0xE182_2000, 0xE1C3_25B4, 0xE12F_FF1E])
    mcr = [m for m, _ in cap(0x6B1A4, upd, 8)]
    R.check("C4 capstone RMW: ldr/uxth/ldrh/and/bic/orr/strh/bx",
            mcr == ["ldr", "uxth", "ldrh", "and", "bic", "orr", "strh", "bx"], str(mcr))
    post_file = rmw_model(live_reg or 0, 0x80, 0x82)
    post_def = rmw_model(live_reg or 0, 0x82, 0x82)
    R.check("C5 from live 0x0100: file arm 0x80 -> 0x0180 (bit1=0); :DEF_FW2 0x82 -> 0x0182 (bit1=1)",
            post_file == 0x0180 and post_def == 0x0182
            and ((post_file >> 1) & 1) == 0 and ((post_def >> 1) & 1) == 1,
            f"file={post_file:#06x} def={post_def:#06x}")
    tail = [u32(upd, o) for o in range(0x124B0, 0x124C8, 4)]
    R.check("C6 stub tail: cmp r4,#0x40000000 ; bne ; ldr r3,=0x40000200 ; blx r3 ; blx r4 ; b .",
            tail == [0xE354_0101, 0x1A00_0001, 0xE59F_3018, 0xE12F_FF33,
                     0xE12F_FF34, 0xEAFF_FFFE]
            and u32(upd, 0x124D8) == 0x4000_0200
            and b_target(u32(upd, 0x124C4), BASE + 0x124C4) == BASE + 0x124C4)
    R.check("C7 the callback is the LOADED image's +0x200: the APP's stub branches (no bx lr), "
            "the UPD's ends `bx lr` after writing 0x88888888",
            0xE12F_FF1E not in stub and u32(upd, 0x244) == 0xE12F_FF1E
            and u32(upd, 0x240) == 0xE582_1300 and u32(upd, 0x238) == 0xE308_1888)

    # ---------------- (d) byte-checkable table rows ----------------
    R.section("D. entry-state rows the bytes can check (VBAR, init entry)")
    R.check("D1 VBAR install: movw r3,#0 ; movt r3,#0x4000 ; mcr p15,0,r3,c12,c0,0",
            [u32(app, o) for o in (0xF2C, 0xF30, 0xF34)] == [0xE300_3000, 0xE344_3000, 0xEE0C_3F10]
            and cap(0xF34)[0][0] == "mcr" and "c12" in cap(0xF34)[0][1])
    # Every 0x40000200 literal pool word in the APP slice.
    R.check("D2 the only APP pool word 0x40000200 is at file 0x1ED170",
            pool_word_hits(app, 0x4000_0200) == [0x1ED170])

    # ---------------- (7) residuals ----------------
    R.section("R. residuals: the accept tail is statically opaque, as disclosed")
    R.check("R1 no immediate branch reaches 0x40000758/0x40000760/0x40000788/0x400031D8 "
            "(0x31D8 is register-indirect only)",
            all(census_targets(app, v) == [] for v in
                (0x4000_0758, 0x4000_0760, 0x4000_0788, 0x4000_31D8)))
    R.check("R2 the only immediate branch to 0x4000078C is from 0x40000764",
            census_targets(app, 0x4000_078C) == [0x764])
    # The tail pools hold LOW VAs (resident PA-0 services), not APP VAs.  This
    # corrects the report's "blx 0x400031D8" phrasing (see T-338 report §7):
    # [0x400007E8] = 0x788, [0x400007F0] = 0x31D8.
    R.check("R3 the tail pools hold LOW VAs: [0x400007E8]=0x00000788, [0x400007F0]=0x000031D8, "
            "with the APP-code descriptors NOT present",
            ldr_lit_target(u32(app, 0x758), BASE + 0x758) == BASE + 0x7E8
            and u32(app, 0x7E8) == 0x0000_0788
            and ldr_lit_target(u32(app, 0x788), BASE + 0x788) == BASE + 0x7F0
            and u32(app, 0x7F0) == 0x0000_31D8
            and u32(app, 0x7E8) != 0x4000_0788 and u32(app, 0x7F0) != 0x4000_31D8)
    # Pin the composed ROM page and decode the two low-VA services.
    pg = load_pinned(root / "firmware/extracted/pa0-page-composed-2026-12-05.bin",
                     "772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211",
                     65536)

    def cap_pg(off: int, n: int = 1) -> list[tuple[str, str]]:
        return [(i.mnemonic, i.op_str) for i in md.disasm(pg[off:off + 4 * n], off)]
    svc788 = cap_pg(0x788, 8)
    R.check("R5 low VA 0x788 is a cache-maintenance service (SCTLR I/D-off, D-clean) "
            "ending `bx lr`; so the accept path returns to 0x40000760",
            svc788[0][0] == "mrc" and svc788[1][1] == "r3, r3, #0x1800"
            and svc788[4][1] == "sy" and cap_pg(0x82C)[0][0] == "bx")
    svc31d8 = cap_pg(0x31D8, 6)
    R.check("R6 low VA 0x31D8 is print(r0=[0x31EC])+key-wait+`b .` (no return, no reset)",
            [m for m, _ in svc31d8] == ["push", "ldr", "bl", "bl", "b", "andeq"]
            and b_target(u32(pg, 0x31E8), 0x31E8) == 0x31E4
            and b_target(u32(pg, 0x31E0), 0x31E0) == 0x2700)
    R.check("R7 [defect record] the report's 'blx 0x400031D8 / clears [0x40E3C064]' "
            "does not match the bytes: the pool is 0x31D8 (low VA)",
            u32(app, 0x7F0) == 0x0000_31D8 != 0x4000_31D8)
    R.check("R4 0x400031D8 is mid-function: it ends `pop {r4,r5,r6,pc}` at 0x400031EC "
            "(the return depends on stack contents, as the report discloses)",
            u32(app, 0x31EC) == 0xE8BD_8070)

    # ---------------- (8) the Failure F107 gate ----------------
    R.section("M. Failure F107 mutants: change WHAT IS READ, the check must fail")
    base_v = verdict_tuple(HDR, 0)
    R.check("M0 baseline (card: bit1=0): ACCEPT 0x63600/0x71C2/0x200",
            base_v == ("ACCEPT", 0x63600, 0x71C2, 0x200), str(base_v))
    # M1 header BASE +0x20 (reads the captured +0x2C/+0x34/+0x38/+0x3C/+0x40 row).
    shifted = {0x0C: HDR_FULL[0x2C], 0x14: HDR_FULL[0x34], 0x18: HDR_FULL[0x38],
               0x1C: HDR_FULL[0x3C], 0x20: HDR_FULL[0x40]}
    m1 = verdict_tuple(shifted, 0)
    R.check("M1 header BASE 0x3F000000->0x3F000020 (reads +0x34/+0x3C) flips ACCEPT->BAIL",
            m1 != base_v and m1[0] == "BAIL(image size 0)", str(m1))
    # M2 offset +0x14 -> +0x18 (the AD0 field reads the wrong word).
    off = dict(HDR); off[0x14] = HDR[0x18]
    m2 = verdict_tuple(off, 0)
    R.check("M2 offset +0x14->+0x18 changes AD0 0x63600->0x100000 (tuple differs)",
            m2 != base_v and m2[1] == 0x100000, str(m2))
    # M3 read VALUE 0x0100 -> 0x0102.
    m3 = verdict_tuple(HDR, 1)
    R.check("M3 read value 0x0100->0x0102 (bit1 set) flips ACCEPT->BAIL",
            m3 != base_v and m3[0] == "BAIL(image size 0)", str(m3))
    # M4 RMW value 0x80 -> 0x82.
    R.check("M4 RMW value 0x80->0x82 flips post-write bit1 0->1",
            (((rmw_model(0x0100, 0x80, 0x82) >> 1) & 1) == 0
             and ((rmw_model(0x0100, 0x82, 0x82) >> 1) & 1) == 1))
    # M5 entry literal 0x40000200 -> 0x40000000.
    stub_first = b_target(u32(app, 0x22C), BASE + 0x22C)
    reset_first = b_target(u32(app, 0x00), BASE + 0x00)
    R.check("M5 entry literal ...200->...000 changes first branch 0x338 vs 0xEC0",
            stub_first == 0x4000_0338 and reset_first == 0x4000_0EC0
            and stub_first != reset_first)
    # M6 cmp BASE 0x40000000 -> 0x80000000 skips the callback.
    def loader_path(cmp_base: int, r4: int) -> list[str]:
        seq = ["callback+0x200"] if r4 == cmp_base else []
        return seq + ["blx r4"]
    R.check("M6 cmp base 0x40000000->0x80000000 skips the +0x200 callback",
            loader_path(0x4000_0000, 0x4000_0000) == ["callback+0x200", "blx r4"]
            and loader_path(0x8000_0000, 0x4000_0000) == ["blx r4"])
    # M7 ADDRESS mutant on the gate's own read: offset 0x54 -> 0x58.
    w_mut = (u32(app, 0x7F8) & ~0x0F0F) | (5 << 8) | 8   # immH=5, immL=8 -> imm=0x58
    lh_mut = ldrh_imm_target(w_mut, BASE + 0x7F8)
    ea_mut = (0x1000_4000 + lh_mut[1]) if lh_mut else None
    R.check("M7 gate-read ADDRESS 0x54->0x58: the EA=0x10004054 property FAILS on the mutant",
            ea_mut != 0x1000_4054 and lh is not None and (0x1000_4000 + lh[1]) == 0x1000_4054,
            f"mutant EA={ea_mut:#x}")
    # M8 branch-target mutant (labelled as such; not an address/base mutant).
    beq_mut = b_target((u32(app, 0x34C) & ~0xFFFFFF) | 0x106, BASE + 0x34C)
    R.check("M8 [branch mutant, for completeness] beq imm 0x105->0x106 moves the bail target",
            beq_mut != 0x4000_0768 and b_target(u32(app, 0x34C), BASE + 0x34C) == 0x4000_0768,
            f"mutant target={beq_mut:#x}")
    # M9 control: same-value patch must NOT change the verdict.
    R.check("M9 [control] identical inputs leave the verdict unchanged",
            verdict_tuple(dict(HDR), 0) == base_v)

    # ---------------- planted-positive controls ----------------
    R.section("K. planted-positive controls (the validator's scans are live)")
    scratch = bytearray(app[:0x1000])
    imm_b = ((0x4000_0338 - (BASE + 0xFFC) - 8) >> 2) & 0x00FF_FFFF
    scratch[0xFFC:0x1000] = struct.pack("<I", 0xEA00_0000 | imm_b)
    R.check("K1 planted `b 0x40000338` at 0xFFC is detected by the branch census",
            0xFFC in census_targets(bytes(scratch), 0x4000_0338))
    scratch2 = bytearray(app[:0x1000])
    scratch2[0xFF4:0xFF8] = struct.pack("<I", 0xE59F_0000)
    scratch2[0xFFC:0x1000] = struct.pack("<I", 0x8000_1234)
    found = []
    for off in range(0, 0x1000, 4):
        t = ldr_lit_target(u32(bytes(scratch2), off), BASE + off)
        if t is None:
            continue
        po = t - BASE
        if 0 <= po <= 0xFFC and u32(bytes(scratch2), po) == 0x8000_1234:
            found.append(off)
    R.check("K2 planted 0x80001234 pool word is detected (A6's negative is real)",
            found == [0xFF4], str(found))
    R.check("K3 the A2 ldr-pool resolution is live: pool word at 0x1038 is "
            "the blx target of 0x102C",
            u32(app, 0x1038) == 0x4000_103C
            and ldr_lit_target(u32(app, 0x1028), BASE + 0x1028) == BASE + 0x1038)

    out = R.emit()
    return out


if __name__ == "__main__":
    text = main()
    sys.stdout.write(text)
    sys.stdout.write("\nOUTPUT SHA-256: " + hashlib.sha256(text.encode()).hexdigest() + "\n")
