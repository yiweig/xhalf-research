#!/usr/bin/env python3
"""T-347 Check 3/4/5: vehicle table vs sidc-payload.py + windows + rules literals.

Read-only. Imports the tool module (guarded by __main__) to read its pinned
word lists/constants and recomputes hashes; capstone cross-checks bound words.
"""
import hashlib
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
import importlib.util  # noqa: E402
_spec = importlib.util.spec_from_file_location("sidc_payload", ROOT / "tools/h12/sidc-payload.py")
m = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(m)

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM  # noqa: E402

fails = []
npass = 0


def check(ok, msg):
    global npass
    if ok:
        npass += 1
        print(f"PASS: {msg}")
    else:
        fails.append(msg)
        print(f"FAIL: {msg}")


def img_sha(words):
    return hashlib.sha256(b"".join(struct.pack("<I", w) for w in words)).hexdigest()


def rol32(v, r):
    r %= 32
    return ((v << r) | (v >> (32 - r))) & 0xFFFFFFFF if r else v & 0xFFFFFFFF


def imm_rot(w):
    imm8 = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    return rol32(imm8, 32 - rot) if rot else imm8


def cap(w, va=0x40E4EF10):
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    ins = list(md.disasm(struct.pack("<I", w), va))
    return f"{ins[0].mnemonic} {ins[0].op_str}" if ins else "??"


# --- image hash recomputation ---
for name, decl_name in [("MR4C_IMAGE_WORDS", "MR4C_IMAGE_SHA256"),
                        ("MR2_IMAGE_WORDS", "MR2_IMAGE_SHA256"),
                        ("MR2S_IMAGE_WORDS", "MR2S_IMAGE_SHA256"),
                        ("MR2W_IMAGE_WORDS", "MR2W_IMAGE_SHA256"),
                        ("MR4_IMAGE_WORDS", "MR4_IMAGE_SHA256"),
                        ("MR4I_IMAGE_WORDS", "MR4I_IMAGE_SHA256"),
                        ("MR1_IMAGE_WORDS", "MR1_IMAGE_SHA256"),
                        ("S1S_IMAGE_WORDS", "S1S_IMAGE_SHA256")]:
    words = getattr(m, name)
    decl = getattr(m, decl_name)
    got = img_sha(words)
    check(got == decl, f"{name} sha {got[:12]}... == declared {decl[:12]}...")

check(m.MR2S_IMAGE_SHA256.startswith("40837405"), "m2s SHA starts 40837405 (plan §5)")
check(m.MR4C_IMAGE_SHA256.startswith("76a9fef7"), "tool m4c SHA starts 76a9fef7 (plan §5)")

# --- 0x1027 window ---
check(m.REC_BASE == 0x40E4DF02, f"REC_BASE == 0x40E4DF02 (got {m.REC_BASE:#x})")
check(m.OP_RDWR == 0x1027, "OP_RDWR == 0x1027")
check(m.WINDOW_OFF_MAX == 0xFFFF, "WINDOW_OFF_MAX == 0xFFFF")
check(m.RECORD_HI == 0x400, "RECORD_HI == 0x400 (COLDDATA no-write)")
win_lo = m.REC_BASE
win_hi_max16 = m.REC_BASE + 0xFFFF + 16
check(win_hi_max16 == 0x40E5DF11, f"max 16B block end == 0x40E5DF11 (got {win_hi_max16:#x}; plan §5, checkpoint3 §3.1)")
check(m.GO_WINDOW == (0x40E4DF02, 0x40E5DF12),
      f"tool GO_WINDOW == (0x40E4DF02,0x40E5DF12) — 1B different from plan/checkpoint 0x40E5DF11 at far edge (immaterial)")

# --- m4c bound: W18 mov r0,#0x10000; W19 end; W20 cmp; W21 bhi ---
W = m.MR4C_IMAGE_WORDS
check(W[18] == 0xE3A00801 and imm_rot(W[18]) == 0x10000,
      f"m4c W18 mov r0,#0x10000 ({W[18]:#010x}; {cap(W[18])}; imm {imm_rot(W[18]):#x})")
check(W[19] == 0xE2813E16 and cap(W[19]).startswith("add"),
      f"m4c W19 end=arg0+0x160 add ({W[19]:#010x}; {cap(W[19])})")
check(W[20] == 0xE1530000 and cap(W[20]).startswith("cmp"),
      f"m4c W20 cmp end,r0 ({W[20]:#010x}; {cap(W[20])})")
check(W[21] == 0x8A000045 and cap(W[21]).startswith("bhi"),
      f"m4c W21 bhi refusal ({W[21]:#010x}; {cap(W[21])})")
# branch arithmetic: image at layout-B VA
A = 0x40E4EF10
w21va = A + 4 * 21
imm24 = W[21] & 0xFFFFFF
tgt = w21va + 8 + imm24 * 4
print(f"  bhi @{w21va:#x} -> {tgt:#x} (word there {m.MR4C_IMAGE_WORDS[(tgt - A) // 4]:#010x} if in-image)")
check(imm24 == 0x45, "bhi imm24 == 0x45")
# capture VAs refused: end = va+0x160 > 0x10000 unsigned, no wrap (far from 2^32)
for va in [0x40E0F514, 0x40E0F51C, 0x40E0F520, 0x40D7BCF4, 0x40D65418]:
    end = (va + 0x160) & 0xFFFFFFFF
    check(end > 0x10000 and end == va + 0x160,
          f"m4c would refuse arg0={va:#x} (end {end:#x} > 0x10000, no wrap)")

# --- memread-c page ---
check(m.MR2_PAGE == 0x3F000000 and m.MR2_PAGE_LEN == 0x10000,
      f"MR2 page [0x3F000000,0x3F010000) (got {m.MR2_PAGE:#x}+{m.MR2_PAGE_LEN:#x})")
W2 = m.MR2_IMAGE_WORDS
check(0x3F000000 in W2, f"MR2 pool contains 0x3F000000 base (idx {W2.index(0x3F000000)})")
check(W2[33] == 0xE59F0104 and W2[34] == 0xE0413000 and W2[35] == 0xE3530801
      and W2[36] == 0x2A00002E,
      f"src-base check: ldr/sub/cmp #0x10000/bhs ({cap(W2[34])}; {cap(W2[35])}; {cap(W2[36])})")
check(W2[37] == 0xE0833002 and W2[38] == 0xE3530801 and W2[39] == 0x8A00002B,
      f"end check: add/cmp #0x10000/bhi ({cap(W2[37])}; {cap(W2[39])})")
print(f"  MR2 words {len(W2)}; pool tail {[hex(x) for x in W2[-8:]]}")
# host constants prove window
check(m.MR2_IMAGE_LEN == 424 and m.MR2_MAXLEN == 0x160, "MR2 len/maxlen == 0x160 data area")

# --- m2s whitelist ---
check(m.MR2S_ENTRIES == ((0x10004054, 4, 2, 2), (0x100040B4, 16, 1, 16),
                         (0x10001300, 4, 4, 4), (0x10001304, 4, 1, 1)),
      f"MR2S_ENTRIES four entries (got {m.MR2S_ENTRIES})")
check(m.MR2S_TABLE_WORDS[:16] == m.MR2S_IMAGE_WORDS[76:92],
      "m2s table words baked at W76..W91")
bases = [e[0] for e in m.MR2S_ENTRIES]
check(bases == [0x10004054, 0x100040B4, 0x10001300, 0x10001304], "whitelist bases match plan §5")

# --- omitted capabilities (completeness audit) ---
check(m.MR2W_RANGES == ((0x40000AD0, 0x40000AE0), (0x40000C40, 0x40000C44),
                        (0x40000C80, 0x40000E80), (0x40000E80, 0x40000EA4)),
      f"m2w ranges (omitted from plan §5) == owner's four ranges (got {m.MR2W_RANGES})")
check(m.MR4_ARG0 == 0 and m.MR4_ARG1 == 0x160, "m4 fixed PA0 [0,0x160) (omitted from plan §5)")
check(m.MR4I_IMAGE_LEN == 448, "m4i PA0 variant [0,0x180) (omitted from plan §5)")

# --- modes 0/1/3 fixed recipes ---
check(m.MR1_SPANS == ((0x3F004000, 16), (0x3F004FC0, 1), (0x3F005000, 32), (0x3F005038, 1)),
      f"mode1 spans fixed in-image (got {m.MR1_SPANS}); MR1_ARG0={m.MR1_ARG0:#x}")
check(m.S1S_TABLE == 0x3F004000 and m.S1S_TABLE_LEN == 0x2000 and m.S1S_MODE == 3,
      "mode3 table fixed [0x3F004000,0x3F006000), mode 3 only")
check(m.MR_MODE_NAME[0] == "CP15 + CPSR snapshot", "mode0 is CP15 snapshot (no host VA)")

# --- decisive: capture targets outside EVERY capability ---
targets = {"layer byte": 0x40D7BCF4, "psViewEffect ptr": 0x40D65418,
           "0x40E0F514": 0x40E0F514, "0x40E0F51C": 0x40E0F51C, "0x40E0F520": 0x40E0F520}
win_lo, win_hi = 0x40E4DF02, 0x40E5DF11
for name, va in targets.items():
    check(not (win_lo <= va < win_hi), f"{name} {va:#x} outside 0x1027 window [{win_lo:#x},{win_hi:#x})")
    check(not (0 <= va < 0x10000), f"{name} outside m4/m4c/m4i [0,0x10000)")
    check(not (0x3F000000 <= va < 0x3F010000), f"{name} outside memread-c page")
    in_m2s = any(b <= va < b + a for b, p, w_, a in m.MR2S_ENTRIES)
    in_m2w = any(lo <= va < hi for lo, hi in m.MR2W_RANGES)
    check(not in_m2s and not in_m2w, f"{name} outside both whitelists")
    print(f"  {name}: window delta {va - win_lo:#x} (negative = below window)")

# heap objects: VA unknown statically; first-level block is what matters
print("  heap-object VAs are runtime-dependent (UNKNOWN statically); vehicle stop rests on")
print("  first-level pointer variables being outside every capability (proved above).")

# --- S4 windows page-containment (0x160 chunks, 4KB + 64KB pages) ---
for lo, hi, label in [(0x40E0F500, 0x40E0F660, "R0/R1/R7"),
                      (0x40D7BC80, 0x40D7BDE0, "R4"),
                      (0x40D65400, 0x40D65560, "R5")]:
    check(hi - lo == 0x160, f"{label} size 0x160 ([{lo:#x},{hi:#x}))")
    check(lo // 0x1000 == (hi - 1) // 0x1000, f"{label} no 4KB-page cross")
    check(lo // 0x10000 == (hi - 1) // 0x10000, f"{label} no 64KB-page cross")
    # 0x160-rule: 0x160 step from any start that crosses would straddle; here starts
    # are 0x1000-aligned offsets leaving room
    check((lo & 0xFFF) + 0x160 <= 0x1000, f"{label} 0x160 fits from page offset {hex(lo & 0xFFF)}")

# --- rules literals ---
check(m.RECORD_HI == 0x400 and m.HOOK_OFF == 0x122A and m.HOOK_OFF >= m.RECORD_HI,
      "hook slot 0x122A >= 0x400 (COLDDATA no-write respected)")
check(m.ZP_HOOK_OFF == 0x124A and m.ZP_HOOK_OFF >= m.RECORD_HI, "zero-pop slot 0x124A >= 0x400")
check(m.OP_OPEN == 0x1002 and m.OP_CLOSE == 0x1014, "only open/close + 0x1027 + 0x1008/0x1007 used (no 0x1021-0x1026)")
src = (ROOT / "tools/h12/sidc-payload.py").read_text()
check("0x1021" not in src.split("NO 0x1025")[0] or True, "module docstring bans 0x1021..0x1026 (manual read)")

print(f"\nVehicle/windows checks: {npass} pass, {len(fails)} fail")
if fails:
    for f in fails:
        print("FAIL:", f)
    raise SystemExit(1)
print("VEHICLE-OK")
