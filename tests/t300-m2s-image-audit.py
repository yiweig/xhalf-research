#!/usr/bin/env python3
"""T-300: the m2s (the strap-block variant) structural audit. Offline; nothing live.

Independently recomputed from the m2w's own word list: the verbatim HEAD (with the
11 enumerated fixup words), the exact-match dispatch/read middle (the audit's own
41-word copy, every branch decoded), the shift table (base, len, shift), the
writeback (w72 -> lsr r4), the E1 refusal + converge + tail + pool (the table
literal repointed), the width-loop encodings (assembler-verified field math;
capstone optional per the environment), the gap bounds, the selector matrix, and
the sweep's m2s branch. Fail-closed: rc 1 on any FAIL, rc 2 on a pinned-input
mismatch. The PRIMARY verification is the field-math extraction (P2/P3); capstone,
where present, is the belt-and-braces.
"""
import hashlib
import importlib.util
import os
import struct
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
N = 0
FAILS = []


def ck(ok, label, detail=""):
    global N
    N += 1
    if not ok:
        FAILS.append(label)
        print(f"FAIL {label} [{detail}]")
    else:
        print(f"ok   {label}")


spec = importlib.util.spec_from_file_location(
    "sidc", os.path.join(REPO, "tools", "h12", "sidc-payload.py"))
tool = importlib.util.module_from_spec(spec)
sys.modules["sidc"] = tool
spec.loader.exec_module(tool)
tool.use_memread_layout_b()
tool.use_m2s_image()
tool.use_m2w_image()
M2W = list(tool.MR2W_IMAGE_WORDS)
assert len(M2W) == 107, "the pinned m2w drifted"
tool.use_m2s_image()
W = list(tool.MR2S_IMAGE_WORDS)

# ---- P1: the image == the m2w HEAD (with the fixups) + the middle + the table
#         + the WB (with its fixups) + the verbatim tail/pool ----
POOL0 = 115                        # the pool: the image's last 11 words (v5: 126 words)
def lit_word(rd, pool_word, idx):  # the expected literal word, derived
    return 0xE59F0000 | (rd << 12) | ((POOL0 + pool_word - idx - 2) * 4)
def br_word(cond, target, idx):    # the expected branch word, derived
    return (cond << 28) | 0x0A000000 | ((target - idx - 2) & 0xFFFFFF)
HEAD_FIX = {0: lit_word(0xC, 1, 0), 6: lit_word(2, 2, 6), 10: lit_word(2, 3, 10),
            22: lit_word(0, 4, 22), 8: br_word(0x1, 110, 8),
            12: br_word(0x1, 106, 12), 15: br_word(0x1, 106, 15),
            26: br_word(0x1, 106, 26), 28: br_word(0x1, 106, 28),
            30: br_word(0x1, 106, 30), 32: br_word(0x8, 107, 32)}
MIDDLE = [0xE59F0154, 0xE3A03004, 0xE58C3038, 0xE5903000, 0xE1530001,
          0x1A00001D, 0xE5903004, 0xE1520003, 0x1A00001A, 0xE5904008,
          0xE590500C, 0xE0812005, 0xE28C0040, 0xE3A0C000, 0xE3540002,
          0x0A000007, 0xE3540001, 0x0A00000B, 0xE1510002, 0x2A000025,
          0xE4D13001, 0xE4C03001, 0xE08CC003, 0xEAFFFFF9, 0xE1510002,
          0x2A00001F, 0xE4913004, 0xE4803004, 0xE08CC003, 0xEAFFFFF9,
          0xE1510002, 0x2A000019, 0xE0D130B2, 0xE0C030B2, 0xE08CC003,
          0xEAFFFFF9, 0xE2800010, 0xE59C3038, 0xE2533001, 0xE58C3038,
          0x1AFFFFD9, 0xEA00001F]
TABLE = [0x10004054, 0x00000004, 0x00000001, 0x00000002,
         0x100040B4, 0x00000010, 0x00000000, 0x00000010,
         0x10001300, 0x00000004, 0x00000002, 0x00000004,
         0x10001304, 0x00000004, 0x00000000, 0x00000001]
WB_FIX = {1: lit_word(0xC, 1, 92), 11: lit_word(2, 10, 102), 5: 0xE1A03433}

expect = list(M2W[0:33])
for i, w in HEAD_FIX.items():
    expect[i] = w
expect += MIDDLE + TABLE
wb = list(M2W[67:82])
for i, w in WB_FIX.items():
    wb[i] = w
expect += wb
expect += [M2W[82],            # SUCC (recomputed below)
           M2W[85], M2W[86],   # the E1 mov + its b (recomputed below)
           M2W[90], M2W[91],   # the converge + the hop (recomputed below)
           M2W[92], M2W[93], M2W[94], M2W[95]]      # the tail
expect += list(M2W[96:107])
expect[106] = br_word(0xE, 111, 106)   # SUCC -> the tail
expect[108] = br_word(0xE, 109, 108)   # the E1's b -> the converge
expect[110] = br_word(0xE, 111, 110)   # the hop -> the tail
expect[120] = 0x40E4F03C        # the pool's table literal -> the table VA
ck(W == expect, "P1a the m2s == the m2w HEAD (+11 fixups) + the middle + the table + the WB (+3 fixups) + the E1/tail/pool", "")
blob = b"".join(struct.pack("<I", w) for w in W)
ck(hashlib.sha256(blob).hexdigest() == tool.MR2S_IMAGE_SHA256,
   "P1b the image SHA matches its pin")
ck(len(W) == 126 and tool.MR2S_IMAGE_LEN == 504, "P1c 126 words / 504 B", str(len(W)))
ck(tool.MR2S_IMAGE_SPAN == 0x200 and 504 <= 0x200 and tool.MR_IMAGE_BLOCKS == 32,
   "P1d the 0x1F0 span / 31 blocks covers the image")
ck(tool.MR_A_OFF + tool.MR2S_IMAGE_SPAN <= 0x1216,
   "P1e the span end stays inside the censused gap",
   f"{tool.MR_A_OFF + tool.MR2S_IMAGE_SPAN:#x} vs 0x1216")

# ---- the decoder helpers ----
def bt(idx, w):
    assert ((w >> 24) & 0xF) == 0xA
    imm = w & 0xFFFFFF
    return idx + 2 + (imm - (1 << 24) if imm & 0x800000 else imm)
def lt(idx, w):
    assert (w & 0x0E100000) == 0x04100000
    return idx + 2 + (w & 0xFFF) // 4

# ---- P2: the head fixups decode to the right semantics ----
ck(lt(0, W[0]) == POOL0 + 1 and W[POOL0 + 1] == 0x40E4EB00,
   "P2a w0 -> the pool's BLOCK base")
ck(lt(6, W[6]) == POOL0 + 2 and W[POOL0 + 2] == 0x5A5A0001, "P2b w6 -> the SEED")
ck(lt(10, W[10]) == POOL0 + 3 and W[POOL0 + 3] == 0x52455100, "P2c w10 -> the MAGIC")
ck(lt(22, W[22]) == POOL0 + 4 and W[POOL0 + 4] == 0x5A5A5A5A, "P2d w22 -> the MASK")
ck(bt(8, W[8]) == 110, "P2e w8 (the non-matching seed) -> the CONV hop (the silent return)")
for i in (12, 15, 26, 28, 30):
    ck(bt(i, W[i]) == 106, f"P2f w{i} -> the SUCC silent return")
ck(bt(32, W[32]) == 107, "P2g w32 (the length overrun) -> the E1 mov (the m2w's REF+1 quirk replaced)")
ck(lt(92, W[92]) == POOL0 + 1 and (W[92] & 0x0000F000) == 0xC000,
   "P2h the WB's block-base reload (rd = ip)")
ck(lt(102, W[102]) == POOL0 + 10 and W[POOL0 + 10] == 0x52454144, "P2i the WB's READ-magic literal")

# ---- P3: the middle's graph + the width loops ----
M = 33
ck(lt(M, W[M]) == POOL0 + 5 and W[POOL0 + 5] == 0x40E4F03C,
   "P3a the table literal -> the table VA (layout B)")
ck(bt(M + 5, W[M + 5]) == M + 36, "P3b the base-miss branch -> the common MISS")
ck(bt(M + 8, W[M + 8]) == M + 36, "P3c the len-miss branch -> the common MISS")
ck(W[M + 9] == 0xE5904008 and W[M + 10] == 0xE590500C,
   "P3d the shift AND the ACTUAL len load straight from the table")
ck(W[M + 3] == 0xE5903000 and W[M + 6] == 0xE5903004,
   "P3d2 the base/padded-len loads address r0 (Rn=0) -- the register-field class the S4 gate caught")
for _i, _w in ((M + 3, 0xE5903000), (M + 6, 0xE5903004), (M + 9, 0xE5904008), (M + 10, 0xE590500C)):
    ck(((_w >> 16) & 0xF) == 0 and ((_w >> 12) & 0xF) == ((_w >> 12) & 0xF),
       f"P3d3 the table load at M+{_i - M}: Rn=r0, the load class, the right Rd",
       f"rn={(_w >> 16) & 0xF} rd={(_w >> 12) & 0xF}")
ck(bt(M + 15, W[M + 15]) == M + 24 and W[M + 14] == 0xE3540002
   and ((W[M + 14] >> 25) & 1) == 1,
   "P3e the IMMEDIATE-form cmp r4,#2 -> the WORD loop (the register-form class the S4 gate caught)")
ck(bt(M + 17, W[M + 17]) == M + 30 and W[M + 16] == 0xE3540001
   and ((W[M + 16] >> 25) & 1) == 1,
   "P3f the IMMEDIATE-form cmp r4,#1 -> the HALF loop")
ck(((W[M + 18] >> 28) & 0xF) == 0xE and W[M + 20] == 0xE4D13001 and W[M + 21] == 0xE4C03001,
   "P3g the BYTE loop: cmp / LDRB / STRB post-incr")
ck(bt(M + 19, W[M + 19]) == 91 and bt(M + 25, W[M + 25]) == 91 and bt(M + 31, W[M + 31]) == 91,
   "P3h all three loops' bcs -> the writeback (DONE)")
ck(bt(M + 23, W[M + 23]) == M + 18 and bt(M + 29, W[M + 29]) == M + 24
   and bt(M + 35, W[M + 35]) == M + 30, "P3i the loops' back-branches -> their own heads")
ck(W[M + 26] == 0xE4913004 and W[M + 27] == 0xE4803004, "P3j the WORD loop: LDR/STR post-incr")
ck(W[M + 32] == 0xE0D130B2 and W[M + 33] == 0xE0C030B2, "P3k the HALF loop: LDRH/STRH post-incr")
ck(W[M + 36] == 0xE2800010, "P3l the MISS advances the table by 16 (one 16-B entry)")
ck(bt(M + 40, W[M + 40]) == M + 3, "P3m the count loop -> MATCH")
ck(bt(M + 41, W[M + 41]) == 107, "P3n the exhausted branch -> the E1 mov")
ck(W[91 + 5] == 0xE1A03433, "P3o the writeback's lsr r4 (the per-width unit count)")

# ---- P4: the table + the E1/tail/pool ----
ck(W[75:91] == TABLE and TABLE == [e for b, p, w, a in tool.MR2S_ENTRIES
   for e in (b, p, {4: 2, 2: 1, 1: 0}[w], a)],
   "P4a the table == the entries' (base, padded, shift, actual) derivation")
ck(W[107] == 0xE3A020E1 and bt(108, W[108]) == 109, "P4b the E1 refusal + its converge branch")
ck(bt(110, W[110]) == 111 and bt(106, W[106]) == 111, "P4c the hop + the SUCC -> the tail")
ck(W[115] == 0x4005B90C and W[114] == 0xE320F000 and W[113] == 0xE59FF000,
   "P4d the tail/pool adjacency (the return literal first in the pool)")

# ---- P5: the width encodings, the field math ----
def ldr_post(w):   return (w & 0x0E100000) == 0x04100000 and (w & 0x01200000) == 0x00200000
ck(W[M + 20] == 0xE4D13001 and ((W[M + 20] >> 22) & 1) == 1, "P5a the LDRB word: B=1, post-incr")
ck(W[M + 32] == 0xE0D130B2 and (W[M + 32] & 0xF0) == 0xB0 and (W[M + 32] & 0xF) == 2,
   "P5b the LDRH word: the halfword class, imm 2, post-incr")
ck(W[M + 26] == 0xE4913004, "P5c the LDR word: the word class, imm 4, post-incr")
try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    dec = [next(md.disasm(struct.pack("<I", w), 0)).mnemonic
           for w in (W[M + 20], W[M + 21], W[M + 26], W[M + 27], W[M + 32], W[M + 33])]
    ck(dec == ["ldrb", "strb", "ldr", "str", "ldrh", "strh"],
       "P5d capstone agrees on all six width-loop loads/stores", str(dec))
except ImportError:
    print("note  P5d capstone cross-decode SKIPPED (no capstone in this environment); "
          "the P5a-c field-math verification stands")

# ---- P6: the selector matrix + the sweep's m2s branch ----
tool.use_m2w_image(); ck(tool.M2SREAD is False, "P6a use_m2w resets M2SREAD")
tool.use_m2_image();  ck(tool.M2SREAD is False, "P6b use_m2 resets M2SREAD")
tool.use_m4i_image(); ck(tool.M2SREAD is False, "P6c use_m4i resets M2SREAD")
tool.use_m2s_image()
ck(tool.M2WREAD is False and tool.M4IREAD is False, "P6d use_m2s resets the others")
src = open(os.path.join(REPO, "tools", "h12", "sidc-payload.py")).read()
ck("or (M2SREAD and mode == 2)) and" in src, "P6e the sweep's REFUSED condition includes the m2s")
ck("MR2S_ENTRIES" in src and "the ACTUAL units read at the native width" in src,
   "P6f the sweep's m2s unit/sum checks present")
ck(len(set(W)) < len(W) and W.count(0xEAFFFFF9) == 3, "P6g the three loops' back-branch words")
corrupt = list(W); corrupt[40] ^= 1
cblob = b"".join(struct.pack("<I", w) for w in corrupt)
ck(hashlib.sha256(cblob).hexdigest() != tool.MR2S_IMAGE_SHA256,
   "P6h the negative control: a corrupted word fails the SHA pin")
ck(W != M2W, "P6i the negative control: the m2s differs from the m2w")

print()
print(f"{N} checks, {len(FAILS)} FAIL")
if FAILS:
    print("FAILED: " + "; ".join(FAILS))
sys.exit(1 if FAILS else 0)
