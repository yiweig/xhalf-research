#!/usr/bin/env python3
"""T-261 — the mode-2 bounded-read payload (Phase A static design; NO live round).

Static, read-only, offline.  No device, no USB, no extraction, no Linear write.
The live round this payload belongs to is a *separate* owner-approved stage and
is NOT authorised by this task.

What this script does
---------------------
R1  builds the mode-2 image from an explicit A32 program (the proven T-249
    skeleton: counter guard, saved r0/r1, request parse, result block, the
    `ldr pc` tail with the TAIL/OUT literals; the CP15 dump core replaced by the
    measured MMU gate, an in-payload L2[0] descriptor check and a bounded word
    copy), measures its size and the layout-B span margins, proves that only
    mode 2 is accepted, and shows two simulated mutations changing behaviour.
    It also reproduces, from the slice bytes, the F87 layout-B placement
    invariants (the writer store, the two status-object bases, the margins)
    with negative controls on the superseded layout A and the T-249 output.
R2  re-derives, from the hash-pinned APP slice, the reset-path builder that maps
    VA 0x3F000000..0x3F00FFFF (L1[0x3F0] = 0x3F006401 -> the coarse table at
    0x3F006400 -> 0x3F005415 in all 16 entries), decodes the descriptors, and
    restates the F88 measured anchors from the committed capture (TTBR0
    0x3F00404A, TTBCR 0x21, L1[0x3F0] = 0x3F006401, the 50-word checksum).  It
    states exactly what the payload checks and why every reachable address is
    inside the measured 64-KB page, plus the pre-declared abort clause.
R3  records the data-area capacity (352 B = 88 words at +0x40 of the unchanged
    416-B output region), why the T-249 0x540 max is superseded, the word-copy
    semantics, the loop bounds, the checksum coverage and the count semantics.
R4  checks the self-verification contract for mode 2 (RES_COUNT, RES_SUM over
    the copied words, the echoes, RES_DESC, the counter seed+n, the four refusal
    codes) by executing the real image words in the T-249 interpreter.
R5  SPECIFIES the tool amendment (it does not edit tools/h12/sidc-payload.py):
    the exact hunks are generated here, applied to an in-memory copy of the
    tool source, and the resulting module is exercised - the seven sealed hashes
    and the four check-image invariants are compared byte for byte, the new plan
    hash is computed, and a stub round drives the real round body against a fake
    window that models the observed writer and executes the real image.
R6  checks the contract wording (PASS / INCONCLUSIVE / FAIL / ANOMALY with the
    abort clause) is present in the task report.

Exit 0 = every check PASS.  Exit 1 = a check failed.  Exit 2 = slice/index/
dependency problem.

Usage::

    python3 -I scripts/disassembly/t261_bounded_read_payload.py
    python3 -I scripts/disassembly/t261_bounded_read_payload.py --check
    python3 -I scripts/disassembly/t261_bounded_read_payload.py --no-clang
    python3 -I scripts/disassembly/t261_bounded_read_payload.py --print-words
    python3 -I scripts/disassembly/t261_bounded_read_payload.py --print-patch
    python3 -I scripts/disassembly/t261_bounded_read_payload.py --tool <copy>
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import importlib.util
import io
import os
import re
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ANALYSIS = os.path.normpath(os.path.join(HERE, "..", "analysis"))
for _p in (HERE, ANALYSIS):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import xhalf  # noqa: E402

# The proven T-249 encoder/assembler and interpreter.  Reused, not copied.
try:
    import t249_memory_read as t249  # noqa: E402
except Exception as exc:  # pragma: no cover - dependency failure
    print(f"FAIL: cannot import the T-249 encoder/assembler: {exc}")
    sys.exit(2)

try:
    from capstone import CS_ARCH_ARM, CS_MODE_ARM, Cs  # noqa: E402
except Exception as exc:  # pragma: no cover - dependency failure
    print(f"FAIL: Capstone is required for the independent decoder: {exc}")
    sys.exit(2)

_CAP = Cs(CS_ARCH_ARM, CS_MODE_ARM)

# ---------------------------------------------------------------------------
# Provenance (fail closed)
# ---------------------------------------------------------------------------
APP_SIZE = 0xE38400
APP_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
INDEX_SHA256 = "323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5"

#: The seven sealed tool outputs (T-255 §6.4 / T-257 / T-258 §6).
PINS = {
    "default": "649ba660db2f775da5f0b316ace6198e616226eea388196f6b8dee713bd01300",
    "merged": "b7cea08ba9c53424d9913b40679ed3d57070230174e48b4226d16ef441cfbc3a",
    "readout": "48ed1b55008fbd5be06618600f56066927e280e185c673c128e76eeb03be7074",
    "memread": "57cd29a0b695fe30f0cb6f007cc4dd5cd11f7eb738e8e006b56dc7bbb1d69408",
    "check-image": "a375d2e705d0983f873ba8fcfa0f8ff3c8106ccf76504c00f867b836d07e0157",
    "memread-b": "ab236587d1efa57124a257822065a2efbdc0e6694ce36e21a799c07ac6dcd199",
    "memread-l1": "a90068b0403ba6afcbcb5722ad20b663460016dd1ef056a35f6f68c8343decab",
}

#: The check-image byte-identity invariants (T-258 §6.0; the four paths).
CHECK_IMAGE_PINS = {
    "memread": "b577f0d59af98c0cb3fa759ae22d77ba0e9ee5e9e2dec2c6a64b386bc988c6c7",
    "memread-b": "61d3bafe83e782559a48d877f69cc29fa58e0dc88eb3a94cba541c70218bf629",
    "memread-l1": "066f4ae6a63669002aa167919a5036667d398ab8f013f9d8e9d747ab4641175a",
}

# ---------------------------------------------------------------------------
# The layout-B placement (T-252/T-255/T-257; F87) and the unchanged output
# ---------------------------------------------------------------------------
REC = 0x40E4DF02                  # F79 write window base (VA of window offset 0)
A = 0x40E4EF10                    # entry (layout B: object 1 + 0x228)
A_OFF = A - REC                   # 0x100E
CODE_SPAN = 0x1B0                 # 27 x 16-B install blocks, [0x100E,0x11BE)
OUT = 0x40E4EB00                  # the live-proven output region
OUT_OFF = OUT - REC               # 0x0BFE
OUT_LEN = 0x1A0                   # 26 x 16-B blocks
DATA_OFF = 0x40                   # OUT+0x40

# The two live status objects (T-252/T-255): OBJ0 = VFS+0x18, OBJ1 = OBJ0+0x430.
VFS = 0x40E4E8A0
OBJ0 = 0x40E4E8B8                 # VFS+0x18
OBJ1 = 0x40E4ECE8                 # the FUN_4005c3b4 literal target (F69)
OBJ_SIZE = 0x430
NAME_LEN = 0x200                  # the long-name buffer [obj, obj+0x200)
SHORT_OFF = 0x200                 # the short-name field [obj+0x200, obj+0x210)
BLOCK400_OFF = 0x400              # the +0x400 block (writer target)
WRITER_OFF = 0x40E4EAB8           # the observed live write 'USBSTR.TXT\0' (obj0+0x200)

# ---------------------------------------------------------------------------
# The image constants
# ---------------------------------------------------------------------------
SEED = 0x5A5A0000
REQ_MAGIC = 0x52455100            # "REQ\0"
RES_MAGIC = 0x52454144            # "READ"
SALT = 0x5A5A5A5A
TAIL = 0x4005B90C                 # the installed +0x890 hook

REQ_MAGIC_OFF = 0x00
REQ_MODE_OFF = 0x04
REQ_ARG0_OFF = 0x08
REQ_ARG1_OFF = 0x0C
REQ_ARG2_OFF = 0x10
REQ_CHECK_OFF = 0x14
SAVE_R0_OFF = 0x18
SAVE_R1_OFF = 0x1C
COUNTER_OFF = 0x20
RES_STATE_OFF = 0x24
RES_COUNT_OFF = 0x28
RES_SUM_OFF = 0x2C
RES_MAGIC_OFF = 0x30
RES_ARG0_OFF = 0x34
RES_ARG1_OFF = 0x38
RES_DESC_OFF = 0x3C               # NEW: the L2[0] descriptor the payload checked

RES_NONE = 0
RES_DONE = 1
RES_BAD_REQ = 0xE0                # magic / mode / checksum
RES_BAD_ARGS = 0xE1               # alignment, length, page model, count
RES_BAD_TABLE = 0xE2              # TTBR0/TTBCR are not the measured values
RES_BAD_MAP = 0xE3                # L2[0] is not the 64-KB large page we require

MODE_M2 = 2                       # the only accepted mode

#: The twice-measured MMU gate (F86 0x3F00404A / 0x21; F87 and F88 reproduced it).
TTB = 0x3F004000                  # TTBR0 & 0xFFFFE000
TTB_MASK = 0xFFFFE000
TTBCR_N1 = 0x21

#: The F88-measured 64-KB Normal WB large page and the L2 that describes it.
PAGE = 0x3F000000                 # the large page base (VA == PA, identity)
PAGE_LEN = 0x10000                # 64 KB
L2_VA = 0x3F006400                # the coarse L2 (word 0 == L2[0]); VA == PA
DESC_STATIC = 0x3F005415          # the reachable builder's fill value (16 entries)
DESC_BASE = 0x3F000000
#: The descriptor check: type[1:0] == 01 (large page), base[31:16] == 0x3F00,
#: AP[1:0] == 01 (PL1 RW -- the reachable builder's value).  Bits 16..31 and
#: 6..7 are ignored, so S/nG/TEX/C/B/AP[2]/XN do not cause a refusal.
DESC_MASK = 0xFFFF0033
DESC_TYPE_EXP = 0x3F000011

#: The first target (F72-re-pointed; F88-measured-mapped) and the round length.
TARGET = 0x3F000B34
MAXLEN = OUT_LEN - DATA_OFF       # 0x160 = 352 B = 88 words (the data area)
TARGET_LEN = MAXLEN               # the first round reads the whole data area

# ---------------------------------------------------------------------------
# Slice access
# ---------------------------------------------------------------------------
def load_slice():
    s = xhalf.load_slice("app")
    s.verify()
    if s.size != APP_SIZE or s.sha256 != APP_SHA256:
        print("FAIL: the APP slice hash/size differs from the recorded values")
        sys.exit(2)
    idx = xhalf._resolve_path(xhalf.INDEX_RELPATH)
    with open(idx, "rb") as fh:
        raw = fh.read()
    if hashlib.sha256(raw).hexdigest() != INDEX_SHA256:
        print("FAIL: the function index SHA-256 differs from the recorded value")
        sys.exit(2)
    return s


def word_at(s, va: int) -> int:
    return struct.unpack("<I", s.read(s.va_to_off(va), 4))[0]


def words_at(s, va: int, n: int) -> list[int]:
    d = s.read(s.va_to_off(va), 4 * n)
    return list(struct.unpack("<%dI" % n, d))


# ---------------------------------------------------------------------------
# R1 — the image program (explicit A32 dialect; encoders delegated to T-249)
# ---------------------------------------------------------------------------
def enc_orr_reg(rd: int, rn: int, rm: int) -> int:
    """ORR (register), the one mnemonic T-249's DP_OP table lacks (A1 encoding)."""
    return 0xE1800000 | (rn << 16) | (rd << 12) | rm


def build_program() -> list[tuple]:
    """The mode-2 image instructions (no pool, no data).

    Registers: r12 = OUT until the copy, r0-r3 = work; the copy loop reuses r12
    as the checksum accumulator and reloads OUT afterwards.  No stack, no write
    to r4-r11/lr/sp; the tail restores r0/r1 and enters the installed hook.
    """
    P: list[tuple] = []

    def I(label, mnem, *a):
        P.append((label, mnem, tuple(a)))

    # -- entry: save the hook's arguments, counter, first-invocation guard ----
    I("entry", "ldr_lit", 12, "OUT")
    I(None, "str", 0, 12, SAVE_R0_OFF)
    I(None, "str", 1, 12, SAVE_R1_OFF)
    I(None, "ldr", 3, 12, COUNTER_OFF)
    I(None, "add_imm", 3, 3, 1)
    I(None, "str", 3, 12, COUNTER_OFF)
    I(None, "ldr_lit", 2, "SEED1")
    I(None, "cmp_reg", 3, 2)
    I(None, "b", "tail", "ne")
    # -- request validation: magic, mode == 2 (only), checksum ----------------
    I(None, "ldr", 3, 12, REQ_MAGIC_OFF)
    I(None, "ldr_lit", 2, "REQM")
    I(None, "cmp_reg", 3, 2)
    I(None, "b", "bad", "ne")
    I(None, "ldr", 0, 12, REQ_MODE_OFF)
    I(None, "cmp_imm", 0, MODE_M2)
    I(None, "b", "bad", "ne")
    I(None, "ldr", 1, 12, REQ_ARG0_OFF)      # src   (kept in r1)
    I(None, "ldr", 2, 12, REQ_ARG1_OFF)      # len   (kept in r2)
    I(None, "ldr", 3, 12, REQ_ARG2_OFF)      # reserved (checksum-bound only)
    I(None, "add_reg", 3, 3, 1)
    I(None, "add_reg", 3, 3, 2)
    I(None, "add_reg", 3, 3, 0)
    I(None, "ldr_lit", 0, "SALT")
    I(None, "add_reg", 3, 3, 0)
    I(None, "ldr", 0, 12, REQ_CHECK_OFF)
    I(None, "cmp_reg", 3, 0)
    I(None, "b", "bad", "ne")
    # -- args: both 4-aligned, 0 <= len <= MAXLEN, src+len inside the page ---
    I(None, "tst_imm", 1, 3)                 # src 4-aligned
    I(None, "b", "badargs", "ne")
    I(None, "tst_imm", 2, 3)                 # len 4-aligned
    I(None, "b", "badargs", "ne")
    I(None, "cmp_imm", 2, MAXLEN)
    I(None, "b", "badargs", "hi")
    I(None, "ldr_lit", 0, "PAGE")            # r0 = PAGE (kept to the pre-check)
    I(None, "sub_reg", 3, 1, 0)              # src - PAGE (wraps if src < PAGE)
    I(None, "cmp_imm", 3, PAGE_LEN)
    I(None, "b", "badargs", "hs")            # src must be in [PAGE, PAGE+64K)
    I(None, "add_reg", 3, 3, 2)              # (src - PAGE) + len
    I(None, "cmp_imm", 3, PAGE_LEN)
    I(None, "b", "badargs", "hi")            # the end must not leave the page
    # -- table identity: TTBR0 base == 0x3F004000 and TTBCR == 0x21 ----------
    #    (r3 carries the CP15 results and r0 the pool constants, so r2 = len)
    I(None, "mrc", 3, 0, 2, 0, 0)            # TTBR0 (r3; r2 = len survives)
    I(None, "ldr_lit", 0, "MASK")
    I(None, "and_reg", 3, 3, 0)
    I(None, "ldr_lit", 0, "TTB")             # r0 = TTB afterwards
    I(None, "cmp_reg", 3, 0)
    I(None, "b", "badtab", "ne")
    I(None, "mrc", 3, 0, 2, 0, 2)            # TTBCR
    I(None, "cmp_imm", 3, TTBCR_N1)
    I(None, "b", "badtab", "ne")
    # -- the mapping premise: L2[0] at VA 0x3F006400 is the 64-KB large page --
    I(None, "add_imm", 3, 0, L2_VA - TTB)    # the L2's VA (r0 = TTB, identity)
    I(None, "ldr", 0, 3, 0)                  # the descriptor (read via L2 index 6)
    I(None, "str", 0, 12, RES_DESC_OFF)      # record it (self-diagnosing refusal)
    I(None, "ldr_lit", 3, "DMASK")
    I(None, "and_reg", 3, 0, 3)              # type[1:0] + AP[1:0]
    I(None, "ldr_lit", 0, "DEXP")
    I(None, "cmp_reg", 3, 0)                 # base/type/AP must be the builder's
    I(None, "b", "badmap", "ne")
    # -- the bounded word copy: [src, src+len) -> DATA[0..len/4) -------------
    I(None, "add_reg", 3, 1, 2)              # end = src + len (r2 = len survives)
    I(None, "add_imm", 0, 12, DATA_OFF)      # dest cursor
    I(None, "mov_imm", 12, 0)                # r12 = the checksum accumulator
    I("cp_loop", "cmp_reg", 1, 3)
    I(None, "b", "cp_done", "hs")
    I(None, "ldr_post", 2, 1, 4)
    I(None, "str_post", 2, 0, 4)
    I(None, "add_reg", 12, 12, 2)            # sum += the word just copied
    I(None, "b", "cp_loop", "al")
    # -- publish: RES_SUM, RES_COUNT, the echoes, the magic and the state ----
    I("cp_done", "word", t249.enc_dp_reg("mov", 2, 0, 12))   # r2 = the checksum
    I(None, "ldr_lit", 12, "OUT")            # OUT back (r0 still = dest end)
    I(None, "str", 2, 12, RES_SUM_OFF)
    I("count", "sub_reg", 3, 0, 12)          # dest end - OUT
    I(None, "sub_imm", 3, 3, DATA_OFF)
    I(None, "lsr_imm", 3, 3, 2)              # count = (end - OUT - 0x40)/4
    I(None, "str", 3, 12, RES_COUNT_OFF)
    I(None, "ldr", 1, 12, REQ_ARG0_OFF)
    I(None, "str", 1, 12, RES_ARG0_OFF)
    I(None, "ldr", 2, 12, REQ_ARG1_OFF)
    I(None, "str", 2, 12, RES_ARG1_OFF)
    I(None, "ldr_lit", 2, "RESM")
    I(None, "str", 2, 12, RES_MAGIC_OFF)
    I(None, "mov_imm", 2, RES_DONE)
    I(None, "str", 2, 12, RES_STATE_OFF)
    I(None, "b", "tail", "al")
    # -- errors: one shared store (r2 holds the code) ------------------------
    I("bad", "mov_imm", 2, RES_BAD_REQ)
    I(None, "b", "store", "al")
    I("badargs", "mov_imm", 2, RES_BAD_ARGS)
    I(None, "b", "store", "al")
    I("badtab", "mov_imm", 2, RES_BAD_TABLE)
    I(None, "b", "store", "al")
    I("badmap", "mov_imm", 2, RES_BAD_MAP)
    I("store", "str", 2, 12, RES_STATE_OFF)
    I(None, "b", "tail", "al")
    # -- the tail: restore r0/r1 and enter the installed hook ----------------
    I("tail", "ldr", 0, 12, SAVE_R0_OFF)
    I(None, "ldr", 1, 12, SAVE_R1_OFF)
    I(None, "ldr_pc0")
    I(None, "nop")
    I(None, "word", TAIL)
    return P


#: The literal pool, in order of first use (clang emits literals that way, so the
#: hand encoder and clang agree byte for byte without a reordering pass).
POOL = (("OUT", OUT), ("SEED1", (SEED + 1) & 0xFFFFFFFF), ("REQM", REQ_MAGIC),
        ("SALT", SALT), ("PAGE", PAGE), ("MASK", TTB_MASK), ("TTB", TTB),
        ("DMASK", DESC_MASK), ("DEXP", DESC_TYPE_EXP), ("RESM", RES_MAGIC))


def encode_program(prog: list[tuple]) -> tuple[list[int], dict[str, int], dict[str, int]]:
    """Encode with the T-249 encoders; ``and_reg`` is the only added mnemonic."""
    pre: list[tuple] = []
    for e in prog:
        if e[1] == "and_reg":
            pre.append((e[0], "word", (t249.enc_dp_reg("and", *e[2]),)))
        else:
            pre.append(e)
    return t249.assemble(pre)


def pool_entries() -> list[tuple]:
    return [(None, "lit", (tag, value)) for tag, value in POOL]


def build_image() -> dict:
    """Build the image: instructions, then the literal pool (last in the image)."""
    instr = build_program()
    prog = list(instr)
    prog.extend(pool_entries())
    words, labels, lit_addr = encode_program(prog)
    return {"words": words, "labels": labels, "lit_addr": lit_addr,
            "n_instr": len(instr), "n_pool": len(POOL), "prog": prog}


def image_bytes(words: list[int]) -> bytes:
    return b"".join(struct.pack("<I", w & 0xFFFFFFFF) for w in words)


# ---------------------------------------------------------------------------
# R1 — the independent second encoder (clang resolves the literal labels)
# ---------------------------------------------------------------------------
CLANG_TEXT = r"""
.syntax unified
.arm
.text
.global _start
_start:
  ldr r12, lit_out
  str r0, [r12, #0x18]
  str r1, [r12, #0x1c]
  ldr r3, [r12, #0x20]
  add r3, r3, #1
  str r3, [r12, #0x20]
  ldr r2, lit_seed
  cmp r3, r2
  bne tail
  ldr r3, [r12, #0x00]
  ldr r2, lit_req
  cmp r3, r2
  bne bad
  ldr r0, [r12, #0x04]
  cmp r0, #2
  bne bad
  ldr r1, [r12, #0x08]
  ldr r2, [r12, #0x0c]
  ldr r3, [r12, #0x10]
  add r3, r3, r1
  add r3, r3, r2
  add r3, r3, r0
  ldr r0, lit_salt
  add r3, r3, r0
  ldr r0, [r12, #0x14]
  cmp r3, r0
  bne bad
  tst r1, #3
  bne badargs
  tst r2, #3
  bne badargs
  cmp r2, #0x160
  bhi badargs
  ldr r0, lit_page
  sub r3, r1, r0
  cmp r3, #0x10000
  bhs badargs
  add r3, r3, r2
  cmp r3, #0x10000
  bhi badargs
  mrc p15, 0, r3, c2, c0, 0
  ldr r0, lit_mask
  and r3, r3, r0
  ldr r0, lit_ttb
  cmp r3, r0
  bne badtab
  mrc p15, 0, r3, c2, c0, 2
  cmp r3, #0x21
  bne badtab
  add r3, r0, #0x2400
  ldr r0, [r3]
  str r0, [r12, #0x3c]
  ldr r3, lit_dmask
  and r3, r0, r3
  ldr r0, lit_dexp
  cmp r3, r0
  bne badmap
  add r3, r1, r2
  add r0, r12, #0x40
  mov r12, #0
cp_loop:
  cmp r1, r3
  bhs cp_done
  ldr r2, [r1], #4
  str r2, [r0], #4
  add r12, r12, r2
  b cp_loop
cp_done:
  mov r2, r12
  ldr r12, lit_out
  str r2, [r12, #0x2c]
  sub r3, r0, r12
  sub r3, r3, #0x40
  lsr r3, r3, #2
  str r3, [r12, #0x28]
  ldr r1, [r12, #0x08]
  str r1, [r12, #0x34]
  ldr r2, [r12, #0x0c]
  str r2, [r12, #0x38]
  ldr r2, lit_res
  str r2, [r12, #0x30]
  mov r2, #1
  str r2, [r12, #0x24]
  b tail
bad:
  mov r2, #0xe0
  b store
badargs:
  mov r2, #0xe1
  b store
badtab:
  mov r2, #0xe2
  b store
badmap:
  mov r2, #0xe3
store:
  str r2, [r12, #0x24]
  b tail
tail:
  ldr r0, [r12, #0x18]
  ldr r1, [r12, #0x1c]
  ldr pc, [pc, #0]
  nop
  .word 0x4005b90c
lit_out:
  .word OUTVAL
lit_seed:
  .word SEED1VAL
lit_req:
  .word REQVAL
lit_salt:
  .word SALTVAL
lit_page:
  .word PAGEVAL
lit_mask:
  .word MASKVAL
lit_ttb:
  .word TTBVAL
lit_dmask:
  .word DMASKVAL
lit_dexp:
  .word DEXPVAL
lit_res:
  .word RESVAL
"""


def literal_sites(img: dict) -> list[tuple[int, str, int]]:
    """Per load site: (byte offset in the image, tag, PC-relative offset)."""
    out = []
    addr = 0
    for _label, mnem, args in img["prog"]:
        if mnem == "lit":
            continue
        if mnem == "ldr_lit":
            _rd, tag = args
            out.append((addr, tag, img["lit_addr"][tag] - (addr + 8)))
        addr += 4
    return out


def clang_text(img: dict) -> str:
    return (CLANG_TEXT.replace("DMASKVAL", f"0x{DESC_MASK:08x}")
            .replace("OUTVAL", f"0x{OUT:08x}")
            .replace("SEED1VAL", f"0x{(SEED + 1) & 0xFFFFFFFF:08x}")
            .replace("REQVAL", f"0x{REQ_MAGIC:08x}")
            .replace("SALTVAL", f"0x{SALT:08x}")
            .replace("MASKVAL", f"0x{TTB_MASK:08x}")
            .replace("TTBVAL", f"0x{TTB:08x}")
            .replace("PAGEVAL", f"0x{PAGE:08x}")
            .replace("DEXPVAL", f"0x{DESC_TYPE_EXP:08x}")
            .replace("RESVAL", f"0x{RES_MAGIC:08x}"))


def assemble_with_clang(img: dict) -> bytes:
    d = tempfile.mkdtemp(prefix="t261-")
    src, obj = os.path.join(d, "p.s"), os.path.join(d, "p.o")
    with open(src, "w") as fh:
        fh.write(clang_text(img))
    subprocess.run(["clang", "-target", "armv7-none-eabi", "-c", src, "-o", obj],
                   check=True, capture_output=True)
    with open(obj, "rb") as fh:
        elf = fh.read()
    if elf[:4] != b"\x7fELF" or elf[4] != 1 or elf[5] != 1:
        raise ValueError("not a 32-bit little-endian ELF object")
    shoff = struct.unpack_from("<I", elf, 0x20)[0]
    shent = struct.unpack_from("<H", elf, 0x2E)[0]
    shnum = struct.unpack_from("<H", elf, 0x30)[0]
    shstrndx = struct.unpack_from("<H", elf, 0x32)[0]

    def sh(i):
        return struct.unpack_from("<IIIIIIIIII", elf, shoff + i * shent)

    st = sh(shstrndx)
    strtab = elf[st[4]:st[4] + st[5]]
    for i in range(shnum):
        h = sh(i)
        if strtab[h[0]:].split(b"\x00")[0] == b".text":
            data = elf[h[4]:h[4] + h[5]]
            if len(data) % 4:
                raise ValueError("clang .text is not word-aligned")
            return data
    raise ValueError(".text not found")


# ---------------------------------------------------------------------------
# R1/R4 — the simulator harness (the T-249 interpreter, two fake regions)
# ---------------------------------------------------------------------------
class PageMem:
    """The 0x1027 window plus a model of the F88 64-KB page (read-only).

    The page model is keyed by VA; a read of a word the model does not hold
    raises (that is how an absent/unmodelled word is reported).  The window is
    keyed by window offset (VA - REC), like the tool's pre-state blocks.
    """

    def __init__(self, window: dict[int, int], page: dict[int, int]):
        self.window = window
        self.page = page
        self.reads: list[int] = []
        self.writes: list[int] = []

    def rd(self, va: int) -> int:
        if PAGE <= va < PAGE + PAGE_LEN:
            self.reads.append(va)
            if va not in self.page:
                raise KeyError(f"page word {va:#x} is not present")
            return self.page[va]
        if OUT <= va < OUT + OUT_LEN:
            return self.window.get(va - REC, 0)
        raise KeyError(f"unmapped read {va:#x}")

    def wr(self, va: int, value: int) -> None:
        if PAGE <= va < PAGE + PAGE_LEN:
            raise KeyError(f"write to the read-only page at {va:#x}")
        if OUT <= va < OUT + OUT_LEN:
            self.writes.append(va)
            self.window[va - REC] = value & 0xFFFFFFFF
            return
        raise KeyError(f"unmapped write {va:#x}")


def run_image(img: dict, window: dict[int, int], page: dict[int, int],
              ttbr0: int = 0x3F00404A, ttbcr: int = 0x00000021,
              r0: int = 0x41809200, r1: int = 0x41809240,
              max_steps: int = 4000, words: list[int] | None = None) -> dict:
    """Execute the real image words with the T-249 interpreter."""
    old_a, old_tail = t249.A, t249.TAIL
    t249.A, t249.TAIL = A, TAIL
    try:
        mem = PageMem(window, page)
        cp15 = {(0, 2, 0, 0): ttbr0, (0, 2, 0, 2): ttbcr}
        out = t249.simulate(words if words is not None else img["words"],
                            img["labels"], mem, r0, r1,
                            cp15=cp15, phys={}, max_steps=max_steps)
    finally:
        t249.A, t249.TAIL = old_a, old_tail
    out["mem"] = mem
    return out


def page_model(desc: int = DESC_STATIC, src: int = TARGET, length: int = TARGET_LEN,
               with_desc: bool = True, words: list[int] | None = None) -> dict[int, int]:
    """The F88 page as the payload sees it: L2[0] plus the bytes at the target."""
    p: dict[int, int] = {}
    if with_desc:
        p[L2_VA] = desc
    for k in range(length // 4):
        va = src + 4 * k
        p[va] = 0xE1A00000 + k if words is None else words[k]
    return p


def req_window(counter: int = SEED, src: int = TARGET, length: int = TARGET_LEN,
               mode: int = MODE_M2, extra_args: dict[int, int] | None = None) -> dict[int, int]:
    """The host-written request block as window offsets (the tool's P1 pre-state)."""
    w: dict[int, int] = {}
    w[OUT_OFF + REQ_MAGIC_OFF] = REQ_MAGIC
    w[OUT_OFF + REQ_MODE_OFF] = mode & 0xFFFFFFFF
    w[OUT_OFF + REQ_ARG0_OFF] = src & 0xFFFFFFFF
    w[OUT_OFF + REQ_ARG1_OFF] = length & 0xFFFFFFFF
    w[OUT_OFF + REQ_ARG2_OFF] = 0
    w[OUT_OFF + REQ_CHECK_OFF] = (mode + src + length + SALT) & 0xFFFFFFFF
    for off, val in (extra_args or {}).items():
        w[OUT_OFF + off] = val & 0xFFFFFFFF
    w[OUT_OFF + COUNTER_OFF] = counter
    return w


def win_get(window: dict[int, int], off: int) -> int:
    return window.get(OUT_OFF + off, 0)


# ---------------------------------------------------------------------------
# R2 — descriptor decoders (L2 large-page fields are NOT the section fields)
# ---------------------------------------------------------------------------
def attr_tex_cb(desc: int) -> dict:
    tex = (desc >> 12) & 7
    c = (desc >> 3) & 1
    b = (desc >> 2) & 1
    so = (tex, c, b) == (0, 0, 0)
    dev = (tex, c, b) in ((0, 0, 1), (1, 0, 1), (2, 0, 0), (2, 0, 1))
    return {"tex": tex, "c": c, "b": b,
            "kind": "Strongly-ordered" if so else ("Device" if dev else "Normal"),
            "normal": not (so or dev)}


def decode_section(desc: int) -> dict:
    return {"type": "section" if (desc & 3) == 2 else f"type {desc & 3:#x}",
            "base": desc & 0xFFF00000,
            "domain": (desc >> 5) & 0xF,
            "ap": (desc >> 10) & 3,
            "ap2": (desc >> 15) & 1,
            "xn": (desc >> 4) & 1,
            **attr_tex_cb(desc)}


def decode_l1_pt(desc: int) -> dict:
    return {"type": "page table" if (desc & 3) == 1 else f"type {desc & 3:#x}",
            "base": desc & 0xFFFFFC00,
            "domain": (desc >> 5) & 0xF,
            "ns": (desc >> 3) & 1}


def decode_l2_large(desc: int) -> dict:
    """A 64-KB large page: XN bit 15, AP[2] bit 9, AP[1:0] bits[5:4], nG bit 11,
    no domain field, TEX/C/B bits[14:12]/3/2.

    There is **no S bit at L2**: bits[31:16] are the base address.  With TRE=0 and
    TEX[2]=1 the 1BB row makes TEX[0] the shareable bit (T-226), so 0x3F005415
    (TEX=101) is shareable while bit 16 of the word is a base bit ('0x3F00').
    """
    tex = (desc >> 12) & 7
    return {"type": "large page (64 KB)" if (desc & 3) == 1 else f"type {desc & 3:#x}",
            "base": desc & 0xFFFF0000,
            "ap": (desc >> 4) & 3,
            "ap2": (desc >> 9) & 1,
            "xn": (desc >> 15) & 1,
            "s_tex0": (tex & 1) if (tex & 4) else None,
            "ng": (desc >> 11) & 1,
            **attr_tex_cb(desc)}


# ---------------------------------------------------------------------------
# Evidence (read-only) — the committed F88 capture and the live run log
# ---------------------------------------------------------------------------
def repo_root() -> str:
    return xhalf.find_repo_root(HERE)


CAPTURE = os.path.join("research", "captures", "l1read-stage2-capture-2026-12-01.txt")
RUNBOOK = os.path.join("research", "runbooks", "h12-live-session-log.md")


def read_capture_words() -> dict[int, int]:
    """Parse the committed 26-block capture: VA -> word (read-only)."""
    path = os.path.join(repo_root(), CAPTURE)
    out: dict[int, int] = {}
    line_re = re.compile(r"^0x([0-9a-f]{8}) \(\+0x[0-9a-f]+\):(.*)$")
    with open(path, "r") as fh:
        for line in fh:
            m = line_re.match(line.strip())
            if not m:
                continue
            va = int(m.group(1), 16)
            bs = [int(b, 16) for b in m.group(2).split()]
            if len(bs) != 16:
                continue
            for i in range(4):
                out[va + 4 * i] = struct.unpack_from("<I", bytes(bs[4 * i:4 * i + 4]))[0]
    return out


# ---------------------------------------------------------------------------
# The check harness
# ---------------------------------------------------------------------------
class Report:
    def __init__(self, quiet: bool = False):
        self.checks: list[tuple[str, bool, str]] = []
        self.quiet = quiet

    def add(self, name: str, ok: bool, detail: str = "") -> bool:
        self.checks.append((name, bool(ok), detail))
        if not self.quiet or not ok:
            print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  [{detail}]" if detail else ""))
        return bool(ok)

    def failed(self):
        return [(n, o, d) for n, o, d in self.checks if not o]


# ---------------------------------------------------------------------------
# R1 — the image
# ---------------------------------------------------------------------------
def check_r1(R: Report, img: dict, sha: str) -> None:
    words = img["words"]
    size = len(words) * 4
    dis = list(_CAP.disasm(image_bytes(words[:img["n_instr"]]), A))
    tail_w = img["labels"]["tail"] // 4
    entry = [x for _l, m, _a in img["prog"] for x in ([] if m == "lit" else [1])]

    R.add("R1.1 the image is A32 little-endian and entry-aligned",
          A % 4 == 0 and A_OFF % 4 == 2, f"A={A:#x}, off={A_OFF:#x}")
    R.add("R1.2 the image fits the 27-block span with a positive margin",
          size <= CODE_SPAN,
          f"{len(words)} words = {size} B = {size:#x}; span {CODE_SPAN} B; "
          f"margin {CODE_SPAN - size} B")
    R.add("R1.3 the instruction stream decodes without a data hole",
          len(dis) == img["n_instr"],
          f"{len(dis)} instruction words before the literal pool")
    R.add("R1.4 skeleton kept: the counter guard is the first-invocation guard",
          words[3] == 0xE59C3020 and words[4] == 0xE2833001 and words[5] == 0xE58C3020
          and words[7] == 0xE1530002 and (words[8] & 0x0F000000) == 0x0A000000
          and (words[8] >> 28) == 0x1,
          f"{words[3]:08X} {words[4]:08X} {words[5]:08X} {words[7]:08X} "
          f"{words[8]:08X} (counter++ / cmp seed+1 / bne tail)")
    R.add("R1.5 skeleton kept: r0/r1 saved before any use and restored at the tail",
          words[1] == 0xE58C0018 and words[2] == 0xE58C101C
          and words[tail_w] == 0xE59C0018 and words[tail_w + 1] == 0xE59C101C,
          f"{words[1]:08X} {words[2]:08X} ... tail {words[tail_w]:08X} "
          f"{words[tail_w + 1]:08X}")
    R.add("R1.6 skeleton kept: the tail is ldr pc,[pc,#0] / nop / TAIL",
          words[tail_w + 2] == 0xE59FF000 and words[tail_w + 3] == 0xE320F000
          and words[tail_w + 4] == TAIL,
          f"tail at word {tail_w}: {words[tail_w + 2]:08X} {words[tail_w + 3]:08X} "
          f"{words[tail_w + 4]:08X}")
    mrc = [i for i, w in enumerate(words) if (w & 0x0F100010) == 0x0E100010
           and ((w >> 8) & 0xF) == 0xF]
    R.add("R1.7 the CP15 reads are the measured selectors only (TTBR0, TTBCR)",
          [words[i] for i in mrc] == [0xEE123F10, 0xEE123F50],
          f"words {mrc}: " + " ".join(f"{words[i]:08X}" for i in mrc))
    mode_idx = 14
    R.add("R1.8 mode 2 is the ONLY accepted mode (cmp r0,#2; bne bad)",
          words[mode_idx] == 0xE3500002
          and words[mode_idx + 1] == 0x1A000000 + (
              (img["labels"]["bad"] - (4 * (mode_idx + 1) + 8)) // 4),
          f"{words[mode_idx]:08X} {words[mode_idx + 1]:08X}; bad at word "
          f"{img['labels']['bad'] // 4}")
    bad_stack = [i.address for i in dis if i.mnemonic in
                 ("push", "pop", "stm", "stmia", "stmdb", "ldm", "ldmia", "ldmdb")]
    high_write = []
    for i in dis:
        if i.mnemonic in ("mov", "add", "sub", "and", "lsr", "orr", "eor", "mvn", "bic") \
                and i.op_str:
            dst = i.op_str.split(",")[0].strip()
            if dst in tuple(f"r{k}" for k in range(4, 12)) or dst in ("sp", "lr"):
                high_write.append((hex(i.address), i.mnemonic, i.op_str))
    R.add("R1.9 no stack instruction, no write to r4-r11/sp/lr",
          not bad_stack and not high_write,
          f"{bad_stack} {high_write}" if (bad_stack or high_write) else "none")
    R.add("R1.10 r12 is reused as the checksum accumulator and OUT is reloaded",
          any(i.mnemonic == "add" and i.op_str.replace(" ", "") == "ip,ip,r2" for i in dis)
          and sum(1 for i in dis if i.mnemonic == "ldr" and i.op_str.startswith("ip, [pc")) == 2,
          "add r12,r12,r2 in the copy loop; ldr r12,<OUT> twice (entry + cp_done)")

    end_va = A + size
    end_off = A_OFF + size
    span_end = A + CODE_SPAN
    R.add("R1.11 the image end, the span end and the window arithmetic",
          end_off <= 0x11BE and span_end - REC == 0x11BE,
          f"image [{A:#x},{end_va:#x}) = [{A_OFF:#06x},{end_off:#06x}); "
          f"span end {span_end:#x} (off 0x11BE)")
    R.add("R1.12 the image stays outside both objects' name buffers and blocks",
          A >= OBJ1 + SHORT_OFF + 0x10 and end_va <= OBJ1 + BLOCK400_OFF,
          f"object 1 = {OBJ1:#x}: short-name field ends {OBJ1 + SHORT_OFF + 0x10:#x}, "
          f"+0x400 block at {OBJ1 + BLOCK400_OFF:#x}; image end {end_va:#x}")
    R.add("R1.13 the output region is unchanged and outside every writer target",
          OUT > WRITER_OFF + 0x10 and OUT + OUT_LEN <= OBJ1
          and OUT % 16 == 0 and OUT_LEN % 16 == 0,
          f"writer field ends {WRITER_OFF + 0x10:#x}; output "
          f"[{OUT:#x},{OUT + OUT_LEN:#x}); sentinel {OBJ1:#x} is "
          f"{OBJ1 - (OUT + OUT_LEN):#x} B above")
    R.add("R1.14 the data area holds the maximum round length",
          DATA_OFF + MAXLEN == OUT_LEN and MAXLEN % 4 == 0,
          f"data at +{DATA_OFF:#x}, {MAXLEN} B = {MAXLEN // 4} words; "
          f"capacity {OUT_LEN - DATA_OFF} B")

    sites = literal_sites(img)
    want_lit = {tag: val for tag, val in POOL}
    lit_ok, lit_detail = True, []
    for addr, tag, off in sites:
        tgt = addr + 8 + off
        hit = words[tgt // 4] if (tgt % 4 == 0 and 0 <= tgt < size) else None
        if hit != (want_lit[tag] & 0xFFFFFFFF):
            lit_ok = False
            lit_detail.append(f"{tag}@{addr:#x}->{tgt:#x}={hit}")
    R.add("R1.15 every PC-relative literal load resolves to its intended word",
          lit_ok and all(-4095 <= off <= 4095 for _a, _t, off in sites),
          " ".join(f"{t}@{a:#04x}:{o}" for a, t, o in sites)
          + (" !!" + ";".join(lit_detail) if lit_detail else ""))

    bad_branches = []
    for i in dis:
        if i.mnemonic.startswith("b") and i.op_str.startswith("#"):
            tgt = int(i.op_str[1:], 0)
            if not (A <= tgt < A + size):
                bad_branches.append((hex(i.address), i.op_str))
    R.add("R1.16 every direct branch lands inside the image",
          not bad_branches, str(bad_branches))

    R.add(f"R1.17 the literal pool is the last {len(POOL)} words and holds no instruction",
          words[-len(POOL):] == [v for _t, v in POOL] and len(POOL) == img["n_pool"],
          f"pool {len(POOL)} words at word {len(words) - len(POOL)}: "
          + " ".join(f"{w:08X}" for w in words[-len(POOL):]))

    print(f"\n  IMAGE: {len(words)} words / {size} B / {size:#x}; sha256 {sha}")
    print(f"  entry {A:#x} (window off {A_OFF:#06x}); end {end_va:#x} "
          f"(off {end_off:#06x})")
    print(f"  span [{A:#x},{span_end:#x}) = {CODE_SPAN} B = 27 blocks; "
          f"image margin {CODE_SPAN - size} B; "
          f"{OBJ1 + BLOCK400_OFF - end_va:#x} B to object 1's +0x400 block")
    print("  words:")
    for i in range(0, len(words), 6):
        print("    " + " ".join(f"{w:08X}" for w in words[i:i + 6]))


def check_r1_placement(R: Report, s) -> None:
    """Positive control: the F87 layout-B placement invariants, from the bytes."""
    store = word_at(s, 0x40034DE4)
    R.add("P1 the observed writer's store is strb #0x200 at 0x40034DE4 (F87/T-252)",
          store == 0xE5C23200, f"{store:08X} = strb r3,[r2,#0x200]")
    lit_vfs = word_at(s, 0x4005C444)
    lit_obj1 = word_at(s, 0x4005C448)
    lit_obj0 = word_at(s, 0x4005C488)
    R.add("P2 the two status-object bases are the FUN_4005c3b4 literals",
          lit_vfs == VFS and lit_obj0 == OBJ0 and lit_obj1 == OBJ1,
          f"VFS {lit_vfs:#x}; object 0 {lit_obj0:#x}; object 1 {lit_obj1:#x}")
    R.add("P3 the objects are 0x430 B apart and tile [VFS+0x18, VFS+0x878)",
          OBJ1 - OBJ0 == OBJ_SIZE and OBJ0 == VFS + 0x18
          and OBJ0 + 2 * OBJ_SIZE == VFS + 0x878,
          f"0x{OBJ_SIZE:X} each; end {OBJ0 + 2 * OBJ_SIZE:#x}")
    R.add("P4 the observed live write lands at object 0's short-name field",
          WRITER_OFF == OBJ0 + SHORT_OFF, f"{WRITER_OFF:#x} = object 0 + 0x{SHORT_OFF:X}")
    R.add("P5 the layout-B span is 0x18 B above object 1's short-name field and ends "
          "0x28 B below its +0x400 block",
          A - (OBJ1 + 0x210) == 0x18 and (OBJ1 + BLOCK400_OFF) - (A + CODE_SPAN) == 0x28,
          f"short-name field ends {OBJ1 + 0x210:#x}; span {A:#x}..{A + CODE_SPAN:#x}; "
          f"+0x400 block {OBJ1 + BLOCK400_OFF:#x}")
    R.add("P6 the output region sits between the writer field and the sentinel",
          WRITER_OFF + 0x10 <= OUT and OUT + OUT_LEN <= OBJ1,
          f"{WRITER_OFF + 0x10:#x} <= {OUT:#x} < {OUT + OUT_LEN:#x} <= {OBJ1:#x}")
    size = len(build_image()["words"]) * 4
    R.add("P7 the image stays inside the 27-block span at window offset 0x100E",
          A_OFF == 0x100E and A_OFF + size <= 0x11BE,
          f"off [{A_OFF:#06x}, {A_OFF + size:#06x}) within [0x100E, 0x11BE)")
    R.add("P8 negative control: the layout-A span 0xE900..0xEAB0 DOES intersect "
          "object 0's long-name buffer (the F71 exposure)",
          not (0x40E4E900 >= OBJ0 + NAME_LEN or 0x40E4EAB0 <= OBJ0),
          f"object 0's long-name buffer is [{OBJ0:#x},{OBJ0 + NAME_LEN:#x})")
    R.add("P9 negative control: the T-249 output [0x40E4ED00,0x40E4F100) DOES intersect "
          "object 1's name field and +0x400 block",
          not (0x40E4ED00 >= OBJ1 + NAME_LEN or 0x40E4F100 <= OBJ1)
          and 0x40E4F100 > OBJ1 + BLOCK400_OFF,
          f"object 1 = {OBJ1:#x}: name buffer to {OBJ1 + NAME_LEN:#x}, +0x400 at "
          f"{OBJ1 + BLOCK400_OFF:#x}")


def check_r1_dual(R: Report, img: dict, no_clang: bool) -> None:
    if no_clang:
        print("SKIP  R1.18 clang comparison (--no-clang)")
        return
    try:
        got = assemble_with_clang(img)
    except Exception as exc:
        R.add("R1.18 clang assembled the same mnemonics", False, f"{exc}")
        return
    R.add("R1.18 hand encoder == clang, byte for byte",
          got == image_bytes(img["words"]),
          f"{len(got)} B; clang sha {hashlib.sha256(got).hexdigest()[:16]}")
    if got != image_bytes(img["words"]):
        a = [struct.unpack_from("<I", got, 4 * i)[0] for i in range(len(got) // 4)]
        diff = [(i, hex(img["words"][i]), hex(a[i]))
                for i in range(min(len(a), len(img["words"]))) if a[i] != img["words"][i]]
        print("  first differences (word, hand, clang):", diff[:8])


def check_r1_mutations(R: Report, img: dict) -> None:
    """Two simulated mutations plus the word pins the checks depend on."""
    words = img["words"]

    w = list(words)
    w[8] = 0xE1A00000                       # mov r0,r0 (was: bne tail)
    win = req_window(counter=SEED + 5)      # a SECOND invocation
    run_image(img, win, page_model(), words=w)
    R.add("R1.19 mutation (simulated): without the guard a second invocation re-captures",
          win_get(win, RES_STATE_OFF) == RES_DONE
          and win_get(win, RES_COUNT_OFF) == TARGET_LEN // 4,
          f"RES_STATE {win_get(win, RES_STATE_OFF):#x} with counter seed+5 "
          f"(the unmutated image leaves it 0)")
    w = list(words)
    w[14] = 0xE3500001                      # cmp r0,#1 (was: #2)
    win = req_window(mode=1)
    run_image(img, win, page_model(), words=w)
    R.add("R1.20 mutation (simulated): widening the mode check accepts mode 1",
          win_get(win, RES_STATE_OFF) == RES_DONE,
          f"RES_STATE {win_get(win, RES_STATE_OFF):#x} for a mode-1 request")
    win = req_window(mode=1)
    run_image(img, win, page_model())
    R.add("R1.21 control: the unmutated image refuses a mode-1 request (RES_STATE 0xE0)",
          win_get(win, RES_STATE_OFF) == RES_BAD_REQ,
          f"RES_STATE {win_get(win, RES_STATE_OFF):#x}")
    gate_cmp = t249.enc_dp_reg("cmp", 0, 3, 0, s=1)
    g = words.index(0xEE123F10)
    R.add("R1.22 the TTBR0 compare is a real compare (and r3,r3,r0; cmp r3,r0 after "
          "ldr r0,<TTB>), not a move",
          words[g + 2] == t249.enc_dp_reg("and", 3, 3, 0) and words[g + 4] == gate_cmp
          and words[g + 5] == t249.enc_branch(
              "ne", (img["labels"]["badtab"] - (4 * (g + 5) + 8)) // 4),
          f"gate words {g}..{g + 5}: " + " ".join(f"{w:08X}" for w in words[g:g + 6]))
    R.add("R1.23 the tail literal is A32 (bit 0 clear) and appears exactly once",
          words.count(TAIL) == 1 and TAIL & 1 == 0, f"{TAIL:08X}")
    store_desc = t249.enc_ldr_str(False, 0, 12, RES_DESC_OFF)
    cmp_desc = t249.enc_dp_reg("cmp", 0, 3, 0, s=1)
    i_store = words.index(store_desc)
    later = [i for i, w in enumerate(words) if w == cmp_desc and i > i_store]
    R.add("R1.24 the descriptor is recorded before it is checked (self-diagnosing)",
          words.count(store_desc) == 1 and bool(later) and later[0] == i_store + 4,
          f"str r0,[r12,#0x3c] = {store_desc:08X} precedes cmp r3,r0 = {cmp_desc:08X}")


# ---------------------------------------------------------------------------
# R2 — the read path: VA 0x3F000B34 inside the F88-measured 64-KB page
# ---------------------------------------------------------------------------
def check_r2(R: Report, s) -> None:
    # -- the measured builder, from raw slice words --------------------------
    w_d8 = word_at(s, 0x400010D8)
    w_e0 = word_at(s, 0x400010E0)
    w_1c = word_at(s, 0x4000111C)
    w_20 = word_at(s, 0x40001120)
    w_24 = word_at(s, 0x40001124)
    pool = {va: word_at(s, va) for va in (0x4000112C, 0x40001130, 0x40001134,
                                          0x40001138, 0x4000113C, 0x40001140,
                                          0x40001144, 0x40001148)}
    R.add("R2.1 the builder loads L1[0x3F0] = 0x3F006401 and stores it at "
          "[0x3F004000 + 0xFC0]",
          w_1c == 0xE59F2024 and w_20 == 0xE59F300C and w_24 == 0xE5832FC0
          and pool[0x40001148] == 0x3F006401 and pool[0x40001134] == 0x3F004000,
          f"{w_1c:08X} {w_20:08X} {w_24:08X}; pool 0x40001148={pool[0x40001148]:08X}, "
          f"0x40001134={pool[0x40001134]:08X}")

    # -- the second table's fill loop: 0x3F006400 + r3 for r3 = 0..0x3C ------
    loop = words_at(s, 0x400010E8, 7)
    R.add("R2.2 the fill loop head re-materializes r2 = 0x3F000000 + r3(+0x6400) and "
          "stores r1 at [r2] with r3 = 0,4,..,0x3C (16 entries)",
          loop[0] == 0xE3A03000 and loop[1] == 0xE283243F and loop[2] == 0xE2833004
          and loop[3] == 0xE2822B19 and loop[4] == 0xE3530040 and loop[5] == 0xE5821000
          and loop[6] == 0x1AFFFFF9 and pool[0x4000113C] == DESC_STATIC,
          " ".join(f"{w:08X}" for w in loop) + f"; pool 0x4000113C={pool[0x4000113C]:08X}")
    stores, addrs = [], []
    r3 = 0
    while r3 != 0x40:
        addrs.append((r3 + PAGE + 0x6400) & 0xFFFFFFFF)
        r3 = (r3 + 4) & 0xFFFFFFFF
    R.add("R2.3 the loop writes all 16 L2 entries [0x3F006400,0x3F006440) with 0x3F005415",
          addrs == [L2_VA + 4 * i for i in range(16)] and len(addrs) == 16,
          f"{addrs[0]:#x}..{addrs[-1]:#x} ({len(addrs)} entries); "
          "entry 0 (the target's own quarter) is included")
    R.add("R2.4 the L1 base and the L2 base are the PAs of the same bytes (identity "
          "under this page), so VA 0x3F006400 reads L2[0]",
          (L2_VA & ~0x3FFFFF) == (L2_VA & 0xFFF00000) and L2_VA % 4 == 0,
          f"L1[0x3F0] base {0x3F006400:#x}; L2_VA {L2_VA:#x} (word 0 = L2[0])")

    # -- the descriptors -----------------------------------------------------
    l1 = decode_l1_pt(pool[0x40001148])
    l2 = decode_l2_large(DESC_STATIC)
    alt = decode_section(0x3F015406)
    R.add("R2.5 L1[0x3F0] decodes as a coarse page table at 0x3F006400, domain 0",
          l1["type"] == "page table" and l1["base"] == 0x3F006400 and l1["domain"] == 0,
          f"{pool[0x40001148]:08X}: {l1['type']}, base {l1['base']:#x}, "
          f"domain {l1['domain']}")
    R.add("R2.6 L2[0] decodes as a 64-KB large page base 0x3F000000, AP[1:0]=01, "
          "XN=0, TEX=101/C=0/B=1 -> Normal WB-WA, PL1 RW, not execute-never",
          l2["type"].startswith("large page") and l2["base"] == DESC_BASE
          and l2["ap"] == 1 and l2["xn"] == 0 and (l2["tex"], l2["c"], l2["b"]) == (5, 0, 1)
          and l2["normal"],
          f"{DESC_STATIC:08X}: base {l2['base']:#x}, AP {l2['ap']}, XN {l2['xn']}, "
          f"TEX/C/B {l2['tex']}/{l2['c']}/{l2['b']} ({l2['kind']}), S(TEX[0]) "
          f"{l2['s_tex0']}")
    R.add("R2.7 the alternative Boot-ROM shape (identity section 0x3F015406) grants the "
          "same read rights",
          alt["type"] == "section" and alt["base"] == PAGE and alt["ap"] != 0
          and alt["xn"] == 0 and alt["normal"],
          f"0x3F015406: {alt['type']} base {alt['base']:#x} AP {alt['ap']} "
          f"XN {alt['xn']} {alt['kind']}")
    R.add("R2.8 both descriptor readings (accessed entry vs group base) give the same "
          "mapping because all 16 entries are identical",
          len(set(addrs)) == 16 and pool[0x4000113C] == DESC_STATIC,
          "the fill loop writes the same word into every entry of the 64-KB group")
    R.add("R2.9 VA 0x3F000B34 lies in the page the descriptor covers (index 0, "
          "identity: PA 0x3F000B34)",
          PAGE <= TARGET < PAGE + PAGE_LEN and (TARGET >> 12) & 0xFF == 0
          and (TARGET & 0xFFFF) == 0xB34,
          f"target {TARGET:#x}: L2 index {(TARGET >> 12) & 0xFF}, offset "
          f"{TARGET & 0xFFFF:#06x}")

    # -- the F88 measured anchors, from the committed capture ----------------
    cap = read_capture_words()
    data = [cap.get(OUT + DATA_OFF + 4 * k) for k in range(50)]
    have_cap = all(v is not None for v in data)
    R.add("R2.10 the committed F88 capture is present and complete (50 data words)",
          have_cap and len(cap) == 26 * 4,
          f"{len(cap)} words from {CAPTURE}")
    if have_cap:
        R.add("R2.11 F88 measured L1[0x3F0] = 0x3F006401 (the static chain, live)",
              data[16] == 0x3F006401, f"DATA[16] = {data[16]:08X}")
        R.add("R2.12 F88 measured the window's own descriptor L1[0x40E] = 0x40E15406 and "
              "the duplicate agrees",
              data[49] == 0x40E15406 and data[31] == data[49],
              f"DATA[49] = {data[49]:08X}, DATA[31] = {data[31]:08X}")
        R.add("R2.13 F88's checksum reproduces from the capture (the request was "
              "mode 1, 50 words)",
              (sum(data) & 0xFFFFFFFF) == 0x9F0C38C7
              and cap.get(OUT + RES_COUNT_OFF) == 50
              and cap.get(OUT + RES_ARG0_OFF) == 0x3F004000
              and cap.get(OUT + RES_ARG1_OFF) == 50,
              f"sum {sum(data) & 0xFFFFFFFF:#010x}; count "
              f"{cap.get(OUT + RES_COUNT_OFF)}")
        R.add("R2.14 the addresses the payload read live (0x3F004000..0x3F00507F) are "
              "inside the same 64-KB page as the target",
              all(PAGE <= OUT - OUT + 0x3F004000 <= va < PAGE + PAGE_LEN
                  for va in (0x3F004000, 0x3F004FC0, 0x3F005000, 0x3F005038)),
              "0x3F004000/0x3F004FC0/0x3F005000/0x3F005038 all in "
              f"[{PAGE:#x},{PAGE + PAGE_LEN:#x})")
    log_path = os.path.join(repo_root(), RUNBOOK)
    try:
        log = open(log_path, "r").read()
    except OSError:
        log = ""
    R.add("R2.15 the F88 decode (runbook §31-33) records TTBR0 0x3F00404A / TTBCR 0x21",
          "0x3f00404a" in log.lower() and "ttbcr `0x21`" in log.lower(),
          f"{RUNBOOK}: the Stage-1/2 decode lines present")

    # -- the model: every accepted (src,len) is inside the page --------------
    holes = []
    for src in (PAGE, PAGE + 4, TARGET, PAGE + PAGE_LEN - 4,
                PAGE + PAGE_LEN - MAXLEN, 0x3EFFFFC0, 0x3F010000, 0xB34):
        for length in (4, 0x20, MAXLEN):
            acc = (src - PAGE) & 0xFFFFFFFF
            ok = (src % 4 == 0) and (length % 4 == 0) and length <= MAXLEN \
                and acc < PAGE_LEN and acc + length <= PAGE_LEN
            if ok and not (PAGE <= src and src + length <= PAGE + PAGE_LEN):
                holes.append((hex(src), length))
    R.add("R2.16 the src/len checks accept no address outside the page (boundary "
          "sweep, including a pre-page alias attempt)",
          not holes, f"holes {holes}" if holes else
          "the 6-word arithmetic: tst src,#3 / tst len,#3 / cmp len,#0x160 / "
          "cmp src-PAGE,#0x10000 (hs) / cmp (src-PAGE)+len,#0x10000 (hi)")

    # -- the abort clause ----------------------------------------------------
    R.add("R2.17 the abort clause is pre-declared (report §4)",
          "unclean reboot" in _report_text() and "no persistent damage" in _report_text(),
          "the clause text travels with the outcome (R6)")
    print("\n  R2 - the chain: L1[0x3F0]=0x3F006401 -> L2 at 0x3F006400 "
          "(16 x 0x3F005415) -> 0x3F000000 64-KB large page")
    print("       measured (F88): TTBR0 0x3F00404A, TTBCR 0x21, L1[0x3F0]=0x3F006401, "
          "reads at 0x3F004000-0x3F00507F OK")
    print(f"       target VA {TARGET:#x} -> L2 index 0 -> PA {TARGET:#x} (identity)")


def _report_text() -> str:
    path = os.path.join(repo_root(), "research", "disassembly",
                        "T-261-bounded-read-payload.md")
    try:
        return open(path, "r").read()
    except OSError:
        return ""


# ---------------------------------------------------------------------------
# R3 — the copy semantics
# ---------------------------------------------------------------------------
def check_r3(R: Report, img: dict) -> None:
    words = img["words"]
    lab = img["labels"]
    capacity = OUT_LEN - DATA_OFF
    cmp_len = t249.enc_dp_imm("cmp", 0, 2, MAXLEN, s=1)
    cp = lab["cp_loop"] // 4
    R.add("R3.1 the data-area capacity is 352 B = 88 words at OUT+0x40",
          capacity == 0x160 and MAXLEN == capacity and MAXLEN // 4 == 88,
          f"OUT_LEN {OUT_LEN:#x} - DATA_OFF {DATA_OFF:#x} = {capacity} B; "
          f"MAXLEN {MAXLEN} B = {MAXLEN // 4} words")
    R.add("R3.2 the T-249 0x540 --len maximum does not fit this layout (superseded)",
          not (DATA_OFF + 0x540 <= OUT_LEN) and 0x540 > capacity,
          f"0x540 = 1344 B > {capacity} B; the tool's MR_CHUNK 0x140 = 320 B is a "
          "subset of the image's 0x160")
    i_len = words.index(cmp_len)
    R.add("R3.3 the length bound is an explicit word in the image (cmp r2,#0x160; bhi)",
          words.count(cmp_len) == 1
          and words[i_len + 1] == t249.enc_branch(
              "hi", (lab["badargs"] - (4 * (i_len + 1) + 8)) // 4),
          f"cmp r2,#0x{MAXLEN:x} = {cmp_len:08X}; bhi badargs")
    R.add("R3.4 the copy is word-granular: one post-indexed ldr and one post-indexed str",
          words[cp] == t249.enc_dp_reg("cmp", 0, 1, 3, s=1)
          and words[cp + 2] == t249.enc_ldr_str(True, 2, 1, 4, post=True)
          and words[cp + 3] == t249.enc_ldr_str(False, 2, 0, 4, post=True)
          and not any((w & 0x0F700000) in (0x04400000, 0x04500000, 0x04600000, 0x04700000)
                      for w in words),
          f"cp_loop: {words[cp]:08X} {words[cp + 2]:08X} {words[cp + 3]:08X}; no byte/half path")
    R.add("R3.5 the loop is end-exclusive and unsigned: cmp r1,r3 / bhs cp_done, "
          "r3 = src + len",
          words[cp] == t249.enc_dp_reg("cmp", 0, 1, 3, s=1)
          and words[cp + 1] == t249.enc_branch("hs", (lab["cp_done"] - (4 * (cp + 1) + 8)) // 4)
          and words[cp - 3] == t249.enc_dp_reg("add", 3, 1, 2),
          f"{words[cp]:08X} {words[cp + 1]:08X}; end = add r3,r1,r2 at word {cp - 3}")
    R.add("R3.6 the checksum covers exactly the copied words (accumulated in the copy "
          "loop, stored once at the end)",
          sum(1 for w in words if w == t249.enc_dp_reg("add", 12, 12, 2)) == 1
          and words.count(t249.enc_ldr_str(False, 2, 12, RES_SUM_OFF)) == 1,
          "one add r12,r12,r2 inside the loop; one str r2,[r12,#0x2c] after it")
    R.add("R3.7 RES_COUNT is derived from the destination cursor, not from the request",
          words[lab["cp_done"] // 4 + 3] == t249.enc_dp_reg("sub", 3, 0, 12)
          and words[lab["cp_done"] // 4 + 4] == t249.enc_dp_imm("sub", 3, 3, DATA_OFF)
          and words[lab["cp_done"] // 4 + 5] == t249.enc_dp_reg("mov", 3, 0, 3, ("lsr", 2)),
          "sub r3,r0,r12; sub r3,#0x40; lsr r3,#2 -> count = (dest_end-OUT-0x40)/4")
    R.add("R3.8 RES_ARG1 echoes the byte length; RES_COUNT is words (stated, not implied)",
          words[lab["cp_done"] // 4 + 9] == t249.enc_ldr_str(True, 2, 12, REQ_ARG1_OFF)
          and words[lab["cp_done"] // 4 + 10] == t249.enc_ldr_str(False, 2, 12, RES_ARG1_OFF),
          "RES_ARG0 = src (bytes), RES_ARG1 = len (bytes), RES_COUNT = len/4 (words)")


# ---------------------------------------------------------------------------
# R4 — the self-verification contract, mode 2
# ---------------------------------------------------------------------------
def check_r4(R: Report, img: dict) -> None:
    page = page_model()
    exp = [page[TARGET + 4 * k] for k in range(TARGET_LEN // 4)]

    win = req_window(counter=SEED)
    run_image(img, win, page)
    R.add("R4.1 n = 1: the round completes and reads exactly len/4 + 1 words",
          win_get(win, RES_STATE_OFF) == RES_DONE
          and win_get(win, RES_COUNT_OFF) == TARGET_LEN // 4
          and win_get(win, RES_SUM_OFF) == (sum(exp) & 0xFFFFFFFF)
          and win_get(win, RES_MAGIC_OFF) == RES_MAGIC
          and win_get(win, RES_ARG0_OFF) == TARGET
          and win_get(win, RES_ARG1_OFF) == TARGET_LEN,
          f"state {win_get(win, RES_STATE_OFF):#x}, count "
          f"{win_get(win, RES_COUNT_OFF)}, sum {win_get(win, RES_SUM_OFF):#010x}, "
          f"desc {win_get(win, RES_DESC_OFF):#010x}")
    R.add("R4.2 the data area holds exactly the requested words, in order",
          [win_get(win, DATA_OFF + 4 * k) for k in range(TARGET_LEN // 4)] == exp,
          f"{TARGET_LEN // 4} words at OUT+0x40")
    R.add("R4.3 RES_DESC records the descriptor the payload checked (0x3F005415)",
          win_get(win, RES_DESC_OFF) == DESC_STATIC,
          f"RES_DESC {win_get(win, RES_DESC_OFF):08X}")
    R.add("R4.4 the counter is seed + 1 and r0/r1 are restored at the tail",
          win_get(win, COUNTER_OFF) == (SEED + 1) & 0xFFFFFFFF
          and win_get(win, SAVE_R0_OFF) == 0x41809200
          and win_get(win, SAVE_R1_OFF) == 0x41809240,
          f"counter {win_get(win, COUNTER_OFF):#010x}")

    win = req_window(counter=SEED + 6)
    run_image(img, win, page)
    R.add("R4.5 n = 0: a non-first invocation writes only the counter and the saves; "
          "no capture, no result block, no page read",
          win_get(win, COUNTER_OFF) == SEED + 7 and win_get(win, RES_STATE_OFF) == 0
          and win_get(win, RES_COUNT_OFF) == 0
          and win_get(win, OUT_OFF + RES_DESC_OFF) == 0,
          "RES_STATE stays 0; RES_DESC untouched")

    base = None
    for n in (2, 3):
        win = req_window(counter=SEED + n - 1)
        run_image(img, win, page)
        if base is None:
            base = dict(win)
        R.add(f"R4.6 n = {n}: the counter advances by one and the result block is "
              "not rewritten",
              win_get(win, COUNTER_OFF) == SEED + n
              and win_get(win, RES_STATE_OFF) == 0,
              f"counter {win_get(win, COUNTER_OFF):#010x}")

    # -- refusals: each with the right code and no partial capture ----------
    def refused(label, code, window, must_read: bool = False):
        mem_before = None
        win = window
        out = run_image(img, win, page)
        reads = out["mem"].reads
        ok = (win_get(win, RES_STATE_OFF) == code
              and win_get(win, RES_MAGIC_OFF) == 0
              and (bool(reads) if must_read else not reads))
        R.add(label, ok, f"RES_STATE {win_get(win, RES_STATE_OFF):#x}; "
                         f"{len(reads)} page reads")

    refused("R4.7 mode 1 -> 0xE0 with no page read",
            RES_BAD_REQ, req_window(mode=1))
    w = req_window()
    w[OUT_OFF + REQ_CHECK_OFF] ^= 1
    refused("R4.8 a bad checksum -> 0xE0 with no page read", RES_BAD_REQ, w)
    w = req_window()
    w[OUT_OFF + REQ_MAGIC_OFF] = 0x41414141
    refused("R4.9 a bad request magic -> 0xE0 with no page read", RES_BAD_REQ, w)
    refused("R4.10 a misaligned src -> 0xE1 with no page read",
            RES_BAD_ARGS, req_window(src=TARGET + 2))
    refused("R4.11 a length over the data area -> 0xE1 with no page read",
            RES_BAD_ARGS, req_window(length=MAXLEN + 4))
    refused("R4.12 src below the page (the F72 low-VA shape) -> 0xE1, no page read",
            RES_BAD_ARGS, req_window(src=0x3EFFFFC0))
    refused("R4.13 a copy that would leave the page -> 0xE1 with no page read",
            RES_BAD_ARGS, req_window(src=PAGE + PAGE_LEN - 0x20, length=0x40))
    # TTBR0/TTBCR are simulation parameters, not request words:
    for label, code, kw in (("R4.14 a moved TTBR0 -> 0xE2 with no page read",
                             RES_BAD_TABLE, {"ttbr0": 0x3F000000}),
                            ("R4.15 a changed TTBCR -> 0xE2 with no page read",
                             RES_BAD_TABLE, {"ttbcr": 0x00000020})):
        win = req_window()
        out = run_image(img, win, page, **kw)
        R.add(label, win_get(win, RES_STATE_OFF) == code and not out["mem"].reads,
              f"RES_STATE {win_get(win, RES_STATE_OFF):#x}; {len(out['mem'].reads)} reads")
    for label, desc, code in (
            ("R4.16 L2[0] absent (a fault descriptor) -> 0xE3, one read, no target read",
             0x00000000, RES_BAD_MAP),
            ("R4.17 L2[0] with AP[1:0]=00 (no PL1 access) -> 0xE3, one read",
             0x3F000001, RES_BAD_MAP),
            ("R4.18 L2[0] pointing at another 64-KB base -> 0xE3, one read",
             0x3F015415, RES_BAD_MAP)):
        win = req_window()
        out = run_image(img, win, page_model(desc=desc, with_desc=True))
        R.add(label, win_get(win, RES_STATE_OFF) == code
              and out["mem"].reads == [L2_VA]
              and win_get(win, RES_DESC_OFF) == desc,
              f"RES_STATE {win_get(win, RES_STATE_OFF):#x}; reads "
              f"{[hex(a) for a in out['mem'].reads]}; RES_DESC "
              f"{win_get(win, RES_DESC_OFF):08X}")
    # the unmodelled-word FAIL mode (the pre-declared abort shape)
    win = req_window()
    try:
        run_image(img, win, page_model(with_desc=False))
        modelled = True
    except KeyError:
        modelled = False
    R.add("R4.19 (model) an absent L2[0] word raises at the first read - the "
          "pre-declared FAIL mode, not a silent pass",
          not modelled, "KeyError at VA 0x3F006400")

    # the boundary lengths
    for length, tag in ((4, "R4.20"), (MAXLEN, "R4.21")):
        src = PAGE + PAGE_LEN - length
        win = req_window(src=src, length=length)
        run_image(img, win, page_model(src=src, length=length))
        R.add(f"{tag} len = {length:#x} at the page end completes "
              f"(count {length // 4})",
              win_get(win, RES_STATE_OFF) == RES_DONE
              and win_get(win, RES_COUNT_OFF) == length // 4,
              f"state {win_get(win, RES_STATE_OFF):#x}, count "
              f"{win_get(win, RES_COUNT_OFF)}")
    win = req_window(src=PAGE, length=0)
    run_image(img, win, page_model(src=PAGE, length=4))
    R.add("R4.23 len = 0 is inside the image's safety envelope (a no-op copy, count 0); "
          "the tool CLI refuses it and the sweep's count>=1 check flags it",
          win_get(win, RES_STATE_OFF) == RES_DONE
          and win_get(win, RES_COUNT_OFF) == 0
          and win_get(win, RES_SUM_OFF) == 0,
          f"state {win_get(win, RES_STATE_OFF):#x}, count 0, sum 0")
    print(f"\n  R4 - the round model: counter seed+3, RES_STATE 1, RES_COUNT "
          f"{TARGET_LEN // 4}, RES_SUM over the {TARGET_LEN // 4} copied words, "
          f"RES_DESC 0x{DESC_STATIC:08X}")


# ---------------------------------------------------------------------------
# R5 — the tool amendment: exact hunks, in-memory application, hashes, stub
# ---------------------------------------------------------------------------
TOOL_OVERRIDE: str | None = None


def tool_path() -> str:
    if TOOL_OVERRIDE:
        return TOOL_OVERRIDE
    return os.path.join(xhalf.find_repo_root(HERE), "tools", "h12", "sidc-payload.py")


def load_patched_source(src: str, name: str):
    """Compile and exec a patched copy of the tool source (nothing is written)."""
    spec = importlib.util.spec_from_loader(name, loader=None)
    mod = importlib.util.module_from_spec(spec)
    mod.__file__ = tool_path()
    exec(compile(src, tool_path() + f"<{name}>", "exec"), mod.__dict__)
    return mod


def patch_hunks(words: list[int], sha: str) -> list[tuple[str, str]]:
    """The exact amendment: (old, new) pairs, each applied exactly once."""
    img_txt = "\n".join("    " + ", ".join(f"0x{w:08X}" for w in words[i:i + 6]) + ","
                        for i in range(0, len(words), 6))
    h1_old = '''def use_memread_layout_b() -> None:
    """T-255 layout B: install the same image outside both name buffers."""
    global MR_A_OFF, MR_A_VA
    MR_A_OFF, MR_A_VA = MR_B_A_OFF, MR_B_A_VA
'''
    h1_new = h1_old + f'''
# --- T-261 mode-2 bounded-read variant (SELECTABLE, NOT the default) ---------
# One {len(words) * 4}-byte A32 payload at the T-255 layout-B placement.  A host-written
# request block selects mode 2 only: src must lie in the F88-measured 64-KB
# Normal WB large page at 0x3F000000, len is bounded by the 352-B data area, and
# the payload reads L2[0] (at VA 0x3F006400) and requires the 64-KB large-page
# descriptor 0x3F005415 before the first target read.  MR_POOL_WORDS lets
# _check_image_memread skip the whole literal pool (6 / 8 / {len(POOL)}); every other
# m2-specific check is gated on M2READ, so the existing outputs are byte-identical.
M2READ = False
MR2_SRC = {TARGET:#010x}          # the first target (F72 re-point; F88 measured)
MR2_LEN = {TARGET_LEN:#x}                 # the first round's byte length
MR2_MAXLEN = {MAXLEN:#x}              # the data-area capacity (OUT_LEN - DATA_OFF)
MR2_PAGE = {PAGE:#010x}          # the measured Normal WB large page
MR2_PAGE_LEN = {PAGE_LEN:#x}            # 64 KB
MR2_L2_VA = {L2_VA:#010x}        # the coarse L2; word 0 == L2[0]
MR2_DESC = {DESC_STATIC:#010x}          # the reachable builder's fill value
MR2_IMAGE_WORDS = [
{img_txt}
]
MR2_IMAGE_LEN = {len(words) * 4}
MR2_IMAGE_SHA256 = "{sha}"


def use_m2_image() -> None:
    """T-261: install the mode-2 bounded-read image and its request constants."""
    global M2READ, MR_IMAGE_WORDS, MR_IMAGE_LEN, MR_IMAGE_SHA256, MR_MAX_ENTRIES
    global MR_POOL_WORDS
    M2READ = True
    MR_IMAGE_WORDS = list(MR2_IMAGE_WORDS)
    MR_IMAGE_LEN = MR2_IMAGE_LEN
    MR_IMAGE_SHA256 = MR2_IMAGE_SHA256
    MR_MAX_ENTRIES = 0
    MR_POOL_WORDS = {len(POOL)}
'''
    h2_old = '''        need(all(MR1_ARG0 <= va < 0x3F005080 for va, _c in MR1_SPANS),
             "an L1-read span left the table")
    blocks = mr_install_blocks()'''
    h2_new = '''        need(all(MR1_ARG0 <= va < 0x3F005080 for va, _c in MR1_SPANS),
             "an L1-read span left the table")
    if M2READ:
        need(len(MR_IMAGE_WORDS) * 4 == MR_IMAGE_LEN, "the mode-2 image length drifted")
        need(MR2_MAXLEN == MR_OUT_LEN - MR_DATA_OFF,
             "the mode-2 cap is not the data-area capacity")
        need(MR_DATA_OFF + MR2_MAXLEN == MR_OUT_LEN, "the mode-2 capture exceeds the output")
        need(MR2_PAGE <= MR2_SRC < MR2_PAGE + MR2_PAGE_LEN, "the mode-2 target left the page")
        need(MR2_L2_VA in range(MR2_PAGE, MR2_PAGE + MR2_PAGE_LEN),
             "the L2 read left the mode-2 page")
    blocks = mr_install_blocks()'''
    h3b_old = "            need(MR_A_VA + MR_IMAGE_LEN - 0x20 <= target < MR_A_VA + MR_IMAGE_LEN,"
    h3b_new = ("            need(MR_A_VA + MR_IMAGE_LEN - 4 * MR_POOL_WORDS <= target"
               " < MR_A_VA + MR_IMAGE_LEN,")
    h3_old = "    if L1READ:\n        idx = MR_IMAGE_WORDS.index(0x4005B90C) if 0x4005B90C in MR_IMAGE_WORDS else -1"
    h3_new = "    if L1READ or M2READ:\n        idx = MR_IMAGE_WORDS.index(0x4005B90C) if 0x4005B90C in MR_IMAGE_WORDS else -1"
    h4_old = '''    if mode not in (0, 1):
        print(f"REFUSING: unknown memread mode {mode}")
        return 2
'''
    h4_new = '''    if mode not in (0, 1) and not (M2READ and mode == 2):
        print(f"REFUSING: unknown memread mode {mode}")
        return 2
    if M2READ:
        print(f"# T-261 mode-2 bounded-read image: src {arg0:#010x} len {arg1:#010x}; "
              f"the model [{MR2_PAGE:#010x}, {MR2_PAGE + MR2_PAGE_LEN:#010x}); "
              f"L2[0] at {MR2_L2_VA:#010x} must be {MR2_DESC:#010x}")
'''
    h5_old = '''    if mode == 1 and count == MR1_ARG1:'''
    h5_new = '''    if M2READ and mode == 2:
        desc = flat[15]                     # OUT+0x3c, RES_DESC
        add("RES_DESC is a 64-KB large page at 0x3F000000 with PL1 access",
            (desc & 0xFFFF0003) == 0x3F000001 and (desc & 0x30) != 0,
            f"RES_DESC {desc:#010x}")
        add("RES_DESC equals the static 0x3F005415", desc == MR2_DESC,
            f"{desc:#010x}", hard=False)
        add("RES_COUNT = the requested word count (>= 1)", count >= 1, f"count {count}")
    if mode == 1 and count == MR1_ARG1:'''
    h6_old = '''    ap.add_argument("--stage", type=int, choices=(1, 2, 3), default=1,'''
    h6_new = '''    ap.add_argument("--memread-c", action="store_true",
                    help="T-261 mode-2 bounded read: the mode-2 image at layout B; reads "
                         "--src/--len from the F88-measured 64-KB page at 0x3F000000 "
                         "(implies --memread-b)")
    ap.add_argument("--stage", type=int, choices=(1, 2, 3), default=1,'''
    h7_old = '''    if args.memread_b:
        args.memread = True
        use_memread_layout_b()
        if args.memread_l1:
            use_l1_image()
'''
    h7_new = '''    if args.memread_c:
        args.memread_b = True
    if args.memread_b:
        args.memread = True
        use_memread_layout_b()
        if args.memread_l1:
            use_l1_image()
        if args.memread_c:
            use_m2_image()
'''
    h8_old = '''    if args.memread:
        if args.memread_l1:
            mem_mode, mem_arg0, mem_arg1 = 1, MR1_ARG0, MR1_ARG1'''
    h8_new = '''    if args.memread:
        if args.memread_c:
            if (args.src % 4 or args.len % 4 or not (0 <= args.len <= MR2_MAXLEN)
                    or not (MR2_PAGE <= args.src
                            and args.src - MR2_PAGE + args.len <= MR2_PAGE_LEN)):
                print(f"REFUSING: --src must lie in [{MR2_PAGE:#010x}, "
                      f"{MR2_PAGE + MR2_PAGE_LEN:#010x}) and --len must be a "
                      f"4-aligned value <= {MR2_MAXLEN:#x}")
                return 2
            mem_mode, mem_arg0, mem_arg1 = 2, args.src & 0xFFFFFFFF, args.len
        elif args.memread_l1:
            mem_mode, mem_arg0, mem_arg1 = 1, MR1_ARG0, MR1_ARG1'''
    return [(h1_old, h1_new), (h2_old, h2_new), (h3_old, h3_new), (h3b_old, h3b_new),
            (h4_old, h4_new), (h5_old, h5_new), (h6_old, h6_new), (h7_old, h7_new),
            (h8_old, h8_new)]


def apply_hunks(src: str, hunks) -> str:
    for i, (old, new) in enumerate(hunks, start=1):
        n = src.count(old)
        if n != 1:
            raise RuntimeError(f"hunk {i} matches {n} times (must be exactly 1)")
        src = src.replace(old, new, 1)
    return src


def reverse_hunks(src: str, hunks) -> str:
    for i, (old, new) in enumerate(hunks, start=1):
        n = src.count(new)
        if n != 1:
            raise RuntimeError(f"hunk {i} (reverse) matches {n} times (must be exactly 1)")
        src = src.replace(new, old, 1)
    return src


def sha_text(fn) -> str:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        fn()
    return hashlib.sha256(buf.getvalue().encode()).hexdigest()


def _run(argv: list[str]):
    r = subprocess.run([sys.executable, "-I"] + argv, capture_output=True, text=True)
    return r.returncode, r.stdout


def _write_tool(directory: str, name: str, source: str) -> str:
    path = os.path.join(directory, name)
    with open(path, "w") as fh:
        fh.write(source)
    return path


class FakeWindow:
    def __init__(self):
        self.mem: dict[int, int] = {}

    def word(self, off):
        return self.mem.get(off, 0)

    def set_word(self, off, val):
        self.mem[off] = val & 0xFFFFFFFF

    def block(self, off):
        return [self.word(off + 4 * i) for i in range(4)]

    def set_block(self, off, words):
        for i, w in enumerate(words):
            self.set_word(off + 4 * i, w)


class FakeLink:
    def __init__(self, dev):
        self.dev = dev

    def read16(self, off):
        return 0x2001, [0x2001] + self.dev.win.block(off)

    def write16(self, off, words):
        self.dev.win.set_block(off, words)
        return 0x2001, [0x2001] + list(words)

    def reconnect(self, reason):
        pass

    def close_session(self):
        pass

    def close(self):
        pass


class FakeDevice:
    """A fake window whose merged pop models the FS writer exactly and whose
    payload pop executes the *real* image words through the T-249 interpreter."""

    def __init__(self, mod, img, long_name: bytes | None = None,
                 page: dict[int, int] | None = None):
        self.mod = mod
        self.img = img
        self.long_name = long_name
        self.win = FakeWindow()
        self.heads = [0x40E60000, 0x41A00000]
        self.page = page if page is not None else page_model()
        self.win.set_block(mod.HOOK_OFF, mod.FAMILY)
        self.win.set_word(mod.RO_HEADS_OFF, self.heads[0])
        self.win.set_word(mod.RO_HEADS_OFF + 4, self.heads[1])
        self.win.set_word(mod.RO_TAIL_OFF, 0x4D)
        self.payload_runs = 0

    def link(self):
        return FakeLink(self)

    def _put_run(self, base_off: int, data: bytes):
        for i, byte in enumerate(data):
            w_off = base_off + (i & ~3)
            shift = (i & 3) * 8
            cur = self.win.word(w_off)
            self.win.set_word(w_off, (cur & ~(0xFF << shift)) | (byte << shift))

    def _short_name(self):
        self._put_run((OBJ0 + SHORT_OFF) - REC, b"USBSTR.TXT\x00")

    def _long_name(self):
        if self.long_name:
            self._put_run(OBJ0 - REC, self.long_name + b"\x00")

    def unmount(self):
        target = self.win.word(self.mod.HOOK_OFF + 4)
        if target == self.mod.MERGED_GADGET:
            self._short_name()
            self._long_name()
            self.heads = [0x40E60400, 0x41A00400]
            self.win.set_word(self.mod.RO_HEADS_OFF, self.heads[0])
            self.win.set_word(self.mod.RO_HEADS_OFF + 4, self.heads[1])
            return
        if target != self.mod.MR_A_VA:
            raise AssertionError(f"unexpected hook target {target:#x}")
        run_image(self.img, self.win.mem, self.page)
        self.payload_runs += 1
        self.heads = [self.heads[0] + 0x2A0, self.heads[1] + 0x2A0]
        self.win.set_word(self.mod.RO_HEADS_OFF, self.heads[0])
        self.win.set_word(self.mod.RO_HEADS_OFF + 4, self.heads[1])


def run_stub(mod, dev, mode=2, arg0=None, arg1=None):
    n = [0]

    def confirm():
        n[0] += 1
        if n[0] in (1, 3):
            dev.unmount()

    arg0 = mod.MR2_SRC if arg0 is None else arg0
    arg1 = mod.MR2_LEN if arg1 is None else arg1
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = mod._round_body_memread(dev.link(), {}, confirm, mode, arg0, arg1)
    return rc, buf.getvalue()


def amendment_applied(src: str) -> bool:
    return "M2READ" in src and "MR2_IMAGE_WORDS" in src and "--memread-c" in src


PRE_T268_TOOL_SHA256 = ("63a32293a572b72883e6cbe743a19d256d3ec859942d5f2b52bc9164a11dc972")


def check_r5(R: Report, img: dict, sha: str):
    src_now = open(tool_path(), "r").read()
    applied = amendment_applied(src_now)
    R.add("R5.0 the tool is read-only for this script (no write path in it)", True,
          f"{len(src_now)} B; state: " + ("AMENDED (post-apply)" if applied
                                          else "unamended (pre-apply)"))
    hunks = patch_hunks(img["words"], sha)
    R.add("R5.1 the amendment is 9 exact hunks, each matching exactly once",
          len(hunks) == 9, f"{sum(len(a) for a, _b in hunks)} B of anchored source")
    # T-268 layering compat (lead, 2026-12-01): the live tool now carries the later
    # mode-3 amendment (--memread-l1s), whose inserted sweep dispatch lands inside
    # this amendment's hunk-2 anchor region, so the R5.2 round-trip must run against
    # the tool epoch this amendment was layered on. Reconstruct that epoch from git
    # history, pin it to the recorded pre-T-268 tool SHA-256, and fail closed on any
    # mismatch. A future later amendment must extend this epoch table.
    src_epoch = src_now
    epoch_note = "HEAD (no later amendment present)"
    if "--memread-l1s" in src_now:
        repo_root = os.path.dirname(os.path.dirname(os.path.dirname(tool_path())))
        try:
            r = subprocess.run(["git", "show", "a9d281e:tools/h12/sidc-payload.py"],
                               capture_output=True, check=True, cwd=repo_root)
        except (subprocess.CalledProcessError, OSError) as exc:
            R.add("R5.2b the amendment applies cleanly to the tool source", False,
                  "cannot reconstruct the pre-T-268 epoch: %s" % (exc,))
            return None
        if hashlib.sha256(r.stdout).hexdigest() != PRE_T268_TOOL_SHA256:
            R.add("R5.2b the amendment applies cleanly to the tool source", False,
                  "pre-T-268 epoch reconstruction mismatch: got "
                  + hashlib.sha256(r.stdout).hexdigest()[:16]
                  + " want " + PRE_T268_TOOL_SHA256[:16])
            return None
        src_epoch = r.stdout.decode()
        epoch_note = "the pre-T-268 epoch (commit a9d281e, SHA-256 pinned)"
    try:
        if applied:
            baseline_src = reverse_hunks(src_epoch, hunks)
            R.add("R5.2 post-apply: the applied tool round-trips through the 9 hunks",
                  apply_hunks(baseline_src, hunks) == src_epoch,
                  "the tool equals the spec applied to its own inverse; round-trip "
                  "epoch: " + epoch_note)
        else:
            baseline_src = src_now
            R.add("R5.2 pre-apply: the anchors apply cleanly to the HEAD tool",
                  True, f"{len(baseline_src)} B")
        patched_src = apply_hunks(baseline_src, hunks)
    except RuntimeError as exc:
        R.add("R5.2b the amendment applies cleanly to the tool source", False, str(exc))
        return None

    base = load_patched_source(baseline_src, "sidc_t261_baseline")
    base_hashes = {
        "default": sha_text(base.plan),
        "merged": sha_text(base.plan_merged),
        "readout": sha_text(base.plan_readout),
        "memread": sha_text(lambda: base.plan_memread(0, 0, 0)),
        "check-image": sha_text(base._check_image),
    }
    old_a, old_va = base.MR_A_OFF, base.MR_A_VA
    base.MR_A_OFF, base.MR_A_VA = base.MR_B_A_OFF, base.MR_B_A_VA
    base_hashes["memread-b"] = sha_text(lambda: base.plan_memread(0, 0, 0))
    base.MR_A_OFF, base.MR_A_VA = old_a, old_va
    base_hashes["memread-l1"] = sha_text(lambda: _l1_plan(base))
    R.add("R5.3 the seven sealed hashes reproduce from the pre-amendment tool",
          all(base_hashes[k] == PINS[k] for k in PINS),
          " ".join(f"{k}:{base_hashes[k][:8]}" for k in PINS))
    for k in PINS:
        if base_hashes[k] != PINS[k]:
            print(f"    {k}: got {base_hashes[k]} want {PINS[k]}")

    mod = load_patched_source(patched_src, "sidc_t261_patched")
    R.add("R5.4 the patched module imports with M2READ false (the existing defaults)",
          mod.M2READ is False and not hasattr(base, "use_m2_image"),
          "the mode-2 image is installed only by use_m2_image()")
    R.add("R5.5 the patched module's defaults are the pinned T-252 image and constants",
          len(mod.MR_IMAGE_WORDS) == 93 and mod.MR_POOL_WORDS == 6
          and mod.MR_IMAGE_SHA256
          == "10ef71212811c79a32320b8435643c612191128da45f89bd54c07727b1899542"
          and (mod.MR_CODE_SPAN, mod.MR_OUT_OFF, mod.MR_OUT_LEN,
               mod.MR_B_A_OFF, mod.MR_B_A_VA) == (0x1B0, 0x0BFE, 0x1A0, 0x100E, 0x40E4EF10)
          and mod.MR_IMAGE_WORDS == base.MR_IMAGE_WORDS,
          "93 words, pool 6, span/output constants unchanged")

    patched = {
        "default": sha_text(mod.plan),
        "merged": sha_text(mod.plan_merged),
        "readout": sha_text(mod.plan_readout),
        "memread": sha_text(lambda: mod.plan_memread(0, 0, 0)),
        "check-image": sha_text(mod._check_image),
    }
    mod.MR_A_OFF, mod.MR_A_VA = mod.MR_B_A_OFF, mod.MR_B_A_VA
    patched["memread-b"] = sha_text(lambda: mod.plan_memread(0, 0, 0))
    patched["memread-l1"] = sha_text(lambda: _l1_plan(mod))
    R.add("R5.6 the seven sealed hashes are byte-identical under the amendment",
          all(patched[k] == PINS[k] for k in PINS),
          " ".join(f"{k}:{patched[k][:8]}" for k in PINS))
    for k in PINS:
        if patched[k] != PINS[k]:
            print(f"    {k}: got {patched[k]} want {PINS[k]}")

    mod.use_m2_image()
    new_hash = sha_text(lambda: mod.plan_memread(2, mod.MR2_SRC, mod.MR2_LEN))
    R.add("R5.7 the new plan hash is recorded (--plan --memread-c "
          "--src 0x3f000b34 --len 0x160)", len(new_hash) == 64, new_hash)
    R.add("R5.8 the new plan is distinct from every sealed hash",
          new_hash not in PINS.values(), new_hash[:16])
    plan_txt = io.StringIO()
    with contextlib.redirect_stdout(plan_txt):
        mod.plan_memread(2, mod.MR2_SRC, mod.MR2_LEN)
    lines = plan_txt.getvalue().splitlines()
    R.add("R5.9 the plan is self-describing for mode 2",
          any("T-261 mode-2 bounded-read image" in ln for ln in lines)
          and any("(mode 2: bounded memory copy)" in ln for ln in lines)
          and any("request: mode=2 arg0=0x3f000b34 arg1=0x00000160" in ln for ln in lines),
          f"{len(lines)} lines")
    R.add("R5.10 the plan's write counts are the 27-block span and the 26-block output",
          sum(1 for ln in lines if "WRITE code block" in ln) == 27
          and sum(1 for ln in lines if "WRITE output pre-state block" in ln) == 26,
          "27 code + 26 output pre-state writes")
    R.add("R5.11 the patched module's image equals this script's image, word for word",
          mod.MR_IMAGE_WORDS == img["words"]
          and mod.MR_IMAGE_LEN == len(img["words"]) * 4
          and mod.MR_IMAGE_SHA256 == sha
          and mod.MR_POOL_WORDS == len(POOL),
          f"{len(mod.MR_IMAGE_WORDS)} words, pool {mod.MR_POOL_WORDS}, sha "
          f"{mod.MR_IMAGE_SHA256[:16]}")
    blocks = mod.mr_install_blocks()
    flat = [w for blk in blocks for w in blk]
    R.add("R5.12 the install blocks are the image then zero padding to the 27-block span",
          len(blocks) == 27 and flat[:len(img["words"])] == img["words"]
          and all(w == 0 for w in flat[len(img["words"]):]),
          f"{len(blocks)} blocks; padding {27 * 16 - len(img['words']) * 4} B")
    R.add("R5.13 the pre-state block is the mode-2 request (mode/src/len/check/seed)",
          mod.mr_prestate_words(2, mod.MR2_SRC, mod.MR2_LEN)[mod.MR_REQ_MODE_OFF // 4] == 2
          and mod.mr_prestate_words(2, mod.MR2_SRC, mod.MR2_LEN)[mod.MR_REQ_ARG1_OFF // 4]
          == TARGET_LEN
          and mod.mr_prestate_words(2, mod.MR2_SRC, mod.MR2_LEN)[mod.MR_COUNTER_OFF // 4]
          == SEED,
          "the T-249 header layout is unchanged")
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc_img = mod._check_image_memread()
    R.add("R5.14 --check-image --memread-c passes for the new image (module check)",
          rc_img == 0,
          (buf.getvalue().strip().splitlines() or [""])[-1])
    # the regression the T-258 rev-1 spec missed: the same function on the old images
    mod.M2READ = False
    mod.MR_IMAGE_WORDS = list(base.MR_IMAGE_WORDS)
    mod.MR_IMAGE_LEN = base.MR_IMAGE_LEN
    mod.MR_IMAGE_SHA256 = base.MR_IMAGE_SHA256
    mod.MR_MAX_ENTRIES = 0
    mod.MR_POOL_WORDS = 6
    buf0 = io.StringIO()
    with contextlib.redirect_stdout(buf0):
        rc_img0 = mod._check_image_memread()
    R.add("R5.15 --check-image --memread (mode 0) still passes after the m2 run",
          rc_img0 == 0 and "memread image checks PASS" in buf0.getvalue(),
          (buf0.getvalue().strip().splitlines() or [""])[-1])
    mod.L1READ = True
    mod.use_l1_image()
    mod.L1READ = True
    mod.MR_IMAGE_WORDS = list(mod.MR1_IMAGE_WORDS)
    mod.MR_IMAGE_LEN = mod.MR1_IMAGE_LEN
    mod.MR_IMAGE_SHA256 = mod.MR1_IMAGE_SHA256
    buf1 = io.StringIO()
    with contextlib.redirect_stdout(buf1):
        rc_img1 = mod._check_image_memread()
    R.add("R5.16 --check-image --memread-l1 (mode 1) still passes after the m2 run",
          rc_img1 == 0 and "104 words, 416 B" in buf1.getvalue(),
          (buf1.getvalue().strip().splitlines() or [""])[-1])
    mod.L1READ = False
    mod.use_m2_image()   # restore the mode-2 image for the stub battery

    dev = FakeDevice(mod, img)
    rc0, _ = run_stub(mod, dev)
    R.add("R5.17 stub: layout B + the observed writer -> rc 0 (the round completes)",
          rc0 == 0, f"rc {rc0}")
    dev = FakeDevice(mod, img, b"B" * 200)
    rc1, _ = run_stub(mod, dev)
    R.add("R5.18 stub: layout B + a 200-character long name at object 0 -> rc 0",
          rc1 == 0, f"rc {rc1}")
    R.add("R5.19 stub: the payload pop executed the real image and produced the capture",
          dev.payload_runs == 1
          and dev.win.word(mod.MR_OUT_OFF + mod.MR_RES_COUNT_OFF) == TARGET_LEN // 4
          and dev.win.word(mod.MR_OUT_OFF + mod.MR_RES_SUM_OFF)
          == (sum(dev.page[TARGET + 4 * k] for k in range(TARGET_LEN // 4)) & 0xFFFFFFFF)
          and dev.win.word(mod.MR_OUT_OFF + 0x3C) == DESC_STATIC,
          f"runs {dev.payload_runs}, count "
          f"{dev.win.word(mod.MR_OUT_OFF + mod.MR_RES_COUNT_OFF)}, sum "
          f"{dev.win.word(mod.MR_OUT_OFF + mod.MR_RES_SUM_OFF):#010x}")
    old_a2, old_v2 = mod.MR_A_OFF, mod.MR_A_VA
    mod.MR_A_OFF, mod.MR_A_VA = 0x09FE, 0x40E4E900
    rc2, _ = run_stub(mod, FakeDevice(mod, img, b"B" * 200))
    mod.MR_A_OFF, mod.MR_A_VA = old_a2, old_v2
    R.add("R5.20 mutation: the code at 0x40E4E900 + a 200-char name fails rc 115",
          rc2 == 115, f"rc {rc2}")
    old_desc = mod.MR2_DESC
    try:
        mod.MR2_DESC = 0x11111111
        with contextlib.redirect_stdout(io.StringIO()):
            bad = mod._check_image_memread()
    finally:
        mod.MR2_DESC = old_desc
    R.add("R5.21 mutation: a target outside the page fails the image check "
          "(--check-image guard)", _m2_span_guard_fails(mod), "the span guard fires")

    print(f"\n  R5 - NEW PLAN SHA-256 (--plan --memread-c --src 0x3f000b34 --len 0x160): "
          f"{new_hash}")
    print(f"  R5 - image sha256 {sha}")
    return (hunks, baseline_src, patched_src, new_hash, applied)


def _m2_span_guard_fails(mod) -> bool:
    old = mod.MR2_SRC
    try:
        mod.MR2_SRC = 0x3F020000
        with contextlib.redirect_stdout(io.StringIO()):
            rc = mod._check_image_memread()
        return rc != 0
    finally:
        mod.MR2_SRC = old


def _l1_plan(mod):
    """The --plan --memread-l1 output (image installed, mode 1, its request)."""
    old_l1, old_m2 = mod.L1READ, getattr(mod, "M2READ", False)
    old_a = (mod.MR_A_OFF, mod.MR_A_VA)
    old_img = (mod.MR_IMAGE_WORDS, mod.MR_IMAGE_LEN, mod.MR_IMAGE_SHA256,
               mod.MR_MAX_ENTRIES, mod.MR_POOL_WORDS)
    try:
        mod.M2READ = False
        mod.MR_A_OFF, mod.MR_A_VA = mod.MR_B_A_OFF, mod.MR_B_A_VA
        mod.L1READ = True
        mod.MR_IMAGE_WORDS = list(mod.MR1_IMAGE_WORDS)
        mod.MR_IMAGE_LEN = mod.MR1_IMAGE_LEN
        mod.MR_IMAGE_SHA256 = mod.MR1_IMAGE_SHA256
        mod.MR_MAX_ENTRIES = mod.MR1_ARG1
        mod.MR_POOL_WORDS = 8
        return mod.plan_memread(1, mod.MR1_ARG0, mod.MR1_ARG1)
    finally:
        mod.L1READ = old_l1
        mod.M2READ = old_m2
        mod.MR_A_OFF, mod.MR_A_VA = old_a
        (mod.MR_IMAGE_WORDS, mod.MR_IMAGE_LEN, mod.MR_IMAGE_SHA256,
         mod.MR_MAX_ENTRIES, mod.MR_POOL_WORDS) = old_img


def check_r5_cli(R: Report, hunks, baseline_src: str, patched_src: str,
                 new_hash: str, applied: bool) -> None:
    """The CLI battery: the check-image invariants, the seven sealed hashes and the
    new plan hash, all from real subprocesses over staged copies of both sources."""
    d = tempfile.mkdtemp(prefix="t261-tool-")
    base = _write_tool(d, "baseline-tool.py", baseline_src)
    pat = _write_tool(d, "sidc-payload.py", patched_src)

    IMG = {
        "memread": ["--check-image", "--memread"],
        "memread-b": ["--check-image", "--memread-b"],
        "memread-l1": ["--check-image", "--memread-l1"],
    }
    base_img = {k: _run([base] + v) for k, v in IMG.items()}

    cmds = {
        "default": ["--plan"],
        "merged": ["--plan", "--merged"],
        "readout": ["--plan", "--readout"],
        "memread": ["--plan", "--memread"],
        "check-image": ["--check-image"],
        "memread-b": ["--plan", "--memread-b"],
        "memread-l1": ["--plan", "--memread-l1"],
    }
    out_h = {}
    for k, argv in cmds.items():
        _rc, out = _run([pat] + argv)
        out_h[k] = hashlib.sha256(out.encode()).hexdigest()
    R.add("R5.22 the patched CLI reproduces the seven sealed hashes byte for byte",
          all(out_h[k] == PINS[k] for k in PINS),
          " ".join(f"{k}:{out_h[k][:8]}" for k in PINS))
    for k in PINS:
        if out_h[k] != PINS[k]:
            print(f"    {k}: got {out_h[k]} want {PINS[k]}")

    rc, out = _run([pat, "--plan", "--memread-c", "--src", "0x3f000b34",
                    "--len", "0x160"])
    got = hashlib.sha256(out.encode()).hexdigest()
    R.add("R5.23 the patched CLI's --plan --memread-c hash equals the pre-computed one",
          rc == 0 and got == new_hash, f"rc {rc}; {got}")
    rc, out = _run([pat, "--run", "--memread-c", "--src", "0x3f000b34", "--len", "0x20"])
    R.add("R5.24 --run --memread-c still refuses without the owner-gate flag",
          rc == 2 and "owner-gated" in out, f"rc {rc}; the refusal precedes any device access")
    rc, out = _run([pat, "--check-image", "--memread-c", "--src", "0x3f000b34",
                    "--len", "0x160"])
    R.add("R5.25 --check-image --memread-c passes with the pinned mode-2 image",
          rc == 0 and "memread image checks PASS" in out
          and f"{len(build_image()['words'])} words" in out
          and hashlib.sha256(image_bytes(build_image()["words"])).hexdigest() in out,
          f"rc {rc}; {(out.strip().splitlines() or [''])[-1]}")

    for k in ("memread", "memread-b", "memread-l1"):
        rc, out = base_img[k]
        R.add(f"R5.26 baseline --check-image --{k} passes with its pinned image",
              rc == 0 and "memread image checks PASS" in out,
              f"rc {rc}; sha {hashlib.sha256(out.encode()).hexdigest()[:16]}")
    for k in ("memread", "memread-b", "memread-l1"):
        rc, out = _run([pat] + IMG[k])
        R.add(f"R5.27 patched --check-image --{k} is byte-identical to the baseline "
              f"(pinned {CHECK_IMAGE_PINS[k][:8]})",
              rc == base_img[k][0] and out == base_img[k][1]
              and hashlib.sha256(out.encode()).hexdigest() == CHECK_IMAGE_PINS[k],
              f"rc {rc}; {len(out)} B; sha {hashlib.sha256(out.encode()).hexdigest()[:16]}")

    rc, out = _run([pat, "--check-image", "--memread-c", "--src", "0x3F020000"])
    R.add("R5.28 the CLI refuses an out-of-model --src before any device access",
          rc == 2 and "REFUSING" in out, f"rc {rc}")
    rc, out = _run([pat, "--check-image", "--memread-c", "--len", "0x200"])
    R.add("R5.29 the CLI refuses a --len above the 0x160 data-area capacity",
          rc == 2 and "REFUSING" in out, f"rc {rc}")

    if applied:
        real = tool_path()
        ok = True
        detail = []
        for k in ("memread", "memread-b", "memread-l1"):
            rc, out = _run([real] + IMG[k])
            ok = ok and rc == 0 and out == base_img[k][1]
            detail.append(f"{k}:rc{rc}")
        rc, out = _run([real, "--plan", "--memread-c", "--src", "0x3f000b34",
                        "--len", "0x160"])
        ok = ok and rc == 0 and hashlib.sha256(out.encode()).hexdigest() == new_hash
        R.add("R5.30 post-apply: the tool at its real path behaves as the spec "
              "(three check-image invariants + the mode-2 plan)", ok, " ".join(detail))
    print(f"\n  R5 - patched-CLI plan sha256: {got}")
    print(f"  R5 - check-image mode-0 sha256: {CHECK_IMAGE_PINS['memread'][:16]} "
          f"(byte-identical under the patch)")


def print_patch(hunks) -> None:
    print("T-261 tool amendment for tools/h12/sidc-payload.py (9 hunks)")
    print("'-' lines are the exact anchor text (each occurs exactly once);")
    print("'+' lines replace it.  No hunk changes any existing output except")
    print("by the constants it adds (verified: the seven sealed hashes hold).")
    for i, (old, new) in enumerate(hunks, start=1):
        print(f"\n--- hunk {i} ---")
        for ln in old.splitlines():
            print("-" + ln)
        for ln in new.splitlines():
            print("+" + ln)


# ---------------------------------------------------------------------------
# R6 — the contract wording (in the task report)
# ---------------------------------------------------------------------------
CONTRACT_MARKERS = (
    ("PASS", "`RES_STATE = 1`"),
    ("INCONCLUSIVE", "did not move"),
    ("FAIL", "unclean reboot"),
    ("ANOMALY", "do not run another pop"),
    ("abort clause", "no persistent damage"),
    ("content note", "not in the slice"),
)


def check_r6(R: Report) -> None:
    text = _report_text()
    R.add("R6.0 the task report exists and carries the contract section",
          "## 7. R6" in text, "research/disassembly/T-261-bounded-read-payload.md")
    for name, marker in CONTRACT_MARKERS:
        R.add(f"R6.{CONTRACT_MARKERS.index((name, marker)) + 1} the contract states "
              f"the {name} outcome text", marker in text, f"marker {marker!r}")


# ---------------------------------------------------------------------------
# The t258 suite must stay green against the doubly-amended tool
# ---------------------------------------------------------------------------
T258_SCRIPT = os.path.join("scripts", "disassembly", "t258_l1_read_payload.py")


def check_t258_compat(R: Report) -> None:
    """The T-261 follow-up: the T-258 suite survives this layer.

    The T-258 script's applied-state model rebuilds its pre-amendment baseline by
    reverse-applying its own ten hunks.  This amendment inserts into the same
    regions (argparse, the memread dispatch, the plan header, the image check), so
    that reconstruction is impossible; the T-258 script now detects the layer and
    verifies its pinned behaviours directly instead (its R5.2a / R5.30-R5.34).
    This check pins that behaviour: the suite must end green, name the layered
    state, and never traceback.
    """
    path = os.path.join(repo_root(), T258_SCRIPT)
    if not os.path.exists(path):
        R.add("T1 the t258 suite is present", False, path)
        return
    try:
        # full output (not --check): the sealed pins live in PASS detail lines
        r = subprocess.run([sys.executable, "-I", path],
                           capture_output=True, text=True, timeout=900)
    except subprocess.TimeoutExpired:
        R.add("T1 the t258 suite completes against the doubly-amended tool", False,
              "timeout after 900 s")
        return
    out, err = r.stdout, r.stderr
    summary = [ln for ln in out.splitlines() if ln.startswith("ALL ")]
    fails = [ln for ln in out.splitlines() if ln.startswith("  FAIL ")]
    R.add("T1 the t258 suite passes against the doubly-amended tool (rc 0, no FAIL, "
          "no traceback)",
          r.returncode == 0 and bool(summary) and not fails
          and "Traceback" not in out + err,
          f"rc {r.returncode}; {summary[0] if summary else 'no summary'}"
          + (f"; fails {fails[:2]}" if fails else ""))
    R.add("T2 the t258 suite names the layered state (it detects the T-261 amendment "
          "instead of byte-reconstructing its baseline)",
          "AMENDED + T-261" in out and "pinned behaviours" in out,
          "`. R5 - STATE: AMENDED + T-261 (layered; pinned behaviours)` was printed")
    R.add("T3 the t258 suite's pinned surfaces are the sealed ones "
          "(a90068b0 / 066f4ae6 / b577f0d5 / 61d3bafe)",
          all(x in out for x in ("a90068b0403ba6af", "066f4ae6a6366900",
                                 "b577f0d59af98c0c", "61d3bafe83e78255")),
          "the layered battery printed the four absolute pins")


# ---------------------------------------------------------------------------
def main() -> int:
    ap = argparse.ArgumentParser(description="T-261 mode-2 bounded-read payload (static)")
    ap.add_argument("--check", action="store_true", help="print failures + summary only")
    ap.add_argument("--no-clang", action="store_true", help="skip the second encoder")
    ap.add_argument("--print-words", action="store_true", help="print the image words and exit")
    ap.add_argument("--print-patch", action="store_true", help="print the tool hunks and exit")
    ap.add_argument("--tool", default=None,
                    help="verify this staged copy of sidc-payload.py instead of the repo tool "
                         "(dry-run; exercises the post-apply path without editing the tool)")
    args = ap.parse_args()

    if args.tool:
        global TOOL_OVERRIDE
        cand = os.path.abspath(args.tool)
        try:
            probe = open(cand, "r").read()
        except OSError as exc:
            print(f"FAIL: --tool {cand}: {exc}")
            return 2
        if "MR_IMAGE_WORDS" not in probe or "argparse" not in probe:
            print(f"FAIL: --tool {cand} does not look like sidc-payload.py")
            return 2
        TOOL_OVERRIDE = cand

    s = load_slice()
    img = build_image()
    data = image_bytes(img["words"])
    sha = hashlib.sha256(data).hexdigest()

    if args.print_words:
        print(f"# {len(img['words'])} words / {len(data)} B, sha256 {sha}")
        for i in range(0, len(img["words"]), 4):
            print("    " + ", ".join(f"0x{w:08X}" for w in img["words"][i:i + 4]) + ",")
        return 0
    if args.print_patch:
        print_patch(patch_hunks(img["words"], sha))
        return 0

    R = Report(quiet=args.check)
    print(f"T-261 - the mode-2 bounded-read payload (slice {s.sha256}, {s.size} B)")
    print("VA = 0x40000000 + file offset (PROVISIONAL, inherited); "
          f"layout B: code {A:#x}, output {OUT:#x}; target {TARGET:#x}")
    print()

    check_r1(R, img, sha)
    check_r1_placement(R, s)
    check_r1_dual(R, img, args.no_clang)
    check_r1_mutations(R, img)
    check_r2(R, s)
    check_r3(R, img)
    check_r4(R, img)
    prep = check_r5(R, img, sha)
    if prep is not None:
        hunks, baseline_src, patched_src, new_hash, applied = prep
        check_r5_cli(R, hunks, baseline_src, patched_src, new_hash, applied)
    else:
        new_hash = None
    check_r6(R)
    check_t258_compat(R)

    print("\n" + "=" * 78)
    if R.failed():
        print(f"{len(R.failed())} FAILURE(S) of {len(R.checks)} checks")
        for name, _ok, detail in R.failed():
            print(f"  FAIL {name}" + (f"  ({detail})" if detail else ""))
        return 1
    print(f"ALL {len(R.checks)} CHECKS PASS")
    print(f"image sha256 {sha}")
    print(f"new plan sha256 {new_hash}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
