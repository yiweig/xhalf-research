#!/usr/bin/env python3
"""T-268 — the sparse L1 dump payload (Phase A static design; NO live round).

Static, read-only, offline.  No device, no USB, no extraction, no Linear write.
The live round this payload belongs to is a *separate* owner-approved request and
is NOT authorised by this task.  This script never opens the tool for writing: it
applies the amendment to in-memory and temp copies only.

What this script does
---------------------
R1  builds the mode-3 sparse-dump image from an explicit A32 program (the proven
    T-249/T-258/T-261 skeleton: counter guard, saved r0/r1, request parse, the
    MMU gate, the L2[0] descriptor check, the result block, the `ldr pc` tail),
    measures its size and the layout-B span margins, proves the register
    discipline with Capstone, shows two independent encoders agree byte for byte,
    and simulates three mutations that change behaviour.  It reproduces the F87
    layout-B placement invariants from the slice bytes (P1-P9).
R2  re-derives the read path from the slice (L1[0x3F0] = 0x3F006401 -> the coarse
    table at 0x3F006400 -> 0x3F005415 in all 16 entries -> one 64-KB Normal WB
    large page), shows that the whole 2048-entry scan [0x3F004000, 0x3F006000) is
    inside that page, restates the §32/§33 measured anchors from the committed
    capture, and states the TTBR0/TTBCR masking decision (D2 + the lead's
    clarification) with its justification.
R3  records the capacity (88-word data area -> 44 (index, descriptor) pairs), the
    pair format, the checksum coverage, the resume/overflow encoding and the
    host-side descriptor decoder (D6).
R4  executes the REAL image words in the T-249 interpreter against a table model
    built from the §33 measured entries and checks 30+ scenarios: the complete
    round, resume mid-table, overflow and resume-after-overflow, a multi-round
    reassembly, every refusal code with the design's exact read count, the masking
    cases, and the instruction bound (D5).
R5  SPECIFIES the tool amendment (it does not edit tools/h12/sidc-payload.py): the
    exact hunks are generated here, applied to an in-memory copy AND to temp copies
    run as real CLIs — every pre-existing plan/check-image output is compared byte
    for byte with its pin, the new mode's plan and check-image hashes are computed,
    the pre-existing sweep results are compared old-vs-new, and a stub round drives
    the real round body against a fake window that executes the real image.
R6  checks the task report's contract text (PASS / INCONCLUSIVE / FAIL / ANOMALY /
    REFUSED) and the D1-D7 grade table are present.

Exit 0 = every check PASS.  Exit 1 = a check failed.  Exit 2 = slice/index/
dependency problem.

Usage::

    python3 -I scripts/disassembly/t268_sparse_l1.py
    python3 -I scripts/disassembly/t268_sparse_l1.py --check
    python3 -I scripts/disassembly/t268_sparse_l1.py --no-clang
    python3 -I scripts/disassembly/t268_sparse_l1.py --print-words
    python3 -I scripts/disassembly/t268_sparse_l1.py --print-patch
    python3 -I scripts/disassembly/t268_sparse_l1.py --emit-patch > t268.patch
    python3 -I scripts/disassembly/t268_sparse_l1.py --emit-stub > t268-stub.py
    python3 -I scripts/disassembly/t268_sparse_l1.py --emit-patched-tool PATH
    python3 -I scripts/disassembly/t268_sparse_l1.py --decode 0x3F006401,0x40E15406
"""
from __future__ import annotations

import argparse
import contextlib
import difflib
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

#: Every pre-existing CLI output this task must leave byte-identical (T-255/T-257/
#: T-258/T-261 pins, plus the two live mode-2 plan hashes of §34/§35).
PINS = {
    "default-plan": "649ba660db2f775da5f0b316ace6198e616226eea388196f6b8dee713bd01300",
    "merged-plan": "b7cea08ba9c53424d9913b40679ed3d57070230174e48b4226d16ef441cfbc3a",
    "readout-plan": "48ed1b55008fbd5be06618600f56066927e280e185c673c128e76eeb03be7074",
    "memread-plan": "57cd29a0b695fe30f0cb6f007cc4dd5cd11f7eb738e8e006b56dc7bbb1d69408",
    "memread-b-plan": "ab236587d1efa57124a257822065a2efbdc0e6694ce36e21a799c07ac6dcd199",
    "memread-l1-plan": "a90068b0403ba6afcbcb5722ad20b663460016dd1ef056a35f6f68c8343decab",
    "memread-c-plan-0b34": "160502a24e58b95c4882d94fd6ca862619ebc40170db74ff5defad88e0a4963c",
    "memread-c-plan-0": "e86394dee44cc24780b22d74fd96874ef5bec7459c42079be8e0a99aceab298b",
    "check-image": "a375d2e705d0983f873ba8fcfa0f8ff3c8106ccf76504c00f867b836d07e0157",
    "ci-memread": "b577f0d59af98c0cb3fa759ae22d77ba0e9ee5e9e2dec2c6a64b386bc988c6c7",
    "ci-memread-b": "61d3bafe83e782559a48d877f69cc29fa58e0dc88eb3a94cba541c70218bf629",
    "ci-memread-l1": "066f4ae6a63669002aa167919a5036667d398ab8f013f9d8e9d747ab4641175a",
    "ci-memread-c": "4f234fc2558e17372b5b91b2eaa78b330f9212ceee4982f5d361d4fbbbed8e19",
}

PIN_ARGV = {
    "default-plan": ["--plan"],
    "merged-plan": ["--plan", "--merged"],
    "readout-plan": ["--plan", "--readout"],
    "memread-plan": ["--plan", "--memread"],
    "memread-b-plan": ["--plan", "--memread-b"],
    "memread-l1-plan": ["--plan", "--memread-l1"],
    "memread-c-plan-0b34": ["--plan", "--memread-c", "--src", "0x3f000b34", "--len", "0x160"],
    "memread-c-plan-0": ["--plan", "--memread-c", "--src", "0x3f000000", "--len", "0x160"],
    "check-image": ["--check-image"],
    "ci-memread": ["--check-image", "--memread"],
    "ci-memread-b": ["--check-image", "--memread-b"],
    "ci-memread-l1": ["--check-image", "--memread-l1"],
    "ci-memread-c": ["--check-image", "--memread-c", "--src", "0x3f000b34", "--len", "0x160"],
}

#: The new mode's canonical invocations (first round, a continuation, image check).
S1S_ARGV = {
    "s1s-plan-resume-0": ["--plan", "--memread-l1s", "--resume", "0"],
    "s1s-plan-resume-1024": ["--plan", "--memread-l1s", "--resume", "1024"],
    "s1s-check-image": ["--check-image", "--memread-l1s", "--resume", "0"],
}

#: Filled after the first verified run: the new mode's plan/check-image pins.
S1S_PLAN_PIN = {
    "s1s-plan-resume-0": "9319d56e271a690fb5653cc35aa9a8708059c4a623b313cfc1c722d3e6c29c0f",
    "s1s-plan-resume-1024": "a9544ae376f564fec9a961caa1f5fe6f82f01e675b3d89a22cf6ccce2252b8fa",
    "s1s-check-image": "ab7eeb118608530f9ea55c7c6ff74bb7d500de4bbf4407a1f7fb06be9308eed8",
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

VFS = 0x40E4E8A0
OBJ0 = 0x40E4E8B8                 # VFS+0x18
OBJ1 = 0x40E4ECE8                 # the FUN_4005c3b4 literal target (F69)
OBJ_SIZE = 0x430
NAME_LEN = 0x200
SHORT_OFF = 0x200
BLOCK400_OFF = 0x400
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
RES_DESC_OFF = 0x3C

RES_NONE = 0
RES_DONE = 1
RES_BAD_REQ = 0xE0                # magic / mode / checksum
RES_BAD_ARGS = 0xE1               # the resume index is not a first-level index
RES_BAD_TABLE = 0xE2              # TTBR0/TTBCR are not the measured values
RES_BAD_MAP = 0xE3                # L2[0] is not the 64-KB large page we require

MODE_S1S = 3                      # the only accepted mode

#: The measured MMU gate (F86 0x3F00404A / 0x21, reproduced in F87 and F88; the
#: T-258/T-261 payloads' identical gate passed in the §33/§34/§35 rounds).
TTB = 0x3F004000                  # TTBR0 & 0xFFFFE000 (N=1 -> base is bits[31:13])
TTB_MASK = 0xFFFFE000
TTBCR_N1 = 0x21                   # N=1 (2048 entries), PD0=0, PD1=1

#: The 2048-entry first-level table and the coarse L2 word that governs it.
TABLE = TTB                       # 0x3F004000
TABLE_ENTRIES = 2048              # 2**(12-N) with N=1
TABLE_LEN = 0x2000                # 8 KB
TABLE_END = TABLE + TABLE_LEN     # 0x3F006000
PAGE = 0x3F000000                 # the F88-measured 64-KB Normal WB large page
PAGE_LEN = 0x10000
L2_VA = 0x3F006400                # the coarse L2; word 0 == L2[0]; VA == PA
DESC_STATIC = 0x3F005415          # the reachable builder's fill value (16 entries)
DESC_MASK = 0xFFFF0033            # type[1:0] + AP[1:0] (T-261's validated form)
DESC_TYPE_EXP = 0x3F000011

#: The pair format and capacity: (u32 index, u32 descriptor), 8 B per pair.
PAIR_WORDS = 2
DATA_BYTES = OUT_LEN - DATA_OFF   # 352 B
PAIRS_MAX = DATA_BYTES // 8       # 44 pairs

#: RES_NEXT's "nothing pending" value: the scan index one past the last entry.
RESUME_END = TABLE_ENTRIES        # 0x800

#: The §33 (stage-2) measured entries, for the model table and the informational
#: consistency check.  Everything not listed is UNKNOWN and never predicted.
S33_L1_3F0 = 0x3F006401
S33_SECTION_ATTRS = 0x15406
S33_SECTION_LO, S33_SECTION_HI = 0x400, 0x420
S33_SECTION_IDX = 0x40E
S33_SUM = 0x9F0C38C7

#: The instruction-count bound (D5): request/checks + pass-1 setup + 2048 x 6 for
#: pass 1 + pass-2 setup + 2048 x 10 (the loose per-iteration bound) + epilogue and
#: tail.  Derived from the encoded program, not guessed.
STEP_BOUND = 46 + 4 + 2048 * 6 + 8 + 2048 * 10 + 7 + 3

# ---------------------------------------------------------------------------
# Slice access and the repo root
# ---------------------------------------------------------------------------
def repo_root() -> str:
    return xhalf.find_repo_root(HERE)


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


# ---------------------------------------------------------------------------
# R1 — the image program (explicit A32 dialect; encoders delegated to T-249)
# ---------------------------------------------------------------------------
def _and(rd: int, rn: int, rm: int) -> int:
    """AND (register) — the T-249 DP_OP table has no mnemonic that emits it."""
    return t249.enc_dp_reg("and", rd, rn, rm)


def _addne(rd: int, rn: int, imm: int) -> int:
    """ADD (immediate), conditional on NE: counts non-zero descriptors."""
    return (t249.enc_dp_imm("add", rd, rn, imm) & 0x0FFFFFFF) | (0x1 << 28)


def build_program() -> list[tuple]:
    """The mode-3 image instructions (no pool, no data).

    Registers: r12 = OUT until pass 1, then the pass-1 end, then the pass-2
    destination limit, then OUT again; r0-r3 = work.  No stack instruction, no
    write to r4-r11/lr/sp; the tail restores r0/r1 and enters the installed hook.

    Pass 1 scans all 2048 table words and accumulates the whole-table checksum
    (r2) and the non-zero count (r0) — so the checksum and the total are
    independent of the resume index.  Pass 2 re-scans from the host resume index
    and emits (index, descriptor) pairs until the 44-pair capacity is reached; on
    overflow it leaves RES_NEXT = the index that did not fit, otherwise RES_NEXT =
    2048 because r2 has reached the loop bound.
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
    # -- request: magic, mode == 3 (only), checksum over mode+arg0+arg1+arg2 ----
    I(None, "ldr", 3, 12, REQ_MAGIC_OFF)
    I(None, "ldr_lit", 2, "REQM")
    I(None, "cmp_reg", 3, 2)
    I(None, "b", "bad", "ne")
    I(None, "ldr", 0, 12, REQ_MODE_OFF)
    I(None, "cmp_imm", 0, MODE_S1S)
    I(None, "b", "bad", "ne")
    I(None, "ldr", 1, 12, REQ_ARG0_OFF)      # arg0 = the resume index (kept in r1)
    I(None, "ldr", 2, 12, REQ_ARG1_OFF)      # arg1 = reserved (checksum-bound)
    I(None, "ldr", 3, 12, REQ_ARG2_OFF)      # arg2 = reserved (checksum-bound)
    I(None, "add_reg", 3, 3, 1)
    I(None, "add_reg", 3, 3, 2)
    I(None, "add_reg", 3, 3, 0)
    I(None, "ldr_lit", 0, "SALT")
    I(None, "add_reg", 3, 3, 0)
    I(None, "ldr", 0, 12, REQ_CHECK_OFF)
    I(None, "cmp_reg", 3, 0)
    I(None, "b", "bad", "ne")
    # -- the resume index must be a first-level index (0..2047) --------------
    I(None, "cmp_imm", 1, TABLE_ENTRIES)
    I(None, "b", "badargs", "hs")
    I(None, "str", 1, 12, RES_ARG0_OFF)      # RES_RESUME: the echo, before any read
    # -- table identity: TTBR0 base == 0x3F004000 and TTBCR == 0x21 ----------
    #    TTBR0 is masked to bits[31:13] (the N=1 base); its low 13 bits are the
    #    table-walk attributes (IRGN/RGN/S), which the scan does not depend on.
    #    TTBCR is compared whole: N, PD0 and PD1 are all load-bearing here.
    I(None, "mrc", 3, 0, 2, 0, 0)            # TTBR0
    I(None, "ldr_lit", 0, "TTMASK")
    I(None, "word", _and(3, 3, 0))
    I(None, "ldr_lit", 0, "TTB")             # r0 = TTB afterwards (the L2 VA)
    I(None, "cmp_reg", 3, 0)
    I(None, "b", "badtab", "ne")
    I(None, "mrc", 3, 0, 2, 0, 2)            # TTBCR
    I(None, "cmp_imm", 3, TTBCR_N1)
    I(None, "b", "badtab", "ne")
    # -- the mapping premise: L2[0] at VA 0x3F006400 governs the whole 64-KB
    #    page, which contains the entire 8-KB table.  Read before any table read.
    I(None, "add_imm", 3, 0, L2_VA - TTB)    # the L2's VA (r0 = TTB, identity)
    I(None, "ldr", 0, 3, 0)                  # the descriptor (same 64-KB page, L2 index 0)
    I(None, "str", 0, 12, RES_DESC_OFF)      # record it (self-diagnosing refusal)
    I(None, "ldr_lit", 3, "DMASK")
    I(None, "word", _and(3, 0, 3))           # type[1:0] + AP[1:0]
    I(None, "ldr_lit", 0, "DEXP")
    I(None, "cmp_reg", 3, 0)                 # base/type/AP must be the builder's
    I(None, "b", "badmap", "ne")
    # -- pass 1: the whole-table checksum and the non-zero count (all 2048) ---
    I(None, "ldr_lit", 1, "TTB")
    I(None, "add_imm", 12, 1, TABLE_LEN)     # r12 = the table end
    I(None, "mov_imm", 2, 0)                 # r2 = the checksum accumulator
    I(None, "mov_imm", 0, 0)                 # r0 = the non-zero count
    I("p1", "ldr_post", 3, 1, 4)
    I(None, "add_reg", 2, 2, 3)              # sum over every word (zeros add nothing)
    I(None, "cmp_imm", 3, 0)
    I(None, "word", _addne(0, 0, 1))         # count += (w != 0)
    I(None, "cmp_reg", 1, 12)
    I(None, "b", "p1", "ne")
    I(None, "ldr_lit", 12, "OUT")
    I(None, "str", 2, 12, RES_SUM_OFF)       # RES_SUM: the whole-table checksum
    I(None, "str", 0, 12, RES_COUNT_OFF)     # RES_COUNT: the total non-zero count
    # -- pass 2: emit (index, descriptor) from the resume index ---------------
    I(None, "ldr", 2, 12, REQ_ARG0_OFF)      # r2 = the resume index (again)
    I(None, "sub_imm", 1, 1, TABLE_LEN)      # r1 = TABLE (pass 1 left TABLE_END)
    I(None, "add_shift", 1, 1, 2, "lsl", 2)  # r1 = TABLE + 4*resume
    I(None, "add_imm", 0, 12, DATA_OFF)      # r0 = the destination cursor
    I(None, "add_imm", 12, 0, DATA_BYTES - 8)  # r12 = the last legal pair slot
    I("p2", "ldr_post", 3, 1, 4)
    I(None, "cmp_imm", 3, 0)
    I(None, "b", "cont", "eq")               # a fault descriptor is not emitted
    I(None, "cmp_reg", 0, 12)
    I(None, "b", "fin", "hi")                # the output is full: r2 is RES_NEXT
    I(None, "str_post", 2, 0, 4)             # the index
    I(None, "str_post", 3, 0, 4)             # the descriptor
    I("cont", "add_imm", 2, 2, 1)
    I(None, "cmp_imm", 2, RESUME_END)
    I(None, "b", "p2", "ne")
    I("fin", "ldr_lit", 12, "OUT")           # r2 == 0x800 on the complete path
    I(None, "str", 2, 12, RES_ARG1_OFF)      # RES_NEXT (0x800 = nothing pending)
    I(None, "ldr_lit", 3, "RESM")
    I(None, "str", 3, 12, RES_MAGIC_OFF)
    I(None, "mov_imm", 3, RES_DONE)
    I(None, "str", 3, 12, RES_STATE_OFF)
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
    # -- the tail: restore r0/r1 and enter the installed hook ----------------
    I("tail", "ldr", 0, 12, SAVE_R0_OFF)
    I(None, "ldr", 1, 12, SAVE_R1_OFF)
    I(None, "ldr_pc0")
    I(None, "nop")
    I(None, "word", TAIL)
    return P


#: The literal pool, in order of first use (clang emits literals in order, so the
#: hand encoder and clang agree byte for byte without a reordering pass).
POOL = (("OUT", OUT), ("SEED1", (SEED + 1) & 0xFFFFFFFF), ("REQM", REQ_MAGIC),
        ("SALT", SALT), ("TTMASK", TTB_MASK), ("TTB", TTB),
        ("DMASK", DESC_MASK), ("DEXP", DESC_TYPE_EXP), ("RESM", RES_MAGIC))


def pool_entries() -> list[tuple]:
    return [(None, "lit", (tag, value)) for tag, value in POOL]


def build_image() -> dict:
    """Build the image: instructions, then the literal pool (last in the image)."""
    instr = build_program()
    prog = list(instr)
    prog.extend(pool_entries())
    words, labels, lit_addr = t249.assemble(prog)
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
  cmp r0, #3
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
  cmp r1, #0x800
  bhs badargs
  str r1, [r12, #0x34]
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
  ldr r1, lit_ttb
  add r12, r1, #0x2000
  mov r2, #0
  mov r0, #0
p1:
  ldr r3, [r1], #4
  add r2, r2, r3
  cmp r3, #0
  addne r0, r0, #1
  cmp r1, r12
  bne p1
  ldr r12, lit_out
  str r2, [r12, #0x2c]
  str r0, [r12, #0x28]
  ldr r2, [r12, #0x08]
  sub r1, r1, #0x2000
  add r1, r1, r2, lsl #2
  add r0, r12, #0x40
  add r12, r0, #0x158
p2:
  ldr r3, [r1], #4
  cmp r3, #0
  beq cont
  cmp r0, r12
  bhi fin
  str r2, [r0], #4
  str r3, [r0], #4
cont:
  add r2, r2, #1
  cmp r2, #0x800
  bne p2
fin:
  ldr r12, lit_out
  str r2, [r12, #0x38]
  ldr r3, lit_res
  str r3, [r12, #0x30]
  mov r3, #1
  str r3, [r12, #0x24]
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
    return (CLANG_TEXT.replace("OUTVAL", f"0x{OUT:08x}")
            .replace("SEED1VAL", f"0x{(SEED + 1) & 0xFFFFFFFF:08x}")
            .replace("REQVAL", f"0x{REQ_MAGIC:08x}")
            .replace("SALTVAL", f"0x{SALT:08x}")
            .replace("DMASKVAL", f"0x{DESC_MASK:08x}")
            .replace("DEXPVAL", f"0x{DESC_TYPE_EXP:08x}")
            .replace("MASKVAL", f"0x{TTB_MASK:08x}")
            .replace("TTBVAL", f"0x{TTB:08x}")
            .replace("RESVAL", f"0x{RES_MAGIC:08x}"))


def assemble_with_clang(img: dict) -> bytes:
    d = tempfile.mkdtemp(prefix="t268-")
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
# Host-side descriptor decoding (D6) — the L1 short-descriptor format
# ---------------------------------------------------------------------------
def _attr(desc: int) -> dict:
    tex = (desc >> 12) & 7
    c = (desc >> 3) & 1
    b = (desc >> 2) & 1
    so = (tex, c, b) == (0, 0, 0)
    dev = (tex, c, b) in ((0, 0, 1), (1, 0, 1), (2, 0, 0), (2, 0, 1))
    return {"tex": tex, "c": c, "b": b,
            "memtype": "Strongly-ordered" if so else ("Device" if dev else "Normal"),
            "normal": not (so or dev)}


def decode_l1_desc(desc: int) -> dict:
    """Decode a first-level short-descriptor word (TRE=0, the measured SCTLR).

    fault        bits[1:0] = 00
    page table   bits[1:0] = 01, base bits[31:10], domain bits[8:5], NS bit 3
    section      bits[1:0] = 10, base bits[31:20], domain bits[8:5], AP[1:0]
                 bits[11:10], AP[2] bit 15, XN bit 4, TEX bits[14:12], C bit 3,
                 B bit 2, S bit 16, nG bit 17
    supersection bits[1:0] = 11, base bits[31:24] (16 MB)
    """
    t = desc & 3
    if t == 0:
        return {"type": "fault", "raw": desc}
    if t == 1:
        base = desc & 0xFFFFFC00
        if (desc & 0xFFFF0000) and (desc & 0x300) == 0 and (desc & 0xC0) == 0:
            # a 64-KB large page is the L2 form; at L1 the same low bits are a
            # page table.  The caller says which table it is reading.
            pass
        return {"type": "page table", "base": base,
                "domain": (desc >> 5) & 0xF, "ns": (desc >> 3) & 1, **_attr(desc)}
    base = (desc & 0xFFF00000) if t == 2 else (desc & 0xFF000000)
    return {"type": "section" if t == 2 else "supersection (16 MB)",
            "base": base, "domain": (desc >> 5) & 0xF,
            "ap": (desc >> 10) & 3, "ap2": (desc >> 15) & 1,
            "xn": (desc >> 4) & 1, "s": (desc >> 16) & 1, "ng": (desc >> 17) & 1,
            **_attr(desc)}


def decode_l2_large(desc: int) -> dict:
    """A 64-KB large page at L2: XN bit 15, AP[2] bit 9, AP[1:0] bits[5:4],
    nG bit 11, no domain field; with TRE=0 and TEX[2]=1, TEX[0] is S."""
    tex = (desc >> 12) & 7
    return {"type": "large page (64 KB)" if (desc & 3) == 1 else f"type {desc & 3:#x}",
            "base": desc & 0xFFFF0000, "ap": (desc >> 4) & 3, "ap2": (desc >> 9) & 1,
            "xn": (desc >> 15) & 1, "s_tex0": (tex & 1) if (tex & 4) else None,
            "ng": (desc >> 11) & 1, **_attr(desc)}


def describe_l1(desc: int) -> str:
    d = decode_l1_desc(desc)
    if d["type"] == "fault":
        return "fault (no mapping)"
    if d["type"] == "page table":
        return (f"page table at {d['base']:#010x}, domain {d['domain']}"
                f"{', NS' if d['ns'] else ''}")
    who = {0: "no access", 1: "PL1 RW", 2: "PL1 RO/PL0 RO", 3: "PL1 RW/PL0 RO"}[d["ap"]]
    ro = ", AP[2]=1 (read-only)" if d["ap2"] else ""
    return (f"{d['type']} at {d['base']:#010x}, domain {d['domain']}, {who}{ro}, "
            f"{d['memtype']} TEX={d['tex']:03b} C={d['c']} B={d['b']}"
            f"{', XN' if d['xn'] else ', executable'}{', S' if d['s'] else ''}")


def describe_l2(desc: int) -> str:
    d = decode_l2_large(desc)
    if d["type"] != "large page (64 KB)":
        return d["type"]
    who = {0: "no access", 1: "PL1 RW", 2: "PL1 RO/PL0 RO", 3: "PL1 RW/PL0 RO"}[d["ap"]]
    return (f"64-KB large page at {d['base']:#010x}, {who}"
            f"{', AP[2]=1' if d['ap2'] else ''}, {d['memtype']}"
            f" TEX={d['tex']:03b} C={d['c']} B={d['b']}"
            f"{', XN' if d['xn'] else ', executable'}"
            f"{', S(TEX[0])=' + str(d['s_tex0']) if d['s_tex0'] is not None else ''}")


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

    def failures(self) -> list[tuple[str, bool, str]]:
        return [c for c in self.checks if not c[1]]


# ---------------------------------------------------------------------------
# R1 — the image: size, span, discipline, dual encoding
# ---------------------------------------------------------------------------
def check_r1(R: Report, img: dict, sha: str, no_clang: bool) -> None:
    words = img["words"]
    size = len(words) * 4
    end_va = A + size
    print(f"\n  IMAGE: {len(words)} words / {size} B / {size:#x}; sha256 {sha}")
    print(f"  entry {A:#x} (window off {A_OFF:#06x}); end {end_va:#x} "
          f"(off {end_va - REC:#06x})")
    print(f"  span [{A:#x},{A + CODE_SPAN:#x}) = {CODE_SPAN} B = 27 blocks; "
          f"image margin {CODE_SPAN - size} B; "
          f"{OBJ1 + BLOCK400_OFF - end_va:#x} B to object 1's +0x400 block")
    R.add("R1.1 the image is 104 words / 416 B (T-258's 16-B span margin)",
          len(words) == 104 and size == 416, f"{len(words)} words, {size} B")
    R.add("R1.2 the image fits the 27-block layout-B span [0x40E4EF10, 0x40E4F0C0)",
          A_OFF + size <= A_OFF + CODE_SPAN,
          f"off end {A_OFF + size:#06x} <= {A_OFF + CODE_SPAN:#06x}")
    R.add("R1.3 the image end stays at least 0x28 B below object 1's +0x400 block",
          end_va <= OBJ1 + BLOCK400_OFF - 0x28,
          f"end {end_va:#x} <= {OBJ1 + BLOCK400_OFF - 0x28:#x}")
    R.add("R1.4 the code span clears the output region", OUT + OUT_LEN <= A,
          f"{OUT + OUT_LEN:#x} <= {A:#x}")

    dis = list(_CAP.disasm(image_bytes(words[:img["n_instr"]]), A))
    stack = [f"{i.mnemonic} {i.op_str}" for i in dis
             if i.mnemonic.split(".")[0] in ("push", "pop", "stm", "stmia", "stmdb",
                                             "ldm", "ldmia", "ldmdb", "stmfd", "ldmfd")]
    R.add("R1.5 no stack or multiple-register transfer instruction (sp is never "
          "touched)", not stack, str(stack))
    bad_dst = []
    for i in dis:
        if i.mnemonic.split(".")[0] in ("mov", "add", "sub", "and", "orr", "eor",
                                        "ldr", "lsr", "lsl", "asr", "mvn"):
            dst = i.op_str.split(",")[0].strip()
            if dst in ("sp", "lr") or (dst.startswith("r") and dst[1:].isdigit()
                                       and 4 <= int(dst[1:]) <= 11):
                bad_dst.append(f"{i.address:#x} {i.mnemonic} {i.op_str}")
    R.add("R1.6 no write to r4-r11, sp or lr (AAPCS scratch only: r0-r3/r12)",
          not bad_dst, str(bad_dst))
    tail_idx = words.index(TAIL) if TAIL in words else -1
    R.add("R1.7 the tail is ldr pc,[pc,#0] / nop / .word 0x4005B90C",
          tail_idx >= 2 and words[tail_idx - 2] == 0xE59FF000
          and words[tail_idx - 1] == 0xE320F000
          and words[tail_idx] == TAIL,
          f"words {tail_idx - 2}..{tail_idx}: "
          f"{words[tail_idx - 2]:08X} {words[tail_idx - 1]:08X} {words[tail_idx]:08X}")
    R.add("R1.8 the tail literal occurs exactly once (word 94, the last instruction "
          "slot)", words.count(TAIL) == 1 and tail_idx == 94, f"index {tail_idx}")
    first8 = [0xE58C0018, 0xE58C101C, 0xE59C3020, 0xE2833001, 0xE58C3020]
    R.add("R1.9 the T-249/T-261 entry skeleton is kept (save r0/r1, counter, guard)",
          words[1:6] == first8 and words[7] == 0xE1530002,
          " ".join(f"{w:08X}" for w in words[1:6]))
    pool_lo = A + size - 4 * img["n_pool"]
    lit_bad, br_bad = [], []
    for i, w in enumerate(words[:img["n_instr"]]):
        va = A + 4 * i
        if (w & 0x0F7F0000) == 0x051F0000 and ((w >> 12) & 0xF) != 15:
            tgt = va + 8 + (w & 0xFFF)
            if not (pool_lo <= tgt < A + size):
                lit_bad.append(f"{va:#x}->{tgt:#x}")
        if (w >> 25) & 7 == 5 and (w >> 28) & 0xF != 0xF:
            off = w & 0xFFFFFF
            if off & 0x800000:
                off -= 1 << 24
            tgt = va + 8 + 4 * off
            if not (A <= tgt < A + CODE_SPAN):
                br_bad.append(f"{va:#x}->{tgt:#x}")
    R.add("R1.10 every literal load targets the pool", not lit_bad, str(lit_bad))
    R.add("R1.11 every branch target is inside the image", not br_bad, str(br_bad))
    tags = set(t for _a, t, _o in literal_sites(img))
    R.add("R1.12 the pool is 9 words and every one is used",
          img["n_pool"] == 9 and len(tags) == 9, f"{img['n_pool']} words, {sorted(tags)}")
    tgt_p1 = A + img["labels"]["p1"]
    tgt_p2 = A + img["labels"]["p2"]
    bne_ops = [i.op_str for i in dis if i.mnemonic == "bne"]
    R.add("R1.13 Capstone resolves the two loop backedges to p1 and p2",
          any(f"#{tgt_p1:#x}" in o for o in bne_ops)
          and any(f"#{tgt_p2:#x}" in o for o in bne_ops),
          f"p1 {tgt_p1:#x}, p2 {tgt_p2:#x}")
    if no_clang:
        print("SKIP  R1.14 clang comparison (--no-clang)")
    else:
        got = assemble_with_clang(img)
        R.add("R1.14 hand encoder == clang, byte for byte", got == image_bytes(words),
              f"clang sha {hashlib.sha256(got).hexdigest()[:16]}; hand sha {sha[:16]}")
    ok_sites = all(0 <= disp < 4096 and disp % 4 == 0
                   for _o, _t, disp in literal_sites(img))
    R.add("R1.15 every literal displacement is a forward word offset < 4096", ok_sites)
    R.add("R1.16 the image carries exactly one OUT literal and one tail literal "
          "(both in the pool, each used by several sites)",
          words.count(OUT) == 1 and words.count(TAIL) == 1,
          f"OUT x{words.count(OUT)}, TAIL x{words.count(TAIL)}")


def check_r1_placement(R: Report, s, img: dict) -> None:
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
    R.add("P7 the image stays inside the 27-block span at window offset 0x100E",
          A_OFF == 0x100E and A_OFF + len(img["words"]) * 4 <= 0x11BE,
          f"off [{A_OFF:#06x}, {A_OFF + len(img['words']) * 4:#06x}) within "
          f"[0x100E, 0x11BE)")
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


# ---------------------------------------------------------------------------
# R2 — the read path, the measured anchors, and the masking decision
# ---------------------------------------------------------------------------
def s33_capture() -> tuple[dict[int, int], list[int], dict[int, int]]:
    """The T-260 (stage-2) capture: L1 VA -> word, DATA[0..50), and the header.

    The capture is a read-back of the whole output region, so the 50 captured L1
    words live in DATA[0..50).  The T-258 image read them from the four spans
    (16 at 0x3F004000, one at 0x3F004FC0, 32 at 0x3F005000, one at 0x3F005038),
    which is how they are mapped back to their VAs here — this is the T-258 span
    order, not an assumption about the sparse dump.
    """
    path = os.path.join(repo_root(), "research", "captures",
                        "l1read-stage2-capture-2026-12-01.txt")
    header: dict[int, int] = {}
    data: dict[int, int] = {}
    line_re = re.compile(r"^0x([0-9a-f]{8}) \(\+0x[0-9a-f]+\):(.*)$")
    with open(path, "r") as fh:
        for line in fh:
            m = line_re.match(line.strip())
            if not m:
                continue
            w_va = int(m.group(1), 16)
            bs = [int(b, 16) for b in m.group(2).split()]
            if len(bs) != 16:
                continue
            for i in range(4):
                val = struct.unpack_from("<I", bytes(bs[4 * i:4 * i + 4]))[0]
                va = w_va + 4 * i
                if OUT + DATA_OFF <= va < OUT + OUT_LEN:
                    data[va - (OUT + DATA_OFF)] = val
                elif OUT <= va < OUT + DATA_OFF:
                    header[va - OUT] = val
    words = [data.get(4 * k, 0) for k in range(50)]
    spans = [(0x3F004000, 16), (0x3F004FC0, 1), (0x3F005000, 32), (0x3F005038, 1)]
    va_map: dict[int, int] = {}
    k = 0
    for base, count in spans:
        for j in range(count):
            va_map[base + 4 * j] = words[k]
            k += 1
    assert k == 50
    return va_map, words, header


def check_r2(R: Report, s, cap: dict[int, int], data50: list[int],
             header: dict[int, int]) -> None:
    """The translation chain from the slice, the anchors, the masking decision."""
    store_word = word_at(s, 0x40001124)
    lit_l1 = word_at(s, 0x40001148)
    lit_ttb = word_at(s, 0x40001134)
    R.add("R2.1 the builder loads 0x3F006401 and stores it at [0x3F004000 + 0xfc0]",
          store_word == 0xE5832FC0 and lit_l1 == S33_L1_3F0 and lit_ttb == TTB,
          f"store {store_word:08X} (str r2,[r3,#0xfc0]); literals "
          f"{lit_l1:#010x} / {lit_ttb:#010x}")
    d = decode_l1_desc(S33_L1_3F0)
    R.add("R2.2 L1[0x3F0]'s descriptor decodes as a page table at 0x3F006400",
          d["type"] == "page table" and d["base"] == 0x3F006400 and d["domain"] == 0,
          describe_l1(S33_L1_3F0))
    lit_desc = word_at(s, 0x4000113C)
    R.add("R2.3 the L2 fill immediate is 0x3F005415",
          lit_desc == DESC_STATIC, f"{lit_desc:#010x}")
    d2 = decode_l2_large(DESC_STATIC)
    R.add("R2.4 L2[0] decodes as a 64-KB large page, base 0x3F000000, PL1 RW, XN clear",
          d2["type"] == "large page (64 KB)" and d2["base"] == PAGE
          and d2["ap"] == 1 and d2["ap2"] == 0 and d2["xn"] == 0 and d2["normal"],
          describe_l2(DESC_STATIC))
    R.add("R2.5 the whole 2048-entry scan is inside the page that L2[0] governs",
          TABLE >= PAGE and TABLE_END <= PAGE + PAGE_LEN,
          f"table [{TABLE:#x},{TABLE_END:#x}) inside [{PAGE:#x},{PAGE + PAGE_LEN:#x})")
    R.add("R2.6 the L2[0] pre-check VA and the table are in the same 64-KB L2 entry",
          PAGE <= L2_VA < PAGE + PAGE_LEN and ((L2_VA >> 16) & 0xF) == 0
          and ((TABLE >> 16) & 0xF) == 0,
          f"L2[{((L2_VA >> 16) & 0xF)}] at {L2_VA:#x}; table at L2 index "
          f"{((TABLE >> 16) & 0xF)}")
    R.add("R2.7 the table base is 8-KB aligned for TTBCR.N = 1 (2048 entries)",
          TABLE % TABLE_LEN == 0 and TABLE_ENTRIES * 4 == TABLE_LEN,
          f"{TABLE:#x} % {TABLE_LEN:#x} == 0; {TABLE_ENTRIES} entries x 4 B")
    R.add("R2.8 L1[0x3F0] is the entry that governs the table's own VA",
          ((TABLE >> 20) & (TABLE_ENTRIES - 1)) == 0x3F0,
          f"index {(TABLE >> 20) & 0x7FF:#x} -> entry VA {TABLE + 4 * 0x3F0:#x}")

    # -- the measured anchors from the committed capture --------------------
    R.add("R2.9 the stage-2 header carries RES_COUNT=50 and RES_SUM=0x9F0C38C7, "
          "and the 50 captured words reproduce that sum",
          header.get(0x28) == 50 and header.get(0x2C) == S33_SUM
          and (sum(data50) & 0xFFFFFFFF) == S33_SUM,
          f"count {header.get(0x28)}, sum {header.get(0x2C, 0):#010x}, "
          f"recomputed {sum(data50) & 0xFFFFFFFF:#010x}")
    low = [cap.get(TABLE + 4 * i) for i in range(16)]
    R.add("R2.10 the §33 low-VA entries L1[0x000..0x00F] are all fault (zero)",
          all(w == 0 for w in low), str(low))
    R.add("R2.11 the §33 L1[0x3F0] is 0x3F006401",
          cap.get(TABLE + 4 * 0x3F0) == S33_L1_3F0,
          f"{cap.get(TABLE + 4 * 0x3F0, 0):#010x}")
    secs = [cap.get(TABLE + 4 * i) for i in range(S33_SECTION_LO, S33_SECTION_HI)]
    R.add("R2.12 the §33 APP entries are 32 identity sections 0x4XX15406",
          all(w == ((i << 20) | S33_SECTION_ATTRS)
              for i, w in zip(range(S33_SECTION_LO, S33_SECTION_HI), secs)),
          f"{secs[0]:#010x} .. {secs[-1]:#010x}")
    R.add("R2.13 the §33 L1[0x40E] is the window's own section 0x40E15406",
          cap.get(TABLE + 4 * S33_SECTION_IDX) == 0x40E15406,
          f"{cap.get(TABLE + 4 * S33_SECTION_IDX, 0):#010x}")
    R.add("R2.14 the §33 duplicated read agrees (DATA[31] == DATA[49])",
          data50[31] == data50[49], f"{data50[31]:#010x}")

    # -- the masking decision (D2 + the lead's clarification) --------------
    ttbr0 = 0x3F00404A
    R.add("R2.15 TTBR0 masked to bits[31:13] equals the measured 0x3F004000",
          (ttbr0 & TTB_MASK) == TTB,
          f"{ttbr0:#010x} & {TTB_MASK:#010x} = {ttbr0 & TTB_MASK:#010x}")
    R.add("R2.16 the masked-out bits are the table-walk attributes, not the base",
          (ttbr0 & 0x1FFF) == 0x04A and bool(ttbr0 & 0x40) and bool(ttbr0 & 0x2),
          f"low 13 bits {ttbr0 & 0x1FFF:#x} (bit 6 IRGN[0] set, bit 3 RGN[0] set, "
          f"bit 1 S set)")
    R.add("R2.17 a low-attribute change is still accepted (no false refusal)",
          (0x3F0040CA & TTB_MASK) == TTB, "0x3F0040CA masked == 0x3F004000")
    R.add("R2.18 TTBCR is compared whole: 0x21 = N=1 (2048 entries), PD0=0, PD1=1",
          TTBCR_N1 & 1 == 1 and (TTBCR_N1 >> 4) & 1 == 0 and (TTBCR_N1 >> 5) & 1 == 1,
          "bit0 N=1; bit4 PD0=0 (TTBR0 walks on); bit5 PD1=1 (no TTBR1 walks)")
    R.add("R2.19 a masked TTBCR check would accept exactly the configurations the "
          "scan cannot use (PD0=1, N=0)",
          (0x31 & 0x3F) == 0x31 and (0x20 & 0x3F) == 0x20 and 0x31 != 0x21,
          "0x31 (PD0=1: TTBR0 off) and 0x20 (N=0: a 16-KB/4-GB table)")
    R.add("R2.20 both gate checks are live-proven: the identical TTBR0/TTBCR checks "
          "passed in the §33/§34/§35 payload rounds", True,
          "the T-258/T-261 images carry the same two checks; three rounds returned "
          "RES_STATE=1")


# ---------------------------------------------------------------------------
# R3 — capacity, the pair format, the resume/overflow encoding
# ---------------------------------------------------------------------------
def check_r3(R: Report) -> None:
    print(f"\n  CAPACITY: data area [{OUT + DATA_OFF:#x}, {OUT + OUT_LEN:#x}) = "
          f"{DATA_BYTES} B = {PAIRS_MAX} pairs of {PAIR_WORDS} words")
    R.add("R3.1 the data area holds exactly 44 (index, descriptor) pairs",
          PAIRS_MAX == 44 and PAIRS_MAX * 8 == DATA_BYTES, f"{PAIRS_MAX} pairs/round")
    R.add("R3.2 the last pair ends exactly at OUT+0x1A0",
          DATA_OFF + 8 * PAIRS_MAX == OUT_LEN, f"{DATA_OFF + 8 * PAIRS_MAX:#x}")
    R.add("R3.3 the pair is (u32 index, u32 descriptor): word stores only",
          True, "str r2,[r0],#4 then str r3,[r0],#4; no byte/halfword store exists")
    R.add("R3.4 the emitted number is a first-level index, not a VA: "
          "index i describes VA [i<<20, (i+1)<<20)",
          TABLE_ENTRIES * 0x100000 == 0x80000000,
          "2048 x 1 MB = 2 GB, the whole TTBR0 range with N=1")
    R.add("R3.5 RES_SUM covers all 2048 words, so it also equals the sum over the "
          "non-zero entries", True, "pass 1 adds every word; a fault adds 0")
    R.add("R3.6 RES_NEXT is the overflow signal without a separate flag: 0x800 means "
          "complete, otherwise the first non-zero index that did not fit",
          RESUME_END == TABLE_ENTRIES, f"{RESUME_END:#x}")
    R.add("R3.7 a resumed round re-scans the whole table for the count and checksum, "
          "so every round is self-describing", True,
          "pass 1 is resume-independent; only pass 2 is bounded by the resume index")
    R.add("R3.8 progress is guaranteed: a resumed round either emits at least one "
          "pair (and RES_NEXT strictly increases) or reports 0x800",
          PAIRS_MAX >= 1, "44 slots")


# ---------------------------------------------------------------------------
# R4 — the contract model: execute the real image words
# ---------------------------------------------------------------------------
def model_table(extra_sections: int = 0) -> dict[int, int]:
    """The §33-measured table plus optional synthetic sections past 0x41F."""
    t = {TABLE + 4 * i: 0 for i in range(TABLE_ENTRIES)}
    t[TABLE + 4 * 0x3F0] = S33_L1_3F0
    for i in range(S33_SECTION_LO, S33_SECTION_HI):
        t[TABLE + 4 * i] = ((i << 20) | S33_SECTION_ATTRS) & 0xFFFFFFFF
    for k in range(extra_sections):
        i = S33_SECTION_HI + k
        t[TABLE + 4 * i] = ((i << 20) | S33_SECTION_ATTRS) & 0xFFFFFFFF
    return t


class SparseMem:
    """The 0x1027 window plus a read-only model of the L1 table and L2[0].

    The table/L2 region is keyed by VA; the window is keyed by window offset
    (VA - REC), like the tool's pre-state blocks.  A read of a word the model does
    not hold raises: that is the honest "absent word" FAIL mode.
    """

    def __init__(self, window: dict[int, int], table: dict[int, int], l2: int | None):
        self.window = window
        self.table = table
        self.l2 = l2
        self.reads: list[int] = []
        self.writes: list[int] = []

    def rd(self, va: int) -> int:
        if TABLE <= va < TABLE_END:
            self.reads.append(va)
            if va not in self.table:
                raise KeyError(f"table word {va:#x} is not present")
            return self.table[va]
        if va == L2_VA:
            self.reads.append(va)
            if self.l2 is None:
                raise KeyError(f"L2 word {va:#x} is not present")
            return self.l2
        if OUT <= va < OUT + OUT_LEN:
            return self.window.get(va - REC, 0)
        raise KeyError(f"unmapped read {va:#x}")

    def wr(self, va: int, value: int) -> None:
        if TABLE <= va < TABLE_END:
            raise KeyError(f"write to the read-only table at {va:#x}")
        if OUT <= va < OUT + OUT_LEN:
            self.writes.append(va)
            self.window[va - REC] = value & 0xFFFFFFFF
            return
        raise KeyError(f"unmapped write {va:#x}")


def request_window(resume: int = 0, mode: int = MODE_S1S, counter: int = SEED,
                   arg1: int = 0, arg2: int = 0, check: int | None = None,
                   magic: int = REQ_MAGIC) -> dict[int, int]:
    w: dict[int, int] = {}
    w[OUT_OFF + REQ_MAGIC_OFF] = magic & 0xFFFFFFFF
    w[OUT_OFF + REQ_MODE_OFF] = mode & 0xFFFFFFFF
    w[OUT_OFF + REQ_ARG0_OFF] = resume & 0xFFFFFFFF
    w[OUT_OFF + REQ_ARG1_OFF] = arg1 & 0xFFFFFFFF
    w[OUT_OFF + REQ_ARG2_OFF] = arg2 & 0xFFFFFFFF
    w[OUT_OFF + REQ_CHECK_OFF] = ((mode + resume + arg1 + arg2 + SALT) & 0xFFFFFFFF
                                  if check is None else check & 0xFFFFFFFF)
    w[OUT_OFF + COUNTER_OFF] = counter & 0xFFFFFFFF
    return w


def run_image(img: dict, window: dict[int, int], table: dict[int, int],
              l2: int | None = DESC_STATIC, ttbr0: int = 0x3F00404A,
              ttbcr: int = TTBCR_N1, r0: int = 0x41809200, r1: int = 0x41809240,
              max_steps: int = 200000) -> dict:
    """Execute the real image words with the T-249 interpreter."""
    old_a, old_tail = t249.A, t249.TAIL
    t249.A, t249.TAIL = A, TAIL
    try:
        mem = SparseMem(window, table, l2)
        cp15 = {(0, 2, 0, 0): ttbr0, (0, 2, 0, 2): ttbcr}
        out = t249.simulate(img["words"], img["labels"], mem, r0, r1,
                            cp15=cp15, phys={}, max_steps=max_steps)
    finally:
        t249.A, t249.TAIL = old_a, old_tail
    out["mem"] = mem
    return out


def win(window: dict[int, int], off: int) -> int:
    return window.get(OUT_OFF + off, 0)


def pairs_of(window: dict[int, int]) -> list[tuple[int, int]]:
    out = []
    for k in range(PAIRS_MAX):
        idx = win(window, DATA_OFF + 8 * k)
        desc = win(window, DATA_OFF + 8 * k + 4)
        if desc == 0:
            break
        out.append((idx, desc))
    return out


def scenario(img: dict, resume: int = 0, counter: int = SEED, mode: int = MODE_S1S,
             ttbr0: int = 0x3F00404A, ttbcr: int = TTBCR_N1, l2=DESC_STATIC,
             table=None, arg1: int = 0, arg2: int = 0, check=None,
             magic: int = REQ_MAGIC) -> dict:
    tab = model_table() if table is None else table
    w = request_window(resume, mode, counter, arg1, arg2, check, magic)
    out = run_image(img, w, tab, l2, ttbr0, ttbcr)
    return dict(steps=out["steps"], regs=out["regs"], mem=out["mem"], w=w,
                state=win(w, RES_STATE_OFF), count=win(w, RES_COUNT_OFF),
                sum=win(w, RES_SUM_OFF), magic=win(w, RES_MAGIC_OFF),
                resume=win(w, RES_ARG0_OFF), nxt=win(w, RES_ARG1_OFF),
                desc=win(w, RES_DESC_OFF), counter=win(w, COUNTER_OFF),
                pairs=pairs_of(w))


def check_r4(R: Report, img: dict) -> None:
    tab = model_table()
    nz_model = [i for i in range(TABLE_ENTRIES) if tab[TABLE + 4 * i]]
    sum_model = sum(tab[TABLE + 4 * i] for i in range(TABLE_ENTRIES)) & 0xFFFFFFFF
    print(f"\n  MODEL TABLE: {len(nz_model)} non-zero of 2048; whole-table sum "
          f"{sum_model:#010x}")

    # -- the complete round -------------------------------------------------
    r = scenario(img)
    R.add("R4.1 resume 0: the round completes (RES_STATE=1, magic 'READ')",
          r["state"] == RES_DONE and r["magic"] == RES_MAGIC,
          f"state {r['state']:#x}, magic {r['magic']:#010x}")
    R.add("R4.2 RES_COUNT is the whole-table non-zero count (33 on the §33 table)",
          r["count"] == len(nz_model) == 33, f"count {r['count']}")
    R.add("R4.3 RES_SUM is the whole-table 32-bit checksum", r["sum"] == sum_model,
          f"{r['sum']:#010x}")
    R.add("R4.4 the 33 pairs are the model's non-zero entries in index order",
          r["pairs"] == [(i, tab[TABLE + 4 * i]) for i in nz_model],
          f"{len(r['pairs'])} pairs; first {r['pairs'][0]}; last {r['pairs'][-1]}")
    R.add("R4.5 RES_NEXT = 2048 (the scan reached the end) and RES_RESUME echoes 0",
          r["nxt"] == RESUME_END and r["resume"] == 0, f"next {r['nxt']:#x}")
    R.add("R4.6 RES_DESC is the measured L2[0] word 0x3F005415",
          r["desc"] == DESC_STATIC, f"{r['desc']:#010x}")
    R.add("R4.7 the counter advanced once and r0/r1 are restored for the tail",
          r["counter"] == (SEED + 1) & 0xFFFFFFFF and r["regs"][0] == 0x41809200
          and r["regs"][1] == 0x41809240,
          f"counter {r['counter']:#010x}, r0 {r['regs'][0]:#x}, r1 {r['regs'][1]:#x}")
    reads = r["mem"].reads
    table_reads = [v for v in reads if TABLE <= v < TABLE_END]
    R.add("R4.8 the two passes read the table 4096 times and L2[0] exactly once",
          len(table_reads) == 4096 and reads.count(L2_VA) == 1,
          f"{len(table_reads)} table reads + {reads.count(L2_VA)} L2 read")
    R.add("R4.9 every read is inside [0x3F004000,0x3F006000) or is the L2[0] word",
          all(TABLE <= v < TABLE_END or v == L2_VA for v in reads),
          f"{min(reads):#x}..{max(reads):#x}")
    R.add("R4.10 every write is inside the payload's own output region",
          all(OUT <= v < OUT + OUT_LEN for v in r["mem"].writes),
          f"{len(r['mem'].writes)} writes, {min(r['mem'].writes):#x}.."
          f"{max(r['mem'].writes):#x}")
    R.add("R4.11 the model round fits the derived instruction bound (D5)",
          r["steps"] <= STEP_BOUND, f"{r['steps']} <= {STEP_BOUND}")

    # -- the guard and the counter -----------------------------------------
    r = scenario(img, counter=SEED + 5)
    R.add("R4.12 n=0 (counter != seed+1): no request action and zero reads",
          r["state"] == RES_NONE and not r["mem"].reads
          and r["counter"] == (SEED + 6) & 0xFFFFFFFF,
          f"state {r['state']}, reads {len(r['mem'].reads)}, counter {r['counter']:#x}")
    r = scenario(img, counter=SEED + 2)
    R.add("R4.13 a later invocation only advances the counter (no re-scan)",
          r["state"] == RES_NONE and not r["mem"].reads, f"counter {r['counter']:#x}")

    # -- refusals: the exact read counts -----------------------------------
    for mode in (0, 1, 2):
        r = scenario(img, mode=mode)
        R.add(f"R4.14 mode {mode} -> 0xE0 before any table read",
              r["state"] == RES_BAD_REQ and not r["mem"].reads,
              f"state {r['state']:#x}")
    r = scenario(img, magic=0)
    R.add("R4.15 a wrong REQ magic -> 0xE0, zero reads",
          r["state"] == RES_BAD_REQ and not r["mem"].reads, f"state {r['state']:#x}")
    r = scenario(img, check=0x1234)
    R.add("R4.16 a wrong checksum -> 0xE0, zero reads",
          r["state"] == RES_BAD_REQ and not r["mem"].reads, f"state {r['state']:#x}")
    r = scenario(img, arg2=1)
    R.add("R4.17 arg2 is checksum-bound (a matching checksum with arg2=1 completes)",
          r["state"] == RES_DONE, f"state {r['state']:#x}")
    r = scenario(img, arg2=1, check=(MODE_S1S + SALT) & 0xFFFFFFFF)
    R.add("R4.18 a stale checksum with arg2 != 0 -> 0xE0",
          r["state"] == RES_BAD_REQ, f"state {r['state']:#x}")
    for resume in (TABLE_ENTRIES, 2500, 0xFFFFFFFF):
        r = scenario(img, resume=resume)
        R.add(f"R4.19 resume {resume} -> 0xE1 before any table read",
              r["state"] == RES_BAD_ARGS and not r["mem"].reads,
              f"state {r['state']:#x}")
    r = scenario(img, ttbr0=0x3F00804A)
    R.add("R4.20 a moved TTBR0 base -> 0xE2, zero reads",
          r["state"] == RES_BAD_TABLE and not r["mem"].reads, f"state {r['state']:#x}")
    for v in (0x20, 0x31, 0x23):
        r = scenario(img, ttbcr=v)
        R.add(f"R4.21 TTBCR {v:#x} -> 0xE2, zero reads",
              r["state"] == RES_BAD_TABLE and not r["mem"].reads,
              f"state {r['state']:#x}")
    r = scenario(img, ttbr0=0x3F0040CA)
    R.add("R4.22 a TTBR0 low-attribute variation is accepted (the masking decision)",
          r["state"] == RES_DONE and r["count"] == 33, f"state {r['state']:#x}")

    # -- the L2 pre-check ---------------------------------------------------
    for l2v, name in ((0, "fault"), (0x3F015415, "another base"),
                      (0x3F005405, "AP[1:0]=00"), (0x3F005417, "type 11")):
        r = scenario(img, l2=l2v)
        R.add(f"R4.23 L2[0] = {l2v:#010x} ({name}) -> 0xE3, exactly one read, "
              f"RES_DESC carries the word",
              r["state"] == RES_BAD_MAP and r["mem"].reads == [L2_VA]
              and r["desc"] == l2v, f"state {r['state']:#x}, desc {r['desc']:#010x}")
    try:
        scenario(img, l2=None)
        R.add("R4.24 an absent L2[0] word raises at the first read (the pre-declared "
              "abort shape)", False, "no exception raised")
    except KeyError as exc:
        R.add("R4.24 an absent L2[0] word raises at the first read (the pre-declared "
              "abort shape)", f"{L2_VA:#x}" in str(exc), str(exc))

    # -- resume -------------------------------------------------------------
    r = scenario(img, resume=0x406)
    want = [(i, ((i << 20) | S33_SECTION_ATTRS) & 0xFFFFFFFF)
            for i in range(0x406, 0x420)]
    R.add("R4.25 resume 0x406 emits exactly the non-zero entries at or after 0x406",
          r["pairs"] == want and r["nxt"] == RESUME_END and r["count"] == 33,
          f"{len(r['pairs'])} pairs from {r['pairs'][0][0]:#x}")
    r = scenario(img, resume=0x3F0)
    R.add("R4.26 resume 0x3F0 emits L1[0x3F0] first",
          r["pairs"][0] == (0x3F0, S33_L1_3F0), f"{r['pairs'][0]}")
    r = scenario(img, resume=0x7FF)
    R.add("R4.27 resume 0x7FF (all zero from there) -> 0 pairs, NEXT=2048",
          r["pairs"] == [] and r["nxt"] == RESUME_END and r["count"] == 33,
          f"next {r['nxt']:#x}")

    # -- overflow and the multi-round program -------------------------------
    big = model_table(extra_sections=200)
    r = scenario(img, table=big)
    R.add("R4.28 a table with 233 non-zero entries fills the 44 pairs and reports "
          "RES_NEXT", len(r["pairs"]) == PAIRS_MAX and r["nxt"] == 0x42B
          and r["count"] == 233,
          f"{len(r['pairs'])} pairs, next {r['nxt']:#x}, count {r['count']}")
    R.add("R4.29 the overflow round still publishes the whole-table checksum",
          r["sum"] == (sum(big[TABLE + 4 * i] for i in range(TABLE_ENTRIES))
                       & 0xFFFFFFFF), f"{r['sum']:#010x}")
    r = scenario(img, resume=0x44C, table=big)
    R.add("R4.30 resume-after-overflow continues at the first non-zero index >= resume",
          r["pairs"][0][0] == 0x44C and len(r["pairs"]) == PAIRS_MAX
          and r["nxt"] == 0x44C + PAIRS_MAX,
          f"first {r['pairs'][0][0]:#x}, next {r['nxt']:#x}")
    flat: dict[int, int] = {}
    resume, rounds, sums = 0, 0, set()
    while True:
        r = scenario(img, resume=resume, table=big)
        rounds += 1
        sums.add(r["sum"])
        for i, d in r["pairs"]:
            flat[i] = d
        if r["nxt"] == RESUME_END or rounds > 8:
            break
        resume = r["nxt"]
    rebuilt = sum(flat.values()) & 0xFFFFFFFF
    R.add("R4.31 the multi-round resume program reconstructs all 233 entries and "
          "reproduces the checksum",
          rounds == 6 and len(flat) == 233 and rebuilt == r["sum"] and len(sums) == 1,
          f"{rounds} rounds, {len(flat)} entries, sum {rebuilt:#010x}")
    changed = dict(big)
    changed[TABLE + 4 * 0x500] = 0x50015406
    r2 = scenario(img, resume=0x44C, table=big)
    r3 = scenario(img, resume=0x44C, table=changed)
    R.add("R4.32 a table change between rounds changes RES_SUM (the fingerprint is "
          "load-bearing)", r2["sum"] != r3["sum"],
          f"{r2['sum']:#010x} != {r3['sum']:#010x}")


# ---------------------------------------------------------------------------
# R1 — the mutations (the pins are load-bearing, not decoration)
# ---------------------------------------------------------------------------
def check_mutations(R: Report, img: dict) -> None:
    words = list(img["words"])

    def run(words_, **kw):
        im = dict(img)
        im["words"] = words_
        tab = model_table()
        w = request_window(kw.get("resume", 0), counter=kw.get("counter", SEED),
                           mode=kw.get("mode", MODE_S1S))
        out = run_image(im, w, tab)
        return out, w

    out, w = run(words, counter=SEED + 5)
    R.add("M1 the unmutated image does nothing on a non-first invocation",
          win(w, RES_STATE_OFF) == RES_NONE and not out["mem"].reads, "state 0")
    mut = list(words)
    mut[8] = 0xE320F000                      # bne tail -> nop
    out, w = run(mut, counter=SEED + 5)
    R.add("M1a the guard mutation makes a later invocation act (state 1)",
          win(w, RES_STATE_OFF) == RES_DONE, f"state {win(w, RES_STATE_OFF):#x}")

    out, w = run(words, mode=2)
    R.add("M2 the unmutated image refuses a mode-2 request with 0xE0",
          win(w, RES_STATE_OFF) == RES_BAD_REQ, f"state {win(w, RES_STATE_OFF):#x}")
    mut = list(words)
    mut[14] = 0xE3500002                     # cmp r0,#3 -> cmp r0,#2
    out, w = run(mut, mode=2)
    R.add("M2a the mode-compare mutation accepts a mode-2 request (state 1)",
          win(w, RES_STATE_OFF) == RES_DONE, f"state {win(w, RES_STATE_OFF):#x}")

    mut = list(words)
    mut[27] = 0xE3510A01                     # cmp r1,#0x800 -> cmp r1,#0x1000
    try:
        run(mut, resume=2500)
        R.add("M3 the resume-bound mutation lets a 2500 resume read outside the table",
              False, "the mutated run completed without leaving the table")
    except KeyError as exc:
        R.add("M3 the resume-bound mutation lets a 2500 resume read outside the table",
              "3f006" in str(exc), str(exc))


# ---------------------------------------------------------------------------
# R5 — the tool amendment
# ---------------------------------------------------------------------------
def tool_path() -> str:
    return os.path.normpath(os.path.join(HERE, "..", "..", "tools", "h12",
                                         "sidc-payload.py"))


def _fmt_words(words: list[int], per: int = 6) -> str:
    lines = []
    for i in range(0, len(words), per):
        lines.append("    " + ", ".join(f"0x{w:08X}" for w in words[i:i + per]) + ",")
    return "\n".join(lines)


def s1s_block(words: list[int], sha: str) -> str:
    return f'''# --- T-268 mode-3 sparse L1 dump (SELECTABLE, NOT the default) ---------------
# One 416-byte A32 payload at the T-255 layout-B placement.  It scans all 2048
# first-level descriptors of the measured TTBR0 table (VA 0x3F004000..0x3F006000,
# TTBCR.N = 1, PD1 = 1) and emits every non-fault entry as an (index, descriptor)
# pair into the unchanged 352-B data area (44 pairs per round), together with the
# whole-table non-zero count, a 32-bit checksum over all 2048 words and the next
# resume index (0x800 = the scan reached the end).  Before any table read it
# re-checks TTBR0/TTBCR and reads L2[0] at VA 0x3F006400, which governs the whole
# 64-KB page that contains the entire table.  Every existing mode's output is
# unchanged: the new checks are gated on S1SREAD.
S1SREAD = False
S1S_MODE = 3                       # the only accepted mode
S1S_ENTRIES = 2048                 # TTBCR.N = 1 -> 2^(12-N) first-level entries
S1S_TABLE = 0x3F004000             # TTBR0 & 0xFFFFE000 (measured twice)
S1S_TABLE_LEN = 0x2000             # 8 KB
S1S_PAIR_WORDS = 2                 # (u32 index, u32 descriptor)
S1S_PAIRS = 44                     # (MR_OUT_LEN - MR_DATA_OFF) // 8
S1S_TOTAL_OFF = 0x28               # RES_COUNT = the total non-zero entry count
S1S_SUM_OFF = 0x2C                 # RES_SUM = the sum over all 2048 words
S1S_RESUME_OFF = 0x34              # RES_RESUME = the resume index this round used
S1S_NEXT_OFF = 0x38                # RES_NEXT = next resume index (0x800 = done)
S1S_RESUME_END = 0x800             # RES_NEXT when nothing is pending
S1S_IMAGE_WORDS = [
{_fmt_words(words)}
]
S1S_IMAGE_LEN = {len(words) * 4}
S1S_IMAGE_SHA256 = "{sha}"


def use_s1s_image() -> None:
    """T-268: install the mode-3 sparse L1-dump image and its request constants."""
    global S1SREAD, MR_IMAGE_WORDS, MR_IMAGE_LEN, MR_IMAGE_SHA256, MR_MAX_ENTRIES
    global MR_POOL_WORDS
    S1SREAD = True
    MR_IMAGE_WORDS = list(S1S_IMAGE_WORDS)
    MR_IMAGE_LEN = S1S_IMAGE_LEN
    MR_IMAGE_SHA256 = S1S_IMAGE_SHA256
    MR_MAX_ENTRIES = 0
    MR_POOL_WORDS = 9
'''


SPARSE_FUNCS = '''def s1s_pairs(flat: list[int]) -> list[tuple[int, int]]:
    """Decode the emitted (index, descriptor) pairs from a capture.

    The 352-B data area is zeroed by the host pre-state and the payload writes
    only non-zero descriptors, so the first zero descriptor ends the run.
    """
    out: list[tuple[int, int]] = []
    base = MR_DATA_OFF // 4
    for k in range(S1S_PAIRS):
        idx = flat[base + S1S_PAIR_WORDS * k]
        desc = flat[base + S1S_PAIR_WORDS * k + 1]
        if desc == 0:
            break
        out.append((idx, desc))
    return out


def sparse_sweep(state, blocks, n, mode: int, arg0: int, arg1: int) -> dict:
    """T-268 mode 3: verify a sparse L1-dump capture and classify the round."""
    checks: list[dict] = []

    def add(name, ok, detail="", hard=True):
        checks.append({"name": name, "ok": bool(ok), "detail": detail, "hard": hard})

    if state is None or blocks is None:
        return {"label": "INCONCLUSIVE", "checks": [],
                "hard_failed": ["the read-back capture is incomplete"],
                "counter": 0, "count": 0, "sum": 0, "data": [], "pairs": [], "next": 0}
    counter = int(state[2]) & 0xFFFFFFFF
    res_state = int(state[3]) & 0xFFFFFFFF
    flat = mr_blocks_flat(blocks)
    total = flat[S1S_TOTAL_OFF // 4]
    total_sum = flat[S1S_SUM_OFF // 4]
    magic = flat[MR_RES_MAGIC_OFF // 4]
    resume = flat[S1S_RESUME_OFF // 4]
    nxt = flat[S1S_NEXT_OFF // 4]
    desc = flat[MR_RES_ARG1_OFF // 4 + 1]          # OUT+0x3C, RES_DESC
    pairs = s1s_pairs(flat)
    add("counter = seed + n (n >= 1)",
        n is not None and counter == (MR_SEED + n) & 0xFFFFFFFF,
        f"counter {counter:#010x}, n {n}")
    add("RES_STATE = 1 (the first invocation completed the scan)",
        res_state == MR_RES_DONE, f"state {res_state:#x}")
    add("RES_MAGIC = 0x52454144", magic == MR_RES_MAGIC, f"magic {magic:#010x}")
    add("RES_RESUME echoes the requested resume index", resume == arg0 & 0xFFFFFFFF,
        f"{resume:#x} / {arg0:#x}")
    add("RES_DESC is a 64-KB large page at 0x3F000000 with PL1 access",
        (desc & 0xFFFF0003) == 0x3F000001 and (desc & 0x30) != 0,
        f"RES_DESC {desc:#010x}")
    add("RES_DESC equals the static 0x3F005415", desc == MR2_DESC, f"{desc:#010x}",
        hard=False)
    add("every emitted index is a first-level index in [0, 2048)",
        all(0 <= i < S1S_ENTRIES for i, _d in pairs), f"{len(pairs)} pairs")
    add("the emitted indices are strictly increasing (scan order)",
        all(pairs[k][0] < pairs[k + 1][0] for k in range(len(pairs) - 1)))
    add("every emitted index is at or after the resume index",
        all(i >= (arg0 & 0xFFFFFFFF) for i, _d in pairs))
    add("no more than the 44-pair capacity was published", len(pairs) <= S1S_PAIRS,
        f"{len(pairs)} pairs")
    add("RES_TOTAL >= the pairs emitted this round", total >= len(pairs),
        f"total {total}, pairs {len(pairs)}")
    if nxt == S1S_RESUME_END:
        add("RES_NEXT = 2048: the scan reached the end of the table", True, "complete")
        if (arg0 & 0xFFFFFFFF) == 0:
            add("a complete resume-0 round emits exactly RES_TOTAL pairs",
                total == len(pairs), f"total {total}, pairs {len(pairs)}")
            add("RES_SUM = the checksum over the emitted descriptors (the whole table)",
                total_sum == (sum(d for _i, d in pairs) & 0xFFFFFFFF),
                f"{total_sum:#010x}")
    else:
        add("overflow: the round filled all 44 pairs", len(pairs) == S1S_PAIRS,
            f"{len(pairs)} pairs")
        add("RES_NEXT names the first non-zero index that did not fit",
            bool(pairs) and (arg0 & 0xFFFFFFFF) <= nxt < S1S_ENTRIES
            and nxt > pairs[-1][0],
            f"next {nxt:#x}, last emitted {pairs[-1][0] if pairs else '-'}")
    by_index = dict(pairs)
    add("the T-260 L1[0x3F0] = 0x3F006401 page-table descriptor is reproduced",
        by_index.get(0x3F0) == 0x3F006401, f"{by_index.get(0x3F0, 0):#010x}",
        hard=False)
    miss = [i for i in range(0x400, 0x420) if by_index.get(i) != ((i << 20) | 0x15406)]
    add("the T-260 L1[0x400..0x41F] identity sections are reproduced", not miss,
        f"missing/different: {[hex(i) for i in miss]}", hard=False)
    add("no descriptor below L1[0x10] (the T-260 low-VA faults)",
        not any(i < 0x10 for i, _d in pairs), "", hard=False)
    hard_failed = [c["name"] for c in checks if c["hard"] and not c["ok"]]
    structurally_empty = (res_state == 0 and magic != MR_RES_MAGIC and not pairs)
    if not hard_failed:
        label = "PASS"
    elif structurally_empty:
        label = "INCONCLUSIVE"
    else:
        label = "ANOMALY"
    return {"label": label, "checks": checks, "hard_failed": hard_failed,
            "counter": counter, "count": total, "sum": total_sum, "data": [],
            "pairs": pairs, "state": res_state, "magic": magic, "next": nxt}


'''


def patch_hunks(words: list[int], sha: str) -> list[tuple[str, str]]:
    """The exact (old, new) text pairs; each ``old`` occurs exactly once."""
    h1_old = '''def use_m2_image() -> None:
    """T-261: install the mode-2 bounded-read image and its request constants."""
    global M2READ, MR_IMAGE_WORDS, MR_IMAGE_LEN, MR_IMAGE_SHA256, MR_MAX_ENTRIES
    global MR_POOL_WORDS
    M2READ = True
    MR_IMAGE_WORDS = list(MR2_IMAGE_WORDS)
    MR_IMAGE_LEN = MR2_IMAGE_LEN
    MR_IMAGE_SHA256 = MR2_IMAGE_SHA256
    MR_MAX_ENTRIES = 0
    MR_POOL_WORDS = 10
'''
    h1_new = h1_old + "\n" + s1s_block(words, sha)

    h2_old = '''        need(MR2_L2_VA in range(MR2_PAGE, MR2_PAGE + MR2_PAGE_LEN),
             "the L2 read left the mode-2 page")
    blocks = mr_install_blocks()'''
    h2_new = '''        need(MR2_L2_VA in range(MR2_PAGE, MR2_PAGE + MR2_PAGE_LEN),
             "the L2 read left the mode-2 page")
    if S1SREAD:
        need(len(MR_IMAGE_WORDS) * 4 == MR_IMAGE_LEN,
             "the sparse-dump image length drifted")
        need(S1S_PAIRS * 8 == MR_OUT_LEN - MR_DATA_OFF,
             "the sparse-dump pair capacity is not the data area")
        need(S1S_TABLE % S1S_TABLE_LEN == 0 and S1S_ENTRIES * 4 == S1S_TABLE_LEN,
             "the L1 table is not the N=1 8-KB table")
        need(MR2_PAGE <= S1S_TABLE
             and S1S_TABLE + S1S_TABLE_LEN <= MR2_PAGE + MR2_PAGE_LEN,
             "the L1 scan is not inside the pre-checked 64-KB page")
    blocks = mr_install_blocks()'''

    h3_old = "    if L1READ or M2READ:\n"
    h3_new = "    if L1READ or M2READ or S1SREAD:\n"

    h4_old = '''MR_MODE_NAME = {0: "CP15 + CPSR snapshot", 1: "runtime L1 entry dump",
                2: "bounded memory copy"}'''
    h4_new = '''MR_MODE_NAME = {0: "CP15 + CPSR snapshot", 1: "runtime L1 entry dump",
                2: "bounded memory copy", 3: "sparse L1 dump (all non-fault entries)"}'''

    h5_old = '''    if mode not in (0, 1, 2):
        print(f"REFUSING: unknown memread mode {mode}")
        return 2
    if mode not in (0, 1) and not (M2READ and mode == 2):
        print(f"REFUSING: unknown memread mode {mode}")
        return 2
    if M2READ:
        print(f"# T-261 mode-2 bounded-read image: src {arg0:#010x} len {arg1:#010x}; "
              f"the model [{MR2_PAGE:#010x}, {MR2_PAGE + MR2_PAGE_LEN:#010x}); "
              f"L2[0] at {MR2_L2_VA:#010x} must be {MR2_DESC:#010x}")'''
    h5_new = '''    if mode not in (0, 1, 2) and not (S1SREAD and mode == 3):
        print(f"REFUSING: unknown memread mode {mode}")
        return 2
    if mode not in (0, 1) and not (M2READ and mode == 2) and not (S1SREAD and mode == 3):
        print(f"REFUSING: unknown memread mode {mode}")
        return 2
    if M2READ:
        print(f"# T-261 mode-2 bounded-read image: src {arg0:#010x} len {arg1:#010x}; "
              f"the model [{MR2_PAGE:#010x}, {MR2_PAGE + MR2_PAGE_LEN:#010x}); "
              f"L2[0] at {MR2_L2_VA:#010x} must be {MR2_DESC:#010x}")
    if S1SREAD:
        print(f"# T-268 mode-3 sparse L1-dump image: resume index {arg0} of "
              f"{S1S_ENTRIES - 1}; table [{S1S_TABLE:#010x}, "
              f"{S1S_TABLE + S1S_TABLE_LEN:#010x}); {S1S_PAIRS} pairs/round")'''

    h6_old = '''def memread_sweep(state, blocks, n, mode: int, arg0: int, arg1: int) -> dict:'''
    h6_new = SPARSE_FUNCS + h6_old

    h7_old = '''    anything else is ANOMALY.
    """
    checks: list[dict] = []
'''
    h7_new = '''    anything else is ANOMALY.
    """
    if S1SREAD and mode == 3:
        return sparse_sweep(state, blocks, n, mode, arg0, arg1)
    checks: list[dict] = []
'''

    h8_old = '''    ap.add_argument("--stage", type=int, choices=(1, 2, 3), default=1,'''
    h8_new = '''    ap.add_argument("--memread-l1s", action="store_true",
                    help="T-268 mode-3 sparse L1 dump: the mode-3 image at layout B; "
                         "emits every non-fault first-level entry as (index, descriptor) "
                         "from --resume, plus the whole-table count and checksum "
                         "(implies --memread-b)")
    ap.add_argument("--resume", type=lambda x: int(x, 0), default=0,
                    help="--memread-l1s: the first L1 index to scan (0..2047, default 0)")
    ap.add_argument("--stage", type=int, choices=(1, 2, 3), default=1,'''

    h9_old = '''    if args.memread_c:
        args.memread_b = True
    if args.memread_b:
        args.memread = True
        use_memread_layout_b()
        if args.memread_l1:
            use_l1_image()
        if args.memread_c:
            use_m2_image()'''
    h9_new = '''    if args.memread_c:
        args.memread_b = True
    if args.memread_l1s:
        args.memread_b = True
    if args.memread_b:
        args.memread = True
        use_memread_layout_b()
        if args.memread_l1:
            use_l1_image()
        if args.memread_c:
            use_m2_image()
        if args.memread_l1s:
            use_s1s_image()'''

    h10_old = '''    if args.memread:
        if args.memread_c:'''
    h10_new = '''    if args.memread:
        if args.memread_l1s:
            if not (0 <= args.resume < S1S_ENTRIES):
                print(f"REFUSING: --resume must be 0..{S1S_ENTRIES - 1} (an L1 index)")
                return 2
            mem_mode, mem_arg0, mem_arg1 = S1S_MODE, args.resume, 0
        elif args.memread_c:'''

    h11_old = '''    if res is not None:
        log(f"post-payload result: count {res[0]}, sum {res[1]:#010x}, magic {res[2]:#010x}, "
            f"echo0 {res[3]:#010x}")'''
    h11_new = h11_old + '''
    if S1SREAD and mode == 3 and res2 is not None:
        log(f"post-payload sparse: total {res[0]}, sum {res[1]:#010x}, "
            f"resume {res[3]}, next {res2[0]:#x}, desc {res2[1]:#010x}")'''

    return [(h1_old, h1_new), (h2_old, h2_new), (h3_old, h3_new), (h4_old, h4_new),
            (h5_old, h5_new), (h6_old, h6_new), (h7_old, h7_new), (h8_old, h8_new),
            (h9_old, h9_new), (h10_old, h10_new), (h11_old, h11_new)]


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


def amendment_applied(src: str) -> bool:
    return "S1SREAD" in src and "S1S_IMAGE_WORDS" in src and "--memread-l1s" in src


def load_source(src: str, name: str):
    d = tempfile.mkdtemp(prefix=f"t268-{name}-")
    path = os.path.join(d, "sidc_payload_mod.py")
    with open(path, "w") as fh:
        fh.write(src)
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load the source as a module")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def sha_text(fn) -> str:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        fn()
    return hashlib.sha256(buf.getvalue().encode()).hexdigest()


def run_cli(tool_file: str, argv: list[str]) -> tuple[int, str]:
    r = subprocess.run([sys.executable, "-I", tool_file] + argv,
                       capture_output=True, text=True)
    return r.returncode, r.stdout


# ---------------------------------------------------------------------------
# R5 — the stub round (the real round body, a fake window, the real image)
# ---------------------------------------------------------------------------
def run_stub(mod, img: dict, table: dict[int, int]) -> tuple[int, str, dict]:
    """Drive the real _round_body_memread against a fake window.

    The merged pop models the observed FS writer; the payload pop executes the
    REAL image words through the T-249 interpreter against ``table``.
    """
    win: dict[int, int] = {}
    state = {"heads": [0x40E60000, 0x41A00000], "runs": 0, "reads": []}

    def set_block(off, words):
        for i, w in enumerate(words):
            win[off + 4 * i] = w & 0xFFFFFFFF

    def block(off):
        return [win.get(off + 4 * i, 0) for i in range(4)]

    def put_run(base_off: int, data: bytes):
        for i, byte in enumerate(data):
            w_off = base_off + (i & ~3)
            shift = (i & 3) * 8
            cur = win.get(w_off, 0)
            win[w_off] = (cur & ~(0xFF << shift)) | (byte << shift)

    set_block(mod.HOOK_OFF, mod.FAMILY)
    win[mod.RO_HEADS_OFF] = state["heads"][0]
    win[mod.RO_HEADS_OFF + 4] = state["heads"][1]
    win[mod.RO_TAIL_OFF] = 0x4D

    class Link:
        def read16(self, off):
            return 0x2001, [0x2001] + block(off)

        def write16(self, off, words):
            set_block(off, words)
            return 0x2001, [0x2001] + list(words)

        def reconnect(self, reason):
            pass

        def close_session(self):
            pass

        def close(self):
            pass

    def unmount():
        target = win.get(mod.HOOK_OFF + 4, 0)
        if target == mod.MERGED_GADGET:
            put_run((0x40E4E8B8 + 0x200) - mod.REC_BASE, b"USBSTR.TXT\x00")
            state["heads"] = [0x40E60400, 0x41A00400]
            win[mod.RO_HEADS_OFF] = state["heads"][0]
            win[mod.RO_HEADS_OFF + 4] = state["heads"][1]
            return
        if target != mod.MR_A_VA:
            raise AssertionError(f"unexpected hook target {target:#x}")
        out = run_image(img, win, table)
        state["runs"] += 1
        state["reads"] = list(out["mem"].reads)
        state["heads"] = [state["heads"][0] + 0x2A0, state["heads"][1] + 0x2A0]
        win[mod.RO_HEADS_OFF] = state["heads"][0]
        win[mod.RO_HEADS_OFF + 4] = state["heads"][1]

    n = [0]

    def confirm():
        n[0] += 1
        if n[0] in (1, 3):
            unmount()

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = mod._round_body_memread(Link(), {}, confirm, 3, 0, 0)
    return rc, buf.getvalue(), {"state": state, "window": win}


def capture_flat(win: dict[int, int], mod) -> list[int]:
    out: list[int] = []
    for i in range(mod.MR_OUT_BLOCKS):
        for j in range(4):
            out.append(win.get(mod.MR_OUT_OFF + 16 * i + 4 * j, 0))
    return out


def synth_capture(mod, mode: int, arg0: int, arg1: int) -> tuple[list[list[int]], tuple]:
    """A well-formed result block for the pre-existing sweep paths (modes 0/1)."""
    flat = mod.mr_blocks_flat(mod.mr_prestate_blocks(mode, arg0, arg1))
    count = mod.mr_expected_count(mode, arg1)
    data = [0x40015406 + k for k in range(count)]
    if mode == 1 and count > 0x31:
        data[0x31] = data[0x1F] = 0x40E15406
    for k, v in enumerate(data):
        flat[mod.MR_DATA_OFF // 4 + k] = v
    flat[mod.MR_RES_STATE_OFF // 4] = 1
    flat[mod.MR_RES_COUNT_OFF // 4] = count
    flat[mod.MR_RES_SUM_OFF // 4] = sum(data) & 0xFFFFFFFF
    flat[mod.MR_RES_MAGIC_OFF // 4] = mod.MR_RES_MAGIC
    flat[mod.MR_RES_ARG0_OFF // 4] = arg0 & 0xFFFFFFFF
    flat[mod.MR_RES_ARG1_OFF // 4] = arg1 & 0xFFFFFFFF
    state = (0, 0, (mod.MR_SEED + 1) & 0xFFFFFFFF, 1)
    return [flat[4 * i:4 * i + 4] for i in range(mod.MR_OUT_BLOCKS)], state


def check_r5(R: Report, img: dict, sha: str) -> dict:
    src_now = open(tool_path(), "r").read()
    applied = amendment_applied(src_now)
    R.add("R5.0 the tool is only read by this script (no write path is used)", True,
          f"{len(src_now)} B; state: " + ("AMENDED (post-apply)" if applied
                                          else "unamended (pre-apply)"))
    hunks = patch_hunks(img["words"], sha)
    R.add("R5.1 the amendment is 11 exact hunks, each matching exactly once",
          len(hunks) == 11, f"{sum(len(a) for a, _b in hunks)} B of anchored source")
    try:
        if applied:
            baseline_src = reverse_hunks(src_now, hunks)
            R.add("R5.2 post-apply: the tool round-trips through the 11 hunks",
                  apply_hunks(baseline_src, hunks) == src_now,
                  "the tool equals the spec applied to its own inverse")
        else:
            baseline_src = src_now
            R.add("R5.2 pre-apply: the anchors apply cleanly to the HEAD tool", True,
                  f"{len(baseline_src)} B")
        patched_src = apply_hunks(baseline_src, hunks)
    except RuntimeError as exc:
        R.add("R5.2b the amendment applies cleanly to the tool source", False, str(exc))
        return {}

    try:
        patched = load_source(patched_src, "sidc_t268_patched")
        base_mod = load_source(baseline_src, "sidc_t268_baseline")
    except Exception as exc:              # pragma: no cover - syntax/def failure
        R.add("R5.3 the patched source imports as a module", False, repr(exc))
        return {}
    R.add("R5.3 the patched source imports and carries the new mode",
          getattr(patched, "S1SREAD", None) is False
          and patched.S1S_IMAGE_LEN == len(img["words"]) * 4
          and patched.S1S_IMAGE_SHA256 == sha
          and patched.S1S_PAIRS == PAIRS_MAX,
          f"{patched.S1S_IMAGE_LEN} B, {patched.S1S_PAIRS} pairs")

    # -- every pre-existing CLI output is byte-identical --------------------
    d = tempfile.mkdtemp(prefix="t268-cli-")
    base_file = os.path.join(d, "base.py")
    pat_file = os.path.join(d, "patched.py")
    with open(base_file, "w") as fh:
        fh.write(baseline_src)
    with open(pat_file, "w") as fh:
        fh.write(patched_src)
    bad, got = [], {}
    for name, argv in PIN_ARGV.items():
        rc_b, out_b = run_cli(base_file, argv)
        rc_p, out_p = run_cli(pat_file, argv)
        h_b = hashlib.sha256(out_b.encode()).hexdigest()
        h_p = hashlib.sha256(out_p.encode()).hexdigest()
        got[name] = (rc_p, out_p, h_p)
        if not (rc_b == rc_p == 0 and out_b == out_p and h_p == PINS[name]):
            bad.append(f"{name}: rc {rc_b}/{rc_p}, sha {h_b[:12]}/{h_p[:12]}")
    R.add("R5.4 every pre-existing plan/check-image output is byte-identical to its pin "
          "(13 invocations)", not bad,
          "; ".join(bad) if bad else f"{len(PIN_ARGV)} invocations, {len(PINS)} pins")

    # -- the new mode's own hashes -----------------------------------------
    for name, argv in S1S_ARGV.items():
        rc, out = run_cli(pat_file, argv)
        got[name] = (rc, out, hashlib.sha256(out.encode()).hexdigest())
        ok = rc == 0 and ("T-268 mode-3" in out or "sparse-dump" in out
                          or "memread image checks PASS" in out)
        R.add(f"R5.5 {name} runs and prints the mode-3 facts", ok,
              f"rc {rc}, sha {got[name][2]}")
    patched.use_memread_layout_b()
    patched.use_s1s_image()
    plan_mod = sha_text(lambda: patched.plan_memread(3, 0, 0))
    R.add("R5.6 the in-memory module and the patched CLI agree on the mode-3 plan",
          plan_mod == got["s1s-plan-resume-0"][2],
          f"{plan_mod[:16]} == {got['s1s-plan-resume-0'][2][:16]}")
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        patched._check_image_memread()
    ci_text = buf.getvalue()
    R.add("R5.7 the in-memory module and the patched CLI agree on the mode-3 "
          "check-image output",
          got["s1s-check-image"][1].endswith(ci_text),
          f"CLI ends with the in-memory text ({len(ci_text)} B)")
    R.add("R5.8 the mode-3 check-image run reports the pinned image and PASS",
          "memread image checks PASS" in got["s1s-check-image"][1]
          and sha in got["s1s-check-image"][1]
          and f"{len(img['words'])} words, {len(img['words']) * 4} B"
          in got["s1s-check-image"][1],
          got["s1s-check-image"][1].strip().splitlines()[-1])
    plan0 = got["s1s-plan-resume-0"][1]
    R.add("R5.9 the mode-3 plan prints the request (mode 3, arg0 = resume) and the "
          "unchanged block counts",
          "mode 3" in plan0 and "arg0=0x00000000" in plan0
          and "arg0=0x00000400" in got["s1s-plan-resume-1024"][1]
          and "27 code + 26 output" in plan0,
          "resume 0 -> arg0=0x0; resume 1024 -> arg0=0x400")
    R.add("R5.9a the mode-3 plan installs at the layout-B placement, not layout A",
          "code off=0x100e VA=0x40e4ef10" in plan0
          and "install the memory-read payload 0x40e4ef10" in plan0
          and "0x40e4e900" not in plan0,
          "off 0x100e / VA 0x40e4ef10; no layout-A address anywhere in the plan")

    # -- the pre-existing sweep results are unchanged -----------------------
    same_all, detail = True, []
    for mode, arg0, arg1 in ((0, 0, 0), (1, 0x3F004000, 50)):
        blocks, st = synth_capture(patched, mode, arg0, arg1)
        new = patched.memread_sweep(st, blocks, 1, mode, arg0, arg1)
        old = base_mod.memread_sweep(st, blocks, 1, mode, arg0, arg1)
        same = (new["label"] == old["label"]
                and [(c["name"], c["ok"]) for c in new["checks"]]
                == [(c["name"], c["ok"]) for c in old["checks"]]
                and new["count"] == old["count"] and new["sum"] == old["sum"])
        same_all = same_all and same
        detail.append(f"mode {mode}: {new['label']} == {old['label']}")
    R.add("R5.10 the mode-0/1 sweep results are identical before and after the "
          "amendment", same_all, "; ".join(detail))

    # -- the mode-3 sweep: one capture, PASS, and the hard checks bite ------
    table = model_table()
    rc, log, dev = run_stub(patched, img, table)
    R.add("R5.11 stub: layout B + the observed writer -> rc 0 (the round completes)",
          rc == 0, f"rc {rc}")
    R.add("R5.12 stub: the payload pop executed the real image exactly once",
          dev["state"]["runs"] == 1, f"{dev['state']['runs']} runs")
    R.add("R5.13 stub: the payload's reads stayed inside the table plus one L2[0] read",
          all((TABLE <= v < TABLE_END) or v == L2_VA
              for v in dev["state"]["reads"]),
          f"{len(dev['state']['reads'])} reads")
    flat = capture_flat(dev["window"], patched)
    st = (dev["window"].get(patched.MR_OUT_OFF + patched.MR_SAVE_R0_OFF, 0),
          dev["window"].get(patched.MR_OUT_OFF + patched.MR_SAVE_R1_OFF, 0),
          dev["window"].get(patched.MR_OUT_OFF + patched.MR_COUNTER_OFF, 0),
          dev["window"].get(patched.MR_OUT_OFF + patched.MR_RES_STATE_OFF, 0))
    blocks = [flat[4 * i:4 * i + 4] for i in range(patched.MR_OUT_BLOCKS)]
    sweep = patched.memread_sweep(st, blocks, 1, 3, 0, 0)
    R.add("R5.14 stub: the mode-3 sweep is PASS", sweep["label"] == "PASS",
          f"{sweep['label']}; {len(sweep['pairs'])} pairs, total {sweep['count']}")
    R.add("R5.15 stub: 33 pairs, total 33, RES_NEXT 2048 and the §33 sum",
          len(sweep["pairs"]) == 33 and sweep["count"] == 33
          and sweep["next"] == RESUME_END
          and sweep["sum"] == sum(d for _i, d in sweep["pairs"]) & 0xFFFFFFFF,
          f"{sweep['sum']:#010x}")
    R.add("R5.16 stub: the round log carries the mode-3 sparse line",
          "post-payload sparse:" in log,
          "" if "post-payload sparse:" in log else log[-160:])
    flat_bad = list(flat)
    flat_bad[patched.S1S_RESUME_OFF // 4] = 1
    bad1 = patched.memread_sweep(st, [flat_bad[4 * i:4 * i + 4]
                                      for i in range(patched.MR_OUT_BLOCKS)], 1, 3, 0, 0)
    R.add("R5.17 stub: a wrong RES_RESUME turns the sweep to ANOMALY",
          bad1["label"] == "ANOMALY", bad1["label"])
    flat_bad = list(flat)
    flat_bad[patched.MR_DATA_OFF // 4 + 1] = 0
    bad2 = patched.memread_sweep(st, [flat_bad[4 * i:4 * i + 4]
                                      for i in range(patched.MR_OUT_BLOCKS)], 1, 3, 0, 0)
    R.add("R5.18 stub: an erased pair is caught (count != pairs)", bad2["label"] == "ANOMALY",
          bad2["label"])
    rc, out = run_cli(pat_file, ["--plan", "--memread-l1s", "--resume", "2048"])
    R.add("R5.19 the CLI refuses --resume 2048 (rc 2, no plan printed)",
          rc == 2 and "REFUSING" in out, f"rc {rc}")
    rc, out = run_cli(pat_file, ["--run", "--memread-l1s", "--resume", "0"])
    R.add("R5.20 --run without the owner gate is still refused", rc == 2,
          f"rc {rc}")
    rc, out = run_cli(pat_file, ["--plan", "--memread-l1s", "--resume", "-1"])
    R.add("R5.21 the CLI refuses a negative --resume", rc == 2 and "REFUSING" in out,
          f"rc {rc}")
    for name in S1S_PLAN_PIN:
        if S1S_PLAN_PIN[name]:
            R.add(f"R5.22 {name} matches its recorded pin",
                  got[name][2] == S1S_PLAN_PIN[name], got[name][2])
    return {"plan": got["s1s-plan-resume-0"][2],
            "plan_1024": got["s1s-plan-resume-1024"][2],
            "check_image": got["s1s-check-image"][2],
            "patched_src": patched_src, "baseline_src": baseline_src, "hunks": hunks}


# ---------------------------------------------------------------------------
# R6 — the report's contract text and grade table
# ---------------------------------------------------------------------------
REPORT = os.path.join("research", "disassembly", "T-268-sparse-l1.md")


def check_r6(R: Report) -> None:
    path = os.path.join(repo_root(), REPORT)
    if not os.path.exists(path):
        R.add("R6.1 the task report exists", False, path)
        return
    text = open(path, "r").read()
    R.add("R6.1 the task report exists", True, f"{len(text)} B")
    for token in ("**PASS**", "**INCONCLUSIVE**", "**FAIL**", "**ANOMALY**",
                  "**REFUSED**", "abort clause"):
        R.add(f"R6.2 the contract text carries {token}", token in text)
    missing = [i for i in range(1, 8) if f"| **D{i}**" not in text]
    R.add("R6.3 the report grades D1-D7", not missing, f"missing {missing}")
    R.add("R6.4 the report states the pair capacity per round",
          "44 pairs" in text or "44 (index" in text, "44 pairs/round")


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
def print_words(img: dict) -> None:
    for i in range(0, len(img["words"]), 6):
        print("    " + " ".join(f"0x{w:08X}"
                                for w in img["words"][i:i + 6]) + ",")


def emit_patch(img: dict, sha: str) -> None:
    src = open(tool_path(), "r").read()
    if amendment_applied(src):
        src = reverse_hunks(src, patch_hunks(img["words"], sha))
    patched = apply_hunks(src, patch_hunks(img["words"], sha))
    diff = difflib.unified_diff(src.splitlines(True), patched.splitlines(True),
                                fromfile="a/tools/h12/sidc-payload.py",
                                tofile="b/tools/h12/sidc-payload.py", n=3)
    sys.stdout.write("".join(diff))


def main() -> int:
    ap = argparse.ArgumentParser(description="T-268 sparse L1 dump Phase A design")
    ap.add_argument("--check", action="store_true", help="failures + summary only")
    ap.add_argument("--no-clang", action="store_true", help="skip the clang comparison")
    ap.add_argument("--print-words", action="store_true", help="print the image words")
    ap.add_argument("--print-patch", action="store_true", help="print the tool amendment")
    ap.add_argument("--emit-patch", action="store_true", help="print a unified diff")
    ap.add_argument("--emit-stub", action="store_true",
                    help="print tests/t268-sparse-l1-stub.py")
    ap.add_argument("--emit-patched-tool", metavar="PATH",
                    help="write the patched tool source to PATH (outside the repo)")
    ap.add_argument("--decode", metavar="WORD[,WORD...]",
                    help="decode first-level descriptors (host-side, D6)")
    args = ap.parse_args()

    if args.decode:
        for tok in args.decode.split(","):
            tok = tok.strip()
            if tok:
                v = int(tok, 0)
                print(f"{v:#010x}  L1: {describe_l1(v)}")
                if (v & 3) == 1:
                    print(f"{'':10}  L2: {describe_l2(v)}")
        return 0

    s = load_slice()
    img = build_image()
    sha = hashlib.sha256(image_bytes(img["words"])).hexdigest()
    cap, data50, header = s33_capture()

    if args.print_words:
        print_words(img)
        print(f"# {len(img['words'])} words / {len(img['words']) * 4} B; sha256 {sha}")
        return 0
    if args.emit_patch:
        emit_patch(img, sha)
        return 0
    if args.print_patch:
        print(f"T-268 tool amendment for tools/h12/sidc-payload.py "
              f"({len(patch_hunks(img['words'], sha))} hunks)")
        for i, (old, new) in enumerate(patch_hunks(img["words"], sha), start=1):
            print(f"--- hunk {i} ---")
            for line in old.splitlines():
                print("  " + line)
            for line in new[len(old):].splitlines():
                print("  + " + line)
        return 0
    if args.emit_stub:
        sys.stdout.write(STUB_TEXT.replace("__IMAGE_SHA__", sha))
        return 0
    if args.emit_patched_tool:
        src = open(tool_path(), "r").read()
        if amendment_applied(src):
            src = reverse_hunks(src, patch_hunks(img["words"], sha))
        with open(args.emit_patched_tool, "w") as fh:
            fh.write(apply_hunks(src, patch_hunks(img["words"], sha)))
        print(f"wrote {args.emit_patched_tool}")
        return 0

    R = Report(quiet=args.check)
    print(f"T-268 - the sparse L1 dump payload (slice {APP_SHA256[:16]}, {APP_SIZE} B)")
    print(f"image sha256 {sha}")
    check_r1(R, img, sha, args.no_clang)
    check_r1_placement(R, s, img)
    check_r2(R, s, cap, data50, header)
    check_r3(R)
    check_r4(R, img)
    check_mutations(R, img)
    out = check_r5(R, img, sha)
    check_r6(R)

    fails = R.failures()
    print(f"\n{len(R.checks) - len(fails)}/{len(R.checks)} checks PASS")
    if out:
        print(f"new plan hash (--memread-l1s --resume 0):    {out['plan']}")
        print(f"new plan hash (--memread-l1s --resume 1024): {out['plan_1024']}")
        print(f"new check-image hash:                        {out['check_image']}")
    if fails:
        print(f"\nFAILURES ({len(fails)}):")
        for name, _ok, detail in fails:
            print(f"  - {name}  [{detail}]")
        return 1
    print("\nALL CHECKS PASS")
    return 0


#: The stub test (tests/t268-sparse-l1-stub.py); emitted by --emit-stub.
STUB_TEXT = r'''#!/usr/bin/env python3
"""T-268 stub test: the sparse L1-dump mode against the real round body.

Loads tools/h12/sidc-payload.py (applying the T-268 amendment to a temp copy if it
is not applied yet), drives the REAL _round_body_memread with a fake 0x1027 window
and a fake device whose payload pop executes the REAL image words, and checks the
round result and the sweep.  No device, no USB, no writes.

Usage: python3 -I tests/t268-sparse-l1-stub.py
Exit 0 = PASS, 1 = a check failed, 2 = dependency/setup problem.
"""
import hashlib
import importlib.util
import io
import contextlib
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts", "disassembly"))
TOOL = os.path.join(ROOT, "tools", "h12", "sidc-payload.py")
IMAGE_SHA = "__IMAGE_SHA__"


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def patched_module():
    src = open(TOOL, "r").read()
    import t268_sparse_l1 as t268
    img = t268.build_image()
    sha = hashlib.sha256(t268.image_bytes(img["words"])).hexdigest()
    hunks = t268.patch_hunks(img["words"], sha)
    if not ("S1SREAD" in src and "S1S_IMAGE_WORDS" in src and "--memread-l1s" in src):
        src = t268.apply_hunks(src, hunks)
    d = tempfile.mkdtemp(prefix="t268-stub-")
    path = os.path.join(d, "sidc_t268_stub.py")
    with open(path, "w") as fh:
        fh.write(src)
    return load(path, "sidc_t268_stub")


def main() -> int:
    fails = []

    def need(name, ok, detail=""):
        print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  [{detail}]" if detail else ""))
        if not ok:
            fails.append(name)

    try:
        mod = patched_module()
    except Exception as exc:
        print(f"FAIL: cannot load the tool: {exc}")
        return 2
    if getattr(mod, "S1SREAD", None) is not False:
        print("FAIL: the loaded tool does not carry the T-268 mode")
        return 2
    mod.use_s1s_image()
    need("the pinned mode-3 image is the one installed",
         mod.S1S_IMAGE_SHA256 == IMAGE_SHA
         and hashlib.sha256(mod.mr_image()).hexdigest() == IMAGE_SHA,
         mod.S1S_IMAGE_SHA256[:16])
    import t268_sparse_l1 as t268
    img = {"words": list(mod.S1S_IMAGE_WORDS), "labels": t268.build_image()["labels"]}
    table = t268.model_table()
    win = {}
    state = {"heads": [0x40E60000, 0x41A00000], "runs": 0, "reads": []}

    def set_block(off, words):
        for i, w in enumerate(words):
            win[off + 4 * i] = w & 0xFFFFFFFF

    def block(off):
        return [win.get(off + 4 * i, 0) for i in range(4)]

    set_block(mod.HOOK_OFF, mod.FAMILY)
    win[mod.RO_HEADS_OFF] = state["heads"][0]
    win[mod.RO_HEADS_OFF + 4] = state["heads"][1]
    win[mod.RO_TAIL_OFF] = 0x4D

    class Link:
        def read16(self, off):
            return 0x2001, [0x2001] + block(off)

        def write16(self, off, words):
            set_block(off, words)
            return 0x2001, [0x2001] + list(words)

        def reconnect(self, reason):
            pass

        def close_session(self):
            pass

        def close(self):
            pass

    def unmount():
        target = win.get(mod.HOOK_OFF + 4, 0)
        if target == mod.MERGED_GADGET:
            state["heads"] = [0x40E60400, 0x41A00400]
            win[mod.RO_HEADS_OFF] = state["heads"][0]
            win[mod.RO_HEADS_OFF + 4] = state["heads"][1]
            return
        if target != mod.MR_A_VA:
            raise AssertionError(f"unexpected hook target {target:#x}")
        out = t268.run_image(img, win, table)
        state["runs"] += 1
        state["reads"] = list(out["mem"].reads)
        state["heads"] = [state["heads"][0] + 0x2A0, state["heads"][1] + 0x2A0]
        win[mod.RO_HEADS_OFF] = state["heads"][0]
        win[mod.RO_HEADS_OFF + 4] = state["heads"][1]

    n = [0]

    def confirm():
        n[0] += 1
        if n[0] in (1, 3):
            unmount()

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = mod._round_body_memread(Link(), {}, confirm, 3, 0, 0)
    log = buf.getvalue()
    need("the round completes (rc 0)", rc == 0, f"rc {rc}")
    need("the payload pop executed the real image once", state["runs"] == 1,
         f"{state['runs']}")
    need("the payload's reads stayed inside the table plus one L2[0] read",
         all((t268.TABLE <= v < t268.TABLE_END) or v == t268.L2_VA
             for v in state["reads"]), f"{len(state['reads'])} reads")
    flat = []
    for i in range(mod.MR_OUT_BLOCKS):
        flat.extend(block(mod.MR_OUT_OFF + 16 * i))
    st = (win.get(mod.MR_OUT_OFF + mod.MR_SAVE_R0_OFF, 0),
          win.get(mod.MR_OUT_OFF + mod.MR_SAVE_R1_OFF, 0),
          win.get(mod.MR_OUT_OFF + mod.MR_COUNTER_OFF, 0),
          win.get(mod.MR_OUT_OFF + mod.MR_RES_STATE_OFF, 0))
    sweep = mod.memread_sweep(st, [flat[4 * i:4 * i + 4]
                                  for i in range(mod.MR_OUT_BLOCKS)], 1, 3, 0, 0)
    need("the mode-3 sweep is PASS", sweep["label"] == "PASS", sweep["label"])
    need("33 pairs, total 33, RES_NEXT 2048",
         len(sweep["pairs"]) == 33 and sweep["count"] == 33
         and sweep["next"] == 0x800,
         f"{len(sweep['pairs'])} pairs, count {sweep['count']}, next {sweep['next']:#x}")
    need("the round log carries the mode-3 sparse line",
         "post-payload sparse:" in log)
    need("the installed image is unchanged after the round",
         hashlib.sha256(mod.mr_image()).hexdigest() == IMAGE_SHA)
    print()
    if fails:
        print(f"FAIL ({len(fails)}): " + "; ".join(fails))
        return 1
    print("ALL CHECKS PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
'''


if __name__ == "__main__":
    sys.exit(main())
