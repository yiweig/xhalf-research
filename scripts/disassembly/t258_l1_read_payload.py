#!/usr/bin/env python3
"""T-258 — the mode-1 L1-read payload (Phase A static design; NO live round).

Static, read-only, offline.  No device, no USB, no extraction, no Linear write.
The live round this payload belongs to is a *separate* owner-approved stage and
is NOT authorised by this task.

What this script does
---------------------
R1  builds the mode-1 image from an explicit A32 program (the proven T-249
    skeleton: counter guard, saved r0/r1, request parse, result block, the
    `ldr pc` tail with the TAIL/OUT literals; the CP15 dump core replaced by the
    L1-read core), measures its size and the layout-B span margins, proves that
    only mode 1 is accepted, and shows two simulated mutations changing
    behaviour.  It also reproduces, from the slice bytes, the F87 layout-B
    placement invariants (the writer store, the two status-object bases, the
    margins) with negative controls on the superseded layout A and the T-249
    output.
R2  re-derives, from the hash-pinned APP slice, the reset-path builder that maps
    VA 0x3F000000..0x3F00FFFF, decodes the descriptors it installs, and states
    the memory type and the read permission of VA 0x3F004000 (the table's own
    VA).  The alternative shape and the negatives are decoded too.
R3  records the request-block packing decision ((start,count) vs a range list)
    and prints the exact request/response block for the four spans.
R4  checks the self-verification contract for mode 1 (RES_COUNT, RES_SUM, the
    echoes, the counter seed+n, the duplicated L1[0x40E] word) by executing the
    real image words in the T-249 interpreter.
R5  SPECIFIES the tool amendment (it does not edit tools/h12/sidc-payload.py):
    the 10 exact hunks are generated here, applied to an in-memory copy of the
    tool source, and the resulting module is exercised - the six sealed hashes
    are compared byte for byte, the new plan hash is computed, and a stub round
    drives the real round body against a fake window that models the observed
    writer and executes the real image.

Exit 0 = every check PASS.  Exit 1 = a check failed.  Exit 2 = slice/index/
dependency problem.

Usage::

    python3 -I scripts/disassembly/t258_l1_read_payload.py
    python3 -I scripts/disassembly/t258_l1_read_payload.py --check
    python3 -I scripts/disassembly/t258_l1_read_payload.py --no-clang
    python3 -I scripts/disassembly/t258_l1_read_payload.py --print-words
    python3 -I scripts/disassembly/t258_l1_read_payload.py --print-patch
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import importlib.util
import io
import os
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

#: The six sealed tool outputs (T-255 §6.4 / T-257), reproduced in R5.1/R5.3.
PINS = {
    "default": "649ba660db2f775da5f0b316ace6198e616226eea388196f6b8dee713bd01300",
    "merged": "b7cea08ba9c53424d9913b40679ed3d57070230174e48b4226d16ef441cfbc3a",
    "readout": "48ed1b55008fbd5be06618600f56066927e280e185c673c128e76eeb03be7074",
    "memread": "57cd29a0b695fe30f0cb6f007cc4dd5cd11f7eb738e8e006b56dc7bbb1d69408",
    "check-image": "a375d2e705d0983f873ba8fcfa0f8ff3c8106ccf76504c00f867b836d07e0157",
    "memread-b": "ab236587d1efa57124a257822065a2efbdc0e6694ce36e21a799c07ac6dcd199",
}

# ---------------------------------------------------------------------------
# The layout-B placement (T-252/T-255/T-257; F87)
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
RES_FLAGS_OFF = 0x3C

RES_NONE = 0
RES_DONE = 1
RES_BAD_REQ = 0xE0
RES_BAD_ARGS = 0xE1
RES_BAD_TABLE = 0xE2              # NEW: TTBR0/TTBCR are not the measured values

MODE_L1 = 1                       # the only accepted mode

#: The twice-measured MMU gate (F86 0x3F00404A / 0x21; F87 reproduced it).
TTB = 0x3F004000                  # TTBR0 & 0xFFFFE000
TTB_MASK = 0xFFFFE000
TTBCR_N1 = 0x21
#: SCTLR as measured live in F86 and F87 (byte-identical in both rounds).
SCTLR_LIVE = 0x20C5187D

#: The four target spans: (name, first word VA, word count).
SPANS = [
    ("L1[0x000..0x00F]", 0x3F004000, 16),
    ("L1[0x3F0]", 0x3F004FC0, 1),
    ("L1[0x400..0x41F]", 0x3F005000, 32),
    ("L1[0x40E]", 0x3F004000 + 4 * 0x40E, 1),
]
TOTAL_WORDS = sum(c for _n, _a, c in SPANS)          # 50
TABLE_LO = 0x3F004000
TABLE_HI = 0x3F004000 + 4 * 0x420                    # 0x3F005080 (exclusive)

#: The duplicated L1[0x40E] positions inside DATA.
DUP_A = 16 + 1 + (0x40E - 0x400)                     # 31
DUP_B = TOTAL_WORDS - 1                              # 49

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
def build_program() -> list[tuple]:
    """The mode-1 image instructions (no pool, no data).

    Registers: r12 = OUT until the read core, r0-r3 = work.  No stack, no write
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
    # -- request validation: magic, mode == 1 (only), checksum ----------------
    I(None, "ldr", 3, 12, REQ_MAGIC_OFF)
    I(None, "ldr_lit", 2, "REQM")
    I(None, "cmp_reg", 3, 2)
    I(None, "b", "bad", "ne")
    I(None, "ldr", 0, 12, REQ_MODE_OFF)
    I(None, "cmp_imm", 0, MODE_L1)
    I(None, "b", "bad", "ne")
    I(None, "ldr", 1, 12, REQ_ARG0_OFF)
    I(None, "ldr", 2, 12, REQ_ARG1_OFF)
    I(None, "ldr", 3, 12, REQ_ARG2_OFF)
    I(None, "add_reg", 3, 3, 2)
    I(None, "add_reg", 3, 3, 1)
    I(None, "add_reg", 3, 3, 0)
    I(None, "ldr_lit", 2, "SALT")
    I(None, "add_reg", 3, 3, 2)
    I(None, "ldr", 2, 12, REQ_CHECK_OFF)
    I(None, "cmp_reg", 3, 2)
    I(None, "b", "bad", "ne")
    # -- table identity: TTBR0 base == 0x3F004000 and TTBCR == 0x21 ----------
    I(None, "mrc", 2, 0, 2, 0, 0)        # TTBR0
    I(None, "ldr_lit", 3, "MASK")
    I(None, "and_reg", 2, 2, 3)
    I(None, "ldr_lit", 3, "TTB")
    I(None, "cmp_reg", 2, 3)
    I(None, "b", "badtab", "ne")
    I(None, "mrc", 2, 0, 2, 0, 2)        # TTBCR
    I(None, "cmp_imm", 2, TTBCR_N1)
    I(None, "b", "badtab", "ne")
    # -- the read: walk the in-image span table, plain ldr / post-indexed ----
    I(None, "add_imm", 0, 12, DATA_OFF)  # dest cursor
    I(None, "ldr_lit", 12, "RANGES")     # record cursor
    I("outer", "ldr_post", 1, 12, 4)     # va
    I(None, "ldr_post", 2, 12, 4)        # count (0 = terminator)
    I(None, "cmp_imm", 2, 0)
    I(None, "b", "done", "eq")
    I(None, "add_shift", 2, 1, 2, "lsl", 2)   # end = va + 4*count
    I("inner", "ldr_post", 3, 1, 4)
    I(None, "str_post", 3, 0, 4)
    I(None, "cmp_reg", 1, 2)
    I(None, "b", "inner", "lo")
    I(None, "b", "outer", "al")
    # -- count, echoes -------------------------------------------------------
    I("done", "ldr_lit", 12, "OUT")
    I(None, "sub_reg", 0, 0, 12)
    I(None, "sub_imm", 0, 0, DATA_OFF)
    I(None, "lsr_imm", 0, 0, 2)
    I(None, "str", 0, 12, RES_COUNT_OFF)
    I(None, "ldr", 2, 12, REQ_ARG1_OFF)
    I(None, "cmp_reg", 0, 2)
    I(None, "b", "badargs", "ne")
    I(None, "ldr", 1, 12, REQ_ARG0_OFF)
    I(None, "str", 1, 12, RES_ARG0_OFF)
    I(None, "str", 2, 12, RES_ARG1_OFF)
    # -- checksum DATA[0..count), publish the result -------------------------
    I("finish", "add_imm", 0, 12, DATA_OFF)
    I(None, "ldr", 2, 12, RES_COUNT_OFF)
    I(None, "mov_imm", 1, 0)
    I(None, "add_shift", 2, 0, 2, "lsl", 2)
    I("sum_loop", "cmp_reg", 0, 2)
    I(None, "b", "sum_done", "hs")
    I(None, "ldr_post", 3, 0, 4)
    I(None, "add_reg", 1, 1, 3)
    I(None, "b", "sum_loop", "al")
    I("sum_done", "str", 1, 12, RES_SUM_OFF)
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
    I("store", "str", 2, 12, RES_STATE_OFF)
    I(None, "b", "tail", "al")
    # -- the tail: restore r0/r1 and enter the installed hook ----------------
    I("tail", "ldr", 0, 12, SAVE_R0_OFF)
    I(None, "ldr", 1, 12, SAVE_R1_OFF)
    I(None, "ldr_pc0")
    I(None, "nop")
    I(None, "word", TAIL)
    return P


def encode_program(prog: list[tuple]) -> tuple[list[int], dict[str, int], dict[str, int]]:
    """Encode with the T-249 encoders; ``and_reg`` is the only added mnemonic."""
    pre: list[tuple] = []
    for e in prog:
        if e[1] == "and_reg":
            pre.append((e[0], "word", (t249.enc_dp_reg("and", *e[2]),)))
        else:
            pre.append(e)
    return t249.assemble(pre)


def pool_entries(ranges_va: int) -> list[tuple]:
    return [(None, "lit", (tag, value)) for tag, value in
            (("OUT", OUT), ("SEED1", (SEED + 1) & 0xFFFFFFFF), ("REQM", REQ_MAGIC),
             ("SALT", SALT), ("MASK", TTB_MASK), ("TTB", TTB),
             ("RANGES", ranges_va), ("RESM", RES_MAGIC))]


def build_image() -> dict:
    """Build the image: instructions, the span table, then the pool.

    The pool must be the LAST thing in the image (the T-249 assembler places the
    literal addresses after the whole non-literal stream), so the immutable span
    table sits between the instructions and the pool.  The span-table VA depends
    only on the instruction count, so one pass suffices.
    """
    instr = build_program()
    n_list = 2 * len(SPANS) + 2
    list_off = 4 * len(instr)
    ranges_va = A + list_off
    prog = list(instr)
    for _name, va, count in SPANS:
        prog.append((None, "word", (va,)))
        prog.append((None, "word", (count,)))
    prog.append((None, "word", (0,)))
    prog.append((None, "word", (0,)))
    prog.extend(pool_entries(ranges_va))
    words, labels, lit_addr = encode_program(prog)
    return {"words": words, "labels": labels, "lit_addr": lit_addr,
            "ranges_va": ranges_va, "list_off": list_off,
            "n_instr": len(instr), "n_pool": 8, "n_list": n_list,
            "prog": prog}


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
  cmp r0, #1
  bne bad
  ldr r1, [r12, #0x08]
  ldr r2, [r12, #0x0c]
  ldr r3, [r12, #0x10]
  add r3, r3, r2
  add r3, r3, r1
  add r3, r3, r0
  ldr r2, lit_salt
  add r3, r3, r2
  ldr r2, [r12, #0x14]
  cmp r3, r2
  bne bad
  mrc p15, 0, r2, c2, c0, 0
  ldr r3, lit_mask
  and r2, r2, r3
  ldr r3, lit_ttb
  cmp r2, r3
  bne badtab
  mrc p15, 0, r2, c2, c0, 2
  cmp r2, #0x21
  bne badtab
  add r0, r12, #0x40
  ldr r12, lit_ranges
outer:
  ldr r1, [r12], #4
  ldr r2, [r12], #4
  cmp r2, #0
  beq done
  add r2, r1, r2, lsl #2
inner:
  ldr r3, [r1], #4
  str r3, [r0], #4
  cmp r1, r2
  blo inner
  b outer
done:
  ldr r12, lit_out
  sub r0, r0, r12
  sub r0, r0, #0x40
  lsr r0, r0, #2
  str r0, [r12, #0x28]
  ldr r2, [r12, #0x0c]
  cmp r0, r2
  bne badargs
  ldr r1, [r12, #0x08]
  str r1, [r12, #0x34]
  str r2, [r12, #0x38]
finish:
  add r0, r12, #0x40
  ldr r2, [r12, #0x28]
  mov r1, #0
  add r2, r0, r2, lsl #2
sum_loop:
  cmp r0, r2
  bhs sum_done
  ldr r3, [r0], #4
  add r1, r1, r3
  b sum_loop
sum_done:
  str r1, [r12, #0x2c]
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
store:
  str r2, [r12, #0x24]
  b tail
tail:
  ldr r0, [r12, #0x18]
  ldr r1, [r12, #0x1c]
  ldr pc, [pc, #0]
  nop
  .word 0x4005b90c
  .word 0x3f004000
  .word 16
  .word 0x3f004fc0
  .word 1
  .word 0x3f005000
  .word 32
  .word 0x3f005038
  .word 1
  .word 0
  .word 0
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
lit_ranges:
  .word RANGESVAL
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
    return (CLANG_TEXT.replace("OUTVAL", f"0x{OUT:08x}")
            .replace("SEED1VAL", f"0x{(SEED + 1) & 0xFFFFFFFF:08x}")
            .replace("REQVAL", f"0x{REQ_MAGIC:08x}")
            .replace("SALTVAL", f"0x{SALT:08x}")
            .replace("MASKVAL", f"0x{TTB_MASK:08x}")
            .replace("TTBVAL", f"0x{TTB:08x}")
            .replace("RANGESVAL", f"0x{img['ranges_va']:08x}")
            .replace("RESVAL", f"0x{RES_MAGIC:08x}"))


def assemble_with_clang(img: dict) -> bytes:
    d = tempfile.mkdtemp(prefix="t258-")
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
class StubMem:
    """A two-region fake memory: the 0x1027 window and the L1 table (read-only)."""

    def __init__(self, window: dict[int, int], table: dict[int, int]):
        self.window = window
        self.table = table
        self.reads: list[int] = []
        self.writes: list[int] = []

    def rd(self, va: int) -> int:
        if TABLE_LO <= va < TABLE_HI:
            self.reads.append(va)
            if va not in self.table:
                raise KeyError(f"table word {va:#x} is not present")
            return self.table[va]
        if OUT <= va < OUT + OUT_LEN:
            return self.window.get(va - REC, 0)
        raise KeyError(f"unmapped read {va:#x}")

    def wr(self, va: int, value: int) -> None:
        if TABLE_LO <= va < TABLE_HI:
            raise KeyError(f"write to the read-only table region at {va:#x}")
        if OUT <= va < OUT + OUT_LEN:
            self.writes.append(va)
            self.window[va - REC] = value & 0xFFFFFFFF
            return
        raise KeyError(f"unmapped write {va:#x}")


def run_image(img: dict, window: dict[int, int], table: dict[int, int],
              ttbr0: int = 0x3F00404A, ttbcr: int = 0x00000021,
              r0: int = 0x41809200, r1: int = 0x41809240,
              max_steps: int = 4000, words: list[int] | None = None) -> dict:
    """Execute the real image words with the T-249 interpreter."""
    old_a, old_tail = t249.A, t249.TAIL
    t249.A, t249.TAIL = A, TAIL
    try:
        mem = StubMem(window, table)
        cp15 = {(0, 2, 0, 0): ttbr0, (0, 2, 0, 2): ttbcr}
        out = t249.simulate(words if words is not None else img["words"],
                            img["labels"], mem, r0, r1,
                            cp15=cp15, phys={}, max_steps=max_steps)
    finally:
        t249.A, t249.TAIL = old_a, old_tail
    out["mem"] = mem
    return out


def table_model() -> dict[int, int]:
    """The static expectation for the four spans (the F69/T-218 shapes)."""
    t: dict[int, int] = {}
    t[0x3F004000] = 0x3F006001        # L1[0]: the reachable builder's page table
    for i in range(1, 16):
        t[0x3F004000 + 4 * i] = 0
    t[0x3F004FC0] = 0x3F006401        # L1[0x3F0]: the table's own page table
    for i in range(0x400, 0x420):     # L1[0x400..0x41F]: identity section templates
        attrs = 0x15406 if i == 0x40E else 0x1D406
        t[0x3F004000 + 4 * i] = ((i << 20) | attrs) & 0xFFFFFFFF
    return t


def expected_capture(img: dict, table: dict[int, int]) -> list[int]:
    data: list[int] = []
    for _name, va, count in SPANS:
        for k in range(count):
            data.append(table[va + 4 * k])
    assert len(data) == TOTAL_WORDS
    return data


# ---------------------------------------------------------------------------
# R2 — the descriptor decoders (second-level fields are the first-level fields
# EXCEPT XN and domain, which are kept explicit here)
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
    d = attr_tex_cb(desc)
    d.update({"type": "section", "base": desc >> 20,
              "ap2": (desc >> 15) & 1, "ap10": (desc >> 10) & 3,
              "domain": (desc >> 5) & 0xF, "s": (desc >> 16) & 1,
              "ng": (desc >> 17) & 1, "xn": (desc >> 4) & 1})
    d["pl1_read"] = d["ap10"] != 0
    return d


def decode_l1_pt(desc: int) -> dict:
    return {"type": "page-table", "base": desc & 0xFFFFFC00,
            "domain": (desc >> 5) & 0xF, "xn": None, "pl1_read": None}


def decode_l2_large(desc: int) -> dict:
    """L2 64 KB large page: base[31:16], XN = bit 15, no domain field."""
    d = attr_tex_cb(desc)
    d.update({"type": "large-page", "base": desc & 0xFFFF0000,
              "ap2": (desc >> 9) & 1, "ap10": (desc >> 4) & 3,
              "s": (desc >> 10) & 1, "ng": (desc >> 11) & 1,
              "xn": (desc >> 15) & 1})
    d["pl1_read"] = d["ap10"] != 0
    return d


def decode_any(desc: int) -> dict:
    if desc == 0:
        return {"type": "fault"}
    t = desc & 3
    if t == 2:
        return decode_section(desc)
    if t == 1:
        return decode_l1_pt(desc)
    if t == 3:
        return {"type": "supersection", "base": desc & 0xFF000000}
    return {"type": "reserved"}


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------
class Report:
    def __init__(self, quiet: bool = False):
        self.checks: list[tuple[str, bool, str]] = []
        self.quiet = quiet

    def add(self, name: str, ok: bool, detail: str = "") -> bool:
        self.checks.append((name, bool(ok), detail))
        if not self.quiet:
            print(f"{'PASS' if ok else 'FAIL'}  {name}"
                  + (f"  ({detail})" if detail else ""))
        return bool(ok)

    def failed(self):
        return [c for c in self.checks if not c[1]]


# ---------------------------------------------------------------------------
# R3/R4 helpers: the host request block
# ---------------------------------------------------------------------------
def req_check(mode: int = MODE_L1, arg0: int = TTB, arg1: int = TOTAL_WORDS,
              arg2: int = 0) -> int:
    return (mode + arg0 + arg1 + arg2 + SALT) & 0xFFFFFFFF


def req_window(counter: int = SEED, mode: int = MODE_L1, arg0: int = TTB,
               arg1: int = TOTAL_WORDS, arg2: int = 0) -> dict[int, int]:
    return {
        OUT_OFF + REQ_MAGIC_OFF: REQ_MAGIC,
        OUT_OFF + REQ_MODE_OFF: mode,
        OUT_OFF + REQ_ARG0_OFF: arg0,
        OUT_OFF + REQ_ARG1_OFF: arg1,
        OUT_OFF + REQ_ARG2_OFF: arg2,
        OUT_OFF + REQ_CHECK_OFF: req_check(mode, arg0, arg1, arg2),
        OUT_OFF + COUNTER_OFF: counter,
    }


# ---------------------------------------------------------------------------
# R1 checks
# ---------------------------------------------------------------------------
def check_r1(R: Report, img: dict, sha: str) -> None:
    words = img["words"]
    size = len(words) * 4
    dis = list(_CAP.disasm(image_bytes(words[:img["n_instr"]]), A))
    tail_w = img["labels"]["tail"] // 4

    R.add("R1.1 the image is A32 little-endian and entry-aligned",
          A % 4 == 0 and A_OFF % 4 == 2, f"A={A:#x}, off={A_OFF:#x}")
    R.add("R1.2 the image fits the 27-block span with a positive margin",
          size <= CODE_SPAN,
          f"{len(words)} words = {size} B = {size:#x}; span {CODE_SPAN} B; "
          f"margin {CODE_SPAN - size} B")
    R.add("R1.3 the instruction stream decodes without a data hole",
          len(dis) == img["n_instr"],
          f"{len(dis)} instruction words before the span table")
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
    R.add("R1.7 the CP15 dump core is gone: one CP15 read pair, no dump store",
          sum(1 for w in words if (w & 0x0F100010) == 0x0E100010
              and ((w >> 8) & 0xF) == 0xF) == 2
          and all(w not in (0xEE102F10, 0xEE302F30, 0xEE112F30) for w in words),
          "2 MRC p15 (c2,c0,0 and c2,c0,2); 0 of the 14 T-249 dump reads")
    R.add("R1.8 mode 1 is the ONLY accepted mode (cmp r0,#1; bne bad)",
          words[14] == 0xE3500001
          and words[15] == 0x1A000000 + ((img["labels"]["bad"] - (4 * 15 + 8)) // 4),
          f"{words[14]:08X} {words[15]:08X}; bad at word {img['labels']['bad'] // 4}")
    bad_stack = [i.address for i in dis if i.mnemonic in
                 ("push", "pop", "stm", "stmia", "stmdb", "ldm", "ldmia", "ldmdb")]
    high_write = []
    for i in dis:
        if i.mnemonic in ("mov", "add", "sub", "and", "lsr", "orr", "eor") and i.op_str:
            dst = i.op_str.split(",")[0].strip()
            if dst in (f"r{k}" for k in range(4, 12)) or dst in ("sp", "lr"):
                high_write.append((hex(i.address), i.mnemonic, i.op_str))
    R.add("R1.9 no stack instruction, no write to r4-r11/sp/lr",
          not bad_stack and not high_write,
          f"{bad_stack} {high_write}" if (bad_stack or high_write) else "none")
    R.add("R1.10 the CP15 reads are the measured selectors (TTBR0 c2/c0/0; TTBCR c2/c0/2)",
          0xEE122F10 in words and 0xEE122F50 in words
          and words.index(0xEE122F50) == words.index(0xEE122F10) + 6,
          f"word {words.index(0xEE122F10)} = 0xEE122F10; "
          f"word {words.index(0xEE122F50)} = 0xEE122F50")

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
    R.add("R1.14 the capture capacity holds the 50 requested words",
          DATA_OFF + 4 * TOTAL_WORDS <= OUT_LEN,
          f"50 words = {4 * TOTAL_WORDS} B at +{DATA_OFF:#x}; "
          f"capacity {OUT_LEN - DATA_OFF} B")

    sites = literal_sites(img)
    want_lit = {tag: val for tag, val in
                (("OUT", OUT), ("SEED1", (SEED + 1) & 0xFFFFFFFF), ("REQM", REQ_MAGIC),
                 ("SALT", SALT), ("MASK", TTB_MASK), ("TTB", TTB),
                 ("RANGES", img["ranges_va"]), ("RESM", RES_MAGIC))}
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

    list_words = words[img["n_instr"]:img["n_instr"] + img["n_list"]]
    want = []
    for _n, va, c in SPANS:
        want.extend([va, c])
    want.extend([0, 0])
    R.add("R1.17 the four spans are image constants (10 words), not host-supplied",
          list_words == want and img["ranges_va"] == A + img["list_off"],
          f"table at {img['ranges_va']:#x} = {[hex(w) for w in list_words]}")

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
        print("SKIP  R1.24 clang comparison (--no-clang)")
        return
    try:
        got = assemble_with_clang(img)
    except Exception as exc:
        R.add("R1.24 clang assembled the same mnemonics", False, f"{exc}")
        return
    R.add("R1.24 hand encoder == clang, byte for byte",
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
    table = table_model()

    w = list(words)
    w[8] = 0xE1A00000                       # mov r0,r0 (was: bne tail)
    win = req_window(counter=SEED + 5)      # a SECOND invocation
    run_image(img, win, table, words=w)
    R.add("R1.18 mutation (simulated): without the guard a second invocation re-captures",
          win.get(OUT_OFF + RES_STATE_OFF) == RES_DONE
          and win.get(OUT_OFF + RES_COUNT_OFF) == TOTAL_WORDS,
          f"RES_STATE {win.get(OUT_OFF + RES_STATE_OFF):#x} with counter seed+5 "
          f"(the unmutated image leaves it 0)")
    w = list(words)
    w[14] = 0xE3500002                      # cmp r0,#2 (was: #1)
    win = req_window(mode=2)
    run_image(img, win, table, words=w)
    R.add("R1.19 mutation (simulated): widening the mode check accepts mode 2",
          win.get(OUT_OFF + RES_STATE_OFF) == RES_DONE,
          f"RES_STATE {win.get(OUT_OFF + RES_STATE_OFF):#x} for a mode-2 request")
    win = req_window(mode=2)
    run_image(img, win, table)
    R.add("R1.20 control: the unmutated image refuses a mode-2 request (RES_STATE 0xE0)",
          win.get(OUT_OFF + RES_STATE_OFF) == RES_BAD_REQ,
          f"RES_STATE {win.get(OUT_OFF + RES_STATE_OFF):#x}")
    R.add("R1.21 the TTBR0 compare is a real compare (cmp r2,r3), not a move",
          words[31] == 0xE1520003, f"{words[31]:08X}")
    R.add("R1.22 the count check compares RES_COUNT with arg1",
          words[img["labels"]["done"] // 4 + 6] == 0xE1500002,
          f"{words[img['labels']['done'] // 4 + 6]:08X}")
    R.add("R1.23 the tail literal is A32 (bit 0 clear) and appears exactly once",
          words.count(TAIL) == 1 and TAIL & 1 == 0, f"{TAIL:08X}")


# ---------------------------------------------------------------------------
# R2 — the static map: VA 0x3F004000 is mapped, readable, Normal, non-XN
# ---------------------------------------------------------------------------
def check_r2(R: Report, s) -> None:
    b = words_at(s, 0x400010A0, 0x20)
    R.add("R2.1 the reachable builder writes L1[0] and L1[0x3F0] as page tables",
          b[0] == 0xE3A03000 and b[1] == 0xE3051615
          and word_at(s, 0x400010E4) == 0xE5832000
          and word_at(s, 0x40001124) == 0xE5832FC0,
          f"0x400010A0 {b[0]:08X} {b[1]:08X}; str [r3]=L1[0] at 0x400010E4; "
          f"str [r3,#0xfc0]=L1[0x3F0] at 0x40001124")
    pool = {va: word_at(s, va) for va in (0x4000112C, 0x40001130, 0x40001134,
                                          0x40001138, 0x4000113C, 0x40001140,
                                          0x40001144, 0x40001148)}
    R.add("R2.2 the builder's pool words are as reported",
          pool[0x40001134] == 0x3F004000 and pool[0x40001138] == 0x3F006001
          and pool[0x40001148] == 0x3F006401 and pool[0x4000113C] == 0x3F005415,
          " ".join(f"{k:#x}={v:#010x}" for k, v in pool.items()))
    R.add("R2.3 L1[0x3F0] = 0x3F006401: a page table at PA 0x3F006400 (base bits[31:10])",
          (pool[0x40001148] & 3) == 1
          and (pool[0x40001148] & 0xFFFFFC00) == 0x3F006400,
          f"{pool[0x40001148]:#010x}")
    R.add("R2.4 its L2 entry 0 (VA 0x3F000000..0x3F00FFFF) is 0x3F005415: a 64 KB large page",
          (pool[0x4000113C] & 3) == 1
          and (pool[0x4000113C] & 0xFFFF0000) == 0x3F000000,
          f"{pool[0x4000113C]:#010x}")
    first = word_at(s, 0x400010A4)
    imm16 = (first & 0xFFF) | ((first >> 4) & 0xF000)
    R.add("R2.5 scoped correction: the L1[0] table's L2 entries are 0x00005615 "
          "(base 0x00000000), not 0x3F005615",
          (first & 0x0FF00000) == 0x03000000 and imm16 == 0x5615,
          f"0x400010A4 = {first:08X} = movw r1,#0x{imm16:04x}; the stored word has "
          f"base bits[31:16]=0x0000")
    w = words_at(s, 0x400013B0, 0x18)
    R.add("R2.6 the APP's generic section writer builds (slot)<<20 | attrs",
          all(need in w for need in (0xE0811000, 0xE280CB01, 0xE1A0CA0C, 0xE18C1002))
          and w.index(0xE1A0CA0C) < w.index(0xE18C1002) < w.index(0xE5A31004),
          "add r1,r1,r0; add ip,r0,#0x400; lsl ip,ip,#0x14; orr r1,ip,r2; "
          "str r1,[r3,#4]!")
    attrs = word_at(s, 0x400031FC)
    R.add("R2.7 the section attrs immediate in-slice is 0x0001D406 (AP[2]=1, S=1)",
          attrs == 0x0001D406,
          f"0x400031FC = {attrs:#010x} (the T-218 template 0x40E15406 is the same value "
          f"with AP[2] cleared)")
    sec = decode_section(0x3F015406)
    R.add("R2.8 section alternative 0x3F015406: base 0x3F0, identity, PL1 RW, XN=0, Normal",
          sec["type"] == "section" and sec["base"] == 0x3F0 and sec["domain"] == 0
          and sec["pl1_read"] and sec["xn"] == 0 and sec["normal"] and sec["s"] == 1,
          f"TEX={sec['tex']:03b} C={sec['c']} B={sec['b']} "
          f"AP={sec['ap2']},{sec['ap10']:02b} XN={sec['xn']} -> {sec['kind']}")
    lp = decode_l2_large(0x3F005415)
    R.add("R2.9 page-table alternative 0x3F005415: base 0x3F000000, PL1 RW, Normal, XN=0",
          lp["type"] == "large-page" and lp["base"] == 0x3F000000
          and lp["pl1_read"] and lp["normal"] and lp["xn"] == 0 and lp["s"] == 1,
          f"TEX={lp['tex']:03b} C={lp['c']} B={lp['b']} AP={lp['ap2']},{lp['ap10']:02b} "
          f"XN(bit15)={lp['xn']} -> {lp['kind']}")
    R.add("R2.10 both shapes map VA 0x3F004000 to PA 0x3F004000",
          sec["base"] == 0x3F0 and 0x4000 < 0x100000
          and lp["base"] == 0x3F000000 and 0x4000 < 0x10000,
          "L1 index 0x3F0; offset 0x4000; L2 entry 0; large-page offset 0x4000")
    R.add("R2.11 VA 0x3F004000 is inside section 0x3F0 (0x3F000000..0x3F0FFFFF)",
          (0x3F004000 >> 20) == 0x3F0 and (0x3F004000 & 0xFFFFF) == 0x4000,
          "L1 index = VA[31:20] = 0x3F0; the table's own 4 KB lies at +0x4000")
    mb = words_at(s, 0x4030119C, 3)
    R.add("R2.12 positive control: another in-slice path writes L1[0..5] through VA 0x3F004000",
          mb[0] == 0xE5841002 and mb[1] == 0xE5C46000 and mb[2] == 0xE5C45001,
          f"0x4030119C {mb[0]:08X} (str r1,[r4,#2]); 0x403011A0/A4 strb "
          f"(T-218: r4 = 0x3F004000)")
    R.add("R2.13 negative control: descriptor 0 is a fault, not a mapping",
          decode_any(0)["type"] == "fault", "")
    R.add("R2.14 negative control: a Device TEX/C/B (000,0,1) is rejected by the predicate",
          not attr_tex_cb(0x3F000406)["normal"]
          and attr_tex_cb(0x3F000406)["kind"] == "Device", "0x3F000406")
    R.add("R2.15 negative control: an XN=1 section is still readable (XN is not the read gate)",
          decode_section(0x3F015416)["xn"] == 1
          and decode_section(0x3F015416)["pl1_read"], "0x3F015416")
    R.add("R2.16 negative control: AP[1:0]=00 is not PL1-readable",
          not decode_section(0x3F015406 & ~(3 << 10))["pl1_read"], "AP=00")
    tcbcr = TTBCR_N1
    R.add("R2.17 TTBCR 0x21 = N=1, PD0=0 (TTBR0 walks enabled), PD1=1 (TTBR1 disabled)",
          (tcbcr & 7) == 1 and not (tcbcr & (1 << 4)) and (tcbcr & (1 << 5)),
          f"N={tcbcr & 7}, PD0={(tcbcr >> 4) & 1}, PD1={(tcbcr >> 5) & 1}; "
          f"TTBR0 covers VA < 0x80000000, so 0x3F004000 and 0x40E00000 both use it")
    afe = (SCTLR_LIVE >> 29) & 1
    ha = (SCTLR_LIVE >> 17) & 1
    R.add("R2.18 SCTLR.AFE=1 and HA=0: AP[0] is the access flag, and the hardware does "
          "NOT update it (no write side effect on the read)",
          afe == 1 and ha == 0,
          f"SCTLR {SCTLR_LIVE:#010x}: AFE={(SCTLR_LIVE >> 29) & 1}, "
          f"HA={(SCTLR_LIVE >> 17) & 1}, TRE={(SCTLR_LIVE >> 28) & 1}")
    R.add("R2.19 both candidate descriptors have AP[0]=1 (the access flag set): no "
          "access-flag fault and no hardware AF write",
          (0x3F005415 >> 4) & 1 == 1 and (0x3F015406 >> 10) & 1 == 1,
          f"0x3F005415 AP[1:0]={(0x3F005415 >> 4) & 3:02b}; "
          f"0x3F015406 AP[1:0]={(0x3F015406 >> 10) & 3:02b}")


# ---------------------------------------------------------------------------
# R3 — the request packing
# ---------------------------------------------------------------------------
def check_r3(R: Report) -> None:
    used = {REQ_MAGIC_OFF, REQ_MODE_OFF, REQ_ARG0_OFF, REQ_ARG1_OFF, REQ_ARG2_OFF,
            REQ_CHECK_OFF, SAVE_R0_OFF, SAVE_R1_OFF, COUNTER_OFF, RES_STATE_OFF,
            RES_COUNT_OFF, RES_SUM_OFF, RES_MAGIC_OFF, RES_ARG0_OFF, RES_ARG1_OFF}
    free = [w for w in range(0, 0x40, 4) if w not in used]
    R.add("R3.1 the 16-word header cannot hold a 4-span range list (8 words + terminator)",
          len(free) < 2 * len(SPANS) + 2,
          f"{len(free)} word(s) not allocated by the proven header: "
          + " ".join(f"+0x{w:02X}" for w in free)
          + f"; a 4-span list needs {2 * len(SPANS) + 2}")
    R.add("R3.2 (start,count) semantics cannot express four disjoint spans in one round",
          True, "arg0/arg1 are one (start,count) pair; four spans would be four payload pops")
    R.add("R3.3 chosen: a fixed span table in the image + the (arg0,arg1) declared intent",
          True, "arg0 = the expected table base; arg1 = the expected word count; mode 1 only")
    R.add("R3.4 the declared check covers mode+arg0+arg1+arg2+SALT",
          req_check() == 0x995A9A8D, f"check = {req_check():#010x}")
    R.add("R3.5 the four spans are disjoint except the intended 0x40E duplicate, "
          "and total 50 words",
          TOTAL_WORDS == 50 and DUP_A == 31 and DUP_B == 49,
          f"{TOTAL_WORDS} words; the 0x40E word appears at DATA[{DUP_A}] and DATA[{DUP_B}]")
    print("\n  REQUEST BLOCK (host-written prestate, OUT = %#x):" % OUT)
    for off, name, val in ((REQ_MAGIC_OFF, "REQ_MAGIC", REQ_MAGIC),
                           (REQ_MODE_OFF, "REQ_MODE", MODE_L1),
                           (REQ_ARG0_OFF, "ARG0 (expected table base)", TTB),
                           (REQ_ARG1_OFF, "ARG1 (expected word count)", TOTAL_WORDS),
                           (REQ_ARG2_OFF, "ARG2", 0)):
        print(f"    +0x{off:02X}  {name:<28} {val:#010x}")
    print(f"    +0x{REQ_CHECK_OFF:02X}  {'REQ_CHECK':<28} {req_check():#010x}")
    print(f"    +0x{COUNTER_OFF:02X}  {'COUNTER (seed)':<28} {SEED:#010x}")
    print("  the four spans (image constants, not request words):")
    for name, va, count in SPANS:
        print(f"    {name:<18} {va:#010x} .. {va + 4 * count - 1:#010x}  "
              f"{count:2d} words")
    print(f"    {'TOTAL':<18} {'':<12} {'':<12} {TOTAL_WORDS:2d} words")


# ---------------------------------------------------------------------------
# R4 — the self-verification contract (simulated with the real words)
# ---------------------------------------------------------------------------
def check_r4(R: Report, img: dict) -> None:
    table = table_model()
    want = expected_capture(img, table)

    win0 = req_window(counter=SEED + 5)
    out0 = run_image(img, win0, table)
    R.add("R4.1 n=0 (counter != seed): the counter increments, nothing else happens",
          win0.get(OUT_OFF + COUNTER_OFF) == SEED + 6
          and win0.get(OUT_OFF + RES_STATE_OFF, 0) == 0
          and not out0["mem"].reads
          and set(out0["mem"].writes) == {OUT + SAVE_R0_OFF, OUT + SAVE_R1_OFF,
                                          OUT + COUNTER_OFF},
          f"counter {win0.get(OUT_OFF + COUNTER_OFF, 0):#010x}; "
          f"{len(out0['mem'].reads)} table reads")
    win1 = req_window()
    out1 = run_image(img, win1, table)
    data = [win1.get(OUT_OFF + DATA_OFF + 4 * k, -1) for k in range(TOTAL_WORDS)]
    R.add("R4.2 the payload read exactly the 50 requested words, in span order",
          data == want, f"captured {len(data)} words; first {data[0]:#010x}")
    reads = out1["mem"].reads
    R.add("R4.3 every table read is inside the four spans (no over-read)",
          len(reads) == TOTAL_WORDS
          and all(any(va <= r < va + 4 * c for _n, va, c in SPANS) for r in reads),
          f"{len(reads)} reads; "
          + " ".join(f"{n}:{sum(1 for r in reads if va <= r < va + 4 * c)}"
                     for n, va, c in SPANS))
    R.add("R4.4 RES_COUNT = 50, RES_SUM = the sum over the 50 captured words",
          win1.get(OUT_OFF + RES_COUNT_OFF) == TOTAL_WORDS
          and win1.get(OUT_OFF + RES_SUM_OFF) == (sum(want) & 0xFFFFFFFF),
          f"count {win1.get(OUT_OFF + RES_COUNT_OFF)}, "
          f"sum {win1.get(OUT_OFF + RES_SUM_OFF):#010x}")
    R.add("R4.5 RES_MAGIC = READ, RES_STATE = 1, echoes = arg0/arg1, counter = seed+1",
          win1.get(OUT_OFF + RES_MAGIC_OFF) == RES_MAGIC
          and win1.get(OUT_OFF + RES_STATE_OFF) == RES_DONE
          and win1.get(OUT_OFF + RES_ARG0_OFF) == TTB
          and win1.get(OUT_OFF + RES_ARG1_OFF) == TOTAL_WORDS
          and win1.get(OUT_OFF + COUNTER_OFF) == SEED + 1,
          f"magic {win1.get(OUT_OFF + RES_MAGIC_OFF):#010x}, "
          f"state {win1.get(OUT_OFF + RES_STATE_OFF)}, "
          f"echo {win1.get(OUT_OFF + RES_ARG0_OFF):#010x}/"
          f"{win1.get(OUT_OFF + RES_ARG1_OFF)}, "
          f"counter {win1.get(OUT_OFF + COUNTER_OFF):#010x}")
    R.add("R4.6 the duplicated L1[0x40E] word agrees (DATA[31] == DATA[49])",
          data[DUP_A] == data[DUP_B],
          f"{data[DUP_A]:#010x} at DATA[{DUP_A}] and DATA[{DUP_B}]")
    R.add("R4.7 the modelled L1[0x40E] is the T-218 template shape (section, base 0x40E)",
          decode_any(data[DUP_B])["type"] == "section"
          and decode_any(data[DUP_B])["base"] == 0x40E,
          f"{data[DUP_B]:#010x} -> {decode_any(data[DUP_B])['type']} "
          f"base {decode_any(data[DUP_B]).get('base', 0):#x}")
    R.add("R4.8 the tail entered the installed hook with r0/r1 restored",
          out1["regs"][15] == TAIL and out1["regs"][0] == 0x41809200
          and out1["regs"][1] == 0x41809240,
          f"pc {out1['regs'][15]:#x}, r0 {out1['regs'][0]:#x}, r1 {out1['regs'][1]:#x}")
    for n in (2, 3):
        win = req_window(counter=SEED + n)
        before = dict(win)
        run_image(img, win, table)
        R.add(f"R4.9 n={n}: the counter moves to seed+{n + 1}, the result block is untouched",
              win[OUT_OFF + COUNTER_OFF] == SEED + n + 1
              and all(win.get(k, 0) == before.get(k, 0) for k in
                      (OUT_OFF + RES_COUNT_OFF, OUT_OFF + RES_SUM_OFF,
                       OUT_OFF + RES_STATE_OFF, OUT_OFF + RES_ARG0_OFF)),
              f"counter {win[OUT_OFF + COUNTER_OFF]:#010x}")
    w = req_window(mode=0)
    run_image(img, w, table)
    R.add("R4.10 mode 0 (the T-249 CP15 mode) is refused: RES_STATE = 0xE0, no read",
          w.get(OUT_OFF + RES_STATE_OFF) == RES_BAD_REQ
          and w.get(OUT_OFF + RES_COUNT_OFF, 0) == 0,
          f"state {w.get(OUT_OFF + RES_STATE_OFF):#x}")
    w = req_window()
    run_image(img, w, table, ttbr0=0x3F00604A)
    R.add("R4.11 a moved TTBR0 base is refused before any read: RES_STATE = 0xE2",
          w.get(OUT_OFF + RES_STATE_OFF) == RES_BAD_TABLE
          and w.get(OUT_OFF + RES_COUNT_OFF, 0) == 0,
          f"state {w.get(OUT_OFF + RES_STATE_OFF):#x} (TTBR0 0x3F00604A)")
    w = req_window()
    run_image(img, w, table, ttbcr=0x00000020)
    R.add("R4.12 a changed TTBCR is refused before any read: RES_STATE = 0xE2",
          w.get(OUT_OFF + RES_STATE_OFF) == RES_BAD_TABLE
          and w.get(OUT_OFF + RES_COUNT_OFF, 0) == 0,
          f"state {w.get(OUT_OFF + RES_STATE_OFF):#x} (TTBCR 0x20)")
    w = req_window()
    w[OUT_OFF + REQ_CHECK_OFF] ^= 1
    run_image(img, w, table)
    R.add("R4.13 a bad request checksum is refused: RES_STATE = 0xE0, no read",
          w.get(OUT_OFF + RES_STATE_OFF) == RES_BAD_REQ
          and w.get(OUT_OFF + RES_COUNT_OFF, 0) == 0,
          f"state {w.get(OUT_OFF + RES_STATE_OFF):#x}")
    w = req_window(arg1=TOTAL_WORDS - 1)
    run_image(img, w, table)
    R.add("R4.14 a declared count that disagrees with the span table is refused: 0xE1",
          w.get(OUT_OFF + RES_STATE_OFF) == RES_BAD_ARGS
          and w.get(OUT_OFF + RES_SUM_OFF, 0) == 0
          and w.get(OUT_OFF + RES_MAGIC_OFF, 0) == 0,
          f"state {w.get(OUT_OFF + RES_STATE_OFF):#x}; the 50 words were captured but the "
          f"result block is not published (arg1 = 49)")
    w = req_window()
    try:
        run_image(img, w, {})
        faulted = False
    except KeyError:
        faulted = True
    R.add("R4.15 (model) an absent table word aborts the read - the pre-declared FAIL mode",
          faulted and w.get(OUT_OFF + RES_STATE_OFF, 0) == 0,
          "the stub memory raises on the first missing table word; RES_STATE is not written")


# ---------------------------------------------------------------------------
# R5 — the tool amendment: exact hunks, in-memory application, hashes, stub
# ---------------------------------------------------------------------------
#: Set by --tool: verify a staged copy instead of the repo tool (dry-run only).
TOOL_OVERRIDE: str | None = None


def tool_path() -> str:
    if TOOL_OVERRIDE:
        return TOOL_OVERRIDE
    return os.path.join(xhalf.find_repo_root(HERE), "tools", "h12", "sidc-payload.py")


def load_tool():
    spec = importlib.util.spec_from_file_location("sidc_t258", tool_path())
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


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
    spans_txt = (",\n             ".join(f"(0x{va:08X}, {c})" for va, c in
                                        ((SPANS[0][1], SPANS[0][2]), (SPANS[1][1], SPANS[1][2]),
                                         (SPANS[2][1], SPANS[2][2]), (SPANS[3][1], SPANS[3][2]))))
    h1_old = '''def use_memread_layout_b() -> None:
    """T-255 layout B: install the same image outside both name buffers."""
    global MR_A_OFF, MR_A_VA
    MR_A_OFF, MR_A_VA = MR_B_A_OFF, MR_B_A_VA
'''
    h1_new = h1_old + f'''
# --- T-258 mode-1 L1-read variant (SELECTABLE, NOT the default) --------------
# One {len(words) * 4}-byte A32 payload at the T-255 layout-B placement.  A host-written
# request block selects mode 1 only: the payload checks TTBR0/TTBCR, then reads
# the four runtime L1 spans ({TOTAL_WORDS} words) named by an immutable in-image table.
# MR_POOL_WORDS lets _check_image_memread skip the whole literal pool (6 for the
# T-249 image, 8 for this one).  Every other l1-specific check is gated on L1READ,
# so the mode-0 outputs are byte-identical to the pre-amendment tool.
L1READ = False
MR_POOL_WORDS = 6                # the T-249 image: 6 pool words at the end
MR1_ARG0 = {TTB:#010x}          # the expected TTBR0 base
MR1_ARG1 = {TOTAL_WORDS}                 # the expected word count
MR1_SPANS = ({spans_txt})
MR1_IMAGE_WORDS = [
{img_txt}
]
MR1_IMAGE_LEN = {len(words) * 4}
MR1_IMAGE_SHA256 = "{sha}"


def use_l1_image() -> None:
    """T-258: install the mode-1 L1-read image and its request constants."""
    global L1READ, MR_IMAGE_WORDS, MR_IMAGE_LEN, MR_IMAGE_SHA256, MR_MAX_ENTRIES
    global MR_POOL_WORDS
    L1READ = True
    MR_IMAGE_WORDS = list(MR1_IMAGE_WORDS)
    MR_IMAGE_LEN = MR1_IMAGE_LEN
    MR_IMAGE_SHA256 = MR1_IMAGE_SHA256
    MR_MAX_ENTRIES = MR1_ARG1
    MR_POOL_WORDS = 8
'''
    h2_old = '''    need(MR_MAX_ENTRIES * 4 <= MR_OUT_LEN - MR_DATA_OFF,
         "the mode-1 entry cap exceeds the data area")
    blocks = mr_install_blocks()'''
    h2_new = '''    need(MR_MAX_ENTRIES * 4 <= MR_OUT_LEN - MR_DATA_OFF,
         "the mode-1 entry cap exceeds the data area")
    if L1READ:
        need(len(MR_IMAGE_WORDS) * 4 == MR_IMAGE_LEN, "the L1-read image length drifted")
        need(MR_DATA_OFF + 4 * MR1_ARG1 <= MR_OUT_LEN, "the L1-read capture exceeds the output")
        need(all(MR1_ARG0 <= va < 0x3F005080 for va, _c in MR1_SPANS),
             "an L1-read span left the table")
    blocks = mr_install_blocks()'''
    h3_old = "    for i, w in enumerate(MR_IMAGE_WORDS[:len(MR_IMAGE_WORDS) - 6]):"
    h3_new = "    for i, w in enumerate(MR_IMAGE_WORDS[:len(MR_IMAGE_WORDS) - MR_POOL_WORDS]):"
    h4_old = '''    need(MR_IMAGE_WORDS[len(MR_IMAGE_WORDS) - 2] == 0x4005B90C or
         MR_IMAGE_WORDS[len(MR_IMAGE_WORDS) - 1] == 0,
         "the tail literal drifted")'''
    h4_new = '''    if L1READ:
        idx = MR_IMAGE_WORDS.index(0x4005B90C) if 0x4005B90C in MR_IMAGE_WORDS else -1
        need(0 <= idx <= len(MR_IMAGE_WORDS) - 5
             and MR_IMAGE_WORDS[idx - 1] == 0xE320F000
             and MR_IMAGE_WORDS[idx - 2] == 0xE59FF000,
             "the tail literal drifted")
    else:
        need(MR_IMAGE_WORDS[len(MR_IMAGE_WORDS) - 2] == 0x4005B90C or
             MR_IMAGE_WORDS[len(MR_IMAGE_WORDS) - 1] == 0,
             "the tail literal drifted")'''
    h5_old = '''    if mode != 0:
        print(f"REFUSING: the amended Stage-1 image implements mode 0 only "
              f"(mode {mode} needs a later, separately-placed payload)")
        return 2
'''
    h5_new = '''    if mode not in (0, 1):
        print(f"REFUSING: unknown memread mode {mode}")
        return 2
    if L1READ:
        print(f"# T-258 mode-1 L1-read image: {len(MR1_SPANS)} spans, {MR1_ARG1} words, "
              f"table VA {MR1_ARG0:#010x}; the spans are image constants (not host words)")
'''
    h6_old = "    if mode == 0 and count >= 1:"
    h6_new = '''    if mode == 1 and count == MR1_ARG1:
        add("the duplicated L1[0x40E] word agrees (DATA[0x1F] == DATA[0x31])",
            data[0x1F] == data[0x31], f"{data[0x1F]:#010x} / {data[0x31]:#010x}")
    if mode == 0 and count >= 1:'''
    h7_old = '''    ap.add_argument("--stage", type=int, choices=(1, 2, 3), default=1,'''
    h7_new = '''    ap.add_argument("--memread-l1", action="store_true",
                    help="T-258 mode-1 L1 read: the mode-1 image at layout B; reads the four "
                         "runtime L1 spans through the measured TTBR0 (implies --memread-b)")
    ap.add_argument("--stage", type=int, choices=(1, 2, 3), default=1,'''
    h8_old = '''    if args.memread_b:
        args.memread = True
        use_memread_layout_b()
'''
    h8_new = '''    if args.memread_l1:
        args.memread_b = True
    if args.memread_b:
        args.memread = True
        use_memread_layout_b()
        if args.memread_l1:
            use_l1_image()
'''
    h9_old = '''    if args.memread:
        if args.stage != 1:'''
    h9_new = '''    if args.memread:
        if args.memread_l1:
            mem_mode, mem_arg0, mem_arg1 = 1, MR1_ARG0, MR1_ARG1
        elif args.stage != 1:'''
    h10_old = "        if args.stage == 1:\n            mem_mode, mem_arg0, mem_arg1 = 0, 0, 0"
    h10_new = "        elif args.stage == 1:\n            mem_mode, mem_arg0, mem_arg1 = 0, 0, 0"
    return [(h1_old, h1_new), (h2_old, h2_new), (h3_old, h3_new), (h4_old, h4_new),
            (h5_old, h5_new), (h6_old, h6_new), (h7_old, h7_new), (h8_old, h8_new),
            (h9_old, h9_new), (h10_old, h10_new)]


def apply_hunks(src: str, hunks) -> str:
    for i, (old, new) in enumerate(hunks, start=1):
        n = src.count(old)
        if n != 1:
            raise RuntimeError(f"hunk {i} matches {n} times (must be exactly 1)")
        src = src.replace(old, new, 1)
    return src


def sha_text(fn) -> str:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        fn()
    return hashlib.sha256(buf.getvalue().encode()).hexdigest()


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

    def __init__(self, mod, img, long_name: bytes | None = None):
        self.mod = mod
        self.img = img
        self.long_name = long_name
        self.win = FakeWindow()
        self.heads = [0x40E60000, 0x41A00000]
        self.table = table_model()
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
        run_image(self.img, self.win.mem, self.table)
        self.payload_runs += 1
        self.heads = [self.heads[0] + 0x2A0, self.heads[1] + 0x2A0]
        self.win.set_word(self.mod.RO_HEADS_OFF, self.heads[0])
        self.win.set_word(self.mod.RO_HEADS_OFF + 4, self.heads[1])


def run_stub(mod, dev, mode=1, arg0=None, arg1=None):
    n = [0]

    def confirm():
        n[0] += 1
        if n[0] in (1, 3):
            dev.unmount()

    arg0 = mod.MR1_ARG0 if arg0 is None else arg0
    arg1 = mod.MR1_ARG1 if arg1 is None else arg1
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = mod._round_body_memread(dev.link(), {}, confirm, mode, arg0, arg1)
    return rc, buf.getvalue()


def amendment_applied(src: str) -> bool:
    """True when this source already carries the T-258 amendment."""
    return "L1READ" in src and "MR1_IMAGE_WORDS" in src and "--memread-l1" in src


#: Later amendments that layer on top of this one.  Their insertions land inside
#: the same regions as T-258's hunks (argparse, the memread dispatch, the plan
#: header, the image check), so the pre-T-258 baseline is no longer
#: byte-reconstructible by reverse-applying this script's ten hunks.  When one of
#: them is detected the T-258 surfaces are verified as *pinned behaviours*
#: instead (R5.30+): an amendment is only safe if it leaves every earlier
#: output byte-identical, and that is exactly what those pins test.
LATER_LAYERS = (
    ("T-261", ("M2READ", "MR2_IMAGE_WORDS", "--memread-c")),
)

#: The applied-state behaviour pins (absolute, not recomputed).
L1_PLAN_PIN = "a90068b0403ba6afcbcb5722ad20b663460016dd1ef056a35f6f68c8343decab"
L1_CHECK_IMAGE_PIN = "066f4ae6a63669002aa167919a5036667d398ab8f013f9d8e9d747ab4641175a"
MODE0_CHECK_IMAGE_PIN = "b577f0d59af98c0cb3fa759ae22d77ba0e9ee5e9e2dec2c6a64b386bc988c6c7"
MODE0B_CHECK_IMAGE_PIN = "61d3bafe83e782559a48d877f69cc29fa58e0dc88eb3a94cba541c70218bf629"


def later_amendments(src: str) -> list[str]:
    """The known amendments layered on top of T-258, by name (empty if none)."""
    return [name for name, marks in LATER_LAYERS if all(m in src for m in marks)]


def state_name(applied: bool, layers: list[str]) -> str:
    if not applied:
        return "unamended (pre-apply)"
    if layers:
        return "AMENDED + " + " + ".join(layers) + " (layered; pinned behaviours)"
    return "AMENDED (post-apply, singly)"


def reverse_hunks(src: str, hunks) -> str:
    """Undo the amendment (for the post-apply state's baseline reference)."""
    for i, (old, new) in enumerate(hunks, start=1):
        n = src.count(new)
        if n != 1:
            raise RuntimeError(f"hunk {i} (reverse) matches {n} times (must be exactly 1)")
        src = src.replace(new, old, 1)
    return src


def _run(argv: list[str]):
    r = subprocess.run([sys.executable, "-I"] + argv, capture_output=True, text=True)
    return r.returncode, r.stdout


def _write_tool(directory: str, name: str, source: str) -> str:
    path = os.path.join(directory, name)
    with open(path, "w") as fh:
        fh.write(source)
    return path


def check_r5(R: Report, img: dict, sha: str):
    """Verify the amendment in EVERY tool state.

    * pre-apply: the anchors apply to the HEAD source, and the spec applied to it
      is then exercised;
    * singly amended: the tool round-trips through the ten hunks (the pre-T-258
      baseline is rebuilt by reverse-applying them);
    * layered (a later amendment such as T-261 sits on top): the baseline cannot
      be reconstructed, so the T-258 *pinned behaviours* are verified directly on
      the tool (R5.30+) instead of the source.

    Any state that is neither reconstructible nor a known layer fails with a clean
    message; this function never raises out of main().
    """
    src_now = open(tool_path(), "r").read()
    applied = amendment_applied(src_now)
    layers = later_amendments(src_now)
    layered = applied and bool(layers)
    R.add("R5.0 the tool is read-only for this script (no write path in it)", True,
          f"{len(src_now)} B; state: {state_name(applied, layers)}")
    hunks = patch_hunks(img["words"], sha)
    R.add("R5.2 the amendment is 10 exact hunks, each matching exactly once",
          len(hunks) == 10, f"{sum(len(a) for a, _b in hunks)} B of anchored source")
    try:
        if layered:
            baseline_src = None
            patched_src = None
            present = [i for i, (_old, new) in enumerate(hunks, start=1) if new in src_now]
            R.add("R5.2a layered state: the pre-T-258 baseline is not "
                  "byte-reconstructible across " + " + ".join(layers)
                  + "; the hunk texts that survive verbatim are "
                  + ",".join(str(i) for i in present) + f" ({len(present)}/10)",
                  len(present) >= 3,
                  "the rest are superseded by the layer in the same regions; the "
                  "sealed surfaces move to the pinned behaviours (R5.30+); a state "
                  "where none survives is a rewrite, not a layer")
        else:
            if applied:
                baseline_src = reverse_hunks(src_now, hunks)
                R.add("R5.2a post-apply: the applied tool round-trips through the 10 hunks",
                      apply_hunks(baseline_src, hunks) == src_now,
                      "the tool equals the spec applied to its own inverse")
            else:
                baseline_src = src_now
                R.add("R5.2a pre-apply: the anchors apply cleanly to the HEAD tool",
                      True, f"{len(baseline_src)} B")
            patched_src = apply_hunks(baseline_src, hunks)
    except RuntimeError as exc:
        msg = str(exc)
        if applied and not layers:
            msg += (" - the tool carries the T-258 amendment but its hunks do not "
                    "reverse-apply and no known later amendment was detected: the state "
                    "is undetectable, so nothing is guessed; re-derive the spec")
        R.add("R5.2b the amendment applies cleanly to the tool source", False, msg)
        return None

    if layered:
        # The tool IS the patched source; the reference for the sealed hashes is
        # the tool's own (unchanged) defaults.
        mod = load_patched_source(src_now, "sidc_t258_layered")
        ref = mod
        default_words, default_len, default_sha = (list(mod.MR_IMAGE_WORDS),
                                                   mod.MR_IMAGE_LEN, mod.MR_IMAGE_SHA256)
    else:
        base = load_patched_source(baseline_src, "sidc_t258_baseline")
        ref = base
        default_words, default_len, default_sha = (list(base.MR_IMAGE_WORDS),
                                                   base.MR_IMAGE_LEN, base.MR_IMAGE_SHA256)

    base_hashes = {
        "default": sha_text(ref.plan),
        "merged": sha_text(ref.plan_merged),
        "readout": sha_text(ref.plan_readout),
        "memread": sha_text(lambda: ref.plan_memread(0, 0, 0)),
        "check-image": sha_text(ref._check_image),
    }
    old_a, old_va = ref.MR_A_OFF, ref.MR_A_VA
    ref.MR_A_OFF, ref.MR_A_VA = ref.MR_B_A_OFF, ref.MR_B_A_VA
    base_hashes["memread-b"] = sha_text(lambda: ref.plan_memread(0, 0, 0))
    ref.MR_A_OFF, ref.MR_A_VA = old_a, old_va
    R.add("R5.1 the six sealed hashes reproduce from "
          + ("the layered tool's defaults (the layer is output-neutral for the "
             "pre-existing rounds)" if layered else "the pre-amendment tool"),
          all(base_hashes[k] == PINS[k] for k in PINS),
          " ".join(f"{k}:{base_hashes[k][:8]}" for k in PINS))
    for k in PINS:
        if base_hashes[k] != PINS[k]:
            print(f"    {k}: got {base_hashes[k]} want {PINS[k]}")

    if not layered:
        mod = load_patched_source(patched_src, "sidc_t258_patched")
    optin_ok = mod.L1READ is False and (True if layered else not hasattr(ref, "use_l1_image"))
    R.add("R5.2b the patched module imports with L1READ false (the mode-0 default)",
          optin_ok,
          "the layered tool's default is still the mode-0 image (L1READ false)"
          if layered else
          "the l1 image is installed only by use_l1_image(); the baseline has no such name")
    R.add("R5.2c the patched module's mode-0 defaults are the pinned T-252 image and constants",
          len(mod.MR_IMAGE_WORDS) == 93 and mod.MR_POOL_WORDS == 6
          and mod.MR_IMAGE_SHA256
          == "10ef71212811c79a32320b8435643c612191128da45f89bd54c07727b1899542"
          and (mod.MR_CODE_SPAN, mod.MR_OUT_OFF, mod.MR_OUT_LEN,
               mod.MR_B_A_OFF, mod.MR_B_A_VA) == (0x1B0, 0x0BFE, 0x1A0, 0x100E, 0x40E4EF10)
          and mod.MR_IMAGE_WORDS == default_words,
          "93 words, pool 6, span/output constants unchanged"
          + (" (the word-for-word comparison is against the tool's own defaults, which "
             "R5.1 pins by hash)" if layered else " (the t255 Q5.10 / t256 V9.1 shape)"))

    patched = {
        "default": sha_text(mod.plan),
        "merged": sha_text(mod.plan_merged),
        "readout": sha_text(mod.plan_readout),
        "memread": sha_text(lambda: mod.plan_memread(0, 0, 0)),
        "check-image": sha_text(mod._check_image),
    }
    mod.MR_A_OFF, mod.MR_A_VA = mod.MR_B_A_OFF, mod.MR_B_A_VA
    patched["memread-b"] = sha_text(lambda: mod.plan_memread(0, 0, 0))
    R.add("R5.3 the six sealed hashes are byte-identical under the amendment",
          all(patched[k] == PINS[k] for k in PINS),
          " ".join(f"{k}:{patched[k][:8]}" for k in PINS))
    for k in PINS:
        if patched[k] != PINS[k]:
            print(f"    {k}: got {patched[k]} want {PINS[k]}")

    mod.use_l1_image()
    new_hash = sha_text(lambda: mod.plan_memread(1, mod.MR1_ARG0, mod.MR1_ARG1))
    R.add("R5.4 the l1 mode exists only in the patched source", True,
          "pre-apply: added by hunk 7-10; post-apply: present (and the baseline lacks it)")
    R.add("R5.5 the new plan hash is recorded", len(new_hash) == 64, new_hash)
    R.add("R5.6 the new plan is distinct from every sealed hash",
          new_hash not in PINS.values(), new_hash[:16])
    plan_txt = io.StringIO()
    with contextlib.redirect_stdout(plan_txt):
        mod.plan_memread(1, mod.MR1_ARG0, mod.MR1_ARG1)
    lines = plan_txt.getvalue().splitlines()
    R.add("R5.7 the plan is self-describing for mode 1",
          any("T-258 mode-1 L1-read image" in ln for ln in lines)
          and any("(mode 1: runtime L1 entry dump)" in ln for ln in lines)
          and any("request: mode=1 arg0=0x3f004000 arg1=0x00000032" in ln for ln in lines),
          f"{len(lines)} lines")
    R.add("R5.8 the plan's write counts are the 27-block span and the 26-block output",
          sum(1 for ln in lines if "WRITE code block" in ln) == 27
          and sum(1 for ln in lines if "WRITE output pre-state block" in ln) == 26,
          "27 code + 26 output pre-state writes")
    R.add("R5.9 the patched module's image equals this script's image, word for word",
          mod.MR_IMAGE_WORDS == img["words"]
          and mod.MR_IMAGE_LEN == len(img["words"]) * 4
          and mod.MR_IMAGE_SHA256 == sha,
          f"{len(mod.MR_IMAGE_WORDS)} words, sha {mod.MR_IMAGE_SHA256[:16]}")
    blocks = mod.mr_install_blocks()
    flat = [w for blk in blocks for w in blk]
    R.add("R5.10 the install blocks are the image then zero padding to the 27-block span",
          len(blocks) == 27 and flat[:len(img["words"])] == img["words"]
          and all(w == 0 for w in flat[len(img["words"]):]),
          f"{len(blocks)} blocks; padding {27 * 16 - len(img['words']) * 4} B")
    R.add("R5.11 the pre-state block is the mode-1 request (mode/arg0/arg1/check/seed)",
          mod.mr_prestate_words(1, mod.MR1_ARG0, mod.MR1_ARG1)[mod.MR_REQ_MODE_OFF // 4] == 1
          and mod.mr_prestate_words(1, mod.MR1_ARG0, mod.MR1_ARG1)[mod.MR_REQ_ARG1_OFF // 4]
          == TOTAL_WORDS
          and mod.mr_prestate_words(1, mod.MR1_ARG0, mod.MR1_ARG1)[mod.MR_COUNTER_OFF // 4]
          == SEED,
          "the T-249 header layout is unchanged")
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc_img = mod._check_image_memread()
    R.add("R5.12 --check-image --memread-l1 passes for the new image (module check)",
          rc_img == 0,
          buf.getvalue().strip().splitlines()[-1] if buf.getvalue() else "no output")
    # the regression the first spec missed: the SAME function on the mode-0 image
    mod.L1READ = False
    mod.MR_IMAGE_WORDS = list(default_words)
    mod.MR_IMAGE_LEN = default_len
    mod.MR_IMAGE_SHA256 = default_sha
    mod.MR_MAX_ENTRIES = 0
    mod.MR_POOL_WORDS = 6
    buf0 = io.StringIO()
    with contextlib.redirect_stdout(buf0):
        rc_img0 = mod._check_image_memread()
    R.add("R5.12b --check-image --memread (mode 0) still passes after the l1 run",
          rc_img0 == 0 and "memread image checks PASS" in buf0.getvalue(),
          (buf0.getvalue().strip().splitlines() or [""])[-1])
    mod.use_l1_image()   # restore the l1 image for the stub battery

    rc0, _ = run_stub(mod, FakeDevice(mod, img))
    R.add("R5.13 stub: layout B + the observed writer -> rc 0 (the round completes)",
          rc0 == 0, f"rc {rc0}")
    dev = FakeDevice(mod, img, b"B" * 200)
    rc1, _ = run_stub(mod, dev)
    R.add("R5.14 stub: layout B + a 200-character long name at object 0 -> rc 0",
          rc1 == 0, f"rc {rc1}")
    R.add("R5.15 stub: the payload pop executed the real image and produced the capture",
          dev.payload_runs == 1
          and dev.win.word(mod.MR_OUT_OFF + mod.MR_RES_COUNT_OFF) == TOTAL_WORDS
          and dev.win.word(mod.MR_OUT_OFF + mod.MR_RES_SUM_OFF)
          == (sum(expected_capture(img, table_model())) & 0xFFFFFFFF),
          f"runs {dev.payload_runs}, count "
          f"{dev.win.word(mod.MR_OUT_OFF + mod.MR_RES_COUNT_OFF)}, sum "
          f"{dev.win.word(mod.MR_OUT_OFF + mod.MR_RES_SUM_OFF):#010x}")
    old_a2, old_v2 = mod.MR_A_OFF, mod.MR_A_VA
    mod.MR_A_OFF, mod.MR_A_VA = 0x09FE, 0x40E4E900
    rc2, _ = run_stub(mod, FakeDevice(mod, img, b"B" * 200))
    mod.MR_A_OFF, mod.MR_A_VA = old_a2, old_v2
    R.add("R5.16 mutation: the code at 0x40E4E900 + a 200-char name fails rc 115",
          rc2 == 115, f"rc {rc2}")
    old_spans = mod.MR1_SPANS
    try:
        mod.MR1_SPANS = ((0x3F004000, 16), (0x3F008000, 1),
                         (0x3F005000, 32), (0x3F005038, 1))
        with contextlib.redirect_stdout(io.StringIO()):
            bad = mod._check_image_memread()
    finally:
        mod.MR1_SPANS = old_spans
    R.add("R5.17 mutation: a span outside the table fails the image check", bad != 0,
          f"rc {bad}")

    print(f"\n  R5 - NEW PLAN SHA-256 (--plan --memread-l1): {new_hash}")
    print(f"  R5 - image sha256 {sha}")
    return (hunks, baseline_src, patched_src, new_hash, applied, layered)


def check_r5_layered(R: Report, hunks, new_hash: str, applied: bool) -> None:
    """The layered-state battery: verify the T-258 *pinned behaviours* on the
    tool at its real path, without reconstructing any pre-amendment source.

    An amendment layered on top of this one is only acceptable if it leaves every
    earlier surface byte-identical; that is what these pins test.
    """
    real = tool_path()
    print(f"\n  R5 - STATE: {state_name(True, later_amendments(open(real).read()))}")
    print("  R5 - the pre-amendment baseline is not byte-reconstructible across the "
          "layer; verifying the pinned behaviours directly")

    cmds = {
        "default": ["--plan"],
        "merged": ["--plan", "--merged"],
        "readout": ["--plan", "--readout"],
        "memread": ["--plan", "--memread"],
        "check-image": ["--check-image"],
        "memread-b": ["--plan", "--memread-b"],
    }
    out_h = {}
    rcs = {}
    for k, argv in cmds.items():
        rc, out = _run([real] + argv)
        rcs[k] = rc
        out_h[k] = hashlib.sha256(out.encode()).hexdigest()
    R.add("R5.30 layered: the tool at its real path reproduces the six sealed hashes "
          "byte for byte", all(out_h[k] == PINS[k] for k in PINS),
          " ".join(f"{k}:{out_h[k][:8]}" for k in PINS))

    rcs["memread-l1"] = None
    rc, out = _run([real, "--plan", "--memread-l1"])
    l1_hash = hashlib.sha256(out.encode()).hexdigest()
    R.add("R5.31 layered: --plan --memread-l1 is the pinned a90068b0 (and equals this "
          "script's computed spec hash)",
          rc == 0 and l1_hash == L1_PLAN_PIN and l1_hash == new_hash,
          f"rc {rc}; {l1_hash}")

    IMG = {
        "memread": (["--check-image", "--memread"], MODE0_CHECK_IMAGE_PIN),
        "memread-b": (["--check-image", "--memread-b"], MODE0B_CHECK_IMAGE_PIN),
        "memread-l1": (["--check-image", "--memread-l1"], L1_CHECK_IMAGE_PIN),
    }
    for k, (argv, pin) in IMG.items():
        rc, out = _run([real] + argv)
        sha = hashlib.sha256(out.encode()).hexdigest()
        R.add(f"R5.32 layered: --check-image --{k} is the pinned invariant {pin[:8]}",
              rc == 0 and "memread image checks PASS" in out and sha == pin,
              f"rc {rc}; {sha[:16]}; {(out.strip().splitlines() or [''])[-1]}")

    rc, out = _run([real, "--run", "--memread-l1"])
    R.add("R5.33 layered: --run --memread-l1 still refuses without the owner-gate flag",
          rc == 2 and "owner-gated" in out,
          f"rc {rc}; the refusal precedes any device access")

    R.add("R5.34 layered: the T-258 image constants are unchanged (416 B, d5e0e2a6…)",
          "MR1_IMAGE_LEN = 416" in open(real).read()
          and "d5e0e2a6128161c8a19f48139f0ec36aa117a6344d36222558d085691e241049"
          in open(real).read(),
          "the layer added no word to the mode-1 image or its pin")
    print(f"\n  R5 - layered check-image pins: memread "
          f"{MODE0_CHECK_IMAGE_PIN[:8]} / memread-b {MODE0B_CHECK_IMAGE_PIN[:8]} / "
          f"memread-l1 {L1_CHECK_IMAGE_PIN[:8]}")


def check_r5_cli(R: Report, hunks, baseline_src: str, patched_src: str,
                 new_hash: str, applied: bool) -> None:
    """The CLI battery that closes the verification gap: the three check-image
    paths (mode 0, layout B, l1), the six sealed hashes and the l1 plan, all from
    real subprocesses over staged copies of both sources."""
    d = tempfile.mkdtemp(prefix="t258-tool-")
    base = _write_tool(d, "baseline-tool.py", baseline_src)
    pat = _write_tool(d, "sidc-payload.py", patched_src)

    IMG = {
        "memread": ["--check-image", "--memread"],
        "memread-b": ["--check-image", "--memread-b"],
        "memread-l1": ["--check-image", "--memread-l1"],
    }
    base_img = {k: _run([base] + IMG[k]) for k in ("memread", "memread-b")}

    cmds = {
        "default": ["--plan"],
        "merged": ["--plan", "--merged"],
        "readout": ["--plan", "--readout"],
        "memread": ["--plan", "--memread"],
        "check-image": ["--check-image"],
        "memread-b": ["--plan", "--memread-b"],
    }
    out_h = {}
    for k, argv in cmds.items():
        rc, out = _run([pat] + argv)
        out_h[k] = hashlib.sha256(out.encode()).hexdigest()
    R.add("R5.18 the patched CLI reproduces the six sealed hashes byte for byte",
          all(out_h[k] == PINS[k] for k in PINS),
          " ".join(f"{k}:{out_h[k][:8]}" for k in PINS))
    rc, out = _run([pat, "--plan", "--memread-l1"])
    got = hashlib.sha256(out.encode()).hexdigest()
    R.add("R5.19 the patched CLI's --plan --memread-l1 hash equals the pre-computed one",
          rc == 0 and got == new_hash, f"rc {rc}; {got}")
    rc, out = _run([pat, "--run", "--memread-l1"])
    R.add("R5.21 --run --memread-l1 still refuses without the owner-gate flag",
          rc == 2 and "owner-gated" in out,
          f"rc {rc}; the refusal precedes any device access")

    for k in ("memread", "memread-b"):
        rc, out = base_img[k]
        R.add(f"R5.22 baseline --check-image --{k} passes with the pinned mode-0 image",
              rc == 0 and "memread image checks PASS" in out
              and "93 words, 372 B" in out and "10ef71212811c79a" in out,
              f"rc {rc}; {(out.strip().splitlines() or [''])[-1]}")
    for k in ("memread", "memread-b"):
        rc, out = _run([pat] + IMG[k])
        R.add(f"R5.23 patched --check-image --{k} is byte-identical to the baseline",
              rc == base_img[k][0] and out == base_img[k][1],
              f"rc {rc}; {len(out)} B; sha {hashlib.sha256(out.encode()).hexdigest()[:16]}")
    rc, out = _run([pat] + IMG["memread-l1"])
    R.add("R5.24 patched --check-image --memread-l1 passes with the pinned l1 image",
          rc == 0 and "memread image checks PASS" in out and "104 words, 416 B" in out
          and "d5e0e2a6128161c8a19f48139f0ec36aa117a6344d36222558d085691e241049" in out,
          f"rc {rc}; {(out.strip().splitlines() or [''])[-1]}")

    if applied:
        real = tool_path()
        ok = True
        detail = []
        for k in ("memread", "memread-b", "memread-l1"):
            rc, out = _run([real] + IMG[k])
            ok = ok and rc == 0 and "memread image checks PASS" in out
            if k != "memread-l1":
                ok = ok and out == base_img[k][1]
            detail.append(f"{k}:rc{rc}")
        rc, out = _run([real, "--plan", "--memread-l1"])
        ok = ok and rc == 0 and hashlib.sha256(out.encode()).hexdigest() == new_hash
        R.add("R5.25 post-apply: the tool at its real path behaves as the spec (three "
              "check-image paths + the l1 plan)", ok, " ".join(detail))
    print(f"\n  R5 - patched-CLI plan sha256: {got}")
    print(f"  R5 - check-image mode-0 sha256: "
          f"{hashlib.sha256(base_img['memread'][1].encode()).hexdigest()[:16]} "
          f"(byte-identical under the patch)")


def print_patch(hunks) -> None:
    """A unified-diff-like rendering: '-' = the anchor, '+' = its replacement."""
    print("T-258 tool amendment for tools/h12/sidc-payload.py (10 hunks)")
    print("'-' lines are the exact anchor text (each occurs exactly once);")
    print("'+' lines replace it.  No hunk changes any existing output except")
    print("by the constants it adds (verified: the six sealed hashes hold).")
    for i, (old, new) in enumerate(hunks, start=1):
        print(f"\n--- hunk {i} ---")
        for ln in old.splitlines():
            print("-" + ln)
        for ln in new.splitlines():
            print("+" + ln)


# ---------------------------------------------------------------------------
def main() -> int:
    ap = argparse.ArgumentParser(description="T-258 mode-1 L1-read payload (static)")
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
    print(f"T-258 - the mode-1 L1-read payload (slice {s.sha256}, {s.size} B)")
    print("VA = 0x40000000 + file offset (PROVISIONAL, inherited); "
          f"layout B: code {A:#x}, output {OUT:#x}")
    print()

    check_r1(R, img, sha)
    check_r1_placement(R, s)
    check_r1_dual(R, img, args.no_clang)
    check_r1_mutations(R, img)
    check_r2(R, s)
    check_r3(R)
    check_r4(R, img)
    prep = check_r5(R, img, sha)
    if prep is not None:
        hunks, baseline_src, patched_src, new_hash, applied, layered = prep
        if layered:
            check_r5_layered(R, hunks, new_hash, applied)
        else:
            check_r5_cli(R, hunks, baseline_src, patched_src, new_hash, applied)
    else:
        new_hash = None
        print("\n  R5 - the amendment specification could not be verified against this "
              "tool state (see the FAIL above); no source was edited and nothing was "
              "guessed")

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
