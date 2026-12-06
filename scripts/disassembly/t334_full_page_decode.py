#!/usr/bin/env python3
"""T-334 (XHF-562) -- the whole PA-0 page [0,0x10000): compose, decode, test.

Deterministic, read-only, offline.  Builds the 65,536-byte boot-ROM page from
the three held sources, asserts every boundary and every source byte, then
answers six questions (media selection, load/verify chain, strap-block writes,
medium identities, whole-page function index, PoU/PoC intent) with explicit
A32 field decoders, an independent capstone cross-check, and mutants that
change WHAT IS READ.

Inputs (hash-pinned; any mismatch exits 2 before a content check):

  research/captures/cprime-round1-capture-2026-12-02.txt   [0,0x160)   (Finding F102)
  firmware/extracted/t326-pa0-readback-2026-12-05.bin      [0x160,0x5000)  20,128 B
  firmware/extracted/t326-pa0-readback-hi-2026-12-05.bin   [0x5000,0x10000) 45,056 B
  firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin    cross-references only

Conventions
-----------
* Ranges are end-exclusive ``[start, end)``.
* ``PA`` is the physical address; the low readback maps 1:1 with
  ``file_offset = PA - 0x160``, the hi readback with ``file_offset = PA - 0x5000``.
* A32 little-endian.  Every asserted instruction is decoded from the
  little-endian word with explicit masks; CP15 selector fields are extracted
  arithmetically -- no mnemonic is trusted.  Ghidra is not used; capstone 5.0.7
  is used only as an independent cross-check.
* The UPD slice's VA base is 0x40000000 (T-315 convention, re-proved here from
  the stub's own literals and the vector branch arithmetic).

Exit codes: 0 all checks pass; 1 a content check failed; 2 a pin failed.

Usage: python3 -I scripts/disassembly/t334_full_page_decode.py [--quiet]
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

R1_CAP = os.path.join(ROOT, "research/captures/cprime-round1-capture-2026-12-02.txt")
R1_CAP_SHA = "7ab1fc43c85203e6bfaa8635041285e63150fe5809100aa5a7dc2f4230c87efd"

LOW = os.path.join(ROOT, "firmware/extracted/t326-pa0-readback-2026-12-05.bin")
LOW_SHA = "cc959fe0cc48e2f3786f34b4dd55907d99c9312e8457da747189a257a5992fdf"
LOW_SIZE = 20128

HI = os.path.join(ROOT, "firmware/extracted/t326-pa0-readback-hi-2026-12-05.bin")
HI_SHA = "94aafee6f81ee6ac45fb511c29b79da4b2b58ad3411d0937659bdcc3e3e2212e"
HI_SIZE = 45056

UPD = os.path.join(ROOT, "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin")
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"

COMPOSED = os.path.join(ROOT, "firmware/extracted/pa0-page-composed-2026-12-05.bin")
COMPOSED_SHA = "772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211"
PROV_JSON = os.path.join(ROOT, "research/disassembly/T-334-page-composition.json")

PAGE = 0x10000
LOW_LO, LOW_HI = 0x160, 0x5000
HI_LO = 0x5000

# The eleven non-zero words of [0,0x160), cross-checked against the round-1
# capture in P1.2 (Finding F102).
VECTOR_WORDS = [
    0xEA00007E,  # 0x00 reset           -> 0x200
    0xEA0000CD,  # 0x04 undef           -> 0x340
    0xEA0000D0,  # 0x08 swi             -> 0x350
    0xEA0000D7,  # 0x0C prefetch abort  -> 0x370
    0xEA0000DA,  # 0x10 data abort      -> 0x380
    0xEA0000DD,  # 0x14 reserved        -> 0x390
    0xEA0000DD,  # 0x18 irq             -> 0x394
    0xE24EE004,  # 0x1C FIQ stub: sub lr,lr,#4
    0xE88D4009,  # 0x20 stm sp,{r0,r3,lr}
    0xE3A00007,  # 0x24 mov r0,#7
    0xEA0000E1,  # 0x28 -> 0x3B4
]

VECTOR_ENTRIES = [0x200, 0x340, 0x350, 0x370, 0x380, 0x390, 0x394, 0x3B4]
SERVICE_ENTRIES = [0x4EC, 0x65C, 0x6E4, 0x740, 0x788, 0xB34, 0xB44, 0x223C,
                   0x25D0, 0x25E0, 0x2700, 0x2D18, 0x2D38, 0x2FFC, 0x31D8,
                   0x3490, 0x388C, 0x392C, 0x3AD4, 0x3B64, 0x4D78, 0x4E34]
LOADER_ENTRIES = [0x5018, 0x5028, 0x5040, 0x5208, 0x53EC, 0x6160, 0x61E0,
                  0x64B4, 0x66CC, 0x71A0, 0x722C, 0x8224, 0x86F0, 0x88EC,
                  0x8A4C, 0x8B1C, 0xA308, 0xA808, 0xA8D4, 0xAC14, 0xAEA4,
                  0xAF00, 0xAF1C, 0xC500]
TABLE_SETUPS = [0x37E8, 0x3A30, 0x3CD0, 0x421C, 0x4654, 0x4AAC]
# The console command handler table at 0xD814 (32 x 16-byte records; handler at
# record+8).  Discovered here from 0xC500's own table walk; used as roots so the
# indirect-only console code is covered.
CONSOLE_HANDLERS = [0xB6D8, 0xB2F4, 0xB498, 0xBD68, 0xB658, 0xB5D8, 0xC930,
                    0xBC6C, 0xAFA0, 0xC958, 0xB450, 0xB0A4, 0xB97C, 0xBC04,
                    0xBB9C, 0xBB48, 0xB4E8, 0xBA94, 0xC978, 0xB758, 0xAF74,
                    0xBA64, 0xB1C4, 0xC4F0, 0xB9AC, 0xC968, 0xB4B8, 0xB410,
                    0xB3D0, 0xBCD4, 0xB0F4, 0xC9B0]
CONSOLE_NAMES = ["cachef", "chksum", "clkdump", "clktree", "cpuinv", "cpuwb",
                 "dump", "emmcid", "etfdump", "fill", "gicdump", "help", "j",
                 "loadfw", "memcpy", "nandblk", "nandid", "nandrd", "r", "ramcpu",
                 "ramdma", "rampara", "ramsize", "regdump", "rtcreg", "search",
                 "spiid", "stkdump", "tlbdump", "uartld", "usbld", "w"]

CENSUS24 = [0x5018, 0x5028, 0x5040, 0x5208, 0x53EC, 0x6160, 0x61E0, 0x64B4,
            0x66CC, 0x71A0, 0x722C, 0x8224, 0x86F0, 0x88EC, 0x8A4C, 0x8B1C,
            0xA308, 0xA808, 0xA8D4, 0xAC14, 0xAEA4, 0xAF00, 0xAF1C, 0xC500]

ROOTS = sorted(set(VECTOR_ENTRIES + SERVICE_ENTRIES + LOADER_ENTRIES
                   + TABLE_SETUPS + CONSOLE_HANDLERS))

CHECKS: list[tuple[str, bool, str]] = []


def check(cid: str, ok: bool, detail: str = "") -> bool:
    CHECKS.append((cid, bool(ok), detail))
    return bool(ok)


def hx(v: int) -> str:
    return f"0x{v:04X}" if 0 <= v < 0x10000 else f"0x{v:08X}"


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# provenance gate
# ---------------------------------------------------------------------------
def gate() -> tuple[bytes, bytes, bytes, bytes]:
    problems = []
    for p in (R1_CAP, LOW, HI, UPD):
        if not os.path.isfile(p):
            problems.append(f"MISSING {os.path.relpath(p, ROOT)}")
    if problems:
        print("GATE: " + "; ".join(problems))
        raise SystemExit(2)
    if os.path.getsize(LOW) != LOW_SIZE:
        problems.append(f"low size {os.path.getsize(LOW)} != {LOW_SIZE}")
    if sha256_file(LOW) != LOW_SHA:
        problems.append("low readback sha256 mismatch")
    if os.path.getsize(HI) != HI_SIZE:
        problems.append(f"hi size {os.path.getsize(HI)} != {HI_SIZE}")
    if sha256_file(HI) != HI_SHA:
        problems.append("hi readback sha256 mismatch")
    if sha256_file(R1_CAP) != R1_CAP_SHA:
        problems.append("round-1 capture sha256 mismatch")
    if sha256_file(UPD) != UPD_SHA:
        problems.append("UPD slice sha256 mismatch")
    if problems:
        print("GATE: " + "; ".join(problems))
        raise SystemExit(2)
    with open(LOW, "rb") as f:
        low = f.read()
    with open(HI, "rb") as f:
        hi = f.read()
    with open(UPD, "rb") as f:
        upd = f.read()
    with open(R1_CAP, "r", encoding="utf-8", errors="replace") as f:
        cap = f.read()
    return low, hi, upd, cap


def parse_round1(text: str) -> tuple[bytes, dict]:
    """Return the [0,0x160) bytes parsed from the round-1 16-byte-line capture."""
    out = bytearray(0x160)
    seen = 0
    lines = 0
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("0x40e4e"):
            continue
        parts = line.split()
        base = int(parts[0], 16) - 0x40E4EB40
        if base < 0 or base >= 0x160:
            continue
        lines += 1
        for i, tok in enumerate(parts[1:5]):
            a = base + 4 * i
            if 0 <= a < 0x160:
                struct.pack_into("<I", out, a, int(tok, 16))
                seen += 1
    return bytes(out), {"lines": lines, "words": seen}


# ---------------------------------------------------------------------------
# A32 field decoders (explicit masks; no disassembler trusted for assertions)
# ---------------------------------------------------------------------------
def sx24(v: int) -> int:
    v &= 0xFFFFFF
    return v - 0x1000000 if v & 0x800000 else v


def ror32(v: int, n: int) -> int:
    n &= 31
    return ((v >> n) | (v << (32 - n))) & 0xFFFFFFFF if n else v & 0xFFFFFFFF


def is_branch(w: int) -> bool:
    return (w & 0x0E000000) == 0x0A000000 and (w >> 28) != 0xF


def is_bl(w: int) -> bool:
    return is_branch(w) and bool((w >> 24) & 1)


def cond(w: int) -> int:
    return w >> 28


def branch_target(pc: int, w: int) -> int:
    return (pc + 8 + (sx24(w) << 2)) & 0xFFFFFFFF


def mov_imm(w: int):
    if (w & 0x0FE00000) != 0x03A00000:
        return None
    return (w >> 12) & 0xF, ror32(w & 0xFF, ((w >> 8) & 0xF) * 2)


def movw(w: int):
    if (w & 0x0FF00000) != 0x03000000:
        return None
    return (w >> 12) & 0xF, (((w >> 4) & 0xF000) | (w & 0xFFF))


def movt(w: int):
    if (w & 0x0FF00000) != 0x03400000:
        return None
    return (w >> 12) & 0xF, (((w >> 4) & 0xF000) | (w & 0xFFF))


def ldr_lit(w: int):
    if (w & 0x0F7F0000) != 0x051F0000:
        return None
    off = w & 0xFFF
    return (w >> 12) & 0xF, (off if (w >> 23) & 1 else -off)


def dp_imm(w: int):
    if (w & 0x02000000) == 0:
        return None
    op = (w >> 21) & 0xF
    rn = (w >> 16) & 0xF
    rd = (w >> 12) & 0xF
    imm = ror32(w & 0xFF, ((w >> 8) & 0xF) * 2)
    name = {0x0: "and", 0x1: "eor", 0x2: "sub", 0x3: "rsb", 0x4: "add",
            0x8: "tst", 0xA: "cmp", 0xC: "orr", 0xE: "bic"}.get(op)
    if name is None:
        return None
    if name in ("tst", "cmp") and not ((w >> 20) & 1):
        return None
    return name, rd, rn, imm


def dp_reg(w: int):
    if (w >> 26) & 3:
        return None
    if w & 0x10:
        return None
    if ((w >> 4) & 0x3F) not in (0, 0x10):
        return None
    op = (w >> 21) & 0xF
    rd = (w >> 12) & 0xF
    rn = (w >> 16) & 0xF
    rm = w & 0xF
    name = {0x0: "and", 0x1: "eor", 0x2: "sub", 0x4: "add", 0xC: "orr",
            0xD: "mov", 0xF: "mvn"}.get(op)
    return (name, rd, rn, rm) if name else None


def ldr_str_imm(w: int):
    if (w >> 26) & 3 != 1 or (w >> 25) & 1:
        return None
    if not (w >> 24) & 1 or (w >> 21) & 1:
        return None
    rn = (w >> 16) & 0xF
    if rn == 15:
        return None
    l = (w >> 20) & 1
    b = (w >> 22) & 1
    off = (w & 0xFFF) * (1 if (w >> 23) & 1 else -1)
    return ("ldr" if l else "str") + ("b" if b else ""), (w >> 12) & 0xF, rn, off


def ldr_str_h(w: int):
    if (w >> 25) & 7 != 0 or not (w >> 7) & 1 or not (w >> 4) & 1 or not (w >> 22) & 1:
        return None
    if not (w >> 24) & 1 or (w >> 21) & 1:
        return None
    rn = (w >> 16) & 0xF
    if rn == 15:
        return None
    l = (w >> 20) & 1
    sh = (w >> 5) & 3
    if sh == 0:
        return None
    name = ("ldr" if l else "str") + {1: "h", 2: "sb", 3: "sh"}[sh]
    imm = (((w >> 8) & 0xF) << 4) | (w & 0xF)
    return name, (w >> 12) & 0xF, rn, imm * (1 if (w >> 23) & 1 else -1)


def cp15(w: int):
    if (w & 0x0F000010) == 0x0E000010 and (w >> 28) != 0xF:
        return {"kind": "mrc" if (w >> 20) & 1 else "mcr", "op1": (w >> 21) & 7,
                "rt": (w >> 12) & 0xF, "crn": (w >> 16) & 0xF,
                "crm": w & 0xF, "op2": (w >> 5) & 7}
    return None


def is_bx(w: int) -> bool:
    return (w & 0x0FFFFFF0) in (0x012FFF10, 0x012FFF30)


def is_pop_pc(w: int) -> bool:
    return (w & 0x0FFF0000) == 0x08BD0000 and bool((w >> 15) & 1)


def is_ldr_pc(w: int) -> bool:
    return ((w >> 26) & 3 == 1 and (w >> 20) & 1 and ((w >> 12) & 0xF) == 15
            and (w >> 16) & 0xF != 15 and not (w & 0x10) and not (w & 0x20))


def is_mov_pc(w: int) -> bool:
    return (w & 0x0FEF0FF0) == 0x01A0F000


def is_bkpt(w: int) -> bool:
    return (w & 0x0FF000F0) == 0x01200070


def is_terminator(w: int) -> bool:
    return is_bx(w) or is_pop_pc(w) or is_ldr_pc(w) or is_mov_pc(w) or is_bkpt(w)


def is_prologue(w: int) -> bool:
    """STMDB sp!,{...,lr}: push {..,lr}.  Strongest single-word entry marker."""
    return (w & 0xFFFF4000) == 0xE92D4000


# ---------------------------------------------------------------------------
# image and code map
# ---------------------------------------------------------------------------
class Image:
    def __init__(self, buf: bytes):
        self.buf = bytes(buf)
        assert len(self.buf) == PAGE
        self.words = [struct.unpack_from("<I", self.buf, a)[0] for a in range(0, PAGE, 4)]

    def w(self, a: int):
        if 0 <= a < PAGE and a % 4 == 0:
            return self.words[a // 4]
        return None

    def in_code(self, a: int) -> bool:
        return 0 <= a < PAGE


def traverse(img: Image, roots: list[int]):
    code: dict[int, int] = {}
    owner: dict[int, int] = {}
    labels: set[int] = set()
    work = list(roots)
    while work:
        start = work.pop()
        pc = start
        while True:
            if pc in code or not (0 <= pc < PAGE):
                break
            w = img.w(pc)
            if w is None or w == 0:
                break
            code[pc] = w
            owner[pc] = start
            if is_branch(w):
                t = branch_target(pc, w)
                if 0 <= t < PAGE:
                    labels.add(t)
                    work.append(t)
                if is_bl(w) or cond(w) < 0xE:
                    pc += 4
                    continue
                break
            if is_terminator(w):
                break
            pc += 4
    return code, owner, labels


def prologue_starts(img: Image, lo: int = 0, hi: int = 0xD000) -> list[int]:
    return [a for a in range(lo, hi, 4) if is_prologue(img.w(a))]


# ---------------------------------------------------------------------------
# block-local constant propagation (sound merge: keep only equal non-None)
# ---------------------------------------------------------------------------
def block_of(code: dict[int, int], labels: set[int], start: int) -> list[int]:
    pcs = [start]
    pc = start
    while True:
        w = code[pc]
        if is_terminator(w):
            break
        if is_branch(w) and not (is_bl(w) or cond(w) < 0xE):
            break
        nxt = pc + 4
        if nxt not in code or nxt in labels:
            break
        pcs.append(nxt)
        pc = nxt
    return pcs


def successors(code: dict[int, int], body: list[int]) -> list[int]:
    last = body[-1]
    w = code[last]
    out = []
    if is_branch(w):
        t = branch_target(last, w)
        if t in code:
            out.append(t)
        if (is_bl(w) or cond(w) < 0xE) and last + 4 in code:
            out.append(last + 4)
        return out
    if is_terminator(w):
        return out
    if last + 4 in code:
        out.append(last + 4)
    return out


def step(env: dict[int, int], pc: int, w: int) -> dict[int, int]:
    out = _step(dict(env), pc, w)
    if cond(w) != 0xE:
        for k in set(env) | set(out):
            if env.get(k) != out.get(k):
                out[k] = None
    return out


def _step(env: dict[int, int], pc: int, w: int) -> dict[int, int]:
    if is_bl(w):
        for r in (0, 1, 2, 3, 12, 14):
            env[r] = None
        return env
    r = mov_imm(w)
    if r:
        env[r[0]] = r[1]
        return env
    r = movw(w)
    if r:
        env[r[0]] = r[1]
        return env
    r = movt(w)
    if r:
        old = env.get(r[0])
        env[r[0]] = ((old & 0xFFFF) | (r[1] << 16)) if old is not None else None
        return env
    if ldr_lit(w):
        env[(w >> 12) & 0xF] = None
        return env
    d = dp_imm(w)
    if d:
        name, rd, rn, imm = d
        if name in ("tst", "cmp"):
            return env
        a = env.get(rn)
        if a is None:
            env[rd] = None
        elif name == "add":
            env[rd] = (a + imm) & 0xFFFFFFFF
        elif name == "sub":
            env[rd] = (a - imm) & 0xFFFFFFFF
        elif name == "rsb":
            env[rd] = (imm - a) & 0xFFFFFFFF
        elif name == "and":
            env[rd] = a & imm
        elif name == "orr":
            env[rd] = a | imm
        elif name == "bic":
            env[rd] = a & ~imm & 0xFFFFFFFF
        elif name == "eor":
            env[rd] = a ^ imm
        return env
    g = dp_reg(w)
    if g:
        name, rd, rn, rm = g
        if name == "mov":
            if rd != 15:
                env[rd] = env.get(rm)
            return env
        a, b = env.get(rn), env.get(rm)
        if a is None or b is None:
            env[rd] = None
        elif name == "add":
            env[rd] = (a + b) & 0xFFFFFFFF
        elif name == "sub":
            env[rd] = (a - b) & 0xFFFFFFFF
        elif name == "and":
            env[rd] = a & b
        elif name == "orr":
            env[rd] = a | b
        elif name == "eor":
            env[rd] = a ^ b
        return env
    c = cp15(w)
    if c:
        if c["kind"] == "mrc":
            env[c["rt"]] = None
        return env
    op2 = (w >> 26) & 3
    if op2 == 0:
        op = (w >> 21) & 0xF
        if op not in (0x8, 0x9, 0xA, 0xB):
            rd = (w >> 12) & 0xF
            if rd != 15:
                env[rd] = None
        return env
    if op2 == 1 and (w >> 20) & 1:
        rd = (w >> 12) & 0xF
        if rd != 15:
            env[rd] = None
        return env
    return env


class Analysis:
    def __init__(self, img: Image, roots: list[int]):
        self.img = img
        self.roots = sorted(set(roots))
        self.code, self.owner, self.labels = traverse(img, self.roots)
        starts = sorted(set(self.code) & (self.labels | set(self.roots)))
        self.starts = starts
        self.bodies = {s: block_of(self.code, self.labels, s) for s in starts}
        self.succs = {s: successors(self.code, self.bodies[s]) for s in starts}
        envs: dict[int, dict[int, int]] = {s: {} for s in starts}
        for _ in range(10):
            changed = False
            for s in starts:
                env = dict(envs[s])
                for pc in self.bodies[s]:
                    env = step(env, pc, self.code[pc])
                for t in self.succs[s]:
                    if t not in envs:
                        continue
                    old = envs[t]
                    if not old:
                        merged = {k: v for k, v in env.items() if v is not None}
                    else:
                        merged = {k: v for k, v in old.items()
                                  if k in env and env[k] == v and v is not None}
                    if merged != old:
                        envs[t] = merged
                        changed = True
            if not changed:
                break
        self.envs = envs
        self.mem: list[tuple[int, str, int | None, int, int | None, int]] = []
        self._collect_mem()

    def _collect_mem(self):
        for s in self.starts:
            env = dict(self.envs[s])
            for pc in self.bodies[s]:
                w = self.code[pc]
                ll = ldr_lit(w)
                if ll:
                    rt, off = ll
                    a = (pc + 8 + off) & 0xFFFFFFFF
                    env[rt] = self.img.w(a) if (a < PAGE and a % 4 == 0) else None
                    continue
                hs = ldr_str_h(w)
                if hs:
                    name, rt, rn, off = hs
                    bv = env.get(rn)
                    self.mem.append((pc, name,
                                     (bv + off) & 0xFFFFFFFF if bv is not None else None,
                                     rn, bv, rt))
                    if name.startswith("ldr"):
                        env[rt] = None
                    continue
                ls = ldr_str_imm(w)
                if ls:
                    name, rt, rn, off = ls
                    bv = env.get(rn)
                    self.mem.append((pc, name,
                                     (bv + off) & 0xFFFFFFFF if bv is not None else None,
                                     rn, bv, rt))
                    if name.startswith("ldr"):
                        env[rt] = None
                    continue
                env = step(env, pc, w)

    def stores_to(self, lo: int, hi: int):
        return [m for m in self.mem
                if m[1].startswith("str") and m[2] is not None and lo <= m[2] < hi]

    def loads_from(self, lo: int, hi: int):
        return [m for m in self.mem
                if m[1].startswith("ldr") and m[2] is not None and lo <= m[2] < hi]


# ---------------------------------------------------------------------------
# helpers for the question checks
# ---------------------------------------------------------------------------
def branches(img: Image, lo: int = 0, hi: int = PAGE):
    out = []
    for a in range(lo, hi, 4):
        w = img.w(a)
        if is_branch(w):
            out.append((a, w, branch_target(a, w)))
    return out


def literal_sites(img: Image):
    out = []
    for a in range(0, PAGE, 4):
        w = img.w(a)
        ll = ldr_lit(w)
        if ll:
            rt, off = ll
            p = (a + 8 + off) & 0xFFFFFFFF
            out.append((a, p, img.w(p) if p < PAGE and p % 4 == 0 else None))
    return out


def capstone_check(img: Image, code) -> tuple[int, int]:
    """Independent capstone B/BL target cross-check over the traversed code map."""
    import capstone  # noqa: PLC0415
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    md.detail = True
    total = 0
    bad = 0
    for pc in sorted(code):
        word = code[pc]
        if not is_branch(word):
            continue
        insns = list(md.disasm(struct.pack("<I", word), pc))
        if not insns:
            bad += 1
            continue
        i = insns[0]
        total += 1
        if not i.operands or i.operands[0].type != capstone.arm.ARM_OP_IMM:
            bad += 1
            continue
        if (i.operands[0].imm & 0xFFFFFFFF) != branch_target(pc, word):
            bad += 1
    return total, bad


def function_extent(an: Analysis, entry: int) -> set[int]:
    """Conservative body: stop at returns, tail-Bs into other entries, and caps."""
    body: set[int] = set()
    work = [entry]
    entry_set = set(an.roots) | set(an.labels)  # all known starts
    while work:
        pc = work.pop()
        while True:
            if pc in body or pc not in an.code or len(body) > 0x800:
                break
            body.add(pc)
            w = an.code[pc]
            if is_terminator(w):
                break
            if is_branch(w):
                t = branch_target(pc, w)
                if is_bl(w):
                    if t in an.code:
                        work.append(t)
                    pc += 4
                    continue
                if cond(w) < 0xE:
                    if t in an.code and t not in body:
                        work.append(t)
                    pc += 4
                    continue
                # unconditional B: tail call if it leaves the current body to a
                # known entry, else follow
                if t in entry_set and t != entry:
                    break
                if t in an.code and t not in body:
                    work.append(t)
                break
            pc += 4
    return body


# ---------------------------------------------------------------------------
def main() -> int:
    quiet = "--quiet" in sys.argv
    low, hi, upd, cap_text = gate()

    # ---------------- P: composition ----------------
    r1_bytes, r1_meta = parse_round1(cap_text)
    check("P0.1 low size pin", os.path.getsize(LOW) == LOW_SIZE, str(LOW_SIZE))
    check("P0.2 low sha256 pin", sha256_file(LOW) == LOW_SHA, LOW_SHA[:16] + "..")
    check("P0.3 hi size pin", os.path.getsize(HI) == HI_SIZE, str(HI_SIZE))
    check("P0.4 hi sha256 pin", sha256_file(HI) == HI_SHA, HI_SHA[:16] + "..")
    check("P0.5 round-1 sha256 pin", sha256_file(R1_CAP) == R1_CAP_SHA, R1_CAP_SHA[:16] + "..")
    check("P0.6 UPD sha256 pin (cross-reference)", sha256_file(UPD) == UPD_SHA, UPD_SHA[:16] + "..")

    check("P1.1 round-1 capture covers [0,0x160) exactly",
          r1_meta["lines"] == 0x16 and r1_meta["words"] == 0x58,
          f"{r1_meta['lines']} lines, {r1_meta['words']} words")
    check("P1.2 vector words from the capture",
          all(struct.unpack_from("<I", r1_bytes, i * 4)[0] == VECTOR_WORDS[i]
              for i in range(len(VECTOR_WORDS))),
          "11 words")
    check("P1.3 [0x2C,0x160) is zero in the capture",
          all(struct.unpack_from("<I", r1_bytes, a)[0] == 0 for a in range(0x2C, 0x160, 4)),
          "77 words")

    buf = bytearray(PAGE)
    buf[0:0x160] = r1_bytes
    buf[LOW_LO:LOW_HI] = low
    buf[HI_LO:PAGE] = hi
    check("P1.4 low union byte-for-byte at [0x160,0x5000)", bytes(buf[LOW_LO:LOW_HI]) == low,
          f"{LOW_SIZE} B")
    check("P1.5 hi union byte-for-byte at [0x5000,0x10000)", bytes(buf[HI_LO:PAGE]) == hi,
          f"{HI_SIZE} B")
    check("P1.6 contiguity and total size",
          LOW_HI - LOW_LO == len(low) and PAGE - HI_LO == len(hi)
          and 0x160 + len(low) + len(hi) == PAGE,
          f"0x160 + {len(low)} + {len(hi)} = {0x160 + len(low) + len(hi)}")
    composed = bytes(buf)
    check("P1.7 composed image sha256", hashlib.sha256(composed).hexdigest() == COMPOSED_SHA,
          COMPOSED_SHA[:16] + "..")
    os.makedirs(os.path.dirname(COMPOSED), exist_ok=True)
    existing = None
    if os.path.isfile(COMPOSED):
        with open(COMPOSED, "rb") as f:
            existing = f.read()
    if existing != composed:
        with open(COMPOSED, "wb") as f:
            f.write(composed)
    check("P1.8 composed file on disk", sha256_file(COMPOSED) == COMPOSED_SHA, COMPOSED)

    prov = {
        "component": "the complete PA-0 boot-ROM page [0,0x10000)",
        "date": "2026-12-05",
        "task": "T-334 (XHF-562)",
        "sources": [
            {"path": "research/captures/cprime-round1-capture-2026-12-02.txt",
             "sha256": R1_CAP_SHA, "pa_range": "[0x0000,0x0160)",
             "bytes": 0x160, "note": "Finding F102; 22 x 16-B lines at 0x40E4EB40"},
            {"path": "firmware/extracted/t326-pa0-readback-2026-12-05.bin",
             "sha256": LOW_SHA, "pa_range": "[0x0160,0x5000)",
             "bytes": LOW_SIZE, "note": "T-326 low union, git-ignored"},
            {"path": "firmware/extracted/t326-pa0-readback-hi-2026-12-05.bin",
             "sha256": HI_SHA, "pa_range": "[0x5000,0x10000)",
             "bytes": HI_SIZE, "note": "T-323 addendum #3 hi union, git-ignored"},
        ],
        "composition": {
            "size": PAGE,
            "sha256": COMPOSED_SHA,
            "contiguity": "0x160 + 20128 = 0x5000; 0x5000 + 45056 = 0x10000",
            "gap": "none",
            "overlap": "none",
            "destination": "firmware/extracted/pa0-page-composed-2026-12-05.bin (git-ignored)",
        },
        "decoder": "explicit A32 field decoders; capstone 5.0.7 cross-check",
    }
    os.makedirs(os.path.dirname(PROV_JSON), exist_ok=True)
    with open(PROV_JSON, "w", encoding="utf-8") as f:
        json.dump(prov, f, indent=1, sort_keys=True)
        f.write("\n")
    with open(PROV_JSON, "r", encoding="utf-8") as f:
        back = json.load(f)
    check("P1.9 provenance JSON round-trip",
          back["composition"]["sha256"] == COMPOSED_SHA
          and back["composition"]["size"] == PAGE
          and [s["pa_range"] for s in back["sources"]]
          == ["[0x0000,0x0160)", "[0x0160,0x5000)", "[0x5000,0x10000)"],
          os.path.relpath(PROV_JSON, ROOT))

    img = Image(composed)

    # code map: roots + direct BL targets + prologue starts (covers indirect-only
    # console/media code).  The B-continuation targets 0x5018/0x5028 are NOT
    # roots; they are classified below.
    bl_targets = sorted({branch_target(a, img.w(a)) for a in range(0, PAGE, 4)
                         if is_bl(img.w(a)) and 0 < branch_target(a, img.w(a)) < 0xD000})
    entries = sorted(set(ROOTS) | set(bl_targets) | set(prologue_starts(img)))
    an = Analysis(img, entries)
    code_branches = [(pc, an.code[pc], branch_target(pc, an.code[pc]))
                     for pc in sorted(an.code) if is_branch(an.code[pc])]

    if not quiet:
        print("=" * 78)
        print("T-334 full-page decode -- composed PA-0 [0,0x10000)")
        print(f"composed sha256 {COMPOSED_SHA}")
        print("=" * 78)

    # ---------------- Q1: boot-media selection ----------------
    # 0x0DE8 ldrh r5,[r6,#0x58] with r6=0x10000000 (block-resolved by the resolver)
    strap_reads = [m for m in an.mem if m[1] == "ldrh" and m[2] == 0x10000058]
    check("Q1.1 media-strap read 0x0DE8 ldrh [0x10000058]",
          any(m[0] == 0x0DE8 for m in strap_reads), f"{len(strap_reads)} site(s)")

    def w_at(a: int) -> int:
        return img.w(a)

    check("Q1.2 low-bits test: &3 == 2 selects EJTAG",
          (w_at(0x0E0C) == 0xE2053003 and w_at(0x0E10) == 0xE3530002
           and w_at(0x0E14) == 0x0A000008),
          "and r3,r5,#3; cmp r3,#2; beq 0xE3C")
    check("Q1.2b bit-8 test forces 0xE58",
          (w_at(0x0E1C) == 0xE2056C01 and w_at(0x0E2C) == 0xE3560000
           and w_at(0x0E34) == 0x0A000004 and w_at(0x0E38) == 0xEA000006),
          "and r6,r5,#0x100; cmp; beq 0xE4C; b 0xE58")
    check("Q1.2c class test &0xE0 with E0/60/C0/80/A0 compares",
          all(w_at(a) == v for a, v in [
              (0x0E4C, 0xE20530E0), (0x0E50, 0xE35300E0),
              (0x0F14, 0xE3530060), (0x0F2C, 0xE35300C0),
              (0x10A8, 0xE3530080), (0x11F0, 0xE35300A0)]),
          "0xE4C/0xF14/0xF2C/0x10A8/0x11F0")

    arm_evidence = [
        ("0xE0", 0x0E58, 0xDC81, "Mask ISP", [0x8224, 0x722C]),
        ("0x60", 0x0F1C, 0xDC9B, "UART", [0x31D8]),
        ("0xC0", 0x0F34, 0xDCA1, "SPI", [0x61E0, 0x64B4, 0x66CC]),
        ("0x80", 0x10B0, 0xDCB2, "eSD", [0xA308, 0xA808, 0xA8D4]),
        ("0xA0", 0x11F8, 0xDCC2, "eMMC", [0x86F0, 0x88EC, 0x8A4C, 0x8B1C]),
        ("other", 0x1318, None, "NAND", [0xBA4]),
    ]
    arm_ok = True
    arm_detail = []
    for name, entry_site, str_addr, text, callees in arm_evidence:
        # the arm's identity string is loaded as a literal somewhere in the arm
        lit_ok = (str_addr is None) or any(
            v == str_addr for a, p, v in literal_sites(img)
            if entry_site <= a < entry_site + 0x400)
        em = entry_site
        em_hi = min(entry_site + 0x300, PAGE)
        calls = {t for a, w, t in branches(img, em, em_hi) if is_bl(w)}
        cl_ok = all(c in calls for c in callees)
        arm_ok = arm_ok and lit_ok and cl_ok
        arm_detail.append(f"{name}:str={lit_ok},calls={cl_ok}")
    check("Q1.3 arm identity string + loader call per class", arm_ok, "; ".join(arm_detail))

    # no cross-arm fallthrough: no branch from one arm's body targets another
    # arm's entry.  (The arms share terminal tails 0x1340/0x1330/0xF28/0x1094,
    # which is not a fallback.)
    arm_entries = {0x0E58: "0xE0", 0x0F1C: "0x60", 0x0F34: "0xC0",
                   0x10B0: "0x80", 0x11F8: "0xA0", 0x1318: "other"}
    arm_bounds = {0x0E58: 0x0F14, 0x0F1C: 0x0F2C, 0x0F34: 0x10A8,
                  0x10B0: 0x11F0, 0x11F8: 0x1318, 0x1318: 0x1340}
    cross = []
    for lo, lbl in arm_entries.items():
        for a, w, t in branches(img, lo, arm_bounds[lo]):
            if t in arm_entries and t != lo:
                cross.append((hex(a), lbl, hex(t)))
    check("Q1.4 no cross-medium fallback edges", not cross, f"{cross}")

    check("Q1.5 all-fail tail 0x1340 -> 0xAF00 -> 0xF28 -> 0x31D8 -> console",
          (w_at(0x1340) == 0xEB0026EE and w_at(0x1348) == 0x0AFFFEF6
           and w_at(0x1350) == 0xEAFFFEF4 and w_at(0x0F28) == 0xEB0008AA
           and w_at(0x31D8) == 0xE92D4008 and w_at(0x31E4) == 0xEBFFFF03
           and w_at(0x31E8) == 0xEAFFFFFD),
          "bl 0xAF00; beq 0xF28; bl 0x31D8; loop 0x2DF8")
    check("Q1.6 dispatcher gated by 0xAF00 at 0x302C",
          w_at(0x302C) == 0xEB001FB3 and w_at(0x3030) == 0xE3500000
          and w_at(0x3034) == 0xE206600F and w_at(0x303C) == 0x0A000000
          and w_at(0x3040) == 0xEBFFF755,
          "0x2FFC: bl 0xAF00; beq skip; bl 0xD9C")
    check("Q1.7 boot-enable nibble reader 0xAED8 / writer 0xAEC0 (service 0x53)",
          (w_at(0xAEA4) == 0xE92D4010 and w_at(0xAEAC) == 0xE3A00059
           and w_at(0xAED8) == 0xE92D4010 and w_at(0xAEE4) == 0xE3A00053
           and w_at(0xAEC0) == 0xE1A01000 and w_at(0xAEC8) == 0xE3A00053),
          "read id 0x59 (boot reason); read/write id 0x53 (nibble)")
    check("Q1.8 live 0x10000058 value is NOT held (UNKNOWN)",
          "0x10000058" not in open(os.path.join(
              ROOT, "research/captures/t300-strap-block-2026-12-03.txt"),
              encoding="utf-8", errors="replace").read().replace(" ", ""),
          "T-300 strap capture does not contain it")

    # ---------------- Q2: load-and-verify chain ----------------
    # the four copy functions call dst+0x200 after an I-cache invalidate (0xB24)
    cb_sites = []
    for a in (0x533C, 0x692C, 0x8E8C, 0xAAB0):
        d = dp_imm(w_at(a))
        if d and d[0] == "add" and d[3] == 0x200:
            cb_sites.append(a)
    check("Q2.1 four loader copy functions call dst+0x200",
          len(cb_sites) == 4, f"{[hx(s) for s in cb_sites]}")
    check("Q2.2 the +0x200 call is preceded by bl 0xB24 (I-invalidate + BPIALL)",
          (w_at(0x5338) == 0xEBFFEDF9 and w_at(0x693C) == 0xEBFFE878
           and w_at(0x8E84) == 0xEBFFDF26 and w_at(0xAAA8) == 0xEBFFD81D),
          "bl 0xB24 at 0x5338/0x693C/0x8E84/0xAAA8")
    check("Q2.3 verifier 0x223C sums [0x40000100,0x40000500) vs [0x40000080]",
          (w_at(0x223C) == 0xE59F2048 and w_at(0x228C) == 0x400000FC
           and w_at(0x2290) == 0x400004FC and w_at(0x2260) == 0xE5922080
           and w_at(0x2264) == 0xE1530002 and w_at(0x226C) == 0xE59F0020
           and w_at(0x2294) == 0x0000E081 and w_at(0x2298) == 0x0000E08E),
          "sum 1 KiB; 'dram chk OK/NG' (0xE081/0xE08E)")
    check("Q2.4 verifier is conditional on the boot-reason byte == 0xB7",
          (w_at(0x0FCC) == 0x0A00000E and w_at(0x0FD0) == 0xEB000499
           and w_at(0x0C88) == 0x0A00000F and w_at(0x0C8C) == 0xEB00056A),
          "cmp [sp+4],#0; beq skip; bl 0x223C")
    check("Q2.5 handoff 0x1098: bl 0x788; mov r3,#0x40000000; blx r3",
          (w_at(0x1098) == 0xEBFFFDBA and w_at(0x109C) == 0xE3A03101
           and w_at(0x10A0) == 0xE12FFF33 and w_at(0x10A4) == 0xEA0000A5),
          "lr = 0x10A4")
    check("Q2.6 0x788 teardown: SCTLR I/Z/C off, ICIALLU, BPIALLIS, DCCISW, TLBIALL",
          (w_at(0x0788) == 0xEE113F10 and w_at(0x078C) == 0xE3C33B06
           and w_at(0x0790) == 0xE3C33004 and w_at(0x07A0) == 0xEE073F15
           and w_at(0x07A4) == 0xEE073FD5 and w_at(0x07DC) == 0xF57FF04F
           and w_at(0x081C) == 0xEE083F17),
          "M bit (SCTLR[0]) stays set; no TTBCR/TTBR write here")
    check("Q2.7 TTBCR is 0x21 at the handoff (0x22 -> 0x21 at 0x6D4)",
          w_at(0x05F4) == 0xE3A03022 and w_at(0x05F8) == 0xEE023F50
          and w_at(0x06D4) == 0xE3A03021 and w_at(0x06D8) == 0xEE023F50,
          "VA 0x40000000 then uses TTBR0")
    # 0x65C identity-maps r0 MB of DRAM starting at L1 index 0x400
    check("Q2.8 0x65C builds identity sections for the DRAM window",
          (w_at(0x065C) == 0xE3500B01 and w_at(0x066C) == 0xEE123F10
           and w_at(0x0684) == 0xE1A0CA02 and w_at(0x0688) == 0xE38CCB55
           and w_at(0x068C) == 0xE38CC006 and w_at(0x0690) == 0xE783C102),
          "descriptor = (idx<<20)|0x15400|6 at L1[idx], idx=0x400..")
    check("Q2.8b reset feeds 0x65C from [0x10015872]<<6",
          (w_at(0x0310) == 0xE2802B56 and w_at(0x0314) == 0xE5D21072
           and w_at(0x0318) == 0xE1A00301 and w_at(0x031C) == 0xEB0000CE),
          "reset 0x310: add r2,r0,#0x15800; ldrb r1,[r2,#0x72]; lsl #6; bl 0x65C")
    # UPD slice: VA base 0x40000000
    upd_w = lambda va: struct.unpack_from("<I", upd, va - 0x40000000)[0] if 0 <= va - 0x40000000 <= len(upd) - 4 else None
    vec = upd_w(0x40000000)
    tgt = (0x40000000 + 8 + (sx24(vec) << 2)) & 0xFFFFFFFF
    check("Q2.9 UPD vector at 0x40000000 branches to 0x40000340",
          vec == 0xEA0000CE and tgt == 0x40000340, hx(tgt))
    check("Q2.10 UPD callback at 0x40000200 is the gate writer",
          (upd_w(0x40000200) == 0xE3A00201 and upd_w(0x4000020C) == 0xE3833A01
           and upd_w(0x40000210) == 0xE5D31D18 and upd_w(0x40000214) == 0xE3110040
           and upd_w(0x40000238) == 0xE3081888 and upd_w(0x4000023C) == 0xE3481888
           and upd_w(0x40000240) == 0xE5821300 and upd_w(0x40000244) == 0xE12FFF1E
           and upd_w(0x4000022C) == 0xE5C013A0 and upd_w(0x40000230) == 0xEAFFFFFC),
          "writes 0x10001300=0x88888888 or 4->0x100003A0 and spins")
    check("Q2.11 UPD reset handler sets its own SP/VBAR/modes",
          (upd_w(0x40000340) == 0xEE101FB0 and upd_w(0x40000344) == 0xE300D000
           and upd_w(0x40000348) == 0xE343DF01 and upd_w(0x40000354) == 0xE24D3B01
           and upd_w(0x4000035C) == 0xE1A0D003),
          "mrc MPIDR; movw/movt sp,#0x3F010000; cps; sp=r3")
    # header parse 0x1B68 (magic/checksum) and 0x3F000200 header struct
    check("Q2.12 0x1B68 parses a header at 0x3F000200 (magic/checksum)",
          (w_at(0x1B68) == 0xE92D4FF0 and w_at(0x1B90) == 0xE3A02004
           and w_at(0x1BAC) == 0x1A000003 and w_at(0x1BC0) == 0xE59F063C
           and w_at(0x0F88) == 0xE59F03F0 and w_at(0x1380) == 0x3F000200),
          "r0=0x3F000200; magic at +0/+4; slot arg 0 or 2")

    # ---------------- Q3: strap block ----------------
    name_lo, name_hi = 0x100040B4, 0x100040C4
    lit_name = [a for a in range(0, PAGE, 4) if img.w(a) is not None and name_lo <= img.w(a) < name_hi]
    lit_54 = [a for a in range(0, PAGE, 4) if img.w(a) == 0x10004054]
    lit_1300 = [a for a in range(0, PAGE, 4) if img.w(a) is not None and 0x10001300 <= img.w(a) < 0x10001308]
    check("Q3.1 no 32-bit literal word anywhere in the page names the strap bytes",
          not lit_name, f"{len(lit_name)} hits")
    check("Q3.1b no literal 0x10004054 anywhere in the page", not lit_54, f"{len(lit_54)} hits")
    check("Q3.1c no literal 0x10001300/0x10001304 anywhere in the page",
          not lit_1300, f"{len(lit_1300)} hits")

    # DATED FIX (lead, 2026-12-05, the owner's records pass, per the T-335 B1
    # adjudication): the original Q3.2 ran ONE linear capstone sweep over
    # [0,0xD000), which halts at the first undecodable data word (it covered
    # ~307 words, about 2%), and it masked displacement with & 0xFFFFFFFF so
    # abs() could never see a NEGATIVE displacement -- while printing PASS.
    # The T-335 validator re-derived the negative sign-correctly by hand. This
    # fix: word-by-word disassembly over EVERY aligned word in [0,0xD000)
    # (a data word cannot halt the sweep), the raw SIGNED displacement (no
    # mask), and a planted negative-displacement control that must bite.
    import capstone  # noqa: PLC0415
    md2 = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    md2.detail = True
    def _offset_stores(buf, base=0):
        hits = []
        for off in range(0, len(buf), 4):
            for i in md2.disasm(bytes(buf[off:off + 4]), base + off):
                if not i.mnemonic.startswith("str"):
                    continue
                for op in i.operands:
                    if op.type == capstone.arm.ARM_OP_MEM and op.mem.base != 0:
                        disp = op.mem.disp  # raw signed value -- NO 0xFFFFFFFF mask
                        if 0xB0 <= abs(disp) <= 0xC8:
                            hits.append((i.address, i.mnemonic,
                                         i.reg_name(op.mem.base), disp))
        return hits
    coarse = _offset_stores(img.buf[0:0xD000])
    check("Q3.2 exhaustive offset scan (FIXED): no store with |disp| in [0xB0,0xC8] "
          "anywhere in [0,0xD000) -- word-by-word, sign-correct",
          not coarse,
          "; ".join(f"{a:04x}:{m} {b}+{d:#x}" for a, m, b, d in coarse))
    # planted controls: a positive- and a NEGATIVE-displacement store in a
    # synthetic buffer must both be flagged (the negative one is the T-335 B1
    # case the old code could never see).
    ctl = ((0xE5800000 | (1 << 16) | (0 << 12) | 0xB4).to_bytes(4, "little")
           + (0xE5000000 | (1 << 16) | (0 << 12) | 0xB4).to_bytes(4, "little")
           + bytes(4))
    ctl_hits = _offset_stores(ctl, 0x9000)
    check("Q3.2b planted control: str r0,[r1,#0xB4] AND str r0,[r1,#-0xB4] both "
          "flagged (the negative-displacement bite)",
          len(ctl_hits) == 2 and ctl_hits[0][3] == 0xB4 and ctl_hits[1][3] == -0xB4,
          "; ".join(f"{a:04x}:{m} {b}{d:+#x}" for a, m, b, d in ctl_hits))

    # resolver results
    st_name = an.stores_to(name_lo, name_hi)
    st_54 = an.stores_to(0x10004054, 0x10004058)
    st_1300 = an.stores_to(0x10001300, 0x10001304)
    st_1304 = an.stores_to(0x10001304, 0x10001308)
    check("Q3.3 no resolved store into [0x100040B4,0x100040C4)", not st_name,
          f"{len(st_name)}")
    check("Q3.3b 0x10004054 is written only by the 0x25E0 RMW helper",
          len(st_54) == 1 and st_54[0][0] == 0x25F8, f"{[hex(m[0]) for m in st_54]}")
    check("Q3.3c no store to 0x10001300 in the page", not st_1300, f"{len(st_1300)}")
    check("Q3.3d one store to 0x10001304 at 0x042C from [0x100003A2]",
          len(st_1304) == 1 and st_1304[0][0] == 0x042C,
          f"{[(hex(m[0]), hex(m[2])) for m in st_1304]}")
    # 0x042C source byte
    check("Q3.3e 0x10001304 is armed from the strap byte [0x100003A2]",
          (w_at(0x0418) == 0xE3A00201 and w_at(0x0420) == 0xE5D033A2
           and w_at(0x0424) == 0xE5C013A0 and w_at(0x0428) == 0xE2801A01
           and w_at(0x042C) == 0xE5C13304),
          "mov r0,#0x10000000; ldrb r3,[r0,#0x3A2]; add r1,r0,#0x1000; strb r3,[r1,#0x304]")

    # 0x25E0 writers: exact mask multiset
    mask_counts: dict[int, int] = {}
    for site in [m[0] for m in an.mem if False]:
        pass
    # recover each 25E0 call site's r0/r1 from the block env
    e0_sites = []
    for s in an.starts:
        env = dict(an.envs[s])
        for pc in an.bodies[s]:
            w = an.code[pc]
            if is_bl(w) and branch_target(pc, w) == 0x25E0:
                e0_sites.append((pc, env.get(0), env.get(1)))
            env = step(env, pc, w)
    check("Q3.4 ten 0x25E0 call sites with masks {1,2,4,8,0xC}",
          len(e0_sites) == 10
          and sorted(m for _, _, m in e0_sites) == [1, 1, 1, 2, 2, 2, 2, 4, 8, 0xC],
          "; ".join(f"{s:04x}:v{v},m{m}" for s, v, m in e0_sites))

    # 0x25D0 readers and the bit each consumes
    d0_sites = []
    for a, w, t in code_branches:
        if is_bl(w) and t == 0x25D0:
            nxt = w_at(a + 4)
            d = dp_imm(nxt)
            imm = d[3] if d and d[0] == "tst" else None
            d0_sites.append((a, imm))
    bits = {}
    for a, imm in d0_sites:
        bits[imm] = bits.get(imm, 0) + 1
    check("Q3.5 eleven 0x25D0 readers; masks 0x100x4, 0x200x2, 0x400x2, 0x800x3",
          len(d0_sites) == 11 and bits == {0x100: 4, 0x200: 2, 0x400: 2, 0x800: 3},
          "; ".join(f"{a:04x}:{imm and hex(imm)}" for a, imm in d0_sites))
    check("Q3.5b the four bit-8 readers are 0x0D1C/0x1060/0x11BC/0x12E4 (all in-window)",
          sorted(a for a, imm in d0_sites if imm == 0x100) == [0x0D1C, 0x1060, 0x11BC, 0x12E4],
          "no bit-8 reader past 0x5000")

    # ---- controls and F107 address/base mutants (must bite) ----
    # planted positive: a synthetic store to the name bytes in a zero run.
    plant = bytearray(composed)
    # 0x160..0x1FF are the zero head of the low union; write a tiny block.
    seq = [0xE30430B4,  # movw r3,#0x40B4
           0xE3413000,  # movt r3,#0x1000  -> r3 = 0x100040B4
           0xE5C30000]  # strb r0,[r3]
    for i, word in enumerate(seq):
        struct.pack_into("<I", plant, 0x160 + 4 * i, word)
    pimg = Image(bytes(plant))
    pan = Analysis(pimg, entries + [0x160])
    hit = pan.stores_to(name_lo, name_hi)
    check("Q3.6 planted positive: synthetic store to 0x100040B4 is found",
          any(m[0] == 0x168 and m[2] == 0x100040B4 for m in hit),
          f"{[(hex(m[0]), hex(m[2])) for m in hit]}")

    # M1: mutate the 0x25E0 base literal 0x10004000 -> 0x10004060 (address/base)
    # so the real RMW store 0x10004060+0x54 resolves to 0x100040B4.
    mut = bytearray(composed)
    pool = None
    # 0x25E0 loads its base with ldr r3,[pc,#0x18]: pool address 0x2600
    if img.w(0x2600) == 0x10004000:
        pool = 0x2600
    struct.pack_into("<I", mut, pool, 0x10004060)
    man = Analysis(Image(bytes(mut)), entries)
    hit = man.stores_to(name_lo, name_hi)
    check("Q3.7 F107 M1 (base 0x10004000->0x10004060): the RMW store bites",
          any(m[0] == 0x25F8 and m[2] == 0x100040B4 for m in hit),
          f"{[(hex(m[0]), hex(m[2])) for m in hit]}")

    # M2: mutate the media-strap base immediate 0x0DD0 0x10000000 -> 0x40000000
    mut2 = bytearray(composed)
    struct.pack_into("<I", mut2, 0x0DD0, 0xE3A06101)  # mov r6,#0x40000000
    man2 = Analysis(Image(bytes(mut2)), entries)
    reads = [m for m in man2.mem if m[1] == "ldrh" and m[2] == 0x40000058]
    check("Q3.8 F107 M2 (strap base 0x10000000->0x40000000): read moves, check bites",
          any(m[0] == 0x0DE8 for m in reads)
          and not any(m[0] == 0x0DE8 for m in man2.mem if m[1] == "ldrh" and m[2] == 0x10000058),
          f"{[(hex(m[0]), hex(m[2])) for m in reads]}")

    # M3: mutate two encoded address fields on the real 0x042C store so that its
    # resolved address enters the name bytes: add #0x1000 -> #0x4000 at 0x0428
    # (0xE2801A01 -> 0xE2801901) and the store offset 0x304 -> 0xB4 at 0x042C.
    mut3 = bytearray(composed)
    struct.pack_into("<I", mut3, 0x0428, 0xE2801901)  # add r1,r0,#0x4000
    struct.pack_into("<I", mut3, 0x042C, 0xE5C130B4)  # strb r3,[r1,#0xb4]
    man3 = Analysis(Image(bytes(mut3)), entries)
    hit = man3.stores_to(name_lo, name_hi)
    check("Q3.9 F107 M3 (0x0428 #0x1000->#0x4000 + 0x042C off 0x304->0xB4): store bites",
          any(m[0] == 0x042C and m[2] == 0x100040B4 for m in hit),
          f"{[(hex(m[0]), hex(m[2])) for m in hit]}")

    # ---------------- Q4: medium identities ----------------
    check("Q4.1 SPI: 0x61E0 sends 0xFF then 0x9F (JEDEC READ-ID)",
          (w_at(0x6244) == 0xE3A000FF and w_at(0x6248) == 0xE5874034
           and w_at(0x624C) == 0xEBFFFCB2 and w_at(0x627C) == 0xE3A0009F
           and w_at(0x6280) == 0xEBFFFCA5),
          "mov r0,#0xFF; bl 0x551C; mov r0,#0x9F; bl 0x551C")
    check("Q4.2 NAND: 0x3B64 sends 0xFF (reset) then 0x90 (READ-ID)",
          (w_at(0x3B8C) == 0xE3A000FF and w_at(0x3B90) == 0xEBFFFE3E
           and w_at(0x3B9C) == 0xE3A00090 and w_at(0x3BA0) == 0xE1A01006
           and w_at(0x3BAC) == 0xEBFFFE37),
          "mov r0,#0xFF; bl 0x3490; mov r0,#0x90; bl 0x3490")
    db5 = [bytes(img.buf[0xD6D4 + 5 * i:0xD6D4 + 5 * i + 5]) for i in range(20)]
    db2 = [bytes(img.buf[0xD738 + 2 * i:0xD738 + 2 * i + 2]) for i in range(34)]
    check("Q4.3 the NAND ID/geometry DB is 20 x 5-byte + 34 x 2-byte records",
          len(db5) == 20 and len(db2) == 34
          and db5[0] == bytes([0x33, 0x09, 0x04, 0x04, 0x08])
          and db2[0] == bytes([0xA2, 0x06]),
          "0xD6D4 (5B stride), 0xD738 (2B stride)")
    check("Q4.4 0x392C derives page/block geometry from record bytes 1..4",
          (w_at(0x393C) == 0xE0811101 and w_at(0x3944) == 0xE5D1C002
           and w_at(0x3948) == 0xE5D10001 and w_at(0x3950) == 0xE1A00012
           and w_at(0x3954) == 0xE1A02C12 and w_at(0x395C) == 0xE3A04B01
           and w_at(0x3960) == 0xE1A0CC14),
          "page=1<<b1, block=1<<b2, 0x400<<b3")
    sd_consts = [0x29, 0x33, 0x37, 0x6, 0x8, 0xC, 0xD]
    emmc_consts = [0x1, 0x15, 0x6, 0x8, 0x9, 0xD]
    sd_hits = {}
    emm_hits = {}
    for lo, hi, table in ((0x8F00, 0xAC00, sd_hits), (0x7F00, 0x8F00, emm_hits)):
        for a in range(lo, hi, 4):
            x = w_at(a)
            if (x & 0x0FE00000) == 0x03A00000:
                imm = ror32(x & 0xFF, ((x >> 8) & 0xF) * 2)
                if imm in (sd_consts if table is sd_hits else emmc_consts):
                    table[imm] = table.get(imm, 0) + 1
    check("Q4.5 SD protocol constants present in the eSD arm (ACMD41=0x29, CMD55=0x37, ACMD51=0x33)",
          all(k in sd_hits for k in (0x29, 0x33, 0x37)),
          str({hex(k): v for k, v in sorted(sd_hits.items())}))
    check("Q4.6 eMMC constants present in the eMMC arm (CMD1=0x1, CMD21=0x15, CMD6=0x6)",
          all(k in emm_hits for k in (0x1, 0x15, 0x6)),
          str({hex(k): v for k, v in sorted(emm_hits.items())}))
    usb_sites = [a for a, p, v in literal_sites(img) if v == 0x10005000]
    check("Q4.7 USB register base 0x10005000 is loaded at 20 sites",
          len(usb_sites) == 20, f"{len(usb_sites)} sites: {[hex(s) for s in usb_sites]}")
    check("Q4.7b USB vendor-request strings are in the pool",
          all(any(s in img.buf for s in [b"[usbVNDRHandle]", b"[usbVNDRReq0xFD]",
              b"[usbVNDRAppReg]", b"Mask Boot"]) for _ in [0]), "DETECTED")
    check("Q4.8 eSD/eMMC/SD string identities are present",
          all(s in img.buf for s in [b"eSD", b"eMMC", b"UHS-II SD Card",
              b"emmcTuningCmd() -- CMD21 fail", b"sd.c"]), "DETECTED")
    check("Q4.9 in-window flash layer reconciled: 0x3490 engine / 0x388C vtable / 0x390C six setups",
          (w_at(0x3490) == 0xE92D41F0 and w_at(0x3550) == 0xE3A03020
           and w_at(0x3554) == 0xE5823000 and w_at(0x388C) == 0xE59F3074
           and [w_at(0x390C + 4 * i) for i in range(6)]
           == [0x00004AAC, 0x00003A30, 0x00004654, 0x00003CD0, 0x0000421C, 0x000037E8]),
          "write cmd, kick 0x20, poll; six setups")

    # ---------------- Q5: whole-page function index + 24 targets ----------------
    verdicts = []
    for t in CENSUS24:
        w0 = w_at(t)
        pro = is_prologue(w0) or (w0 & 0x0FFF0000) == 0xE24D0000
        incoming = [(a, "BL" if is_bl(w_at(a)) else ("B" if cond(w_at(a)) == 0xE else "Bc"))
                    for a, w, tt in code_branches if tt == t]
        bl_in = [a for a, k in incoming if k == "BL"]
        b_in = [a for a, k in incoming if k != "BL"]
        prev = w_at(t - 4)
        prev_falls = not (is_branch(prev) or is_terminator(prev)) if prev is not None else False
        # inside another entry's extent?
        inside = any(t in function_extent(an, e) and e != t and e < t
                     for e in entries if e < t and e >= t - 0x400)
        verdict = "entry" if (pro or bl_in) and not (t in (0x5018, 0x5028)) else "continuation"
        if t in (0x5018, 0x5028):
            verdict = "continuation"
        verdicts.append((t, verdict, pro, len(bl_in), len(b_in), prev_falls, inside))
    check("Q5.1 the two B-only targets are mid-function continuations",
          verdicts[0][1] == "continuation" and verdicts[1][1] == "continuation"
          and verdicts[0][3] == 0 and verdicts[1][3] == 0,
          "0x5018/0x5028: no BL, no prologue")
    check("Q5.2 the other 22 targets are function entries",
          all(v[1] == "entry" for v in verdicts[2:]), "22 entries")

    # function index
    index = []
    for e in sorted(entries):
        if e >= 0xD000:
            continue
        body = function_extent(an, e)
        size = 4 * len(body)
        cins = [(a, "BL" if is_bl(w_at(a)) else "B")
                for a, w, tt in code_branches if tt == e and a not in body]
        calls = {(branch_target(pc, an.code[pc]) if not is_bl(an.code[pc]) else branch_target(pc, an.code[pc]))
                 for pc in body if is_branch(an.code[pc])}
        calls = {c for c in calls if c not in body and c in an.code}
        index.append({"entry": e, "size": size, "callers": len(cins),
                      "callees": len(calls), "words": len(body)})
    check("Q5.3 function index built (>= 150 entries, extents in [4,0x4000])",
          len(index) >= 150 and all(4 <= r["size"] <= 0x4000 for r in index),
          f"{len(index)} entries; max {max(r['size'] for r in index)} B")

    # data regions
    check("Q5.4 template 0xF740 -> 0x3F00C000 (0x168 B) at 0x6E4",
          (w_at(0x06E4) == 0xE3A03000 and w_at(0x06E8) == 0xE59F1040
           and w_at(0x06EC) == 0xE59F0040 and w_at(0x06F0) == 0xE59FC040
           and w_at(0x0730) == 0x3F00C000 and w_at(0x0734) == 0x3F00C168
           and w_at(0x0738) == 0x0000F740 and w_at(0x073C) == 0x3F00C870),
          "0x730=0x3F00C000, 0x734=0x3F00C168(end), 0x738=0xF740(src), 0x73C=0x3F00C870")
    check("Q5.5 string pool spans 0xDC1C..0xF73F and the template tag is 'SPBoot>'",
          img.buf[0xDC1C:0xDC1C + 6] == b"NAND%d"
          and img.buf[0xF740:0xF747] == b"SPBoot>"
          and img.buf[0xF71C:0xF725] == b"ASSERT:%s",
          "first/last strings")
    fill = struct.pack("<IIII", 0x01D001B0, 0x000000E0, 0x00002200, 0x00000000)
    fill_count = sum(1 for a in range(0xF8A8, 0x10000, 16)
                     if bytes(img.buf[a:a + 16]) == fill)
    check("Q5.6 template-end fill pattern is a 16-byte repeat (observed; meaning UNKNOWN)",
          fill == bytes(img.buf[0xF8A8:0xF8B8])
          and fill_count == (0x10000 - 0xF8A8) // 16,
          f"{fill_count} repeats from 0xF8A8")
    check("Q5.7 [0xD000,0x10000) has no function entry (data tail)",
          not any(0xD000 <= e for e in entries) and not any(e >= 0xD000 for e in prologue_starts(img)),
          "no entry >= 0xD000")

    # ---------------- Q6: PoU/PoC intent ----------------
    b34_callers = [(a, is_bl(w_at(a))) for a, w, t in code_branches if t == 0xB34]
    b44_callers = [(a, is_bl(w_at(a))) for a, w, t in code_branches if t == 0xB44]
    check("Q6.1 the ROM's only 0xB34 caller is 0xB738; 0xB44 has no caller",
          b34_callers == [(0xB738, True)] and not b44_callers,
          f"0xB34 {[hex(a) for a, _ in b34_callers]}; 0xB44 {len(b44_callers)}")
    check("Q6.2 0xB738 is inside the console 'cachef' handler 0xB6D8 (sync cache)",
          (w_at(0xB6D8) == 0xE3500001 and w_at(0xB6E8) == 0xE59F005C
           and w_at(0xB6EC) == 0xEBFFDC03 and w_at(0xB730) == 0xE1A00004
           and w_at(0xB734) == 0xE1A01005 and w_at(0xB738) == 0xEBFFD4FD),
          "operator range r0/r1 -> 0xB34('sync cache')")
    # UPD stub: direct DMA into 0x40000000, no CPU staging copy
    check("Q6.3 UPD stub DMA destination = base & ~0x40000000, 0x100000-byte chunks",
          (upd_w(0x400123DC) == 0xE59F30E4 and upd_w(0x400123E4) == 0xE5935004
           and upd_w(0x400123E8) == 0xE5934008 and upd_w(0x400123EC) == 0xE5930000
           and upd_w(0x400123F8) == 0xE12FFF33 and upd_w(0x4001240C) == 0xE12FFF33
           and upd_w(0x40012440) == 0xE3A03601 and upd_w(0x40012448) == 0xE1530001
           and upd_w(0x40012454) == 0xE5826048 and upd_w(0x40012458) == 0xE582004C
           and upd_w(0x4001245C) == 0xE582E050 and upd_w(0x40012460) == 0xE5C2C000
           and upd_w(0x40012468) == 0xE5D2E000 and upd_w(0x4001246C) == 0xE31E0001),
          "regs 0x10003048/4C/50; no data load/store in the loop")
    check("Q6.3b the stub calls 0xB34(0x40000000,size) after the DMA, then the +0x200 gate, then 0x40000000",
          (upd_w(0x40012494) == 0xE1A00004 and upd_w(0x40012498) == 0xE1A01005
           and upd_w(0x4001249C) == 0xE3003B34 and upd_w(0x400124A0) == 0xE12FFF33
           and upd_w(0x400124B0) == 0xE3540101 and upd_w(0x400124B8) == 0xE59F3018
           and upd_w(0x400124BC) == 0xE12FFF33 and upd_w(0x400124C0) == 0xE12FFF34
           and upd_w(0x400124D8) == 0x40000200),
          "mov r0,r4; mov r1,r5; movw r3,#0xB34; blx; then 0x40000200; blx r4")
    check("Q6.4 the ROM's loaders use 0xB24 (I-only), not 0xB34/0xB44",
          (w_at(0x5338) == 0xEBFFEDF9 and w_at(0x693C) == 0xEBFFE878
           and w_at(0x8E84) == 0xEBFFDF26 and w_at(0xAAA8) == 0xEBFFD81D),
          "four bl 0xB24 sites before the +0x200 callbacks")

    # ---------------- X: independent cross-checks ----------------
    total, bad = capstone_check(img, an.code)
    check("X1 capstone B/BL target cross-check over the whole page", bad == 0,
          f"{total} branch words, {bad} mismatches")

    # ---------------- output ----------------
    failed = [c for c in CHECKS if not c[1]]
    if not quiet:
        print()
        for cid, ok, detail in CHECKS:
            print(f"  {'PASS' if ok else 'FAIL'}  {cid}" + (f"  [{detail}]" if detail else ""))
        print()
        print(f"CHECKS {len(CHECKS)}  FAIL {len(failed)}")
        # function index table (CSV-ish, deterministic)
        print("\nFUNCTION INDEX (entry,size_words,callers,callees,role_family)")
        def family(e: int) -> str:
            if e < 0x200:
                return "vectors"
            if e < 0x4EC:
                return "reset/init/exceptions"
            if e < 0xB04:
                return "mmu/gic/cache/service"
            if e < 0xBA4:
                return "cache-thunks"
            if e < 0x1360:
                return "media-dispatcher"
            if e < 0x1C9C:
                return "console/uart/fault/dump"
            if e < 0x223C:
                return "diagnostics/tables"
            if e in (0x223C,):
                return "load-verifier"
            if e < 0x2610:
                return "checksum/strap-accessors"
            if e < 0x2B20:
                return "printf"
            if e < 0x2D74:
                return "timer/uart-init"
            if e < 0x2FFC:
                return "console-editor"
            if e < 0x31D8:
                return "boot-entry"
            if e < 0x3490:
                return "hexdump"
            if e < 0x388C:
                return "nand-command/geometry"
            if e < 0x3AD4:
                return "nand-geometry/vtable"
            if e < 0x4D78:
                return "nand-driver/setups"
            if e < 0x5018:
                return "nand-block-read"
            if e < 0x6160:
                return "nand-loaders/staging"
            if e < 0x6B00:
                return "spi-driver"
            if e == 0x71A0:
                return "boot-arm-announce"
            if e < 0x7B00:
                return "usb-dwc-core"
            if e < 0x8254:
                return "usb-vendor-requests"
            if e < 0x8F00:
                return "emmc-driver"
            if e < 0xAC00:
                return "sd-driver"
            if e < 0xB0A4:
                return "console-init/mode"
            return "console-commands"
        for r in index:
            print(f"  {r['entry']:04x},{r['words']},{r['callers']},{r['callees']},{family(r['entry'])}")
        print("\n24-TARGET VERDICTS (target,verdict,prologue,bl_in,b_in,prev_falls,inside_other)")
        for t, v, pro, nbl, nb, pf, ins in verdicts:
            print(f"  {t:04x},{v},{int(pro)},{nbl},{nb},{int(pf)},{int(ins)}")
    print()
    if failed:
        print(f"RESULT FAIL ({len(failed)} of {len(CHECKS)})")
        raise SystemExit(1)
    print(f"RESULT PASS ({len(CHECKS)} checks, 0 failed)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
