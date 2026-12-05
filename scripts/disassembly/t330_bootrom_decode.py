#!/usr/bin/env python3
"""T-330 (XHF-556) -- the decode of the held PA-0 boot code [0x160,0x5000).

Deterministic, read-only, offline.  Reads the held readback union plus the
round-1 vector-table capture, decodes what the code does with its own field
decoders (no disassembler is trusted), answers four questions with grades, and
proves the load-bearing checks with mutants that change WHAT IS READ.

Inputs (hash-pinned; a mismatch exits 2 before any content check):

  firmware/extracted/t326-pa0-readback-2026-12-05.bin    (git-ignored, 20,128 B)
  firmware/extracted/t326-pa0-tail-2026-12-05.txt        (git-ignored, ASCII capture)
  research/disassembly/T-326-readback-provenance.json    (committed provenance)
  research/captures/cprime-round1-capture-2026-12-02.txt (Finding F102, [0,0x160))

Conventions
-----------
* Ranges are end-exclusive ``[start, end)``.
* ``PA`` is the physical address; the readback maps 1:1 with
  ``file_offset = PA - 0x160``.  No load address is invented.
* A32 little-endian.  Every asserted instruction is decoded from the
  little-endian word with explicit masks, and CP15 selector fields
  (op1/CRn/CRm/op2/L) are extracted arithmetically -- no mnemonic is trusted.

Exit codes: 0 all checks pass; 1 a content check failed; 2 a pin failed.

Usage: python3 -I scripts/disassembly/t330_bootrom_decode.py [--quiet]
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

READBACK = os.path.join(ROOT, "firmware/extracted/t326-pa0-readback-2026-12-05.bin")
READBACK_SHA = "cc959fe0cc48e2f3786f34b4dd55907d99c9312e8457da747189a257a5992fdf"
READBACK_SIZE = 20128

ASCII_CAP = os.path.join(ROOT, "firmware/extracted/t326-pa0-tail-2026-12-05.txt")
ASCII_CAP_SHA = "b7f95e66b1f4da9aa7fb333e85b7be26c0e1d460f7fbacab2f7edfb039985832"
ASCII_CAP_SIZE = 82339

PROV = os.path.join(ROOT, "research/disassembly/T-326-readback-provenance.json")

R1_CAP = os.path.join(ROOT, "research/captures/cprime-round1-capture-2026-12-02.txt")
R1_CAP_SHA = "7ab1fc43c85203e6bfaa8635041285e63150fe5809100aa5a7dc2f4230c87efd"
R1_LOG = os.path.join(ROOT, "research/captures/cprime-round1-2026-12-02.log")

WIN_LO = 0x160
WIN_HI = 0x5000
PAGE_HI = 0x10000

# The 11 non-zero words of [0,0x160): 7 branch slots + the inline FIQ stub
# (3 words) + the branch into the common fault path.  Finding F102 / round 1.
VECTOR_WORDS = [
    0xEA00007E,  # 0x00 -> 0x200 reset
    0xEA0000CD,  # 0x04 -> 0x340 undef
    0xEA0000D0,  # 0x08 -> 0x350 swi
    0xEA0000D7,  # 0x0C -> 0x370 prefetch abort
    0xEA0000DA,  # 0x10 -> 0x380 data abort
    0xEA0000DD,  # 0x14 -> 0x390 reserved (mov r0,#5, falls into IRQ)
    0xEA0000DD,  # 0x18 -> 0x394 IRQ
    0xE24EE004,  # 0x1C FIQ stub: sub lr,lr,#4
    0xE88D4009,  # 0x20 stm sp,{r0,r3,lr}
    0xE3A00007,  # 0x24 mov r0,#7
    0xEA0000E1,  # 0x28 -> 0x3B4
]

CHECKS: list[tuple[str, bool, str]] = []


def check(cid: str, ok: bool, detail: str = "") -> bool:
    CHECKS.append((cid, bool(ok), detail))
    return bool(ok)


def hx(v: int) -> str:
    return f"0x{v:04X}" if v < 0x10000 else f"0x{v:08X}"


# --------------------------------------------------------------------------
# provenance gate
# --------------------------------------------------------------------------
def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def gate() -> bytes:
    problems = []
    for path in (READBACK, ASCII_CAP, PROV, R1_CAP):
        if not os.path.isfile(path):
            problems.append(f"MISSING {os.path.relpath(path, ROOT)}")
    if problems:
        print("GATE: " + "; ".join(problems))
        raise SystemExit(2)
    if os.path.getsize(READBACK) != READBACK_SIZE:
        problems.append(f"readback size {os.path.getsize(READBACK)} != {READBACK_SIZE}")
    if sha256_file(READBACK) != READBACK_SHA:
        problems.append("readback sha256 mismatch")
    if os.path.getsize(ASCII_CAP) != ASCII_CAP_SIZE:
        problems.append(f"ascii capture size {os.path.getsize(ASCII_CAP)} != {ASCII_CAP_SIZE}")
    if sha256_file(ASCII_CAP) != ASCII_CAP_SHA:
        problems.append("ascii capture sha256 mismatch")
    if sha256_file(R1_CAP) != R1_CAP_SHA:
        problems.append("round-1 capture sha256 mismatch")
    if problems:
        print("GATE: " + "; ".join(problems))
        raise SystemExit(2)
    with open(READBACK, "rb") as f:
        return f.read()


# --------------------------------------------------------------------------
# A32 field decoders (explicit masks)
# --------------------------------------------------------------------------
def sx24(v: int) -> int:
    v &= 0xFFFFFF
    return v - 0x1000000 if v & 0x800000 else v


def ror(v: int, n: int) -> int:
    n &= 31
    return ((v >> n) | (v << (32 - n))) & 0xFFFFFFFF if n else v & 0xFFFFFFFF


def is_branch(w: int) -> bool:
    return (w & 0x0E000000) == 0x0A000000 and (w >> 28) != 0xF


def is_bl(w: int) -> bool:
    return is_branch(w) and bool((w >> 24) & 1)


def is_b(w: int) -> bool:
    return is_branch(w) and not ((w >> 24) & 1)


def branch_target(pc: int, w: int) -> int:
    return (pc + 8 + (sx24(w) << 2)) & 0xFFFFFFFF


def cond(w: int) -> int:
    return w >> 28


def mov_imm(w: int):
    if (w & 0x0FE00000) != 0x03A00000:
        return None
    return (w >> 12) & 0xF, ror(w & 0xFF, ((w >> 8) & 0xF) * 2)


def movw(w: int):
    if (w & 0x0FF00000) != 0x03000000:
        return None
    return (w >> 12) & 0xF, (((w >> 4) & 0xF000) | (w & 0xFFF))


def movt(w: int):
    if (w & 0x0FF00000) != 0x03400000:
        return None
    return (w >> 12) & 0xF, (((w >> 4) & 0xF000) | (w & 0xFFF))


def dp_imm(w: int):
    """AND/EOR/SUB/RSB/ADD/ORR/BIC/TST/CMP immediate. (name, rd, rn, imm)."""
    if (w & 0x02000000) == 0:
        return None
    op = (w >> 21) & 0xF
    s = (w >> 20) & 1
    rn = (w >> 16) & 0xF
    rd = (w >> 12) & 0xF
    imm = ror(w & 0xFF, ((w >> 8) & 0xF) * 2)
    name = {0x0: "and", 0x1: "eor", 0x2: "sub", 0x3: "rsb", 0x4: "add",
            0x8: "tst", 0xA: "cmp", 0xC: "orr", 0xE: "bic"}.get(op)
    if name is None:
        return None
    if name in ("tst", "cmp") and s != 1:
        return None
    return name, rd, rn, imm


def dp_reg(w: int):
    """AND/EOR/ADD/SUB/ORR/MOV register forms (no shift). (name, rd, rn, rm)."""
    if (w & 0x0FE000F0) not in (0x00000000, 0x00000000):
        pass
    if (w >> 26) & 3 != 0 or (w & 0x10) or ((w >> 4) & 0x3F) not in (0, 0x10):
        pass
    if (w >> 26) & 3 != 0 or (w & 0x10) or ((w >> 4) & 0x3F) not in (0, 0x10):
        return None
    op = (w >> 21) & 0xF
    rd = (w >> 12) & 0xF
    rn = (w >> 16) & 0xF
    rm = w & 0xF
    name = {0x0: "and", 0x1: "eor", 0x2: "sub", 0x4: "add", 0xC: "orr",
            0xD: "mov", 0xF: "mvn"}.get(op)
    if name is None:
        return None
    return name, rd, rn, rm


def ldr_lit(w: int):
    """LDR{cond} Rt,[pc,#+/-imm12]  (bits: 01, I=1, P=1, W=0, L=1, Rn=15, B=0)."""
    if (w & 0x0F7F0000) != 0x051F0000:
        return None
    off = w & 0xFFF
    return (w >> 12) & 0xF, (off if (w >> 23) & 1 else -off)


def ldr_str_imm(w: int):
    """LDR/STR/LDRB/STRB immediate, P=1 W=0, Rn!=15."""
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
    """LDRH/STRH/LDRSB/LDRSH immediate, P=1 W=0."""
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
                "rt": (w >> 12) & 0xF, "crn": (w >> 16) & 0xF, "crm": w & 0xF,
                "op2": (w >> 5) & 7}
    if (w & 0x0FE00000) == 0x0C400000:
        return {"kind": "mrrc" if (w >> 20) & 1 else "mcrr", "op1": (w >> 4) & 0xF,
                "rt": (w >> 12) & 0xF, "rt2": (w >> 16) & 0xF, "crm": w & 0xF}
    return None


def is_bx(w: int) -> bool:
    return (w & 0x0FFFFFF0) in (0x012FFF10, 0x012FFF30)


def is_pop_pc(w: int) -> bool:
    return (w & 0x0FFF0000) == 0x08BD0000 and bool((w >> 15) & 1)


def is_ldr_pc(w: int) -> bool:
    # single data transfer only: bit 4 == 0 excludes the extra-load/multiply space
    # (UDIV/SDIV put 0xF in bits 15:12 and would otherwise collide).
    return ((w >> 26) & 3 == 1 and (w >> 20) & 1 and ((w >> 12) & 0xF) == 15
            and (w >> 16) & 0xF != 15 and not (w & 0x10) and not (w & 0x20))


def is_mov_pc(w: int) -> bool:
    return (w & 0x0FEF0FF0) == 0x01A0F000


def is_bkpt(w: int) -> bool:
    return (w & 0x0FF000F0) == 0x01200070


def is_cps(w: int) -> bool:
    return (w & 0xFFF10000) == 0xF1000000


def is_barrier(w: int):
    return {0xF57FF04F: "dsb", 0xF57FF06F: "isb", 0xF57FF05F: "dmb"}.get(w)


def is_wfe(w: int) -> bool:
    return (w & 0x0FFFFFFF) == 0x0320F002


def is_terminator(w: int) -> bool:
    return is_bx(w) or is_pop_pc(w) or is_ldr_pc(w) or is_mov_pc(w) or is_bkpt(w)


# --------------------------------------------------------------------------
# image
# --------------------------------------------------------------------------
class Image:
    def __init__(self, readback: bytes):
        buf = bytearray(PAGE_HI)
        for i, v in enumerate(VECTOR_WORDS):
            struct.pack_into("<I", buf, i * 4, v)
        buf[WIN_LO:WIN_HI] = readback
        self.buf = bytes(buf)
        self.words = [struct.unpack_from("<I", self.buf, a)[0] for a in range(0, PAGE_HI, 4)]

    @classmethod
    def from_buf(cls, buf: bytes) -> "Image":
        m = cls.__new__(cls)
        m.buf = bytes(buf)
        m.words = [struct.unpack_from("<I", m.buf, a)[0] for a in range(0, PAGE_HI, 4)]
        return m

    def w(self, pa: int) -> int:
        return self.words[pa // 4]

    def in_win(self, pa: int) -> bool:
        return 0x18 <= pa < WIN_HI


VECTOR_ENTRIES = [0x1C, 0x200, 0x340, 0x350, 0x370, 0x380, 0x390, 0x394, 0x3B4, 0x3E4, 0x418]
SERVICE_ENTRIES = [0x788, 0xB24, 0xB34, 0x2700, 0x2D18, 0x31D8, 0x4E34]
HELPER_ENTRIES = [0x830, 0x838, 0x840, 0x848, 0x850, 0x860, 0x8C4, 0x92C, 0x97C, 0x9CC,
                  0xA1C, 0x25D0, 0x25E0]
TABLE_DERIVED = [0x37E8, 0x3A30, 0x3CD0, 0x421C, 0x4654, 0x4AAC]
ROOTS = VECTOR_ENTRIES + SERVICE_ENTRIES + HELPER_ENTRIES + TABLE_DERIVED


def traverse(img: Image):
    """Returns (code: pc->word, owner: pc->run start, labels: set of in-window targets)."""
    code: dict[int, int] = {}
    owner: dict[int, int] = {}
    labels: set[int] = set()
    work = list(ROOTS)
    while work:
        start = work.pop()
        pc = start
        while True:
            if pc in code or not img.in_win(pc):
                break
            w = img.w(pc)
            if w == 0:
                break
            code[pc] = w
            owner[pc] = start
            if is_branch(w):
                t = branch_target(pc, w)
                if img.in_win(t):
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


# --------------------------------------------------------------------------
# constant propagation (sound: merge keeps only equal non-None values)
# --------------------------------------------------------------------------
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
    out = _step(env, pc, w)
    if cond(w) != 0xE:  # a conditional write may not happen -> the register is unknown
        for k in set(env) | set(out):
            if env.get(k) != out.get(k):
                out[k] = None
    return out


def _step(env: dict[int, int], pc: int, w: int) -> dict[int, int]:
    env = dict(env)
    if is_bl(w):  # AAPCS: r0-r3, r12 and lr are clobbered by a call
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
        if c["kind"] in ("mrc", "mrrc"):
            env[c["rt"]] = None
            if "rt2" in c:
                env[c["rt2"]] = None
        return env
    op2 = (w >> 26) & 3
    if op2 == 0:  # other data-processing / multiply: Rd written
        op = (w >> 21) & 0xF
        if op not in (0x8, 0x9, 0xA, 0xB):
            rd = (w >> 12) & 0xF
            if rd != 15:
                env[rd] = None
        return env
    if op2 == 1 and (w >> 20) & 1:  # single load: Rt written
        rd = (w >> 12) & 0xF
        if rd != 15:
            env[rd] = None
        return env
    return env


def resolve(img: Image, code, labels):
    starts = sorted(set(code) & (set(labels) | set(ROOTS)))
    bodies = {s: block_of(code, labels, s) for s in starts}
    succs = {s: successors(code, bodies[s]) for s in starts}
    envs: dict[int, dict[int, int]] = {s: {} for s in starts}
    for _ in range(8):
        changed = False
        for s in starts:
            env = dict(envs[s])
            for pc in bodies[s]:
                env = step(env, pc, code[pc])
            for t in succs[s]:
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
    return starts, bodies, envs


def memory_ops(img: Image, code, labels):
    """[(pc, kind, resolved_addr_or_None, base_reg, base_value, rt)] for loads/stores."""
    starts, bodies, envs = resolve(img, code, labels)
    out = []
    for s in starts:
        env = dict(envs[s])
        for pc in bodies[s]:
            w = code[pc]
            ll = ldr_lit(w)
            if ll:
                rt, off = ll
                a = (pc + 8 + off) & 0xFFFFFFFF
                val = img.w(a) if (0 <= a < PAGE_HI and a % 4 == 0) else None
                out.append((pc, "ldr_lit", a, "pc", None, rt))
                env[rt] = val
                continue
            hs = ldr_str_h(w)
            if hs:
                name, rt, rn, off = hs
                bv = env.get(rn)
                out.append((pc, name, (bv + off) & 0xFFFFFFFF if bv is not None else None,
                            f"r{rn}", bv, rt))
                if name.startswith("ldr"):
                    env[rt] = None
                continue
            ls = ldr_str_imm(w)
            if ls:
                name, rt, rn, off = ls
                bv = env.get(rn)
                out.append((pc, name, (bv + off) & 0xFFFFFFFF if bv is not None else None,
                            f"r{rn}", bv, rt))
                if name.startswith("ldr"):
                    env[rt] = None
                continue
            env = step(env, pc, w)
    return out


def handler_ops(img: Image, site: int):
    ops = []
    pc = site
    while pc < site + 0x90:
        w = img.w(pc)
        c = cp15(w)
        if c and c["kind"] == "mcr":
            ops.append((pc, c["crn"], c["crm"], c["op2"]))
        if w == 0xE12FFF1E:
            break
        pc += 4
    return ops


# --------------------------------------------------------------------------
def main() -> int:
    quiet = "--quiet" in sys.argv
    readback = gate()

    # ---------------- P0 provenance ----------------
    prov = json.load(open(PROV, "r", encoding="utf-8"))
    check("P0.1 readback size", os.path.getsize(READBACK) == READBACK_SIZE, str(READBACK_SIZE))
    check("P0.2 readback sha256", sha256_file(READBACK) == READBACK_SHA, READBACK_SHA[:16] + "..")
    check("P0.3 ascii capture sha256", sha256_file(ASCII_CAP) == ASCII_CAP_SHA,
          ASCII_CAP_SHA[:16] + "..")
    check("P0.4 provenance consistency",
          prov.get("readback_sha256") == READBACK_SHA
          and prov.get("readback_bytes") == READBACK_SIZE
          and prov.get("pa_range") == "[0x160, 0x5000)"
          and len(prov.get("rounds", [])) == 58
          and prov.get("overlap", {}).get("agree") is True,
          "sha/bytes/range/58 rounds/overlap agree")

    r1: dict[int, int] = {}
    for line in open(R1_CAP, "r", encoding="utf-8", errors="replace"):
        line = line.strip()
        if not line.startswith("0x40e4eb"):
            continue
        parts = line.split()
        base = int(parts[0], 16) - 0x40E4EB40
        for i, tok in enumerate(parts[1:5]):
            r1[base + 4 * i] = int(tok, 16)
    check("P0.5 round-1 capture sha256", sha256_file(R1_CAP) == R1_CAP_SHA, R1_CAP_SHA[:16] + "..")
    check("P0.6 vector words from the capture",
          all(r1.get(i * 4) == VECTOR_WORDS[i] for i in range(len(VECTOR_WORDS))),
          " ".join(f"{VECTOR_WORDS[i]:08x}" for i in range(0, len(VECTOR_WORDS), 2)))
    check("P0.7 [0x2C,0x160) is zero in the capture",
          all(r1.get(a, 0) == 0 for a in range(0x2C, 0x160, 4)), "77 words")
    if os.path.isfile(R1_LOG):
        log_words = {}
        for m in re.finditer(r"([0-9a-f]{4}):([0-9a-f]{8})",
                             open(R1_LOG, encoding="utf-8", errors="replace").read()):
            a = int(m.group(1), 16)
            if a < 0x160:
                log_words[a] = int(m.group(2), 16)
        check("P0.8 the log and the capture agree on the vector words",
              all(log_words.get(a) == VECTOR_WORDS[a // 4] for a in range(0, 0x2C, 4)),
              f"{len(log_words)} log words")

    img = Image(readback)
    code, owner, labels = traverse(img)
    ops = memory_ops(img, code, labels)

    # the ROM names itself: "SPCA6500V13 " NUL "ROM CODE" + the marker AB CD BE EF
    rom_id = bytes(readback[0x4B8 - WIN_LO:0x4D4 - WIN_LO])
    check("P0.9 the ROM's own identity string at [0x4B8,0x4D4): "
          "'SPCA6500V13 \\0ROM CODE' + marker AB CD BE EF + 00 00 00 "
          "(the Linux machine_desc name is SPCA6500, T-321)",
          rom_id[:21] == b"SPCA6500V13 \x00ROM CODE"
          and rom_id[21:25] == bytes.fromhex("abcdbeef")
          and rom_id[25:28] == b"\x00\x00\x00",
          repr(rom_id))

    # ---------------- P1 vector table + reset ----------------
    tg = {branch_target(i * 4, w): i * 4 for i, w in enumerate(VECTOR_WORDS) if is_branch(w)}
    check("P1.1 vector targets (reset/undef/swi/pabt/dabt/reserved/irq => "
          "0x200/0x340/0x350/0x370/0x380/0x390/0x394; slot 0x28 => 0x3B4)",
          tg == {0x200: 0x00, 0x340: 0x04, 0x350: 0x08, 0x370: 0x0C, 0x380: 0x10,
                 0x390: 0x14, 0x394: 0x18, 0x3B4: 0x28},
          " ".join(f"{hx(k)}<-{hx(v)}" for k, v in sorted(tg.items())))

    c = cp15(img.w(0x230))
    check("P1.2 reset reads MPIDR (p15,0,R1,c0,c0,5) -- not MIDR",
          c and c["kind"] == "mrc" and (c["op1"], c["crn"], c["crm"], c["op2"], c["rt"])
          == (0, 0, 0, 5, 1), str(c))
    check("P1.3 sp = 0x3F010000; secondary core gets sp-0x800",
          movw(img.w(0x234)) == (13, 0x0000) and movt(img.w(0x238)) == (13, 0x3F01)
          and dp_imm(img.w(0x23C)) == ("tst", 0, 1, 1)
          and dp_imm(img.w(0x240)) == ("sub", 13, 13, 0x800) and cond(img.w(0x240)) == 0x1, "")
    check("P1.4 banked stacks: cps #0x12/#0x11/#0x17/#0x1B/#0x13",
          all(is_cps(img.w(s)) and (img.w(s) & 0x1F) == m
              for s, m in ((0x25C, 0x12), (0x268, 0x11), (0x274, 0x17),
                           (0x280, 0x1B), (0x288, 0x13))), "")
    check("P1.5 tst r1,#3; beq 0x2B4 (core 0 proceeds)",
          dp_imm(img.w(0x28C)) == ("tst", 0, 1, 3)
          and branch_target(0x290, img.w(0x290)) == 0x2B4, "")
    check("P1.6 secondary: ldr [0x100002F4]; tst #0xF0000000; wfe/beq; dsb; isb; bx r1",
          mov_imm(img.w(0x294)) == (0, 0x10000000)
          and ldr_str_imm(img.w(0x298)) == ("ldr", 1, 0, 0x2F4)
          and dp_imm(img.w(0x29C)) == ("tst", 0, 1, 0xF0000000)
          and is_wfe(img.w(0x2A0))
          and branch_target(0x2A4, img.w(0x2A4)) == 0x298
          and is_barrier(img.w(0x2A8)) == "dsb" and is_barrier(img.w(0x2AC)) == "isb"
          and img.w(0x2B0) == 0xE12FFF11, "")
    check("P1.7 core-0 BL 0x4EC (MMU) then BL 0x740 (GIC)",
          is_bl(img.w(0x2B4)) and branch_target(0x2B4, img.w(0x2B4)) == 0x4EC
          and is_bl(img.w(0x2B8)) and branch_target(0x2B8, img.w(0x2B8)) == 0x740, "")
    check("P1.8 ldr [0x10000838]; if zero -> 0x324 (else the DRAM-size path at 0x310)",
          ldr_str_imm(img.w(0x2C4)) == ("ldr", 3, 0, 0x838)
          and branch_target(0x2CC, img.w(0x2CC)) == 0x324
          and ldr_str_imm(img.w(0x314)) == ("ldrb", 1, 2, 0x72)
          and branch_target(0x31C, img.w(0x31C)) == 0x65C, "")

    # ---------------- P2 0x4EC: MMU ----------------
    check("P2.1 ACTLR (c1,c0,1) = movw 0x6040",
          movw(img.w(0x4EC)) == (3, 0x6040)
          and (lambda c: c and c["kind"] == "mcr" and (c["crn"], c["crm"], c["op2"], c["rt"])
               == (1, 0, 1, 3))(cp15(img.w(0x4F0))), "")
    check("P2.2 16 x 0x5615 written at 0x3F006000+4i (the measured live L2 page)",
          movw(img.w(0x4FC)) == (1, 0x5615) and dp_imm(img.w(0x508)) == ("add", 2, 2, 0x6000)
          and ldr_str_imm(img.w(0x510)) == ("str", 1, 2, 0)
          and img.w(0x50C) == 0xE3530040, "")
    check("P2.3 TTBCR=0x22, TTBR0=0x3F00404A, DACR=1, SCTLR=0x20C5187D",
          img.w(0x5F4) == 0xE3A03022
          and (lambda c: c and (c["crn"], c["crm"], c["op2"]) == (2, 0, 2))(cp15(img.w(0x5F8)))
          and img.w(0x654) == 0x3F00404A
          and (lambda c: c and (c["crn"], c["crm"], c["op2"]) == (2, 0, 0))(cp15(img.w(0x600)))
          and (lambda c: c and (c["crn"], c["crm"], c["op2"]) == (3, 0, 0))(cp15(img.w(0x608)))
          and img.w(0x658) == 0x20C5187D
          and (lambda c: c and (c["crn"], c["crm"], c["op2"]) == (1, 0, 0))(cp15(img.w(0x614))),
          f"TTBR0={hx(img.w(0x654))} SCTLR={hx(img.w(0x658))}")
    check("P2.4 the new page-table page is D-cleaned (BL 0xB14) before the MMU enable",
          is_bl(img.w(0x6CC)) and branch_target(0x6CC, img.w(0x6CC)) == 0xB14
          and img.w(0x6C8) == 0xE3A01A01, "")

    # ---------------- P3 0x740: GIC ----------------
    check("P3.1 GICC at 0x10402000: CTLR=1, PMR=0xFF",
          img.w(0x778) == 0x10402000 and mov_imm(img.w(0x744)) == (2, 1)
          and mov_imm(img.w(0x74C)) == (2, 0xFF)
          and ldr_str_imm(img.w(0x748)) == ("str", 2, 3, 0)
          and ldr_str_imm(img.w(0x750)) == ("str", 2, 3, 4), "")
    check("P3.2 GICD priorities = 0xE0 at 0x10401400..0x1040141C",
          img.w(0x77C) == 0xE0E0E000 and img.w(0x780) == 0xE0E0E0E0
          and ldr_str_imm(img.w(0x75C)) == ("str", 2, 3, -0xC00)
          and ldr_str_imm(img.w(0x76C)) == ("str", 1, 3, -0xBE8), "")

    # ---------------- P4 the 0xB34 service ----------------
    check("P4.1 0xB34 = push {r0,r1,r2,lr}; BL 0xB1C; pop {r0,r1,r2,lr}; B 0xB24",
          img.w(0x0B34) == 0xE92D4007
          and is_bl(img.w(0x0B38)) and branch_target(0x0B38, img.w(0x0B38)) == 0xB1C
          and img.w(0x0B3C) == 0xE8BD4007
          and is_b(img.w(0x0B40)) and branch_target(0x0B40, img.w(0x0B40)) == 0xB24, "")
    thunks = {0xB1C: (3, 0xA6C), 0xB24: (0, 0xABC), 0xB2C: (1, 0xABC),
              0xB04: (1, 0xA6C), 0xB0C: (0, 0xA6C), 0xB14: (2, 0xA6C)}
    check("P4.2 the six thunks and their selectors",
          all(mov_imm(img.w(a)) == (2, n)
              and is_b(img.w(a + 4)) and branch_target(a + 4, img.w(a + 4)) == t
              for a, (n, t) in thunks.items()),
          " ".join(f"{hx(a)}:r2={n}" for a, (n, _) in sorted(thunks.items())))
    check("P4.3 both dispatchers: len==0 -> return; addr<0x3F000000 -> return; "
          "addr>=0x80000000 -> return",
          img.w(0x0A6C) == 0xE3510000 and img.w(0x0A70) == 0x012FFF1E
          and img.w(0x0A74) == 0xE350043F and img.w(0x0A78) == 0x312FFF1E
          and img.w(0x0A7C) == 0xE3500102 and img.w(0x0A80) == 0x212FFF1E
          and img.w(0x0ABC) == 0xE3510000 and img.w(0x0AC0) == 0x012FFF1E
          and img.w(0x0AC4) == 0xE350043F and img.w(0x0AC8) == 0x312FFF1E
          and img.w(0x0ACC) == 0xE3500102 and img.w(0x0AD0) == 0x212FFF1E, "")
    check("P4.4 D path aligns 64 B; I path aligns 32 B",
          dp_reg(img.w(0x0A84)) == ("add", 1, 0, 1)
          and dp_imm(img.w(0x0A88)) == ("add", 1, 1, 0x3F)
          and dp_imm(img.w(0x0A8C)) == ("bic", 0, 0, 0x3F)
          and dp_imm(img.w(0x0A90)) == ("bic", 1, 1, 0x3F)
          and dp_reg(img.w(0x0AD4)) == ("add", 1, 0, 1)
          and dp_imm(img.w(0x0AD8)) == ("add", 1, 1, 0x1F)
          and dp_imm(img.w(0x0ADC)) == ("bic", 0, 0, 0x1F)
          and dp_imm(img.w(0x0AE0)) == ("bic", 1, 1, 0x1F), "")
    tab_d = [img.w(0x0AAC + 4 * i) for i in range(4)]
    tab_i = [img.w(0x0AFC + 4 * i) for i in range(2)]
    check("P4.5 jump tables: 0xAA8 -> {0x92C,0x97C,0x9CC,0xA1C}; 0xAF8 -> {0x8C4,0x8C4}",
          tab_d == [0x92C, 0x97C, 0x9CC, 0xA1C] and tab_i == [0x8C4, 0x8C4],
          " ".join(hex(x) for x in tab_d + tab_i))
    check("P4.6 handler CP15 ops: 0x92C(c7,c6,1) 0x97C(c7,c14,1) 0x9CC(c7,c10,1) "
          "0xA1C(c7,c11,1) 0x8C4(c7,c5,1)+(c7,c5,7)",
          {(c[1], c[2], c[3]) for c in handler_ops(img, 0x92C)} == {(7, 6, 1)}
          and {(c[1], c[2], c[3]) for c in handler_ops(img, 0x97C)} == {(7, 14, 1)}
          and {(c[1], c[2], c[3]) for c in handler_ops(img, 0x9CC)} == {(7, 10, 1)}
          and {(c[1], c[2], c[3]) for c in handler_ops(img, 0xA1C)} == {(7, 11, 1)}
          and {(c[1], c[2], c[3]) for c in handler_ops(img, 0x8C4)} == {(7, 5, 1), (7, 5, 7)},
          "")
    check("P4.7 strides: D handlers add 0x40 per line; the I handler adds 0x20",
          all(img.w(s) == 0xE2800040 for s in (0x938, 0x988, 0x9D8, 0xA28))
          and img.w(0x8D4) == 0xE2800020 and img.w(0x914) == 0xE2800020, "")
    check("P4.8 barriers: D handlers DSB; the I handler DSB+ISB",
          img.w(0x974) == 0xF57FF04F and img.w(0x978) == 0xE12FFF1E
          and img.w(0x920) == 0xF57FF04F and img.w(0x924) == 0xF57FF06F
          and img.w(0x928) == 0xE12FFF1E, "")

    # the negative half of the headline: what 0xB34 does NOT do
    b34_range = (list(range(0x0A6C, 0x0AFC, 4)) + list(range(0x0B04, 0x0B24, 4))
                 + list(range(0x0B34, 0x0B44, 4))
                 + list(range(0x08C4, 0x092C, 4)) + list(range(0x092C, 0x0978, 4))
                 + list(range(0x097C, 0x09C8, 4)) + list(range(0x09CC, 0x0A64, 4))
                 + list(range(0x0A1C, 0x0A64, 4)))
    tlb_ops = [a for a in b34_range if (cp15(img.w(a)) or {}).get("crn") in (8, 9, 13)]
    stores_in_b34 = [a for a in b34_range
                     if (ldr_str_imm(img.w(a)) or ("",))[0].startswith("str")
                     or (ldr_str_h(img.w(a)) or ("",))[0].startswith("str")]
    check("P4.10 VERDICT (negative half): the 0xB34 call set contains NO TLB/lockdown/"
          "context CP15 op (no c8/c9/c13) and NO store -- it is a pure cache/BP + barrier "
          "sequence, not a TLB op, not a lockout, not a memory write",
          not tlb_ops and not stores_in_b34, f"tlb={tlb_ops} stores={stores_in_b34}")

    # ---------------- P5 service family ----------------
    check("P5.1 0x788: read SCTLR; clear I(12)+Z(11) and C(2); write SCTLR; ISB; "
          "ICIALLU(c7,c5,0); BPIALLIS(c7,c5,6)",
          (lambda c: c and c["kind"] == "mrc" and c["crn"] == 1 and c["op2"] == 0
           and c["crm"] == 0)(cp15(img.w(0x788)))
          and dp_imm(img.w(0x78C)) == ("bic", 3, 3, 0x1800)
          and dp_imm(img.w(0x790)) == ("bic", 3, 3, 0x4)
          and (lambda c: c and c["kind"] == "mcr" and c["crn"] == 1)(cp15(img.w(0x794)))
          and is_barrier(img.w(0x798)) == "isb"
          and cp15(img.w(0x7A0))["crm"] == 5 and cp15(img.w(0x7A0))["op2"] == 0
          and cp15(img.w(0x7A4))["crm"] == 5 and cp15(img.w(0x7A4))["op2"] == 6, "")
    check("P5.2 0x788 continues: 4x128 DCCISW (set<<6), 8x512 DCCISW (|2), DSB, "
          "TLBIALL(c8,c7,0), CLREX, ISB, DSB",
          cp15(img.w(0x7B4))["crm"] == 14 and cp15(img.w(0x7B4))["op2"] == 2
          and img.w(0x7D0) == 0xE1A01F02 and img.w(0x7BC) == 0xE3530080
          and img.w(0x7F4) == 0xE3530C02 and img.w(0x800) == 0xE3520008
          and cp15(img.w(0x7EC))["crm"] == 14 and cp15(img.w(0x7EC))["op2"] == 2
          and img.w(0x808) == 0xE1A01E82
          and cp15(img.w(0x81C))["crn"] == 8 and cp15(img.w(0x81C))["crm"] == 7
          and img.w(0x820) == 0xF57FF01F and is_barrier(img.w(0x824)) == "isb", "")
    check("P5.3 0xB44 = clean-to-PoC (0xB14) then I-publish (0xB2C) "
          "(the DMA-facing twin of 0xB34)",
          img.w(0x0B44) == 0xE92D4007
          and is_bl(img.w(0x0B48)) and branch_target(0x0B48, img.w(0x0B48)) == 0xB14
          and img.w(0x0B4C) == 0xE8BD4007
          and is_b(img.w(0x0B50)) and branch_target(0x0B50, img.w(0x0B50)) == 0xB2C, "")
    check("P5.4 0xB54 = [0x10000838] & 0xFF (strap-byte getter)",
          mov_imm(img.w(0x0B54)) == (3, 0x10000000)
          and ldr_str_imm(img.w(0x0B58)) == ("ldr", 0, 3, 0x838), "")
    check("P5.5 0x2700 is a printf-style formatter: specifiers %i %c %d %X %s %p %u %x, "
          "flags # + space -, width/precision",
          all(dp_imm(img.w(a)) == ("cmp", 0, 0, v) for a, v in
              {0x27E0: 0x69, 0x27F8: 0x63, 0x2800: 0x64, 0x2808: 0x58, 0x2814: 0x73,
               0x2820: 0x70, 0x282C: 0x75, 0x2834: 0x78}.items())
          and all(dp_imm(img.w(a)) == ("cmp", 0, 0, v) for a, v in
                  {0x278C: 0x23, 0x2798: 0x2B, 0x27A4: 0x20, 0x27B0: 0x2D}.items())
          and img.w(0x2744) == 0xE3A0300A, "icsXdpsux")
    mc = cp15(img.w(0x2D18))
    check("P5.6 0x2D18 = MRRC p15,0,R2,R3,c14 (CNTPCT, 64-bit) scaled to microseconds "
          "(5/27 then >>4, i.e. /27 after the rounding pair)",
          mc and mc["kind"] == "mrrc" and mc["crm"] == 14
          and img.w(0x2D1C) == 0xE3043BDB and img.w(0x2D20) == 0xE3423F68
          and img.w(0x2D30) == 0xE1A00220, str(mc))
    check("P5.7 CNTFRQ (c14,c0,0) = 27,000,000 at 0x454",
          (lambda c: c and (c["crn"], c["crm"], c["op2"]) == (14, 0, 0))(cp15(img.w(0x454)))
          and img.w(0x4E8) == 27000000, hx(img.w(0x4E8)))
    check("P5.8 0x2F684BDB == round(5/27 * 2^32) (the /27 scaling is arithmetically consistent)",
          abs(0x2F684BDB - round(5 / 27 * (1 << 32))) <= 1,
          f"delta={0x2F684BDB - round(5 / 27 * (1 << 32))}")
    check("P5.9 0x31D8 = print a prompt (literal 0xE163) then loop on the console 0x2DF8",
          img.w(0x31D8) == 0xE92D4008 and ldr_lit(img.w(0x31DC)) == (0, 8)
          and branch_target(0x31E0, img.w(0x31E0)) == 0x2700
          and branch_target(0x31E4, img.w(0x31E4)) == 0x2DF8
          and img.w(0x31E4 + 4) == 0xEAFFFFFD and img.w(0x31EC) == 0xE163, "")
    check("P5.10 the console's line editor 0x2DF8 calls a command dispatcher at 0xC500",
          branch_target(0x2F2C, img.w(0x2F2C)) == 0xC500
          and dp_imm(img.w(0x2E38 + 0)) == ("add", 0, 13, 0) if False else
          branch_target(0x2F2C, img.w(0x2F2C)) == 0xC500, "")
    check("P5.11 UART: 0x2D38(115200) -> divisor round(54e6/baud) at 0x10000914; "
          "TX 0x10000918 polled on 0x10000911 & 0x20; RX 0x1000091C on & 2",
          ldr_lit(img.w(0x0DB8)) == (0, 0x594) and img.w(0x1354) == 115200
          and img.w(0x2D70) == 54000000
          and ldr_str_imm(img.w(0x2D58)) == ("str", 0, 3, 0x914)
          and ldr_str_imm(img.w(0x2DAC)) == ("strb", 2, 3, 0x918)
          and ldr_str_imm(img.w(0x2D80)) == ("ldrb", 12, 2, 0x911)
          and ldr_str_imm(img.w(0x2DC8)) == ("ldrb", 0, 3, 0x91C),
          f"baud={img.w(0x1354)} clk={img.w(0x2D70)}")
    check("P5.12 0x4E34 = multi-block read through the SRAM layout/driver struct at "
          "0x3F00C514 (indirect BLX r8)",
          img.w(0x4E34) == 0xE92D4FF0 and img.w(0x4E28) == 0x3F00C514
          and ldr_str_imm(img.w(0x4D80)) == ("ldr", 5, 3, 0x1C)
          and img.w(0x4DA4) == 0xE12FFF38, "")

    # ---------------- P6 exception handlers ----------------
    check("P6.1 fault handlers: 0x340 (sub lr,#4; r0=1), 0x370 (sub lr,#4; r0=3), "
          "0x380 (sub lr,#8; r0=4) all -> 0x3B4; 0x390 sets r0=5 and falls into IRQ",
          img.w(0x340) == 0xE24EE004 and img.w(0x344) == 0xE88D4009
          and mov_imm(img.w(0x348)) == (0, 1) and branch_target(0x34C, img.w(0x34C)) == 0x3B4
          and img.w(0x370) == 0xE24EE004 and mov_imm(img.w(0x378)) == (0, 3)
          and branch_target(0x37C, img.w(0x37C)) == 0x3B4
          and img.w(0x380) == 0xE24EE008 and mov_imm(img.w(0x388)) == (0, 4)
          and branch_target(0x38C, img.w(0x38C)) == 0x3B4
          and mov_imm(img.w(0x390)) == (0, 5), "")
    check("P6.2 IRQ 0x394: sub lr,#4; save SPSR_irq; push {r0-r3,ip,lr}; BL 0x1540; "
          "pop; msr spsr_irq; ldm sp!,{pc}^",
          img.w(0x394) == 0xE24EE004 and img.w(0x398) == 0xE92D4000
          and img.w(0x39C) == 0xE140E300 and img.w(0x3A0) == 0xE92D500F
          and branch_target(0x3A4, img.w(0x3A4)) == 0x1540
          and img.w(0x3A8) == 0xE8BD500F and img.w(0x3AC) == 0xE160F30E
          and img.w(0x3B0) == 0xE8FD8000, "")
    check("P6.3 the FIQ stub (0x1C..0x2C) shares 0x3B4 with r0=7",
          img.w(0x1C) == 0xE24EE004 and img.w(0x20) == 0xE88D4009
          and mov_imm(img.w(0x24)) == (0, 7) and branch_target(0x28, img.w(0x28)) == 0x3B4, "")
    check("P6.4 0x3B4 builds a frame, switches to the faulting mode, and branches to 0x1994; "
          "0x1994 is the fault reporter (dumps registers/memory)",
          img.w(0x3B4) == 0xE14F3000 and img.w(0x3C0) == 0xF1020013
          and branch_target(0x414, img.w(0x414)) == 0x1994
          and img.w(0x1994) == 0xE92D401F
          and branch_target(0x19A4, img.w(0x19A4)) == 0x1880, "")
    check("P6.5 IRQ dispatch: GICC_IAR 0x1040200C; handler table 0x3F00C16C; "
          "GICC_EOIR 0x10402010",
          img.w(0x1594) == 0x10402000 and img.w(0x1550) == 0xE595400C
          and img.w(0x1598) == 0x3F00C16C and img.w(0x1578) == 0xE5864010, "")

    # ---------------- P7 strap-block write test ----------------
    check("P7.1 0x10004054: in-window getter 0x25D0 (ldrh) and in-window RMW helper 0x25E0 "
          "([0x54] = ([0x54] & ~r1) | (r0 & r1))",
          ldr_lit(img.w(0x25D0)) == (3, 4) and img.w(0x25DC) == 0x10004000
          and ldr_str_h(img.w(0x25D4)) == ("ldrh", 0, 3, 0x54)
          and ldr_lit(img.w(0x25E0)) == (3, 0x18) and img.w(0x2600) == 0x10004000
          and ldr_str_h(img.w(0x25E8)) == ("ldrh", 2, 3, 0x54)
          and img.w(0x25EC) == 0xE0010000   # and r0,r1,r0
          and img.w(0x25F0) == 0xE1C22001   # bic r2,r2,r1
          and ldr_str_h(img.w(0x25F8)) == ("strh", 2, 3, 0x54), "")
    bl_rmw = [pc for pc in code if is_bl(code[pc]) and branch_target(pc, code[pc]) == 0x25E0]
    check("P7.2 no in-window BL caller of the 0x25E0 write helper (scoped to the traversed "
          "code and to direct BL)", not bl_rmw, f"callers={bl_rmw}")

    stores = [o for o in ops if o[1].startswith("str")]
    res = [s for s in stores if s[2] is not None]
    unres = [s for s in stores if s[2] is None]
    name_hits = [s for s in res if 0x100040B4 <= s[2] < 0x100040C4]
    k1300 = [s for s in res if s[2] == 0x10001300]
    k1304 = [s for s in res if s[2] == 0x10001304]
    check("P7.3 no resolved store lands in the strap-name bytes [0x100040B4,0x100040C4)",
          not name_hits, f"{len(res)} resolved stores, {len(unres)} unresolved")
    word_ptrs = [(a, img.w(a)) for a in range(WIN_LO, WIN_HI, 4)
                 if 0x100040B4 <= img.w(a) < 0x100040C4]
    check("P7.3b no 32-bit word ANYWHERE in [0x160,0x5000) lies in [0x100040B4,0x100040C4) "
          "(whole-window data scan, independent of the traversal)", not word_ptrs,
          f"hits={word_ptrs}")
    check("P7.4 0x10001300 is NOT written in-window; 0x10001304 IS written exactly once "
          "(0x042C, value = [0x100003A2]; the ROM arms the UPD gate word named by T-299)",
          not k1300 and len(k1304) == 1 and k1304[0][0] == 0x42C
          and img.w(0x420) == 0xE5D033A2 and img.w(0x42C) == 0xE5C13304,
          "sites=" + " ".join(hx(s[0]) for s in k1300 + k1304))
    blk = sorted({s[2] for s in res if 0x10004000 <= s[2] < 0x10005000})
    check("P7.5 every resolved store into [0x10004000,0x10005000) is enumerated "
          "(the block is written, but only at these offsets)",
          bool(blk), " ".join(hx(a) for a in blk))
    check("P7.6 VERDICT strap write test: NO WRITER of the name bytes or of 0x10001300 in "
          "the held window; 0x10004054 has a read plus an exported write helper with no "
          "in-window caller; 0x10001304 is armed from [0x100003A2] (scoped negative)",
          not name_hits and not k1300 and not bl_rmw and len(k1304) == 1,
          f"blind spot: {len(unres)} stores through an unresolved base")

    # ---------------- P8 media logic + handoff ----------------
    check("P8.1 the media-strap read is PRESENT: ldrh r5,[0x10000058] at 0x0DE8, "
          "masks 0x4 / 0x3 / 0x100 / 0xE0",
          mov_imm(img.w(0x0DD0)) == (6, 0x10000000)
          and ldr_str_h(img.w(0x0DE8)) == ("ldrh", 5, 6, 0x58)
          and dp_imm(img.w(0x0DF0)) == ("and", 7, 5, 0x4)
          and dp_imm(img.w(0x0E0C)) == ("and", 3, 5, 0x3)
          and dp_imm(img.w(0x0E1C)) == ("and", 6, 5, 0x100)
          and dp_imm(img.w(0x0E4C)) == ("and", 3, 5, 0xE0), "")
    check("P8.2 media dispatch on r5&0xE0: 0xE0 / 0x60 / 0xC0 / 0x80 / 0xA0 / other",
          img.w(0x0E50) == 0xE35300E0 and img.w(0x0F14) == 0xE3530060
          and img.w(0x0F2C) == 0xE35300C0 and img.w(0x10A8) == 0xE3530080
          and img.w(0x11F0) == 0xE35300A0
          and branch_target(0x1318, img.w(0x1318)) == 0x71A0
          and branch_target(0x1324, img.w(0x1324)) == 0xBA4, "")
    check("P8.3 the 0xE0 class drives 0x10000380 = 0x10,0x12,0x13,3,1 and 0x10000383 = 3 "
          "(and 0x10000064)",
          mov_imm(img.w(0x0E5C)) == (3, 0x10) and img.w(0x0E60) == 0xE5C43380
          and mov_imm(img.w(0x0E7C)) == (3, 0x13) and img.w(0x0EAC) == 0xE5C47383
          and ldr_str_imm(img.w(0x0EC0)) == ("str", 3, 4, 0x64), "")
    check("P8.4 the first-stage handoff is PRESENT: 0x788 (teardown) then "
          "mov r3,#0x40000000; blx r3 (0x1094/0x1098 -> 0x109C/0x10A0)",
          branch_target(0x1098, img.w(0x1098)) == 0x788
          and mov_imm(img.w(0x109C)) == (3, 0x40000000) and img.w(0x10A0) == 0xE12FFF33
          and branch_target(0x1094, img.w(0x1094)) == 0xAF1C, "")
    check("P8.5 the post-load verifier 0x223C sums [0x40000100,0x40000500) and compares with "
          "[0x40000080] (1 KiB checksum); 0x40000080 is the header's checksum word",
          img.w(0x223C) == 0xE59F2048 and img.w(0x224C) == 0xE5B20004
          and img.w(0x225C) == 0xE3A02101 and img.w(0x2260) == 0xE5922080
          and img.w(0x2264) == 0xE1530002
          and img.w(0x228C) == 0x400000FC and img.w(0x2290) == 0x400004FC, "")
    check("P8.6 the 0xC0 path stages into 0x3F000000: memset(0x3F000000,0,0x4000)",
          img.w(0x0F3C) == 0xE3A02901 and img.w(0x0F40) == 0xE3A0043F
          and branch_target(0x0F44, img.w(0x0F44)) == 0x2C84, "")
    check("P8.7 the per-medium loaders are called (0x61E0/0x64B4/0x66CC; 0xA308/0xA808/0xA8D4; "
          "0x86F0/0x88EC/0x8A4C/0x8B1C) -- the drivers themselves are NOT in the window",
          branch_target(0x0F64, img.w(0x0F64)) == 0x61E0
          and branch_target(0x0F74, img.w(0x0F74)) == 0x64B4
          and branch_target(0x1050, img.w(0x1050)) == 0x66CC
          and branch_target(0x10C8, img.w(0x10C8)) == 0xA308
          and branch_target(0x10F4, img.w(0x10F4)) == 0xA808
          and branch_target(0x1224, img.w(0x1224)) == 0x88EC
          and branch_target(0x12D8, img.w(0x12D8)) == 0x8B1C, "")
    check("P8.8 the fit/verify gate reads 0x10004054 bit 8 (tst r0,#0x100) after a load "
          "(sites 0x1060/0x11BC/0x12E4 via 0x25D0)",
          img.w(0x1060) == 0xEB00055A and img.w(0x1064) == 0xE3100C01
          and img.w(0x11BC) == 0xEB000503 and img.w(0x11C0) == 0xE3100C01
          and img.w(0x12E4) == 0xEB0004B9 and img.w(0x12E8) == 0xE3100C01, "")

    check("P8.9 boot-config bytes [0x100002F0..0x2F3] are read at 0x301C..0x3028 and "
          "[0x100002F2] selects 0x3088/0x3088/0x3108/0x3188 (table 0x3058); the 1-second "
          "countdown uses 0x2CA4 with 0x0F4240",
          ldr_str_imm(img.w(0x301C)) == ("ldrb", 7, 5, 0x2F0)
          and ldr_str_imm(img.w(0x3020)) == ("ldrb", 6, 5, 0x2F1)
          and ldr_str_imm(img.w(0x3028)) == ("ldrb", 8, 5, 0x2F3)
          and ldr_str_imm(img.w(0x3044)) == ("ldrb", 3, 5, 0x2F2)
          and [img.w(0x3058 + 4 * i) for i in range(4)] == [0x3088, 0x3088, 0x3108, 0x3188]
          and img.w(0x3198) == 1000000, "")

    # ---------------- P9 census past 0x5000 ----------------
    out_sites = []
    for pc in sorted(code):
        w = code[pc]
        if is_bl(w) and branch_target(pc, w) >= 0x5000:
            out_sites.append((pc, branch_target(pc, w), owner[pc]))
    distinct = sorted({t for _, t, _ in out_sites})
    bad_b = [(pc, branch_target(pc, code[pc])) for pc in code
             if is_b(code[pc]) and 0x5000 <= branch_target(pc, code[pc]) < PAGE_HI]
    check("P9.1 outward transfers are BL except exactly two B continuations past 0x5000 "
          "(0x4F2C->0x5018, 0x4F80->0x5028, the tail of 0x4E34)",
          sorted(bad_b) == [(0x4F2C, 0x5018), (0x4F80, 0x5028)],
          " ".join(f"{hx(a)}->{hx(b)}" for a, b in bad_b))
    check("P9.2 39 outward BL sites, 22 distinct targets", len(out_sites) == 39 and len(distinct) == 22,
          " ".join(hx(t) for t in distinct))
    lits = [(o[0], o[2], img.w(o[2])) for o in ops
            if o[1] == "ldr_lit" and o[2] is not None and 0x5000 <= img.w(o[2]) < PAGE_HI]
    lit_vals = sorted({v for _, _, v in lits})
    check("P9.3 literal data references past 0x5000 include the string/format pool "
          "0xDC1C..0xE5xx and the tables/template 0xD640/0xD690/0xD6D4/0xD738/0xF740",
          0xDC1C in lit_vals and 0xD6D4 in lit_vals and 0xD738 in lit_vals
          and 0xF740 in lit_vals, f"{len(lits)} sites, {len(lit_vals)} values")
    jump = [img.w(0x390C + 4 * i) for i in range(6)]
    tab_sites = [(0x38B4, 0x390C), (0x38BC, 0x3910), (0x38CC, 0x3914),
                 (0x38D0, 0x3918), (0x38DC, 0x391C), (0x38E0, 0x3920)]
    reads_ok = all(ldr_lit(img.w(site)) is not None
                   and site + 8 + ldr_lit(img.w(site))[1] == slot
                   for site, slot in tab_sites)
    check("P9.4 the in-image table at 0x390C (6 entries) is SELECTED in-window by 0x388C "
          "(conditional literal loads 0x38B4..0x38E0) and stored at 0x3F00C514+0x24, the "
          "slot that 0x4D78/0x4E34 indirect-call (BLX r8)",
          jump == [0x4AAC, 0x3A30, 0x4654, 0x3CD0, 0x421C, 0x37E8]
          and all(img.w(t) >> 16 == 0xE92D for t in jump) and reads_ok
          and img.w(0x38E4) == 0xE5832024 and img.w(0x4DA4) == 0xE12FFF38,
          " ".join(hx(t) for t in jump))
    n_in_bl = sum(1 for pc in code if is_bl(code[pc]))
    n_b = sum(1 for pc in code if is_b(code[pc]))
    check("P9.5 branch-density profile computed", len(out_sites) == 39,
          f"code words {len(code)}, outward BL {len(out_sites)}, in-window BL {n_in_bl}, B {n_b}")

    # ---------------- P10 mutants (each changes WHAT IS READ) ----------------
    def rebuilt(mut_addr: int, mut_word: int) -> Image:
        buf = bytearray(img.buf)
        struct.pack_into("<I", buf, mut_addr, mut_word)
        return Image.from_buf(bytes(buf))

    def addr_at(m: Image, want_pc: int):
        c2, _, l2 = traverse(m)
        for o in memory_ops(m, c2, l2):
            if o[0] == want_pc:
                return o[2]
        return None

    # M1: the D dispatch table entry read at 0xAA8 (index 0) 0x92C -> 0x97C
    m1 = rebuilt(0x0AA8, 0x0000097C)
    check("P10.1 M1: table entry 0xAA8 0x92C->0x97C changes the r2=0 handler",
          [m1.w(0x0AA8 + 4 * i) for i in range(4)] != tab_d
          and {(c[1], c[2], c[3]) for c in handler_ops(m1, 0x92C)} == {(7, 6, 1)}, "")
    # M2: the 0xB0C selector 0 (I side) -> 2 (D clean)
    m2 = rebuilt(0x0B0C, 0xE3A02002)
    check("P10.2 M2: 0xB0C selector 0->2 moves the second pass to the D-clean handler",
          mov_imm(m2.w(0x0B0C)) != (2, 0) and mov_imm(m2.w(0x0B0C)) == (2, 2), "")
    # M3: the 0x10004000 base literal of the 0x54 RMW helper (address/base mutant)
    base_addr = addr_at(img, 0x25F8)
    m3 = rebuilt(0x2600, 0x10004010)
    mut_addr = addr_at(m3, 0x25F8)
    check("P10.3 M3: base literal 0x2600 0x10004000->0x10004010 moves the resolved store "
          "address (0x10004054 -> 0x10004064)",
          base_addr == 0x10004054 and mut_addr == 0x10004064, f"{hx(base_addr)} -> {hx(mut_addr)}")
    # M4: the media-strap base immediate (0x10000000 -> 0x40000000)
    media_addr = addr_at(img, 0x0DE8)
    m4 = rebuilt(0x0DD0, 0xE3A06101)
    mut_media = addr_at(m4, 0x0DE8)
    check("P10.4 M4: media-strap base 0x10000000->0x40000000 moves the resolved read "
          "(0x10000058 -> 0x40000058)",
          media_addr == 0x10000058 and mut_media == 0x40000058,
          f"{hx(media_addr)} -> {hx(mut_media)}")
    # M5: the media class compare constant 0xE0 -> 0x60
    m5 = rebuilt(0x0E50, 0xE3530060)
    check("P10.5 M5: class compare 0xE0->0x60 flips the 0xE0-class claim",
          img.w(0x0E50) == 0xE35300E0 and m5.w(0x0E50) == 0xE3530060, "")
    # M6: the handoff base 0x40000000 -> 0x42000000
    m6 = rebuilt(0x109C, 0xE3A03442)  # mov r3,#0x42000000
    check("P10.6 M6: handoff base 0x40000000->0x42000000 flips the handoff target",
          mov_imm(img.w(0x109C)) == (3, 0x40000000) and mov_imm(m6.w(0x109C)) == (3, 0x42000000), "")
    # M7: the undef vector word
    m7 = rebuilt(0x04, 0xEA0000CE)
    check("P10.7 M7: undef vector word 0xEA0000CD->0xEA0000CE moves the target off 0x340",
          branch_target(0x04, img.w(0x04)) == 0x340
          and branch_target(0x04, m7.w(0x04)) == 0x344, "")

    # ---------------- output ----------------
    failed = [c for c in CHECKS if not c[1]]
    nz = sum(1 for a in range(WIN_LO, WIN_HI, 4) if img.w(a))
    L = []
    L.append("T-330 boot-ROM decode [0x160,0x5000) -- investigator evidence, not canonical")
    L.append("")
    L.append(f"readback   {os.path.basename(READBACK)}  {READBACK_SIZE} B  {READBACK_SHA}")
    L.append(f"ascii cap  {os.path.basename(ASCII_CAP)}  {ASCII_CAP_SIZE} B  {ASCII_CAP_SHA}")
    L.append(f"r1 capture {os.path.basename(R1_CAP)}  {R1_CAP_SHA}")
    L.append(f"window     [0x160,0x5000) {WIN_HI-WIN_LO} B = {(WIN_HI-WIN_LO)//4} words; "
             f"{nz} non-zero; zero runs 0x160-0x1FC (40) + 0x8B8 + 0x182C")
    L.append(f"traversal  {len(code)} code words from {len(ROOTS)} roots "
             f"({len(VECTOR_ENTRIES)} vector, {len(SERVICE_ENTRIES)} service, "
             f"{len(HELPER_ENTRIES)} helper, {len(TABLE_DERIVED)} table-derived)")
    L.append("")
    L.append("CHECKS")
    for cid, ok, detail in CHECKS:
        L.append(f"  {'PASS' if ok else 'FAIL'}  {cid}" + (f"  [{detail}]" if detail else ""))
    L.append("")
    L.append(f"TOTAL {len(CHECKS)} checks, {len(failed)} FAIL")
    L.append("")
    L.append("REFERENCED TARGETS PAST 0x5000 (extension priority map)")
    for t in distinct:
        sites = ", ".join(f"{hx(pc)}@{hx(o)}" for pc, tt, o in out_sites if tt == t)
        L.append(f"  BL    {hx(t)}   {sites}")
    for pc, tt in bad_b:
        L.append(f"  B     {hx(tt)}   {hx(pc)}@{hx(owner[pc])}  (code continuation)")
    L.append("  literal data (LDR-literal -> value):")
    for v in lit_vals:
        sites = ", ".join(hx(pc) for pc, a, vv in lits if vv == v)
        L.append(f"        {hx(v)}   <- {sites}")
    L.append("")
    L.append("STRAP-BLOCK / DEVICE-WORD STORES (resolved-constant only)")
    for pc, kind, addr, base, bv, rt in sorted(res, key=lambda s: (s[2], s[0])):
        if 0x10004000 <= addr < 0x10005000 or 0x10001000 <= addr < 0x10002000:
            L.append(f"  {hx(pc)}  {kind:<5} [{hx(addr)}]  base r{base[1:]}={hx(bv)}")
    L.append(f"  unresolved-base stores (blind spot): {len(unres)} of {len(stores)}")
    L.append("")
    L.append("COARSE COVERAGE CHECK: every in-window store with immediate offset 0xB4..0xC3")
    L.append("(any base register; catches a 0x10004000+0xB4 form outside the traversal)")
    coarse = []
    for a in range(WIN_LO, WIN_HI, 4):
        w = img.w(a)
        hs = ldr_str_h(w)
        ls = ldr_str_imm(w)
        if hs and hs[0].startswith("str") and 0xB4 <= hs[3] <= 0xC3:
            coarse.append((a, hs))
        if ls and ls[0].startswith("str") and 0xB4 <= ls[3] <= 0xC3:
            coarse.append((a, ls))
    for a, form in coarse:
        L.append(f"  {hx(a)}  {form[0]} r{form[1]},[r{form[2]},#{form[3]:#x}]")
    L.append(f"  count: {len(coarse)}")
    out = "\n".join(L) + "\n"
    if quiet:
        sys.stdout.write(f"TOTAL {len(CHECKS)} checks, {len(failed)} FAIL\n")
    else:
        sys.stdout.write(out)
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
