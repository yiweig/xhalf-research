#!/usr/bin/env python3
"""T-333 (XHF-559) -- independent validation of T-330 (XHF-556).

Static, offline, read-only. Validates the sealed investigator report
research/disassembly/T-330-bootrom-decode.md (sha a3692c2f...) and its script
scripts/disassembly/t330_bootrom_decode.py (sha 3afd4aad...) against the held
PA-0 readback, with decoders, traversal, constant resolver, CP15 re-assembly
(clang) and cross-checks (capstone) written independently of the analyst's.

Inputs (hash-pinned; a mismatch exits 2 before any content check):
  firmware/extracted/t326-pa0-readback-2026-12-05.bin  (20,128 B)
  firmware/extracted/t326-pa0-tail-2026-12-05.txt      (82,339 B)
  research/captures/cprime-round1-capture-2026-12-02.txt
  research/disassembly/T-330-bootrom-decode.md
  scripts/disassembly/t330_bootrom_decode.py

Exit codes: 0 all checks pass; 1 a content check failed; 2 a pin failed.
Usage: python3 -I tests/t333-validation.py
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

READBACK = os.path.join(ROOT, "firmware/extracted/t326-pa0-readback-2026-12-05.bin")
READBACK_SHA = "cc959fe0cc48e2f3786f34b4dd55907d99c9312e8457da747189a257a5992fdf"
READBACK_SIZE = 20128

ASCII_CAP = os.path.join(ROOT, "firmware/extracted/t326-pa0-tail-2026-12-05.txt")
ASCII_CAP_SHA = "b7f95e66b1f4da9aa7fb333e85b7be26c0e1d460f7fbacab2f7edfb039985832"
ASCII_CAP_SIZE = 82339

R1_CAP = os.path.join(ROOT, "research/captures/cprime-round1-capture-2026-12-02.txt")
R1_CAP_SHA = "7ab1fc43c85203e6bfaa8635041285e63150fe5809100aa5a7dc2f4230c87efd"
R1_LOG = os.path.join(ROOT, "research/captures/cprime-round1-2026-12-02.log")

PROV = os.path.join(ROOT, "research/disassembly/T-326-readback-provenance.json")
REPORT = os.path.join(ROOT, "research/disassembly/T-330-bootrom-decode.md")
REPORT_SHA = "a3692c2f475805324e8565f4243cd2c2cdee3ae77ef4965d35159dda354c5c0d"
ASCRIPT = os.path.join(ROOT, "scripts/disassembly/t330_bootrom_decode.py")
ASCRIPT_SHA = "3afd4aad5c6f97f44246b0db39a4668cd87e8715e6134af05f75fba4f17e0c1a"
ASCRIPT_OUT_SHA = "717fcf1a5aca3fca8ac8dc3618b8608d24083458edc7b31c14a6065f21e3864d"

WIN_LO = 0x160
WIN_HI = 0x5000
PAGE_HI = 0x10000

CHECKS: list[tuple[str, bool, str]] = []


def check(cid: str, ok: bool, detail: str = "") -> bool:
    CHECKS.append((cid, bool(ok), detail))
    return bool(ok)


def hx(v: int) -> str:
    return f"{v:#06x}" if v < 0x100000 else f"{v:#010x}"


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def gate() -> bytes:
    problems = []
    for path in (READBACK, ASCII_CAP, R1_CAP, REPORT, ASCRIPT):
        if not os.path.isfile(path):
            problems.append(f"MISSING {os.path.relpath(path, ROOT)}")
    if problems:
        print("GATE: " + "; ".join(problems))
        raise SystemExit(2)
    if os.path.getsize(READBACK) != READBACK_SIZE:
        problems.append("readback size mismatch")
    if sha256_file(READBACK) != READBACK_SHA:
        problems.append("readback sha256 mismatch")
    if os.path.getsize(ASCII_CAP) != ASCII_CAP_SIZE:
        problems.append("ascii capture size mismatch")
    if sha256_file(ASCII_CAP) != ASCII_CAP_SHA:
        problems.append("ascii capture sha256 mismatch")
    if sha256_file(R1_CAP) != R1_CAP_SHA:
        problems.append("round-1 capture sha256 mismatch")
    if sha256_file(REPORT) != REPORT_SHA:
        problems.append("analyst report sha256 mismatch")
    if sha256_file(ASCRIPT) != ASCRIPT_SHA:
        problems.append("analyst script sha256 mismatch")
    if problems:
        print("GATE: " + "; ".join(problems))
        raise SystemExit(2)
    with open(READBACK, "rb") as f:
        return f.read()


# --------------------------------------------------------------------------
# independent A32 field decoders (own masks, own names)
# --------------------------------------------------------------------------
def sx(v: int, n: int) -> int:
    v &= (1 << n) - 1
    return v - (1 << n) if v & (1 << (n - 1)) else v


def ror32(v: int, n: int) -> int:
    n &= 31
    return ((v >> n) | ((v << (32 - n)) & 0xFFFFFFFF)) & 0xFFFFFFFF if n else v & 0xFFFFFFFF


def is_bbl(w: int) -> bool:
    return ((w >> 25) & 7) == 5 and (w >> 28) != 0xF


def is_blx(w: int) -> bool:
    return is_bbl(w) and ((w >> 24) & 1) == 1


def b_target(pc: int, w: int) -> int:
    return (pc + 8 + (sx(w & 0xFFFFFF, 24) << 2)) & 0xFFFFFFFF


def cnd(w: int) -> int:
    return w >> 28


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


def dp_imm(w: int):
    if (w >> 26) & 3 != 0 or ((w >> 25) & 1) != 1:
        return None
    op = (w >> 21) & 0xF
    rn = (w >> 16) & 0xF
    rd = (w >> 12) & 0xF
    imm = ror32(w & 0xFF, ((w >> 8) & 0xF) * 2)
    if op in (8, 10):
        return {8: "tst", 10: "cmp"}[op], rd, rn, imm
    name = {0: "and", 1: "eor", 2: "sub", 3: "rsb", 4: "add",
            12: "orr", 14: "bic"}.get(op)
    if name is None:
        return None
    return name, rd, rn, imm


def ldr_lit(w: int):
    if ((w >> 26) & 3) != 1 or ((w >> 25) & 1) != 0 or ((w >> 24) & 1) != 1:
        return None
    if ((w >> 21) & 1) != 0 or ((w >> 20) & 1) != 1 or ((w >> 22) & 1) != 0:
        return None
    if ((w >> 16) & 0xF) != 15:
        return None
    off = w & 0xFFF
    return (w >> 12) & 0xF, (off if (w >> 23) & 1 else -off)


def mem_imm(w: int):
    if ((w >> 26) & 3) != 1 or ((w >> 25) & 1) != 0 or ((w >> 24) & 1) != 1:
        return None
    if ((w >> 21) & 1) != 0 or ((w >> 16) & 0xF) == 15:
        return None
    l = (w >> 20) & 1
    b = (w >> 22) & 1
    off = (w & 0xFFF) * (1 if (w >> 23) & 1 else -1)
    return ("ldr" if l else "str") + ("b" if b else ""), (w >> 12) & 0xF, (w >> 16) & 0xF, off


def mem_h(w: int):
    if ((w >> 25) & 7) != 0 or ((w >> 7) & 1) != 1 or ((w >> 4) & 1) != 1:
        return None
    if ((w >> 22) & 1) != 1 or ((w >> 24) & 1) != 1 or ((w >> 21) & 1) != 0:
        return None
    if ((w >> 16) & 0xF) == 15:
        return None
    l = (w >> 20) & 1
    sh = (w >> 5) & 3
    if sh == 0:
        return None
    imm = (((w >> 8) & 0xF) << 4) | (w & 0xF)
    return ("ldr" if l else "str") + {1: "h", 2: "sb", 3: "sh"}[sh], \
        (w >> 12) & 0xF, (w >> 16) & 0xF, imm * (1 if (w >> 23) & 1 else -1)


def cp15(w: int):
    if (w & 0x0F000010) == 0x0E000010 and (w >> 28) != 0xF:
        return {"kind": "mrc" if (w >> 20) & 1 else "mcr",
                "op1": (w >> 21) & 7, "rt": (w >> 12) & 0xF,
                "crn": (w >> 16) & 0xF, "crm": w & 0xF, "op2": (w >> 5) & 7}
    if (w & 0x0FE00000) == 0x0C400000:
        return {"kind": "mrrc" if (w >> 20) & 1 else "mcrr",
                "op1": (w >> 4) & 0xF, "rt": (w >> 12) & 0xF,
                "rt2": (w >> 16) & 0xF, "crm": w & 0xF}
    return None


def is_term(w: int) -> bool:
    if (w & 0x0FFFFFF0) in (0x012FFF10, 0x012FFF30):  # BX / BLX reg
        return True
    if (w & 0x0FFF0000) == 0x08BD0000 and ((w >> 15) & 1):  # POP {...,pc}
        return True
    if (w & 0x0FEF0FF0) == 0x01A0F000:  # MOV pc, ...
        return True
    if (w & 0x0FF000F0) == 0x01200070:  # BKPT
        return True
    if (((w >> 26) & 3) == 1 and ((w >> 20) & 1)
            and ((w >> 12) & 0xF) == 15 and ((w >> 16) & 0xF) != 15
            and (w & 0x10) == 0 and (w & 0x20) == 0):
        return True  # LDR pc,[Rn,#imm] (single-transfer space only)
    return False


# --------------------------------------------------------------------------
# image + traversal (own)
# --------------------------------------------------------------------------
ROOTS = [0x1C, 0x200, 0x340, 0x350, 0x370, 0x380, 0x390, 0x394, 0x3B4, 0x3E4,
         0x418, 0x788, 0xB24, 0xB34, 0x2700, 0x2D18, 0x31D8, 0x4E34, 0x830,
         0x838, 0x840, 0x848, 0x850, 0x860, 0x8C4, 0x92C, 0x97C, 0x9CC, 0xA1C,
         0x25D0, 0x25E0, 0x37E8, 0x3A30, 0x3CD0, 0x421C, 0x4654, 0x4AAC]


class Img:
    def __init__(self, buf: bytes):
        self.buf = buf

    def w(self, pa: int) -> int:
        return struct.unpack_from("<I", self.buf, pa)[0]


def build_image(readback: bytes, vec: list[int]) -> Img:
    buf = bytearray(PAGE_HI)
    for i, v in enumerate(vec):
        struct.pack_into("<I", buf, i * 4, v)
    buf[WIN_LO:WIN_HI] = readback
    return Img(bytes(buf))


def traverse(img: Img):
    def inwin(pa: int) -> bool:
        return 0x18 <= pa < WIN_HI

    code: set[int] = set()
    work = list(ROOTS)
    while work:
        pc = work.pop()
        while pc not in code and inwin(pc):
            w = img.w(pc)
            if w == 0:
                break
            code.add(pc)
            if is_bbl(w):
                t = b_target(pc, w)
                if inwin(t):
                    work.append(t)
                if is_blx(w) or cnd(w) < 0xE:
                    pc += 4
                    continue
                break
            if is_term(w):
                break
            pc += 4
    return code


# --------------------------------------------------------------------------
# own constant resolver (per-PC fixpoint)
# --------------------------------------------------------------------------
def step_env(env: dict, pc: int, w: int, img: Img) -> dict:
    env = dict(env)
    if is_blx(w):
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
    u = ldr_lit(w)
    if u:
        rt, off = u
        a = (pc + 8 + off) & 0xFFFFFFFF
        env[rt] = img.w(a) if (0 <= a < PAGE_HI and a % 4 == 0) else None
        return env
    d = dp_imm(w)
    if d and d[0]:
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
    if ((w >> 26) & 3) == 0:
        op = (w >> 21) & 0xF
        if op not in (8, 9, 10, 11):
            rd = (w >> 12) & 0xF
            if rd != 15:
                env[rd] = None
        return env
    if ((w >> 26) & 3) == 1 and ((w >> 20) & 1):
        rd = (w >> 12) & 0xF
        if rd != 15:
            env[rd] = None
        return env
    c = cp15(w)
    if c and c["kind"] in ("mrc", "mrrc"):
        env[c["rt"]] = None
        return env
    return env


def mem_addr_at(img: Img, code: set[int], pc: int, entry: dict) -> int | None:
    env = entry.get(pc, {})
    w = img.w(pc)
    for dec in (mem_h, mem_imm):
        r = dec(w)
        if r:
            _, _, rn, off = r
            bv = env.get(rn)
            return (bv + off) & 0xFFFFFFFF if bv is not None else None
    return None


def resolve_all(img: Img, code: set[int]) -> dict[int, dict]:
    def succs(pc: int, w: int) -> set[int]:
        s: set[int] = set()
        if is_bbl(w):
            t = b_target(pc, w)
            if t in code:
                s.add(t)
            if is_blx(w) or cnd(w) < 0xE:
                if pc + 4 in code:
                    s.add(pc + 4)
            return s
        if is_term(w):
            return s
        if pc + 4 in code:
            s.add(pc + 4)
        return s

    def meet(a: dict, b: dict) -> dict:
        return {k: a[k] for k in a if k in b and a[k] == b[k] and a[k] is not None}

    entry: dict[int, dict] = {pc: {} for pc in code}
    for _ in range(100):
        changed = False
        for pc in sorted(code):
            out = step_env(entry.get(pc, {}), pc, img.w(pc), img)
            for t in succs(pc, img.w(pc)):
                old = entry.get(t)
                if old is None:
                    continue
                if not old:
                    merged = {k: v for k, v in out.items() if v is not None}
                else:
                    merged = meet(old, out)
                if merged != old:
                    entry[t] = merged
                    changed = True
        if not changed:
            break
    return entry


def collect_mem(img: Img, code: set[int], entry: dict):
    """(pc, kind, addr|None, rn, base|None, rt) for mem_imm/mem_h ops over code."""
    out = []
    for pc in sorted(code):
        env = entry.get(pc, {})
        w = img.w(pc)
        r = mem_h(w) or mem_imm(w)
        if r:
            name, rt, rn, off = r
            bv = env.get(rn)
            out.append((pc, name, ((bv + off) & 0xFFFFFFFF) if bv is not None else None,
                        rn, bv, rt))
    return out


# --------------------------------------------------------------------------
def main() -> int:
    readback = gate()

    # ---------------- V0 pins / provenance ----------------
    check("V0.1 readback SHA", sha256_file(READBACK) == READBACK_SHA, READBACK_SHA[:16] + "..")
    check("V0.2 ascii capture SHA", sha256_file(ASCII_CAP) == ASCII_CAP_SHA,
          ASCII_CAP_SHA[:16] + "..")
    check("V0.3 round-1 capture SHA", sha256_file(R1_CAP) == R1_CAP_SHA, R1_CAP_SHA[:16] + "..")
    check("V0.4 analyst report/script SHAs",
          sha256_file(REPORT) == REPORT_SHA and sha256_file(ASCRIPT) == ASCRIPT_SHA,
          REPORT_SHA[:16] + ".. / " + ASCRIPT_SHA[:16] + "..")

    prov = json.load(open(PROV, "r", encoding="utf-8"))
    check("V0.5 provenance consistency",
          prov.get("readback_sha256") == READBACK_SHA
          and prov.get("readback_bytes") == READBACK_SIZE
          and prov.get("pa_range") == "[0x160, 0x5000)"
          and len(prov.get("rounds", [])) == 58
          and prov.get("overlap", {}).get("agree") is True,
          "sha/bytes/range/58 rounds/overlap")

    # vector words derived from the round-1 capture (not hardcoded)
    r1: dict[int, int] = {}
    for line in open(R1_CAP, "r", encoding="utf-8", errors="replace"):
        line = line.strip()
        if not line.startswith("0x40e4eb"):
            continue
        parts = line.split()
        base = int(parts[0], 16) - 0x40E4EB40
        for i, tok in enumerate(parts[1:5]):
            if base + 4 * i < 0x160:
                r1[base + 4 * i] = int(tok, 16)
    vec = [r1.get(a, 0) for a in range(0, 0x2C, 4)]
    check("V0.6 vector words from capture (11 words [0,0x2C), zeros [0x2C,0x160))",
          len(vec) == 11 and all(v != 0 for v in vec)
          and all(r1.get(a, 0) == 0 for a in range(0x2C, 0x160, 4)),
          " ".join(f"{v:08x}" for v in vec[:4]) + " ..")
    if os.path.isfile(R1_LOG):
        log_words = {}
        for m2 in re.finditer(r"([0-9a-f]{4}):([0-9a-f]{8})",
                              open(R1_LOG, encoding="utf-8", errors="replace").read()):
            a = int(m2.group(1), 16)
            if a < 0x160:
                log_words[a] = int(m2.group(2), 16)
        check("V0.7 log and capture agree on the vector words",
              all(log_words.get(a) == r1.get(a, 0) for a in range(0, 0x2C, 4)),
              f"{len(log_words)} log words")
    else:
        check("V0.7 log and capture agree on the vector words", False, "round-1 log missing")

    img = build_image(readback, vec)
    code = traverse(img)
    entry = resolve_all(img, code)
    mems = collect_mem(img, code, entry)

    # analyst script re-run (read-only execution of the sealed script)
    try:
        pr = subprocess.run([sys.executable, "-I", ASCRIPT],
                            capture_output=True, text=True, timeout=120)
        ok = (pr.returncode == 0 and "TOTAL 77 checks, 0 FAIL" in pr.stdout
              and hashlib.sha256(pr.stdout.encode()).hexdigest() == ASCRIPT_OUT_SHA)
        check("V0.8 sealed analyst script re-run (77/0, output SHA)",
              ok, f"rc={pr.returncode} outsha={hashlib.sha256(pr.stdout.encode()).hexdigest()[:16]}..")
    except Exception as e:  # noqa: BLE001
        check("V0.8 sealed analyst script re-run (77/0, output SHA)", False, str(e))

    # ---------------- claim 1: the 0xB34 effect ----------------
    check("V1.1 0xB34 = push{r0,r1,r2,lr}; BL 0xB1C; pop; B 0xB24",
          img.w(0xB34) == 0xE92D4007 and is_blx(img.w(0xB38))
          and b_target(0xB38, img.w(0xB38)) == 0xB1C
          and img.w(0xB3C) == 0xE8BD4007 and is_bbl(img.w(0xB40))
          and not is_blx(img.w(0xB40)) and b_target(0xB40, img.w(0xB40)) == 0xB24,
          f"{img.w(0xB34):08x} {img.w(0xB38):08x} {img.w(0xB3C):08x} {img.w(0xB40):08x}")
    thunks = {0xB04: (1, 0xA6C), 0xB0C: (0, 0xA6C), 0xB14: (2, 0xA6C),
              0xB1C: (3, 0xA6C), 0xB24: (0, 0xABC), 0xB2C: (1, 0xABC)}
    check("V1.2 six thunks mov r2,#n; b (0xA6C D-side / 0xABC I-side)",
          all(mov_imm(img.w(a)) == (2, n) and is_bbl(img.w(a + 4))
              and not is_blx(img.w(a + 4)) and b_target(a + 4, img.w(a + 4)) == t
              for a, (n, t) in thunks.items()),
          " ".join(f"{a:#x}:r2={n}" for a, (n, _) in sorted(thunks.items())))
    check("V1.3 0xB44 twin = push; BL 0xB14 (DCCMVAC); pop; B 0xB2C",
          img.w(0xB44) == 0xE92D4007 and is_blx(img.w(0xB48))
          and b_target(0xB48, img.w(0xB48)) == 0xB14
          and img.w(0xB4C) == 0xE8BD4007 and is_bbl(img.w(0xB50))
          and not is_blx(img.w(0xB50)) and b_target(0xB50, img.w(0xB50)) == 0xB2C,
          f"{img.w(0xB48):08x} {img.w(0xB50):08x}")
    check("V1.4 both dispatchers gate len==0 / addr<0x3F000000 / addr>=0x80000000",
          img.w(0xA6C) == 0xE3510000 and img.w(0xA70) == 0x012FFF1E
          and img.w(0xA74) == 0xE350043F and img.w(0xA78) == 0x312FFF1E
          and img.w(0xA7C) == 0xE3500102 and img.w(0xA80) == 0x212FFF1E
          and img.w(0xABC) == 0xE3510000 and img.w(0xAC0) == 0x012FFF1E
          and img.w(0xAC4) == 0xE350043F and img.w(0xAC8) == 0x312FFF1E
          and img.w(0xACC) == 0xE3500102 and img.w(0xAD0) == 0x212FFF1E,
          "cmp r1,#0; bxeq; cmp r0,#0x3F000000; bxlo; cmp r0,#0x80000000; bxhs")
    check("V1.5 D aligns 64 B (add/bic #0x3F), I aligns 32 B (#0x1F)",
          dp_imm(img.w(0xA88)) == ("add", 1, 1, 0x3F) and img.w(0xA84) == 0xE0801001
          and dp_imm(img.w(0xA8C)) == ("bic", 0, 0, 0x3F)
          and dp_imm(img.w(0xA90)) == ("bic", 1, 1, 0x3F)
          and dp_imm(img.w(0xAD8)) == ("add", 1, 1, 0x1F)
          and img.w(0xAD4) == 0xE0801001
          and dp_imm(img.w(0xADC)) == ("bic", 0, 0, 0x1F)
          and dp_imm(img.w(0xAE0)) == ("bic", 1, 1, 0x1F),
          "")
    tab_d = [img.w(0xAAC + 4 * i) for i in range(4)]
    tab_i = [img.w(0xAFC + 4 * i) for i in range(2)]
    check("V1.6 jump tables PC+8: 0xAAC={0x92C,0x97C,0x9CC,0xA1C} 0xAFC={0x8C4,0x8C4}",
          tab_d == [0x92C, 0x97C, 0x9CC, 0xA1C] and tab_i == [0x8C4, 0x8C4]
          and img.w(0xAA4) == 0xE79FF103 and img.w(0xAF4) == 0xE79FF103,
          " ".join(hex(x) for x in tab_d + tab_i))

    def handler_ops(site: int):
        ops = []
        pc = site
        while pc < site + 0x90:
            c = cp15(img.w(pc))
            if c and c["kind"] == "mcr":
                ops.append((c["crn"], c["crm"], c["op2"]))
            if img.w(pc) == 0xE12FFF1E:
                break
            pc += 4
        return ops

    h92c, h97c, h9cc, ha1c, h8c4 = (set(handler_ops(a)) for a in (0x92C, 0x97C, 0x9CC, 0xA1C, 0x8C4))
    check("V1.7 handler CP15 ops DCIMVAC/DCCIMVAC/DCCMVAC/DCCMVAU / ICIMVAU+BPIALL",
          h92c == {(7, 6, 1)} and h97c == {(7, 14, 1)} and h9cc == {(7, 10, 1)}
          and ha1c == {(7, 11, 1)} and h8c4 == {(7, 5, 1), (7, 5, 7)},
          f"{sorted(h92c)} {sorted(h97c)} {sorted(h9cc)} {sorted(ha1c)} {sorted(h8c4)}")
    check("V1.8 strides 0x40 (D) / 0x20 (I); DSB only (D) / DSB+ISB (I); bx lr",
          all(img.w(s) == 0xE2800040 for s in (0x938, 0x988, 0x9D8, 0xA28))
          and all(img.w(s) == 0xE2800020 for s in (0x8D4, 0x914))
          and img.w(0x974) == 0xF57FF04F and img.w(0x978) == 0xE12FFF1E
          and img.w(0x920) == 0xF57FF04F and img.w(0x924) == 0xF57FF06F
          and img.w(0x928) == 0xE12FFF1E,
          "")
    b34_range = (list(range(0xA6C, 0xAFC, 4)) + list(range(0xB04, 0xB24, 4))
                 + list(range(0xB34, 0x0B54, 4))
                 + list(range(0x8C4, 0x92C, 4)) + list(range(0x92C, 0x978, 4))
                 + list(range(0x97C, 0x9C8, 4)) + list(range(0x9CC, 0xA64, 4))
                 + list(range(0xA1C, 0xA64, 4)))
    tlb = [a for a in b34_range if (cp15(img.w(a)) or {}).get("crn") in (8, 9, 13)]
    st = [a for a in b34_range
          if ((mem_imm(img.w(a)) or ("",))[0].startswith("str")
              or (mem_h(img.w(a)) or ("",))[0].startswith("str"))]
    cps = {(c["crn"], c["crm"], c["op2"]) for a in b34_range
           if (c := cp15(img.w(a))) and c["kind"] == "mcr"}
    check("V1.10 negative: NO c8/c9/c13 and NO store in the 0xB34 call set (CP15 set exact)",
          not tlb and not st and cps == {(7, 5, 1), (7, 5, 7), (7, 6, 1), (7, 14, 1), (7, 10, 1), (7, 11, 1)},
          f"tlb={tlb} stores={st} cp15={sorted(cps)}")
    c0 = cp15(img.w(0x230))
    check("V1.11 reset reads MPIDR (c0,c0,5), not MIDR (c0,c0,0)",
          c0 and c0["kind"] == "mrc" and (c0["op1"], c0["crn"], c0["crm"], c0["op2"], c0["rt"])
          == (0, 0, 0, 5, 1), str(c0))

    # clang re-assembly of all 20 CP15 mnemonics (independent assembler)
    want_asm = [
        "mcr p15,0,r0,c7,c5,0", "mcr p15,0,r0,c7,c5,1", "mcr p15,0,r0,c7,c5,7",
        "mcr p15,0,r0,c7,c5,6", "mcr p15,0,r0,c7,c6,1", "mcr p15,0,r0,c7,c10,1",
        "mcr p15,0,r0,c7,c11,1", "mcr p15,0,r0,c7,c14,1", "mcr p15,0,r0,c7,c14,2",
        "mcr p15,0,r0,c8,c7,0",
        "mcr p15,0,r3,c1,c0,0", "mcr p15,0,r3,c1,c0,1", "mcr p15,0,r3,c2,c0,0",
        "mcr p15,0,r3,c2,c0,2", "mcr p15,0,r3,c3,c0,0", "mcr p15,0,r3,c14,c0,0",
        "mrc p15,0,r1,c0,c0,5", "mrc p15,0,r3,c1,c0,0", "mrc p15,0,r3,c2,c0,0",
        "mrrc p15,0,r2,r3,c14",
    ]
    want_key = [("mcr", 0, 7, 5, 0), ("mcr", 0, 7, 5, 1), ("mcr", 0, 7, 5, 7),
                ("mcr", 0, 7, 5, 6), ("mcr", 0, 7, 6, 1), ("mcr", 0, 7, 10, 1),
                ("mcr", 0, 7, 11, 1), ("mcr", 0, 7, 14, 1), ("mcr", 0, 7, 14, 2),
                ("mcr", 0, 8, 7, 0), ("mcr", 0, 1, 0, 0), ("mcr", 0, 1, 0, 1),
                ("mcr", 0, 2, 0, 0), ("mcr", 0, 2, 0, 2), ("mcr", 0, 3, 0, 0),
                ("mcr", 0, 14, 0, 0), ("mrc", 0, 0, 0, 5), ("mrc", 0, 1, 0, 0),
                ("mrc", 0, 2, 0, 0), ("mrrc", 0, 14, 0, 0)]
    img_sites: dict[tuple, tuple[int, int]] = {}
    for a in range(WIN_LO, WIN_HI, 4):
        c = cp15(img.w(a))
        if c is None:
            continue
        if c["kind"] == "mrrc":
            key = ("mrrc", c["op1"], c["crm"], 0, 0)
        else:
            key = (c["kind"], c["op1"], c["crn"], c["crm"], c["op2"])
        if key in want_key and key not in img_sites:
            img_sites[key] = (a, img.w(a))
    try:
        lines = []
        for key, m in zip(want_key, want_asm):
            a2, iw = img_sites[key]
            rt = (iw >> 12) & 0xF
            if key[0] == "mrrc":
                lines.append(" mrrc p15,0,r2,r3,c14")
            else:
                lines.append(" " + re.sub(r"r[013]", f"r{rt}", m))
        with tempfile.TemporaryDirectory() as d:
            s = os.path.join(d, "a.s")
            o = os.path.join(d, "a.o")
            open(s, "w").write(".syntax unified\n.text\n.global _x\n_x:\n" + "\n".join(lines) + "\n")
            r1c = subprocess.run(["clang", "--target=armv7-none-eabi", "-c", s, "-o", o],
                                 capture_output=True, text=True, timeout=60)
            r2c = subprocess.run(["objdump", "-d", o], capture_output=True, text=True, timeout=60)
            if r1c.returncode != 0 or r2c.returncode != 0:
                check("V1.9 clang re-assembly of all 20 CP15 encodings (byte-identical)",
                      False, f"clang={r1c.returncode} objdump={r2c.returncode}")
            else:
                words = [int(m3.group(1), 16) for m3 in
                         (re.match(r"^\s+[0-9a-f]+:\s+([0-9a-f]{8})\s", ln)
                          for ln in r2c.stdout.splitlines()) if m3]
                ok = len(words) == 20 and all(words[i] == img_sites[k][1]
                                               for i, k in enumerate(want_key))
                check("V1.9 clang re-assembly of all 20 CP15 encodings (byte-identical)",
                      bool(ok), f"{sum(1 for i, k in enumerate(want_key) if words[i] == img_sites[k][1])}/20")
    except Exception as e:  # noqa: BLE001
        check("V1.9 clang re-assembly of all 20 CP15 encodings (byte-identical)", False, str(e))

    # ---------------- claim 2: service family ----------------
    check("V2.1 0x788 teardown (SCTLR I/Z/C off; ICIALLU; BPIALLIS; DCCISW; TLBIALL; CLREX)",
          (lambda c: c and c["kind"] == "mrc" and c["crn"] == 1 and c["op2"] == 0
           and c["crm"] == 0)(cp15(img.w(0x788)))
          and img.w(0x78C) == 0xE3C33B06 and img.w(0x790) == 0xE3C33004
          and (lambda c: c and c["kind"] == "mcr" and c["crn"] == 1)(cp15(img.w(0x794)))
          and img.w(0x798) == 0xF57FF06F
          and (cp15(img.w(0x7A0)) or {}) and (cp15(img.w(0x7A0))["crm"], cp15(img.w(0x7A0))["op2"]) == (5, 0)
          and (cp15(img.w(0x7A4)) or {}) and (cp15(img.w(0x7A4))["crm"], cp15(img.w(0x7A4))["op2"]) == (5, 6)
          and (cp15(img.w(0x7B4)) or {}) and (cp15(img.w(0x7B4))["crm"], cp15(img.w(0x7B4))["op2"]) == (14, 2)
          and (cp15(img.w(0x7EC)) or {}) and (cp15(img.w(0x7EC))["crm"], cp15(img.w(0x7EC))["op2"]) == (14, 2)
          and (cp15(img.w(0x81C)) or {}) and cp15(img.w(0x81C))["crn"] == 8
          and img.w(0x820) == 0xF57FF01F,
          "")
    check("V2.2 0x2700 printf formatter specifiers + 59 in-window BL sites",
          all(dp_imm(img.w(a)) == ("cmp", 0, 0, v) for a, v in
              {0x27E0: 0x69, 0x27F8: 0x63, 0x2800: 0x64, 0x2808: 0x58,
               0x2814: 0x73, 0x2820: 0x70, 0x282C: 0x75, 0x2834: 0x78}.items())
          and sum(1 for pc in code if is_blx(img.w(pc)) and b_target(pc, img.w(pc)) == 0x2700) == 59,
          "icsXdpsux @ 0x27E0..0x2834")
    mc = cp15(img.w(0x2D18))
    _lo = movw(img.w(0x2D1C))
    _hi = movt(img.w(0x2D20))
    kconst = ((_lo[1]) | (_hi[1] << 16)) if _lo and _hi else -1

    def us_of(lo: int) -> int:
        prod = (lo * kconst) & 0xFFFFFFFFFFFFFFFF
        hi, lop = (prod >> 32) & 0xFFFFFFFF, prod & 0xFFFFFFFF
        r2 = (lo - hi) & 0xFFFFFFFF
        return (((hi + (r2 >> 1)) & 0xFFFFFFFF) >> 4) & 0xFFFFFFFF

    us_samples = [27, 270, 27000, 27000000, 54000000, 1048576, 16777215]
    check("V2.3 0x2D18 = MRRC CNTPCT (c14) scaled to microseconds (CNTFRQ 27 MHz)",
          mc and mc["kind"] == "mrrc" and mc["crm"] == 14 and mc["op1"] == 0
          and kconst == 0x2F684BDB and abs(kconst - round(5 / 27 * (1 << 32))) <= 1
          and img.w(0x4E8) == 27000000
          and (cp15(img.w(0x454)) or {}).get("crn") == 14
          and all(us_of(v) == round(v / 27) for v in us_samples),
          f"K={kconst:#x} us(27e6)={us_of(27000000)}")
    check("V2.4 0x2D38 UART 115200 from 54 MHz (sdiv divisor; 0x10000910/14/01)",
          img.w(0x2D70) == 54000000 and img.w(0x1354) == 115200
          and ldr_lit(img.w(0xDB8)) == (0, 0x594)
          and (mem_imm(img.w(0x2D58)) or (None,))[0] == "str"
          and mem_imm(img.w(0x2D58))[3] == 0x914
          and mem_imm(img.w(0x2D4C)) is None and mov_imm(img.w(0x2D4C)) == (2, 1),
          f"clk={img.w(0x2D70)} baud={img.w(0x1354)}")
    check("V2.5 0x31D8 drop-to-console (prompt 0xE163; printf; console 0x2DF8 loop)",
          img.w(0x31D8) == 0xE92D4008 and ldr_lit(img.w(0x31DC)) == (0, 8)
          and is_blx(img.w(0x31E0)) and b_target(0x31E0, img.w(0x31E0)) == 0x2700
          and is_blx(img.w(0x31E4)) and b_target(0x31E4, img.w(0x31E4)) == 0x2DF8
          and img.w(0x31EC) == 0x0000E163 and b_target(0x2F2C, img.w(0x2F2C)) == 0xC500,
          "")
    check("V2.6 0x4D78/0x4E34 block read via vtable [0x3F00C514+0x24] (BLX r8)",
          img.w(0x4E34) == 0xE92D4FF0 and img.w(0x4E28) == 0x3F00C514
          and mem_imm(img.w(0x4D80)) == ("ldr", 5, 3, 0x1C)
          and mem_imm(img.w(0x4D84)) == ("ldr", 8, 3, 0x24)
          and img.w(0x4DA4) == 0xE12FFF38,
          "")
    check("V2.7 0x1540 GIC IRQ dispatch (IAR 0x1040200C; table 0x3F00C16C; EOIR 0x10402010)",
          img.w(0x1594) == 0x10402000 and img.w(0x1550) == 0xE595400C
          and img.w(0x1598) == 0x3F00C16C and img.w(0x1578) == 0xE5864010,
          "")
    rom_id = bytes(readback[0x4B8 - WIN_LO:0x4D4 - WIN_LO])
    t321 = ""
    try:
        t321 = open(os.path.join(ROOT, "research/disassembly/T-321-linux-dtb.md"),
                    "r", encoding="utf-8", errors="replace").read()
    except OSError:
        t321 = ""
    check("V2.8 ROM identity 'SPCA6500V13 \\0ROM CODE'+marker AB CD BE EF (T-321 match)",
          rom_id[:21] == b"SPCA6500V13 \x00ROM CODE"
          and rom_id[21:25] == bytes.fromhex("abcdbeef")
          and rom_id[25:28] == b"\x00\x00\x00"
          and "SPCA6500" in t321,
          repr(rom_id))
    check("V2.9 0x4EC MMU table builds (ACTLR 0x6040; TTBCR/TTBR0/DACR; SCTLR; BL 0xB14)",
          movw(img.w(0x4EC)) == (3, 0x6040)
          and img.w(0x5F4) == 0xE3A03022 and img.w(0x654) == 0x3F00404A
          and img.w(0x658) == 0x20C5187D
          and is_blx(img.w(0x6CC)) and b_target(0x6CC, img.w(0x6CC)) == 0xB14,
          f"TTBR0={img.w(0x654):#x} SCTLR={img.w(0x658):#x}")
    check("V2.10 0x740 GIC init (CTLR=1 PMR=0xFF; priorities 0xE0)",
          img.w(0x778) == 0x10402000 and mov_imm(img.w(0x744)) == (2, 1)
          and mov_imm(img.w(0x74C)) == (2, 0xFF)
          and img.w(0x77C) == 0xE0E0E000 and img.w(0x780) == 0xE0E0E0E0,
          "")

    # ---------------- claim 3: strap-block write test ----------------
    name_hits_word = [a for a in range(WIN_LO, WIN_HI, 4)
                      if 0x100040B4 <= img.w(a) < 0x100040C4]
    eq1300_word = [a for a in range(WIN_LO, WIN_HI, 4) if img.w(a) == 0x10001300]
    check("V3.1 whole-window word scan: no word in [0x100040B4,0x100040C4), none == 0x10001300",
          not name_hits_word and not eq1300_word, f"{name_hits_word} {eq1300_word}")
    stores = [o for o in mems if o[1].startswith("str")]
    res = [s for s in stores if s[2] is not None]
    unres = [s for s in stores if s[2] is None]
    name_hits = [s for s in res if 0x100040B4 <= s[2] < 0x100040C4]
    k1300 = [s for s in res if s[2] == 0x10001300]
    k1304 = [s for s in res if s[2] == 0x10001304]
    check("V3.2 own resolved-store scan: 0 name hits; 0 x 0x10001300; 1 x 0x10001304 @0x042C",
          not name_hits and not k1300 and len(k1304) == 1 and k1304[0][0] == 0x42C,
          f"{len(res)} res + {len(unres)} unres of {len(stores)}; 1304@{[hex(s[0]) for s in k1304]}")
    check("V3.3 0x10004054 getter/RMW bodies; 4 callers all tst bit 8; RMW has no caller",
          ldr_lit(img.w(0x25D0)) == (3, 4) and img.w(0x25DC) == 0x10004000
          and mem_h(img.w(0x25D4)) == ("ldrh", 0, 3, 0x54)
          and ldr_lit(img.w(0x25E0)) == (3, 0x18) and img.w(0x2600) == 0x10004000
          and mem_h(img.w(0x25E8)) == ("ldrh", 2, 3, 0x54)
          and mem_h(img.w(0x25F8)) == ("strh", 2, 3, 0x54)
          and sorted(pc for pc in code if is_blx(img.w(pc))
                     and b_target(pc, img.w(pc)) == 0x25D0) == [0x0D1C, 0x1060, 0x11BC, 0x12E4]
          and all(dp_imm(img.w(pc + 4)) == ("tst", 0, 0, 0x100)
                  for pc in (0x0D1C, 0x1060, 0x11BC, 0x12E4))
          and not any(is_blx(img.w(pc)) and b_target(pc, img.w(pc)) == 0x25E0 for pc in code),
          "")
    blk = sorted({s[2] for s in res if 0x10004000 <= s[2] < 0x10005000})
    check("V3.4 resolved [0x10004000,0x10005000) offsets (26) all outside the name bytes",
          blk == [0x10004000, 0x10004010, 0x10004048, 0x10004050, 0x10004054,
                  0x10004060, 0x10004061, 0x10004062, 0x10004063, 0x10004068,
                  0x100040D0, 0x10004120, 0x10004121, 0x10004160, 0x10004164,
                  0x10004165, 0x10004168, 0x1000416C, 0x10004170, 0x10004174,
                  0x100041D0, 0x100041D1, 0x100041E0, 0x100041E1, 0x10004280,
                  0x10004284],
          " ".join(hx(a) for a in blk))
    coarse = []
    for a in range(WIN_LO, WIN_HI, 4):
        for dec in (mem_h, mem_imm):
            r = dec(img.w(a))
            if r and r[0].startswith("str") and 0xB4 <= r[3] <= 0xC3:
                coarse.append((a, r))
    movw_forms = [a for a in range(WIN_LO, WIN_HI, 4)
                  if (movw(img.w(a)) or movt(img.w(a))) is not None
                  and ((movw(img.w(a)) or movt(img.w(a)))[1] & 0xFFFF) in (0x1300, 0x40B4, 0x40C4)]
    check("V3.5 coarse scan: no store with imm offset 0xB4..0xC3 at any base; no 0x10001300 formed",
          not coarse and not movw_forms, f"coarse={len(coarse)} mov={movw_forms}")
    check("V3.6 0x10001304 write at 0x042C from [0x100003A2] (strb; hand flow)",
          mov_imm(img.w(0x418)) == (0, 0x10000000)
          and mem_imm(img.w(0x420)) == ("ldrb", 3, 0, 0x3A2)
          and mem_imm(img.w(0x424)) == ("strb", 1, 0, 0x3A0)
          and dp_imm(img.w(0x428)) == ("add", 1, 0, 0x1000)
          and mem_imm(img.w(0x42C)) == ("strb", 3, 1, 0x304),
          "")

    # ---------------- claim 4: media logic in-window ----------------
    check("V4.1 media-strap read ldrh r5,[0x10000058] at 0x0DE8 (+ &4/&3/&0x100/&0xE0)",
          mov_imm(img.w(0x0DD0)) == (6, 0x10000000)
          and mem_h(img.w(0x0DE8)) == ("ldrh", 5, 6, 0x58)
          and dp_imm(img.w(0x0DF0)) == ("and", 7, 5, 0x4)
          and dp_imm(img.w(0x0E0C)) == ("and", 3, 5, 0x3)
          and dp_imm(img.w(0x0E1C)) == ("and", 6, 5, 0x100)
          and dp_imm(img.w(0x0E4C)) == ("and", 3, 5, 0xE0),
          "")
    check("V4.2 media dispatch compares 0xE0/0x60/0xC0/0x80/0xA0 (+ other -> 0x71A0/0xBA4)",
          img.w(0x0E50) == 0xE35300E0 and img.w(0x0F14) == 0xE3530060
          and img.w(0x0F2C) == 0xE35300C0 and img.w(0x10A8) == 0xE3530080
          and img.w(0x11F0) == 0xE35300A0
          and is_blx(img.w(0x1318)) and b_target(0x1318, img.w(0x1318)) == 0x71A0
          and is_blx(img.w(0x1324)) and b_target(0x1324, img.w(0x1324)) == 0xBA4,
          "")
    check("V4.3 0xE0-class SoC writes 0x10000380 = 0x10/0x12/0x13/3/1, 0x10000383 = 3",
          mov_imm(img.w(0x0E5C)) == (3, 0x10) and img.w(0x0E60) == 0xE5C43380
          and mov_imm(img.w(0x0E7C)) == (3, 0x13) and img.w(0x0EAC) == 0xE5C47383,
          "")
    check("V4.4 staging memset(0x3F000000,0,0x4000) in the 0xC0 path",
          mov_imm(img.w(0x0F3C)) == (2, 0x4000) and mov_imm(img.w(0x0F40)) == (0, 0x3F000000)
          and is_blx(img.w(0x0F44)) and b_target(0x0F44, img.w(0x0F44)) == 0x2C84,
          "")
    check("V4.5 post-load verifier 0x223C sums [0x40000100,0x40000500) vs [0x40000080]",
          img.w(0x223C) == 0xE59F2048 and img.w(0x224C) == 0xE5B20004
          and img.w(0x2260) == 0xE5922080 and img.w(0x2264) == 0xE1530002
          and img.w(0x228C) == 0x400000FC and img.w(0x2290) == 0x400004FC,
          "")
    check("V4.6 handoff 0x788 then mov r3,#0x40000000; blx r3 (0x1098/0x109C/0x10A0)",
          is_blx(img.w(0x1098)) and b_target(0x1098, img.w(0x1098)) == 0x788
          and mov_imm(img.w(0x109C)) == (3, 0x40000000)
          and img.w(0x10A0) == 0xE12FFF33
          and is_blx(img.w(0x1094)) and b_target(0x1094, img.w(0x1094)) == 0xAF1C,
          "")
    check("V4.7 raw-flash layer: 0x3490 engine; 0x3B64 RESET 0xFF/READ-ID 0x90; DB literals",
          img.w(0x3490) == 0xE92D41F0 and mov_imm(img.w(0x3B8C)) == (0, 0xFF)
          and is_blx(img.w(0x3B90)) and b_target(0x3B90, img.w(0x3B90)) == 0x3490
          and mov_imm(img.w(0x3B9C)) == (0, 0x90)
          and is_blx(img.w(0x3BAC)) and b_target(0x3BAC, img.w(0x3BAC)) == 0x3490,
          "")
    check("V4.8 vtable selector 0x388C stores [0x3F00C514+0x24] from table 0x390C",
          img.w(0x3908) == 0x3F00C514 and img.w(0x38E4) == 0xE5832024
          and [img.w(0x390C + 4 * i) for i in range(6)]
          == [0x4AAC, 0x3A30, 0x4654, 0x3CD0, 0x421C, 0x37E8]
          and all(img.w(e) >> 16 == 0xE92D
                  for e in (0x4AAC, 0x3A30, 0x4654, 0x3CD0, 0x421C, 0x37E8)),
          " ".join(f"{img.w(0x390C + 4 * i):#x}" for i in range(6)))

    # ---------------- claim 5: census past 0x5000 ----------------
    check("V5.1 own traversal: 3868 code words; 802 B/BL (315 BL / 487 B)",
          len(code) == 3868 and sum(1 for pc in code if is_bbl(img.w(pc))) == 802
          and sum(1 for pc in code if is_blx(img.w(pc))) == 315,
          f"{len(code)} words")
    out_sites = sorted((pc, b_target(pc, img.w(pc)))
                       for pc in code if is_blx(img.w(pc)) and b_target(pc, img.w(pc)) >= 0x5000)
    expected = {0x5040: [0x0C28, 0x0C64], 0x5208: [0x0D0C, 0x0D40], 0x53EC: [0x0BFC],
                0x6160: [0x100C], 0x61E0: [0x0F64], 0x64B4: [0x0F74, 0x0FAC],
                0x66CC: [0x1050, 0x1084],
                0x71A0: [0x0E40, 0x0F1C, 0x0F34, 0x10B0, 0x11F8, 0x1318],
                0x722C: [0x0F0C], 0x8224: [0x0F08], 0x86F0: [0x1214], 0x88EC: [0x1224],
                0x8A4C: [0x1238, 0x1270], 0x8B1C: [0x12D8, 0x1308],
                0xA308: [0x10C8, 0x10D8], 0xA808: [0x10F4, 0x112C],
                0xA8D4: [0x11B0, 0x11E0], 0xAC14: [0x3018], 0xAEA4: [0x0DC8],
                0xAF00: [0x1330, 0x1340, 0x302C], 0xAF1C: [0x1094, 0x134C],
                0xC500: [0x2F2C]}
    check("V5.2 outward census 39 BL sites / 22 targets (site sets per target exact)",
          len(out_sites) == 39 and all(sorted(pc for pc, t in out_sites if t == tgt)
                                      == sorted(sites) for tgt, sites in expected.items()),
          " ".join(f"{t:#x}x{len(s)}" for t, s in sorted(expected.items())))
    bad_b = sorted((pc, b_target(pc, img.w(pc))) for pc in code
                   if is_bbl(img.w(pc)) and not is_blx(img.w(pc))
                   and 0x5000 <= b_target(pc, img.w(pc)) < PAGE_HI)
    check("V5.3 exactly two B continuations past 0x5000 (0x4F2C->0x5018, 0x4F80->0x5028)",
          bad_b == [(0x4F2C, 0x5018), (0x4F80, 0x5028)],
          " ".join(f"{a:#x}->{b:#x}" for a, b in bad_b))
    lits = [(pc, a, img.w(a)) for pc in sorted(code)
            if (r := ldr_lit(img.w(pc))) is not None
            and 0 <= (a := (pc + 8 + r[1]) & 0xFFFFFFFF) < PAGE_HI and a % 4 == 0
            and 0x5000 <= img.w(a) < PAGE_HI]
    lit_vals = {v for _, _, v in lits}
    check("V5.4 literal past-window refs 100 sites / 92 values (pool 0xDC1C..0xE5xx, DB, template)",
          len(lits) == 100 and len(lit_vals) == 92
          and {0xDC1C, 0xD6D4, 0xD738, 0xF740} <= lit_vals
          and {0xEF3C, 0xF487} <= lit_vals,
          f"{len(lits)} sites {len(lit_vals)} values")
    check("V5.5 density ~1 outward call per 99 code words",
          round(len(code) / len(out_sites)) == 99, f"{len(code)}/{len(out_sites)}={len(code) / len(out_sites):.1f}")
    check("V5.6 UDIV at 0x389C/0x38A8 does not truncate traversal (in code set)",
          0x389C in code and 0x38A8 in code and 0x38E4 in code, "")

    # capstone cross-check of every branch target
    try:
        from capstone import CS_ARCH_ARM, CS_MODE_ARM, Cs
        from capstone.arm import ARM_OP_IMM
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        md.detail = True
        mism = []
        for pc in sorted(code):
            w = img.w(pc)
            if not is_bbl(w):
                continue
            ins = list(md.disasm(struct.pack("<I", w), pc))
            if not ins:
                mism.append((pc, w, "nodis"))
                continue
            base = ins[0].mnemonic
            for suf in ("eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi",
                        "ls", "ge", "lt", "gt", "le", "al", "nv"):
                if base.endswith(suf) and len(base) > len(suf):
                    base = base[:-len(suf)]
                    break
            mine = "bl" if is_blx(w) else "b"
            if base != mine:
                mism.append((pc, w, f"class {base}!={mine}"))
                continue
            ops = ins[0].operands
            if len(ops) != 1 or ops[0].type != ARM_OP_IMM:
                mism.append((pc, w, "noimm"))
                continue
            if ops[0].imm != b_target(pc, w):
                mism.append((pc, w, "target"))
        check("V5.7 capstone re-derivation of all 802 B/BL targets (0 mismatches)",
              not mism, f"{len(mism)} mismatches {mism[:3]}")
    except ImportError:
        check("V5.7 capstone re-derivation of all 802 B/BL targets (0 mismatches)",
              False, "capstone not available")

    # ---------------- claim 6: Failure-F107 read-mutants ----------------
    def rebuilt(patch_addr: int, patch_word: int) -> Img:
        buf2 = bytearray(img.buf)
        struct.pack_into("<I", buf2, patch_addr, patch_word)
        return Img(bytes(buf2))

    # M1: dispatch table entry 0xAAC 0x92C -> 0x97C (what is read changes)
    m1 = rebuilt(0x0AAC, 0x0000097C)
    check("V6.1 M1 table entry flips r2=0 handler (DCIMVAC -> DCCIMVAC)",
          m1.w(0x0AAC) == 0x97C and [img.w(0xAAC + 4 * i) for i in range(4)]
          != [m1.w(0xAAC + 4 * i) for i in range(4)], "")

    # M2: thunk selector 0xB0C 0 -> 2
    m2 = rebuilt(0x0B0C, 0xE3A02002)
    check("V6.2 M2 selector flips I-side to D-clean (0 -> 2)",
          mov_imm(img.w(0x0B0C)) == (2, 0) and mov_imm(m2.w(0x0B0C)) == (2, 2), "")

    # M3: ADDRESS/BASE mutant -- base literal 0x2600 0x10004000 -> 0x10004010;
    # re-resolve the RMW store at 0x25F8 through the full resolver.
    m3 = rebuilt(0x2600, 0x10004010)
    base_addr = mem_addr_at(img, code, 0x25F8, entry)
    entry3 = resolve_all(m3, code)
    mut_addr = mem_addr_at(m3, code, 0x25F8, entry3)
    check("V6.3 M3 base mutant (address/base): resolved store moves 0x10004054 -> 0x10004064",
          base_addr == 0x10004054 and mut_addr == 0x10004064, f"{hx(base_addr)} -> {hx(mut_addr)}")

    # M4: ADDRESS/BASE mutant -- media-strap base 0x0DD0 0x10000000 -> 0x40000000
    m4 = rebuilt(0x0DD0, 0xE3A06101)
    media_addr = mem_addr_at(img, code, 0x0DE8, entry)
    entry4 = resolve_all(m4, code)
    mut_media = mem_addr_at(m4, code, 0x0DE8, entry4)
    check("V6.4 M4 base mutant (address/base): resolved read moves 0x10000058 -> 0x40000058",
          media_addr == 0x10000058 and mut_media == 0x40000058,
          f"{hx(media_addr)} -> {hx(mut_media)}")

    m5 = rebuilt(0x0E50, 0xE3530060)
    check("V6.5 M5 class compare flips 0xE0 -> 0x60",
          img.w(0x0E50) == 0xE35300E0 and m5.w(0x0E50) == 0xE3530060, "")
    m6 = rebuilt(0x109C, 0xE3A03442)
    check("V6.6 M6 handoff base flips 0x40000000 -> 0x42000000",
          mov_imm(img.w(0x109C)) == (3, 0x40000000)
          and mov_imm(m6.w(0x109C)) == (3, 0x42000000), "")
    m7 = rebuilt(0x04, 0xEA0000CE)
    check("V6.7 M7 undef vector flips target 0x340 -> 0x344",
          b_target(0x04, img.w(0x04)) == 0x340
          and b_target(0x04, m7.w(0x04)) == 0x344, "")

    # ---------------- output ----------------
    failed = [c for c in CHECKS if not c[1]]
    L = []
    L.append("T-333 independent validation of T-330 [0x160,0x5000) -- static, offline, read-only")
    L.append("")
    L.append(f"readback   {os.path.basename(READBACK)}  {READBACK_SIZE} B  {READBACK_SHA}")
    L.append(f"ascii cap  {os.path.basename(ASCII_CAP)}  {ASCII_CAP_SIZE} B  {ASCII_CAP_SHA}")
    L.append(f"r1 capture {os.path.basename(R1_CAP)}  {R1_CAP_SHA}")
    L.append(f"analyst    report {REPORT_SHA} script {ASCRIPT_SHA}")
    L.append(f"traversal  {len(code)} code words; stores {len(stores)} "
             f"({len(res)} resolved / {len(unres)} unresolved)")
    L.append("")
    L.append("CHECKS")
    for cid, ok, detail in CHECKS:
        L.append(f"  {'PASS' if ok else 'FAIL'}  {cid}" + (f"  [{detail}]" if detail else ""))
    L.append("")
    L.append(f"TOTAL {len(CHECKS)} checks, {len(failed)} FAIL")
    sys.stdout.write("\n".join(L) + "\n")
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
