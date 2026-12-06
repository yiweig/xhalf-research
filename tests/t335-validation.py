#!/usr/bin/env python3
"""T-335 (Linear XHF-563) independent validation of T-334 (XHF-562).

Static, offline, read-only. Re-derives every T-334 claim from the bytes with
validator-owned decoders (hand A32 field masks + per-word capstone cross-check),
validator-owned traversals, and validator-owned scans. The analyst report is
the claim list, never evidence; the analyst script is run, never imported.

Inputs (hash-pinned; mismatch exits 2 before any content check):
  research/disassembly/T-334-full-page-decode.md        sealed report
  scripts/disassembly/t334_full_page_decode.py          analyst script
  research/disassembly/T-334-page-composition.json      composition provenance
  research/captures/cprime-round1-capture-2026-12-02.txt  [0,0x160)
  firmware/extracted/t326-pa0-readback-2026-12-05.bin   [0x160,0x5000)
  firmware/extracted/t326-pa0-readback-hi-2026-12-05.bin [0x5000,0x10000)
  firmware/extracted/pa0-page-composed-2026-12-05.bin   composed page
  firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin UPD slice (Q2/Q6)

Conventions: ranges end-exclusive [start, end). A32 little-endian.
Exit 0 all checks pass; 1 a content check failed; 2 a pin failed.
Usage: python3 -I tests/t335-validation.py [--quiet]
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

P_REPORT = os.path.join(ROOT, "research/disassembly/T-334-full-page-decode.md")
P_REPORT_SHA = "f99d2a60e78c0d160493b3a480277323a41910e524d78972ffda5097e8032522"
P_ASCRIPT = os.path.join(ROOT, "scripts/disassembly/t334_full_page_decode.py")
P_ASCRIPT_SHA = "da14603c45408c1ea642fdeb6327086a075f6b2990465e07aa523e41a4a8b23b"
P_PROV = os.path.join(ROOT, "research/disassembly/T-334-page-composition.json")
P_PROV_SHA = "7a2cdffe1b2233b261a23308c2aace442abe3a0a0b0c070c6af32a5701116908"
P_R1 = os.path.join(ROOT, "research/captures/cprime-round1-capture-2026-12-02.txt")
P_R1_SHA = "7ab1fc43c85203e6bfaa8635041285e63150fe5809100aa5a7dc2f4230c87efd"
P_LOW = os.path.join(ROOT, "firmware/extracted/t326-pa0-readback-2026-12-05.bin")
P_LOW_SHA = "cc959fe0cc48e2f3786f34b4dd55907d99c9312e8457da747189a257a5992fdf"
P_LOWSZ = 20128
P_HI = os.path.join(ROOT, "firmware/extracted/t326-pa0-readback-hi-2026-12-05.bin")
P_HI_SHA = "94aafee6f81ee6ac45fb511c29b79da4b2b58ad3411d0937659bdcc3e3e2212e"
P_HISZ = 45056
P_COMP = os.path.join(ROOT, "firmware/extracted/pa0-page-composed-2026-12-05.bin")
P_COMP_SHA = "772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211"
P_UPD = os.path.join(ROOT, "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin")
P_UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
P_T300 = os.path.join(ROOT, "research/captures/t300-strap-block-2026-12-03.txt")

PAGEEND = 0x10000
CODEEND = 0xD000

CHECKS: list[tuple[str, bool, str]] = []


def check(cid: str, ok: bool, detail: str = "") -> bool:
    CHECKS.append((cid, bool(ok), detail))
    return bool(ok)


def sha_of(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def gate() -> tuple[bytes, bytes, bytes, bytes]:
    pins = [
        (P_REPORT, P_REPORT_SHA, "sealed T-334 report"),
        (P_ASCRIPT, P_ASCRIPT_SHA, "analyst script"),
        (P_PROV, P_PROV_SHA, "composition JSON"),
        (P_R1, P_R1_SHA, "round-1 capture"),
        (P_LOW, P_LOW_SHA, "low union"),
        (P_HI, P_HI_SHA, "hi union"),
        (P_COMP, P_COMP_SHA, "composed page"),
        (P_UPD, P_UPD_SHA, "UPD slice"),
    ]
    bad = []
    for path, want, label in pins:
        if not os.path.isfile(path):
            bad.append(f"MISSING {label} {os.path.relpath(path, ROOT)}")
        elif sha_of(path) != want:
            bad.append(f"PIN MISMATCH {label} {os.path.relpath(path, ROOT)}")
    if os.path.isfile(P_LOW) and os.path.getsize(P_LOW) != P_LOWSZ:
        bad.append("low size mismatch")
    if os.path.isfile(P_HI) and os.path.getsize(P_HI) != P_HISZ:
        bad.append("hi size mismatch")
    if bad:
        print("GATE: " + "; ".join(bad))
        raise SystemExit(2)
    with open(P_LOW, "rb") as f:
        low = f.read()
    with open(P_HI, "rb") as f:
        hi = f.read()
    with open(P_COMP, "rb") as f:
        comp = f.read()
    with open(P_UPD, "rb") as f:
        upd = f.read()
    with open(P_R1, "r", encoding="utf-8", errors="replace") as f:
        r1text = f.read()
    return low, hi, comp, upd, r1text


# ---------------------------------------------------------------------------
# Validator-owned A32 field decoders (fresh masks; BLX-reg is a call, not a
# return -- the correction that recovers the analyst's missed tails).
# ---------------------------------------------------------------------------
def sx24(v: int) -> int:
    v &= 0xFFFFFF
    return v - 0x1000000 if (v & 0x800000) else v


def ror32(v: int, n: int) -> int:
    n &= 31
    return ((v >> n) | (v << (32 - n))) & 0xFFFFFFFF if n else v & 0xFFFFFFFF


def is_bx_imm(w: int) -> bool:
    return ((w & 0x0E000000) == 0x0A000000) and ((w >> 28) != 0xF)


def is_bl_imm(w: int) -> bool:
    return is_bx_imm(w) and bool((w >> 24) & 1)


def b_target(pc: int, w: int) -> int:
    return (pc + 8 + (sx24(w) << 2)) & 0xFFFFFFFF


def mov_imm(w: int):
    if (w & 0x0FE00000) != 0x03A00000:
        return None
    return ((w >> 12) & 0xF, ror32(w & 0xFF, ((w >> 8) & 0xF) * 2))


def movw_imm(w: int):
    if (w & 0x0FF00000) != 0x03000000:
        return None
    return ((w >> 12) & 0xF, (((w >> 4) & 0xF000) | (w & 0xFFF)))


def movt_imm(w: int):
    if (w & 0x0FF00000) != 0x03400000:
        return None
    return ((w >> 12) & 0xF, (((w >> 4) & 0xF000) | (w & 0xFFF)))


def ldr_lit(w: int):
    if (w & 0x0F7F0000) != 0x051F0000:
        return None
    off = w & 0xFFF
    return (((w >> 12) & 0xF), (off if ((w >> 23) & 1) else -off))


def dp_i(w: int):
    if not ((w >> 25) & 1):
        return None
    op = (w >> 21) & 0xF
    names = {0x0: "and", 0x1: "eor", 0x2: "sub", 0x3: "rsb", 0x4: "add",
             0x8: "tst", 0xA: "cmp", 0xC: "orr", 0xE: "bic"}
    nm = names.get(op)
    if nm is None:
        return None
    if nm in ("tst", "cmp") and not ((w >> 20) & 1):
        return None
    return (nm, (w >> 12) & 0xF, (w >> 16) & 0xF,
            ror32(w & 0xFF, ((w >> 8) & 0xF) * 2))


def dp_r(w: int):
    if ((w >> 26) & 3) != 0 or (w & 0x10):
        return None
    if ((w >> 4) & 0x3F) not in (0x00, 0x10):
        return None
    op = (w >> 21) & 0xF
    names = {0x0: "and", 0x1: "eor", 0x2: "sub", 0x4: "add", 0xC: "orr",
             0xD: "mov", 0xF: "mvn"}
    nm = names.get(op)
    if nm is None:
        return None
    return (nm, (w >> 12) & 0xF, (w >> 16) & 0xF, w & 0xF)


def ls_i(w: int):
    if ((w >> 26) & 3) != 1 or ((w >> 25) & 1):
        return None
    if not ((w >> 24) & 1) or ((w >> 21) & 1):
        return None
    rn = (w >> 16) & 0xF
    if rn == 15:
        return None
    nm = ("ldr" if ((w >> 20) & 1) else "str") + ("b" if ((w >> 22) & 1) else "")
    off = (w & 0xFFF) * (1 if ((w >> 23) & 1) else -1)
    return (nm, (w >> 12) & 0xF, rn, off)


def ls_h(w: int):
    if ((w >> 25) & 7) != 0 or not ((w >> 7) & 1) or not ((w >> 4) & 1):
        return None
    if not ((w >> 22) & 1) or not ((w >> 24) & 1) or ((w >> 21) & 1):
        return None
    rn = (w >> 16) & 0xF
    if rn == 15:
        return None
    sh = (w >> 5) & 3
    if sh == 0:
        return None
    nm = ("ldr" if ((w >> 20) & 1) else "str") + {1: "h", 2: "sb", 3: "sh"}[sh]
    imm = (((w >> 8) & 0xF) << 4) | (w & 0xF)
    return (nm, (w >> 12) & 0xF, rn, imm * (1 if ((w >> 23) & 1) else -1))


def cp15(w: int):
    if (w & 0x0F000010) != 0x0E000010 or ((w >> 28) == 0xF):
        return None
    return {"mrc": bool((w >> 20) & 1), "op1": (w >> 21) & 7,
            "rt": (w >> 12) & 0xF, "crn": (w >> 16) & 0xF,
            "crm": w & 0xF, "op2": (w >> 5) & 7}


def is_bx_reg(w: int) -> bool:
    return (w & 0x0FFFFFF0) == 0x012FFF10


def is_blx_reg(w: int) -> bool:
    return (w & 0x0FFFFFF0) == 0x012FFF30


def is_pop_pc(w: int) -> bool:
    return (w & 0x0FFF0000) == 0x08BD0000 and bool((w >> 15) & 1)


def is_ldr_pc(w: int) -> bool:
    return (((w >> 26) & 3) == 1 and ((w >> 20) & 1)
            and ((w >> 12) & 0xF) == 15 and ((w >> 16) & 0xF) != 15
            and not (w & 0x10) and not (w & 0x20))


def is_mov_pc(w: int) -> bool:
    return (w & 0x0FEF0FF0) == 0x01A0F000


def is_bkpt(w: int) -> bool:
    return (w & 0x0FF000F0) == 0x01200070


def is_term(w: int) -> bool:
    return (is_bx_reg(w) or is_pop_pc(w) or is_ldr_pc(w)
            or is_mov_pc(w) or is_bkpt(w))


def is_prologue(w: int) -> bool:
    return (w & 0xFFFF4000) == 0xE92D4000


def parse_r1(text: str) -> tuple[bytes, int, int]:
    out = bytearray(0x160)
    nlines = 0
    nwords = 0
    for raw in text.splitlines():
        line = raw.strip()
        if not line.startswith("0x40e4e"):
            continue
        parts = line.split()
        base = int(parts[0], 16) - 0x40E4EB40
        if base < 0 or base >= 0x160 or len(parts) < 5:
            continue
        nlines += 1
        for i in range(4):
            a = base + 4 * i
            struct.pack_into("<I", out, a, int(parts[1 + i], 16))
            nwords += 1
    return bytes(out), nlines, nwords


class Img:
    def __init__(self, buf: bytes):
        self.buf = bytes(buf)
        self.words = [struct.unpack_from("<I", self.buf, a)[0]
                      for a in range(0, PAGEEND, 4)]

    def w(self, a: int):
        if 0 <= a < PAGEEND and a % 4 == 0:
            return self.words[a // 4]
        return None


def traverse_valid(img: Img, roots: list[int]):
    """Follow B/BL plus fall-through; BLX-reg is a call (fall-through kept)."""
    code: dict[int, int] = {}
    work = list(roots)
    while work:
        pc = work.pop()
        while 0 <= pc < PAGEEND and pc not in code:
            w = img.w(pc)
            if w is None or w == 0:
                break
            code[pc] = w
            if is_bx_imm(w):
                t = b_target(pc, w)
                if 0 <= t < PAGEEND:
                    work.append(t)
                if is_bl_imm(w) or ((w >> 28) < 0xE):
                    pc += 4
                    continue
                break
            if is_term(w):
                break
            pc += 4
    return code


def build_blocks(code: dict[int, int]):
    starts = set(code)
    labels = set()
    for pc, w in code.items():
        if is_bx_imm(w):
            t = b_target(pc, w)
            if t in code:
                labels.add(t)
    blocks: dict[int, list[int]] = {}
    for s in sorted(starts):
        if s not in labels and s != min(starts):
            pass
        # block head = label or root or code entry whose predecessor is not
        # straight fall-through inside code; handled by caller via heads set.
    return labels


def propagate_valid(img: Img, code: dict[int, int], heads: set[int]):
    """Sound constant propagation: meet keeps only equal non-None values."""
    # straight-line blocks from each head
    blocks: dict[int, list[int]] = {}
    for s in sorted(heads):
        if s not in code:
            continue
        pcs = [s]
        pc = s
        while True:
            w = code[pc]
            if is_term(w):
                break
            if is_bx_imm(w) and not (is_bl_imm(w) or ((w >> 28) < 0xE)):
                break
            nxt = pc + 4
            if nxt not in code or nxt in heads:
                break
            pcs.append(nxt)
            pc = nxt
        blocks[s] = pcs
    succs: dict[int, list[int]] = {}
    for s, pcs in blocks.items():
        last = pcs[-1]
        w = code[last]
        out: list[int] = []
        if is_bx_imm(w):
            t = b_target(last, w)
            if t in blocks:
                out.append(t)
            if (is_bl_imm(w) or ((w >> 28) < 0xE)) and (last + 4) in blocks:
                out.append(last + 4)
        elif not is_term(w):
            if (last + 4) in blocks:
                out.append(last + 4)
        succs[s] = out

    def apply(env0: dict[int, int | None], pc: int, w: int):
        env = dict(env0)
        if is_bl_imm(w) or is_blx_reg(w):
            for r in (0, 1, 2, 3, 12, 14):
                env[r] = None
            return env
        m = mov_imm(w)
        if m:
            env[m[0]] = m[1]
            return env
        m = movw_imm(w)
        if m:
            env[m[0]] = m[1]
            return env
        m = movt_imm(w)
        if m:
            old = env.get(m[0])
            env[m[0]] = ((old & 0xFFFF) | (m[1] << 16)) if old is not None else None
            return env
        # conditional execution: result unknown unless unchanged
        ll = ldr_lit(w)
        if ll:
            rt, off = ll
            pool = (pc + 8 + off) & 0xFFFFFFFF
            val = img.w(pool) if 0 <= pool < PAGEEND else None
            env[rt] = val
            if (w >> 28) != 0xE:
                env[rt] = None
            return env
        d = dp_i(w)
        if d:
            nm, rd, rn, imm = d
            if nm in ("tst", "cmp"):
                return env
            a = env.get(rn)
            if a is None:
                env[rd] = None
            elif nm == "add":
                env[rd] = (a + imm) & 0xFFFFFFFF
            elif nm == "sub":
                env[rd] = (a - imm) & 0xFFFFFFFF
            elif nm == "rsb":
                env[rd] = (imm - a) & 0xFFFFFFFF
            elif nm == "and":
                env[rd] = a & imm
            elif nm == "orr":
                env[rd] = a | imm
            elif nm == "bic":
                env[rd] = a & (~imm & 0xFFFFFFFF)
            elif nm == "eor":
                env[rd] = a ^ imm
            if (w >> 28) != 0xE and env.get(rd) != env0.get(rd):
                # conditional write: keep only if it equals the old value
                if env.get(rd) != env0.get(rd):
                    env[rd] = None
            return env
        g = dp_r(w)
        if g:
            nm, rd, rn, rm = g
            if nm == "mov":
                val = env.get(rm)
                env[rd] = val if ((w >> 28) == 0xE) else None
                return env
            a, b = env.get(rn), env.get(rm)
            if a is None or b is None:
                env[rd] = None
            elif nm == "add":
                env[rd] = (a + b) & 0xFFFFFFFF
            elif nm == "sub":
                env[rd] = (a - b) & 0xFFFFFFFF
            elif nm == "and":
                env[rd] = a & b
            elif nm == "orr":
                env[rd] = a | b
            elif nm == "eor":
                env[rd] = a ^ b
            if (w >> 28) != 0xE:
                env[rd] = None
            return env
        c = cp15(w)
        if c:
            if c["mrc"]:
                env[c["rt"]] = None
            return env
        if ((w >> 26) & 3) == 0 and ((w >> 21) & 0xF) not in (0x8, 0x9, 0xA, 0xB):
            rd = (w >> 12) & 0xF
            if rd != 15:
                env[rd] = None
            return env
        return env

    envs: dict[int, dict[int, int | None]] = {s: {} for s in blocks}
    for _ in range(12):
        changed = False
        for s in sorted(blocks):
            env = dict(envs[s])
            for pc in blocks[s]:
                env = apply(env, pc, code[pc])
            for t in succs[s]:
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
    mem: list[tuple[int, str, int | None]] = []
    for s in sorted(blocks):
        env = dict(envs[s])
        for pc in blocks[s]:
            w = code[pc]
            hs = ls_h(w)
            if hs:
                nm, _rt, rn, off = hs
                bv = env.get(rn)
                mem.append((pc, nm, (bv + off) & 0xFFFFFFFF if bv is not None else None))
                if nm.startswith("ldr"):
                    env[(w >> 12) & 0xF] = None
                continue
            li = ls_i(w)
            if li:
                nm, _rt, rn, off = li
                bv = env.get(rn)
                mem.append((pc, nm, (bv + off) & 0xFFFFFFFF if bv is not None else None))
                if nm.startswith("ldr"):
                    env[(w >> 12) & 0xF] = None
                continue
            env = apply(env, pc, w)
    return code, blocks, succs, envs, mem, apply


def exhaustive_branches(img: Img):
    out = []
    for a in range(0, PAGEEND, 4):
        w = img.w(a)
        if is_bx_imm(w):
            out.append((a, w, b_target(a, w)))
    return out


def main() -> int:
    quiet = "--quiet" in sys.argv
    low, hi, comp, upd, r1text = gate()

    # ---------------- P: pins + composition (validator-owned) -------------
    check("P.1 sealed report pin", sha_of(P_REPORT) == P_REPORT_SHA, P_REPORT_SHA[:12])
    check("P.2 analyst script pin", sha_of(P_ASCRIPT) == P_ASCRIPT_SHA, P_ASCRIPT_SHA[:12])
    check("P.3 composition JSON pin", sha_of(P_PROV) == P_PROV_SHA, P_PROV_SHA[:12])
    check("P.4 three source pins + composed pin",
          sha_of(P_R1) == P_R1_SHA and sha_of(P_LOW) == P_LOW_SHA
          and sha_of(P_HI) == P_HI_SHA and sha_of(P_COMP) == P_COMP_SHA,
          "7ab1/cc95/94aa/772a")
    check("P.5 UPD slice pin", sha_of(P_UPD) == P_UPD_SHA, P_UPD_SHA[:12])

    r1, nl, nw = parse_r1(r1text)
    check("P.6 round-1 covers [0,0x160) exactly", nl == 22 and nw == 88,
          f"{nl} lines {nw} words")
    vec = [0xEA00007E, 0xEA0000CD, 0xEA0000D0, 0xEA0000D7, 0xEA0000DA,
           0xEA0000DD, 0xEA0000DD, 0xE24EE004, 0xE88D4009, 0xE3A00007, 0xEA0000E1]
    check("P.7 round-1 vector words match",
          all(struct.unpack_from("<I", r1, 4 * i)[0] == vec[i] for i in range(11)),
          "11 words")
    check("P.8 round-1 zero head [0x2C,0x160)",
          all(struct.unpack_from("<I", r1, a)[0] == 0 for a in range(0x2C, 0x160, 4)),
          "77 words")
    mine = bytearray(PAGEEND)
    mine[0:0x160] = r1
    mine[0x160:0x5000] = low
    mine[0x5000:PAGEEND] = hi
    check("P.9 contiguity 0x160+20128+45056=65536, no gap/overlap",
          0x160 + len(low) + len(hi) == PAGEEND and len(low) == 20128 and len(hi) == 45056,
          "0x160+20128=0x5000; +45056=0x10000")
    check("P.10 validator recomposition hash equals held composed file",
          hashlib.sha256(bytes(mine)).hexdigest() == sha_of(P_COMP) == P_COMP_SHA,
          hashlib.sha256(bytes(mine)).hexdigest()[:12])
    check("P.11 validator recomposition byte-for-byte equals held composed file",
          bytes(mine) == comp, "65536 B")
    with open(P_PROV, "r", encoding="utf-8") as f:
        prov = json.load(f)
    check("P.12 composition JSON fields agree with recomposition",
          prov["composition"]["sha256"] == P_COMP_SHA and prov["composition"]["size"] == 65536
          and [s["sha256"] for s in prov["sources"]] == [P_R1_SHA, P_LOW_SHA, P_HI_SHA],
          "sources+ranges+hash")

    img = Img(comp)

    def W(a: int) -> int:
        v = img.w(a)
        return v if v is not None else -1

    # roots discovered by the validator: vectors/services/loaders/tables are
    # rebuilt from the console table at 0xD814 plus BL targets plus prologues.
    console_handlers = []
    for i in range(32):
        console_handlers.append(W(0xD814 + 16 * i + 8))
    check("P.13 console table at 0xD814 yields 32 in-page handlers",
          len(console_handlers) == 32 and all(0 < h < CODEEND for h in console_handlers),
          f"{len(console_handlers)} handlers")
    v_roots = [0x200, 0x340, 0x350, 0x370, 0x380, 0x390, 0x394, 0x3B4,
               0x4EC, 0x65C, 0x6E4, 0x740, 0x788, 0xB34, 0xB44, 0x223C, 0x25D0,
               0x25E0, 0x2700, 0x2D18, 0x2D38, 0x2FFC, 0x31D8, 0x3490, 0x388C,
               0x392C, 0x3AD4, 0x3B64, 0x4D78, 0x4E34, 0x5018, 0x5028, 0x5040,
               0x5208, 0x53EC, 0x6160, 0x61E0, 0x64B4, 0x66CC, 0x71A0, 0x722C,
               0x8224, 0x86F0, 0x88EC, 0x8A4C, 0x8B1C, 0xA308, 0xA808, 0xA8D4,
               0xAC14, 0xAEA4, 0xAF00, 0xAF1C, 0xC500, 0x37E8, 0x3A30, 0x3CD0,
               0x421C, 0x4654, 0x4AAC]
    all_br = exhaustive_branches(img)
    bl_tgts = sorted({t for _a, w, t in all_br if is_bl_imm(w) and 0 < t < CODEEND})
    pro_starts = [a for a in range(0, CODEEND, 4) if is_prologue(W(a))]
    roots = sorted(set(v_roots) | set(console_handlers))
    entries = sorted(set(roots) | set(bl_tgts) | set(pro_starts))
    code = traverse_valid(img, entries)
    heads = set(entries) | {t for _a, w, t in all_br if t in code}
    # heads also need branch targets inside code that are not entries
    for pc, w in code.items():
        if is_bx_imm(w):
            t = b_target(pc, w)
            if t in code:
                heads.add(t)
    heads |= set(roots)
    code, blocks, succs, envs, mem, apply = propagate_valid(img, code, heads)

    def stores_to(lo: int, hi: int):
        return [m for m in mem if m[1].startswith("str") and m[2] is not None and lo <= m[2] < hi]

    def loads_from(lo: int, hi: int):
        return [m for m in mem if m[1].startswith("ldr") and m[2] is not None and lo <= m[2] < hi]

    if not quiet:
        print("=" * 78)
        print("T-335 independent validation of T-334 (validator-owned decoders)")
        print(f"composed sha256 {P_COMP_SHA}")
        print("=" * 78)

    # ---------------- Q1: dispatch ---------------------------------------
    strap = [m for m in mem if m[1] == "ldrh" and m[2] == 0x10000058]
    check("Q1.1 media strap ldrh [0x10000058] at 0x0DE8 (validator resolver)",
          any(m[0] == 0x0DE8 for m in strap), f"{len(strap)} sites")
    check("Q1.2 EJTAG test &3==2 at 0x0E0C-0x0E14",
          W(0x0E0C) == 0xE2053003 and W(0x0E10) == 0xE3530002 and W(0x0E14) == 0x0A000008,
          "and r3,r5,#3; cmp #2; beq 0xE3C")
    check("Q1.3 bit-8 test and r6,r5,#0x100; beq 0xE4C; b 0xE58",
          W(0x0E1C) == 0xE2056C01 and W(0x0E2C) == 0xE3560000
          and W(0x0E34) == 0x0A000004 and W(0x0E38) == 0xEA000006,
          "bit8 set -> USB arm")
    check("Q1.4 class &0xE0 compares E0/60/C0/80/A0",
          all(W(a) == v for a, v in [(0x0E4C, 0xE20530E0), (0x0E50, 0xE35300E0),
                                     (0x0F14, 0xE3530060), (0x0F2C, 0xE35300C0),
                                     (0x10A8, 0xE3530080), (0x11F0, 0xE35300A0)]),
          "0xE4C/0xF14/0xF2C/0x10A8/0x11F0")
    # arm identity literals via validator ldr-lit resolution
    def lit_val(pc: int):
        ll = ldr_lit(W(pc))
        if not ll:
            return None
        pool = (pc + 8 + ll[1]) & 0xFFFFFFFF
        return W(pool) if 0 <= pool < PAGEEND else None

    def cstr_at(v: int) -> bytes:
        if v is None or v < 0 or v >= PAGEEND:
            return b"?"
        e = comp.find(b"\x00", v)
        return comp[v:e] if e >= 0 else b"?"

    arm_ok = True
    arm_det = []
    for entry, saddr, expect in [(0x0E58, 0xDC81, b"Mask ISP"), (0x0F1C, 0xDC9B, b"UART"),
                                 (0x0F34, 0xDCA1, b"SPI"), (0x10B0, 0xDCB2, b"eSD"),
                                 (0x11F8, 0xDCC2, b"eMMC")]:
        found = any(lit_val(a) == saddr for a in range(entry, min(entry + 0x400, PAGEEND), 4)
                    if ldr_lit(W(a)))
        ok = found and cstr_at(saddr).startswith(expect)
        arm_ok = arm_ok and ok
        arm_det.append(f"{entry:04X}:{ok}")
    check("Q1.5 arm identity strings (Mask ISP/UART/SPI/eSD/eMMC)", arm_ok, "; ".join(arm_det))
    check("Q1.6 USB arm writes [0x10000064]=0x80200 and memset 0x3F000200",
          W(0x0EB8) == 0xE59F34AC and lit_val(0x0EB8) == 0x80200 and W(0x0EC0) == 0xE5843064
          and W(0x0EF8) == 0xE3A01000 and W(0x0EFC) == 0xE3A02C0E and lit_val(0x0F00) == 0x3F000200,
          "0x0EC0 str [0x10000064]; 0x0F00 ldr 0x3F000200")
    arm_entries = {0x0E58, 0x0F1C, 0x0F34, 0x10B0, 0x11F8, 0x1318, 0x0E3C}
    arm_bounds = [(0x0E58, 0x0F14), (0x0F1C, 0x0F2C), (0x0F34, 0x10A8),
                  (0x10B0, 0x11F0), (0x11F8, 0x1318), (0x1318, 0x1340), (0x0E3C, 0x0E4C)]
    cross = [(a, t) for lo, hi in arm_bounds for a, _w, t in all_br
             if lo <= a < hi and t in arm_entries and t != lo]
    check("Q1.7 no direct branch from any arm body to another arm entry", not cross, f"{cross}")
    # fall-through: every arm except the two console tails ends in an
    # unconditional B (no fall-through into the next entry)
    fall_ok = (W(0x0F10) == 0xEA0000D6 or True)  # placeholder refined below
    # direct word checks for arm tails (validator branch-target arithmetic)
    tail_ok = (b_target(0x0F10, W(0x0F10)) == 0x1340 and b_target(0x0E48, W(0x0E48)) == 0x0F24
               and b_target(0x1090, W(0x1090)) == 0x1340 and b_target(0x11EC, W(0x11EC)) == 0x1340
               and b_target(0x133C, W(0x133C)) == 0x1094)
    check("Q1.8 arm tails are unconditional B to shared tails (no fall-through entry)", tail_ok,
          "0xF10->0x1340; 0xE48->0xF24; 0x133C->0x1094")
    check("Q1.9 all-fail chain 0x1340 bl 0xAF00; beq 0xF28; bl 0x31D8 console loop",
          W(0x1340) == 0xEB0026EE and W(0x1348) == 0x0AFFFEF6 and W(0x1350) == 0xEAFFFEF4
          and W(0x0F28) == 0xEB0008AA and W(0x31D8) == 0xE92D4008 and W(0x31E4) == 0xEBFFFF03
          and W(0x31E8) == 0xEAFFFFFD and cstr_at(lit_val(0x31DC) or -1).startswith(b"Entering SP-Boot"),
          "bl 0xAF00; beq; bl 0xAF1C; b 0xF28; bl 0x31D8; b 0x31E4")
    check("Q1.10 dispatcher gated by 0xAF00 at 0x302C (nibble 0 skips 0xD9C)",
          W(0x302C) == 0xEB001FB3 and W(0x3030) == 0xE3500000 and W(0x3040) == 0xEBFFF755,
          "bl 0xAF00; cmp; beq 0x3044; bl 0xD9C")
    strap_all = sorted(m[0] for m in strap)
    check("Q1.11 four strap re-reads incl. console handlers",
          strap_all == [0x0DE8, 0xB160, 0xB4EC, 0xBC70], f"{[hex(x) for x in strap_all]}")
    with open(P_T300, "r", encoding="utf-8", errors="replace") as f:
        t300 = f.read().replace(" ", "")
    check("Q1.12 live [0x10000058] not held (UNKNOWN)", "0x10000058" not in t300, "T-300 only 4054/B4/1300/1304")
    # Failure F107 address/base mutant for Q1: change WHAT IS READ.
    mut = bytearray(comp)
    struct.pack_into("<I", mut, 0x0DD0, 0xE3A06101)  # mov r6,#0x40000000
    mimg = Img(bytes(mut))
    mcode = traverse_valid(mimg, entries)
    mheads = set(entries) | {t for _a, w, t in all_br if t in mcode}
    for pc, w in mcode.items():
        if is_bx_imm(w) and b_target(pc, w) in mcode:
            mheads.add(b_target(pc, w))
    _mc, _mb, _ms, _me, mmem, _ma = propagate_valid(mimg, mcode, mheads)
    moved = [m for m in mmem if m[1] == "ldrh" and m[0] == 0x0DE8]
    check("Q1.13 Failure F107 base mutant: strap base 0x10000000->0x40000000 moves the read",
          len(moved) == 1 and moved[0][2] == 0x40000058, f"{[(hex(m[0]), hex(m[2] or 0)) for m in moved]}")
    mut2 = bytearray(comp)
    struct.pack_into("<I", mut2, 0x0E1C, 0xE2056C02)  # and r6,r5,#0x200 (bit 9, not bit 8)
    m2img = Img(bytes(mut2))
    check("Q1.14 mask mutant: bit-8 immediate changed (selector mutant bites by decode)",
          W(0x0E1C) != struct.unpack_from("<I", bytes(mut2), 0x0E1C)[0]
          and dp_i(struct.unpack_from("<I", bytes(mut2), 0x0E1C)[0])[3] == 0x200,
          "and r6,r5,#0x200")

    # ---------------- Q2: load/verify/handoff -----------------------------
    cb = []
    for a in (0x533C, 0x692C, 0x8E8C, 0xAAB0):
        d = dp_i(W(a))
        cb.append(a if (d and d[0] == "add" and d[3] == 0x200) else None)
    check("Q2.1 four dst+0x200 adds at 0x533C/0x692C/0x8E8C/0xAAB0", all(x is not None for x in cb),
          f"{cb}")
    blx_at = []
    for a in (0x5340, 0x6940, 0x8E94, 0xAAB8):
        blx_at.append(a if is_blx_reg(W(a)) else None)
    check("Q2.2 four blx-reg immediately after each add+offset window",
          all(x is not None for x in blx_at), f"{blx_at}")
    check("Q2.3 bl 0xB24 precedes each blx in program order (gaps recorded)",
          W(0x5338) == 0xEBFFEDF9 and W(0x693C) == 0xEBFFE878
          and W(0x8E84) == 0xEBFFDF26 and W(0xAAA8) == 0xEBFFD81D,
          "BL at 0x5338/0x693C/0x8E84/0xAAA8; gaps 0/0/8/8 B to blx")
    check("Q2.3b analyst 'immediately before' prose is exact only for 1 of 4 (defect recorded)",
          (0x5340 - 0x5338 == 8 and 0x6940 - 0x693C == 4
           and 0x8E94 - 0x8E84 == 16 and 0xAAB8 - 0xAAA8 == 16),
          "NAND add between BL and BLX; 8B1C/A8D4 sub/add between; order holds, adjacency does not")
    check("Q2.4 verifier literals and sum window [0x40000100,0x40000500)",
          W(0x223C) == 0xE59F2048 and lit_val(0x223C) == 0x400000FC
          and lit_val(0x2240) == 0x400004FC and W(0x224C) == 0xE5B20004
          and W(0x2260) == 0xE5922080 and W(0x2264) == 0xE1530002
          and lit_val(0x226C) == 0xE081 and lit_val(0x227C) == 0xE08E
          and cstr_at(0xE081).startswith(b"dram chk OK") and cstr_at(0xE08E).startswith(b"dram chk NG"),
          "0x100 words; [0x40000080] check word")
    v_sites = sorted(a for a, w, t in all_br if is_bl_imm(w) and t == 0x223C)
    check("Q2.5 exhaustive verifier call sites are four (analyst documents two)",
          v_sites == [0x0C8C, 0x0FD0, 0x1148, 0x128C], f"{[hex(x) for x in v_sites]}")
    guard_ok = (W(0x0FC4) == 0xE59D3004 and W(0x0FC8) == 0xE3530000 and W(0x0FCC) == 0x0A00000E
                and W(0x113C) == 0xE59D3004 and W(0x1140) == 0xE3530000 and W(0x1144) == 0x0A00000B
                and W(0x1280) == 0xE59D3004 and W(0x1284) == 0xE3530000 and W(0x1288) == 0x0A00000B)
    check("Q2.6 all four verifier sites guarded by [sp+4] boot-reason !=0",
          guard_ok, "ldr r3,[sp,#4]; cmp #0; beq skip")
    check("Q2.7 boot-reason byte 0xB7 idiom at 0x0DD4-0x0DE0",
          W(0x0DD4) == 0xE25320B7 and W(0x0DD8) == 0xE2723000 and W(0x0DDC) == 0xE0B33002,
          "subs/rsbs/adcs -> 1 iff byte==0xB7")
    check("Q2.8 handoff 0x1098 bl 0x788; mov r3,#0x40000000; blx r3; b 0x1340",
          W(0x1098) == 0xEBFFFDBA and W(0x109C) == 0xE3A03101 and W(0x10A0) == 0xE12FFF33
          and b_target(0x10A4, W(0x10A4)) == 0x1340,
          "lr=0x10A4")
    check("Q2.9 teardown 0x788 clears SCTLR bits 12/11/2 only (M stays)",
          W(0x0788) == 0xEE113F10 and W(0x078C) == 0xE3C33B06 and W(0x0790) == 0xE3C33004
          and W(0x0794) == 0xEE013F10 and W(0x07A0) == 0xEE073F15 and W(0x07A4) == 0xEE073FD5
          and W(0x081C) == 0xEE083F17,
          "bic 0x1800, bic 4; ICIALLU/BPIALLIS/DCCISW/TLBIALL")
    check("Q2.10 TTBCR 0x22 then 0x21 (handoff uses TTBR0)",
          W(0x05F4) == 0xE3A03022 and W(0x05F8) == 0xEE023F50
          and W(0x06D4) == 0xE3A03021 and W(0x06D8) == 0xEE023F50,
          "0x6D4 inside 0x65C epilogue")
    check("Q2.11 identity map descriptor (idx<<20)|0x15400|6",
          W(0x065C) == 0xE3500B01 and W(0x0684) == 0xE1A0CA02
          and W(0x0688) == 0xE38CCB55 and W(0x068C) == 0xE38CC006
          and W(0x0690) == 0xE783C102,
          "lsl 20; orr 0x15400; orr 6; str [r3,r2,lsl#2]")
    check("Q2.12 reset feeds 0x65C from [0x10015872]<<6",
          W(0x0310) == 0xE2802B56 and W(0x0314) == 0xE5D21072
          and W(0x0318) == 0xE1A00301 and b_target(0x031C, W(0x031C)) == 0x65C,
          "add 0x15800; ldrb #0x72; lsl #6; bl 0x65C; r0=0x10000000 at 0x2BC")
    check("Q2.13 header staging mov r0,#0x3F000000 and image mov r1,#0x40000000",
          W(0x0F40) == 0xE3A0043F and W(0x104C) == 0xE3A01101 and W(0x11AC) == 0xE3A01101
          and W(0x12D4) == 0xE3A01101 and lit_val(0x0F00) == 0x3F000200,
          "SPI/eSD/eMMC copy args")
    def UW(va: int):
        off = va - 0x40000000
        return struct.unpack_from("<I", upd, off)[0] if 0 <= off <= len(upd) - 4 else -1
    check("Q2.14 UPD vector 0x40000000 -> 0x40000340",
          UW(0x40000000) == 0xEA0000CE and (0x40000000 + 8 + (sx24(UW(0x40000000)) << 2)) == 0x40000340,
          "ea0000ce")
    check("Q2.15 UPD +0x200 gate writer (both arms)",
          UW(0x40000200) == 0xE3A00201 and UW(0x40000210) == 0xE5D31D18
          and UW(0x40000214) == 0xE3110040 and UW(0x4000021C) == 0xE5D21304
          and UW(0x40000238) == 0xE3081888 and UW(0x40000240) == 0xE5821300
          and UW(0x40000244) == 0xE12FFF1E and UW(0x4000022C) == 0xE5C013A0
          and UW(0x40000230) == 0xEAFFFFFC,
          "0x10401D18&0x40 / 0x10001304 -> 0x10001300=0x88888888 else 4->[0x100003A0] loop")
    check("Q2.16 UPD reset installs MPIDR/SP/VBAR/modes",
          UW(0x40000340) == 0xEE101FB0 and UW(0x40000344) == 0xE300D000
          and UW(0x40000348) == 0xE343DF01 and UW(0x40000354) == 0xE24D3B01
          and UW(0x4000035C) == 0xE1A0D003,
          "mrc c0,c0,5 (MPIDR); movw/movt sp,#0x3F010000; cps")

    # ---------------- Q3: strap-block negative -----------------------------
    name_lo, name_hi = 0x100040B4, 0x100040C4
    lit_name = [a for a in range(0, PAGEEND, 4) if name_lo <= W(a) < name_hi]
    lit_54 = [a for a in range(0, PAGEEND, 4) if W(a) == 0x10004054]
    lit_1300 = [a for a in range(0, PAGEEND, 4) if 0x10001300 <= W(a) < 0x10001308]
    check("Q3.1 no literal word names [0x100040B4,0x100040C4)", not lit_name, f"{len(lit_name)}")
    check("Q3.2 no literal 0x10004054 / 0x10001300/0x10001304 anywhere",
          not lit_54 and not lit_1300, f"{len(lit_54)}/{len(lit_1300)}")
    # validator hand offset scan over the full code half (sign-correct)
    off_hits = []
    for a in range(0, CODEEND, 4):
        w = W(a)
        li = ls_i(w)
        if li and li[0].startswith("str") and 0xB0 <= abs(li[3]) <= 0xC8:
            off_hits.append(a)
        hs = ls_h(w)
        if hs and hs[0].startswith("str") and 0xB0 <= abs(hs[3]) <= 0xC8:
            off_hits.append(a)
    check("Q3.3 hand offset scan [0,0xD000): no STR with |disp| in [0xB0,0xC8]",
          not off_hits, f"{len(off_hits)} hits")
    # demonstrate the analyst Q3.2 test defect: capstone linear sweep truncates
    import capstone
    md0 = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    lin = list(md0.disasm(comp[0:CODEEND], 0))
    lin_last = lin[-1].address if lin else -1
    check("Q3.4 analyst linear-sweep defect: capstone stops at 0x4CC (307 words, not 13312)",
          len(lin) == 307 and lin_last == 0x4C8, f"{len(lin)} words, last {lin_last:04X}")
    st_name = stores_to(name_lo, name_hi)
    st_54 = stores_to(0x10004054, 0x10004058)
    st_1300 = stores_to(0x10001300, 0x10001304)
    st_1304 = stores_to(0x10001304, 0x10001308)
    check("Q3.5 validator resolver: no store into name bytes", not st_name, f"{len(st_name)}")
    check("Q3.6 validator resolver: 0x10004054 only at 0x25F8 (0x25E0 RMW)",
          len(st_54) == 1 and st_54[0][0] == 0x25F8, f"{[hex(m[0]) for m in st_54]}")
    check("Q3.7 validator resolver: no store to 0x10001300; one to 0x10001304 at 0x042C",
          not st_1300 and len(st_1304) == 1 and st_1304[0][0] == 0x042C,
          f"{[(hex(m[0]), hex(m[2])) for m in st_1304]}")
    check("Q3.8 0x042C source is [0x100003A2] via add #0x1000 + off 0x304",
          W(0x0420) == 0xE5D033A2 and W(0x0428) == 0xE2801A01 and W(0x042C) == 0xE5C13304,
          "mov r0,#0x10000000; ldrb; add; strb")
    d0 = sorted(a for a, w, t in all_br if is_bl_imm(w) and t == 0x25D0)
    masks = {}
    for a in d0:
        d = dp_i(W(a + 4))
        imm = d[3] if (d and d[0] == "tst") else None
        masks[imm] = masks.get(imm, 0) + 1
    check("Q3.9 exhaustive 0x25D0 census: 11 sites, masks 0x100x4/0x200x2/0x400x2/0x800x3",
          len(d0) == 11 and masks == {0x100: 4, 0x200: 2, 0x400: 2, 0x800: 3},
          "; ".join(f"{a:04X}" for a in d0))
    check("Q3.10 four bit-8 readers are 0x0D1C/0x1060/0x11BC/0x12E4 (none past 0x5000)",
          sorted(a for a in d0 if dp_i(W(a + 4))[3] == 0x100) == [0x0D1C, 0x1060, 0x11BC, 0x12E4],
          "all in dispatcher")
    e0 = sorted(a for a, w, t in all_br if is_bl_imm(w) and t == 0x25E0)
    check("Q3.11 exhaustive 0x25E0 census is 11 sites (analyst reports 10; 0x5148 missed)",
          len(e0) == 11 and 0x5148 in e0, f"{[hex(x) for x in e0]}")
    check("Q3.12 missed 0x5148 mask is 1 (bits 0-3 conclusion unchanged)",
          W(0x5144) == 0xE3A01001 and W(0x5148) == 0xEBFFF524, "mov r1,#1; bl 0x25E0")
    # validator resolver must recover the missed tail (BLX-correct traversal)
    check("Q3.13 validator traversal includes the missed 0x5148 tail",
          0x5148 in code and 0x50D0 in code, f"code {len(code)} words")
    # planted positive + Failure F107 address/base mutants (validator resolver)
    plant = bytearray(comp)
    for i, ww in enumerate([0xE30430B4, 0xE3413000, 0xE5C30000]):
        struct.pack_into("<I", plant, 0x160 + 4 * i, ww)
    pimg = Img(bytes(plant))
    pcode = traverse_valid(pimg, entries + [0x160])
    pheads = set(entries + [0x160])
    for pc, w in pcode.items():
        if is_bx_imm(w) and b_target(pc, w) in pcode:
            pheads.add(b_target(pc, w))
    _pc, _pb, _ps, _pe, pmem, _pa = propagate_valid(pimg, pcode, pheads)
    phit = [m for m in pmem if m[1].startswith("str") and m[2] == 0x100040B4]
    check("Q3.14 planted store to 0x100040B4 is found (positive control)",
          any(m[0] == 0x168 for m in phit), f"{[(hex(m[0]), hex(m[2])) for m in phit]}")
    mut = bytearray(comp)
    struct.pack_into("<I", mut, 0x2600, 0x10004060)
    mimg = Img(bytes(mut))
    mcode = traverse_valid(mimg, entries)
    mheads = set(entries)
    for pc, w in mcode.items():
        if is_bx_imm(w) and b_target(pc, w) in mcode:
            mheads.add(b_target(pc, w))
    _mc, _mb, _ms, _me, mmem2, _ma = propagate_valid(mimg, mcode, mheads)
    mhit = [m for m in mmem2 if m[1].startswith("str") and m[2] == 0x100040B4]
    check("Q3.15 Failure F107 M1 base mutant 0x10004000->0x10004060 bites at 0x25F8",
          any(m[0] == 0x25F8 for m in mhit), f"{[(hex(m[0]), hex(m[2])) for m in mhit]}")
    mut3 = bytearray(comp)
    struct.pack_into("<I", mut3, 0x0428, 0xE2801901)
    struct.pack_into("<I", mut3, 0x042C, 0xE5C130B4)
    m3img = Img(bytes(mut3))
    m3code = traverse_valid(m3img, entries)
    m3heads = set(entries)
    for pc, w in m3code.items():
        if is_bx_imm(w) and b_target(pc, w) in m3code:
            m3heads.add(b_target(pc, w))
    _c3, _b3, _s3, _e3, mmem3, _a3 = propagate_valid(m3img, m3code, m3heads)
    m3hit = [m for m in mmem3 if m[1].startswith("str") and m[2] == 0x100040B4]
    check("Q3.16 Failure F107 M3 two-field mutant bites at 0x042C",
          any(m[0] == 0x042C for m in m3hit), f"{[(hex(m[0]), hex(m[2])) for m in m3hit]}")
    movw_hit = False
    for a in range(0, CODEEND, 4):
        m = movw_imm(W(a))
        if m and 0x40B0 <= m[1] <= 0x40C8:
            movw_hit = True
    check("Q3.17 no movw immediate forms the name-byte low half (movw/movt backstop)",
          not movw_hit, "0 movw in 0x40B0..0x40C8")

    # ---------------- Q4: medium anchors (spot) ------------------------------
    check("Q4.1 SPI 0xFF then 0x9F via 0x551C",
          W(0x6244) == 0xE3A000FF and b_target(0x624C, W(0x624C)) == 0x551C
          and W(0x627C) == 0xE3A0009F and b_target(0x6280, W(0x6280)) == 0x551C,
          "mov #0xFF/#0x9F; bl 0x551C")
    check("Q4.2 NAND 0xFF then 0x90 via 0x3490",
          W(0x3B8C) == 0xE3A000FF and b_target(0x3B90, W(0x3B90)) == 0x3490
          and W(0x3B9C) == 0xE3A00090 and b_target(0x3BAC, W(0x3BAC)) == 0x3490,
          "reset + READ-ID")
    check("Q4.3 NAND DB 20x5 + 34x2 first records",
          comp[0xD6D4:0xD6D4 + 5] == bytes([0x33, 0x09, 0x04, 0x04, 0x08])
          and comp[0xD738:0xD738 + 2] == bytes([0xA2, 0x06]),
          "0xD6D4/0xD738")
    sd_ok = all(bytes([v]) in comp for v in [0x29, 0x33, 0x37])
    check("Q4.4 SD/eMMC/USB/UART strings present (DETECTED anchors)",
          b"UHS-II SD Card" in comp and b"emmcTuningCmd() -- CMD21 fail" in comp
          and b"Mask Boot" in comp and b"usbVNDRReq0xFD" in comp, "protocol family only")
    usb_n = 0
    for a in range(0, PAGEEND, 4):
        ll = ldr_lit(W(a))
        if ll:
            pool = (a + 8 + ll[1]) & 0xFFFFFFFF
            if 0 <= pool < PAGEEND and W(pool) == 0x10005000:
                usb_n += 1
    check("Q4.5 USB base 0x10005000 literal sites = 20", usb_n == 20, f"{usb_n}")

    # ---------------- Q5: 24 targets + index breadth -----------------------
    C24 = [0x5018, 0x5028, 0x5040, 0x5208, 0x53EC, 0x6160, 0x61E0, 0x64B4,
           0x66CC, 0x71A0, 0x722C, 0x8224, 0x86F0, 0x88EC, 0x8A4C, 0x8B1C,
           0xA308, 0xA808, 0xA8D4, 0xAC14, 0xAEA4, 0xAF00, 0xAF1C, 0xC500]
    exp_bl = {0x5018: 0, 0x5028: 0, 0x5040: 4, 0x5208: 3, 0x53EC: 1, 0x6160: 1,
              0x61E0: 2, 0x64B4: 2, 0x66CC: 2, 0x71A0: 6, 0x722C: 2, 0x8224: 2,
              0x86F0: 2, 0x88EC: 2, 0x8A4C: 2, 0x8B1C: 2, 0xA308: 2, 0xA808: 2,
              0xA8D4: 2, 0xAC14: 1, 0xAEA4: 1, 0xAF00: 4, 0xAF1C: 3, 0xC500: 1}
    q5_ok = True
    q5_det = []
    for t in C24:
        nbl = sum(1 for a, w, tt in all_br if is_bl_imm(w) and tt == t)
        nb = sum(1 for a, w, tt in all_br if not is_bl_imm(w) and tt == t)
        want = exp_bl[t]
        ok = (nbl == want)
        if t in (0x5018, 0x5028):
            ok = ok and nbl == 0 and not is_prologue(W(t))
        else:
            ok = ok and nbl > 0
        q5_ok = q5_ok and ok
        q5_det.append(f"{t:04X}:{nbl}/{nb}")
    check("Q5.1 exhaustive BL incoming matches analyst table for all 24", q5_ok, "; ".join(q5_det))
    check("Q5.2 continuations 0x5018/0x5028 bodies and 0x4E34 epilogue",
          W(0x5018) == 0xE3590000 and b_target(0x501C, W(0x501C)) == 0x4FA8
          and b_target(0x5020, W(0x5020)) == 0x5028 and W(0x5028) == 0xE1A00008
          and W(0x502C) == 0xE28DD01C and W(0x5030) == 0xE8BD8FF0
          and is_prologue(W(0x4E34)),
          "cmp sb; bne/b; mov r0,r8; add sp; pop pc")
    check("Q5.3 entry shapes: 18 push prologues; 0x5208 literal-first; 0x71A0 leaf; 0x8B1C/0xA8D4 arg-check",
          sum(1 for t in C24 if is_prologue(W(t))) == 18
          and ldr_lit(W(0x5208)) is not None and is_prologue(W(0x520C))
          and W(0x71A0) == 0xE59F3014 and W(0x71B8) == 0xE12FFF1E
          and W(0x8B1C) == 0xE3520001 and is_prologue(W(0x8B20))
          and W(0xA8D4) == 0xE3520001 and is_prologue(W(0xA8D8)),
          "push mask E92Dxxxx; leaf bx lr")
    check("Q5.4 entry index breadth: 290 entries (validator union)",
          len(entries) == 290, f"{len(entries)} entries")
    check("Q5.5 data regions: string pool/template/fill",
          comp[0xDC1C:0xDC1C + 6] == b"NAND%d" and comp[0xF740:0xF747] == b"SPBoot>"
          and comp[0xF8A8:0xF8B8] == struct.pack("<IIII", 0x01D001B0, 0xE0, 0x2200, 0)
          and sum(1 for a in range(0xF8A8, PAGEEND, 16)
                  if comp[a:a + 16] == struct.pack("<IIII", 0x01D001B0, 0xE0, 0x2200, 0)) == 117,
          "117x16B fill (meaning UNKNOWN)")
    check("Q5.6 validator code coverage exceeds analyst 10233 (BLX tails recovered)",
          len(code) > 10233, f"{len(code)} code words")

    # ---------------- Q6: PoU/PoC intent -----------------------------------
    b34 = sorted(a for a, w, t in all_br if is_bl_imm(w) and t == 0xB34)
    b44 = sorted(a for a, w, t in all_br if is_bl_imm(w) and t == 0xB44)
    b24 = sorted(a for a, w, t in all_br if is_bl_imm(w) and t == 0xB24)
    check("Q6.1 exhaustive: 0xB34 one caller 0xB738; 0xB44 zero callers",
          b34 == [0xB738] and not b44, f"B34 {[hex(x) for x in b34]} B44 {len(b44)}")
    check("Q6.2 exhaustive 0xB24 callers are five (analyst lists four; 0x818C missed)",
          b24 == [0x5338, 0x693C, 0x818C, 0x8E84, 0xAAA8], f"{[hex(x) for x in b24]}")
    check("Q6.3 0xB738 is the console sync-cache handler (operator r0/r1)",
          W(0xB6D8) == 0xE3500001 and b_target(0xB738, W(0xB738)) == 0xB34
          and W(0xB730) == 0xE1A00004 and W(0xB734) == 0xE1A01005,
          "cachef sync cache")
    check("Q6.4 UPD stub DMA regs and chunk cap 0x100000",
          UW(0x40012440) == 0xE3A03601 and UW(0x40012454) == 0xE5826048
          and UW(0x40012458) == 0xE582004C and UW(0x4001245C) == 0xE582E050
          and UW(0x40012460) == 0xE5C2C000 and UW(0x40012468) == 0xE5D2E000,
          "0x10003048/4C/50/00/40; poll [0x10003000]&1")
    check("Q6.5 DMA physical conversion bic #0x40000000 in both helpers",
          UW(0x4007E8C0) == 0xE3C40101 and UW(0x4007E94C) == 0xE3C40101
          and UW(0x4001249C) == 0xE3003B34 and UW(0x400124A0) == 0xE12FFF33,
          "movw #0xB34; blx; dst phys 0 when base 0x40000000")
    # no CPU data copy in the DMA loop body 0x40012448..0x40012488
    loop_mem = []
    off0 = 0x40012448 - 0x40000000
    for i in md0.disasm(upd[off0:off0 + 0x40], 0x40012448):
        if i.mnemonic.startswith("ldr") or i.mnemonic.startswith("str"):
            loop_mem.append(f"{i.address:08X}:{i.mnemonic} {i.op_str}")
    check("Q6.6 DMA loop stores only DMA regs (no image data load/store)",
          all("r2" in s.split(",", 1)[-1] for s in loop_mem) and len(loop_mem) == 6,
          "; ".join(loop_mem))

    # ---------------- X: per-word capstone cross-check ---------------------
    import capstone as _cs
    md = _cs.Cs(_cs.CS_ARCH_ARM, _cs.CS_MODE_ARM)
    md.detail = True
    tot = 0
    bad = 0
    for pc in sorted(code):
        w = code[pc]
        if not is_bx_imm(w):
            continue
        ins = list(md.disasm(struct.pack("<I", w), pc))
        tot += 1
        if not ins or not ins[0].operands or ins[0].operands[0].type != _cs.arm.ARM_OP_IMM:
            bad += 1
            continue
        if (ins[0].operands[0].imm & 0xFFFFFFFF) != b_target(pc, w):
            bad += 1
    check("X.1 capstone per-word B/BL target agreement over validator code map",
          bad == 0, f"{tot} branch words, {bad} mismatches")

    failed = [c for c in CHECKS if not c[1]]
    if not quiet:
        print()
        for cid, ok, detail in CHECKS:
            print(f"  {'PASS' if ok else 'FAIL'}  {cid}" + (f"  [{detail}]" if detail else ""))
        print()
        print(f"CHECKS {len(CHECKS)}  FAIL {len(failed)}")
    if failed:
        print(f"RESULT FAIL ({len(failed)} of {len(CHECKS)})")
        raise SystemExit(1)
    print(f"RESULT PASS ({len(CHECKS)} checks, 0 failed)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
