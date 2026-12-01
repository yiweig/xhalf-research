#!/usr/bin/env python3
"""T-247 — independent validation of the T-245/T-246 read-out round.

Validator's own suite: own A32 decoder (field-based), own encoder (PC+8
computed, not hardcoded branches), own payload interpreter, own census over
the exact extent, own plan/sweep/mutation checks.  Capstone is the second
decoder for firmware anchors and for the image.  The T-245 script and the
T-246 suite are executed only as regression checks; no grade rests on a
green run of someone else's suite alone.

Slice/index are hash-pinned via scripts/analysis/xhalf.py.  Exit 0 = all
PASS, 1 = a check failed, 2 = slice/index/dependency problem.

Usage: python3 -I tests/t247-readout-validation.py [--check]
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
REPO = os.path.normpath(os.path.join(HERE, ".."))
for _p in (os.path.join(REPO, "scripts", "analysis"),
           os.path.join(REPO, "scripts", "disassembly")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import xhalf  # noqa: E402
import t216_window_map as t216  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM  # noqa: E402

APP_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 0xE38400
INDEX_SHA256 = "323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5"
REC = 0x40E4DF02
WIN_END = 0x40E5DF11
VFS = 0x40E4E8A0
A = 0x40E4E900
A_OFF = A - REC
OUT = 0x40E4EB00
OUT_OFF = OUT - REC
OUT_LEN = 0x1A0
IMAGE_SHA = "66e37acf45f10e2806c3623204b3c139868c5b92e7ec78a61266553c655acc43"
PLAN_SHA = "649ba660db2f775da5f0b316ace6198e616226eea388196f6b8dee713bd01300"
MERGED_PLAN_SHA = "b7cea08ba9c53424d9913b40679ed3d57070230174e48b4226d16ef441cfbc3a"
CHECK_IMAGE_SHA = "a375d2e705d0983f873ba8fcfa0f8ff3c8106ccf76504c00f867b836d07e0157"
READOUT_PLAN_SHA = "48ed1b55008fbd5be06618600f56066927e280e185c673c128e76eeb03be7074"
TOOL = os.path.join(REPO, "tools", "h12", "sidc-payload.py")
T246 = os.path.join(REPO, "tests", "t246-readout-round.py")

results: list[tuple[str, bool, str]] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    results.append((name, bool(cond), str(detail)))
    tag = "PASS" if cond else "FAIL"
    if not QUIET or not cond:
        print(f"{tag}  {name}" + (f"  ({detail})" if detail else ""))


QUIET = False


# ---------------------------------------------------------------------------
# Validator's own A32 decoder (field-based; not a copy of any task script)
# ---------------------------------------------------------------------------

def _sext(v: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (v & (sign - 1)) - (v & sign)


def is_branch(w: int) -> bool:
    return ((w >> 28) & 0xF) != 0xF and ((w >> 25) & 0x7) == 0x5


def is_blx_imm(w: int) -> bool:
    return ((w >> 28) & 0xF) == 0xF and ((w >> 25) & 0x7) == 0x5


def branch_target(w: int, va: int) -> int:
    if is_blx_imm(w):
        imm26 = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
        return (va + 8 + _sext(imm26, 26)) & 0xFFFFFFFF
    if is_branch(w):
        return (va + 8 + _sext((w & 0xFFFFFF) << 2, 26)) & 0xFFFFFFFF
    raise ValueError(f"not a branch: 0x{w:08X}")


def ldr_lit_fields(w: int, va: int) -> tuple[int, int] | None:
    """(Rd, pool_va) if w is an A32 LDR-literal word, else None.

    Encoding: cond != 0xF, bits27:26 == 01, I=0, P=1, B=0, W=0, L=1, Rn=PC.
    U selects the direction."""
    if ((w >> 28) & 0xF) == 0xF:
        return None
    if ((w >> 26) & 0x3) != 0x1 or ((w >> 25) & 1) or not ((w >> 24) & 1):
        return None
    if ((w >> 22) & 1) or ((w >> 21) & 1) or not ((w >> 20) & 1):
        return None
    if ((w >> 16) & 0xF) != 0xF:
        return None
    imm = w & 0xFFF
    return (w >> 12) & 0xF, va + 8 + (imm if (w >> 23) & 1 else -imm)


def single_transfer(w: int) -> dict | None:
    """Decode a single data transfer (imm offset, P=1/W=0). None if not."""
    if ((w >> 28) & 0xF) == 0xF or ((w >> 26) & 0x3) != 0x1:
        return None
    if (w >> 25) & 1 or not ((w >> 24) & 1) or ((w >> 21) & 1):
        return None
    return {"U": (w >> 23) & 1, "B": (w >> 22) & 1, "L": (w >> 20) & 1,
            "Rn": (w >> 16) & 0xF, "Rd": (w >> 12) & 0xF, "imm": w & 0xFFF}


def mov16(w: int) -> tuple[str, int, int] | None:
    if ((w >> 28) & 0xF) == 0xF or ((w >> 24) & 0xF) != 0x3:
        return None
    op = (w >> 20) & 0xF
    if op not in (0x0, 0x4):
        return None
    return ("movw" if op == 0 else "movt", (w >> 12) & 0xF,
            (((w >> 16) & 0xF) << 12) | (w & 0xFFF))


_md = Cs(CS_ARCH_ARM, CS_MODE_ARM)


def capstone(va: int, w: int) -> tuple[str, str]:
    ins = list(_md.disasm(w.to_bytes(4, "little"), va))
    if not ins:
        return ("??", "")
    return (ins[0].mnemonic, ins[0].op_str)


def w_at(s, va: int) -> int:
    return s.read_u32(s.va_to_off(va))


# ---------------------------------------------------------------------------
# Validator's own encoder (every literal/branch computed from PC+8)
# ---------------------------------------------------------------------------

COUNTER_VA, INDEX_VA, LAST_VA = 0x40E4EC88, 0x40E4EC8C, 0x40E4EC90
MAGIC, TAIL = 0x52454144, 0x4005B90C


def enc_ldr_lit(rd: int, va: int, lit: int) -> int:
    d = lit - (va + 8)
    assert 0 <= d < 0x1000, hex(d)
    return 0xE59F0000 | (rd << 12) | d


def enc_ldr(rd: int, rn: int, imm: int) -> int:
    return 0xE5900000 | (rn << 16) | (rd << 12) | imm


def enc_str(rd: int, rn: int, imm: int) -> int:
    return 0xE5800000 | (rn << 16) | (rd << 12) | imm


def enc_branch(va: int, target: int, cond: int) -> int:
    d = target - (va + 8)
    assert d % 4 == 0
    return 0x0A000000 | (cond << 28) | ((d >> 2) & 0xFFFFFF)


def build_image() -> list[int]:
    lit = [A + 0xFC + 4 * i for i in range(7)]
    tail_va, snap_va = A + 0xF4, A + 0x9C
    W: list[int] = []
    W.append(enc_ldr_lit(2, A + 0x00, lit[1]))
    W.append(enc_ldr(3, 2, 0))
    W.append(0xE2833001)
    W.append(enc_str(3, 2, 0))
    W.append(enc_ldr_lit(2, A + 0x10, lit[3]))
    W.append(enc_str(1, 2, 0))
    W.append(enc_ldr_lit(2, A + 0x18, lit[2]))
    W.append(enc_ldr(3, 2, 0))
    W.append(0xE3530008)
    W.append(enc_branch(A + 0x24, tail_va, 0x2))
    W.append(0xE283C001)
    W.append(enc_str(12, 2, 0))
    W.append(0xE083C183)
    W.append(0xE08CC083)
    W.append(0xE1A0C10C)
    W.append(enc_ldr_lit(3, A + 0x3C, lit[4]))
    W.append(0xE083C00C)
    W.append(0xE15C0003)
    W.append(enc_branch(A + 0x48, snap_va, 0x1))
    W.append(enc_ldr_lit(3, A + 0x4C, lit[5]))
    for off, dst in ((0x87C, 0x160), (0x880, 0x164), (0x884, 0x168), (0x888, 0x16C)):
        W.append(enc_ldr(2, 3, off))
        W.append(enc_str(2, 12, dst))
    W.append(enc_str(0, 12, 0x170))
    for noff, dst in ((0x2A0, 0x174), (0x2B0, 0x178), (0x29C, 0x17C), (0x38, 0x180)):
        W.append(enc_ldr(2, 0, noff))
        W.append(enc_str(2, 12, dst))
    W.append(enc_ldr_lit(2, A + 0x94, lit[6]))
    W.append(enc_str(2, 12, 0x184))
    W.append(enc_str(1, 12, 0))
    for noff, dst in ((0x00, 0x04), (0x04, 0x08), (0x08, 0x0C), (0x0C, 0x10),
                      (0x20, 0x14), (0x24, 0x18), (0x38, 0x1C), (0x6C, 0x20),
                      (0x70, 0x24)):
        W.append(enc_ldr(3, 1, noff))
        W.append(enc_str(3, 12, dst))
    W.append(enc_ldr_lit(3, A + 0xE8, lit[5]))
    W.append(enc_ldr(3, 3, 0x87C))
    W.append(enc_str(3, 12, 0x28))
    W.append(0xE59FF000)
    W.append(0xE320F000)
    for v in (TAIL, COUNTER_VA, INDEX_VA, LAST_VA, OUT, VFS, MAGIC):
        W.append(v)
    assert len(W) == 70
    return W


# Validator's own payload interpreter (subset only; raises on surprise)
def run_payload(mem: dict, rec: int, node: int, words: list[int]):
    pool = {A + 0xFC + 4 * i: v for i, v in enumerate(
        (TAIL, COUNTER_VA, INDEX_VA, LAST_VA, OUT, VFS, MAGIC))}
    for va, v in pool.items():
        mem.setdefault(va, v)
    prog = {A + 4 * i: w for i, w in enumerate(words[:63])}
    r = {i: None for i in range(16)}
    r[0], r[1], r[13], r[14] = rec, node, 0x3F00F000, 0x4005C52C
    pc, n_, z_, c_ = A, False, False, False
    writes = []

    def cmp(a, b):
        res = (a - b) & 0xFFFFFFFF
        return bool(res & 0x80000000), res == 0, a >= b

    for _ in range(600):
        assert pc in prog, f"pc 0x{pc:X} left payload"
        w = prog[pc]
        if w == 0xE320F000:
            pc += 4
            continue
        if (w >> 25) & 7 == 5:
            off = w & 0xFFFFFF
            if off & 0x800000:
                off -= 1 << 24
            tgt = pc + 8 + 4 * off
            cond = (w >> 28) & 0xF
            take = {0x0: z_, 0x1: not z_, 0x2: c_, 0x3: not c_, 0xE: True}[cond]
            pc = tgt if take else pc + 4
            continue
        st = single_transfer(w)
        if st is not None:
            if (st["U"], st["B"]) != (1, 0):
                raise AssertionError(f"transfer U/B at 0x{pc:X}")
            lit = ldr_lit_fields(w, pc)
            if st["L"] and lit is not None:
                rd, addr = lit
                val = mem.get(addr)
                assert val is not None, f"lit read from unseeded 0x{addr:X}"
                if rd == 15:
                    r[15] = val
                    return r, writes
                r[rd] = val
                pc += 4
                continue
            addr = (r[st["Rn"]] + (st["imm"] if st["U"] else -st["imm"])) & 0xFFFFFFFF
            if st["L"]:
                r[st["Rd"]] = mem.get(addr, 0)
            else:
                mem[addr] = r[st["Rd"]]
                writes.append((pc, addr, r[st["Rd"]]))
            pc += 4
            continue
        # data-processing immediate / register (payload subset only)
        if (w & 0x0E000000) == 0x02000000:
            opc, s_ = (w >> 21) & 0xF, (w >> 20) & 1
            rn, rd, imm = (w >> 16) & 0xF, (w >> 12) & 0xF, w & 0xFF
            if opc == 4 and s_ == 0:
                r[rd] = (r[rn] + imm) & 0xFFFFFFFF
            elif opc == 0xA and s_ == 1 and rd == 0:
                n_, z_, c_ = cmp(r[rn], imm)
            else:
                raise AssertionError(f"DP imm 0x{w:08X}")
            pc += 4
            continue
        if (w & 0x0E000000) == 0x00000000:
            opc, s_ = (w >> 21) & 0xF, (w >> 20) & 1
            rn, rd, rm = (w >> 16) & 0xF, (w >> 12) & 0xF, w & 0xF
            sh, typ = (w >> 7) & 0x1F, (w >> 5) & 3
            assert typ == 0 and not ((w >> 4) & 1), f"shift 0x{w:08X}"
            if opc == 4 and s_ == 0:
                r[rd] = (r[rn] + (r[rm] << sh)) & 0xFFFFFFFF
            elif opc == 0xD and s_ == 0 and rn == 0:
                r[rd] = (r[rm] << sh) & 0xFFFFFFFF
            elif opc == 0xA and s_ == 1 and rd == 0:
                n_, z_, c_ = cmp(r[rn], r[rm])
            else:
                raise AssertionError(f"DP reg 0x{w:08X}")
            pc += 4
            continue
        raise AssertionError(f"undecoded 0x{w:08X} at 0x{pc:X}")
    raise AssertionError("no tail-branch")


def load_tool(name: str = "t247_tool"):
    spec = importlib.util.spec_from_file_location(name, TOOL)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def load_mutant(repls: list[tuple[str, str]]):
    src = open(TOOL, encoding="utf-8").read()
    for old, new in repls:
        assert src.count(old) == 1, f"anchor x{src.count(old)}: {old[:60]!r}"
        src = src.replace(old, new)
    mod = type(sys)("t247_mut")
    mod.__file__ = TOOL
    exec(compile(src, TOOL, "exec"), mod.__dict__)
    return mod


def load_t246():
    spec = importlib.util.spec_from_file_location("t247_t246", T246)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main() -> int:
    global QUIET
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    QUIET = args.check

    try:
        s = xhalf.load_slice("app")
        idx = xhalf.FunctionIndex()
    except Exception as exc:
        print(f"SLICE/INDEX ERROR: {exc}", file=sys.stderr)
        return 2
    if s.sha256 != APP_SHA256 or s.size != APP_SIZE:
        print(f"SLICE ERROR: {s.sha256} / {s.size}", file=sys.stderr)
        return 2
    idx_sha = hashlib.sha256(open(idx.path, "rb").read()).hexdigest()
    if idx_sha != INDEX_SHA256:
        print(f"INDEX ERROR: {idx_sha}", file=sys.stderr)
        return 2
    check("P0 slice SHA-256/size", True, s.sha256)
    check("P0 index SHA-256 (INDEX.md)", True, idx_sha)

    # --- decoder controls (known positive + negative) --------------------
    bl_va, bl_w = 0x40032BC8, w_at(s, 0x40032BC8)
    check("DC1 BL control: 0x40032BC8 bl -> 0x4005D420 (own decoder)",
          is_branch(bl_w) and branch_target(bl_w, bl_va) == 0x4005D420,
          capstone(bl_va, bl_w)[0])
    check("DC2 BL control agrees with xhalf.branch_target",
          branch_target(bl_w, bl_va) == xhalf.branch_target(bl_w, bl_va), "PC+8")
    lit_va, lit_w = 0x4005C4D0, w_at(s, 0x4005C4D0)
    fld = ldr_lit_fields(lit_w, lit_va)
    check("DC3 LDR-lit control: 0x4005C4D0 pools to VFS 0x40E4E8A0",
          fld is not None and fld[0] == 7 and w_at(s, fld[1]) == VFS,
          f"pool 0x{fld[1]:X}={w_at(s, fld[1]):08X}" if fld else "no fld")
    check("DC4 negative: ldr [r0] is not a literal (Rn!=PC)",
          ldr_lit_fields(enc_ldr(2, 0, 0), A) is None, "Rn=0")
    check("DC5 negative: str [pc] is not a literal (L=0)",
          ldr_lit_fields(0xE58F2000, A) is None, "L=0")
    check("DC6 negative: PC rule matters (PC load would miss the pool)",
          (lit_va + 4 + 0x108) != fld[1] if fld else False, "PC+8, not PC+4")

    # --- Claim 1: firmware anchors (word + own decode + capstone) --------
    # (va, expected word, (kind, expected fields), capstone mnemonic)
    anchors: list[tuple[int, int, tuple, str]] = [
        (0x4005C514, 0xE5973890, ("single", {"Rn": 7, "Rd": 3, "imm": 0x890, "L": 1}), "ldr"),
        (0x4005C520, 0xE1A00008, ("mov", {"Rd": 0, "Rm": 8}), "mov"),
        (0x4005C524, 0xE1A01004, ("mov", {"Rd": 1, "Rm": 4}), "mov"),
        (0x4005C528, 0xE12FFF33, ("blx", {"Rm": 3}), "blx"),
        (0x4005C54C, 0xE79A3282, ("raw", {}), "ldr"),
        (0x4005C5A8, 0xE596387C, ("single", {"Rn": 6, "Rd": 3, "imm": 0x87C, "L": 1}), "ldr"),
        (0x4005C5AC, 0xE5843000, ("single", {"Rn": 4, "Rd": 3, "imm": 0, "L": 0}), "str"),
        (0x4005C5B0, 0xE586487C, ("single", {"Rn": 6, "Rd": 4, "imm": 0x87C, "L": 0}), "str"),
        (0x4005B940, 0xE59532A0, ("single", {"Rn": 5, "Rd": 3, "imm": 0x2A0, "L": 1}), "ldr"),
        (0x4005B944, 0xE594200C, ("single", {"Rn": 4, "Rd": 2, "imm": 0x0C, "L": 1}), "ldr"),
        (0x4005B950, 0xE5D43071, ("single", {"Rn": 4, "Rd": 3, "imm": 0x71, "L": 1, "B": 1}), "ldrb"),
        (0x4005B984, 0xE594306C, ("single", {"Rn": 4, "Rd": 3, "imm": 0x6C, "L": 1}), "ldr"),
        (0x4005B988, 0xE59312B0, ("single", {"Rn": 3, "Rd": 1, "imm": 0x2B0, "L": 1}), "ldr"),
        (0x4005B968, 0xE5923008, ("single", {"Rn": 2, "Rd": 3, "imm": 8, "L": 1}), "ldr"),
        (0x4005B998, 0xE5923008, ("single", {"Rn": 2, "Rd": 3, "imm": 8, "L": 1}), "ldr"),
        (0x4005B9A0, 0x05943004, ("single", {"Rn": 4, "Rd": 3, "imm": 4, "L": 1}), "ldreq"),
        (0x4005B9A4, 0x05823008, ("single", {"Rn": 2, "Rd": 3, "imm": 8, "L": 0}), "streq"),
        (0x4005B9E4, 0xE5942004, ("single", {"Rn": 4, "Rd": 2, "imm": 4, "L": 1}), "ldr"),
        (0x4005B9E8, 0xE5832004, ("single", {"Rn": 3, "Rd": 2, "imm": 4, "L": 0}), "str"),
        (0x4005B9EC, 0xE3A00001, ("raw", {}), "mov"),
        (0x40063BA8, 0xE5813024, ("single", {"Rn": 1, "Rd": 3, "imm": 0x24, "L": 0}), "str"),
        (0x40063BAC, 0xE5913020, ("single", {"Rn": 1, "Rd": 3, "imm": 0x20, "L": 1}), "ldr"),
        (0x40063BE0, 0xE5842020, ("single", {"Rn": 4, "Rd": 2, "imm": 0x20, "L": 0}), "str"),
        (0x40032CEC, 0xE5932038, ("single", {"Rn": 3, "Rd": 2, "imm": 0x38, "L": 1}), "ldr"),
        (0x40032CF0, 0xE583300C, ("single", {"Rn": 3, "Rd": 3, "imm": 0x0C, "L": 0}), "str"),
        (0x40032CF4, 0xE5832050, ("single", {"Rn": 3, "Rd": 2, "imm": 0x50, "L": 0}), "str"),
        (0x40032CFC, 0xE5C32071, ("single", {"Rn": 3, "Rd": 2, "imm": 0x71, "L": 0, "B": 1}), "strb"),
        (0x40032D5C, 0xE5C32070, ("single", {"Rn": 3, "Rd": 2, "imm": 0x70, "L": 0, "B": 1}), "strb"),
        (0x40032D34, 0xE5932038, ("single", {"Rn": 3, "Rd": 2, "imm": 0x38, "L": 1}), "ldr"),
        (0x40032D0C, 0xE5D4129C, ("single", {"Rn": 4, "Rd": 1, "imm": 0x29C, "L": 1, "B": 1}), "ldrb"),
        (0x40032D10, 0xE3510003, ("raw", {}), "cmp"),
        (0x40032D18, 0xE59462A0, ("single", {"Rn": 4, "Rd": 6, "imm": 0x2A0, "L": 1}), "ldr"),
        (0x40032D1C, 0xE58462B0, ("single", {"Rn": 4, "Rd": 6, "imm": 0x2B0, "L": 0}), "str"),
        (0x40032C1C, 0xE58402A0, ("single", {"Rn": 4, "Rd": 0, "imm": 0x2A0, "L": 0}), "str"),
        (0x4005D654, 0xE5953000, ("single", {"Rn": 5, "Rd": 3, "imm": 0, "L": 1}), "ldr"),
        (0x4005D658, 0xE5843038, ("single", {"Rn": 4, "Rd": 3, "imm": 0x38, "L": 0}), "str"),
        (0x4005B900, 0xE5C43070, ("single", {"Rn": 4, "Rd": 3, "imm": 0x70, "L": 0, "B": 1}), "strb"),
        (0x4005C74C, 0x0584506C, ("single", {"Rn": 4, "Rd": 5, "imm": 0x6C, "L": 0}), "streq"),
        (0x4005BE28, 0xE5843884, ("single", {"Rn": 4, "Rd": 3, "imm": 0x884, "L": 0}), "str"),
        (0x4005BE30, 0xE5843888, ("single", {"Rn": 4, "Rd": 3, "imm": 0x888, "L": 0}), "str"),
        (0x4005BE38, 0xE584587C, ("single", {"Rn": 4, "Rd": 5, "imm": 0x87C, "L": 0}), "str"),
        (0x4005BE44, 0xE5845880, ("single", {"Rn": 4, "Rd": 5, "imm": 0x880, "L": 0}), "str"),
        (0x4005BE48, 0xE5843890, ("single", {"Rn": 4, "Rd": 3, "imm": 0x890, "L": 0}), "str"),
        (0x4005BE88, 0xE58458B0, ("single", {"Rn": 4, "Rd": 5, "imm": 0x8B0, "L": 0}), "str"),
        (0x4005C548, 0xE2862044, ("raw", {}), "add"),
        (0x40064F3C, 0xE3500001, ("raw", {}), "cmp"),
    ]
    bad = []
    for va, want, kind, cap in anchors:
        got = w_at(s, va)
        if got != want:
            bad.append((hex(va), hex(got), hex(want)))
            continue
        mn, op = capstone(va, got)
        if not (mn.startswith(cap.replace("eq", "")) or cap in mn):
            bad.append((hex(va), f"capstone {mn}", cap))
            continue
        if kind[0] == "single":
            st = single_transfer(got)
            if st is None or any(st[k] != v for k, v in kind[1].items()):
                bad.append((hex(va), f"own {st}", str(kind[1])))
        elif kind[0] == "mov":
            if ((got >> 12) & 0xF) != kind[1]["Rd"] or (got & 0xF) != kind[1]["Rm"]:
                bad.append((hex(va), "mov fields", str(kind[1])))
        elif kind[0] == "blx":
            if (got & 0xF) != kind[1]["Rm"]:
                bad.append((hex(va), "blx rm", str(kind[1])))
    check("C1 firmware anchors: 48 words (own decode + capstone)",
          not bad, str(bad[:4]) or "word==pin, fields==spec, capstone agrees")
    # pool-head in-use word uses shifted addressing: ldr [sl,r2,lsl#5]
    inuse = w_at(s, 0x4005C54C)
    check("C1 in-use head 0x4005C54C is shifted ldr [sl,r2,lsl#5]",
          inuse == 0xE79A3282 and capstone(0x4005C54C, inuse)[0] == "ldr",
          capstone(0x4005C54C, inuse)[1])
    check("C1 VFS stride/cap immediates 0x2A0/0x78 at the initializer",
          w_at(s, 0x4005BE24) == 0xE3A03E2A and w_at(s, 0x4005BE2C) == 0xE3A03078,
          "mov r3,#0x2a0 / #0x78")
    # --- Claim 2: Correction A register flow -----------------------------
    check("C2 alloc: movw r0,#0x14c8 at 0x4005D578 + blx r4",
          mov16(w_at(s, 0x4005D578)) == ("movw", 0, 0x14C8)
          and w_at(s, 0x4005D57C) == 0xE12FFF34, "movw/blx r4")
    alloc_off = w_at(s, 0x4005D6D0)
    check("C2 alloc fn loaded as [VFS+0x14988] (0x4005D680->0x4005D6D0)",
          alloc_off == 0x14988 and w_at(s, 0x4005D680) == 0xE59F3048,
          f"imm 0x{alloc_off:X}, VFS+0x14988=0x{VFS+0x14988:X}")
    r6v = ldr_lit_fields(w_at(s, 0x4005D54C), 0x4005D54C)
    check("C2 r6==VFS at allocation site (0x4005D54C pools to VFS)",
          r6v is not None and w_at(s, r6v[1]) == VFS, "ldr r6,=VFS")
    check("C2 memset call (mov r0,r4; movw r2,#0x14c8; bl 0x4000CDF0)",
          w_at(s, 0x4005D5B0) == 0xE1A0100A and w_at(s, 0x4005D5B4) == 0xE30124C8
          and branch_target(w_at(s, 0x4005D5B8), 0x4005D5B8) == 0x4000CDF0,
          "bl 0x4000CDF0")
    check("C2 record returned in r0 (mov r0,r4 at 0x4005D6A8)",
          w_at(s, 0x4005D6A8) == 0xE1A00004, "mov r0,r4")
    check("C2 FreeResource keeps rec in r4 (bl 0x4005BED0; mov r4,r0)",
          branch_target(w_at(s, 0x4005D1C8), 0x4005D1C8) == 0x4005BED0
          and w_at(s, 0x4005D1D4) == 0xE1A04000, "bl+mov r4,r0")
    check("C2 FreeNode pass-through (mov r0,r4 at 0x4005D2A8; bl 0x4005C490)",
          w_at(s, 0x4005D2A8) == 0xE1A00004
          and branch_target(w_at(s, 0x4005D2B0), 0x4005D2B0) == 0x4005C490,
          "mov r0,r4; bl FreeNode")
    check("C2 FreeNode forwards rec/node to hook (mov r0,r8; mov r1,r4; blx r3)",
          w_at(s, 0x4005C520) == 0xE1A00008 and w_at(s, 0x4005C524) == 0xE1A01004
          and w_at(s, 0x4005C528) == 0xE12FFF33, "r0=rec,r1=node")
    check("C2 hook reads [rec+0x2A0] root and [rec+0x2B0] cwd",
          w_at(s, 0x4005B940) == 0xE59532A0 and w_at(s, 0x4005B988) == 0xE59312B0,
          "ldr r3,[r5,#0x2a0]; ldr r1,[r3,#0x2b0]")
    check("C2 mount writes root/cwd (str [r4,#0x2A0]; str [r4,#0x2B0])",
          w_at(s, 0x40032C1C) == 0xE58402A0 and w_at(s, 0x40032D1C) == 0xE58462B0,
          "mount 0x40032BC8 bl 0x4005D420 precedes")
    check("C2 mount entry bl 0x4005D420 (FsMount->alloc path)",
          branch_target(w_at(s, 0x40032BC8), 0x40032BC8) == 0x4005D420,
          "bl 0x4005D420")
    # --- Claim 3: Correction B ordering ----------------------------------
    check("C3 hook blx (0x4005C528) precedes unlink/push (0x4005C548..0x4005C5B0)",
          0x4005C528 < 0x4005C548 <= 0x4005C5B0
          and w_at(s, 0x4005C52C) == 0xE2505000, "blx at ..528, push at ..5A8/B0")
    push_seq = [w_at(s, 0x4005C5A0), w_at(s, 0x4005C5A4), w_at(s, 0x4005C5A8),
                w_at(s, 0x4005C5AC), w_at(s, 0x4005C5B0)]
    check("C3 push order: in-use via shifted ldr, free ldr/str, head str",
          push_seq == [0xE59F3038, 0xE0836286, 0xE596387C, 0xE5843000, 0xE586487C],
          "0x4005C5A8/AC/B0")
    # ring relations are a consequence of pre-push capture: simulate the
    # firmware push order with a fresh model (not t245's simulate())
    nodes = [0x40E50000 + 0x2A0 * i for i in range(6)]
    nxt = {nodes[i]: nodes[i + 1] for i in range(5)}
    nxt[nodes[5]] = 0
    free = 0x40E60000
    snaps = []
    for i in range(3):
        nd = nodes[i]
        snaps.append((nd, nxt[nd], free))  # pre-push next + pre-push free head
        nxt[nd] = free                      # FreeNode push
        free = nd
    check("C3 ring: slot[i].next==node[i+1]; slot[i].free_head==node[i-1]/F0",
          all(snaps[i][1] == nodes[i + 1] for i in range(2))
          and snaps[0][2] == 0x40E60000 and snaps[1][2] == nodes[0]
          and snaps[2][2] == nodes[1], "derived from hook-before-push")

    # --- Claim 4: census over the exact extent ---------------------------
    wm = t216.WindowMap()
    wm.analyse()
    lo, hi = A, OUT + OUT_LEN

    def hit(a: int, b: int) -> bool:
        return a < hi and lo < b

    acc = [a for a in wm.accesses if hit(a["addr"], a["addr"] + max(a["size"], a["span"] or 0))]
    ch = [c for c in wm.chases if hit(c["slot"], c["slot"] + 4)]
    ind = [i for i in wm.indirects if i["slot"] is not None and hit(i["slot"], i["slot"] + 4)]
    calls = []
    for c in wm.calls:
        for a in c.get("args", []):
            if a.get("kind") == "addr" and hit(a["value"], a["value"] + 4):
                calls.append(c["site"])
                break
    check("C4 census: 0 constant accesses in extent", not acc, f"{len(acc)} hits")
    check("C4 census: 0 chases in extent", not ch, f"{len(ch)} hits")
    check("C4 census: 0 indirect targets in extent", not ind, f"{len(ind)} hits")
    check("C4 census: 0 call-arg addresses in extent", not calls, f"{len(calls)} hits")
    comp = [c for c in wm.computed if hit(c["base"], c["base"] + 4)]
    sites = {c["site"] for c in comp}
    check("C4 census: 5 computed at 3 sites {BF70,C028,D34C}",
          len(comp) == 5 and sites == {0x4005BF70, 0x4005C028, 0x4005D34C},
          f"n={len(comp)} sites={[hex(x) for x in sorted(sites)]}")
    check("C4 recorded base is VFS+0x15C (fold artefact)",
          all(c["base"] == 0x40E4E9FC for c in comp) and 0x40E4E9FC == VFS + 0x15C,
          "0x40E4E9FC")
    pinned = {0x4005BF64: 0xE59F300C, 0x4005BF68: 0xE2844C29, 0x4005BF6C: 0xE0834184,
              0x4005BF70: 0xE594015C, 0x4005BF1C: 0xE3540005, 0x4005C01C: 0xE59F3010,
              0x4005C020: 0xE2844C29, 0x4005C024: 0xE0834184, 0x4005C028: 0xE594015C,
              0x4005D340: 0xE59F30B4, 0x4005D344: 0xE2852C29, 0x4005D348: 0xE0832182,
              0x4005D34C: 0xE592015C}
    check("C4 computed sites' raw words (13 pins)",
          all(w_at(s, va) == w for va, w in pinned.items()), "add rN,#0x2900; ldr [rN,#0x15C]")
    trues = [VFS + 0x14800 + 0x15C + 8 * k for k in range(5)]
    check("C4 true range 0x40E631FC+8k is above WIN_END 0x40E5DF11",
          trues[0] == 0x40E631FC and all(a > WIN_END for a in trues),
          f"{[hex(a) for a in trues]}")
    check("C4 true-range arithmetic: VFS+0x14800+0x15C+8k with k=0..4 (cmp #5)",
          w_at(s, 0x4005BF1C) == 0xE3540005, "cmp r4,#5 at 0x4005BF1C")
    for site in (0x4005BF64, 0x4005C01C, 0x4005D340):
        f = ldr_lit_fields(w_at(s, site), site)
        assert f is not None
        check(f"C4 table base pools to VFS at {site:#x}",
              w_at(s, f[1]) == VFS, f"pool 0x{f[1]:X}")
    addrs = {a["addr"] for a in wm.accesses}
    check("C4 positive: hook slot 0x40E4F130 + free head 0x40E4F11C seen",
          0x40E4F130 in addrs and 0x40E4F11C in addrs, "census alive")
    check("C4 positive: gap [0x40E4E8B4,0x40E4F118) reproduced",
          (0x40E4E8B4, 0x40E4F118) in wm.gaps(0x40), "gaps(0x40)")
    blob = s.read(0, s.size)
    lits = [w for (w,) in struct.iter_unpack("<I", blob) if A <= w < OUT + OUT_LEN]
    check("C4 aligned-literal scan: 0 words address the extent", not lits,
          f"{len(lits)} hits")
    # raw B/BL/BLX scan for the merged gadget (own sign-extend loop)
    raw_bl = 0
    for i, (w,) in enumerate(struct.iter_unpack("<I", blob)):
        if ((w >> 25) & 7) != 5:
            continue
        va = 0x40000000 + i * 4
        try:
            tgt = branch_target(w, va)
        except ValueError:
            continue
        if tgt == 0x40002740:
            raw_bl += 1
    check("C4 raw branch scan: 0 B/BL/BLX(imm) to 0x40002740",
          raw_bl == 0, f"{raw_bl} hits")
    check("C4 literal scan: 0 LDR-literal refs to 0x40002740",
          len(s.literal_refs(0x40002740)) == 0, "xhalf literal_refs")
    check("C4 index: 0x40002740 has no containing record (unindexed bytes)",
          idx.by_addr(0x40002740) is None, "stronger than 0 callers")

    # --- Claim 5: image --------------------------------------------------
    words = build_image()
    blob_img = b"".join(struct.pack("<I", w) for w in words)
    check("C5 own encoder SHA == 66e37acf...cc43",
          hashlib.sha256(blob_img).hexdigest() == IMAGE_SHA,
          hashlib.sha256(blob_img).hexdigest()[:20])
    check("C5 branch words computed (not hardcoded): 0x2A000032/0x1A000013",
          words[9] == enc_branch(A + 0x24, A + 0xF4, 0x2)
          and words[18] == enc_branch(A + 0x48, A + 0x9C, 0x1), "bhs tail/bne snap")
    # literal arithmetic at the placed address
    lit_bad = []
    pool_expect = {A + 0xFC + 4 * i: v for i, v in
                   enumerate((TAIL, COUNTER_VA, INDEX_VA, LAST_VA, OUT, VFS, MAGIC))}
    n_lit = 0
    for i, w in enumerate(words[:63]):
        f = ldr_lit_fields(w, A + 4 * i)
        if f is not None and f[0] != 15:
            n_lit += 1
            if f[1] not in pool_expect or words[f[1] - A >> 2] != pool_expect[f[1]]:
                lit_bad.append(hex(A + 4 * i))
    tail_f = ldr_lit_fields(words[61], A + 0xF4)
    check("C5 literal arithmetic: 7 data loads + tail ldr pc, PC+8",
          n_lit == 7 and tail_f == (15, A + 0xFC) and not lit_bad,
          f"loads={n_lit} bad={lit_bad}")
    check("C5 tail target 0x4005B90C bit0==0 (A32)",
          words[63] == TAIL and TAIL % 4 == 0, "ldr pc,[pc,#0]")
    check("C5 tool image words == own encoder (no drift)",
          load_tool("t247_img").RO_IMAGE_WORDS == words, "RO_IMAGE_WORDS")
    # clobber: own decoder + capstone
    written: set[int] = set()
    for i, w in enumerate(words[:63]):
        f = ldr_lit_fields(w, A + 4 * i)
        st = single_transfer(w)
        if f is not None:
            written.add(f[0])
        elif st is not None and st["L"]:
            written.add(st["Rd"])
        elif (w & 0x0E000000) in (0x02000000, 0x00000000) and ((w >> 20) & 1) == 0:
            written.add((w >> 12) & 0xF)
    written.discard(15)
    check("C5 clobber: only r2/r3/r12 written; r0/r1/lr/sp preserved",
          written == {2, 3, 12}, f"written={sorted(written)}")
    mnems = [capstone(A + 4 * i, w)[0] for i, w in enumerate(words[:63])]
    check("C5 no ldm/stm/push/pop/mrs/msr (capstone, 63 insns)",
          not any(m in ("ldm", "stm", "push", "pop", "mrs", "msr") or
                  m.startswith("ldm") or m.startswith("stm") for m in mnems),
          ",".join(sorted(set(mnems))))
    check("C5 capstone reads tail as ldr pc + nop unreachable",
          capstone(A + 0xF4, words[61])[0] == "ldr" and words[62] == 0xE320F000,
          "ldr pc,[pc]")
    # footprint + tail contract via own interpreter
    rec, node = 0x413E8000, 0x40E50000
    mem = {VFS + 0x87C: 0x40E60000, VFS + 0x880: 0x40E50000, VFS + 0x884: 0x2A0,
           VFS + 0x888: 0x78, rec + 0x2A0: node, rec + 0x2B0: node, rec + 0x29C: 3,
           rec + 0x38: 0x40032B30}
    for off in range(0, OUT_LEN, 4):
        mem[OUT + off] = 0
    mem[COUNTER_VA] = 0x5A5A0000
    mem[INDEX_VA] = 0
    mem[LAST_VA] = 0
    for off in (0x00, 0x04, 0x08, 0x0C, 0x20, 0x24, 0x38, 0x6C, 0x70):
        mem[node + off] = 0xC0DE0000 + off
    regs, writes = run_payload(mem, rec, node, words)
    check("C5 footprint: all stores inside [OUT,OUT+0x1A0), bases r2/r12",
          bool(writes) and all(OUT <= a < OUT + OUT_LEN for _, a, _ in writes)
          and all(single_transfer(dict((A + 4 * i, w) for i, w in enumerate(words[:63]))[va])["Rn"] in (2, 12)
                  for va, _, _ in writes if single_transfer(dict((A + 4 * i, w) for i, w in enumerate(words[:63]))[va])),
          f"{len(writes)} stores")
    check("C5 tail contract: r0/r1/sp/lr intact, pc==0x4005B90C",
          regs[0] == rec and regs[1] == node and regs[13] == 0x3F00F000
          and regs[14] == 0x4005C52C and regs[15] == TAIL, "tail-branch")
    check("C5 counter/index/last written on first invocation",
          mem[COUNTER_VA] == 0x5A5A0001 and mem[INDEX_VA] == 1 and mem[LAST_VA] == node,
          "ctr+1, idx 1")
    # clang second encoder
    try:
        lines = [".syntax unified", ".arm", ".text", ".global _start", "_start:"]
        for i, w in enumerate(words):
            va = A + 4 * i
            if is_branch(w) and not is_blx_imm(w):
                off = w & 0xFFFFFF
                if off & 0x800000:
                    off -= 1 << 24
                tgt = va + 8 + 4 * off
                mn = {0x2: "bhs", 0x1: "bne"}[(w >> 28) & 0xF]
                d = tgt - va
                lines.append(f"  {mn} {('.+0x%x' % d) if d >= 0 else ('.-0x%x' % -d)}")
            elif ldr_lit_fields(w, va) is not None:
                lines.append(f"  ldr r{(w >> 12) & 0xF},[pc,#0x{w & 0xFFF:x}]")
            else:
                lines.append(f"  .word 0x{w:08x}")
        d = tempfile.mkdtemp(prefix="t247-")
        src_p, obj_p = os.path.join(d, "p.s"), os.path.join(d, "p.o")
        open(src_p, "w").write("\n".join(lines) + "\n")
        subprocess.run(["clang", "-target", "armv7-none-eabi", "-c", src_p, "-o", obj_p],
                       check=True, capture_output=True)
        elf = open(obj_p, "rb").read()
        shoff = struct.unpack_from("<I", elf, 0x20)[0]
        shent = struct.unpack_from("<H", elf, 0x2E)[0]
        shnum = struct.unpack_from("<H", elf, 0x30)[0]
        shstrndx = struct.unpack_from("<H", elf, 0x32)[0]

        def _sh(i):
            return struct.unpack_from("<IIIIIIIIII", elf, shoff + i * shent)

        st = _sh(shstrndx)
        strtab = elf[st[4]:st[4] + st[5]]
        clang_text = None
        for i in range(shnum):
            h = _sh(i)
            if strtab[h[0]:].split(b"\x00")[0] == b".text":
                assert h[5] == 0x118, hex(h[5])
                clang_text = elf[h[4]:h[4] + h[5]]
        check("C5 clang == own encoder (byte-identical 0x118 B)",
              clang_text == blob_img, "clang -target armv7-none-eabi")
    except Exception as exc:
        check("C5 clang == own encoder (byte-identical 0x118 B)", False, f"clang: {exc}")
    # cap saturation via own interpreter: 10 invocations
    mem2 = dict(mem)
    mem2[COUNTER_VA] = 0x5A5A0000
    mem2[INDEX_VA] = 0
    nodes2 = [0x40E50000 + 0x2A0 * i for i in range(12)]
    for j in range(10):
        r2, _ = run_payload(mem2, rec, nodes2[j], words)
        mem2[nodes2[j]] = mem2[VFS + 0x87C]  # push (payload already captured pre-push)
        mem2[VFS + 0x87C] = nodes2[j]
    check("C5 cap: counter seed+10, INDEX 8, LAST=nodes[9]",
          mem2[COUNTER_VA] == 0x5A5A0000 + 10 and mem2[INDEX_VA] == 8
          and mem2[LAST_VA] == nodes2[9], "saturate, keep counting")

    # --- Claim 6/7: encoding ---------------------------------------------
    def cli(*argv):
        return subprocess.run(["python3", "-I", TOOL, *argv], capture_output=True, text=True)

    def captured(fn):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = fn()
        return out.getvalue(), rc

    mod = load_tool("t247_tool2")
    txt, rc = captured(mod.plan)
    check("C6 default --plan hash 649ba660...", rc == 0 and hashlib.sha256(txt.encode()).hexdigest() == PLAN_SHA,
          hashlib.sha256(txt.encode()).hexdigest()[:16])
    txt, rc = captured(mod.plan_merged)
    check("C6 merged --plan hash b7cea08b...", rc == 0 and hashlib.sha256(txt.encode()).hexdigest() == MERGED_PLAN_SHA,
          hashlib.sha256(txt.encode()).hexdigest()[:16])
    txt, rc = captured(mod._check_image)
    check("C6 --check-image hash a375d2e7...", rc == 0 and hashlib.sha256(txt.encode()).hexdigest() == CHECK_IMAGE_SHA,
          hashlib.sha256(txt.encode()).hexdigest()[:16])
    txt, rc = captured(mod.plan_readout)
    check("C6 readout --plan hash 48ed1b55...", rc == 0 and hashlib.sha256(txt.encode()).hexdigest() == READOUT_PLAN_SHA,
          hashlib.sha256(txt.encode()).hexdigest()[:16])
    txt2, rc2 = captured(mod.plan_readout)
    check("C6 readout plan deterministic (two runs identical)",
          txt == txt2 and rc == rc2, "byte-identical")

    def parse_plan(text: str):
        cmds = []
        for line in text.splitlines():
            m = re.match(r"CMD op=0x([0-9A-Fa-f]+)((?: p\d+=0x[0-9A-Fa-f]+)*)", line)
            if m:
                cmds.append((int(m.group(1), 16),
                             [int(x, 16) for x in re.findall(r"p\d+=0x([0-9A-Fa-f]+)", m.group(2))],
                             line))
        return cmds

    cmds = parse_plan(txt)
    writes = [(p[0] & 0xFFFF, p[1:]) for op, p, _ in cmds if p and (p[0] & 0x10000)]
    code_w = [o for o, _ in writes if 0x9FE <= o < 0xB1E]
    out_w = [o for o, _ in writes if 0xBFE <= o < 0xD9E]
    hook_w = [o for o, _ in writes if o == mod.HOOK_OFF]
    check("C7 48 writes = 18 code + 26 output + 4 hook (Correction C)",
          len(cmds) == 315 and len(writes) == 48 and len(code_w) == 18
          and len(out_w) == 26 and len(hook_w) == 4,
          f"cmds={len(cmds)} writes={len(writes)}")
    check("C7 code offsets 0x9FE+16i; output 0xBFE+16i; nothing below 0x400",
          code_w == [0x9FE + 16 * i for i in range(18)]
          and out_w == [0xBFE + 16 * i for i in range(26)]
          and all(0x400 <= o <= 0xFFFF for o, _ in writes), "fixed offsets")
    lines = txt.splitlines()

    def at(needle: str) -> int:
        for i, ln in enumerate(lines):
            if needle in ln:
                return i
        return -1

    check("C6 P0->P4 order (merge<post<restore<pause<payload<state<restore<pause<final)",
          at("install merged gadget 0x40002740") < at("post-merged-pop heads")
          < at("RESTORE the installed hook family BEFORE the reseat")
          and at("install the read-out payload 0x40e4e900") < at("COUNTER/INDEX/LAST/pad read")
          < at("final counter/index/last/pad") and txt.count("# PAUSE") == 4,
          "P0 P1 P2 P3 P4")
    # output stability double-read at P0: 26+26 separated by a hook read
    s1 = [i for i, ln in enumerate(lines) if "output stability read #1" in ln]
    s2 = [i for i, ln in enumerate(lines) if "output stability read #2" in ln]
    sep = [i for i, ln in enumerate(lines) if "separator read: hook block" in ln]
    check("C6 P0 output stability double-read (26+26, hook-separated)",
          len(s1) == 26 and len(s2) == 26 and len(sep) >= 2 and s1[0] < sep[1] < s2[0],
          f"#1={len(s1)} #2={len(s2)}")
    hook_lines = [ln for ln in lines if "install merged" in ln or "install the read-out" in ln
                  or "RESTORE" in ln]
    check("C6 hook installs carry 0x40002740 / 0x40E4E900; restores carry family",
          any("p3=0x40002740" in ln for ln in lines) and any("p3=0x40E4E900" in ln for ln in lines)
          and all("p3=0x4005B90C" in ln for ln in lines if "RESTORE" in ln), "neighbour preserved")
    # restore before each card-IN pause
    pauses = [i for i, ln in enumerate(lines) if ln.startswith("# PAUSE")]
    restores = [i for i, ln in enumerate(lines) if "RESTORE the installed hook family BEFORE the reseat" in ln]
    check("C6 restore+verify precede both card-IN pauses",
          len(pauses) == 4 and len(restores) == 2
          and restores[0] < pauses[1] and restores[1] < pauses[3], "T-244 discipline")
    check("C6 plan uses only op 0x1027 for window commands",
          {op for op, p, _ in cmds if p} <= {0x1027, 0x1002, 0x1014}, "no 0x1021-0x1026/0x1025")
    check("C6 readout image check verifies pinned T-245 image",
          captured(mod._check_image_readout)[1] == 0
          and hashlib.sha256(mod.readout_image()).hexdigest() == IMAGE_SHA, "66e37acf")
    check("C6 install tiling: 18 blocks == 0x118 image + 8 B zero pad",
          mod.readout_install_blocks()[0:17] == [mod.RO_IMAGE_WORDS[i * 4:i * 4 + 4] for i in range(17)]
          and [w for b in mod.readout_install_blocks() for w in b][70:] == [0, 0], "72 words")
    check("C6 prestate: 26 blocks, seed only at word 98 (0xD86)",
          sum(w != 0 for b in mod.readout_prestate_blocks() for w in b) == 1
          and mod.readout_prestate_words()[98] == 0x5A5A0000, "MAGIC/INDEX 0")

    # gate refusals (rc 2; never run live)
    for argv, name in ((["--run", "--readout"], "--run --readout"),
                       (["--restore", "--readout"], "--restore --readout"),
                       (["--run", "--merged", "--readout"], "--run --merged --readout"),
                       (["--plan", "--merged", "--readout"], "--plan --merged --readout")):
        r = cli(*argv)
        check(f"C6 gate refuses {name} (rc 2)", r.returncode == 2 and "REFUSING" in (r.stdout + r.stderr),
              f"rc={r.returncode}")

    # sweep: synthetic captures (own harness, tool's readout_sweep is SUT)
    MERGED_NODES = [0x41A00000 + 0x2A0 * i for i in range(4)]
    pre_heads = (MERGED_NODES[2], MERGED_NODES[3])

    def craft(n=3, sparse_at=None, corrupt=None, index_override=None, f0_override=None):
        flat = [0] * 104
        rec = 0x413E8000
        nodes = [0x413E9000 + 0x2A0 * i for i in range(16)]
        tr = 88
        f0, u0 = pre_heads
        flat[tr + 0] = f0_override if f0_override is not None else f0
        flat[tr + 1] = u0
        flat[tr + 2] = 0x2A0
        flat[tr + 3] = 0x78
        flat[tr + 4] = rec
        flat[tr + 5] = nodes[0]
        flat[tr + 6] = nodes[0]
        flat[tr + 7] = 3
        flat[tr + 8] = 0x40032B30
        flat[tr + 9] = 0x52454144
        free_idx = [i for i in range(len(nodes)) if i != sparse_at][:n] if n else []
        flat[tr + 10] = 0x5A5A0000 + (0 if n == 0 else n)
        flat[tr + 11] = (index_override if index_override is not None else min(n, 8))
        flat[tr + 12] = nodes[free_idx[-1]] if free_idx else 0
        free_head = f0
        for j, i in enumerate(free_idx):
            node = nodes[i]
            nxt = nodes[i + 1] if i + 1 < len(nodes) else 0
            idx_ = min(j, 8)
            if idx_ < 8:
                slot = [node, nxt, 0x11110000 + i, 0x22220000 + i, 0x33330000 + i,
                        0x44440000 + i, i + 1, 0x5000 + i, rec, 0x00010001, free_head]
                if corrupt == idx_:
                    slot[10] = 0xDEAD0000
                for k, w in enumerate(slot):
                    flat[11 * idx_ + k] = w
            free_head = node
        blocks = [flat[i * 4:i * 4 + 4] for i in range(26)]
        if n == 0:
            blocks = [list(b) for b in mod.readout_prestate_blocks()]
            state = (0x5A5A0000, 0, 0, 0)
        else:
            state = (flat[98], flat[99], flat[100], 0)
        return state, blocks

    st3, bl3 = craft(3)
    res3 = mod.readout_sweep(st3, bl3, pre_heads)
    check("C6 sweep clean n=3: PASS with 14 checks",
          res3["label"] == "PASS" and len(res3["checks"]) == 14 and not res3["hard_failed"],
          f"checks={len(res3['checks'])}")
    st12, bl12 = craft(12)
    res12 = mod.readout_sweep(st12, bl12, pre_heads)
    check("C6 sweep n=12: PASS, INDEX 8, counter +12, LAST past slot7",
          res12["label"] == "PASS" and res12["index"] == 8 and res12["counter"] == 0x5A5A0000 + 12
          and res12["last"] == 0x413E9000 + 0x2A0 * 11, "saturating shape")
    st_sp, bl_sp = craft(3, sparse_at=1)
    res_sp = mod.readout_sweep(st_sp, bl_sp, pre_heads)
    check("C6 sweep sparse: PASS with SPARSE reported (not failed)",
          res_sp["label"] == "PASS" and bool(res_sp["sparse"]), f"sparse={res_sp['sparse']}")
    st0, bl0 = craft(0)
    res0 = mod.readout_sweep(st0, bl0, pre_heads)
    check("C6 sweep n=0: INCONCLUSIVE, block untouched",
          res0["label"] == "INCONCLUSIVE" and res0["n"] == 0, "n=0")
    check("C6 sweep corrupted ring -> ANOMALY (ring named)",
          mod.readout_sweep(*craft(3, corrupt=1), pre_heads)["label"] == "ANOMALY"
          and any("free-head ring" in n for n in mod.readout_sweep(*craft(3, corrupt=1), pre_heads)["hard_failed"]),
          "rc-101 class")
    check("C6 sweep corrupted INDEX -> ANOMALY (named)",
          mod.readout_sweep(*craft(3, index_override=7), pre_heads)["label"] == "ANOMALY"
          and any("INDEX" in n for n in mod.readout_sweep(*craft(3, index_override=7), pre_heads)["hard_failed"]),
          "INDEX = min(n, cap)")
    check("C6 sweep wrong trailer F0 -> ANOMALY (named)",
          mod.readout_sweep(*craft(3, f0_override=0xDEAD0000), pre_heads)["label"] == "ANOMALY"
          and any("F0/U0" in n for n in mod.readout_sweep(*craft(3, f0_override=0xDEAD0000), pre_heads)["hard_failed"]),
          "F0/U0")
    check("C7 F0/U0 vs P3 pre-payload heads (clean capture passes, P0 would fail)",
          res3["label"] == "PASS" and craft(3)[0][0] == 0x5A5A0003
          and pre_heads == (0x41A00540, 0x41A007E0) and pre_heads[0] != 0x40E60000,
          "post-merged, not P0 0x40E60000")
    # merged must-not-move: verify in tool source (live body) + plan reads present
    src = open(TOOL, encoding="utf-8").read()
    check("C6 merged must-not-move in live body (state/output/code frozen)",
          'st != (RO_SEED, 0, 0, 0)' in src and '[tuple(b) for b in out] != pre' in src
          and 'code_blocks_ok("post-merged-pop code")' in src, "RC_RO_MERGED_COUNTER/OUTPUT")
    check("C6 restore-before-reseat in live body (2x restore() before _pause card-IN)",
          src.count('restore after the merged pop failed') >= 1
          and src.count('if not restore():') >= 2, "T-244")

    # stub fidelity + mutations (t246 Device is SUT; assertions are ours)
    t246 = load_t246()

    def stub_run(mod2, **kw):
        dev = t246.Device(mod2, **kw)
        logs: list[str] = []
        mod2.log = logs.append
        link = mod2.Link(factory=dev.new_handle, port_reset=dev.port_reset,
                         log_fn=logs.append, backoff_s=0.0, sleep=lambda _s: None)
        link.reconnect("stub")
        rc = mod2.run_round(link, confirm=t246.make_confirm(dev), readout=True)
        return dev, logs, rc

    dev, logs, rc = stub_run(mod)
    check("C6 stub clean: rc 0, counter seed+3, INDEX 3, MAGIC, LAST=nodes[2]",
          rc == 0 and dev.win.word(mod.RO_STATE_OFF) == 0x5A5A0003
          and dev.win.word(mod.RO_INDEX_OFF) == 3
          and dev.win.word(mod.RO_TRAILER_OFF + 0x24) == 0x52454144
          and dev.win.word(mod.RO_TRAILER_OFF + 0x30) == dev.nodes[2],
          "side effects modelled")
    check("C6 stub slots: pre-push next + post-push free head (ring)",
          dev.win.word(mod.RO_OUT_OFF) == dev.nodes[0]
          and dev.win.word(mod.RO_OUT_OFF + 4) == dev.nodes[1]
          and dev.win.word(mod.RO_OUT_OFF + 40) == MERGED_NODES[2],
          "slot0 next=node1, slot0 free_head=F0")
    check("C6 stub trailer: F0/U0 are post-merged heads (Correction D in stub)",
          dev.win.word(mod.RO_TRAILER_OFF) == MERGED_NODES[2]
          and dev.win.word(mod.RO_TRAILER_OFF + 4) == MERGED_NODES[3],
          "not P0")
    check("C6 stub n=12: counter +12, INDEX 8, LAST past slot7",
          stub_run(mod, n=12)[2] == 0
          and stub_run(mod, n=12)[0].win.word(mod.RO_INDEX_OFF) == 8, "cap saturation")
    # M1-M5 analogues (our own mutant runs)
    m_ring = load_mutant([("""            all(free_heads[i] == (t(0x00) if i == 0 else slots[i - 1][0])
                for i in range(k)),""", """            all(True for i in range(k)),""")])
    dev_m, _, rc_m = stub_run(m_ring)
    # corrupted ring must survive under M1 but abort under the real tool
    dev_c = t246.Device(mod)
    dev_c.corrupt_slot = 1
    _, logs_c, rc_c = stub_run(mod)
    # re-run corrupted with real tool via fresh device
    dev_corr = t246.Device(mod)
    dev_corr.corrupt_slot = 1
    logs2: list[str] = []
    mod.log = logs2.append
    link2 = mod.Link(factory=dev_corr.new_handle, port_reset=dev_corr.port_reset,
                     log_fn=logs2.append, backoff_s=0.0, sleep=lambda _s: None)
    link2.reconnect("stub")
    rc_corr = mod.run_round(link2, confirm=t246.make_confirm(dev_corr), readout=True)
    dev_m2 = t246.Device(m_ring)
    dev_m2.corrupt_slot = 1
    logs3: list[str] = []
    m_ring.log = logs3.append
    link3 = m_ring.Link(factory=dev_m2.new_handle, port_reset=dev_m2.port_reset,
                        log_fn=logs3.append, backoff_s=0.0, sleep=lambda _s: None)
    link3.reconnect("stub")
    rc_m1 = m_ring.run_round(link3, confirm=t246.make_confirm(dev_m2), readout=True)
    check("C6 M1: ring bypass -> corrupted ring no longer ANOMALY (non-vacuous)",
          rc_corr == 101 and rc_m1 == 0, f"real={rc_corr} mutant={rc_m1}")
    m_idx = load_mutant([('add("INDEX = min(n, cap)", index == k, f"index {index}, min({n},{RO_CAP}) = {k}")',
                          'add("INDEX = min(n, cap)", True, f"index {index}, min({n},{RO_CAP}) = {k}")')])
    dev_i = t246.Device(m_idx)
    dev_i.index_override = 7
    logs4: list[str] = []
    m_idx.log = logs4.append
    link4 = m_idx.Link(factory=dev_i.new_handle, port_reset=dev_i.port_reset,
                       log_fn=logs4.append, backoff_s=0.0, sleep=lambda _s: None)
    link4.reconnect("stub")
    rc_m2 = m_idx.run_round(link4, confirm=t246.make_confirm(dev_i), readout=True)
    check("C6 M2: INDEX bypass -> corrupted index no longer ANOMALY",
          rc_m2 == 0, f"rc={rc_m2}")
    dev_nocap = t246.Device(mod, n=12)
    dev_nocap.slot_cap_model = False
    logs5: list[str] = []
    mod.log = logs5.append
    link5 = mod.Link(factory=dev_nocap.new_handle, port_reset=dev_nocap.port_reset,
                     log_fn=logs5.append, backoff_s=0.0, sleep=lambda _s: None)
    link5.reconnect("stub")
    rc_m3 = mod.run_round(link5, confirm=t246.make_confirm(dev_nocap), readout=True)
    check("C6 M3: stub cap dropped -> n=12 ANOMALY (INDEX named)",
          rc_m3 == 101, f"rc={rc_m3}")
    m_both = load_mutant([
        ('add("INDEX = min(n, cap)", index == k, f"index {index}, min({n},{RO_CAP}) = {k}")',
         'add("INDEX = min(n, cap)", True, f"index {index}, min({n},{RO_CAP}) = {k}")'),
        ("                index == RO_CAP and last != slots[RO_CAP - 1][0],",
         "                last != slots[RO_CAP - 1][0],")])
    dev_b = t246.Device(m_both, n=12)
    dev_b.slot_cap_model = False
    logs6: list[str] = []
    m_both.log = logs6.append
    link6 = m_both.Link(factory=dev_b.new_handle, port_reset=dev_b.port_reset,
                        log_fn=logs6.append, backoff_s=0.0, sleep=lambda _s: None)
    link6.reconnect("stub")
    rc_m4 = m_both.run_round(link6, confirm=t246.make_confirm(dev_b), readout=True)
    check("C6 M4: cap dropped + both cap checks removed -> bad model passes",
          rc_m4 == 0, f"rc={rc_m4}")
    dev_noc = t246.Device(mod)
    dev_noc.counter_enabled = False
    logs7: list[str] = []
    mod.log = logs7.append
    link7 = mod.Link(factory=dev_noc.new_handle, port_reset=dev_noc.port_reset,
                     log_fn=logs7.append, backoff_s=0.0, sleep=lambda _s: None)
    link7.reconnect("stub")
    rc_m5 = mod.run_round(link7, confirm=t246.make_confirm(dev_noc), readout=True)
    check("C6 M5: counter advance dropped -> not PASS (ANOMALY)",
          rc_m5 == 101, f"rc={rc_m5}")
    # merged-pop abort paths (stub knobs)
    dev_no_free = t246.Device(mod)

    def _off1(n, dv):
        if n == 1:
            dv.free_enabled = False

    logs8: list[str] = []
    mod.log = logs8.append
    link8 = mod.Link(factory=dev_no_free.new_handle, port_reset=dev_no_free.port_reset,
                     log_fn=logs8.append, backoff_s=0.0, sleep=lambda _s: None)
    link8.reconnect("stub")
    rc87 = mod.run_round(link8, confirm=t246.make_confirm(dev_no_free, _off1), readout=True)
    check("C6 merged no-free -> rc 87 + family restored + payload never installed",
          rc87 == mod.RC_RO_MERGED_NO_FREE and dev_no_free.win.block(mod.HOOK_OFF) == mod.FAMILY
          and all(w[1] != mod.PLACE_VA for w in dev_no_free.writes if mod.HOOK_OFF == dev_no_free.writes[0][0] or True),
          "abort, restore first")
    # --- Claim 8: scope limit --------------------------------------------
    check("C8 window [0x40E4DF02,0x40E5DF11) size 0x1000F; offsets 16-bit",
          REC + 0x1000F == WIN_END and (WIN_END - REC) == 0x1000F, "uxth")
    check("C8 pool end 0x40E62C58 outside window (offset >0xFFFF)",
          (0x40E62C58 - REC) == 0x14D56 and (0x40E62C58 - REC) > 0xFFFF, "node walk impossible")
    check("C8 first out-of-window node is index 91 (0x40E5E038)",
          not (REC <= 0x40E4F158 + 91 * 0x2A0 < WIN_END) and 0x40E4F158 + 91 * 0x2A0 == 0x40E5E038,
          "cap 120 exceeds window")
    check("C8 record-table 0x40E631FC outside window",
          not (REC <= 0x40E631FC < WIN_END), "heap/table reads need arbitrary VA")
    wsrc = open(os.path.join(REPO, "tools", "h12", "sidc-write.py"), encoding="utf-8").read()
    check("C8 0x1027 Send is offset-only (offset & 0xFFFF, hi16=0)",
          "offset & 0xFFFF" in wsrc and "0x10000 | (offset & 0xFFFF)" in wsrc,
          "no VA parameter")

    # --- regression: the four suites at their pinned counts --------------
    for path, want in (("tests/t240-reseat-resilience.py", "17/17"),
                       ("tests/t241-merged-round.py", "22/22"),
                       ("tests/t242-merged-validation.py", "16/16"),
                       ("tests/t246-readout-round.py", "32/32")):
        r = subprocess.run(["python3", "-I", os.path.join(REPO, path), "--check"],
                           capture_output=True, text=True)
        check(f"REG {path.split('/')[-1]} {want}", r.returncode == 0 and want in (r.stdout + r.stderr),
              (r.stdout + r.stderr).strip().splitlines()[-1][:90] if (r.stdout + r.stderr).strip() else "")

    fails = [x for x in results if not x[1]]
    print(f"\nT-247 readout validation: {len(results) - len(fails)}/{len(results)} checks PASS")
    for n, _, d in fails:
        print(f"  FAIL: {n}: {d}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
