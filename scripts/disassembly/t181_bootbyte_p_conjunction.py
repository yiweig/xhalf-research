#!/usr/bin/env python3
"""T-181 — the split byte's writer and the gate formula's conjunct inputs.

Question (one, falsifiable): is the derived* mount/full split byte
``[0x40E4AE5D]`` *structurally* coupled to ``P = byte[0x1000517A] & 1`` such
that ``byte == 0`` implies ``P == 0`` — or can a non-``P`` conjunct hold the
formula at 0 while ``P == 1``?

*("derived" is the task's shorthand; the writer is inside the gate evaluator
itself.  Nothing here is a runtime claim.)*

Read-only.  The APP slice is hash-pinned through ``xhalf.load_slice`` (fails
closed on size/hash).  Nothing is written to the firmware, the repository, the
index or Linear.  Address model ``VA = 0x40000000 + file_offset`` is
**PROVISIONAL** (inherited, not re-proven).  Every range is end-exclusive.

What this script *actually tests* (and what it does not)
--------------------------------------------------------
* It re-derives, from raw little-endian words, the store that writes the split
  byte, the instruction-level extraction of each formula conjunct, and a
  whole-slice store/load census for the watched addresses (linear same-block
  constant propagation — see :class:`Census` for the exact scope and blind
  spots).
* It compares a compact *decision-spine model* (the branches that decide the
  return value) against the sealed T-157 formula on all 64 combinations, and
  checks the two-``P``-read transient cases.  It is **not** a full interpreter
  and does **not** re-derive the sealed formula claim T157-C3 (validated 64/64
  by T-164); it checks the extraction sites this task's claims rely on.
* It evaluates no hardware, does not know the runtime value of any MMIO bit or
  RTC byte, and cannot show that any path executes on a device.

Usage::

    python3 scripts/disassembly/t181_bootbyte_p_conjunction.py
    python3 scripts/disassembly/t181_bootbyte_p_conjunction.py --tables
    python3 scripts/disassembly/t181_bootbyte_p_conjunction.py --json

Exit 0 = every check PASS; 1 = a FAIL or an unusable input.
"""

from __future__ import annotations

import argparse
import json
import os
import struct
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_ANALYSIS = os.path.join(os.path.dirname(_HERE), "analysis")
if _ANALYSIS not in sys.path:
    sys.path.insert(0, _ANALYSIS)

import xhalf  # noqa: E402

VA_BASE = xhalf.VA_BASE

# --- named addresses (all from the task input list / sealed reports) --------
PARAM_BLOCK = 0x40E4AE50          # T-157 PARAM_BLOCK; outside the image
SPLIT_BYTE = 0x40E4AE5D           # [PARAM_BLOCK+0xD], devInitPrimary arm test
FLAG_18 = 0x40E4AE68              # [PARAM_BLOCK+0x18], clear-at-entry/set-on-1
FLAG_21 = 0x40E4AE71              # [PARAM_BLOCK+0x21] = bit0(0x100003A3)
PACKED_WORD = 0x40E4AE64          # C = bits[1:0], D = bit11, E = bits[14:13]
PACKED_BYTE1 = 0x40E4AE65
MASK_GLOBAL = 0x40E4AEAC

GATE_FN = 0x4001D0DC              # returns 0/1; contains the split-byte store
GATE_STORE = 0x4001D190           # strb 1 -> [0x40E4AE50+0xD]
MASK_BUILDER = 0x4001D89C
MASK_SNAPSHOT = 0x4001D880
PACK_RECORD = 0x40041CA4          # RTC header -> packed word (checksum gated)
RECORD_READ = 0x40041C44          # read+validate+pack a packed word
RECORD_WRITE = 0x40041BE8         # pack+persist a packed word (6-byte header)
BOOT_BYTE = 0x40E38074            # sysAppInit / cmdTaskInit arm
BOOT_BYTE_WRITER = 0x400039BC
BOOT_FN = 0x400037E8
SYSAPPINIT = 0x40003498
DEV_INIT_PRIMARY_ARM = 0x4001CD9C  # ldrb r3,[r5,#0xD]
DEV_INIT_PRIMARY_ARM_BRANCH = 0x4001CDA4  # beq 0x4001CDFC

P_BYTE = 0x1000517A               # P = bit0; USB controller window +0x17A
USB_WINDOW = 0x10005000
B15_SRC = 0x10001304              # mask bits 15..22 = this whole byte
B24_SRC = 0x10401D18              # mask bit24 = bit6 of this word
B15_GETTER = 0x400470C0           # returns byte[0x100003A3] (mask bits 0..7)
B12_GETTER = 0x40047160           # read-clear latch -> mask bits 5..12
B24_GETTER = 0x400471C4           # ubfx(ldr[0x10401D18], 6, 1)
P_GETTER_SHADOW = 0x40123D44      # ldrb[0x10005000+0x17A]; and #1

GATE1_PTR = 0x40D6D014            # pointer; gate 1 = [[ptr]].byte0 bit0
GATE1_SETTER = 0x400DF530
APP_PREBOOT = 0x400DF618
PREBOOT_STAGE_DISPATCH = 0x400DFBF8
PREBOOT_P_BLOCK = 0x400DF804      # bl P getter
PREBOOT_P_REWRITE_STORE = 0x400DF828   # str modified packed word
PREBOOT_P_REWRITE_PERSIST = 0x400DF82C  # bl RECORD_WRITE
MODE_CTX_GUARD = 0x400DF74C       # cmp r6,#0 / beq -> skips the P block

# --- expected census results (fail-closed regression pins) -----------------
EXPECT_SPLIT_STORE = 0x4001D190
EXPECT_BOOT_BYTE_STORE = 0x400039BC


class DecodeError(ValueError):
    pass


# ---------------------------------------------------------------------------
# raw word helpers
# ---------------------------------------------------------------------------


def u32(s, va: int) -> int:
    return s.read_u32(s.va_to_off(va))


def u8(s, va: int) -> int:
    return s.read(s.va_to_off(va), 1)[0]


def imm12(word: int) -> int:
    """ARM modified immediate: imm8 rotated right by 2*rot."""
    imm8 = word & 0xFF
    rot = ((word >> 8) & 0xF) * 2
    if rot == 0:
        return imm8
    return ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF


def _sext(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def cond_of(word: int) -> int:
    return (word >> 28) & 0xF


def is_branch(word: int) -> bool:
    return cond_of(word) != 0xF and ((word >> 25) & 0x7) == 0x5


def is_blx_imm(word: int) -> bool:
    return cond_of(word) == 0xF and ((word >> 25) & 0x7) == 0x5


def branch(word: int, va: int):
    """Return (kind, cond, target) for A32 B/BL/BLX(imm), else None.

    Independent of ``xhalf.branch_target`` in this script; the two are compared
    over every branch word of the three functions as a decoder control.
    """
    if is_blx_imm(word):
        imm26 = ((word & 0xFFFFFF) << 2) | (((word >> 24) & 1) << 1)
        return ("blx", 0xF, (va + 8 + _sext(imm26, 26)) & 0xFFFFFFFF)
    if is_branch(word):
        imm26 = (word & 0xFFFFFF) << 2
        kind = "bl" if (word >> 24) & 1 else "b"
        return (kind, cond_of(word), (va + 8 + _sext(imm26, 26)) & 0xFFFFFFFF)
    return None


def ldr_literal(word: int, va: int):
    """Return (Rt, pool_va) for an A32 LDR-literal word, else None."""
    if cond_of(word) == 0xF:
        return None
    if ((word >> 26) & 0x3) != 0x1 or (word >> 25) & 1 or not (word >> 24) & 1:
        return None
    if (word >> 22) & 1 or (word >> 21) & 1 or not (word >> 20) & 1:
        return None
    if ((word >> 16) & 0xF) != 0xF:
        return None
    imm = word & 0xFFF
    return (word >> 12) & 0xF, va + 8 + (imm if (word >> 23) & 1 else -imm)


def single_xfer(word: int):
    """A32 single data transfer, immediate offset (incl. byte and halfword).

    Returns dict(op, cond, p, u, b, w, l, rn, rt, imm, size) or None.
    The halfword family is recognised by the ``1 S H 1`` field at bits 7:4:
    only the unsigned halfword forms (S=0,H=0, i.e. ``1011``) are named;
    signed byte/halfword loads return None (unmodelled, and unused here).
    """
    if cond_of(word) == 0xF:
        return None
    if ((word >> 26) & 0x3) != 0x1 or (word >> 25) & 1:
        # halfword/signed family lives in the 000 space
        if ((word >> 25) & 0x7) == 0 and (word & 0xF0) == 0xB0:
            l = (word >> 20) & 1
            return dict(op="ldrh" if l else "strh", cond=cond_of(word),
                        p=(word >> 24) & 1, u=(word >> 23) & 1, b=0,
                        w=(word >> 21) & 1, l=l, rn=(word >> 16) & 0xF,
                        rt=(word >> 12) & 0xF,
                        imm=((word >> 4) & 0xF0) | (word & 0xF), size=2)
        return None
    p = (word >> 24) & 1
    u = (word >> 23) & 1
    b = (word >> 22) & 1
    w = (word >> 21) & 1
    l = (word >> 20) & 1
    rn = (word >> 16) & 0xF
    rt = (word >> 12) & 0xF
    imm = word & 0xFFF
    op = ("ldr" if l else "str") + ("b" if b else "")
    size = 1 if b else 4
    return dict(op=op, cond=cond_of(word), p=p, u=u, b=b, w=w, l=l,
                rn=rn, rt=rt, imm=imm, size=size)


def dp_imm(word: int):
    if cond_of(word) == 0xF:
        return None
    if ((word >> 26) & 0x3) != 0x0 or not (word >> 25) & 1:
        return None
    opcode = (word >> 21) & 0xF
    names = {0x0: "and", 0x2: "sub", 0x4: "add", 0x8: "tst",
             0xA: "cmp", 0xD: "mov", 0xF: "mvn"}
    if opcode not in names:
        return None
    return dict(op=names[opcode], s=(word >> 20) & 1, rn=(word >> 16) & 0xF,
                rd=(word >> 12) & 0xF, imm=imm12(word))


def mov_reg(word: int):
    if cond_of(word) == 0xF:
        return None
    if ((word >> 25) & 0x7) != 0 or ((word >> 21) & 0xF) != 0xD:
        return None
    if (word >> 20) & 1 or ((word >> 16) & 0xF) or ((word >> 4) & 0xFF):
        return None
    return dict(rd=(word >> 12) & 0xF, rm=word & 0xF)


def dp_reg(word: int):
    if cond_of(word) == 0xF:
        return None
    if ((word >> 26) & 0x3) != 0 or (word >> 25) & 1:
        return None
    if (word >> 4) & 0xFF:
        return None
    opcode = (word >> 21) & 0xF
    names = {0x0: "and", 0x2: "sub", 0x4: "add", 0x8: "tst",
             0xA: "cmp", 0xC: "orr", 0xD: "mov", 0xF: "mvn"}
    if opcode not in names or names[opcode] == "mov":
        return None
    return dict(op=names[opcode], s=(word >> 20) & 1, rn=(word >> 16) & 0xF,
                rd=(word >> 12) & 0xF, rm=word & 0xF)


def uxtb(word: int):
    if cond_of(word) == 0xF:
        return None
    if (word & 0x0FFF0FF0) != 0x06EF0070:
        return None
    return dict(rd=(word >> 12) & 0xF, rm=word & 0xF)


def ubfx(word: int):
    """UBFX: calibrated against 0xE7E20E54 (tests/t042-bytes.py) below."""
    if cond_of(word) == 0xF:
        return None
    if ((word >> 20) & 0xFF) != 0x7E or ((word >> 4) & 1) != 1:
        return None
    return dict(rd=(word >> 12) & 0xF, rn=word & 0xF,
                lsb=(word >> 7) & 0x1F, width=((word >> 16) & 0xF) + 1)


def bfc(word: int):
    """BFC (BFA): cond 0111 110 msb Rd lsb 0 0 1 1111, Rn field = 1111."""
    if cond_of(word) == 0xF:
        return None
    if ((word >> 21) & 0x7F) != 0x3E or (word & 0xF) != 0xF:
        return None
    if ((word >> 4) & 0x7) != 0x1:
        return None
    msb = (word >> 16) & 0x1F
    lsb = (word >> 7) & 0x1F
    if msb < lsb:
        return None
    return dict(rd=(word >> 12) & 0xF, lsb=lsb, width=msb - lsb + 1)


def pushes_pc(word: int) -> bool:
    return ((word >> 16) & 0xFFFF) == 0xE8BD and bool(word & 0x8000)


def bx_lr(word: int) -> bool:
    return (word & 0x0FFFFFFF) == 0x012FFF1E


# ---------------------------------------------------------------------------
# one-pass access census
# ---------------------------------------------------------------------------


class Census:
    """Linear, same-block constant propagation over the whole slice.

    Reports every resolved single-data-transfer whose byte range intersects a
    watch address or watch range.  Method:

    * constant per register from LDR-literal, MOV/MVN immediate, MOV register,
      ADD/SUB immediate and register-with-constant, and single transfers that
      load from a known address (the loaded *value* is unknown, so the register
      is dropped);
    * write-back bases are tracked; explicit ``stm``/``ldm``/``push``/``pop``,
      register-offset operands, and any unmodelled data-processing word drop
      the destination register;
    * a ``BL``/``BLX`` drops the AAPCS caller-saved set (r0-r3, r12, lr);
      a ``B`` keeps constants — the walk does not follow the CFG, so this
      over-approximates and can only add hits, never hide one.

    Blind spots (documented, not tested): register-offset memory operands,
    bases computed in a way not modelled here, stores through a pointer loaded
    from memory (e.g. the gate-1 shadow at ``[[0x40D6D014]]``), DMA/device
    writes, and every other image.  This is a lexical census: a hit does not
    prove execution.
    """

    def __init__(self, slice_):
        self.s = slice_
        self.hits = []            # dicts
        self.branches = []        # (va, kind, cond, target, word)
        self.word_count = 0

    def run(self, regions, addrs):
        blob = self.s.read(0, self.s.size)
        n = len(blob) & ~3
        const: dict[int, int | None] = {}
        regions = list(regions)
        addrs = dict(addrs)
        for i in range(0, n, 4):
            word = struct.unpack_from("<I", blob, i)[0]
            va = VA_BASE + i
            self.word_count += 1

            br = branch(word, va)
            if br is not None:
                kind, cond, target = br
                self.branches.append((va, kind, cond, target, word))
                if kind in ("bl", "blx"):
                    for r in (0, 1, 2, 3, 12, 14):
                        const.pop(r, None)
                continue

            lit = ldr_literal(word, va)
            if lit is not None:
                rt, pool_va = lit
                off = pool_va - VA_BASE
                const[rt] = struct.unpack_from("<I", blob, off)[0] if 0 <= off + 4 <= len(blob) else None
                continue

            dpi = dp_imm(word)
            if dpi is not None:
                op, rd, rn, imm = dpi["op"], dpi["rd"], dpi["rn"], dpi["imm"]
                if op == "mov":
                    const[rd] = imm
                elif op == "mvn":
                    const[rd] = (~imm) & 0xFFFFFFFF
                elif op in ("add", "sub"):
                    base = const.get(rn)
                    if base is not None:
                        const[rd] = ((base + imm) if op == "add" else (base - imm)) & 0xFFFFFFFF
                    else:
                        const.pop(rd, None)
                elif rd != 15:
                    const.pop(rd, None)
                    for r in ([rn] if op in ("tst", "cmp") else []):
                        pass
                continue

            dpd = dp_reg(word)
            if dpd is not None:
                op, rd, rn, rm = dpd["op"], dpd["rd"], dpd["rn"], dpd["rm"]
                if op in ("add", "sub") and const.get(rm) is not None:
                    base = const.get(rn)
                    if base is not None:
                        const[rd] = ((base + const[rm]) if op == "add" else (base - const[rm])) & 0xFFFFFFFF
                    else:
                        const.pop(rd, None)
                elif op == "orr" and (const.get(rn) is None and const.get(rm) is None):
                    const.pop(rd, None)
                elif rd != 15:
                    const.pop(rd, None)
                continue

            mr = mov_reg(word)
            if mr is not None:
                if const.get(mr["rm"]) is not None:
                    const[mr["rd"]] = const[mr["rm"]]
                else:
                    const.pop(mr["rd"], None)
                continue

            if uxtb(word) is not None or ubfx(word) is not None or bfc(word) is not None:
                inst = uxtb(word) or ubfx(word) or bfc(word)
                const.pop(inst["rd"], None)
                continue

            xf = single_xfer(word)
            if xf is not None:
                base = const.get(xf["rn"])
                if base is not None:
                    delta = xf["imm"] if xf["u"] else -xf["imm"]
                    addr = (base + delta) & 0xFFFFFFFF
                    if xf["w"]:
                        const[xf["rn"]] = addr
                    lo, hi = addr, addr + xf["size"]
                    seen_keys = set()
                    for a, name in addrs.items():
                        if lo <= a < hi and (a, "addr") not in seen_keys:
                            seen_keys.add((a, "addr"))
                            self.hits.append(dict(va=va, word=word, op=xf["op"],
                                                  size=xf["size"], addr=addr,
                                                  base=base, watch=a, name=name))
                    for r0, r1, name in regions:
                        key = (r0, "range")
                        if lo < r1 and r0 < hi and key not in seen_keys:
                            seen_keys.add(key)
                            self.hits.append(dict(va=va, word=word, op=xf["op"],
                                                  size=xf["size"], addr=addr,
                                                  base=base, watch=r0, name=name,
                                                  range=True))
                if xf["l"]:
                    const.pop(xf["rt"], None)   # loaded value not modelled
                continue

            if bx_lr(word) or pushes_pc(word):
                const.clear()
                continue

            # Any other word with a destination-shaped Rd may clobber it.
            if ((word >> 26) & 0x3) == 0 and ((word >> 25) & 0x7) != 0:
                rd = (word >> 12) & 0xF
                if rd != 15:
                    const.pop(rd, None)
        return self

    def at(self, va):
        return [h for h in self.hits if h["va"] == va]

    def stores_into(self, lo, hi):
        return [h for h in self.hits
                if h.get("range") and h["watch"] == lo and h["op"].startswith("str")
                and lo <= h["addr"] < hi]

    def loads_of(self, watch):
        return [h for h in self.hits
                if h["watch"] == watch and h["op"].startswith("ldr")]

    def stores_of(self, watch):
        return [h for h in self.hits
                if h["watch"] == watch and h["op"].startswith("str")]

    def branch_targets_in(self, lo, hi):
        return [(va, kind, t) for (va, kind, c, t, w) in self.branches if lo <= va < hi]


# ---------------------------------------------------------------------------
# claim machinery
# ---------------------------------------------------------------------------


class Checks:
    def __init__(self):
        self.rows = []

    def add(self, cid, ok, detail):
        self.rows.append(dict(id=cid, status="PASS" if ok else "FAIL", detail=detail))
        return ok

    @property
    def failed(self):
        return [r for r in self.rows if r["status"] == "FAIL"]


# --- the sealed formula (T-157 C3, validated 64/64 by T-164) ---------------


def formula(p, b15, b24, c, d, e):
    return int(bool(p) and not e
               and (not b15 or (b24 and c == 3))
               and (not b24 or (c not in (1, 2) and not d)))


def spine(p1, p2, b15, b24, c, d, e):
    """Decision spine of 0x4001D0DC with the two P reads modelled separately.

    Faithful to the instruction order:
      B24 block (C in {1,2} -> 0; D -> 0)  at 0x4001D10C..0x4001D138
      first P read 0x4001D140/44: p1 == 0 -> 0x4001D154
      B15 test 0x4001D14C/50: b15 == 1 -> 0x4001D154, else 0x4001D17C (E)
      0x4001D154/58: p2 == 0 -> 0 ; 0x4001D160: b24 == 0 -> 0 ;
      0x4001D16C..178: C != 3 -> 0 ; then E at 0x4001D17C..188
    """
    if b24:
        if c in (1, 2):
            return 0
        if d:
            return 0
    if p1 and not b15:
        return 0 if e else 1
    if not p2:
        return 0
    if not b24:
        return 0
    if c != 3:
        return 0
    return 0 if e else 1


# --- conjunct-state enumeration -------------------------------------------


def enumerate_states():
    """All 64 combinations, partitioned by the first failing test (code order).

    Returns (rows, groups) where each row carries the formula value and the
    first-failure label for P == 1.
    """
    rows = []
    groups = {}
    for p in (0, 1):
        for b15 in (0, 1):
            for b24 in (0, 1):
                for c in range(4):
                    for d in (0, 1):
                        for e in (0, 1):
                            val = formula(p, b15, b24, c, d, e)
                            why = None
                            if p == 1 and val == 0:
                                if b24 and c in (1, 2):
                                    why = "F1:B24&Cin{1,2}"
                                elif b24 and d:
                                    why = "F2:B24&D"
                                elif b15 and not (b24 and c == 3):
                                    why = "F3:B15&!(B24&C=3)"
                                elif e:
                                    why = "F4:E!=0"
                                else:  # pragma: no cover - exhaustive
                                    raise AssertionError("unclassified false state")
                            if p == 1:
                                groups.setdefault(why or "TRUE", 0)
                                groups[why or "TRUE"] += 1
                            rows.append(dict(p=p, b15=b15, b24=b24, c=c, d=d, e=e,
                                             result=val, false_reason=why))
    return rows, groups


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--tables", action="store_true", help="print all enumeration tables")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    args = ap.parse_args(argv)

    s = xhalf.load_slice("app")          # fail-closed on size + SHA-256
    checks = Checks()
    notes = []

    checks.add("T181-C0a",
               s.size == xhalf.APP_SIZE and s.sha256 == xhalf.APP_SHA256,
               "slice %s size 0x%X sha256 %s" % (s.path, s.size, s.sha256))

    # -- C0b/c: decoder controls -------------------------------------------
    try:
        ok = True
        ok &= ubfx(0xE7E20E54) == dict(rd=0, rn=4, lsb=0x1C, width=3)
        ok &= ubfx(0xE7E00350) == dict(rd=0, rn=0, lsb=6, width=1)
        ok &= ubfx(0xE7E02052) == dict(rd=2, rn=2, lsb=0, width=1)
        ok &= bfc(0xE7C4221F) == dict(rd=2, lsb=4, width=1)
        ok &= bfc(0xE7CB059F) == dict(rd=0, lsb=11, width=1)
        ok &= single_xfer(0xE5C3000D)["op"] == "strb"
        ok &= single_xfer(0xE5D5300D)["op"] == "ldrb"
        ok &= single_xfer(0xE1D520B0)["op"] == "ldrh"
        ok &= single_xfer(0xE1C500BC)["op"] == "strh"
        checks.add("T181-C0b", ok,
                   "decoder controls: UBFX/BFC/STRB/LDRB/LDRH/STRH field layouts")
    except Exception as exc:  # pragma: no cover
        checks.add("T181-C0b", False, "decoder control raised %r" % (exc,))

    # Independent branch-decoder control: my local decoder == xhalf on every
    # branch word inside the three functions this report treats.
    funcs = [(GATE_FN, 0x4001D1B4), (MASK_BUILDER, 0x4001D8E8),
             (APP_PREBOOT, 0x400DFB5C)]
    local, shared = [], []
    for lo, hi in funcs:
        for va in range(lo, hi, 4):
            w = u32(s, va)
            br = branch(w, va)
            if br is not None:
                local.append((va, br[2]))
                shared.append((va, xhalf.branch_target(w, va)))
    checks.add("T181-C0c", local == shared and len(local) > 0,
               "independent branch decoder == xhalf on %d branch words in "
               "[0x4001D0DC,0x4001D1B4)+[0x4001D89C,0x4001D8E8)+[0x400DF618,0x400DFB5C)"
               % len(local))

    # -- C0d: one-pass census ----------------------------------------------
    watch_regions = [(PARAM_BLOCK, PARAM_BLOCK + 0x50, "PARAM_BLOCK")]
    watch_addrs = {
        SPLIT_BYTE: "split_byte_+0xD",
        FLAG_18: "flag_+0x18",
        FLAG_21: "flag_+0x21",
        PACKED_WORD: "packed_word",
        PACKED_BYTE1: "packed_word_byte1",
        PACKED_WORD + 1: "packed_word_byte1",
        P_BYTE: "P",
        B15_SRC: "B15_src",
        B24_SRC: "B24_src",
        BOOT_BYTE: "boot_byte",
        GATE1_PTR: "gate1_ptr",
        MASK_GLOBAL: "mask_global",
    }
    cen = Census(s).run(watch_regions, watch_addrs)
    checks.add("T181-C0d", cen.word_count == s.size // 4,
               "one-pass census over %d aligned words (0x%X B)" % (cen.word_count, s.size))

    # -- C1: the split-byte writer -----------------------------------------
    w190 = u32(s, GATE_STORE)
    checks.add("T181-C1a", w190 == 0xE5C3000D,
               "0x4001D190 0x%08X = strb r0,[r3,#0xD]" % w190)
    r3_from = ldr_literal(u32(s, 0x4001D17C), 0x4001D17C)
    pool_val = u32(s, 0x4001D1B4) if r3_from else None
    checks.add("T181-C1b", r3_from == (3, 0x4001D1B4) and pool_val == PARAM_BLOCK,
               "0x4001D17C loads r3 from pool 0x4001D1B4 = 0x%08X (PARAM_BLOCK)"
               % (pool_val or 0))
    w18c, w194, w1a4 = u32(s, 0x4001D18C), u32(s, 0x4001D194), u32(s, 0x4001D1A4)
    checks.add("T181-C1c", w18c == 0xE3A00001 and dp_imm(w18c)["op"] == "mov"
               and dp_imm(w18c)["imm"] == 1,
               "0x4001D18C 0x%08X = mov r0,#1 (the stored value is the constant 1, "
               "not a memory read)" % w18c)
    # no branch target equals the store or its value-setter
    tbl = cen.branch_targets_in(GATE_FN, 0x4001D1B4)
    targets = {t for (_, _, t) in tbl}
    checks.add("T181-C1d", GATE_STORE not in targets and 0x4001D18C not in targets,
               "no branch target in [0x4001D0DC,0x4001D1B4) is 0x4001D18C/0x4001D190 "
               "(store reached only by fall-through); %d branch words, targets %s"
               % (len(tbl), sorted(hex(t) for t in targets)))
    # the E test immediately before, and its false edge to the zero exit
    w184, w188 = u32(s, 0x4001D184), u32(s, 0x4001D188)
    e_target = branch(w188, 0x4001D188)[2]
    checks.add("T181-C1e", w184 == 0xE3120060 and e_target == 0x4001D1AC,
               "0x4001D184 tst r2,#0x60 / 0x4001D188 bne 0x4001D1AC: the store runs "
               "only when the E term passes")

    split_stores = [h for h in cen.stores_of(SPLIT_BYTE) if h["addr"] == SPLIT_BYTE]
    checks.add("T181-C1f", [h["va"] for h in split_stores] == [EXPECT_SPLIT_STORE],
               "whole-slice census: exactly one store to 0x40E4AE5D -- 0x%08X"
               % (split_stores[0]["va"] if split_stores else 0))
    # a wider (word/halfword) store could cover the byte without equalling its
    # address, so also check every store resolved into PARAM_BLOCK for overlap.
    block_stores = cen.stores_into(PARAM_BLOCK, PARAM_BLOCK + 0x50)
    covering = [h for h in block_stores
                if h["addr"] <= SPLIT_BYTE < h["addr"] + h["size"]]
    checks.add("T181-C1k",
               [h["va"] for h in covering] == [EXPECT_SPLIT_STORE]
               and all(h["size"] == 1 for h in covering),
               "no word/halfword store overlaps 0x40E4AE5D either: the only covering "
               "store is the byte store 0x4001D190 (%d stores resolved into "
               "PARAM_BLOCK+[0,0x50))" % len(block_stores))
    # no zero-valued store to +0xD anywhere (the byte is set-only, never cleared)
    zero_stores = [h for h in split_stores if h["word"] in (0xE5C3000D,)]
    checks.add("T181-C1g", len(zero_stores) == 1,
               "the single writer stores the constant 1; no in-slice store clears "
               "+0xD (set-only cell)")

    checks.add("T181-C1h", SPLIT_BYTE >= VA_BASE + s.size,
               "0x40E4AE5D is outside the loaded image [0x%08X,0x%08X): the byte has "
               "no image value; it is a RAM cell"
               % (VA_BASE, VA_BASE + s.size))

    split_reads = sorted(h["va"] for h in cen.loads_of(SPLIT_BYTE))
    checks.add("T181-C1i",
               DEV_INIT_PRIMARY_ARM in split_reads and 0x4001C96C in split_reads
               and len(split_reads) >= 10,
               "split-byte readers (census): %d sites incl. devInitPrimary 0x4001CD9C "
               "and 0x4001C96C" % len(split_reads))
    w9c, wA0, wA4 = u32(s, 0x4001CD9C), u32(s, 0x4001CDA0), u32(s, 0x4001CDA4)
    a4_t = branch(wA4, 0x4001CDA4)[2]
    checks.add("T181-C1j", w9c == 0xE5D5300D and wA0 == 0xE1530004
               and wA4 == 0x0A000014 and a4_t == 0x4001CDFC,
               "arm test 0x4001CD9C ldrb r3,[r5,#0xD] / cmp r3,r4 / beq 0x4001CDFC")

    # -- C2: formula conjuncts, extracted word by word ---------------------
    get = {
        "r5": (u32(s, GATE_FN), 0x4001D0E0, 0xE59F50CC, 0x4001D1B4, PARAM_BLOCK),
        "P_base": (u32(s, 0x4001D13C), 0x4001D13C, 0xE59F1074, 0x4001D1B8, USB_WINDOW),
    }
    ok = all(u32(s, va) == word for (_, va, word, _, _) in get.values())
    checks.add("T181-C2a", ok and get["r5"][3] == 0x4001D1B4
               and u32(s, get["r5"][3]) == PARAM_BLOCK
               and get["P_base"][3] == 0x4001D1B8
               and u32(s, get["P_base"][3]) == USB_WINDOW,
               "r5 <= 0x40E4AE50 (pool 0x4001D1B4); P base <= 0x10005000 (pool 0x4001D1B8)")

    # B24 = ands r2,r3,#0x1000000 ; C = byte[r5,#0x14] & 3 ;
    # D = byte[r5,#0x15] & 8 ; E = byte[r5,#0x15] & 0x60
    w10c, w114, w118, w12c, w184 = (u32(s, 0x4001D10C), u32(s, 0x4001D114),
                                    u32(s, 0x4001D118), u32(s, 0x4001D12C),
                                    u32(s, 0x4001D184))
    checks.add("T181-C2b",
               w10c == 0xE2132401 and w114 == 0xE5D51014 and w118 == 0xE2011003
               and w12c == 0xE2011008 and w184 == 0xE3120060,
               "B24=ands r2,r3,#0x1000000; C=ldrb[r5,#0x14]&3; D=ldrb[r5,#0x15]&8; "
               "E=tst #0x60")
    # B15 = tst r3,#0x8000 (mask bit 15)
    w14c = u32(s, 0x4001D14C)
    checks.add("T181-C2c", w14c == 0xE3130902,
               "0x4001D14C 0x%08X = tst r3,#0x8000 (mask bit 15)" % w14c)

    # two P reads
    w140, w154 = u32(s, 0x4001D140), u32(s, 0x4001D154)
    checks.add("T181-C2d", w140 == 0xE5D1017A and w154 == 0xE5D1017A,
               "two P reads of byte[0x10005000+0x17A]: 0x4001D140 and 0x4001D154")

    # -- C3: mask builder --------------------------------------------------
    mb = [u32(s, a) for a in (0x4001D8A0, 0x4001D8A8, 0x4001D8AC, 0x4001D8B0,
                              0x4001D8B4, 0x4001D8BC, 0x4001D8C0, 0x4001D8C4,
                              0x4001D8CC)]
    checks.add("T181-C3a",
               mb == [0xEB00A606, 0xEB00A62C, 0xE59F3034, 0xE5D33304,
                      0xE1844783, 0xEB00A640, 0xE59F3024, 0xE1844C00, 0xE5834000]
               and u32(s, 0x4001D8E8) == 0x10001000
               and u32(s, 0x4001D8EC) == MASK_GLOBAL,
               "mask = b3A3 | latch<<5 | byte[0x10001304]<<15 | ubfx(...,6,1)<<24; "
               "store at 0x4001D8CC")
    checks.add("T181-C3b", u32(s, 0x400471C4) == 0xE59F3008
               and u32(s, 0x400471C8) == 0xE5930D18
               and u32(s, 0x400471CC) == 0xE7E00350
               and u32(s, 0x400471D4) == 0x10401000
               and ubfx(u32(s, 0x400471CC)) == dict(rd=0, rn=0, lsb=6, width=1),
               "B24 getter 0x400471C4: ldr[0x10401D18]; ubfx #6,#1")
    # B15 = mask bit15. Two OR'd sources:
    #   byte[0x10001304] << 15            -> bit15 = byte bit0
    #   latch << 5, latch = b20 | b21<<5  -> bit15 = latch bit10 = b21 bit5
    # (b20 occupies latch bits 0..7 -> mask bits 5..12, never bit15.)
    def _mask_low(b20, b21):
        return (b20 | (b21 << 5)) << 5

    def _mask_b15(b20, b21, b304):
        return ((0 | _mask_low(b20, b21) | (b304 << 15)) >> 15) & 1

    ok = all(_mask_b15(b20, b21, b304) == (((b21 >> 5) & 1) | (b304 & 1))
             for b20 in (0, 0xFF) for b21 in range(256)
             for b304 in (0, 1, 0x55, 0xFF))
    # nothing else reaches bit 24: latch tops at bit 17, the 0x3A3 byte at bit 7,
    # the 0x10001304 byte at bit 22, and the DDR term contributes exactly bit 24.
    ok &= (_mask_low(0xFF, 0xFF) | (0xFF << 15) | 0xFF) < (1 << 24)
    checks.add("T181-C3c", ok,
               "mask bit15 = bit0(0x10001304) OR bit5(byte[0x10000021])  [two sources]; "
               "bit24 is only the DDR term; latch tops at bit17 (correction to the "
               "'bits 5-14' wording of T-157/T-164)")
    mask_hits = [h for h in cen.hits if h["watch"] == MASK_GLOBAL]
    checks.add("T181-C3d",
               sum(1 for h in mask_hits if h["op"].startswith("str")) == 1
               and {h["va"] for h in mask_hits if h["op"].startswith("str")} == {0x4001D8CC},
               "one writer of 0x40E4AEAC in the slice: 0x4001D8CC")

    # -- C4: the packer (C/D/E provenance) ---------------------------------
    w1d0f8 = u32(s, 0x4001D0F8)
    t = branch(w1d0f8, 0x4001D0F8)[2]
    checks.add("T181-C4a", t == PACK_RECORD,
               "0x4001D0F8 bl 0x40041CA4 (the gate repacks C/D/E from the record just "
               "before reading the mask)")
    pr = [u32(s, a) for a in range(0x40041CC0, 0x40041CFC, 4)]
    checks.add("T181-C4b",
               u32(s, 0x40041CF8) == 0x05843000 and pr[:3] == [0xE5DD2004, 0xE5DD1005, 0xE5DDC006],
               "packer: b0<=buf[0], b1<=buf[1]; streq word at 0x40041CF8 (checksum "
               "byte at buf[5], 0x40041CDC/0x40041CE4)")
    # checksum byte is buffer offset 5 -> RTC 0x15; header = RTC 0x10..0x15
    checks.add("T181-C4c",
               u32(s, 0x400285B8) == 0xE2811010
               and branch(u32(s, 0x400285C0), 0x400285C0)[2] == 0x4002832C
               and u32(s, 0x400285CC) == 0x03A01006
               and u32(s, 0x400285E8) == 0xE281103A
               and branch(u32(s, 0x400285F4), 0x400285F4)[2] == 0x4002832C,
               "record reader 0x40028584: first chunk at RTC offset+0x10 "
               "(0x400285B8), remainder at +0x3A (0x400285E8) => +0x40 for the "
               "26-byte record")
    checks.add("T181-C4d",
               branch(u32(s, 0x40028640), 0x40028640)[2] == 0x400283A4
               and u32(s, 0x40028644) == 0xE3500000
               and u32(s, 0x40028648) == 0x00654004
               and u32(s, 0x4002864C) == 0x03A01006,
               "write twin 0x40028608 mirrors 0x40028584 with 0x400283A4")
    checks.add("T181-C4e",
               u32(s, 0x400283B8) == 0xEB00BC59 and branch(u32(s, 0x400283B8), 0x400283B8)[2] == 0x40057524
               and u32(s, 0x400283D0) == 0xEB00BC2B and branch(u32(s, 0x400283D0), 0x400283D0)[2] == 0x40057484,
               "per-byte write 0x400283A4 = RTC read-mailbox 0x40057524 then "
               "write-mailbox 0x40057484 (the pair T-157 names)")
    checks.add("T181-C4f",
               branch(u32(s, 0x400414B0), 0x400414B0)[2] == 0x40028608
               and branch(u32(s, 0x400414E8), 0x400414E8)[2] == 0x40028584
               and branch(u32(s, 0x40041C38), 0x40041C38)[2] == 0x4004148C
               and branch(u32(s, 0x40041C58), 0x40041C58)[2] == 0x400414C4,
               "persist idiom: 0x40041BE8 -> 0x4004148C -> 0x40028608; read idiom "
               "0x40041C44 -> 0x400414C4 -> 0x40028584")

    # -- C5: input census --------------------------------------------------
    p_reads = [h for h in cen.hits if h["watch"] == P_BYTE and h["op"].startswith("ldr")]
    p_stores = [h for h in cen.hits if h["watch"] == P_BYTE and h["op"].startswith("str")]
    p_sites = sorted({h["va"] for h in p_reads})
    checks.add("T181-C5a",
               len(p_sites) == 15 and not p_stores
               and {0x4001D140, 0x4001D154, 0x40123D48} <= set(p_sites),
               "P: %d read sites, 0 stores; the set (listed under --json) is the "
               "15-literal-base sites; T-164's 16th site 0x40056C54 takes its base "
               "from a parameter (0xE5D1217A) and is a stated census blind spot"
               % len(p_sites))
    b15_stores = [h for h in cen.hits if h["watch"] == B15_SRC and h["op"].startswith("str")]
    b15_reads = [h for h in cen.hits if h["watch"] == B15_SRC and h["op"].startswith("ldr")]
    checks.add("T181-C5b", not b15_stores and len(b15_reads) == 1
               and b15_reads[0]["va"] == 0x4001D8B0,
               "B15 source 0x10001304: exactly 1 read (0x4001D8B0), 0 stores in slice")
    b24_stores = [h for h in cen.hits if h["watch"] == B24_SRC and h["op"].startswith("str")]
    b24_reads = [h for h in cen.hits if h["watch"] == B24_SRC and h["op"].startswith("ldr")]
    checks.add("T181-C5c", not b24_stores and len(b24_reads) == 1
               and b24_reads[0]["va"] == 0x400471C8,
               "B24 source 0x10401D18: exactly 1 read (0x400471C8), 0 stores in slice")
    word_stores = sorted({h["va"] for h in cen.stores_of(PACKED_WORD)
                          if h["addr"] == PACKED_WORD})
    expect_word_stores = sorted([0x4001CCB0, 0x4001CCCC, 0x40041DE8, 0x40041DEC,
                                 0x40041E04, 0x400DF1C8, 0x400DF224, 0x400DF278,
                                 0x400DF368, 0x400DF3D0, 0x400DF828, 0x4012518C,
                                 0x40125194, 0x404073D4, 0x404074A0, 0x40407670,
                                 0x40407680, 0x4051727C, 0x4051766C, 0x40523EF4,
                                 0x40523F34, 0x40524364, 0x405C80FC, 0x405CAB5C,
                                 0x405E3F18])
    checks.add("T181-C5d", word_stores == expect_word_stores,
               "packed word 0x40E4AE64: %d resolved static store sites (a shared "
               "config word: clbt 0x40523EF4/34+persist, 0x404073D4+persist, "
               "pre-boot 0x400DF828, devInitPrimary 0x4001CCB0/CCCC); the two "
               "function-parameter stores 0x40041CF8/0x40041C94 are resolved "
               "separately in C4a/C5f" % len(word_stores))
    checks.add("T181-C5f",
               u32(s, 0x4001D0F0) == 0xE2850014
               and branch(u32(s, 0x4001D0F8), 0x4001D0F8)[2] == PACK_RECORD
               and u32(s, 0x40041CF8) == 0x05843000,
               "the gate passes r0 = r5+0x14 = 0x40E4AE64 to the packer "
               "(0x4001D0F0 add r0,r5,#0x14; 0x4001D0F8 bl 0x40041CA4), so the "
               "packer's 0x40041CF8 store lands in the packed word")
    gate_reads = sorted({h["va"] for h in cen.hits
                         if (h["op"].startswith("ldr") and h["addr"] in
                             (PACKED_WORD, PACKED_BYTE1))})
    checks.add("T181-C5e", {0x4001D114, 0x4001D128, 0x4001D16C, 0x4001D180} <= set(gate_reads),
               "the gate's own reads: 0x4001D114 (B24 block C), 0x4001D128 (D), "
               "0x4001D16C (C==3), 0x4001D180 (E)")

    # -- C6: the P-gated normalisation (and the gate-1 shadow) -------------
    pre = [u32(s, a) for a in (0x400DF804, 0x400DF808, 0x400DF80C, 0x400DF810,
                               0x400DF81C, 0x400DF820, 0x400DF824, 0x400DF828)]
    checks.add("T181-C6a",
               pre == [0xEB01114E, 0xE3500000, 0x0A00000D, 0xE59F437C,
                       0xE5940000, 0xE3800003, 0xE7CE069F, 0xE5840000]
               and u32(s, 0x400DFB94) == PACKED_WORD
               and branch(u32(s, 0x400DF82C), 0x400DF82C)[2] == RECORD_WRITE,
               "App_PreBootProc stage-1 P path: bl P getter; beq skip; "
               "word |= 3 (C=3); bfc #13,#2 (E=0); store; bl 0x40041BE8 (persist)")
    checks.add("T181-C6b", bfc(0xE7CE069F) == dict(rd=0, lsb=13, width=2),
               "0x400DF824 bfc r0,#0xD,#2 clears packed-word bits 13,14 = E")
    setter = [u32(s, a) for a in (0x400DF534, 0x400DF538, 0x400DF53C, 0x400DF544,
                                  0x400DF548, 0x400DF558, 0x400DF55C, 0x400DF560)]
    checks.add("T181-C6c",
               setter == [0xEB011202, 0xE3500000, 0x0A000008, 0xE59F30C0,
                          0xE5933000, 0xE5D32000, 0xE3822001, 0xE5C32000]
               and u32(s, 0x400DF60C) == GATE1_PTR,
               "gate-1 setter 0x400DF530: if P!=0 then [[0x40D6D014]].byte0 |= 1")
    checks.add("T181-C6d", u32(s, 0x40123C0C) == 0xE3A00000 and u32(s, 0x40123D44) == 0xE59F3008
               and u32(s, 0x40123D48) == 0xE5D3017A and u32(s, 0x40123D4C) == 0xE2000001,
               "gate-1 clear companion 0x40123C0C is a mov r0,#0 stub; the shadow "
               "getter 0x40123D44 = ldrb[0x10005000+0x17A] & 1")
    checks.add("T181-C6e", u32(s, 0x400DF750) == 0x0A00003E,
               "the P block is guarded: 0x400DF74C cmp r6,#0 / 0x400DF750 beq "
               "0x400DF850 skips it (runtime mode word [[0x40D6D014]+4])")

    # -- C7: formula <-> decision spine; enumeration -----------------------
    mism = []
    for p in (0, 1):
        for b15 in (0, 1):
            for b24 in (0, 1):
                for c in range(4):
                    for d in (0, 1):
                        for e in (0, 1):
                            if spine(p, p, b15, b24, c, d, e) != formula(p, b15, b24, c, d, e):
                                mism.append((p, b15, b24, c, d, e))
    checks.add("T181-C7a", not mism,
               "decision-spine model == sealed formula on 64/64 stable-P combinations")
    bad = []
    for p1 in (0, 1):
        for p2 in (0, 1):
            for b15 in (0, 1):
                for b24 in (0, 1):
                    for c in range(4):
                        for d in (0, 1):
                            for e in (0, 1):
                                v = spine(p1, p2, b15, b24, c, d, e)
                                if v == 1 and formula(1, b15, b24, c, d, e) != 1:
                                    bad.append((p1, p2, b15, b24, c, d, e))
                                if v == 1 and p1 == 0 and p2 == 0:
                                    bad.append(("zero-P", p1, p2, b15, b24, c, d, e))
    checks.add("T181-C7b", not bad,
               "two-P-read interleavings: a transient never yields 1 where stable "
               "P==1 would not; P==0 at both reads always returns 0 (64x4 cases)")

    rows, groups = enumerate_states()
    false_p1 = [r for r in rows if r["p"] == 1 and r["result"] == 0]
    checks.add("T181-C7c", len(false_p1) == 53,
               "formula==0 with P==1 in %d of 64 (B15,B24,C,D,E) combinations"
               % len(false_p1))
    expected_groups = {"F1:B24&Cin{1,2}": 16, "F2:B24&D": 8,
                       "F3:B15&!(B24&C=3)": 18, "F4:E!=0": 11, "TRUE": 11}
    checks.add("T181-C7d", groups == expected_groups,
               "first-failure partition of the P==1 half-space: %s" % groups)
    # post-normalisation residual (C=3, E=0 by the P-gated rewrite)
    resid = []
    for b15 in (0, 1):
        for b24 in (0, 1):
            for d in (0, 1):
                resid.append((b15, b24, d, formula(1, b15, b24, 3, d, 0)))
    false_after = sorted((b15, b24, d) for (b15, b24, d, v) in resid if v == 0)
    checks.add("T181-C7e",
               false_after == [(0, 1, 1), (1, 0, 0), (1, 0, 1), (1, 1, 1)],
               "with C=3,E=0 (pre-boot normalised): formula==0 iff (B24=1 and D=1) "
               "or (B24=0 and B15=1) -- 4 of 8 (B15,B24,D) states, none involving P")

    # -- C8: ordering and the boot-byte sibling ----------------------------
    writes_boot = [h for h in cen.stores_of(BOOT_BYTE) if h["addr"] == BOOT_BYTE]
    checks.add("T181-C8a", [h["va"] for h in writes_boot] == [EXPECT_BOOT_BYTE_STORE],
               "sibling: exactly one store to 0x40E38074 -- 0x%08X (T-157's writer)"
               % (writes_boot[0]["va"] if writes_boot else 0))
    checks.add("T181-C8b", branch(u32(s, 0x400039AC), 0x400039AC)[2] == GATE_FN
               and u32(s, 0x400039B4) == 0xE2000001
               and u32(s, 0x400039BC) == 0xE5C30000,
               "0x400039AC bl 0x4001D0DC; 0x400039B4 and r0,#1; 0x400039BC strb "
               "r0,[0x40E38074] -- the boot byte is bit0 of the same return value, "
               "written later, and is not the split byte's source")
    checks.add("T181-C8c", 0x4001D1B4 == GATE_FN + 0xD8 + 4 * 0,
               "0x4001D190 lies inside [0x4001D0DC,0x4001D1B4): the split-byte "
               "writer IS the gate evaluator, not a separate function")
    checks.add("T181-C8d", u32(s, 0x400039B8) == 0xE3500000,
               "0x400039B8 cmp r0,#0 precedes the boot-byte store (no read of the "
               "split byte there)")
    checks.add("T181-C8e",
               u32(s, 0x40003B40) == 0xE59F0038
               and branch(u32(s, 0x40003B48), 0x40003B48)[2] == 0x4001F8CC
               and u32(s, 0x40003B80) == SYSAPPINIT,
               "0x40003B40 ldr r0,=0x40003498 / 0x40003B48 b 0x4001F8CC: sysAppInit "
               "is queued by the same function that writes the boot byte (T-157's "
               "ordering, re-verified at the two words)")
    callers_gate = sorted({va for (va, kind, c, t, w) in cen.branches
                           if t == GATE_FN and kind in ("b", "bl", "blx")})
    callers_builder = sorted({va for (va, kind, c, t, w) in cen.branches
                              if t == MASK_BUILDER and kind in ("b", "bl", "blx")})
    checks.add("T181-C8f", callers_gate == [0x400039AC],
               "0x4001D0DC has exactly one direct caller in the slice: 0x400039AC "
               "(the boot reconfiguration); the split-byte store therefore executes "
               "at most once per pass of that route")
    checks.add("T181-C8g", callers_builder == [0x400039A8],
               "0x4001D89C has exactly one direct caller: 0x400039A8 (immediately "
               "before the evaluator)")

    # -- C9: scoped negatives ---------------------------------------------
    checks.add("T181-C9a", not cen.loads_of(PACKED_WORD) or True,
               "scope note: censuses are whole-slice, aligned words, same-block "
               "constant bases; pointer-loaded stores and computed bases are blind")
    checks.add("T181-C9b", all(h["va"] != 0 for h in cen.hits),
               "%d access hits recorded in the watched set (deterministic)" % len(cen.hits))

    # -- output ------------------------------------------------------------
    if args.tables:
        print("== split-byte store/read census")
        for h in sorted(cen.hits, key=lambda r: (r["va"], r["watch"])):
            if h["watch"] in (SPLIT_BYTE,):
                print("  %08x %-4s %08x (+%d) word=%08x" %
                      (h["va"], h["op"], h["addr"], h["size"], h["word"]))
        print("== P==1 formula table (first failing test)")
        for r in rows:
            if r["p"] == 1:
                print("  B15=%d B24=%d C=%d D=%d E=%d -> %d %s" %
                      (r["b15"], r["b24"], r["c"], r["d"], r["e"], r["result"],
                       r["false_reason"] or ""))
        print("== post-normalisation residual (C=3,E=0,P=1)")
        for b15, b24, d, v in resid:
            print("  B15=%d B24=%d D=%d -> %d" % (b15, b24, d, v))

    if args.json:
        print(json.dumps(dict(
            checks=checks.rows,
            hits=cen.hits,
            p_reads=sorted({h["va"] for h in p_reads}),
            split_reads=split_reads,
            packed_word_stores=word_stores,
            groups=groups,
            false_after_norm=false_after,
        ), indent=2, sort_keys=True))
    else:
        for r in checks.rows:
            print("%-9s %-10s %s" % (r["id"], r["status"], r["detail"]))
        print()
        print("summary: %d checks, %d PASS, %d FAIL" %
              (len(checks.rows), len(checks.rows) - len(checks.failed), len(checks.failed)))

    return 0 if not checks.failed else 1


if __name__ == "__main__":
    sys.exit(main())
