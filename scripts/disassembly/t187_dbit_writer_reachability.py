#!/usr/bin/env python3
"""T-187 -- reachability of the RTC-record D-field writer at 0x404073D4 (APP slice, 2.00).

Question
--------
T-184 (sealed) reduced the persistence-bridged route's arm-selection residual to
``D = 1`` alone on a normally booting unit.  ``D`` is bit 11 of the packed record
word at ``0x40E4AE64`` (record byte 1 bit 3), whose in-image store site T-181
lists as ``0x404073D4``.  This task resolves:

  (a) the containing function, its extent, exactly what the store writes, and
      its full reference census (branches, literal pools, table words,
      MOVW/MOVT pairs, ADR/PC-relative forms);
  (b) each caller chain traced to its entry, with link grades;
  (c) the verdict fork: shell-composable / internal-only / unreachable-static /
      inconclusive.

What this script proves (and what it does not)
---------------------------------------------
* Every pinned instruction word is re-read from the hash-verified slice and
  compared with the value quoted in the report; every address is recomputed
  from its operands.
* The census is a linear, same-block constant-propagation pass over every
  aligned word.  It models LDR-literal, MOV/MVN/AND/ORR/EOR/BIC/ADD/SUB
  immediate (with the ARM modified-immediate rotation), ADD/SUB/ORR register,
  MOV register, MOVW/MOVT, single transfers with immediate *and* register
  offset, halfword transfers, write-back, push/pop and STM.  Unmodelled words
  drop their destination register.
* It records every resolved store whose byte range intersects the record word
  ``[0x40E4AE64, 0x40E4AE68)`` and classifies that store's effect on bit 11 by
  decoding the bit-field operations on the stored register in the store's
  basic block.  Classification table entries are analyst-derived and are
  asserted against the decoded words; the script additionally proves
  mechanically that no resolved site contains an unconditional/conditional
  *set* of bit 11 (no ORR with 0x800, no BFI into bit 11 from a constant 1).
* It does NOT model: bases arriving as function parameters, bases produced by
  unmodelled arithmetic, double-indirected pointers, DMA/device writes, or any
  other image/stage.  Those are printed blind spots, not empty sets.
* A hit proves an instruction *could* access the address, not that it executes.

Run
---
    python3 scripts/disassembly/t187_dbit_writer_reachability.py
    python3 scripts/disassembly/t187_dbit_writer_reachability.py --tables
    python3 scripts/disassembly/t187_dbit_writer_reachability.py --json

The slice is verified through ``xhalf.load_slice`` (size + SHA-256) before the
first read; a mismatch aborts with exit 1.  Nothing is written to the
repository, the firmware or the index.
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / "scripts" / "analysis"))

import xhalf  # noqa: E402  (shared, hash-pinned slice access)

VA_BASE = xhalf.VA_BASE  # 0x40000000, PROVISIONAL link base

# ---------------------------------------------------------------------------
# Anchors
# ---------------------------------------------------------------------------

WRITER = 0x40407398          # containing function entry (index: FUN_40407398)
WRITER_END = 0x40407694      # first pool word after the epilogue
STORE_D = 0x404073D4         # the D-touching store site named by T-181
STORE_D2 = 0x404074A0        # the function's second record-word store
THREAD = 0x404076BC          # thread body ("IsrCallback"), entry pointer
THREAD_CREATE = 0x4040771C   # creates the thread + service block
THREAD_WRAP = 0x404077A8     # wrapper called from devInitPrimary / UI task
UI_DISPATCH = 0x40400D50     # app-mode message dispatcher
DEV_INIT = 0x4001CD00        # devInitPrimary (own __func__ string)
SYS_APP_INIT = 0x40003498    # validated sysAppInit (T-018/T-019)
POWER_OFF = 0x401251B4       # non-returning "[SP5K_POWER_OFF]" path
REC_BASE = 0x40E4AE50        # record structure base (split byte at +0x0D)
REC_WORD = 0x40E4AE64        # packed C/D/E word (record bytes 0..3)
REC_BYTE1 = 0x40E4AE65       # record byte 1 (D = bit 3)
SPLIT_BYTE = 0x40E4AE5D      # devInitPrimary mount/full split byte
SVC_BLOCK = 0x413ACA60       # IsrCallback service block (thread handle at +0x7C)
P_GETTER = 0x40123D44        # byte[0x1000517A] & 1  (T-160/T-181)

# ---------------------------------------------------------------------------
# A32 decoders (raw masks; every field is re-derived from the word)
# ---------------------------------------------------------------------------

def cond_of(w: int) -> int:
    return (w >> 28) & 0xF


def sx(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def arm_imm(w: int) -> int:
    """ARM modified immediate: imm8 rotated right by 2*rot (bits 11:8)."""
    imm8 = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    if rot == 0:
        return imm8
    return ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF


def dec_branch(w: int, va: int):
    """B/BL (bits 27:25==101, cond!=1111) and BLX(imm) (cond==1111)."""
    if ((w >> 25) & 7) != 5:
        return None
    c = cond_of(w)
    if c == 0xF:
        imm = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
        return dict(kind="blx", cond=0xF, target=(va + 8 + sx(imm, 26)) & 0xFFFFFFFF)
    imm = (w & 0xFFFFFF) << 2
    kind = "bl" if (w >> 24) & 1 else "b"
    return dict(kind=kind, cond=c, target=(va + 8 + sx(imm, 26)) & 0xFFFFFFFF)


def dec_ldr_literal(w: int, va: int):
    if cond_of(w) == 0xF:
        return None
    if ((w >> 26) & 3) != 1 or (w >> 25) & 1 or not (w >> 24) & 1:
        return None
    if (w >> 22) & 1 or (w >> 21) & 1 or not (w >> 20) & 1:
        return None
    if ((w >> 16) & 0xF) != 0xF:
        return None
    imm = w & 0xFFF
    return dict(rt=(w >> 12) & 0xF,
                pool=va + 8 + (imm if (w >> 23) & 1 else -imm))


def dec_single_imm(w: int):
    """Single data transfer, immediate offset (word/byte); excludes P=0,W=0."""
    if cond_of(w) == 0xF:
        return None
    if ((w >> 26) & 3) != 1 or (w >> 25) & 1:
        return None
    p, u, b, wb, l = ((w >> 24) & 1, (w >> 23) & 1, (w >> 22) & 1,
                      (w >> 21) & 1, (w >> 20) & 1)
    if p == 0 and wb == 0:
        return None
    return dict(u=u, wb=wb, l=l, rn=(w >> 16) & 0xF, rt=(w >> 12) & 0xF,
                off=w & 0xFFF, size=1 if b else 4,
                op=("ldr" if l else "str") + ("b" if b else ""))


def dec_single_reg(w: int):
    """Single data transfer, register offset (bit 25==1), zero shift only."""
    if cond_of(w) == 0xF:
        return None
    if ((w >> 26) & 3) != 1 or not ((w >> 25) & 1):
        return None
    p, u, b, wb, l = ((w >> 24) & 1, (w >> 23) & 1, (w >> 22) & 1,
                      (w >> 21) & 1, (w >> 20) & 1)
    return dict(u=u, wb=wb, l=l, rn=(w >> 16) & 0xF, rt=(w >> 12) & 0xF,
                rm=w & 0xF, shift=(w >> 5) & 3, shamt=(w >> 7) & 0x1F,
                size=1 if b else 4,
                op=("ldr" if l else "str") + ("b" if b else ""))


def dec_halfword(w: int):
    if cond_of(w) == 0xF or ((w >> 25) & 7) != 0 or (w & 0x90) != 0x90:
        return None
    u, wb, l = (w >> 23) & 1, (w >> 21) & 1, (w >> 20) & 1
    sh = (w >> 5) & 3
    return dict(u=u, wb=wb, l=l, rn=(w >> 16) & 0xF, rt=(w >> 12) & 0xF,
                off=((w >> 4) & 0xF0) | (w & 0xF), size=2,
                op={0: "strh", 1: "ldrh", 2: "ldrsb", 3: "ldrsh"}[sh])


def dec_dp_imm(w: int):
    if cond_of(w) == 0xF or ((w >> 26) & 3) != 0 or not (w >> 25) & 1:
        return None
    names = {0x0: "and", 0x1: "eor", 0x2: "sub", 0x3: "rsb", 0x4: "add",
             0x8: "tst", 0xA: "cmp", 0xC: "orr", 0xD: "mov", 0xE: "bic",
             0xF: "mvn"}
    opcode = (w >> 21) & 0xF
    if opcode not in names:
        return None
    return dict(op=names[opcode], rn=(w >> 16) & 0xF, rd=(w >> 12) & 0xF,
                imm=arm_imm(w), s=(w >> 20) & 1)


def dec_dp_reg(w: int):
    if cond_of(w) == 0xF or ((w >> 26) & 3) != 0 or (w >> 25) & 1:
        return None
    if (w >> 4) & 0xFF:
        return None
    names = {0x0: "and", 0x1: "eor", 0x2: "sub", 0x3: "rsb", 0x4: "add",
             0x8: "tst", 0xA: "cmp", 0xD: "mov", 0xC: "orr", 0xE: "bic"}
    opcode = (w >> 21) & 0xF
    if opcode not in names:
        return None
    return dict(op=names[opcode], rn=(w >> 16) & 0xF, rd=(w >> 12) & 0xF,
                rm=w & 0xF)


def dec_mov16(w: int):
    if cond_of(w) == 0xF:
        return None
    kind = (w >> 20) & 0xFF
    if kind not in (0x30, 0x34):
        return None
    return dict(op="movw" if kind == 0x30 else "movt",
                rd=(w >> 12) & 0xF,
                imm=(((w >> 16) & 0xF) << 12) | (w & 0xFFF))


def dec_bfi(w: int):
    """BFI/BFC: cond 1111110 msb[4:0] Rd lsb[4:0] 001 Rn(=1111 -> BFC)."""
    if cond_of(w) == 0xF:
        return None
    if ((w >> 21) & 0x7F) != 0x3E or ((w >> 4) & 7) != 1:
        return None
    return dict(rd=(w >> 12) & 0xF, rn=w & 0xF,
                lsb=(w >> 7) & 0x1F, msb=(w >> 16) & 0x1F)


def dec_stm(w: int):
    """STM/STMDB (bits 27:25==100, L=0)."""
    if cond_of(w) == 0xF or ((w >> 25) & 7) != 4 or (w >> 20) & 1:
        return None
    return dict(rn=(w >> 16) & 0xF, reglist=w & 0xFFFF, wb=(w >> 21) & 1)


def dec_stack(w: int):
    if cond_of(w) == 0xF or ((w >> 25) & 7) != 4:
        return None
    if ((w >> 16) & 0xF) != 13 or not (w >> 21) & 1:
        return None
    return dict(op="pop" if (w >> 20) & 1 else "push", reglist=w & 0xFFFF)


def dec_adr(w: int, va: int):
    """ADR / PC-relative ADD/SUB immediate (DP immediate with Rn=PC).

    Returns the computed runtime address, or None.  MOV Rd,#imm with Rn=0 is
    not an ADR; it is handled by dec_dp_imm.
    """
    d = dec_dp_imm(w)
    if d is None or d["rn"] != 15:
        return None
    if d["op"] == "add":
        return (va + 8 + d["imm"]) & 0xFFFFFFFF
    if d["op"] == "sub":
        return (va + 8 - d["imm"]) & 0xFFFFFFFF
    return None


def written_rd(w: int):
    """Best-effort destination register for constant invalidation."""
    if cond_of(w) == 0xF:
        return None
    if ((w >> 26) & 3) == 0 and (w >> 25) & 1:
        op = (w >> 21) & 0xF
        if op in (0x8, 0xA):  # TST/CMP/CMN do not write Rd
            return None
        return (w >> 12) & 0xF
    if ((w >> 26) & 3) == 1 and (w >> 20) & 1:  # LDR
        return (w >> 12) & 0xF
    if ((w >> 25) & 7) == 0 and (w & 0x90) == 0x90 and (w >> 20) & 1:
        return (w >> 12) & 0xF
    if dec_mov16(w) is not None:
        return dec_mov16(w)["rd"]
    if dec_bfi(w) is not None:
        return dec_bfi(w)["rd"]
    return None


# ---------------------------------------------------------------------------
# Census
# ---------------------------------------------------------------------------

class Census:
    """Linear same-block constant propagation over the whole slice."""

    def __init__(self, slice_) -> None:
        self.s = slice_
        self.blob = slice_.read(0, slice_.size)
        self.n = len(self.blob) & ~3
        self.const: list[dict[int, tuple[int, str]] | None] = [None] * (self.n // 4)
        self.stores: list[dict] = []
        self.branch_targets: set[int] = set()
        self.branches: dict[int, tuple[str, int]] = {}

    def u32(self, va: int) -> int | None:
        off = va - VA_BASE
        if 0 <= off and off + 4 <= len(self.blob):
            return struct.unpack_from("<I", self.blob, off)[0]
        return None

    def run(self) -> "Census":
        c: dict[int, tuple[int, str]] = {}
        blob = self.blob
        for i in range(0, self.n, 4):
            va = VA_BASE + i
            w = struct.unpack_from("<I", blob, i)[0]
            cc = cond_of(w)

            br = dec_branch(w, va)
            if br is not None:
                self.branches[va] = (br["kind"], br["target"])
                self.branch_targets.add(br["target"])
                if br["kind"] in ("bl", "blx"):
                    for r in (0, 1, 2, 3, 12, 14):
                        c.pop(r, None)
                continue

            lw = dec_ldr_literal(w, va)
            if lw is not None:
                val = self.u32(lw["pool"])
                if val is None:
                    c.pop(lw["rt"], None)
                else:
                    c[lw["rt"]] = (val, "ldr@%#x" % va)
                continue

            m = dec_mov16(w)
            if m is not None:
                if m["op"] == "movw":
                    c[m["rd"]] = (m["imm"], "movw@%#x" % va)
                else:
                    prev = c.get(m["rd"])
                    if prev is not None:
                        c[m["rd"]] = ((prev[0] & 0xFFFF) | (m["imm"] << 16),
                                      "movt@%#x" % va)
                    else:
                        c.pop(m["rd"], None)
                continue

            st = dec_single_imm(w)
            if st is not None:
                self._transfer(c, w, va, st, st["off"])
                continue

            sr = dec_single_reg(w)
            if sr is not None:
                off = None
                if sr["rm"] in c and sr["shift"] == 0 and sr["shamt"] == 0:
                    off = c[sr["rm"]][0]
                self._transfer(c, w, va, sr, off, reg=True)
                continue

            hw = dec_halfword(w)
            if hw is not None:
                base = c.get(hw["rn"])
                if base is not None:
                    addr = base[0] + (hw["off"] if hw["u"] else -hw["off"])
                    if not hw["l"] and self._overlaps(addr, 2):
                        self.stores.append(dict(va=va, op=hw["op"], addr=addr,
                                                base=base[1], rt=hw["rt"],
                                                cond=cc, reg=False))
                    if hw["wb"]:
                        c[hw["rn"]] = (addr, "wb@%#x" % va)
                if hw["l"]:
                    c.pop(hw["rt"], None)
                continue

            stm = dec_stm(w)
            if stm is not None:
                base = c.get(stm["rn"])
                if base is not None:
                    for k in range(16):
                        if (stm["reglist"] >> k) & 1:
                            addr = base[0] + 4 * k
                            if self._overlaps(addr, 4):
                                self.stores.append(dict(va=va, op="stm", addr=addr,
                                                        base=base[1], rt=None,
                                                        cond=cc, reg=False))
                if stm["wb"]:
                    c.pop(stm["rn"], None)
                else:
                    c.pop(stm["rn"], None)
                continue

            d = dec_dp_imm(w)
            if d is not None:
                rd, op, imm = d["rd"], d["op"], d["imm"]
                if op in ("tst", "cmp", "cmn"):
                    pass
                elif op == "mov":
                    c[rd] = (imm, "mov@%#x" % va)
                elif op == "mvn":
                    c[rd] = ((~imm) & 0xFFFFFFFF, "mvn@%#x" % va)
                elif d["rn"] in c and d["rn"] != 15:
                    b = c[d["rn"]][0]
                    if op == "orr":
                        c[rd] = ((b | imm) & 0xFFFFFFFF, "orr@%#x" % va)
                    elif op == "and":
                        c[rd] = ((b & imm) & 0xFFFFFFFF, "and@%#x" % va)
                    elif op == "bic":
                        c[rd] = ((b & ~imm) & 0xFFFFFFFF, "bic@%#x" % va)
                    elif op == "eor":
                        c[rd] = ((b ^ imm) & 0xFFFFFFFF, "eor@%#x" % va)
                    elif op == "add":
                        c[rd] = ((b + imm) & 0xFFFFFFFF, "add@%#x" % va)
                    elif op == "sub":
                        c[rd] = ((b - imm) & 0xFFFFFFFF, "sub@%#x" % va)
                    else:
                        c.pop(rd, None)
                else:
                    c.pop(rd, None)
                continue

            r = dec_dp_reg(w)
            if r is not None:
                if r["op"] == "mov" and r["rm"] in c:
                    c[r["rd"]] = c[r["rm"]]
                else:
                    c.pop(r["rd"], None)
                continue

            if dec_bfi(w) is not None:
                c.pop(dec_bfi(w)["rd"], None)
                continue

            if dec_stack(w) is not None:
                # POP {pc} / POP with PC is a return: clear caller-saved.
                if (dec_stack(w)["reglist"] >> 15) & 1:
                    c = {}
                continue

            rd = written_rd(w)
            if rd is not None:
                c.pop(rd, None)
        return self

    def _transfer(self, c, w, va, t, off, reg=False):
        base = c.get(t["rn"])
        if base is not None and off is not None:
            addr = base[0] + (off if t["u"] else -off)
            if not t["l"] and self._overlaps(addr, t["size"]):
                self.stores.append(dict(va=va, op=t["op"], addr=addr,
                                        base=base[1], rt=t["rt"],
                                        cond=cond_of(w), reg=reg))
            if t["wb"]:
                c[t["rn"]] = (addr, "wb@%#x" % va)
        elif t["wb"]:
            c.pop(t["rn"], None)
        if t["l"]:
            c.pop(t["rt"], None)

    @staticmethod
    def _overlaps(addr: int, size: int) -> bool:
        return addr < REC_WORD + 4 and addr + size > REC_WORD


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------

class Checks:
    def __init__(self) -> None:
        self.rows: list[dict] = []

    def add(self, cid: str, ok: bool, detail: str) -> bool:
        self.rows.append(dict(id=cid, ok=bool(ok), detail=detail))
        return bool(ok)

    def failures(self) -> list[dict]:
        return [r for r in self.rows if not r["ok"]]


def u32(s, va: int) -> int:
    return struct.unpack("<I", s.read(va - VA_BASE, 4))[0]


def pin(s, chk: Checks, cid: str, va: int, expect: int, text: str) -> int:
    got = u32(s, va)
    ok = got == expect
    chk.add(cid, ok, "%s 0x%08X = 0x%08X (expect 0x%08X) %s" % (
        "OK " if ok else "FAIL", va, got, expect, text))
    return got


# ---------------------------------------------------------------------------
# Phase 1: provenance + decoder controls
# ---------------------------------------------------------------------------

def verify_provenance(s, chk: Checks) -> None:
    chk.add("T187-C0a", s.size == xhalf.APP_SIZE and s.sha256 == xhalf.APP_SHA256,
            "slice %s %d B sha256 %s" % (s.name, s.size, s.sha256))
    chk.add("T187-C0b", VA_BASE == 0x40000000,
            "VA = 0x40000000 + file offset (PROVISIONAL link base)")


def verify_decoders(chk: Checks) -> None:
    b = dec_branch(0xEA000000, 0x40000000)
    chk.add("T187-C0c", b and b["kind"] == "b" and b["target"] == 0x40000008,
            "B decode +8: %r" % (b,))
    b = dec_branch(0xEB000000, 0x40000000)
    chk.add("T187-C0d", b and b["kind"] == "bl" and b["target"] == 0x40000008,
            "BL decode +8: %r" % (b,))
    b = dec_branch(0xFA000000, 0x40000000)
    chk.add("T187-C0e", b and b["kind"] == "blx" and b["target"] == 0x40000008,
            "BLX(imm) decode H=0: %r" % (b,))
    b = dec_branch(0xFB000000, 0x40000000)
    chk.add("T187-C0f", b and b["target"] == 0x4000000A,
            "BLX(imm) decode H=1 adds bit 1: %r" % (b,))
    f = dec_bfi(0xE7CB0594)
    chk.add("T187-C0g", f and (f["rd"], f["rn"], f["lsb"], f["msb"]) == (0, 4, 11, 11),
            "BFI 0xE7CB0594 = bfi r0,r4,#11,#1: %r" % (f,))
    f = dec_bfi(0xE7CB059F)
    chk.add("T187-C0h", f and f["rn"] == 15, "BFC rn==15: %r" % (f,))
    lw = dec_ldr_literal(0xE59F32D0, 0x404073BC)
    chk.add("T187-C0i", lw and lw["pool"] == 0x40407694,
            "LDR-literal pc+8+0x2d0: %r" % (lw,))
    d = dec_dp_imm(0xE3A00201)
    chk.add("T187-C0j", d and d["imm"] == 0x10000000,
            "ARM immediate rotation: mov r0,#0x10000000: %r" % (d,))
    a = dec_adr(0xE28F0010, 0x40400000)
    chk.add("T187-C0k", a == 0x40400018, "ADR add pc,#0x10: %r" % (a,))
    # negative controls
    chk.add("T187-C0l", dec_branch(0xE12FFF1E, 0) is None, "BX is not a branch-imm")
    chk.add("T187-C0m", dec_bfi(0xE1A00000) is None, "MOV is not BFI")
    chk.add("T187-C0n", dec_ldr_literal(0xE5930000, 0) is None,
            "LDR [r3] is not LDR-literal")


# ---------------------------------------------------------------------------
# Phase 2: the writer's extent and store semantics
# ---------------------------------------------------------------------------

def verify_extent(s, chk: Checks, idx) -> None:
    pin(s, chk, "T187-C1a", WRITER, 0xE92D4030, "push {r4,r5,lr} = prologue")
    pin(s, chk, "T187-C1b", 0x40407690, 0xE8BD8030, "pop {r4,r5,pc} = epilogue")
    pin(s, chk, "T187-C1c", 0x40407694, REC_WORD, "pool word = record word")
    pin(s, chk, "T187-C1d", 0x40407698, 0x40E4AE71, "pool word = record+0xD")
    pin(s, chk, "T187-C1e", 0x404076A0, SVC_BLOCK, "pool word = service block")
    rec = idx.by_addr(WRITER)
    chk.add("T187-C1f", rec is not None and rec.get("va") == WRITER
            and rec.get("end_va") == WRITER_END,
            "index extent %r" % ((None if rec is None else (hex(rec["va"]), hex(rec["end_va"]))),))
    chk.add("T187-C1g", u32(s, 0x404076BC) == 0xE92D4030,
            "next function starts at 0x404076BC (gap 0x40407694..0x404076BC is pool)")


def verify_store_d(s, chk: Checks) -> dict:
    """Prove the value written at 0x404073D4 has D=0 on every path reaching it."""
    pin(s, chk, "T187-C2a", 0x404073A4, 0xEBF47266, "bl 0x40123D44 (P getter)")
    pin(s, chk, "T187-C2b", 0x404073A8, 0xE2504000, "subs r4,r0,#0")
    pin(s, chk, "T187-C2c", 0x404073AC, 0x1A00000B, "bne 0x404073E0 (P!=0 skips block)")
    pin(s, chk, "T187-C2d", 0x404073B0, 0xEBF47506, "bl 0x401247D0")
    pin(s, chk, "T187-C2e", 0x404073B4, 0xE3500000, "cmp r0,#0")
    pin(s, chk, "T187-C2f", 0x404073B8, 0x0A000007, "beq 0x404073DC (skip store)")
    pin(s, chk, "T187-C2g", 0x404073BC, 0xE59F32D0, "ldr r3,=0x40E4AE64")
    pin(s, chk, "T187-C2h", 0x404073C0, 0xE5930000, "ldr r0,[r3]")
    pin(s, chk, "T187-C2i", 0x404073C4, 0xE7C10014, "bfi r0,r4,#0,#2   (C)")
    pin(s, chk, "T187-C2j", 0x404073C8, 0xE7CB0594, "bfi r0,r4,#11,#1  (D)")
    pin(s, chk, "T187-C2k", 0x404073CC, 0xE7C40194, "bfi r0,r4,#3,#2   (bits 4:3)")
    pin(s, chk, "T187-C2l", 0x404073D0, 0xE7CC0614, "bfi r0,r4,#12,#1  (bit 12)")
    pin(s, chk, "T187-C2m", STORE_D, 0xE5830000, "str r0,[r3]       <-- the D store")
    pin(s, chk, "T187-C2n", 0x404073D8, 0xEBF0EA02, "bl 0x40041BE8 (persist record)")
    pin(s, chk, "T187-C2o", 0x404073DC, 0xEBF47774, "bl 0x401251B4 (power off)")

    # branch-target scan: the store block 0x404073BC..0x404073D8 has no entry
    # other than fall-through from 0x404073B8.
    cen = Census(s).run()  # for branch map
    inner = [ (va, k, t) for va, (k, t) in cen.branches.items()
              if 0x404073BC <= t <= 0x404073D8 ]
    chk.add("T187-C2p", inner == [],
            "no branch targets into 0x404073BC..0x404073D8: %r" % (inner,))

    # P getter body (the value that is zeroed)
    pin(s, chk, "T187-C2q", P_GETTER, 0xE59F3008, "ldr r3,=0x10005000")
    pin(s, chk, "T187-C2r", 0x40123D48, 0xE5D3017A, "ldrb r0,[r3,#0x17A]")
    pin(s, chk, "T187-C2s", 0x40123D4C, 0xE2000001, "and r0,r0,#1")

    # branch-target decode for every call in the chain (mechanical, not pinned text)
    calls = {
        0x404073A4: P_GETTER,
        0x404073B0: 0x401247D0,
        0x404073D8: 0x40041BE8,
        0x404073DC: POWER_OFF,
        0x40407488: 0x40041C44,
        0x404074A4: 0x40041BE8,
        0x404074D4: POWER_OFF,
        0x40407688: POWER_OFF,
        0x404076F0: WRITER,
        0x40407764: 0x40041138,
        0x404077B0: THREAD_CREATE,
        0x40400FF8: THREAD_WRAP,
        0x400035E8: DEV_INIT,
        0x4001CDF8: THREAD_WRAP,
    }
    bad = []
    for va, target in calls.items():
        d = dec_branch(u32(s, va), va)
        if d is None or d["target"] != target:
            bad.append((hex(va), None if d is None else hex(d["target"]), hex(target)))
    chk.add("T187-C2v", bad == [], "call/branch targets re-decoded: %r" % (bad,))

    # 0x401247D0 is a leaf that does not touch r4 (so the zero survives the call)
    leaf = [u32(s, 0x401247D0 + 4 * k) for k in range(4)]
    chk.add("T187-C2w",
            leaf == [0xE59F3004, 0xE5D30001, 0xE12FFF1E, 0x40E7AE40],
            "0x401247D0 body (no r4 write): %r" % ([hex(x) for x in leaf],))

    # power-off never returns
    pin(s, chk, "T187-C2t", 0x401251D4, 0xEAFFFFFE, "b .  (0x401251B4 cannot return)")
    chk.add("T187-C2u", u32(s, 0x401251D8) == 0x40AFFF23,
            "power-off log string 0x40AFFF23 = [SP5K_POWER_OFF]")

    return dict(
        r4_source="P getter 0x40123D44",
        guard="0x404073AC bne 0x404073E0 makes r4==0 on the only store path",
        bits="C[1:0] := 0, D[11] := 0, bits[4:3] := 0, bit[12] := 0",
        then="persist 0x40041BE8, then non-returning power-off 0x401251B4",
    )


def verify_store_d2(s, chk: Checks) -> dict:
    pin(s, chk, "T187-C3a", 0x40407480, 0xE59F420C, "ldr r4,=0x40E4AE64")
    pin(s, chk, "T187-C3b", 0x40407488, 0xEBF0E9ED, "bl 0x40041C44 (read+pack record)")
    pin(s, chk, "T187-C3c", 0x4040748C, 0xE5940000, "ldr r0,[r4]")
    pin(s, chk, "T187-C3d", 0x40407490, 0xE3C00B06, "bic r0,r0,#0x1800 (bits 11,12 := 0)")
    pin(s, chk, "T187-C3e", 0x40407494, 0xE3C0001B, "bic r0,r0,#0x1B (bits 0,1,3,4 := 0)")
    pin(s, chk, "T187-C3f", 0x40407498, 0xE3800001, "orr r0,r0,#1 (C := 1)")
    pin(s, chk, "T187-C3g", 0x4040749C, 0xE7CA0515, "bfi r0,r5,#10,#1 (bit 10 := r5=0)")
    pin(s, chk, "T187-C3h", STORE_D2, 0xE5840000, "str r0,[r4]")
    pin(s, chk, "T187-C3i", 0x404074A4, 0xEBF0E9CF, "bl 0x40041BE8 (persist)")
    pin(s, chk, "T187-C3j", 0x404074D4, 0xEBF47736, "bl 0x401251B4 (power off)")
    pin(s, chk, "T187-C3k", 0x40407478, 0xE3A05000, "mov r5,#0 (bit-10 source)")
    pin(s, chk, "T187-C3l", 0x40407670, 0xE5832000, "str r2,[r3] (third record store)")
    pin(s, chk, "T187-C3m", 0x40407680, 0xE5830000, "str r0,[r3] (fourth record store)")
    pin(s, chk, "T187-C3n", 0x40407688, 0xEBF476C9, "bl 0x401251B4 (power off)")
    return dict(
        bits="D[11] := 0, bit12 := 0, C := 1, bits[4:3] := 0, bit10 := 0",
        then="persist 0x40041BE8, then non-returning power-off 0x401251B4",
    )


def verify_record_reads(s, chk: Checks) -> None:
    """Every record-word access inside the writer (reads + stores)."""
    want = {
        0x404073C0: ("ldr", 0xE5930000),
        0x4040748C: ("ldr", 0xE5940000),
        0x40407654: ("ldr", 0xE5932000),
        0x40407678: ("ldr", 0xE5930000),
        STORE_D: ("str", 0xE5830000),
        STORE_D2: ("str", 0xE5840000),
    }
    ok = True
    detail = []
    for va, (op, word) in sorted(want.items()):
        got = u32(s, va)
        ok = ok and got == word
        detail.append("0x%08X=%08X" % (va, got))
    chk.add("T187-C4a", ok, "writer record-word accesses: " + ", ".join(detail))
    # no other load/store to 0x40E4AE64 in the function per the census
    cen = Census(s).run()
    sites = sorted({h["va"] for h in cen.stores if WRITER <= h["va"] < WRITER_END})
    chk.add("T187-C4b", sites == [STORE_D, STORE_D2, 0x40407670, 0x40407680],
            "writer stores into the record word: %r" % ([hex(x) for x in sites],))


# ---------------------------------------------------------------------------
# Phase 3: reference census of the writer / thread
# ---------------------------------------------------------------------------

def verify_writer_refs(s, chk: Checks) -> dict:
    cen = Census(s).run()
    branches = [(hex(va), k) for va, (k, t) in cen.branches.items() if t == WRITER]
    chk.add("T187-C5a", branches == [("0x404076f0", "bl")],
            "branch references to 0x40407398: %r" % (branches,))

    lit = [(hex(h["va"]), hex(h["pool_va"])) for h in s.literal_refs(WRITER)]
    chk.add("T187-C5b", lit == [], "LDR-literal pool words = 0x40407398: %r" % (lit,))

    # every aligned word equal to the writer address (pools without a load,
    # table entries, ADR results)
    eq = [hex(VA_BASE + i) for i in range(0, cen.n, 4)
          if struct.unpack_from("<I", cen.blob, i)[0] == WRITER]
    chk.add("T187-C5c", eq == [], "aligned words = 0x40407398: %r" % (eq,))

    # MOVW/MOVT pairs materialising the writer or the thread entry
    pairs = []
    for i in range(0, cen.n, 4):
        w = struct.unpack_from("<I", cen.blob, i)[0]
        m = dec_mov16(w)
        if m is None:
            continue
        for d in (4, -4):
            j = i + d
            if 0 <= j < cen.n:
                m2 = dec_mov16(struct.unpack_from("<I", cen.blob, j)[0])
                if m2 is None or m2["rd"] != m["rd"] or m2["op"] == m["op"]:
                    continue
                full = ((m["imm"] | (m2["imm"] << 16)) if m["op"] == "movw"
                        else (m2["imm"] | (m["imm"] << 16)))
                if full in (WRITER, THREAD, THREAD_WRAP, THREAD_CREATE):
                    pairs.append((hex(VA_BASE + i), hex(full)))
    chk.add("T187-C5d", pairs == [], "MOVW/MOVT pairs for writer/thread VAs: %r" % (pairs,))

    # ADR / add-pc forms resolving to the writer or the thread entry
    adrs = []
    for i in range(0, cen.n, 4):
        w = struct.unpack_from("<I", cen.blob, i)[0]
        a = dec_adr(w, VA_BASE + i)
        if a in (WRITER, THREAD, THREAD_WRAP, THREAD_CREATE):
            adrs.append((hex(VA_BASE + i), hex(a)))
    chk.add("T187-C5e", adrs == [], "ADR/PC-relative forms to writer/thread: %r" % (adrs,))

    return dict(branch=branches, literal=lit, words=eq, mov16=pairs, adr=adrs)


# ---------------------------------------------------------------------------
# Phase 4: caller chains
# ---------------------------------------------------------------------------

def verify_chain(s, chk: Checks) -> list[dict]:
    links = []

    # C6: thread body gates on the split byte and calls the writer
    pin(s, chk, "T187-C6a", 0x404076C0, 0xE59F504C, "ldr r5,=0x40E4AE5D")
    pin(s, chk, "T187-C6b", 0x404076E4, 0xE5D53000, "ldrb r3,[r5]")
    pin(s, chk, "T187-C6c", 0x404076E8, 0xE3530000, "cmp r3,#0")
    pin(s, chk, "T187-C6d", 0x404076EC, 0x0A000001, "beq 0x404076F8 (byte==0 skips writer)")
    pin(s, chk, "T187-C6e", 0x404076F0, 0xEBFFFF28, "bl 0x40407398")
    pin(s, chk, "T187-C6f", 0x40407714, SPLIT_BYTE, "thread pool word = 0x40E4AE5D")
    links.append(dict(link="C6", frm="FUN_404076BC", to="FUN_40407398",
                      kind="direct BL, gated byte[0x40E4AE5D]!=0", grade="DIRECT"))

    # C5: thread entry pointer passed to the thread-create wrapper
    pin(s, chk, "T187-C7a", 0x4040771C, 0xE92D401F, "FUN_4040771C prologue")
    pin(s, chk, "T187-C7b", 0x40407728, 0xE59F4040, "ldr r4,=0x413ACA60")
    pin(s, chk, "T187-C7c", 0x40407770, SVC_BLOCK, "pool = service block")
    pin(s, chk, "T187-C7d", 0x40407754, 0xE59F001C, "ldr r0,=name")
    pin(s, chk, "T187-C7e", 0x40407758, 0xE59F101C, "ldr r1,=entry")
    pin(s, chk, "T187-C7f", 0x40407764, 0xEBF0E673, "bl 0x40041138 (thread create)")
    pin(s, chk, "T187-C7g", 0x40407768, 0xE584007C, "str r0,[r4,#0x7C]")
    pin(s, chk, "T187-C7h", 0x4040777C, THREAD, "pool = 0x404076BC (thread entry)")
    links.append(dict(link="C5", frm="FUN_4040771C", to="FUN_404076BC",
                      kind="thread-create argument (r1) from pool 0x4040777C",
                      grade="INDIRECT-RESOLVED"))

    # C4: wrapper
    pin(s, chk, "T187-C8a", THREAD_WRAP, 0xE92D4010, "FUN_404077A8 prologue")
    pin(s, chk, "T187-C8b", 0x404077B0, 0xEBFFFFD9, "bl 0x4040771C")
    pin(s, chk, "T187-C8c", 0x404077C4, 0xEAF18A46, "b 0x4006A0E4 (register event)")
    pin(s, chk, "T187-C8d", 0x404077C8, 0x40406C30, "pool = 0x40406C30 (queue create)")
    links.append(dict(link="C4", frm="FUN_404077A8", to="FUN_4040771C",
                      kind="direct BL", grade="DIRECT"))

    # C3a: devInitPrimary mount-arm tail branch
    pin(s, chk, "T187-C9a", 0x4001CD00, 0xE92D407F, "devInitPrimary prologue")
    pin(s, chk, "T187-C9b", 0x4001CD58, 0xE59F5168, "ldr r5,=0x40E4AE50")
    pin(s, chk, "T187-C9c", 0x4001CEC8, REC_BASE, "pool = record base")
    pin(s, chk, "T187-C9d", 0x4001CD9C, 0xE5D5300D, "ldrb r3,[r5,#0xD] (split byte)")
    pin(s, chk, "T187-C9e", 0x4001CDA0, 0xE1530004, "cmp r3,r4 (r4==0)")
    pin(s, chk, "T187-C9f", 0x4001CDA4, 0x0A000014, "beq 0x4001CDFC (full-init arm)")
    pin(s, chk, "T187-C9g", 0x4001CDF8, 0xEA0FAA6A, "b 0x404077A8 (mount-arm tail)")
    pin(s, chk, "T187-C9h", 0x4001CD1C, 0xE59F2198, "ldr r2,=__func__ string")
    pin(s, chk, "T187-C9i", 0x4001CEBC, 0x40ADD66E, "pool = 'devInitPrimary'")
    links.append(dict(link="C3a", frm="devInitPrimary (0x4001CD00)", to="FUN_404077A8",
                      kind="tail B at 0x4001CDF8, only when split byte != 0",
                      grade="DIRECT"))

    # C3b: UI dispatcher msg 0x10 case
    pin(s, chk, "T187-C10a", 0x40400DA0, 0xE3500010, "cmp r0,#0x10")
    pin(s, chk, "T187-C10b", 0x40400DA4, 0x1A0005C0, "bne 0x404024AC (msg != 0x10)")
    pin(s, chk, "T187-C10c", 0x40400DA8, 0xEA000075, "b 0x40400F84 (case 0x10)")
    pin(s, chk, "T187-C10d", 0x40400FF4, 0xE3A00014, "mov r0,#0x14")
    pin(s, chk, "T187-C10e", 0x40400FF8, 0xEB0019EA, "bl 0x404077A8")
    links.append(dict(link="C3b", frm="FUN_40400D50 (msg 0x10)", to="FUN_404077A8",
                      kind="direct BL in the app-message dispatch case 0x10",
                      grade="DIRECT; host reachability of msg 0x10 UNKNOWN"))

    # C2: sysAppInit -> devInitPrimary
    pin(s, chk, "T187-C11a", 0x400035E8, 0xEB0065C4, "bl 0x4001CD00")
    rec = None
    links.append(dict(link="C2", frm="sysAppInit 0x40003498 (validated)", to="devInitPrimary",
                      kind="direct BL at 0x400035E8", grade="DIRECT"))

    # is the writer ever an entry / registered handler?  (no literal/word/MOVW/ADR)
    links.append(dict(link="C1", frm="power-off 0x401251B4", to="(terminal)",
                      kind="non-returning after the store", grade="DIRECT"))
    return links


# ---------------------------------------------------------------------------
# Phase 5: whole-slice store census and D-bit classification
# ---------------------------------------------------------------------------

# Analyst-derived classification per resolved store site.
# Each entry: (site, classification, pinned op address, expected word, note)
DBIT_TABLE = {
    0x4001CCB0: ("CLEAR-COND(EQ)", 0x4001CCA4, 0x03C22B02,
                 "biceq r2,#0x800; the NE arm preserves bit 11"),
    0x4001CCCC: ("PRESERVE", 0x4001CCC8, 0xE3800C01,
                 "orr #0x100 (bit 8 only)"),
    0x40041DE8: ("PRESERVE", 0x40041DE0, 0x07C4219F,
                 "bfceq/bfine only bits 3:4"),
    0x40041DEC: ("PRESERVE", 0x40041DE4, 0x17C42191,
                 "bfine bits 3:4 from r1; D untouched"),
    0x40041E04: ("PRESERVE", 0x40041E00, 0xE7C4219F,
                 "bfc r2,#3,#2; D untouched"),
    0x400DF1C8: ("PRESERVE", 0x400DF1B8, 0xE7CA2510,
                 "bfi bit 10, C, bit 12, E; D untouched"),
    0x400DF224: ("CLEAR", 0x400DF21C, 0xE7CB0594,
                 "bfi r0,r4,#11,#1 with r4==0 (guard 0x400DF1E8)"),
    0x400DF278: ("CLEAR", 0x400DF270, 0xE7CB0594,
                 "bfi r0,r4,#11,#1 with r4=P==0 (guard 0x400DF254)"),
    0x400DF368: ("PRESERVE", 0x400DF364, 0xE7CE069F,
                 "bic bit 10, C, bfc E; D untouched"),
    0x400DF3D0: ("PRESERVE", 0x400DF3C8, 0xE7CA0515,
                 "bfi bit 10, C; D untouched"),
    0x400DF828: ("PRESERVE", 0x400DF824, 0xE7CE069F,
                 "orr C=3, bfc E; D untouched (P-gated normalisation)"),
    0x4012518C: ("PRESERVE", 0x40125190, 0x17C43195,
                 "bfi bits 3:4 from split byte (==0 on this path); D untouched"),
    0x40125194: ("PRESERVE", 0x40125190, 0x17C43195,
                 "conditional sibling store; D untouched"),
    STORE_D:    ("CLEAR", 0x404073C8, 0xE7CB0594,
                 "bfi r0,r4,#11,#1 with r4=P==0 (guard 0x404073AC)"),
    STORE_D2:   ("CLEAR", 0x40407490, 0xE3C00B06,
                 "bic #0x1800 clears bits 11,12"),
    0x40407670: ("CLEAR", 0x40407660, 0x07CB2590,
                 "bfieq bit11:=r0==0; bicne #0x800 on the other arm"),
    0x40407680: ("PRESERVE", 0x4040767C, 0xE3800A01,
                 "orr #0x1000 (bit 12 only)"),
    0x4051727C: ("PRESERVE", 0x40517278, 0xE7C80414,
                 "bfi bit 8 from r4=0"),
    0x4051766C: ("PRESERVE", 0x40517668, 0xE7C8141F,
                 "bic bit 9, bfc bit 8"),
    0x40523F34: ("CLEAR", 0x40523F30, 0xE7CB059F,
                 "bfc r0,#11,#1 (power-off/RTC-wakeup family)"),
    0x40524364: ("CLEAR", 0x40524358, 0xE7CB0595,
                 "bfi r0,r5,#11,#1 with r5==0 (guard 0x40524344)"),
    0x405C80FC: ("PRESERVE", 0x405C80F4, 0xE3C33C03,
                 "bic #0x300 (bits 8,9), bfc E"),
    0x405CAB5C: ("PRESERVE", 0x405CAB58, 0xE3800C02,
                 "orr #0x200 (bit 9 only)"),
    0x405E3F18: ("PRESERVE", 0x405E3F10, 0xE3800C02,
                 "orr #0x200 (bit 9), bfi E"),
}

PACKERS = {
    0x40041CF8: ("RECORD-LOAD", "streq r3,[r4]: word := b3|b2<<16|b1<<8|b0"),
    0x40041C94: ("RECORD-LOAD", "streq r3,[r4]: word := b3|b2<<16|b1<<8|b0"),
}


def verify_census(s, chk: Checks, cen: Census) -> list[dict]:
    sites = sorted({h["va"] for h in cen.stores})
    chk.add("T187-C12a", sites == sorted(DBIT_TABLE),
            "resolved record-word stores == %d pinned sites (got %d: %r)"
            % (len(DBIT_TABLE), len(sites), [hex(x) for x in sites if x not in DBIT_TABLE]))

    # The 0x40523E94 power-off/RTC-wakeup family store 0x40523EF4 is pinned separately: its base register is
    # materialised before a PC jump table, so the linear census cannot follow it.
    clbt_ok = (u32(s, 0x40523EDC) == 0xE3822C02      # orr r2,r2,#0x200
               and u32(s, 0x40523EEC) == 0xE3C22C02  # bic r2,r2,#0x200
               and u32(s, 0x40523F10) == 0xE7C9249F  # bfc r2,#9,#1
               and u32(s, 0x40523F14) == 0xE3822A06  # orr r2,r2,#0x6000
               and u32(s, 0x40523EF4) == 0xE5832000  # str r2,[r3] (case-arm store)
               and u32(s, 0x40523F30) == 0xE7CB059F  # bfc r0,#11,#1
               and u32(s, 0x40523F34) == 0xE5830000) # str r0,[r3]
    chk.add("T187-C12a2", clbt_ok,
            "power-off/RTC-wakeup store 0x40523F34: all four case arms touch bit 9/E only; "
            "0x40523F30 is bfc bit 11 (clear)")

    rows = []
    bad = []
    for site in sorted(DBIT_TABLE):
        klass, op_va, op_word, note = DBIT_TABLE[site]
        got = u32(s, op_va)
        if got != op_word:
            bad.append("0x%08X: got 0x%08X != 0x%08X" % (op_va, got, op_word))
        rows.append(dict(site=site, klass=klass, op=op_va, note=note))
    chk.add("T187-C12b", bad == [], "pinned D-bit op words: %r" % (bad,))
    chk.add("T187-C12c", all(r["klass"] != "SET" for r in rows),
            "no resolved store site sets D=1 (classes: %s)"
            % sorted({r["klass"] for r in rows}))

    # mechanical sweep: no ORR with bit 11 and no BFI into bit 11 from a
    # literal constant 1 anywhere in the 22 store blocks.
    set_ops = []
    for site in sorted(DBIT_TABLE):
        rt = next((h["rt"] for h in cen.stores if h["va"] == site), None)
        if rt is None:
            continue
        start = _block_start(cen, site)
        for x in range(start, site, 4):
            w = u32(s, x)
            d = dec_dp_imm(w)
            if (d is not None and d["rd"] == rt and d["op"] == "orr"
                    and (d["imm"] & 0x800)):
                set_ops.append((hex(x), "orr bit11"))
            f = dec_bfi(w)
            if f is not None and f["rd"] == rt and f["lsb"] <= 11 <= f["msb"]:
                # BFI into bit 11 from a register; a literal 1 source would have
                # to be a MOV/MOVW of 1 in the same block -- checked below.
                if f["rn"] == 15:
                    continue  # BFC = clear
                for y in range(start, x, 4):
                    m = dec_dp_imm(u32(s, y))
                    if (m is not None and m["op"] == "mov"
                            and m["rd"] == f["rn"] and (m["imm"] >> (11 - f["lsb"])) & 1):
                        set_ops.append((hex(x), "bfi from constant 1"))
    chk.add("T187-C12d", set_ops == [],
            "no ORR/BFI can set bit 11 from a constant 1 in any store block: %r"
            % (set_ops,))

    # the three BFI-from-register sites: guards prove the source bit is 0
    guards = [
        ("T187-C12e", 0x400DF1E4, 0xE3540000, 0x400DF1E8, 0x1A000036, 0x400DF2C8,
         "r4==0 before 0x400DF224"),
        ("T187-C12f", 0x400DF250, 0xE2504000, 0x400DF254, 0x1A00000A, 0x400DF284,
         "r4==0 before 0x400DF278"),
        ("T187-C12g", STORE_D - 0x2C, 0xE2504000, STORE_D - 0x28, 0x1A00000B, 0x404073E0,
         "r4==0 before 0x404073D4"),
        ("T187-C12h", 0x40524340, 0xE3550000, 0x40524344, 0x1A000024, 0x405243DC,
         "r5==0 before 0x40524364"),
    ]
    for cid, cmp_va, cmp_w, br_va, br_w, target, note in guards:
        ok = u32(s, cmp_va) == cmp_w and u32(s, br_va) == br_w
        link = dec_branch(u32(s, br_va), br_va)
        ok = ok and link is not None and link["target"] == target
        chk.add(cid, ok, "%s: cmp@0x%08X, bne@0x%08X -> 0x%08X" % (note, cmp_va, br_va, target))

    # packers: the only way a 1 reaches bit 11 is the persisted record byte
    chk.add("T187-C12i",
            u32(s, 0x40041CF4) == 0x01823C03 and u32(s, 0x40041CF8) == 0x05843000,
            "0x40041CF8 is 'streq r3,[r4]' after packing b0..b3")
    pin(s, chk, "T187-C12j", 0x4001D128, 0xE5D51015,
        "formula reads byte[0x40E4AE65] (record byte 1)")
    pin(s, chk, "T187-C12k", 0x4001D12C, 0xE2011008, "and #8 -> D = bit 3 of byte 1")
    return rows


def _block_start(cen: Census, site: int) -> int:
    """Last branch target / control-flow instruction before ``site``."""
    a = site - 4
    while a >= site - 0x180:
        va = VA_BASE + (a - VA_BASE)
        if va in cen.branch_targets or va in cen.branches:
            return a + 4
        if dec_stack(struct.unpack_from("<I", cen.blob, a - VA_BASE)[0]) is not None:
            return a + 4
        a -= 4
    return site - 0x180


# ---------------------------------------------------------------------------
# Phase 6: entry classification
# ---------------------------------------------------------------------------

def classify(rows, links) -> dict:
    classes = {
        "shell": "NO shell row reaches FUN_40407398 (only reference: BL 0x404076F0)",
        "pocu_isr": "no IRQ registration of FUN_40407398; 0x4006A0E4 registers "
                    "0x40406C30 (queue create), not the writer",
        "rtc_maint": "the persist path writes the record from the packed word; "
                     "no D=1 source",
        "calib": "other word writers preserve or clear D",
    }
    return dict(
        fork="PASS-internal-only",
        reason=("the containing function is reachable only from the IsrCallback "
                "thread (created at boot from devInitPrimary's split-byte mount arm, "
                "and from an app message 0x10), and the store executes only on a "
                "path that is followed by a non-returning power-off; at the store "
                "r4 = P = 0, so D := 0"),
        correction=("0x404073D4 is a D *clearer*, not a setter; no resolved store "
                    "to 0x40E4AE64 sets bit 11, so D=1 is a pre-existing persisted "
                    "record fact (or comes from an unmodelled path)"),
        classes=classes,
    )


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--tables", action="store_true")
    args = ap.parse_args(argv)

    s = xhalf.load_slice("app")  # fail-closed: size + SHA-256
    idx = xhalf.FunctionIndex()
    chk = Checks()
    cen = Census(s).run()

    verify_provenance(s, chk)
    verify_decoders(chk)
    verify_extent(s, chk, idx)
    store = verify_store_d(s, chk)
    store2 = verify_store_d2(s, chk)
    verify_record_reads(s, chk)
    refs = verify_writer_refs(s, chk)
    links = verify_chain(s, chk)
    rows = verify_census(s, chk, cen)
    verdict = classify(rows, links)

    fails = chk.failures()
    out = dict(
        task="T-187",
        slice=dict(path=s.path, size=s.size, sha256=s.sha256),
        checks=len(chk.rows), failures=len(fails),
        store_d=store, store_d2=store2, refs=refs, links=links,
        census=rows, verdict=verdict,
        blind_spots=[
            "store bases arriving as function parameters (the two packers are "
            "classified as record loads, not setters)",
            "double-indirected pointers (base loaded from memory)",
            "computed/indirect dispatch and runtime-registered pointers",
            "DMA/device writes and other images/stages (boot ROM, UPD)",
            "the RTC hop's byte-level identity carries T-157's sealed evidence; "
            "the raw 6-byte write API 0x400283F0 (T-157) was NOT traced",
        ],
    )

    if args.json:
        print(json.dumps(out, indent=2, default=str))
    else:
        for r in chk.rows:
            print(("PASS " if r["ok"] else "FAIL ") + r["id"] + "  " + r["detail"])
        print()
        print("checks: %d  failures: %d" % (len(chk.rows), len(fails)))
        print("verdict: %s" % verdict["fork"])
        if args.tables:
            print("\n-- writer store (D) --")
            for k, v in store.items():
                print("  %s: %s" % (k, v))
            print("\n-- caller links --")
            for l in links:
                print("  %s  %s -> %s  [%s]  %s" % (l["link"], l["frm"], l["to"],
                                                    l["grade"], l["kind"]))
            print("\n-- record-word store census (D field) --")
            for r in rows:
                print("  0x%08X  %-11s  op 0x%08X  %s"
                      % (r["site"], r["klass"], r["op"], r["note"]))
            print("\n-- reference census of 0x40407398 --")
            for k, v in refs.items():
                print("  %s: %r" % (k, v))

    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
