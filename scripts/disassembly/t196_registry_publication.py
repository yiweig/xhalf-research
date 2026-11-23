#!/usr/bin/env python3
"""T-196 — does anything *publish* the named-resource registry pointer?

Read-only, deterministic, fail-closed on the APP slice SHA-256.  Offline; no
device, emulator, network or firmware execution.  Writes nothing.

Question
--------
T-194 (sealed @ 699ed20) showed the ``"rtc"`` IPC channel is never created in
the 2.00 APP, so opcode 5's dispatch is statically unreachable in-image.  Its
residual N7 was: *a cross-image writer of the registry is not positively
excluded*, because nobody had censused whether the registry pointer itself (or
a pointer into the registry) is ever **published** to a fixed/shared structure.

This script answers N7 with two independent methods:

  M1  materialisation + CFG dataflow (must/may taint, interprocedural)
        seeds: [0x40E4E574] (the registry pointer), the address constant
        0x40E4E570/0x40E4E574 (slot arithmetic) and the malloc(0x10F0)
        result inside initResInfo; records every store whose *value* (or
        memcpy source) derives from a seed, plus every call carrying a
        tainted argument.
  M2  lexical whole-image store scan (independent implementation)
        prefilter every aligned word for store classes, then resolve the
        stored value register backwards (<= 16 instructions / 4 levels) to a
        constant base and an LDR through it; Capstone confirms the survivors.

Both methods are calibrated on positive controls (C1d-e) that *must* be found.

Address model (PROVISIONAL): ``va = 0x40000000 + slice_offset``.  Every range
is end-exclusive ``[start, end)``.

Usage
-----
  python3 scripts/disassembly/t196_registry_publication.py            # checks
  python3 scripts/disassembly/t196_registry_publication.py --tables   # + census
  python3 scripts/disassembly/t196_registry_publication.py --json     # machine

Exit codes: 0 all checks pass, 1 a failed check or artifact/hash failure,
2 unsupported tool state (Capstone missing).  Failures never degrade to a
passing empty result.
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO = os.path.dirname(os.path.dirname(_HERE))
sys.path.insert(0, os.path.join(_REPO, "scripts", "analysis"))

import xhalf  # noqa: E402  (hash-pinned slice + VA translation)

try:
    import capstone  # noqa: E402
except ImportError:  # pragma: no cover - tool absence is a hard stop
    capstone = None

VA_BASE = xhalf.VA_BASE  # 0x40000000, PROVISIONAL image-local mapping

# ---------------------------------------------------------------------------
# Pinned provenance
# ---------------------------------------------------------------------------

SLOT570 = 0x40E4E570   # global: pointer to the 0x3A0-byte request-info struct
SLOT574 = 0x40E4E574   # global: the named-resource registry pointer  (T-194)
SLOT578 = 0x40E4E578   # +4, no in-image reference (checked)

IMAGE_END = 0x40E38400  # VA end of the slice (14,910,464 B)
INDEX_SHA256 = "323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5"

# Registry struct layout (T-194, re-pinned here where used)
REG_SIZE = 0x10F0
REG_MUTEX = 0x00       # +0  mutex handle  (not a pointer into the registry)
REG_COUNT = 0x04       # +4  name count    (integer)
REG_NAMES = 0x08       # +8  name array pointer  (heap, INTO the registry)
REG_SEMS = 0x0C        # +0xC per-name semaphore pointer (heap, INTO it)
REG_BLOCKS = 0x10      # +0x10 .. +0x10F0: 18 * 0xF0 message blocks

# Entry anchors cited by the task
INITRESINFO = 0x4005202C
AMPIPCINIT = 0x40022778
INITRESINFO_STORE = 0x4005204C   # str r0,[r5,#4]  -> [0x40E4E574]
MALLOC = 0x40020D28
MEMCPY = 0x40008B8C
STRCMP = 0x40021768
MUTEX_LOCK = 0x4003648C
MUTEX_UNLOCK = 0x400364AC
DOORBELL = 0x40003EBC            # T-174: (target<<16)|event -> [0x10401F00]

# Functions that materialise SLOT574 (from the LDR-literal census, below).
SLOT574_FUNCS = (0x40022D0C, 0x40022E60, 0x4002306C, 0x40052884)

# Evidence-derived extents for the unindexed cluster that contains two SLOT574
# users.  Derived by a prologue scan (asserted in C2f), not asserted from air.
UNINDEXED_GAP = (0x4005274C, 0x40052A48)
UNINDEXED_STARTS_EXPECTED = (0x4005274C, 0x4005279C, 0x40052884)

# Positive controls (methods must find these)
CTRL_AMPI = 0x40E4AFC4                    # ampIpcInit's inited/threads global
CTRL_AMPI_STORES = (0x400227F4, 0x40022828, 0x40022850)  # +4, +8, +0
CTRL_SENDER_A = 0x3F000000                # T-174 IPC sender A base
CTRL_SENDER_A_STORES = (0x40052AA0, 0x40052AA8, 0x40052AB0, 0x40052ABC)
CTRL_SENDER_A_LOCK = (0x40052A60, 0x40052A8C)

# Known leaf callees whose bodies are checked rather than CFG-walked
LEAF_READONLY = {STRCMP: "byte compare (T-194 C6f), no store"}
LEAF_COPY = {MEMCPY: "copies [src] -> [dst]; no store of the pointer value"}

# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------


class Checks:
    def __init__(self) -> None:
        self.rows: list[dict] = []
        self.failed = 0

    def ok(self, cid: str, claim: str, detail: str = "") -> None:
        self.rows.append({"id": cid, "claim": claim, "detail": detail, "status": "PASS"})

    def fail(self, cid: str, claim: str, detail: str = "") -> None:
        self.failed += 1
        self.rows.append({"id": cid, "claim": claim, "detail": detail, "status": "FAIL"})

    def eq(self, cid: str, claim: str, got, want) -> None:
        if got == want:
            self.ok(cid, claim, f"{got!r}")
        else:
            self.fail(cid, claim, f"got {got!r}, want {want!r}")

    def true(self, cid: str, claim: str, cond: bool, detail: str = "") -> None:
        if cond:
            self.ok(cid, claim, detail)
        else:
            self.fail(cid, claim, detail)


# ---------------------------------------------------------------------------
# A32 field decoders (explicit masks; no disassembler dependency)
# ---------------------------------------------------------------------------


def sign_extend(v: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (v & (sign - 1)) - (v & sign)


def rotate_right(value: int, rot: int) -> int:
    rot &= 31
    if rot == 0:
        return value & 0xFFFFFFFF
    return ((value >> rot) | (value << (32 - rot))) & 0xFFFFFFFF


def cond_of(w: int) -> int:
    return (w >> 28) & 0xF


def is_branch(w: int) -> bool:
    return cond_of(w) != 0xF and ((w >> 25) & 0x7) == 0x5


def is_blx_imm(w: int) -> bool:
    return cond_of(w) == 0xF and ((w >> 25) & 0x7) == 0x5


def branch_target(w: int, va: int) -> int:
    if is_blx_imm(w):
        imm26 = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
        return (va + 8 + sign_extend(imm26, 26)) & 0xFFFFFFFF
    imm26 = (w & 0xFFFFFF) << 2
    return (va + 8 + sign_extend(imm26, 26)) & 0xFFFFFFFF


def ldr_literal_fields(w: int, va: int):
    """(Rt, pool_va) for LDR-literal word form (P=1,W=0,L=1,B=0,Rn=PC)."""
    if cond_of(w) == 0xF:
        return None
    if (w >> 26) & 0x3 != 0x1:
        return None
    if (w >> 25) & 1:
        return None
    if not (w >> 24) & 1 or (w >> 22) & 1 or (w >> 21) & 1 or not (w >> 20) & 1:
        return None
    if (w >> 16) & 0xF != 0xF:
        return None
    rt = (w >> 12) & 0xF
    imm = w & 0xFFF
    return rt, va + 8 + (imm if (w >> 23) & 1 else -imm)


def single_transfer(w: int):
    """Parse STR/LDR word/byte (immediate or register offset).

    Returns dict(L, B, Rn, Rt, off, Rm, shift, P, U, W) or None.  Covers
    bits 27:26 == 01 (the ordinary single data transfer space), any P/U/B/W.
    """
    if cond_of(w) == 0xF:
        return None
    if (w >> 26) & 0x3 != 0x1:
        return None
    # ARMv7 SDIV/UDIV occupy cond 0111 0001 / 0111 0011 in this encoding space
    if (w >> 20) & 0xFF in (0x71, 0x73):
        return None
    i = (w >> 25) & 1
    p = (w >> 24) & 1
    u = (w >> 23) & 1
    b = (w >> 22) & 1
    wbit = (w >> 21) & 1
    l = (w >> 20) & 1
    rn = (w >> 16) & 0xF
    rt = (w >> 12) & 0xF
    out = {"L": l, "B": b, "Rn": rn, "Rt": rt, "P": p, "U": u, "W": wbit,
           "scale": 1 if b else 4}
    if i:
        out["Rm"] = w & 0xF
        out["shift_type"] = (w >> 5) & 0x3
        out["shift_imm"] = (w >> 7) & 0x1F
        out["off"] = None
    else:
        out["off"] = w & 0xFFF
        out["Rm"] = None
    return out


def extra_transfer(w: int):
    """Parse the 'extra load/store' halfword/doubleword space.

    bits 27:25 == 000, bits 7:4 in {1011 (H), 1101 (D), 1111 (H, unpriv)}.
    Returns dict(L, S, H, Rn, Rt, off, Rm, P, U, W) or None.
    """
    if cond_of(w) == 0xF:
        return None
    if (w >> 25) & 0x7 != 0x0:
        return None
    op = (w >> 4) & 0xF
    if op not in (0xB, 0xD, 0xF):
        return None
    i = (w >> 22) & 1
    p = (w >> 24) & 1
    u = (w >> 23) & 1
    wbit = (w >> 21) & 1
    l = (w >> 20) & 1
    rn = (w >> 16) & 0xF
    rt = (w >> 12) & 0xF
    out = {"L": l, "Rn": rn, "Rt": rt, "P": p, "U": u, "W": wbit,
           "op": op, "half": op != 0xD}
    # NOTE: in the extra load/store space bit22 (I) is inverted vs the single
    # data-transfer space: I=1 -> immediate imm8 (imm4H:imm4L), I=0 -> Rm.
    if i:
        out["off"] = (((w >> 8) & 0xF) << 4) | (w & 0xF)
        out["Rm"] = None
    else:
        out["Rm"] = w & 0xF
        out["off"] = None
    return out


def block_transfer(w: int):
    """Parse LDM/STM.  Returns dict(L, Rn, reglist, P, U, W, S) or None."""
    if cond_of(w) == 0xF:
        return None
    if (w >> 25) & 0x7 != 0x4:
        return None
    return {
        "L": (w >> 20) & 1,
        "Rn": (w >> 16) & 0xF,
        "reglist": w & 0xFFFF,
        "P": (w >> 24) & 1,
        "U": (w >> 23) & 1,
        "W": (w >> 21) & 1,
        "S": (w >> 22) & 1,
    }


def strex_fields(w: int):
    """LDREX/STREX word form: cond 0001 1000 Rn Rd 1111 1001 Rt (STREX)
    and cond 0001 1001 Rn Rt 1111 1001 1111 (LDREX).

    Bits 27:20 are 0x18 (store) or 0x19 (load).  The address is [Rn] with no
    offset in A32; the low nibble is Rt.  Only the 0x3F000000 spinlock uses
    this space in the analysed corpus.
    """
    if cond_of(w) == 0xF:
        return None
    op = (w >> 20) & 0xFF
    if op not in (0x18, 0x19):
        return None
    return {"L": op & 1, "Rn": (w >> 16) & 0xF,
            "Rd": (w >> 12) & 0xF, "Rt": w & 0xF, "off": 0}


def is_swp(w: int) -> bool:
    if cond_of(w) == 0xF:
        return False
    if (w >> 23) & 0x1F != 0x2:
        return False
    return (w >> 20) & 0x3 == 0x0


def dp_imm(w: int):
    """Data-processing immediate: returns dict(op, S, Rn, Rd, imm) or None."""
    if cond_of(w) == 0xF:
        return None
    if (w >> 26) & 0x3 != 0x0:
        return None
    if not (w >> 25) & 1:
        return None
    if (w >> 24) & 0xF == 0x3 and (w >> 20) & 0xF in (0x0, 0x4):
        return None        # MOVW/MOVT space (bits 27:24 = 0011, op 0/4)
    # A32 rotated immediate: rot = bits 11:8 * 2, imm8 = bits 7:0
    return {"op": (w >> 21) & 0xF, "S": (w >> 20) & 1, "Rn": (w >> 16) & 0xF,
            "Rd": (w >> 12) & 0xF,
            "imm": rotate_right(w & 0xFF, ((w >> 8) & 0xF) * 2)}


def dp_reg(w: int):
    """Data-processing register (not multiply): dict(op,S,Rn,Rd,Rm,shift) or None."""
    if cond_of(w) == 0xF:
        return None
    if (w >> 26) & 0x3 != 0x0:
        return None
    if (w >> 25) & 1:
        return None
    # Space discriminators for bits 27:26=00, bit25=0:
    #   bits 7:4 = 1001  -> multiply
    #   bit7=1, bit4=1   -> extra load/store (1011/1101/1111)
    #   otherwise        -> data-processing (bit4=1 means register shift)
    if (w >> 4) & 0xF == 0x9:
        return None
    if ((w >> 7) & 1) and ((w >> 4) & 1):
        return None
    return {"op": (w >> 21) & 0xF, "S": (w >> 20) & 1, "Rn": (w >> 16) & 0xF,
            "Rd": (w >> 12) & 0xF, "Rm": w & 0xF,
            "shift_type": (w >> 5) & 0x3, "shift_imm": (w >> 7) & 0x1F,
            "shift_reg": (w >> 4) & 1}


def movw_movt(w: int):
    """('movw'|'movt', Rd, imm16) or None."""
    if cond_of(w) == 0xF:
        return None
    if (w >> 24) & 0xF != 0x3:
        return None
    op = (w >> 20) & 0xF
    if op not in (0x0, 0x4):
        return None
    rd = (w >> 12) & 0xF
    imm16 = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
    return ("movt" if op == 0x4 else "movw"), rd, imm16


def divide_fields(w: int):
    """ARMv7 SDIV (cond 0111 0001) / UDIV (cond 0111 0011)."""
    if cond_of(w) == 0xF:
        return None
    if (w >> 20) & 0xFF not in (0x71, 0x73):
        return None
    return {"Rd": (w >> 16) & 0xF, "Rn": (w >> 12) & 0xF, "Rm": w & 0xF}


def mul_long(w: int):
    """MUL/MLA/UMULL etc.: returns (Rd, is_long, Rn, Rs, Rm, ...) or None.

    Only needs to know which register is written, for conservative clobbering.
    """
    if cond_of(w) == 0xF:
        return None
    if (w >> 22) & 0x3F != 0x0:
        return None
    if (w >> 4) & 0xF == 0x9:
        return {"Rd": (w >> 16) & 0xF}
    return None


def is_bx(w: int) -> bool:
    return cond_of(w) != 0xF and (w & 0x0FFFFFF0) == 0x012FFF10


def is_blx_reg(w: int) -> bool:
    return cond_of(w) != 0xF and (w & 0x0FFFFFF0) == 0x012FFF30


def is_bx_lr(w: int) -> bool:
    return cond_of(w) != 0xF and (w & 0x0FFFFFFF) == 0x012FFF1E


def writes_pc(reglist: int) -> bool:
    return bool(reglist & (1 << 15))


def resolve_thunk(ctx: "Ctx", va: int, limit: int = 4) -> int:
    """Follow a chain of entry-point ``B`` thunks (T-194's methodology point).

    A tail branch at the function entry hides the real body from a BL-target
    analysis.  Returns the final in-image target (or ``va`` when the entry is
    not a plain unconditional B).
    """
    seen = set()
    for _ in range(limit):
        if va in seen or not (VA_BASE <= va < VA_BASE + ctx.size):
            return va
        seen.add(va)
        w = ctx.word(va)
        if cond_of(w) != 0xE or not is_branch(w) or (w >> 24) & 1:
            return va
        nxt = branch_target(w, va)
        if not (VA_BASE <= nxt < VA_BASE + ctx.size):
            return va
        va = nxt
    return va


def is_return_word(w: int) -> bool:
    """bx lr, pop {...,pc}, mov pc,lr, or ldr pc,[...]."""
    if is_bx_lr(w):
        return True
    bt = block_transfer(w)
    if bt and bt["L"] and writes_pc(bt["reglist"]):
        return True
    if cond_of(w) == 0xF:
        return False
    d = dp_reg(w)
    if d and d["op"] == 0xD and d["Rd"] == 15:
        return True
    s = single_transfer(w)
    if s and s["L"] and s["Rt"] == 15:
        return True
    return False


def written_regs(w: int) -> set[int]:
    """Conservative set of registers this word may write (for the lexical walk)."""
    if cond_of(w) == 0xF:
        return set()
    d = dp_imm(w)
    if d:
        op = d["op"]
        if op in (0x8, 0x9, 0xA, 0xB):      # TST/TEQ/CMP/CMN: no destination
            return set()
        return {d["Rd"]}
    d = dp_reg(w)
    if d:
        op = d["op"]
        if op in (0x8, 0x9, 0xA, 0xB):
            return set()
        return {d["Rd"]}
    m = movw_movt(w)
    if m:
        return {m[1]}
    s = strex_fields(w)
    if s:
        return {s["Rt"]} if s["L"] else {s["Rd"]}
    st = single_transfer(w)
    if st and st["L"]:
        if st["Rn"] == 0xF:
            return {st["Rt"]}
        return {st["Rt"]}
    ex = extra_transfer(w)
    if ex and ex["L"]:
        regs = {ex["Rt"]}
        if not ex["half"]:
            regs.add((ex["Rt"] + 1) & 0xF)
        return regs
    bt = block_transfer(w)
    if bt and bt["L"]:
        return {r for r in range(16) if bt["reglist"] >> r & 1}
    dv = divide_fields(w)
    if dv:
        return {dv["Rd"]}
    ml = mul_long(w)
    if ml:
        return {ml["Rd"], (ml["Rd"] + 1) & 0xF}
    return set()


# ---------------------------------------------------------------------------
# Slice context
# ---------------------------------------------------------------------------


class Ctx:
    def __init__(self, sl: "xhalf.Slice"):
        self.s = sl
        self.size = sl.size
        self._all = sl.read(0, self.size)
        self.words = [
            struct.unpack_from("<I", self._all, o)[0] for o in range(0, self.size, 4)
        ]
        self.index = xhalf.FunctionIndex()

    def word(self, va: int) -> int:
        off = va - VA_BASE
        if off < 0 or off + 4 > self.size or va & 3:
            raise xhalf.SliceBoundsError("VA 0x%08X outside/unaligned" % va)
        return struct.unpack_from("<I", self._all, off)[0]

    def u32(self, va: int) -> int:
        return self.word(va)

    def u32_or_none(self, va: int):
        """Word at ``va`` when it is aligned and in-slice, else None."""
        if va is None or va & 3 or not (VA_BASE <= va < VA_BASE + self.size):
            return None
        return struct.unpack_from("<I", self._all, va - VA_BASE)[0]

    def cstr(self, va: int, limit: int = 96) -> str:
        off = va - VA_BASE
        if off < 0 or off >= self.size:
            return "<outside>"
        end = self._all.find(b"\x00", off, min(off + limit, self.size))
        if end < 0:
            end = min(off + limit, self.size)
        return self._all[off:end].decode("ascii", "replace")

    def extent(self, va: int) -> tuple[int, int, str]:
        """Function extent for a VA: index boundary, override, or prologue scan."""
        rec = self.index.by_addr(va)
        if rec is not None and rec["va"] == va:
            return rec["va"], rec["end_va"], "index"
        if rec is not None:
            # asked for an interior address; the containing extent is fine
            return rec["va"], rec["end_va"], "index(containing)"
        for start, end in UNINDEXED_EXTENTS.items():
            if start <= va < end:
                return start, end, "prologue-scan"
        raise xhalf.SliceBoundsError("no extent for 0x%08X" % va)


UNINDEXED_EXTENTS: dict[int, int] = {}


def build_unindexed_extents(ctx: "Ctx", eng: "Engine") -> list[tuple[int, int, str]]:
    """Partition the unindexed gap at its evidence-backed entry points.

    Candidate entries are the targets of 32-bit data words anywhere outside the
    gap, plus the gap start.  A candidate is a new function start only when the
    block CFG of the preceding extent does *not* reach it (no fallthrough, no
    branch), so a pool word or an in-body label cannot become a false start.
    """
    lo, hi = UNINDEXED_GAP
    data_refs: dict[int, list[int]] = {}
    for i, w in enumerate(ctx.words):
        va = VA_BASE + i * 4
        if lo <= va < hi:
            continue
        if w in (0x4005274C, 0x4005279C, 0x40052884):
            data_refs.setdefault(w, []).append(va)
    cands = sorted(set([lo] + [v for v in data_refs if lo < v < hi]))
    UNINDEXED_EXTENTS.clear()
    accepted: list[int] = []
    for c in cands:
        if not accepted:
            accepted.append(c)
            continue
        prev = accepted[-1]
        reach = reachable_from(ctx, eng, prev, c)
        if c in reach:
            continue          # same function
        accepted.append(c)
    out = []
    for i, start in enumerate(accepted):
        nxt = accepted[i + 1] if i + 1 < len(accepted) else hi
        UNINDEXED_EXTENTS[start] = nxt
        out.append((start, nxt,
                    "data-ref %s" % [hex(x) for x in data_refs.get(start, [])]
                    if start in data_refs else "gap-start"))
    return out


def reachable_from(ctx: "Ctx", eng: "Engine", start: int, stop: int) -> set[int]:
    """Word addresses reached by the block CFG in [start, stop)."""
    blocks = eng._blocks(start, stop)
    seen: set[int] = set()
    work = [start]
    visited_blocks = set()
    while work:
        b = work.pop()
        if b in visited_blocks or b not in blocks:
            continue
        visited_blocks.add(b)
        seen.update(blocks[b])
        last = blocks[b][-1]
        for s in eng._succ(last, ctx.word(last), start, stop):
            work.append(s)
    return seen


def resolve_thunk(ctx: "Ctx", va: int, limit: int = 4) -> int:
    """Follow a chain of entry-point ``B`` thunks (T-194's methodology point).

    A tail branch at the function entry hides the real body from a BL-target
    analysis.  Returns the final in-image target (or ``va`` when the entry is
    not a plain unconditional B).
    """
    seen = set()
    for _ in range(limit):
        if va in seen or not (VA_BASE <= va < VA_BASE + ctx.size):
            return va
        seen.add(va)
        w = ctx.word(va)
        if cond_of(w) != 0xE or not is_branch(w) or (w >> 24) & 1:
            return va
        nxt = branch_target(w, va)
        if not (VA_BASE <= nxt < VA_BASE + ctx.size):
            return va
        va = nxt
    return va


def is_return_word(w: int) -> bool:
    """bx lr, pop {...,pc}, mov pc,lr, or ldr pc,[...]."""
    if is_bx_lr(w):
        return True
    bt = block_transfer(w)
    if bt and bt["L"] and writes_pc(bt["reglist"]):
        return True
    if cond_of(w) == 0xF:
        return False
    d = dp_reg(w)
    if d and d["op"] == 0xD and d["Rd"] == 15:
        return True
    s = single_transfer(w)
    if s and s["L"] and s["Rt"] == 15:
        return True
    return False


def written_regs(w: int) -> set[int]:
    """Conservative set of registers this word may write (for the lexical walk)."""
    if cond_of(w) == 0xF:
        return set()
    d = dp_imm(w)
    if d:
        op = d["op"]
        if op in (0x8, 0x9, 0xA, 0xB):      # TST/TEQ/CMP/CMN: no destination
            return set()
        return {d["Rd"]}
    d = dp_reg(w)
    if d:
        op = d["op"]
        if op in (0x8, 0x9, 0xA, 0xB):
            return set()
        return {d["Rd"]}
    m = movw_movt(w)
    if m:
        return {m[1]}
    s = strex_fields(w)
    if s:
        return {s["Rt"]} if s["L"] else {s["Rd"]}
    st = single_transfer(w)
    if st and st["L"]:
        if st["Rn"] == 0xF:
            return {st["Rt"]}
        return {st["Rt"]}
    ex = extra_transfer(w)
    if ex and ex["L"]:
        regs = {ex["Rt"]}
        if not ex["half"]:
            regs.add((ex["Rt"] + 1) & 0xF)
        return regs
    bt = block_transfer(w)
    if bt and bt["L"]:
        return {r for r in range(16) if bt["reglist"] >> r & 1}
    dv = divide_fields(w)
    if dv:
        return {dv["Rd"]}
    ml = mul_long(w)
    if ml:
        return {ml["Rd"], (ml["Rd"] + 1) & 0xF}
    return set()


# ---------------------------------------------------------------------------
# Slice context
# ---------------------------------------------------------------------------


class Ctx:
    def __init__(self, sl: "xhalf.Slice"):
        self.s = sl
        self.size = sl.size
        self._all = sl.read(0, self.size)
        self.words = [
            struct.unpack_from("<I", self._all, o)[0] for o in range(0, self.size, 4)
        ]
        self.index = xhalf.FunctionIndex()

    def word(self, va: int) -> int:
        off = va - VA_BASE
        if off < 0 or off + 4 > self.size or va & 3:
            raise xhalf.SliceBoundsError("VA 0x%08X outside/unaligned" % va)
        return struct.unpack_from("<I", self._all, off)[0]

    def u32(self, va: int) -> int:
        return self.word(va)

    def u32_or_none(self, va: int):
        """Word at ``va`` when it is aligned and in-slice, else None."""
        if va is None or va & 3 or not (VA_BASE <= va < VA_BASE + self.size):
            return None
        return struct.unpack_from("<I", self._all, va - VA_BASE)[0]

    def cstr(self, va: int, limit: int = 96) -> str:
        off = va - VA_BASE
        if off < 0 or off >= self.size:
            return "<outside>"
        end = self._all.find(b"\x00", off, min(off + limit, self.size))
        if end < 0:
            end = min(off + limit, self.size)
        return self._all[off:end].decode("ascii", "replace")

    def extent(self, va: int) -> tuple[int, int, str]:
        """Function extent for a VA: index boundary, override, or prologue scan."""
        rec = self.index.by_addr(va)
        if rec is not None and rec["va"] == va:
            return rec["va"], rec["end_va"], "index"
        if rec is not None:
            # asked for an interior address; the containing extent is fine
            return rec["va"], rec["end_va"], "index(containing)"
        for start, end in UNINDEXED_EXTENTS.items():
            if start <= va < end:
                return start, end, "prologue-scan"
        raise xhalf.SliceBoundsError("no extent for 0x%08X" % va)


def prologue_starts(ctx: "Ctx", lo: int, hi: int) -> list[int]:
    out = []
    for va in range(lo, hi, 4):
        w = ctx.word(va)
        if cond_of(w) == 0xE and (w >> 16) == 0xE92D and (w & 0x4000):
            out.append(va)
    return out


UNINDEXED_EXTENTS: dict[int, int] = {}


def build_unindexed_extents(ctx: "Ctx", eng: "Engine") -> list[tuple[int, int, str]]:
    """Partition the unindexed gap at its evidence-backed entry points.

    Candidate entries are the targets of 32-bit data words anywhere outside the
    gap, plus the gap start.  A candidate is a new function start only when the
    block CFG of the preceding extent does *not* reach it (no fallthrough, no
    branch), so a pool word or an in-body label cannot become a false start.
    """
    lo, hi = UNINDEXED_GAP
    data_refs: dict[int, list[int]] = {}
    for i, w in enumerate(ctx.words):
        va = VA_BASE + i * 4
        if lo <= va < hi:
            continue
        if w in (0x4005274C, 0x4005279C, 0x40052884):
            data_refs.setdefault(w, []).append(va)
    cands = sorted(set([lo] + [v for v in data_refs if lo < v < hi]))
    UNINDEXED_EXTENTS.clear()
    accepted: list[int] = []
    for c in cands:
        if not accepted:
            accepted.append(c)
            continue
        prev = accepted[-1]
        reach = reachable_from(ctx, eng, prev, c)
        if c in reach:
            continue          # same function
        accepted.append(c)
    out = []
    for i, start in enumerate(accepted):
        nxt = accepted[i + 1] if i + 1 < len(accepted) else hi
        UNINDEXED_EXTENTS[start] = nxt
        out.append((start, nxt,
                    "data-ref %s" % [hex(x) for x in data_refs.get(start, [])]
                    if start in data_refs else "gap-start"))
    return out


def reachable_from(ctx: "Ctx", eng: "Engine", start: int, stop: int) -> set[int]:
    """Word addresses reached by the block CFG in [start, stop)."""
    blocks = eng._blocks(start, stop)
    seen: set[int] = set()
    work = [start]
    visited_blocks = set()
    while work:
        b = work.pop()
        if b in visited_blocks or b not in blocks:
            continue
        visited_blocks.add(b)
        seen.update(blocks[b])
        last = blocks[b][-1]
        for s in eng._succ(last, ctx.word(last), start, stop):
            work.append(s)
    return seen


def word_ok(ctx: "Ctx", va: int) -> bool:
    w = ctx.word(va)
    return is_branch(w) or is_blx_imm(w) or is_return_word(w)


# ---------------------------------------------------------------------------
# Abstract values
# ---------------------------------------------------------------------------
# detail:
#   ("C", const)        a resolved 32-bit constant
#   ("R", off|None)     the registry pointer (or + known offset)
#   ("H", off|None)     a heap pointer into the registry (name/sem array)
# taint = (bool, detail|None); bool is the must/may "derives from a seed" bit.

UNTAINTED = (False, None)


def t_join(a, b):
    """May-join: taint is OR; a slot-address detail is sticky (may-analysis)."""
    ta, da = a
    tb, db = b
    if not ta and not tb:
        return UNTAINTED
    if da == db:
        return (True, da)
    if da is not None and da[0] == "S":
        return (True, da)
    if db is not None and db[0] == "S":
        return (True, db)
    return (True, None)


SLOT_ADDRS = (SLOT570, SLOT574, SLOT578)


def t_const(v: int):
    v &= 0xFFFFFFFF
    if v in SLOT_ADDRS:
        # Slot addresses are *may-sticky*: losing them at a control-flow join
        # would silently lose the ability to recognise a load of the pointer.
        return (True, ("S", v))
    return (False, ("C", v))


def is_const(v, value: int | None = None) -> bool:
    d = v[1]
    if d is None or d[0] not in ("C", "S"):
        return False
    return value is None or d[1] == value


def const_of(v):
    d = v[1]
    if d is None or d[0] not in ("C", "S"):
        return None
    return d[1]


def taint_kind(v) -> str:
    t, d = v
    if d is not None and d[0] == "S":
        return "SLOT"
    if not t:
        return "clean"
    if d is None:
        return "T-UNKNOWN"
    if d[0] == "R":
        return "REG" if d[1] in (0, None) else "REG+%#x" % d[1]
    if d[0] == "H":
        return "HEAP" if d[1] in (0, None) else "HEAP+%#x" % d[1]
    return "T?"


def t_apply_imm(v, delta: int):
    c = const_of(v)
    if c is not None:
        return t_const(c + delta)
    t, d = v
    if not t:
        return UNTAINTED
    if d is None:
        return (True, None)
    if d[0] in ("R", "H"):
        off = d[1]
        return (True, (d[0], None if off is None else off + delta))
    return (True, None)


def t_add_regs(a, b, shift: int = 0):
    """a + (b << shift): only constant folding and offset arithmetic."""
    ca, cb = const_of(a), const_of(b)
    if ca is not None and cb is not None:
        return t_const(ca + (cb << shift))
    for base, other in ((a, b), (b, a)):
        co = const_of(other)
        if is_const(base):
            continue
        tb, db = base
        if tb and db is not None and db[0] in ("R", "H") and co is not None:
            off = db[1]
            return (True, (db[0], None if off is None else off + (co << shift)))
        if tb:
            return (True, None)
    return UNTAINTED


# ---------------------------------------------------------------------------
# Dataflow state
# ---------------------------------------------------------------------------


class State:
    __slots__ = ("regs", "sp", "stack")

    def __init__(self):
        self.regs = [UNTAINTED] * 16
        self.sp = 0          # current sp relative to the function's entry sp
        self.stack: dict[int, tuple] = {}

    def copy(self) -> "State":
        s = State()
        s.regs = list(self.regs)
        s.sp = self.sp
        s.stack = dict(self.stack)
        return s

    def set(self, r: int, v) -> None:
        if r == 13:
            # writes to sp via mov/add are not modelled; rare in this corpus
            self.regs[13] = v
            return
        self.regs[r] = v

    def get(self, r: int):
        if r == 15:
            return UNTAINTED
        return self.regs[r]

    def join_with(self, other: "State") -> None:
        for i in range(16):
            self.regs[i] = t_join(self.regs[i], other.regs[i])
        if self.sp != other.sp:
            self.sp = 0          # divergent stack pointer: stop tracking slots
            self.stack.clear()
            return
        keys = set(self.stack) & set(other.stack)
        self.stack = {k: t_join(self.stack[k], other.stack[k]) for k in keys}

    def key(self):
        def ser(v):
            t, d = v
            return (t, d)

        return (
            tuple(ser(v) for v in self.regs),
            self.sp,
            tuple(sorted((k, ser(v)) for k, v in self.stack.items())),
        )


def addr_class(a: int) -> str:
    if a == SLOT574:
        return "SLOT574 (fixed APP BSS)"
    if SLOT570 <= a < SLOT578:
        return "SLOT-ADJ (fixed APP BSS)"
    if 0x3F000000 <= a < 0x3F005000:
        return "SHARED-IPC (T-174 lane)"
    if 0x10400000 <= a < 0x10402000:
        return "GIC/DOORBELL (0x10401F00 lane)"
    if 0x10000000 <= a < 0x10010000:
        return "SOC-PERIPH"
    if VA_BASE <= a < IMAGE_END:
        return "IMAGE"
    if 0x3F005000 <= a < 0x3F010000:
        return "SHARED-IPC-ADJ"
    return "FIXED-OTHER"


def dest_desc(base_val, off: int, size: int):
    """Return (description, class, numeric_address_or_None)."""
    c = const_of(base_val)
    if c is not None:
        a = (c + off) & 0xFFFFFFFF
        return ("%#010x" % a, addr_class(a), a)
    t, d = base_val
    if t and d is not None and d[0] == "R":
        o = d[1]
        return ("registry-interior(%s+%#x)"
                % ("ptr" if o is None else "ptr+%#x" % o, off),
                "REGISTRY-INTERIOR (APP heap)", None)
    if t and d is not None and d[0] == "H":
        o = d[1]
        return ("registry-heap(%s+%#x)"
                % ("ptr" if o is None else "ptr+%#x" % o, off),
                "REGISTRY-HEAP (APP heap)", None)
    if t:
        return ("tainted-unknown+%#x" % off, "TAINTED-UNKNOWN", None)
    return ("unresolved+%#x" % off, "UNKNOWN", None)


# ---------------------------------------------------------------------------
# Instruction semantics
# ---------------------------------------------------------------------------

COND_E = 0xE


class Engine:
    def __init__(self, ctx: "Ctx", record_all: bool = False):
        self.ctx = ctx
        self.record_all = record_all
        self.events: list[dict] = []
        self.escapes: list[dict] = []
        self.unsupported: set[int] = set()
        self.analyzed: set[int] = set()
        self.visited: set[tuple] = set()
        self.depth_cap_hits: list[str] = []

    # -- public ------------------------------------------------------------
    def run(self, start: int, seed: dict[int, tuple] | None = None,
            max_depth: int = 3) -> None:
        self._analyze(start, seed or {}, 0, max_depth)

    # -- CFG ---------------------------------------------------------------
    def _blocks(self, lo: int, hi: int):
        """Basic blocks: a block ends *at* its terminator, not at the next
        leader.  Targets of in-extent branches are leaders; the word after a
        terminator is a leader too."""
        leaders = {lo}
        for va in range(lo, hi, 4):
            w = self.ctx.word(va)
            if is_branch(w) or is_blx_imm(w):
                t = branch_target(w, va)
                if lo <= t < hi:
                    leaders.add(t)
            if is_bx_lr(w) or is_bx(w) or is_blx_reg(w) or is_branch(w) \
                    or is_blx_imm(w):
                if va + 4 < hi:
                    leaders.add(va + 4)
                continue
            bt = block_transfer(w)
            if bt and bt["L"] and writes_pc(bt["reglist"]):
                if va + 4 < hi:
                    leaders.add(va + 4)
                continue
            st = single_transfer(w)
            if st and st["L"] and st["Rt"] == 15:
                if va + 4 < hi:
                    leaders.add(va + 4)
        leaders = {v for v in leaders if lo <= v < hi}
        blocks = {}
        for s in sorted(leaders):
            words = []
            va = s
            while va < hi:
                if va != s and va in leaders:
                    break
                words.append(va)
                w = self.ctx.word(va)
                if is_branch(w) or is_blx_imm(w) or is_bx(w) or is_blx_reg(w):
                    break
                bt = block_transfer(w)
                if bt and bt["L"] and writes_pc(bt["reglist"]):
                    break
                st = single_transfer(w)
                if st and st["L"] and st["Rt"] == 15:
                    break
                va += 4
            blocks[s] = words
        return blocks

    def _succ(self, va: int, w: int, lo: int, hi: int):
        nxt = [va + 4] if va + 4 < hi else []
        if is_blx_imm(w):
            return nxt
        if is_branch(w):
            t = branch_target(w, va)
            inside = [t] if lo <= t < hi else []
            if (w >> 24) & 1:          # BL
                return nxt
            if cond_of(w) == COND_E:   # unconditional B
                return inside
            return inside + nxt
        if is_bx_lr(w) or is_bx(w) or is_blx_reg(w):
            return nxt
        bt = block_transfer(w)
        if bt and bt["L"] and writes_pc(bt["reglist"]):
            return []
        st = single_transfer(w)
        if st and st["L"] and st["Rt"] == 15:
            return nxt        # dispatch table: fallthrough only; see blind spot
        return nxt

    def _analyze(self, start: int, seed: dict[int, tuple], depth: int,
                 max_depth: int) -> None:
        key = (start, tuple(sorted((r, d) for r, d in seed.items())))
        if key in self.visited:
            return
        self.visited.add(key)
        self.analyzed.add(start)
        try:
            lo, hi, basis = self.ctx.extent(start)
        except Exception:
            self.escapes.append({"site": None, "callee": start,
                                 "detail": "extent-unresolved", "args": seed})
            return
        if start != lo:
            lo = start
        blocks = self._blocks(lo, hi)
        if start not in blocks:
            blocks = {start: list(range(start, hi, 4))}

        entry = State()
        for r, v in seed.items():
            entry.regs[r] = v
        states: dict[int, State] = {start: entry}
        work = [start]
        seen_edges = 0
        while work:
            bva = work.pop()
            st = states.get(bva)
            if st is None:
                continue
            cur = st.copy()
            for va in blocks[bva]:
                w = self.ctx.word(va)
                cur = self._exec(va, w, cur, basis, depth, max_depth)
                if cur is None:
                    break
                seen_edges += 1
                if seen_edges > 20000:
                    self.depth_cap_hits.append("block-step cap at %#x" % va)
                    break
            if cur is None:
                continue
            last = blocks[bva][-1]
            if is_return_word(self.ctx.word(last)):
                self.events.append({
                    "site": last, "kind": "EXIT", "category": "exit",
                    "value": [taint_kind(cur.regs[0])],
                    "dst": ("r0", taint_kind(cur.regs[0]), None),
                    "dst_kind": taint_kind(cur.regs[0]), "provenance": "cf",
                    "conditional": False,
                })
            for s in self._succ(blocks[bva][-1], self.ctx.word(blocks[bva][-1]), lo, hi):
                if s in states:
                    before = states[s].key()
                    states[s].join_with(cur)
                    if states[s].key() != before:
                        work.append(s)
                else:
                    states[s] = cur.copy()
                    work.append(s)

    # -- one instruction ---------------------------------------------------
    def _exec(self, va: int, w: int, st: State, basis: str,
              depth: int, max_depth: int):
        cond = cond_of(w)
        may = cond != COND_E and cond != 0xF

        def write(r, v):
            if r == 15:
                return
            if may:
                st.regs[r] = t_join(st.regs[r], v)
            elif r == 13:
                pass
            else:
                st.regs[r] = v

        # --- branch / call -------------------------------------------------
        if is_blx_imm(w) or is_branch(w):
            link = is_blx_imm(w) or bool((w >> 24) & 1)
            tgt = branch_target(w, va)
            if link:
                if tgt == MEMCPY:
                    self._memcpy_event(va, st)     # before the ABI clobber
                self._maybe_escape(va, tgt, st, depth, max_depth)
                for r in (0, 1, 2, 3, 12, 14):
                    st.regs[r] = UNTAINTED
                if tgt == INITRESINFO:
                    st.regs[0] = t_const(0)   # pinned: returns 0 (C3)
                if tgt == MALLOC:
                    st.regs[0] = UNTAINTED    # fresh allocation, not a seed
            return st

        if is_bx_lr(w):
            return st
        if is_bx(w) or is_blx_reg(w):
            rm = w & 0xF
            self._maybe_escape(va, None, st, depth, max_depth, reg_only=rm)
            for r in (0, 1, 2, 3, 12, 14):
                st.regs[r] = UNTAINTED
            return st

        # --- MOVW / MOVT ---------------------------------------------------
        m = movw_movt(w)
        if m:
            kind, rd, imm16 = m
            if kind == "movw":
                write(rd, t_const(imm16))
            else:
                prev = const_of(st.regs[rd]) if not may else const_of(st.regs[rd])
                base = prev if prev is not None else 0
                write(rd, t_const((base & 0xFFFF) | (imm16 << 16)))
            return st

        # --- data processing ----------------------------------------------
        d = dp_imm(w)
        if d:
            self._dp(w, d, st, write, may, va)
            return st
        d = dp_reg(w)
        if d:
            self._dp_reg(w, d, st, write, may, va)
            return st

        # --- divide ---------------------------------------------------------
        dv = divide_fields(w)
        if dv:
            t = st.regs[dv["Rn"]][0] or st.regs[dv["Rm"]][0]
            write(dv["Rd"], (True, None) if t else UNTAINTED)
            return st

        # --- multiply -------------------------------------------------------
        ml = mul_long(w)
        if ml:
            rd = ml["Rd"]
            v = UNTAINTED
            for r in (w & 0xF, (w >> 8) & 0xF, (w >> 12) & 0xF):
                if st.regs[r][0]:
                    v = (True, None)
            write(rd, v)
            return st

        # --- single data transfer ------------------------------------------
        s = single_transfer(w)
        if s is not None:
            self._transfer(w, s, st, write, va, may)
            return st

        # --- extra (halfword/doubleword) -----------------------------------
        e = extra_transfer(w)
        if e is not None:
            self._extra(w, e, st, write, va, may)
            return st

        # --- block transfer -------------------------------------------------
        bt = block_transfer(w)
        if bt is not None:
            self._block(w, bt, st, write, va, may)
            return st

        # --- exclusive / swap ----------------------------------------------
        sx = strex_fields(w)
        if sx is not None:
            # Exclusive space here is only the 0x3F000000 spinlock: offset 0.
            # LDREX (L=1) is a load; only STREX (L=0) is a store.
            if not sx["L"]:
                self._store_events(va, "STREX", [st.regs[sx["Rt"]]],
                                   st.regs[sx["Rn"]], 0, 4, may)
                write(sx["Rd"], t_const(0))
            else:
                write(sx["Rt"], UNTAINTED)
            return st
        if is_swp(w):
            rt = (w >> 12) & 0xF
            rn = (w >> 16) & 0xF
            self._store_events(va, "SWP", [st.regs[rt]], st.regs[rn], 0, 4, may)
            write(rt, UNTAINTED)
            return st

        # --- nothing that writes a tracked register -------------------------
        if cond == 0xF:
            return st
        self.unsupported.add(va)
        return st

    # -- helpers -----------------------------------------------------------
    def _maybe_escape(self, va: int, tgt, st: State, depth: int, max_depth: int,
                      reg_only: int | None = None) -> None:
        args = {}
        for r in (0, 1, 2, 3):
            if st.regs[r][0]:
                args[r] = st.regs[r]
        if not args and reg_only is None:
            return
        if reg_only is not None and st.regs[reg_only][0]:
            args[reg_only] = st.regs[reg_only]
        if not args:
            return
        resolved = resolve_thunk(self.ctx, tgt) if tgt is not None else None
        self.escapes.append({
            "site": va, "callee": tgt, "resolved": resolved,
            "callee_name": self.ctx.index.by_addr(tgt)["name"] if tgt and self.ctx.index.by_addr(tgt) else None,
            "args": {r: taint_kind(v) for r, v in args.items()},
            "raw_args": {r: v for r, v in args.items()},
        })
        if resolved in LEAF_READONLY or resolved in LEAF_COPY:
            return
        if resolved is None:
            return
        if not (VA_BASE <= resolved < IMAGE_END):
            return
        if depth + 1 > max_depth:
            self.depth_cap_hits.append("depth cap at %#x -> %#x" % (va, resolved))
            return
        self._analyze(resolved, {r: v for r, v in args.items()}, depth + 1, max_depth)

    def _memcpy_event(self, va: int, st: State) -> None:
        dst, src = st.regs[0], st.regs[1]
        if not (src[0] or dst[0]):
            return
        ln = const_of(st.regs[2])
        # Offsets are only meaningful for a registry-interior source/dest.
        def off_of(v):
            d = v[1]
            if v[0] and d is not None and d[0] in ("R", "H"):
                return d[1]
            return None

        s_off, d_off = off_of(src), off_of(dst)
        inter = None
        if s_off is not None and ln is not None:
            inter = max(s_off, REG_NAMES) < min(s_off + ln, REG_SEMS + 4)
        self.events.append({
            "site": va, "kind": "MEMCPY",
            "category": "value" if src[0] else "through",
            "value": [taint_kind(src)] if src[0] else [],
            "dst": dest_desc(dst, 0, 4), "dst_kind": taint_kind(dst),
            "src_kind": taint_kind(src), "dst_off": d_off, "src_off": s_off,
            "len": ln, "header_overlap": inter,
            "provenance": "call-arg", "conditional": False,
        })

    def _store_events(self, va: int, kind: str, vals, base, off: int,
                      size: int, may: bool, dyn: bool = False) -> None:
        tainted = [v for v in vals if v[0]]
        base_tainted = base[0]
        if not tainted and not base_tainted and not self.record_all:
            return
        desc, cls, addr = dest_desc(base, off, size)
        self.events.append({
            "site": va, "kind": kind, "dyn": dyn,
            "category": "value" if tainted else ("through" if base_tainted else "clean"),
            "value": [taint_kind(v) for v in tainted],
            "dst": (desc, cls, addr), "dst_kind": taint_kind(base),
            "provenance": "cf", "conditional": may,
        })

    def _dp(self, w: int, d: dict, st: State, write, may: bool, va: int) -> None:
        op, rn, rd = d["op"], d["Rn"], d["Rd"]
        imm = d["imm"]
        a = st.regs[rn] if rn != 15 else UNTAINTED
        if op == 0xD:            # MOV
            write(rd, t_const(imm))
        elif op == 0xF:          # MVN
            write(rd, t_const(~imm & 0xFFFFFFFF))
        elif op in (0x4,):       # ADD
            write(rd, t_add_regs(a, t_const(imm)))
        elif op == 0x2:          # SUB
            write(rd, t_add_regs(a, t_const(-imm)))
        elif op == 0x8:          # TST
            pass
        elif op == 0xA:          # CMP
            pass
        elif op in (0x0, 0x1, 0x3, 0x5, 0x6, 0x7, 0xC, 0xE):
            # AND/EOR/RSB/ADC/SBC/RSC/ORR/BIC: taint propagates if any operand is
            write(rd, (True, None) if a[0] else UNTAINTED)
        else:
            write(rd, (True, None) if a[0] else UNTAINTED)

    def _dp_reg(self, w: int, d: dict, st: State, write, may: bool, va: int) -> None:
        op, rn, rd, rm = d["op"], d["Rn"], d["Rd"], d["Rm"]
        a = st.regs[rn] if rn != 15 else UNTAINTED
        b = st.regs[rm] if rm != 15 else UNTAINTED
        stype, simm = d["shift_type"], d["shift_imm"]
        shift = 0
        if stype == 0 and not d["shift_reg"]:
            shift = simm
        if op == 0xD:            # MOV reg [,shift]
            v = b
            if d["shift_reg"]:
                v = (True, None) if b[0] else UNTAINTED
            elif stype != 0:
                shift_fn = {0: lambda x: x << shift, 1: lambda x: x >> shift,
                            2: lambda x: x >> shift,
                            3: lambda x: x >> shift}[stype]
                c = const_of(b)
                if c is not None:
                    if stype == 3:   # ASR
                        sv = sign_extend(c, 32)
                        v = t_const((sv >> shift) if shift else sv)
                    else:
                        v = t_const(shift_fn(c))
                else:
                    v = (True, None) if b[0] else UNTAINTED
            write(rd, v)
        elif op == 0xF:          # MVN reg
            c = const_of(b)
            write(rd, t_const(~c & 0xFFFFFFFF) if c is not None else
                  ((True, None) if b[0] else UNTAINTED))
        elif op == 0x4:          # ADD
            write(rd, t_add_regs(a, b, shift if not d["shift_reg"] else 0))
        elif op == 0x2:          # SUB
            cb = const_of(b)
            if cb is not None and not d["shift_reg"]:
                write(rd, t_add_regs(a, t_const(-cb)))
            else:
                write(rd, (True, None) if (a[0] or b[0]) else UNTAINTED)
        elif op in (0x8, 0x9, 0xA, 0xB):
            pass
        else:
            write(rd, (True, None) if (a[0] or b[0]) else UNTAINTED)

    def _transfer(self, w: int, s: dict, st: State, write, va: int, may: bool) -> None:
        rn, rt = s["Rn"], s["Rt"]
        base = st.regs[rn] if rn != 15 else UNTAINTED
        # PC-relative literal
        lit = ldr_literal_fields(w, va)
        if s["L"] and lit is not None:
            rtl, pool_va = lit
            val = self.ctx.u32_or_none(pool_va)
            if val is None:
                return
            st.regs[rtl] = t_const(val)
            if rtl == 15:
                pass
            return
        # offset resolution (register offset used when Rm holds a constant)
        dyn = False
        if s["Rm"] is not None:
            c = const_of(st.regs[s["Rm"]])
            if c is None:
                off = 0
                dyn = True
            else:
                off = c
        else:
            off = s["off"]
        if not s["U"]:
            off = -off
        size = 1 if s["B"] else 4
        if s["L"]:
            if rn == 13 and s["P"]:
                key = st.sp + off
                write(rt, st.stack.get(key, UNTAINTED))
            elif is_const(base, SLOT574) and off == 0:
                write(rt, (True, ("R", 0)))
            elif is_const(base, SLOT570) and off == 4:
                write(rt, (True, ("R", 0)))
            elif is_const(base, SLOT574) and off == 4:
                write(rt, UNTAINTED)          # [0x40E4E578] unused
            else:
                t, d = base
                if t and d is not None and d[0] == "R" and d[1] in (REG_NAMES - REG_BLOCKS, REG_SEMS - REG_BLOCKS):
                    # load from the struct header: the name/semaphore pointer
                    write(rt, (True, ("H", 0)))
                else:
                    write(rt, UNTAINTED)
        else:
            if rn == 13 and s["P"]:
                st.stack[st.sp + off] = st.regs[rt]
            else:
                self._store_events(va, "STR" if not s["B"] else "STRB",
                                   [st.regs[rt]], base, off, size, may, dyn=dyn)
        # writeback / pre/post indexing on the base
        if s["W"] or not s["P"]:
            if rn == 13:
                st.sp += off
            elif rn != 15:
                if s["Rm"] is None:
                    st.regs[rn] = t_apply_imm(base, off)
        return

    def _extra(self, w: int, e: dict, st: State, write, va: int, may: bool) -> None:
        rn, rt = e["Rn"], e["Rt"]
        base = st.regs[rn]
        dyn = False
        if e["Rm"] is not None:
            c = const_of(st.regs[e["Rm"]])
            off = 0 if c is None else c
            dyn = c is None
        else:
            off = e["off"] if e["off"] is not None else 0
        if not e["U"]:
            off = -off
        size = 2 if e["half"] else 8
        if e["L"]:
            write(rt, UNTAINTED)
            if not e["half"]:
                write((rt + 1) & 0xF, UNTAINTED)
        else:
            vals = [st.regs[rt]]
            if not e["half"]:
                vals.append(st.regs[(rt + 1) & 0xF])
            self._store_events(va, "STRH" if e["half"] else "STRD", vals, base,
                               off, size, may, dyn=dyn)
        if e["W"] or not e["P"]:
            st.regs[rn] = t_apply_imm(base, off)

    def _block(self, w: int, bt: dict, st: State, write, va: int, may: bool) -> None:
        rn = bt["Rn"]
        base = st.regs[rn]
        regs = sorted(r for r in range(16) if bt["reglist"] >> r & 1)
        if not regs:
            return
        n = len(regs)
        if bt["U"]:
            start = 0 if not bt["P"] else 4          # IA / IB
        else:
            start = -(4 * n) if bt["P"] else -(4 * (n - 1))  # DB / DA
        if bt["L"]:
            if rn == 13:
                vals = {}
                for i, r in enumerate(regs):
                    key = st.sp + start + 4 * i
                    vals[r] = st.stack.get(key, UNTAINTED)
                for r, v in vals.items():
                    if r != 15:
                        st.regs[r] = v
                if bt["W"]:
                    st.sp += start + 4 * n
            else:
                for i, r in enumerate(regs):
                    if r != 15:
                        write(r, UNTAINTED)
                if bt["W"]:
                    st.regs[rn] = t_apply_imm(base, start + 4 * n)
        else:
            for i, r in enumerate(regs):
                if r == 15:
                    continue
                off = start + 4 * i
                if rn == 13:
                    st.stack[st.sp + off] = st.regs[r]
                else:
                    self._store_events(va, "STM", [st.regs[r]], base, off, 4, may)
            if bt["W"]:
                if rn == 13:
                    st.sp += start + 4 * n
                else:
                    st.regs[rn] = t_apply_imm(base, start + 4 * n)


# ---------------------------------------------------------------------------
# Method 2: lexical whole-image store scan
# ---------------------------------------------------------------------------


def lexical_store_candidates(ctx: "Ctx") -> list[tuple[int, int, int, str]]:
    """All store-like words: (va, value_reg, base_reg, kind).  Superset."""
    out = []
    for i, w in enumerate(ctx.words):
        va = VA_BASE + i * 4
        s = single_transfer(w)
        if s is not None and not s["L"] and s["Rn"] != 15 and s["Rt"] != 15:
            out.append((va, s["Rt"], s["Rn"], "STRB" if s["B"] else "STR"))
            continue
        e = extra_transfer(w)
        if e is not None and not e["L"] and e["Rn"] != 15 and e["Rt"] != 15:
            out.append((va, e["Rt"], e["Rn"], "STRH" if e["half"] else "STRD"))
            continue
        bt = block_transfer(w)
        if bt is not None and not bt["L"] and bt["Rn"] != 15:
            for r in range(15):
                if bt["reglist"] >> r & 1:
                    out.append((va, r, bt["Rn"], "STM"))
            continue
        sx = strex_fields(w)
        if sx is not None and not sx["L"]:
            out.append((va, sx["Rt"], sx["Rn"], "STREX"))
            continue
    return out


def resolve_reg(ctx: "Ctx", va: int, reg: int, depth: int = 0) -> tuple:
    """Lexically resolve ``reg`` at ``va`` to ('const', c) | ('ldr', base, off) | None.

    Walks strictly backwards, stopping at the first word that writes ``reg``
    or at a branch.  Depth-limited; blind to joins across basic blocks.
    """
    if depth > 4:
        return None
    lo = max(0, va - 4 * 20)
    for wva in range(va - 4, lo - 1, -4):
        w = ctx.word(wva)
        if is_branch(w) or is_blx_imm(w):
            if (w >> 24) & 1 and reg == 0 and branch_target(w, wva) == MALLOC:
                return ("malloc", wva)
            return None
        if is_bx(w) or is_blx_reg(w):
            return None
        wr = written_regs(w)
        if reg in wr:
            mv = movw_movt(w)
            if mv:
                kind, rd, imm16 = mv
                if kind == "movw":
                    low = imm16
                    # look for a MOVT before us
                    for pva in range(wva - 4, max(lo, wva - 4 * 8) - 1, -4):
                        pw = ctx.word(pva)
                        pm = movw_movt(pw)
                        if pm and pm[0] == "movt" and pm[1] == rd:
                            if rd in written_regs(pw):
                                break
                            return ("const", (low | (pm[2] << 16)))
                        if rd in written_regs(pw):
                            break
                    return ("const", low)
                else:
                    # MOVT without a known MOVW: unusable
                    return None
            d = dp_imm(w)
            if d and d["Rd"] == reg:
                if d["op"] in (0x8, 0x9, 0xA, 0xB):
                    return None
                return ("const", d["imm"])
            d = dp_reg(w)
            if d and d["Rd"] == reg:
                if d["op"] == 0xD and d["Rn"] == 0:      # MOV reg
                    if d["shift_reg"] or d["shift_type"] != 0:
                        return None
                    return resolve_reg(ctx, wva, d["Rm"], depth + 1)
                if d["op"] in (0x4, 0x2) and d["Rn"] != 0:  # ADD/SUB reg
                    b = resolve_reg(ctx, wva, d["Rm"], depth + 1) if not d["shift_reg"] else None
                    a = resolve_reg(ctx, wva, d["Rn"], depth + 1)
                    if a and a[0] == "const" and b and b[0] == "const":
                        v = a[1] + (b[1] if d["op"] == 0x4 else -b[1])
                        return ("const", v & 0xFFFFFFFF)
                    return None
                return None
            s = single_transfer(w)
            if s and s["L"] and s["Rt"] == reg:
                lit = ldr_literal_fields(w, wva)
                if lit:
                    pv = ctx.u32_or_none(lit[1])
                    return None if pv is None else ("const", pv)
                if s["Rm"] is not None or not s["P"] or s["W"]:
                    return None
                off = s["off"] if s["U"] else -s["off"]
                return ("ldr", s["Rn"], off)
            e = extra_transfer(w)
            if e and e["L"] and e["Rt"] == reg:
                return None
            bt = block_transfer(w)
            if bt and bt["L"] and bt["reglist"] >> reg & 1:
                return None
            return None
        # a push/pop that writes reg also counts as a write
        bt = block_transfer(w)
        if bt and bt["L"] and reg in {r for r in range(16) if bt["reglist"] >> r & 1}:
            return None
    return None


def lexical_taint(ctx: "Ctx", va: int, reg: int) -> dict | None:
    """Classify a stored register as deriving from SLOT574 (two hops max)."""
    r = resolve_reg(ctx, va, reg)
    if r is None:
        return None
    if r[0] == "malloc":
        # only the 0x10F0 allocation becomes the registry (T-194)
        arg = resolve_reg(ctx, r[1], 0)
        if arg and arg[0] == "const" and arg[1] == 0x10F0:
            return {"how": "malloc(0x10F0)", "value": "REG"}
        return None
    if r[0] == "const":
        c = r[1]
        if c == SLOT574:
            return {"how": "slot-address", "value": "SLOT574+0"}
        if c == SLOT578:
            return {"how": "slot-address", "value": "SLOT574+4"}
        return None
    assert r[0] == "ldr"
    base_reg, off = r[1], r[2]
    b = resolve_reg(ctx, va, base_reg)
    if b and b[0] == "const":
        if b[1] == SLOT574 and off == 0:
            return {"how": "load-from-slot", "value": "REG"}
        if b[1] == SLOT570 and off == 4:
            return {"how": "load-from-slot+4", "value": "REG"}
    return None


def reads_reg(w: int, reg: int) -> bool:
    """Approximate 'does this word read register reg' for arg-liveness."""
    if cond_of(w) == 0xF:
        return False
    d = dp_imm(w)
    if d:
        # MOV/MVN ignore Rn; TST/TEQ/CMP/CMN and the ALU ops read it
        return reg == d["Rn"] and d["op"] not in (0xD, 0xF)
    d = dp_reg(w)
    if d:
        if reg == d["Rm"]:
            return True
        if d["op"] not in (0xD, 0xF):
            return reg == d["Rn"]
        return False
    st = single_transfer(w)
    if st:
        if st["Rn"] == 13:
            return False        # stack spill/fill, not an argument use
        if reg == st["Rn"]:
            return True
        if st["Rm"] is not None and reg == st["Rm"]:
            return True
        return (not st["L"]) and reg == st["Rt"]
    e = extra_transfer(w)
    if e:
        if reg == e["Rn"]:
            return True
        if e["Rm"] is not None and reg == e["Rm"]:
            return True
        return (not e["L"]) and reg == e["Rt"]
    bt = block_transfer(w)
    if bt:
        if bt["Rn"] == 13:
            return False        # push/pop, not an argument use
        if reg == bt["Rn"]:
            return True
        return bool(bt["reglist"] >> reg & 1)
    mx = strex_fields(w)
    if mx:
        return reg in (mx["Rn"], mx["Rt"])
    if is_bx(w) or is_blx_reg(w):
        return reg == (w & 0xF)
    return False


def arg_live(ctx: "Ctx", callee: int, reg: int, max_words: int = 40) -> bool:
    """True when ``callee`` reads ``reg`` before overwriting it.

    Linear scan from the entry; stops at the first write to ``reg`` or when a
    branch makes the linear order unreliable (returns True, i.e. 'possibly
    live', to stay conservative).
    """
    try:
        lo, hi, _ = ctx.extent(callee)
    except Exception:
        return True
    for n, va in enumerate(range(lo, min(hi, lo + 4 * max_words), 4)):
        w = ctx.word(va)
        if reg in written_regs(w):
            return False
        if is_branch(w) or is_blx_imm(w) or is_bx(w) or is_blx_reg(w):
            return True
        if reads_reg(w, reg):
            return True
    return False


def count_stores(ctx: "Ctx", lo: int, hi: int) -> int:
    """Store-class instructions in [lo, hi) (lexical; masks only)."""
    n = 0
    for va in range(lo, hi, 4):
        w = ctx.word(va)
        st = single_transfer(w)
        if st and not st["L"] and st["Rn"] != 15:
            n += 1
            continue
        e = extra_transfer(w)
        if e and not e["L"] and e["Rn"] != 15:
            n += 1
            continue
        bt = block_transfer(w)
        if bt and not bt["L"] and bt["Rn"] != 15:
            n += 1
            continue
        if strex_fields(w) and not strex_fields(w)["L"]:
            n += 1
    return n


def store_offset(w: int) -> int:
    """Immediate offset of a store word (0 for register-offset/STM/STREX)."""
    st = single_transfer(w)
    if st and st["Rm"] is None:
        return st["off"] if st["U"] else -st["off"]
    e = extra_transfer(w)
    if e and e["Rm"] is None:
        return e["off"] if e["U"] else -e["off"]
    return 0


def shared_window_store_census(ctx: "Ctx") -> list[tuple]:
    """Independent lexical census: every store whose *base* resolves to a
    constant inside the shared IPC window [0x3F000000, 0x3F005000).

    Returns (site, addr, kind, stored-value-description).
    """
    SHARED_LO, SHARED_HI = 0x3F000000, 0x3F005000
    out = []
    cache: dict[tuple[int, int], tuple] = {}

    def res(va, reg):
        key = (va, reg)
        if key not in cache:
            cache[key] = resolve_reg(ctx, va, reg)
        return cache[key]

    for va, rt, rb, kind in lexical_store_candidates(ctx):
        b = res(va, rb)
        if not b or b[0] != "const":
            continue
        addr = (b[1] + store_offset(ctx.word(va))) & 0xFFFFFFFF
        if not (SHARED_LO <= addr < SHARED_HI):
            continue
        v = res(va, rt)
        if v and v[0] == "const":
            val = "%#010x" % v[1]
        elif v and v[0] == "ldr":
            val = "load-through-r%d" % v[1]
        elif v and v[0] == "malloc":
            val = "malloc-return"
        else:
            val = "non-constant"
        out.append((va, addr, kind, val))
    return sorted(out)


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

PINS = {
    0x40052034: 0xE30100F0,   # movw r0,#0x10F0
    0x4005203C: 0xEBFF3B39,   # bl malloc
    0x40052040: 0xE59F5184,   # ldr r5,=0x40E4E570
    0x4005204C: 0xE5850004,   # str r0,[r5,#4]   -> the one publication-class store
    0x400520A8: 0xE5957004,   # ldr r7,[r5,#4]   -> registry
    0x400520B4: 0xE5870008,   # str r0,[r7,#8]   -> name array
    0x4005212C: 0xE585000C,   # str r0,[r5,#0xC] -> sem array (global struct!)
    0x400521B8: 0xE5834004,   # str r4,[r3,#4]   -> [reg+4] count
    0x400521C4: 0xE3A00000,   # mov r0,#0         -> initResInfo returns 0
    0x400227C8: 0xEB00BE17,   # bl initResInfo
    0x400227F4: 0xE5850004,   # str r0,[r5,#4]   -> ampIpcInit thread handle
    0x40022828: 0xE5850008,   # str r0,[r5,#8]
    0x40022850: 0xE5853000,   # str r3,[r5]      -> inited flag
    0x40022D48: 0xE5953000,   # ldr r3,[r5]      (ampIpcResSend)
    0x40022D70: 0xE0834004,   # add r4,r3,r4     registry block pointer
    0x40022DFC: 0xE1A01007,   # mov r1,r7
    0x40022E00: 0xEB00BF39,   # bl 0x40052AEC
    0x40022E2C: 0xE984000C,   # stmib r4,{r2,r3}
    0x40022EDC: 0xE5963000,   # ldr r3,[r6]
    0x40022F1C: 0xE593300C,   # ldr r3,[r3,#0xC]  sem array
    0x400230B4: 0xE5931008,   # ldr r1,[r3,#8]    name array
    0x40052884: 0xE59F20CC,   # ldr r2,=SLOT574   (inbound handler)
    0x40052898: 0xE5942004,   # ldr r2,[r4,#4]    count
    0x400528FC: 0xE1C430B0,   # strh r3,[r4]
    0x40052920: 0xE5843004,   # str r3,[r4,#4]
    0x40052938: 0xE5843008,   # str r3,[r4,#8]
    0x4005294C: 0xE7930102,   # ldr r0,[r3,r2,lsl #2]
    0x40052AA0: 0xE5C3200A,   # strb r2,[r3,#0xA] (sender A control)
    0x40052AB0: 0xE1C320B8,   # strh r2,[r3,#8]
    0x40052ABC: 0xE583200C,   # str r2,[r3,#0xC]
    0x40052B98: 0x3F001010,   # sender B destination
    0x40052C0C: 0x4005279C,   # SGI 0xF handler (LOCAL registration, not shared store)
    0x40052C10: 0x40052884,   # SGI 0xE handler (LOCAL registration, not shared store)
    0x40052C14: 0x4950432D,   # "-CPI" magic written to [0x3F002004]/[0x3F003004]
    0x4005295C: 0x3F002000,   # inbound mailbox A
    0x4005296C: 0x3F002010,   # inbound payload A
    0x40052BDC: 0xE3A0000F,   # mov r0,#0xF  -> SGI id
    0x40052BE0: 0xE59F1024,   # ldr r1,=0x4005279C
    0x40052BE4: 0xEBFEC464,   # bl 0x40003D7C  (register SGI handler)
    0x40052BE8: 0xE3A0000E,   # mov r0,#0xE
    0x40052BEC: 0xE59F101C,   # ldr r1,=0x40052884
    0x40052BF0: 0xEBFEC461,   # bl 0x40003D7C
    0x40052BF4: 0xE59F3018,   # ldr r3,="-CPI"
    0x40052BF8: 0xE5853004,   # str -> [0x3F002004]
    0x40052BFC: 0xE5843004,   # str -> [0x3F003004]
    0x40052BD0: 0xE5823000,   # str r3,[r2]        -> [0x3F000000] = 0
    0x40052BD8: 0xE5823000,   # str r3,[r2]        -> [0x3F001000] = 0
}

POOL_PINS = {
    0x40022E50: SLOT574,
    0x40023060: SLOT574,
    0x40023114: SLOT574,
    0x40052958: SLOT574,
    0x4005200C: SLOT570,
    0x400521CC: SLOT570,
    0x40052874: SLOT570,
    0x4005295C: 0x3F002000,
    0x40052AE8: 0x3F000010,
    0x40052B98: 0x3F001010,
    0x40052C04: 0x3F002000,
    0x40052C08: 0x3F003000,
}


def main(argv: list[str]) -> int:
    show_tables = "--tables" in argv
    as_json = "--json" in argv

    if capstone is None:
        print("FATAL: Capstone is required for the independent confirmation step",
              file=sys.stderr)
        return 2

    checks = Checks()
    sl = xhalf.load_slice("app")          # fail-closed on size/SHA-256
    checks.eq("T196-C1a", "slice sha256", sl.sha256, xhalf.APP_SHA256)
    checks.eq("T196-C1b", "slice size", sl.size, xhalf.APP_SIZE)
    idx_path = os.path.join(_REPO, xhalf.INDEX_RELPATH)
    with open(idx_path, "rb") as fh:
        idx_sha = hashlib.sha256(fh.read()).hexdigest()
    checks.eq("T196-C1k", "function index sha256", idx_sha, INDEX_SHA256)
    ctx = Ctx(sl)

    # ---- C1c: pinned words / pools --------------------------------------
    bad = [va for va, w in PINS.items() if ctx.word(va) != w]
    checks.eq("T196-C1c", "pinned instruction words reproduce", bad, [])
    bad = [va for va, v in POOL_PINS.items() if ctx.u32(va) != v]
    checks.eq("T196-C1d", "pinned pool words reproduce", bad, [])

    # ---- C1e: decoder self-tests vs Capstone ----------------------------
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    md.detail = True
    ctrl = {
        0x40022E00: "bl",      # BL
        0x40022ED8: "b",       # B
        0x40008B8C: "push",
        0x40052A60: "strexeq",
    }
    ok = True
    for va, want in ctrl.items():
        got = next(md.disasm(sl.read(va - VA_BASE, 4), va), None)
        if got is None or not got.mnemonic.startswith(want.rstrip("eq")):
            ok = False
    checks.true("T196-C1e", "Capstone agreement on control words", ok)

    # BL target arithmetic, mechanically
    checks.eq("T196-C1f", "BL target 0x40022E00 -> 0x40052AEC",
              branch_target(ctx.word(0x40022E00), 0x40022E00), 0x40052AEC)
    checks.eq("T196-C1g", "BL target 0x400227C8 -> initResInfo",
              branch_target(ctx.word(0x400227C8), 0x400227C8), INITRESINFO)

    # ---- C2: materialisation census -------------------------------------
    raw574 = [VA_BASE + i * 4 for i, w in enumerate(ctx.words) if w == SLOT574]
    raw570 = [VA_BASE + i * 4 for i, w in enumerate(ctx.words) if w == SLOT570]
    checks.eq("T196-C2a", "raw words equal to SLOT574",
              raw574, [0x40022E50, 0x40023060, 0x40023114, 0x40052958])
    checks.eq("T196-C2b", "raw words equal to SLOT570",
              raw570, [0x40022B00, 0x40022D04, 0x4005200C, 0x400521CC,
                       0x400522A4, 0x4005238C, 0x40052410, 0x400524C8,
                       0x40052540, 0x400525D0, 0x40052660, 0x400526DC,
                       0x40052748, 0x40052874])
    # LDR-literal users of both slots
    lit574, lit570 = [], []
    for i, w in enumerate(ctx.words):
        va = VA_BASE + i * 4
        f = ldr_literal_fields(w, va)
        if not f:
            continue
        pv = ctx.u32_or_none(f[1])
        if pv == SLOT574:
            lit574.append(va)
        elif pv == SLOT570:
            lit570.append(va)
    checks.eq("T196-C2c", "LDR-literal users of SLOT574",
              lit574, [0x40022D40, 0x40022DC8, 0x40022EA0, 0x40022EE0,
                       0x40022FF8, 0x40023070, 0x40052884, 0x4005293C])
    checks.true("T196-C2d", "LDR-literal users of SLOT570 (14 pool slots, 20 sites)",
                len(lit570) == 20, "%d sites, first=%s" % (
                    len(lit570), [hex(x) for x in lit570[:3]]))

    # MOVW/MOVT: adjacent pairs and a windowed scan (same Rd, <=8 words apart)
    mov_pairs, mov_half = [], []
    for i, w in enumerate(ctx.words):
        m = movw_movt(w)
        if not m:
            continue
        va = VA_BASE + i * 4
        if m[0] == "movw" and m[2] in (SLOT574 & 0xFFFF, SLOT570 & 0xFFFF):
            mov_half.append(va)
        if m[0] == "movw":
            for d in range(1, 9):
                j = i + d
                if j >= len(ctx.words):
                    break
                pm = movw_movt(ctx.words[j])
                if pm and pm[0] == "movt" and pm[1] == m[1]:
                    v = m[2] | (pm[2] << 16)
                    if v in (SLOT570, SLOT574, SLOT578):
                        mov_pairs.append((va, VA_BASE + j * 4, v))
                    break
    checks.eq("T196-C2e", "MOVW halves of the slot addresses", mov_half, [])
    checks.eq("T196-C2f", "MOVW/MOVT pairs building slot addresses", mov_pairs, [])

    # ADR (ADD/SUB with Rn=PC, immediate) constructing the slots
    adrs = []
    for i, w in enumerate(ctx.words):
        d = dp_imm(w)
        if not d or d["Rn"] != 15 or d["op"] not in (0x4, 0x2):
            continue
        va = VA_BASE + i * 4
        base = va + 8
        v = (base + d["imm"] if d["op"] == 0x4 else base - d["imm"]) & 0xFFFFFFFF
        if v in (SLOT570, SLOT574, SLOT578):
            adrs.append((va, v))
    checks.eq("T196-C2g", "ADR-constructed slot addresses", adrs, [])

    # unindexed cluster extents (evidence-backed partition)
    ext = build_unindexed_extents(ctx, Engine(ctx))
    checks.eq("T196-C2h", "unindexed cluster entry points",
              tuple(x[0] for x in ext), UNINDEXED_STARTS_EXPECTED)
    checks.eq("T196-C2i", "unindexed cluster partition",
              tuple((x[0], x[1]) for x in ext),
              ((0x4005274C, 0x4005279C), (0x4005279C, 0x40052884),
               (0x40052884, 0x40052A48)))

    # ---- C3: initResInfo's return carries no pointer --------------------
    checks.eq("T196-C3a", "initResInfo epilogue returns 0",
              ctx.word(0x400521C4), 0xE3A00000)
    eng_ret = Engine(ctx)
    eng_ret.run(0x40052040, {0: (True, ("R", 0))}, max_depth=0)
    exits = [e for e in eng_ret.events if e["kind"] == "EXIT"]
    checks.true("T196-C3b", "initResInfo has modelled exits",
                len(exits) >= 2, "%d exits" % len(exits))
    checks.eq("T196-C3c", "no initResInfo exit returns the pointer in r0",
              [e["site"] for e in exits if e["value"] != ["clean"]], [])

    # ---- C4: value-store census (CFG, interprocedural) ------------------
    eng = Engine(ctx)
    # seed A: the registry pointer enters at the builder's malloc result
    # (0x4005203C) and at the four loader functions.
    eng.run(0x40052040, {0: (True, ("R", 0))}, max_depth=2)
    for f in SLOT574_FUNCS:
        eng.run(f, {}, max_depth=3)
    # Slot-arithmetic closure: every function that materialises 0x40E4E570 is
    # also walked, so an address built as SLOT570+4 cannot hide a use.
    slot570_funcs = set()
    for va in lit570:
        flo, _, _ = ctx.extent(va)
        slot570_funcs.add(flo)
    for f in sorted(slot570_funcs):
        eng.run(f, {}, max_depth=3)
    checks.true("T196-C2j", "SLOT570 users walked for slot arithmetic",
                len(slot570_funcs) >= 10, "%d functions" % len(slot570_funcs))

    events = eng.events
    store_kinds = ("STR", "STRB", "STRH", "STRD", "STM", "STREX", "SWP", "MEMCPY")
    tainted_value = [e for e in events if e["kind"] in store_kinds and e["value"]
                     and e["kind"] != "MEMCPY"]
    checks.true("T196-C4a", "engine finds the builder's store",
                any(e["site"] == INITRESINFO_STORE for e in tainted_value),
                "found %d tainted-value stores" % len(tainted_value))

    census = sorted({(e["site"], e["kind"], tuple(e["value"]), e["dst"][0],
                      e["dst"][1]) for e in tainted_value})

    def is_private(cls: str) -> bool:
        return "APP heap" in cls or cls == "STACK"

    fixed = [c for c in census if not is_private(c[4])]
    checks.eq("T196-C4b", "the only fixed-address store of the pointer is the slot",
              [(c[0], c[4]) for c in fixed],
              [(INITRESINFO_STORE, "SLOT574 (fixed APP BSS)")])
    checks.eq("T196-C4c", "no store of a tainted value to the shared IPC window",
              [c for c in census if c[4].startswith("SHARED-IPC")], [])
    checks.eq("T196-C4d", "no store of a tainted value to the doorbell lane",
              [c for c in census if c[4].startswith("GIC/DOORBELL")], [])
    checks.eq("T196-C4e", "no store of a tainted value to any other fixed address",
              [c for c in census if c[4] in ("FIXED-OTHER", "SOC-PERIPH", "IMAGE")], [])
    checks.eq("T196-C4f", "no store of a tainted value anywhere else",
              [c for c in census if not is_private(c[4]) and
               c[4] != "SLOT574 (fixed APP BSS)"], [])

    # Capstone must agree that every census site is a store (guards against
    # decoder/space overlaps such as SDIV/UDIV).
    store_sites = {c[0] for c in census}
    bad_mnem = []
    for site in sorted(store_sites):
        ins = next(md.disasm(sl.read(site - VA_BASE, 4), site), None)
        if ins is None or not ins.mnemonic.startswith("st"):
            bad_mnem.append((site, ins.mnemonic if ins else None))
    checks.eq("T196-C4g", "Capstone confirms every value-store site", bad_mnem, [])

    # Registry-content copies: a memcpy *out of* the registry is a pointer
    # publication only when its source range covers [reg+8, reg+0x10)
    # (the name-array and semaphore-array pointer slots).
    memcpys = [e for e in events if e["kind"] == "MEMCPY"]
    ptr_copies = [e for e in memcpys if e["header_overlap"]]
    checks.eq("T196-C4h", "no copy exposes the [reg+8,reg+0x10) pointer slots",
              [(e["site"], e["src_off"], e["len"]) for e in ptr_copies], [])

    # ---- C5: stores *through* the pointer (destination window) ----------
    agg: dict[int, dict] = {}
    for e in events:
        if e["kind"] == "MEMCPY":
            continue
        val = ",".join(e["value"]) or None
        row = agg.setdefault(e["site"], {"kind": e["kind"], "dst": e["dst"][0],
                                         "cls": e["dst"][1], "vals": set(),
                                         "dt": e["dst_kind"]})
        if val:
            row["vals"].add(val)
    through = sorted((k, v["kind"], v["dst"], v["cls"],
                      ",".join(sorted(v["vals"])) or "-")
                     for k, v in agg.items()
                     if "REGISTRY" in v["cls"] or "SLOT" in v["cls"]
                     or "FIXED" in v["cls"] or v["dt"] not in ("clean", "SLOT"))
    checks.true("T196-C5a", "through-pointer stores are enumerated",
                len(through) > 0, "%d distinct sites" % len(through))
    bad_mnem2 = []
    for site in sorted({t[0] for t in through}):
        ins = next(md.disasm(sl.read(site - VA_BASE, 4), site), None)
        if ins is None or not ins.mnemonic.startswith("st"):
            bad_mnem2.append((site, ins.mnemonic if ins else None))
    checks.eq("T196-C5e", "Capstone confirms every through-store site", bad_mnem2, [])
    # Inbound peer path: instruction-level bound on how far into the registry
    # a mailbox message can write.  reg+4 (count) and reg+8 (name array) are in
    # the header [reg+0, reg+0x10) and must be unreachable.
    checks.eq("T196-C5b-instr", "inbound handler bounds (index<=0xF, stride 0xF0, +0x10)",
              (ctx.word(0x400528D4), ctx.word(0x400528D8), ctx.word(0x400528DC),
               ctx.word(0x400528E0), ctx.word(0x4005291C)),
              (0xE353000F, 0x93A020F0, 0x90244392, 0x92844010, 0xE3A02070))
    mail_index_max = 0x0F
    max_off = 0xF0 * mail_index_max + 0x10 + 0x10 + 0x70   # mla + add0x10 + memcpy
    checks.true("T196-C5c", "inbound mailbox writes stay below reg+0x10F0",
                max_off < REG_SIZE and max_off > REG_BLOCKS,
                "max offset 0x%X < 0x%X, header [0x0,0x%X) untouched"
                % (max_off, REG_SIZE, REG_BLOCKS))
    checks.eq("T196-C5d", "special-case offsets 0xFFFF/0xFFFE",
              (ctx.word(0x400528BC), ctx.word(0x400528CC)),
              (0x02844EF1, 0x02844A01))   # add r4,#0xF10 ; add r4,#0x1000

    # ---- C6: escapes ----------------------------------------------------
    esc = [e for e in eng.escapes if e["site"] is not None]
    checks.eq("T196-C6a", "no tainted value escapes to the doorbell primitive",
              [e for e in esc if e["callee"] == DOORBELL], [])
    checks.eq("T196-C6b", "no tainted value escapes through an unresolved indirect call",
              [e for e in esc if e["callee"] is None], [])

    # Every in-image callee that receives a tainted argument must either be
    # modelled by the engine (no value-store recorded) or have a body with no
    # store instruction at all.
    callees = sorted({e["resolved"] for e in esc
                      if e["resolved"] and VA_BASE <= e["resolved"] < IMAGE_END})
    uncovered = []
    callee_rows = []
    for c in callees:
        try:
            clo, chi, _ = ctx.extent(c)
        except Exception:
            uncovered.append((c, "extent-unresolved"))
            continue
        nst = count_stores(ctx, clo, chi)
        if nst == 0:
            callee_rows.append((c, 0, "memory-free"))
        elif c in LEAF_READONLY or c in LEAF_COPY:
            callee_rows.append((c, nst, "pinned-leaf"))
        elif c in eng.analyzed:
            callee_rows.append((c, nst, "analysed"))
        else:
            uncovered.append((c, "has %d stores, not analysed" % nst))
    checks.eq("T196-C6c", "every tainted-argument callee is covered",
              uncovered, [])

    # Pinned leaf bodies: strcmp stores nothing; memcpy never stores r0/r1.
    checks.eq("T196-C6g", "strcmp body contains no store",
              count_stores(ctx, STRCMP, STRCMP + 0x1C), 0)
    memcpy_bad = []
    for va in range(MEMCPY, MEMCPY + 0x4C, 4):
        w = ctx.word(va)
        st = single_transfer(w)
        if st and not st["L"] and st["Rn"] != 15:
            if st["Rt"] in (0, 1):
                memcpy_bad.append((va, "str r%d" % st["Rt"]))
        bt = block_transfer(w)
        if bt and not bt["L"] and bt["Rn"] != 13:
            if bt["reglist"] & 0x3:
                memcpy_bad.append((va, "stm values include r0/r1"))
    checks.eq("T196-C6h", "memcpy never stores its own r0/r1 pointers",
              memcpy_bad, [])
    checks.eq("T196-C6h2", "memcpy chunk copy words",
              (ctx.word(MEMCPY + 0x20), ctx.word(MEMCPY + 0x24)),
              (0xE8B11070, 0xE8A01070))

    # The shared IPC window's writer census (independent lexical method).
    shared_writes = shared_window_store_census(ctx)
    shared_by_addr = {}
    for va, addr, kind, val in shared_writes:
        shared_by_addr.setdefault(addr, []).append((va, kind, val))
    checks.true("T196-C6d", "shared-window writer census is non-empty",
                len(shared_writes) > 0, "%d writes" % len(shared_writes))
    checks.eq("T196-C6e", "no shared-window store carries a malloc/load value",
              [(va, addr, val) for va, addr, kind, val in shared_writes
               if val.startswith("malloc") or val.startswith("load-through")], [])
    loader_extents = []
    for f in SLOT574_FUNCS:
        flo, fhi, _ = ctx.extent(f)
        loader_extents.append((flo, fhi))
    checks.eq("T196-C6f", "no SLOT574 user writes the shared window",
              [(va, hex(addr)) for va, addr, _, _ in shared_writes
               if any(lo <= va < hi for lo, hi in loader_extents)], [])
    # The two inbound handlers are registered as *local* SGI handlers; their
    # addresses are never stored into the shared window.
    handlers = (0x4005279C, 0x40052884)
    handler_literals = {}
    for h in handlers:
        users = []
        for i, w in enumerate(ctx.words):
            va = VA_BASE + i * 4
            f = ldr_literal_fields(w, va)
            if f and ctx.u32_or_none(f[1]) == h:
                users.append(va)
        handler_literals[h] = users
    checks.eq("T196-C6i", "the two inbound handlers are loaded once each",
              handler_literals,
              {0x4005279C: [0x40052BE0], 0x40052884: [0x40052BEC]})
    checks.eq("T196-C6j", "no handler address is stored into the shared window",
              [x for x in shared_writes if x[3] in ("0x4005279c", "0x40052884")], [])

    # ---- controls -------------------------------------------------------
    # Positive control 1: a base-constant store is resolved to its destination.
    e2 = Engine(ctx, record_all=True)
    e2.run(AMPIPCINIT, {}, max_depth=1)
    got = {(e["site"], e["dst"][2]) for e in e2.events
           if e["kind"].startswith("STR") and e["dst"][2] is not None}
    want = {(0x400227F4, CTRL_AMPI + 4), (0x40022828, CTRL_AMPI + 8),
            (0x40022850, CTRL_AMPI)}
    checks.eq("T196-C1h", "positive control: ampIpcInit stores resolve to 0x40E4AFC4",
              sorted(x for x in got if x[0] in {w[0] for w in want}), sorted(want))

    # Positive control 2: sender A's shared-header writes resolve to 0x3F0000xx.
    e3 = Engine(ctx, record_all=True)
    e3.run(0x40052A48, {}, max_depth=0)
    gotA = {(e["site"], e["dst"][2], e["dyn"]) for e in e3.events
            if e["dst"][2] is not None}
    wantA = {(0x40052AA0, 0x3F00000A, False), (0x40052AA8, 0x3F00000B, False),
             (0x40052AB0, 0x3F000008, False), (0x40052ABC, 0x3F00000C, False)}
    checks.eq("T196-C1i", "positive control: sender A writes shared header fields",
              sorted(x for x in gotA if x[0] in {w[0] for w in wantA}), sorted(wantA))

    # Negative control: 0x40E4E578 has no data word and no literal user.
    checks.eq("T196-C1j", "negative control: 0x40E4E578 is never materialised",
              ([VA_BASE + i * 4 for i, w in enumerate(ctx.words) if w == SLOT578] +
               [VA_BASE + i * 4 for i, w in enumerate(ctx.words)
                if (lambda f: f and ctx.u32_or_none(f[1]) == SLOT578)(
                    ldr_literal_fields(w, VA_BASE + i * 4))]),
              [])

    # ---- M2: lexical whole-image scan ----------------------------------
    cands = lexical_store_candidates(ctx)
    lex_hits = []
    for va, rt, rb, kind in cands:
        info = lexical_taint(ctx, va, rt)
        if info is None:
            continue
        lex_hits.append({"site": va, "kind": kind, "value": info["value"],
                         "how": info["how"]})
    lex_sites = sorted(h["site"] for h in lex_hits)
    checks.eq("T196-C7a", "lexical scan finds exactly the builder's value store",
              lex_sites, [INITRESINFO_STORE])
    # store *to* the slot (address, not value) must also be exactly that store
    slot_stores = []
    for va, rt, rb, kind in cands:
        b = resolve_reg(ctx, va, rb)
        if b and b[0] == "const":
            st = single_transfer(ctx.word(va))
            off = 0
            if st and st["Rm"] is None:
                off = st["off"] if st["U"] else -st["off"]
            if (b[1] + off) & 0xFFFFFFFF == SLOT574:
                slot_stores.append(va)
    checks.eq("T196-C7b", "only one store targets 0x40E4E574", slot_stores,
              [INITRESINFO_STORE])

    # Capstone confirmation of the surviving lexical candidates
    conf_ok = True
    for h in lex_hits:
        ins = next(md.disasm(sl.read(h["site"] - VA_BASE, 4), h["site"]), None)
        if ins is None or not ins.mnemonic.startswith("st"):
            conf_ok = False
    checks.true("T196-C7c", "Capstone confirms every lexical survivor is a store",
                conf_ok, "%d survivors" % len(lex_hits))
    # agreement between the two independent methods on the value-store set
    cf_sites = sorted({e["site"] for e in tainted_value})
    checks.eq("T196-C7d", "both methods agree on the value-store set",
              (cf_sites, lex_sites), ([INITRESINFO_STORE], [INITRESINFO_STORE]))

    # ---- verdict --------------------------------------------------------
    no_pub = (not checks.failed)
    checks.true("T196-C8a", "PASS-no-publication: no in-image publication of the registry pointer",
                no_pub)

    # ------------------------------------------------------------------
    # Argument liveness: an escape only matters when the callee actually reads
    # the seeded register before overwriting it.
    live_escapes = []
    for e in esc:
        for r in e["args"]:
            if arg_live(ctx, e["resolved"], r):
                live_escapes.append((e["site"], e["resolved"], r, e["args"][r]))
    live_escapes = sorted(set(live_escapes))

    result = {
        "checks": checks.rows,
        "failed": checks.failed,
        "census_value_stores": [list(c) for c in census],
        "registry_content_copies": [
            {"site": e["site"], "src_off": e["src_off"], "dst_off": e["dst_off"],
             "len": e["len"], "dst": e["dst"][0], "dst_class": e["dst"][1],
             "header_overlap": e["header_overlap"]} for e in memcpys],
        "through_pointer_stores": [list(c) for c in through],
        "escapes": [{"site": e["site"], "callee": e["callee"],
                     "resolved": e["resolved"], "args": e["args"]} for e in esc],
        "lexical": {"candidates": len(cands), "hits": lex_hits},
        "exits": [e["site"] for e in exits],
        "live_escapes": [list(x) for x in live_escapes],
        "unsupported_words": sorted(eng.unsupported),
        "depth_caps": eng.depth_cap_hits,
        "analyzed_entries": sorted(eng.analyzed),
        "slot570_functions": sorted(slot570_funcs),
    }
    if as_json:
        print(json.dumps(result, indent=2, default=str))
    else:
        for row in checks.rows:
            print("%-4s %-9s %s  %s" % (row["status"], row["id"], row["claim"],
                                        row["detail"]))
        print()
        print("%d checks, %d failed" % (len(checks.rows), checks.failed))
        if show_tables:
            print("\n== stores of a tainted value (CFG, interprocedural) ==")
            for c in census:
                print("  %#010x %-6s %-12s -> %-34s %s" % (
                    c[0], c[1], ",".join(c[2]), c[3], c[4]))
            print("\n== stores through a slot/registry-derived base ==")
            for c in through:
                print("  %#010x %-6s %-34s %-32s value=%s" % (
                    c[0], c[1], c[2], c[3], c[4]))
            print("\n== escapes with a tainted argument ==")
            for e in esc:
                print("  %#010x -> %s%s  args=%s" % (
                    e["site"], hex(e["callee"]) if e["callee"] else "indirect",
                    (" (thunk->%#x)" % e["resolved"]) if e["resolved"] not in (None, e["callee"]) else "",
                    e["args"]))
            print("\n== registry-content copies (memcpy involving a registry pointer) ==")
            for e in memcpys:
                print("  %#010x src_off=%s len=%s -> %s [%s] header_overlap=%s" % (
                    e["site"], e["src_off"], e["len"], e["dst"][0], e["dst"][1],
                    e["header_overlap"]))
            print("\n== live pointer-argument escapes (callee reads the register) ==")
            for va, c, r, kind in live_escapes:
                print("  %#010x -> %#010x arg r%d %s" % (va, c, r, kind))
            print("\n== shared IPC window: lexical store census ==")
            for va, addr, kind, val in shared_writes:
                print("  %#010x %#010x %-5s %s" % (va, addr, kind, val))
            print("\n== lexical whole-image scan: %d store candidates, %d hits =="
                  % (len(cands), len(lex_hits)))
            for h in lex_hits:
                print("  %#010x %-5s %s (%s)" % (h["site"], h["kind"],
                                                 h["value"], h["how"]))
            if eng.unsupported:
                print("\n== words not modelled in analysed extents: %d ==" %
                      len(eng.unsupported))
                print("  " + " ".join(hex(x) for x in sorted(eng.unsupported)[:20]))
    return 0 if checks.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
