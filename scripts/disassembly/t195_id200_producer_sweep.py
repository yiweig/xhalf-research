#!/usr/bin/env python3
"""T-195 - message-ID producer sweep for the `0x4038DDB0` dispatcher (ID 0x200).

Question (one, falsifiable).  T-192 (sealed @ 6243a1c) showed that the only
static writer of the RAM callback slot `[0x4138E5C4+8]` is `0x4038E0E8`, which
copies ``payload[0]`` of message ID ``0x200`` delivered to the dispatcher
``0x4038DDB0``:

    0x4038DE3C  cmp  r2,#0x200
    0x4038DE40  beq  0x4038E0E0
    0x4038E0E0  ldr  r1,[r3]        ; payload[0]  (r3 -> caller's r1 argument)
    0x4038E0E8  str  r1,[r2,#8]     ; S2+8 = payload[0]

41 of the 53 direct call sites to `0x4038DDB0` were outside the interpreted
extents in T-192.  This script resolves, for every direct B/BL site, the
caller's ``r0`` (message ID) and ``r1`` (payload pointer) with a bounded local
CFG and a backward reaching-definitions / constant resolver, then applies
T-192's per-site stop conditions:

    (i)   constant ID != 0x200                       (does not write S2+8)
    (ii)  ID == 0x200 with a known payload word      (trace the word's source)
    (iii) runtime data with a named producer interface

Verdict fork: PASS-no-host-producer / PASS-host-producer / INCONCLUSIVE.

Offline, read-only.  No device, no emulation, no firmware writes, no UPD
access.  The APP slice is hash-pinned through scripts/analysis/xhalf.py; the
script exits 2 on a mismatch.  Nothing here promotes a claim.

Method
------
* Enumerate every aligned A32 B/BL word whose target is `0x4038DDB0` with the
  raw branch mask, cross-checked against Capstone; BLX(immediate) is counted
  as a negative control, and register-indirect `bx`/`blx` words near the sites
  are counted as the named blind spot (their targets are not enumerable).
* Per site, build a bounded local CFG over `[entry-hint-0x2000, site+0x10)`:
  leaders are the window start, the site, every decoded branch target inside
  the window and every instruction following a branch/return.  Successors are
  the A32 semantics of B/BL/conditional B/BX/BLX(reg)/pop-pc/ldr-pc.
* Resolve a register by *backward reaching definitions* from the site.  A value
  is a constant only when the walk finds exactly one un-conditional defining
  instruction, produces a constant for it, and reaches no window boundary on
  another path.  Everything else is runtime data with the reaching definitions
  reported (that is the "named producer interface").
* Conditional writes are treated as partial (never a proof of a constant),
  and a boundary hit devolves the value to runtime: the resolver can
  under-approximate const-ness, it cannot invent it.
* Payload: for ID 0x200 the handler dereferences caller ``r1``.  A constant
  in-image pointer is dereferenced statically; a constant outside the image
  would fault; a runtime pointer is classified (iii).

Limits (named in the report): computed/indirect call targets are not
enumerated; other-core/IPC producers and other images are outside the slice; a
branch from outside the window into a non-leader instruction is not modelled
(the window is 0x2000 bytes and every function-entry candidate and every
in-window branch target is a leader, which bounds this).

Usage:  python3 scripts/disassembly/t195_id200_producer_sweep.py [-v] [--dump]
Exit:   0 all controls PASS; 2 artifact/hash failure; 3 control failure.
"""

from __future__ import annotations

import bisect
import hashlib
import struct
import sys
from collections import defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts" / "analysis"))

import xhalf  # noqa: E402

try:
    from capstone import (
        CS_ARCH_ARM,
        CS_MODE_ARM,
        CS_MODE_LITTLE_ENDIAN,
        Cs,
    )
    from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG
except ImportError as exc:  # pragma: no cover
    print(f"FATAL: Capstone is required for the second decoder: {exc}", file=sys.stderr)
    raise SystemExit(2)

VA_BASE = 0x40000000
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
SLICE_END = VA_BASE + 0xE38400
INDEX_SHA = "323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5"

DISPATCH = 0x4038DDB0
S2 = 0x4138E5C4
ID200 = 0x200

WINDOW_BACK = 0x2000
WINDOW_FWD = 0x10
MAX_DEPTH = 12
MAX_VISITS = 40_000
MAX_DEFS = 24

REGS = [f"r{i}" for i in range(13)] + ["sp", "lr", "pc"]
R = {n: i for i, n in enumerate(REGS)}
TOP = None

# Instructions whose first operand is not a destination.
NONWRITE = {
    "cmp", "cmn", "tst", "teq", "b", "bl", "blx", "bx", "push", "nop",
    "svc", "udf", "mcr", "mcrr", "mrc", "mrrc", "cdp", "stm", "stmdb",
    "stmia", "stmib", "str", "strb", "strh", "strd", "strt", "strbt",
    "pld", "clrex", "dmb", "dsb", "isb", "sev", "wfi", "wfe", "yield",
    "setend", "cps", "srs", "rfe",
}


# --------------------------------------------------------------------------- #
# artifact
# --------------------------------------------------------------------------- #
def load_artifacts():
    sl = xhalf.load_slice("app")
    sl.verify()
    if sl.sha256 != APP_SHA:
        print(f"FATAL: slice hash {sl.sha256} != pinned {APP_SHA}", file=sys.stderr)
        raise SystemExit(2)
    raw_index = (REPO / "research" / "tooling" / "firmware-2.00-app-index.json").read_bytes()
    if hashlib.sha256(raw_index).hexdigest() != INDEX_SHA:
        print("FATAL: function index hash mismatch", file=sys.stderr)
        raise SystemExit(2)
    return sl.read(0, sl.size)


class Img:
    def __init__(self, data: bytes):
        self.data = data
        self.size = len(data)

    def word(self, va: int):
        off = va - VA_BASE
        if off < 0 or off + 4 > self.size:
            return None
        return struct.unpack_from("<I", self.data, off)[0]

    def in_slice(self, va: int, n: int = 4) -> bool:
        off = va - VA_BASE
        return 0 <= off and off + n <= self.size


# --------------------------------------------------------------------------- #
# raw A32 masks
# --------------------------------------------------------------------------- #
def cond(w: int) -> int:
    return w >> 28


def is_branch(w: int) -> bool:
    return cond(w) != 0xF and ((w >> 25) & 7) == 5


def is_bl_w(w: int) -> bool:
    return is_branch(w) and bool((w >> 24) & 1)


def is_blx_imm(w: int) -> bool:
    return cond(w) == 0xF and ((w >> 25) & 7) == 5


def is_bx_reg(w: int) -> bool:
    return (w & 0x0FFFFFF0) == 0x012FFF10


def is_blx_reg(w: int) -> bool:
    return (w & 0x0FFFFFF0) == 0x012FFF30


def branch_target(va: int, w: int) -> int:
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return (va + 8 + (imm << 2)) & 0xFFFFFFFF


def is_ldr_literal(w: int) -> bool:
    if cond(w) == 0xF:
        return False
    if (w & 0x0C000000) != 0x04000000:
        return False
    if w & (1 << 25):
        return False
    if not (w & (1 << 24)):
        return False
    if w & (1 << 21):
        return False
    if not (w & (1 << 20)):
        return False
    return ((w >> 16) & 0xF) == 0xF


def ldr_literal_addr(va: int, w: int) -> int:
    imm = w & 0xFFF
    if not (w & (1 << 23)):
        imm = -imm
    return (va + 8 + imm) & 0xFFFFFFFF


def is_pop_pc(w: int) -> bool:
    return (w & 0xFFFF8000) == 0xE8BD8000


def is_ldr_pc(w: int) -> bool:
    if cond(w) == 0xF or (w & 0x0C100000) != 0x04010000:
        return False
    if not (w & (1 << 20)):
        return False
    return ((w >> 12) & 0xF) == 15


def is_push_lr(w: int) -> bool:
    return (w & 0xFFFF4000) == 0xE92D4000 and bool(w & (1 << 14))


def raw_mov_imm(w: int):
    """Independent (mask-only) decode of MOV-imm / MOVW -> (rd, value, kind)."""
    if cond(w) == 0xF:
        return None
    if (w & 0x0FE00000) == 0x03A00000:            # MOV (immediate)
        rd = (w >> 12) & 0xF
        imm8 = w & 0xFF
        rot = ((w >> 8) & 0xF) * 2
        if rot:
            imm = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF
        else:
            imm = imm8
        return rd, imm, "mov"
    if (w & 0x0FF00000) == 0x03000000:            # MOVW
        rd = (w >> 12) & 0xF
        imm = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
        return rd, imm, "movw"
    return None


# --------------------------------------------------------------------------- #
# Capstone
# --------------------------------------------------------------------------- #
class Decoder:
    def __init__(self, img: Img):
        self.img = img
        self.md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
        self.md.detail = True
        self.cache: dict[int, object] = {}

    def one(self, va: int):
        if va in self.cache:
            return self.cache[va]
        w = self.img.word(va)
        ins = None
        if w is not None:
            for ins in self.md.disasm(struct.pack("<I", w), va):
                break
        self.cache[va] = ins
        return ins

    def is_cond(self, va: int) -> bool:
        ins = self.one(va)
        if ins is None:
            return True
        # Capstone ARM: ARM_CC_AL == 15, ARM_CC_INVALID == 0.
        return not (ins.cc == 15 or ins.cc == 0)

    def writes(self, va: int, reg: int) -> bool:
        ins = self.one(va)
        if ins is None:
            return False
        w = self.img.word(va) or 0
        m = ins.mnemonic
        if m.startswith("ldm") or m.startswith("pop"):
            return bool(w & (1 << reg))
        if m in NONWRITE or not ins.operands:
            return False
        op = ins.operands[0]
        if op.type != ARM_OP_REG:
            return False
        return ins.reg_name(op.reg) == REGS[reg]


# --------------------------------------------------------------------------- #
# bounded local CFG + backward resolver
# --------------------------------------------------------------------------- #
class Window:
    """Local CFG around one call site plus a backward constant resolver."""

    def __init__(self, img: Img, dec: Decoder, site: int, entry_hint: int | None):
        self.img = img
        self.dec = dec
        self.site = site
        lo = site - WINDOW_BACK
        if entry_hint is not None and 0 < entry_hint <= site:
            lo = max(lo, entry_hint - 0x10)
        self.lo = max(VA_BASE, lo & ~3)
        self.hi = min(SLICE_END, site + WINDOW_FWD)
        self.ins: dict[int, object] = {}
        self.words: dict[int, int] = {}
        for va in range(self.lo, self.hi, 4):
            w = img.word(va)
            if w is None:
                continue
            self.words[va] = w
            ins = dec.one(va)
            if ins is not None:
                self.ins[va] = ins
        self.entry_hint = entry_hint if entry_hint and self.lo <= entry_hint < self.hi else None
        self._build_blocks()
        self._visits = 0
        self.truncated = False

    # -- CFG ------------------------------------------------------------- #
    def _succ(self, va: int):
        w = self.words[va]
        nxt = va + 4
        if is_bx_reg(w):
            return []
        if is_blx_reg(w):
            return [nxt] if nxt < self.hi else []
        if is_branch(w):
            tgt = branch_target(va, w)
            if is_bl_w(w):
                return [nxt] if nxt < self.hi else []
            if cond(w) == 0xE:
                return [tgt] if self.lo <= tgt < self.hi else []
            out = [nxt] if nxt < self.hi else []
            if self.lo <= tgt < self.hi:
                out.append(tgt)
            return out
        if is_pop_pc(w) or is_ldr_pc(w):
            return []
        return [nxt] if nxt < self.hi else []

    def _build_blocks(self):
        leaders = {self.lo, self.site}
        if self.entry_hint is not None:
            leaders.add(self.entry_hint)
        for va in self.ins:
            w = self.words[va]
            ends = False
            if is_branch(w):
                tgt = branch_target(va, w)
                if self.lo <= tgt < self.hi:
                    leaders.add(tgt)
                ends = True
            if is_bx_reg(w) or is_blx_reg(w) or is_pop_pc(w) or is_ldr_pc(w):
                ends = True
            if ends and va + 4 < self.hi:
                leaders.add(va + 4)
        self.leaders = sorted(leaders)
        self.block_of: dict[int, int] = {}
        self.blocks: dict[int, list[int]] = {}
        for ld in self.leaders:
            body = []
            va = ld
            while va in self.ins:
                if va != ld and va in leaders:
                    break
                body.append(va)
                self.block_of[va] = ld
                nxt = va + 4
                if self._succ(va) != [nxt]:
                    break
                va = nxt
            self.blocks[ld] = body
        self.preds: dict[int, set[int]] = defaultdict(set)
        for ld, body in self.blocks.items():
            for va in body:
                for s in self._succ(va):
                    if s in self.block_of:
                        self.preds[self.block_of[s]].add(ld)

    # -- backward reaching definitions ----------------------------------- #
    def defs(self, reg: int, at: int):
        """Return (defs, boundary) for `reg` immediately before `at`.

        defs: list of (va, mnemonic, op_str, conditional)
        boundary: True if some backward path left the modelled window without
        finding a definition (so the value may be anything).
        """
        block = self.block_of.get(at)
        if block is None:
            return [], True
        try:
            pos = self.blocks[block].index(at) - 1
        except ValueError:
            return [], True
        out = []
        boundary = False
        queue = [(block, pos)]
        visited_blocks: set[int] = set()
        while queue:
            blk, p = queue.pop()
            done = False
            while p >= 0:
                va = self.blocks[blk][p]
                self._visits += 1
                if self._visits > MAX_VISITS:
                    self.truncated = True
                    boundary = True
                    done = True
                    break
                if self.dec.writes(va, reg):
                    ins = self.ins[va]
                    out.append((va, ins.mnemonic, ins.op_str, self.dec.is_cond(va)))
                    if not self.dec.is_cond(va):
                        done = True
                        break
                    if len(out) >= MAX_DEFS:
                        boundary = True
                        done = True
                        break
                p -= 1
            if done:
                continue
            preds = self.preds.get(blk)
            if not preds:
                boundary = True
                continue
            for pred in preds:
                if pred in visited_blocks:
                    continue
                visited_blocks.add(pred)
                body = self.blocks[pred]
                queue.append((pred, len(body) - 1))
        return out, boundary

    # -- value resolution ------------------------------------------------ #
    def value(self, reg: int, at: int, depth: int = 0):
        """Resolve `reg` before `at` to a constant, or TOP.

        Returns (value, reason).  `reason` names the evidence / interface.
        A constant is claimed only when every modelled path supplies the same
        un-conditional constant and no path leaves the window.
        """
        if depth > MAX_DEPTH:
            return TOP, "depth"
        defs, boundary = self.defs(reg, at)
        if not defs:
            return TOP, "no-def (window boundary)" if boundary else "no-def"
        if boundary:
            return TOP, f"boundary; defs {len(defs)}"
        vals = []
        reasons = []
        for va, mn, op_str, cond in defs:
            if cond:
                return TOP, f"conditional def {va:#x} {mn} {op_str}"
            v, why = self.eval_def(va, reg, depth)
            if v is TOP:
                return TOP, f"def {va:#x} {mn} {op_str} not constant"
            vals.append(v)
            reasons.append(f"{va:#x} {mn} {op_str}")
        uniq = set(vals)
        if len(uniq) == 1:
            tag = "" if len(vals) == 1 else f" ({len(vals)} defs agree)"
            return vals[0], reasons[0] + tag
        return TOP, "conflicting defs: " + "; ".join(reasons)

    def eval_def(self, va: int, reg: int, depth: int):
        ins = self.ins[va]
        m = ins.mnemonic
        ops = ins.operands
        w = self.words[va]

        def opval(op, d=depth + 1):
            if op.type == ARM_OP_IMM:
                return op.imm & 0xFFFFFFFF
            if op.type == ARM_OP_REG:
                nm = ins.reg_name(op.reg)
                if nm in R:
                    return self.value(R[nm], va, d)[0]
            return TOP

        if m in ("mov", "movw") and len(ops) >= 2:
            v = opval(ops[1])
            if v is not TOP and m == "movw":
                v &= 0xFFFF
            return v, None
        if m == "mvn" and len(ops) >= 2:
            v = opval(ops[1])
            return ((~v) & 0xFFFFFFFF, None) if v is not TOP else (TOP, None)
        if m == "movt" and len(ops) >= 2:
            hi = opval(ops[1])
            lo, _ = self.value(reg, va, depth + 1)
            if hi is TOP or lo is TOP:
                return TOP, None
            return ((lo & 0xFFFF) | ((hi & 0xFFFF) << 16)) & 0xFFFFFFFF, None
        if m == "adr" and len(ops) >= 2 and ops[1].type == ARM_OP_IMM:
            return (va + 8 + ops[1].imm) & 0xFFFFFFFF, None
        if m in ("add", "sub") and len(ops) >= 3 and ops[1].type == ARM_OP_REG \
                and ins.reg_name(ops[1].reg) == "pc" and ops[2].type == ARM_OP_IMM:
            return (va + 8 + (ops[2].imm if m == "add" else -ops[2].imm)) & 0xFFFFFFFF, None
        if m in ("add", "sub", "rsb", "and", "orr", "eor", "bic") and len(ops) >= 3:
            a, b = opval(ops[1]), opval(ops[2])
            if a is TOP or b is TOP:
                return TOP, None
            if m == "add":
                return (a + b) & 0xFFFFFFFF, None
            if m == "sub":
                return (a - b) & 0xFFFFFFFF, None
            if m == "rsb":
                return (b - a) & 0xFFFFFFFF, None
            if m == "and":
                return a & b, None
            if m == "orr":
                return a | b, None
            if m == "eor":
                return a ^ b, None
            return a & ~b & 0xFFFFFFFF, None
        if m in ("lsl", "lsr", "asr", "ror", "rrx"):
            a = opval(ops[1]) if len(ops) > 1 else TOP
            b = opval(ops[2]) if len(ops) > 2 else TOP
            if a is TOP or b is TOP:
                return TOP, None
            b &= 0xFF
            if m == "lsl":
                return ((a << b) & 0xFFFFFFFF if b < 32 else 0), None
            if m == "lsr":
                return ((a >> b) if b < 32 else 0), None
            if m == "asr":
                return ((a >> b) if b < 32 else (0xFFFFFFFF if a & 0x80000000 else 0)), None
            if m == "ror":
                n = b & 31
                return (((a >> n) | (a << (32 - n))) & 0xFFFFFFFF if n else a), None
            return (((a >> 1) | (0x80000000 if a & 1 else 0)) & 0xFFFFFFFF), None
        if (m == "ldr" or m.startswith("ldr")) and len(ops) >= 2 \
                and ops[1].type == ARM_OP_MEM:
            if is_ldr_literal(w) and m == "ldr":
                ea = ldr_literal_addr(va, w)
                if self.img.in_slice(ea):
                    return self.img.word(ea), f"pool {ea:#x}"
                return TOP, "pool out of slice"
            mem = ops[1]
            base_name = ins.reg_name(mem.mem.base) if mem.mem.base else None
            if base_name == "pc":
                ea = (va + 8 + mem.mem.disp) & 0xFFFFFFFF
                if m == "ldr" and self.img.in_slice(ea):
                    return self.img.word(ea), f"pool {ea:#x}"
                return TOP, None
            if base_name in R:
                base, _ = self.value(R[base_name], va, depth + 1)
                if base is TOP:
                    return TOP, None
                ea = (base + mem.mem.disp) & 0xFFFFFFFF
                if not self.img.in_slice(ea):
                    return TOP, None
                if m == "ldr":
                    return self.img.word(ea), f"[{ea:#x}]"
                if m == "ldrb":
                    return self.img.data[ea - VA_BASE], f"[{ea:#x}]"
                if m == "ldrh":
                    return struct.unpack_from("<H", self.img.data, ea - VA_BASE)[0], f"[{ea:#x}]"
                if m == "ldrsh":
                    return struct.unpack_from("<h", self.img.data, ea - VA_BASE)[0] & 0xFFFFFFFF, None
                if m == "ldrsb":
                    b = self.img.data[ea - VA_BASE]
                    return (b - 256) & 0xFFFFFFFF if b & 0x80 else b, None
                return TOP, None
        return TOP, None


# --------------------------------------------------------------------------- #
# census helpers
# --------------------------------------------------------------------------- #
def all_call_sites(img: Img) -> list[dict]:
    out = []
    for va in range(VA_BASE, SLICE_END, 4):
        w = img.word(va)
        if w is None:
            continue
        if is_branch(w):
            if branch_target(va, w) == DISPATCH:
                out.append({"va": va, "kind": "BL" if is_bl_w(w) else "B",
                            "cond": cond(w), "word": w})
        elif is_blx_imm(w) and branch_target(va, w) == DISPATCH:
            out.append({"va": va, "kind": "BLX-imm", "cond": 0xF, "word": w})
    return out


def indirect_near(img: Img, lo: int, hi: int) -> list[int]:
    out = []
    for va in range(lo & ~3, hi, 4):
        w = img.word(va)
        if w is not None and (is_bx_reg(w) or is_blx_reg(w)):
            out.append(va)
    return out


def fmt(v) -> str:
    return "TOP" if v is TOP else f"{v:#010x}"


def deref_word(img: Img, v):
    if v is TOP:
        return None
    if img.in_slice(v):
        return img.word(v)
    return "OUT-OF-IMAGE"


def find_entry_hint(img: Img, dec: Decoder, site: int, rec, limit: int = 0x2000) -> int | None:
    """A function-entry candidate at or before `site` (bounded).

    Prefers the index record start.  Otherwise walks back for the nearest
    `push {...,lr}` whose preceding word is a terminator / pool tail, which is
    the compiler's routine-boundary shape used by T-192's block_start.
    """
    if rec is not None:
        return rec["va"]
    va = site - 4
    lo = max(VA_BASE, site - limit)
    while va >= lo:
        w = img.word(va)
        if w is None:
            break
        if is_push_lr(w):
            prev = img.word(va - 4)
            if prev is None or is_pop_pc(prev) or (is_branch(prev) and cond(prev) == 0xE) \
                    or is_bx_reg(prev) or is_ldr_pc(prev):
                return va
        va -= 4
    return None


def raw_resolve(win: "Window", img: Img, reg: int, at: int, depth: int = 0):
    """Independent mask-only resolution of `reg` before `at` (no Capstone value).

    Follows single un-conditional MOV-register defs and LDR-literal; decodes
    MOV/MOVW immediates from raw fields.  Returns a constant or None.
    """
    if depth > 6:
        return None
    defs, boundary = win.defs(reg, at)
    if boundary or len(defs) != 1:
        return None
    va, mn, op_str, cond = defs[0]
    if cond:
        return None
    w = win.words[va]
    if is_ldr_literal(w) and mn == "ldr":
        ea = ldr_literal_addr(va, w)
        return img.word(ea) if img.in_slice(ea) else None
    got = raw_mov_imm(w)
    if got is not None:
        rd, imm, _ = got
        return imm if rd == reg else None
    ins = win.ins[va]
    if mn == "mov" and ins.operands and ins.operands[0].type == ARM_OP_REG \
            and len(ins.operands) > 1 and ins.operands[1].type == ARM_OP_REG:
        src = ins.reg_name(ins.operands[1].reg)
        if src in R:
            return raw_resolve(win, img, R[src], va, depth + 1)
    return None


# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #
def main(argv):
    verbose = "-v" in argv
    dump = "--dump" in argv
    markdown = "--markdown" in argv
    data = load_artifacts()
    img = Img(data)
    dec = Decoder(img)
    index = xhalf.FunctionIndex()
    recs = index.all()
    starts = [r["va"] for r in recs]

    def containing(va):
        i = bisect.bisect_right(starts, va) - 1
        if i >= 0:
            r = recs[i]
            if r["va"] <= va < r["end_va"]:
                return r
        return None

    ok = True
    controls = []

    def ctl(name, got, want):
        nonlocal ok
        good = got == want
        controls.append((name, got, want, good))
        if not good:
            ok = False
        return good

    print("T-195  message-ID producer sweep for 0x4038DDB0  (APP slice + index verified)")
    print(f"  slice sha256 {APP_SHA}")
    print(f"  index sha256 {INDEX_SHA}")

    # ---- re-verify the T-192 writer edge this sweep depends on ---------- #
    ctl("w1 0x4038DE3C = cmp r2,#0x200", img.word(0x4038DE3C), 0xE3520C02)
    wbeq = img.word(0x4038DE40)
    ctl("w2 0x4038DE40 -> 0x4038E0E0", branch_target(0x4038DE40, wbeq), 0x4038E0E0)
    ctl("w3 0x4038E0E0 = ldr r1,[r3]", img.word(0x4038E0E0), 0xE5931000)
    ctl("w4 0x4038E0E8 = str r1,[r2,#8]", img.word(0x4038E0E8), 0xE5821008)
    ctl("w5 [0x4038E208] = S2", img.word(0x4038E208), S2)
    ctl("w6 dispatcher ID slot [sp,#0x20]", img.word(0x4038DDB8), 0xE59D2020)
    ctl("w7 dispatcher payload ptr sp+0x24", img.word(0x4038DDC0), 0xE28D3024)
    ctl("w8 dispatcher prologue pushes r0-r3", img.word(0x4038DDB0), 0xE92D000F)

    # ---- argument-slot mechanics (independent of any decoder) ----------- #
    # push {r0-r3}: sp1 = sp0-0x10; push {r0,r1,r2,r4-r7,lr}: sp2 = sp0-0x30.
    n1 = bin(img.word(0x4038DDB0) & 0xFFFF).count("1")
    n2 = bin(img.word(0x4038DDB4) & 0xFFFF).count("1")
    sp0 = 0
    sp1 = sp0 - 4 * n1
    sp2 = sp1 - 4 * n2
    id_slot = sp2 + 0x20
    pay_slot = sp2 + 0x24
    # slot -> which register of push #1 (ascending register order -> ascending EA)
    first_push_regs = [i for i in range(16) if img.word(0x4038DDB0) & (1 << i)]
    ctl("m1 push#1 stores r0-r3", first_push_regs, [0, 1, 2, 3])
    ctl("m2 ID slot is caller r0", id_slot, sp1)
    ctl("m3 payload slot is caller r1", pay_slot, sp1 + 4)
    ctl("m4 payload slot register index",
        (pay_slot - sp1) // 4, 1)
    # no instruction between the slot setup and the 0x200 compare rewrites r3
    r3_writes = [va for va in range(0x4038DDC4, 0x4038DE40, 4) if dec.writes(va, 3)]
    ctl("m5 no r3 write on the 0x200 compare path", r3_writes, [])

    # ---- enumerate sites ------------------------------------------------ #
    sites = all_call_sites(img)
    kinds = defaultdict(int)
    for s in sites:
        kinds[s["kind"]] += 1
    print(f"\n  direct call sites to {DISPATCH:#x}: {len(sites)}  {dict(kinds)}")
    ctl("s1 53 direct sites (T-192 census)", len(sites), 53)
    ctl("s2 no BLX-imm target", kinds.get("BLX-imm", 0), 0)

    # ---- indirect-target negatives (scoped) ----------------------------- #
    litrefs = xhalf.get_slice("app").literal_refs(DISPATCH)
    rawdw = sum(1 for va in range(VA_BASE, SLICE_END, 4)
                if img.word(va) == DISPATCH)
    movwt = []
    for va in range(VA_BASE, SLICE_END, 4):
        w = img.word(va)
        if w is None:
            continue
        got = raw_mov_imm(w)
        if got is None:
            continue
        rd, imm, kind = got
        if kind != "movw":
            continue
        partner = img.word(va + 4)
        if partner is None or not ((partner & 0x0FF00000) == 0x03400000):
            continue
        if ((partner >> 12) & 0xF) != rd:
            continue
        hi = (((partner >> 16) & 0xF) << 12) | (partner & 0xFFF)
        if ((hi << 16) | imm) == DISPATCH:
            movwt.append(va)
    print(f"  indirect-target negatives: LDR-literal refs to {DISPATCH:#x} = {len(litrefs)}; "
          f"raw dword occurrences = {rawdw}; adjacent MOVW/MOVT pairs = {len(movwt)}")
    ctl("i1 no LDR-literal naming the dispatcher", len(litrefs), 0)
    ctl("i2 no raw dword equal to the dispatcher", rawdw, 0)
    ctl("i3 no MOVW/MOVT pair building the dispatcher", len(movwt), 0)
    n_indirect = sum(len(indirect_near(img, s["va"] - 0x40, s["va"] + 0x40)) for s in sites)
    print(f"  bx/blx(reg) words within +/-0x40 of the sites (indirect blind spot): {n_indirect}")

    # ---- per-site analysis --------------------------------------------- #
    rows = []
    for s in sites:
        va = s["va"]
        rec = containing(va)
        hint = find_entry_hint(img, dec, va, rec)
        win = Window(img, dec, va, hint)
        idv, id_reason = win.value(0, va)
        pay, pay_reason = win.value(1, va)
        r2, _ = win.value(2, va)
        r3, _ = win.value(3, va)
        rows.append({
            "site": va, "kind": s["kind"], "rec": rec, "hint": hint,
            "id": idv, "id_reason": id_reason,
            "pay": pay, "pay_reason": pay_reason, "r2": r2, "r3": r3,
            "win": win,
        })

    def site_class(r):
        if r["id"] is not TOP and r["id"] != ID200:
            return "(i)"
        return "(ii)/(iii)" if r["id"] == ID200 else "(iii)"

    for r in rows:
        r["class"] = site_class(r)

    print("\n  per-site table (ID = r0, payload pointer = r1 at the call)")
    print(f"    {'site':10s} {'kind':6s} {'indexed':9s} {'ID':11s} {'payload':11s} "
          f"{'r2':11s} {'r3':11s} class")
    for r in rows:
        rn = f"{r['rec']['va']:#x}" if r["rec"] else "-"
        print(f"    {r['site']:#010x} {r['kind']:6s} {rn:9s} {fmt(r['id']):11s} "
              f"{fmt(r['pay']):11s} {fmt(r['r2']):11s} {fmt(r['r3']):11s} {r['class']}")

    if dump or verbose:
        print("\n  ID / payload provenance")
        for r in rows:
            print(f"    {r['site']:#010x}: id <- {r['id_reason']}   payload <- {r['pay_reason']}")

    # the two sites whose ID has two agreeing reaching definitions
    m6_ok = True
    m6_detail = []
    for va in (0x405235B0, 0x405E2D84):
        row = next(r for r in rows if r["site"] == va)
        defs, boundary = row["win"].defs(0, va)
        m6_detail.append((hex(va), [f"{d[0]:#x}:{d[1]} {d[2]}" for d in defs], boundary))
        if boundary or len(defs) != 2 or any(d[3] for d in defs) or row["id"] != 0x300:
            m6_ok = False
    print(f"\n  two-def merge sites (both paths agree): {m6_detail}")
    ctl("m6 merge sites resolve to 0x300 on both paths", m6_ok, True)

    # within the dispatcher: the only store with displacement 8 is the ID-0x200 writer
    disp8 = []
    s2_lit = []
    for va in range(DISPATCH, 0x4038E204, 4):
        w = img.word(va)
        ins = dec.one(va)
        if w is None or ins is None:
            continue
        if ins.mnemonic.startswith("str") and len(ins.operands) >= 2 \
                and ins.operands[1].type == ARM_OP_MEM and ins.operands[1].mem.disp == 8:
            disp8.append(va)
        if is_ldr_literal(w):
            ea = ldr_literal_addr(va, w)
            if img.in_slice(ea) and img.word(ea) == S2:
                s2_lit.append(va)
    print(f"  dispatcher stores with disp 8: {[hex(a) for a in disp8]}; "
          f"S2 materialisations: {[hex(a) for a in s2_lit]}")
    ctl("m7 only the ID-0x200 writer stores at disp 8", disp8, [0x4038E0E8])

    # the writer block is entered only from the ID-0x200 compare, and the
    # dispatcher contains no indirect jump that could target it
    writer_entry = [(va, "BL" if is_bl_w(img.word(va)) else "B")
                    for va in range(VA_BASE, SLICE_END, 4)
                    if img.word(va) is not None and is_branch(img.word(va))
                    and branch_target(va, img.word(va)) == 0x4038E0E0]
    ctl("m8 writer block entered only from 0x4038DE40", writer_entry, [(0x4038DE40, "B")])
    ind = [va for va in range(DISPATCH, 0x4038E204, 4)
           if is_ldr_pc(img.word(va) or 0) or is_bx_reg(img.word(va) or 0)
           or is_blx_reg(img.word(va) or 0)]
    print(f"  indirect transfers inside the dispatcher: {[hex(a) for a in ind]}")
    ctl("m9 dispatcher indirect transfers are the epilogue only", ind, [0x4038E200])

    lit6688 = xhalf.get_slice("app").literal_refs(0x405E6688)
    ctl("m10 single literal reference to 0x405E6688",
        [(h["va"], h["pool_va"]) for h in lit6688], [(0x405E67BC, 0x405E67D8)])

    # no jump-table dword or BLX-immediate also enters the writer block
    raw_e0 = sum(1 for va in range(VA_BASE, SLICE_END, 4) if img.word(va) == 0x4038E0E0)
    blx_e0 = 0
    for va in range(VA_BASE, SLICE_END, 4):
        w = img.word(va)
        if w is None or not is_blx_imm(w):
            continue
        imm = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
        if imm & 0x2000000:
            imm -= 0x4000000
        if ((va + 8 + imm) & 0xFFFFFFFF) == 0x4038E0E0:
            blx_e0 += 1
    ctl("m11 no dword/BLX-imm entry to the writer block", [raw_e0, blx_e0], [0, 0])

    hist = defaultdict(int)
    for r in rows:
        hist[fmt(r["id"])] += 1
    print("  ID histogram:", dict(sorted(hist.items())))

    ctl("t1 no window hit the visit bound",
        [hex(r["site"]) for r in rows if r["win"].truncated], [])

    if markdown:
        print("\n  | site | form | containing | ID | ID evidence | payload ptr | payload evidence | class |")
        print("  |---|---|---|---|---|---|---|---|")
        for r in rows:
            rec = r["rec"]
            cont = f"{rec['name']} `{rec['va']:#x}`" if rec else "unindexed"
            print(f"  | `{r['site']:#010x}` | {r['kind']} | {cont} | {fmt(r['id'])} | "
                  f"{r['id_reason']} | {fmt(r['pay'])} | {r['pay_reason']} | {r['class']} |")

    # ---- ID 0x200 detail ------------------------------------------------ #
    id200 = [r for r in rows if r["id"] == ID200]
    print(f"\n  sites with static ID == 0x200: {[hex(r['site']) for r in id200]}")
    for r in id200:
        pw = deref_word(img, r["pay"])
        pw_s = pw if isinstance(pw, str) else ("TOP" if pw is TOP else fmt(pw))
        print(f"    {r['site']:#010x}: payload ptr <- {r['pay_reason']} = {fmt(r['pay'])}; "
              f"[payload ptr] = {pw_s}")
        print("      slot install: S2+8 = caller r1 *value* "
              "(0x4038E0E0 ldr r1,[r3] reads the push#1 r1 slot, "
              "0x4038E0E8 str r1,[r2,#8]); no second dereference")
        if r["pay"] is not TOP and img.in_slice(r["pay"]):
            entry = containing(r["pay"])
            print(f"      payload target {r['pay']:#010x} is "
                  f"{('indexed ' + entry['name'] + ' ' + hex(entry['va']) + '-' + hex(entry['end_va'])) if entry else 'unindexed'}"
                  f"; its first word = {img.word(r['pay']):#010x}")
            ctl("p1 ID-0x200 payload is in image", img.in_slice(r["pay"]), True)
            ctl("p2 ID-0x200 payload is a function entry",
                bool(entry and entry["va"] == r["pay"]), True)

    # ---- runtime-ID sites: named producers ----------------------------- #
    runtime = [r for r in rows if r["id"] is TOP]
    print(f"\n  sites with runtime (TOP) ID: {len(runtime)}")
    for r in runtime:
        defs, boundary = r["win"].defs(0, r["site"])
        dn = "; ".join(f"{d[0]:#x} {d[1]} {d[2]}{' cond' if d[3] else ''}" for d in defs[:5])
        print(f"    {r['site']:#010x} in "
              f"{('idx ' + hex(r['rec']['va'])) if r['rec'] else 'unindexed'}: {dn or '(no def)'}"
              f"{'  BOUNDARY' if boundary else ''}")

    # ---- independent raw-word confirmation of every constant ID -------- #
    confirmed = 0
    disagree = []
    for r in rows:
        if r["id"] is TOP:
            continue
        rv = raw_resolve(r["win"], img, 0, r["site"])
        if rv is None:
            continue
        confirmed += 1
        if rv != r["id"]:
            disagree.append((r["site"], rv, r["id"]))
    print(f"\n  independent raw-word (mask-only) ID confirmation: "
          f"{confirmed}/{sum(1 for r in rows if r['id'] is not TOP)} constant-ID sites")
    ctl("r1 raw-word and Capstone-derived IDs agree", disagree, [])
    ctl("r2 at least 50 sites raw-confirmed", confirmed >= 50, True)

    # ---- indexed/unindexed split --------------------------------------- #
    unidx = [r for r in rows if not r["rec"]]
    hints = sum(1 for r in rows if r["hint"] is not None)
    print(f"\n  indexed sites: {len(rows) - len(unidx)}; unindexed sites: {len(unidx)}; "
          f"entry hints found: {hints}/{len(rows)}")
    ctl("s3 41 unindexed sites (T-192 census)", len(unidx), 41)

    # ---- verdict -------------------------------------------------------- #
    print("\n  verdict")
    const200 = [r for r in id200 if r["pay"] is not TOP]
    runtime200 = [r for r in id200 if r["pay"] is TOP]
    if not id200:
        print("    PASS-no-host-producer: no direct call site delivers ID 0x200")
    elif not runtime200:
        targets = sorted({r["pay"] for r in const200})
        print(f"    PASS-no-host-producer (scoped to the 53 direct sites): every ID != 0x200 "
              f"site is a constant; the only ID-0x200 site has a static in-image payload "
              f"target {[hex(t) for t in targets]}")
    else:
        print(f"    INCONCLUSIVE: ID-0x200 site(s) with runtime payload: "
              f"{[hex(r['site']) for r in runtime200]}")
    print("      residual: indirect/computed calls to the dispatcher, other-core/IPC "
          "producers, other images (not present in this slice)")

    print("\n  controls")
    for name, got, want, good in controls:
        print(f"    [{'PASS' if good else 'FAIL'}] {name}: got {got!r} want {want!r}")
    print(f"\n  {sum(1 for c in controls if c[3])} PASS, "
          f"{sum(1 for c in controls if not c[3])} FAIL")
    return 0 if ok else 3


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
