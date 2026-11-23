#!/usr/bin/env python3
"""T-197 - dispatcher-wide store sweep for `[0x4038DDB0,0x4038E204)`.

Question (one, falsifiable).  T-195 (sealed @ fda11ff) resolved the 53 direct
callers of the message dispatcher `0x4038DDB0`; the remaining primitive
question is whether ANY dispatcher case installs a *caller-supplied* pointer
into a slot that is later loaded and `blx`/`bx`-called.  This script:

  (a) enumerates every memory-writing instruction in the dispatcher extent and
      resolves each store's value to a caller-supplied register value
      (caller r0/r1/r2/r3), an internal argument-block pointer, a constant, or
      runtime data, using a bounded CFG and backward reaching definitions;
  (b) resolves every destination (fixed in-image global / S2 RAM slot /
      dispatcher frame slot) and censuses its later loads and the call sites
      that consume them (`blx`/`bx`, write-through, argument, no consumer);
  (c) applies the per-store stop condition:
        (i)   static image constant,
        (ii)  host-influenced (a named composed entry), or
        (iii) runtime with a named producer interface;
  (d) applies the fork: PASS-no-called-slot / PASS-called-slot-found /
      INCONCLUSIVE.

Offline, read-only.  No device, no emulation, no firmware writes; the UPD
slice is not opened.  The APP slice is hash-pinned through
``scripts/analysis/xhalf.py`` and the script exits 2 on a mismatch.  Nothing
here promotes a claim.

Method
------
* The dispatcher extent is decoded with Capstone (A32, little-endian, detail
  on); every memory-writing word is independently classified from its raw bit
  fields (store/load class, P/W/I, Rn, disp) and must agree.
* Entry-register model: the two prologue pushes are decoded from their raw
  register lists.  ``sp1 = sp0 - 16``, ``sp2 = sp1 - 32``; the first push's
  slots are caller r0..r3 at ``sp2+0x20,+0x24,+0x28,+0x2c``.
* Value resolution: a per-store backward reaching-definitions walk over the
  dispatcher CFG.  Definitions are evaluated for MOV/MOVW/MOVT/MVN, ALU ops,
  PC-relative LDR, `add rd,sp,#imm` (frame/argument-pointer tags) and
  `ldr rd,[argptr]` (caller-value tags).  Caller memory is never read: the
  caller-value tag comes only from the saved argument slot.
* Message-ID case attribution: a concrete simulation of the dispatcher's
  compare chain over every ID in ``[0x80,0x800]``; each store is attributed
  to the handler block that contains it.
* Destination census: for every LDR-literal site naming S2 (`0x4138E5C4`),
  a path-sensitive forward walk over the containing code tracks registers
  known to equal S2 and field values loaded from it, recording field loads,
  stores, `blx`/`bx` consumers, write-through uses and argument/stack
  escapes.  The fixed in-image global `0x40E01288` is censused from its two
  literal references the same way.

Limits (named in the report): indirect/computed calls to the dispatcher,
other-core/IPC producers and other images are outside the slice.  The
destination walk is path-sensitive but bounded to the containing
function/block window; a branch into a window from outside at a non-leader
address, a base computed rather than loaded from a literal pool, or a store
through a pointer that escaped an uninterpreted callee are not modelled.

Usage:  python3 scripts/disassembly/t197_dispatcher_store_sweep.py [-v] [--markdown]
Exit:   0 all controls PASS; 2 artifact/hash failure; 3 control failure.
"""

from __future__ import annotations

import bisect
import hashlib
import struct
import sys
from collections import defaultdict, deque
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

DISPATCH_LO = 0x4038DDB0
DISPATCH_HI = 0x4038E204
S2 = 0x4138E5C4
G1 = 0x40E01288
DELAY_CALLEE = 0x4000C450

REGS = [f"r{i}" for i in range(13)] + ["sp", "lr", "pc"]
R = {n: i for i, n in enumerate(REGS)}
TOP = ("TOP",)

# A32 condition codes for the concrete compare-chain simulation.
CONDS = {
    "beq": lambda a, b: a == b,
    "bne": lambda a, b: a != b,
    "bhi": lambda a, b: a > b,
    "bls": lambda a, b: a <= b,
    "blo": lambda a, b: a < b,
    "bcc": lambda a, b: a < b,
    "bhs": lambda a, b: a >= b,
    "bcs": lambda a, b: a >= b,
    "blt": lambda a, b: a < b,
    "bge": lambda a, b: a >= b,
    "bgt": lambda a, b: a > b,
    "ble": lambda a, b: a <= b,
}

STORE_MNEMONICS = {
    "str", "strb", "strh", "strd", "strt", "strbt",
    "stm", "stmia", "stmib", "stmda", "stmdb",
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
# raw A32 masks (independent of Capstone)
# --------------------------------------------------------------------------- #
def cond(w: int) -> int:
    return w >> 28


def is_branch(w: int) -> bool:
    return cond(w) != 0xF and ((w >> 25) & 7) == 5


def is_bl_w(w: int) -> bool:
    return is_branch(w) and bool((w >> 24) & 1)


def branch_target(va: int, w: int) -> int:
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return (va + 8 + (imm << 2)) & 0xFFFFFFFF


def is_bx_reg(w: int) -> bool:
    return (w & 0x0FFFFFF0) == 0x012FFF10


def is_blx_reg(w: int) -> bool:
    return (w & 0x0FFFFFF0) == 0x012FFF30


def is_ldr_literal(w: int) -> bool:
    if cond(w) == 0xF or (w & 0x0C000000) != 0x04000000:
        return False
    if w & (1 << 25) or not (w & (1 << 24)) or (w & (1 << 21)):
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
    return bool(w & (1 << 20)) and ((w >> 12) & 0xF) == 15


def is_push_lr(w: int) -> bool:
    return (w & 0xFFFF4000) == 0xE92D4000 and bool(w & (1 << 14))


def raw_mov_imm(w: int):
    """Mask-only MOV-imm / MOVW / MOVT -> (kind, rd, value) or None."""
    if cond(w) == 0xF:
        return None
    if (w & 0x0FE00000) == 0x03A00000:            # MOV (immediate)
        rd = (w >> 12) & 0xF
        imm8 = w & 0xFF
        rot = ((w >> 8) & 0xF) * 2
        imm = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8
        return "mov", rd, imm
    if (w & 0x0FF00000) == 0x03000000:            # MOVW
        return "movw", (w >> 12) & 0xF, (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
    if (w & 0x0FF00000) == 0x03400000:            # MOVT
        return "movt", (w >> 12) & 0xF, (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
    return None


def raw_store_fields(w: int):
    """Independent decode of a single-register STR/STRB/STRH immediate form.

    Returns (mnemonic_class, rt, rn, disp, byte, signed_half) or None.
    Only the immediate-offset form is decoded here; register-indexed stores
    are surfaced as a class with disp=None.
    """
    if cond(w) == 0xF:
        return None
    if (w & 0x0C000000) != 0x04000000:            # bits 27:26 != 01
        return None
    if w & (1 << 20):                             # L=1 -> load
        return None
    P = bool(w & (1 << 24))
    U = bool(w & (1 << 23))
    B = bool(w & (1 << 22))
    W = bool(w & (1 << 21))
    if not P and not W:                           # post-index / unprivileged forms
        return None
    I = bool(w & (1 << 25))
    rn = (w >> 16) & 0xF
    rt = (w >> 12) & 0xF
    if I:
        return ("str_reg", rt, rn, None, B, False)
    imm = w & 0xFFF
    disp = imm if U else -imm
    return ("strb" if B else "str", rt, rn, disp, B, False)


def raw_load_fields(w: int):
    """Independent decode of a single-register LDR/LDRB/LDRH immediate form.

    Returns (mnemonic_class, rt, rn, disp, byte) or None.
    """
    if cond(w) == 0xF:
        return None
    if (w & 0x0C000000) != 0x04000000:
        return None
    if not (w & (1 << 20)):                       # L=0
        return None
    P = bool(w & (1 << 24))
    U = bool(w & (1 << 23))
    B = bool(w & (1 << 22))
    if not P:
        return None
    I = bool(w & (1 << 25))
    rn = (w >> 16) & 0xF
    rt = (w >> 12) & 0xF
    if I:
        return ("ldr_reg", rt, rn, None, B)
    imm = w & 0xFFF
    disp = imm if U else -imm
    return ("ldrb" if B else "ldr", rt, rn, disp, B)


# --------------------------------------------------------------------------- #
# Capstone wrapper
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
        return not (ins.cc == 15 or ins.cc == 0)

    def writes(self, va: int, reg: int) -> bool:
        ins = self.one(va)
        if ins is None:
            return False
        w = self.img.word(va) or 0
        m = ins.mnemonic
        # BL/BLX write r0 (return value) and lr implicitly; BLX(reg) also
        # writes r0..r3 (caller-saved) in practice, but only r0/lr matter for
        # the value model here.
        if m in ("bl", "blx"):
            return reg in (0, 14)
        if m.startswith("ldm") or m.startswith("pop"):
            return bool(w & (1 << reg))
        # post-index / writeback load-store also writes its base register
        if m.startswith(("ldr", "str")) and (w & 0x0C000000) == 0x04000000:
            P = (w >> 24) & 1
            W = (w >> 21) & 1
            if (not P) or W:
                if ((w >> 16) & 0xF) == reg:
                    return True
        if m in {
            "cmp", "cmn", "tst", "teq", "b", "bl", "blx", "bx", "push",
            "nop", "svc", "udf", "mcr", "mcrr", "mrc", "mrrc", "cdp",
            "stm", "stmdb", "stmia", "stmib", "str", "strb", "strh", "strd",
            "strt", "strbt", "pld", "clrex", "dmb", "dsb", "isb", "sev",
            "wfi", "wfe", "yield", "setend", "cps", "srs", "rfe",
        } or not ins.operands:
            return False
        op = ins.operands[0]
        if op.type != ARM_OP_REG:
            return False
        return ins.reg_name(op.reg) == REGS[reg]


# --------------------------------------------------------------------------- #
# bounded CFG + backward value resolver
# --------------------------------------------------------------------------- #
class Window:
    """Local CFG around a point plus backward reaching definitions."""

    def __init__(self, img: Img, dec: Decoder, lo: int, hi: int, hint: int | None = None):
        self.img = img
        self.dec = dec
        self.lo = max(VA_BASE, lo & ~3)
        self.hi = min(SLICE_END, hi & ~3)
        self.hint = hint if hint and self.lo <= hint < self.hi else None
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
        self._build_blocks()
        self._visits = 0
        self.truncated = False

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
        leaders = {self.lo}
        if self.hint is not None:
            leaders.add(self.hint)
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
                    if s in self.block_of and self.block_of[s] != ld:
                        # only cross-block edges are predecessors; an
                        # intra-block fall-through is not a back-edge and
                        # must not re-walk the block from its end
                        self.preds[self.block_of[s]].add(ld)

    def defs(self, reg: int, at: int):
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
                if self._visits > 60_000:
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
                queue.append((pred, len(self.blocks[pred]) - 1))
        return out, boundary

    # -- value tags ------------------------------------------------------ #
    def eval_def(self, va: int, reg: int, depth: int = 0):
        if depth > 10:
            return TOP
        ins = self.ins[va]
        m = ins.mnemonic
        ops = ins.operands
        w = self.words[va]
        if m in ("bl", "blx"):
            return ("CALLEE_RET", va)
        # writeback base of a post-index/pre-index load: new base = old + disp
        if m.startswith("ldr") and len(ops) >= 2 and ops[1].type == ARM_OP_MEM:
            mem = ops[1]
            if mem.mem.base and ins.reg_name(mem.mem.base) == REGS[reg] \
                    and (((w >> 24) & 1) == 0 or ((w >> 21) & 1)):
                prior = self.value(reg, va, depth + 1)
                delta = mem.mem.disp
                if ((w >> 24) & 1) == 0:
                    # post-index: Capstone leaves mem.disp at 0 for the
                    # writeback offset; take it from the raw imm12
                    delta = w & 0xFFF
                    if not ((w >> 23) & 1):
                        delta = -delta
                if prior[0] in ("ARGPTR", "FRAME"):
                    return (prior[0], prior[1], prior[2] + delta)
                if prior[0] == "CONST":
                    return ("CONST", (prior[1] + delta) & 0xFFFFFFFF)
                return TOP

        def opval(op, d=depth + 1):
            if op.type == ARM_OP_IMM:
                return ("CONST", op.imm & 0xFFFFFFFF)
            if op.type == ARM_OP_REG:
                nm = ins.reg_name(op.reg)
                if nm in R:
                    return self.value(R[nm], va, d)
            return TOP

        def add_tag(tag, delta):
            if tag[0] in ("FRAME", "ARGPTR"):
                return (tag[0], tag[1], tag[2] + delta)
            if tag[0] == "CONST":
                return ("CONST", (tag[1] + delta) & 0xFFFFFFFF)
            return TOP

        if m in ("mov", "movw") and len(ops) >= 2:
            v = opval(ops[1])
            if m == "movw" and v[0] == "CONST":
                v = ("CONST", v[1] & 0xFFFF)
            return v
        if m == "mvn" and len(ops) >= 2:
            v = opval(ops[1])
            return ("CONST", (~v[1]) & 0xFFFFFFFF) if v[0] == "CONST" else TOP
        if m == "movt" and len(ops) >= 2:
            hi = opval(ops[1])
            lo = self.value(reg, va, depth + 1)
            if hi[0] == "CONST" and lo[0] == "CONST":
                return ("CONST", ((lo[1] & 0xFFFF) | ((hi[1] & 0xFFFF) << 16)) & 0xFFFFFFFF)
            return TOP
        # add/sub with sp immediate -> frame/argument pointers
        if m in ("add", "sub") and len(ops) >= 3 and ops[1].type == ARM_OP_REG \
                and ins.reg_name(ops[1].reg) == "sp" and ops[2].type == ARM_OP_IMM:
            imm = ops[2].imm if m == "add" else -ops[2].imm
            if self.hint is not None and va >= self.hint:
                return self._sp_tag(imm)
            return self._sp_tag(imm)
        if m in ("add", "sub", "rsb", "and", "orr", "eor", "bic") and len(ops) >= 3:
            a, b = opval(ops[1]), opval(ops[2])
            if a[0] != "CONST" or b[0] != "CONST":
                if m in ("add", "sub") and a[0] in ("FRAME", "ARGPTR") and b[0] == "CONST":
                    return add_tag(a, b[1] if m == "add" else -b[1])
                if m in ("add", "sub") and b[0] in ("FRAME", "ARGPTR") and a[0] == "CONST":
                    return add_tag(b, a[1] if m == "add" else -a[1])
                return TOP
            x, y = a[1], b[1]
            if m == "add":
                return ("CONST", (x + y) & 0xFFFFFFFF)
            if m == "sub":
                return ("CONST", (x - y) & 0xFFFFFFFF)
            if m == "rsb":
                return ("CONST", (y - x) & 0xFFFFFFFF)
            if m == "and":
                return ("CONST", x & y)
            if m == "orr":
                return ("CONST", x | y)
            if m == "eor":
                return ("CONST", x ^ y)
            return ("CONST", x & ~y & 0xFFFFFFFF)
        if m in ("lsl", "lsr", "asr", "ror") and len(ops) >= 3:
            a, b = opval(ops[1]), opval(ops[2])
            if a[0] != "CONST" or b[0] != "CONST":
                return TOP
            x, s = a[1], b[1] & 0xFF
            if m == "lsl":
                return ("CONST", ((x << s) & 0xFFFFFFFF) if s < 32 else 0)
            if m == "lsr":
                return ("CONST", (x >> s) if s < 32 else 0)
            if m == "asr":
                return ("CONST", (x >> s) if s < 32 else (0xFFFFFFFF if x & 0x80000000 else 0))
            n = s & 31
            return ("CONST", (((x >> n) | (x << (32 - n))) & 0xFFFFFFFF) if n else x)
        # PC-relative literal
        if m == "ldr" and len(ops) >= 2 and ops[1].type == ARM_OP_MEM:
            mem = ops[1]
            base_name = ins.reg_name(mem.mem.base) if mem.mem.base else None
            if is_ldr_literal(w) and base_name == "pc":
                ea = ldr_literal_addr(va, w)
                if self.img.in_slice(ea):
                    return ("CONST", self.img.word(ea))
                return TOP
            if base_name == "sp" and m == "ldr":
                return self.frame_value(mem.mem.disp, va)
            if base_name in R:
                base = self.value(R[base_name], va, depth + 1)
                # argument-slot load -> caller value
                if base[0] == "ARGPTR" and m == "ldr":
                    k = base[1]
                    if mem.mem.disp % 4 == 0:
                        kk = k + mem.mem.disp // 4
                        if 0 <= kk <= 3:
                            return ("CALLER", kk)
                    return TOP
                # frame-slot load: find the dominating store to the same slot
                if base[0] == "FRAME" and m == "ldr":
                    off = base[1] + mem.mem.disp
                    spilled = self.frame_value(off, va)
                    return spilled
                if base[0] == "CONST":
                    ea = (base[1] + mem.mem.disp) & 0xFFFFFFFF
                    if self.img.in_slice(ea) and m == "ldr":
                        return ("CONST", self.img.word(ea))
                return TOP
        return TOP

    def _sp_tag(self, imm: int):
        # sp at the dispatcher body is sp2 = sp0 - 0x30.  The first push's
        # argument slots are sp2+0x20 (caller r0) .. sp2+0x2c (caller r3).
        if 0x20 <= imm <= 0x2C and (imm - 0x20) % 4 == 0:
            return ("ARGPTR", (imm - 0x20) // 4, 0)
        return ("FRAME", imm, 0)

    def frame_value(self, off: int, at: int):
        """Nearest dominating store to [sp2+off]; a limited linear walk."""
        va = at - 4
        lo = max(self.lo, at - 0x300)
        while va >= lo:
            ins = self.ins.get(va)
            if ins is not None and ins.mnemonic in ("str", "strb", "strh") \
                    and len(ins.operands) >= 2 and ins.operands[1].type == ARM_OP_MEM:
                mem = ins.operands[1]
                if mem.mem.base and ins.reg_name(mem.mem.base) == "sp" and mem.mem.disp == off:
                    src = ins.operands[0]
                    if src.type == ARM_OP_REG:
                        return self.value(R[ins.reg_name(src.reg)], va)
            va -= 4
        return TOP

    def value(self, reg: int, at: int, depth: int = 0):
        if depth > 10:
            return TOP
        defs, boundary = self.defs(reg, at)
        if boundary or not defs:
            return TOP
        vals = []
        for va, mn, op_str, c in defs:
            if c:
                return TOP
            vals.append(self.eval_def(va, reg, depth + 1))
        if not vals:
            return TOP
        first = vals[0]
        if all(v == first for v in vals):
            return first
        return TOP


# --------------------------------------------------------------------------- #
# message-ID concrete compare-chain simulation
# --------------------------------------------------------------------------- #
class DispatchChain:
    def __init__(self, img: Img, dec: Decoder):
        self.img = img
        self.dec = dec
        self.chain_hi = 0x4038DF0C
        # handler entries: every branch target >= chain_hi from the chain,
        # conditional or unconditional (but not BL)
        self.entries = set()
        for va in range(DISPATCH_LO, self.chain_hi, 4):
            w = img.word(va)
            if w is None:
                continue
            if is_branch(w) and not is_bl_w(w):
                t = branch_target(va, w)
                if t >= self.chain_hi:
                    self.entries.add(t)
        # each handler runs to the next handler entry; build the map
        self.handlers = sorted(e for e in self.entries if e != 0x4038E1F4)
        self.id_to_handler = {}
        for i in range(0x80, 0x801):
            h = self.simulate(i)
            if h in self.entries:
                self.id_to_handler.setdefault(h, []).append(i)

    def simulate(self, ident: int) -> int:
        r1 = None
        pending = None
        va = DISPATCH_LO
        for _ in range(600):
            w = self.img.word(va)
            if w is None:
                raise RuntimeError(f"chain left the slice at {va:#x}")
            ins = self.dec.one(va)
            if ins is None:
                raise RuntimeError(f"undecodable word at {va:#x}")
            m, ops = ins.mnemonic, ins.op_str
            if m == "push":
                va += 4
                continue
            if m == "ldr" and ops == "r2, [sp, #0x20]":
                va += 4
                continue
            if m in ("movw", "mov") and ops.startswith("r1, #"):
                r1 = int(ops.split("#")[1], 0)
                va += 4
                continue
            if m == "add" and ops.startswith("r1, r1, #"):
                r1 += int(ops.split("#")[1], 0)
                va += 4
                continue
            if m == "add" and ops.startswith("r3, sp"):
                va += 4
                continue
            if m == "str":
                va += 4
                continue
            if m == "cmp":
                pending = r1 if ops.startswith("r2, r1") else int(ops.split("#")[1], 0)
                va += 4
                continue
            if m == "b":
                t = branch_target(va, w)
                if t < DISPATCH_LO or t >= self.chain_hi:
                    return t
                va = t
                continue
            if m in CONDS:
                t = branch_target(va, w)
                if pending is None:
                    raise RuntimeError(f"conditional branch without cmp at {va:#x}")
                nxt = t if CONDS[m](ident, pending) else va + 4
                if nxt < DISPATCH_LO or nxt >= self.chain_hi:
                    return nxt
                va = nxt
                continue
            raise RuntimeError(f"unexpected chain instruction {va:#x} {m} {ops}")
        raise RuntimeError("compare-chain simulation did not terminate")

    def handler_of(self, site: int) -> int | None:
        """The handler block containing `site` (contiguous handler layout).

        ``None`` means the store is in the compare chain itself (before the
        first handler), i.e. it runs for more than one message ID.
        """
        if not self.handlers or site < self.handlers[0]:
            return None
        prev = max(e for e in self.handlers if e <= site)
        nxt = min((e for e in self.handlers if e > site), default=DISPATCH_HI)
        if not (prev <= site < nxt):
            raise RuntimeError(f"store {site:#x} not inside one handler block")
        return prev

    def case_of(self, site: int):
        h = self.handler_of(site)
        if h is None:
            return None, None
        return h, self.id_to_handler.get(h)


# --------------------------------------------------------------------------- #
# destination census
# --------------------------------------------------------------------------- #
def reglist(w: int):
    return [i for i in range(16) if w & (1 << i)]


class FieldCensus:
    """Path-sensitive forward walk tracking registers equal to a base value."""

    def __init__(self, img: Img, dec: Decoder, base: int):
        self.img = img
        self.dec = dec
        self.base = base
        self.loads = []       # (va, disp, dest_reg, kind)
        self.stores = []      # (va, disp, src_reg, kind)
        self.calls = []       # (va, disp, kind)  blx/bx of a field value
        self.writethrough = []  # (va, disp) field used as a store base
        self.args = []        # (va, disp, argreg) field passed to a call
        self.arith = []       # (va, disp, delta)
        self.escapes = []     # (va, reg, what) strong escape: stored or r0/r1
        self.liveins = []     # (va, reg, what) base/field live in r2/r3 at a BL
        self.unresolved = []  # (va, text) accesses with an unknown EA
        self.sites = []       # literal sites that materialise the base

    def run(self, site: int, rt: int, lo: int, hi: int):
        if site not in self.sites:
            self.sites.append(site)
        self._walk(site, rt, lo, hi)

    def _walk(self, site: int, rt: int, lo: int, hi: int):
        # state: frozenset of regs == base, dict reg -> (base, disp) field tag.
        # Start after the materialising LDR itself, which loads the base.
        start = (site + 4, frozenset({rt}), frozenset())
        work = deque([start])
        seen = set()
        while work:
            va, s2regs, fieldset = work.popleft()
            key = (va, s2regs, fieldset)
            if key in seen or va < lo or va >= hi:
                continue
            seen.add(key)
            ins = self.dec.one(va)
            if ins is None:
                continue
            fields = dict(fieldset)
            w = self.img.word(va)
            m, ops = ins.mnemonic, ins.op_str
            field_loaded = False

            # -- record accesses / consumers --------------------------- #
            if m in STORE_MNEMONICS and m != "push" and len(ins.operands) >= 2:
                mem = ins.operands[1] if ins.operands[1].type == ARM_OP_MEM else None
                if mem is not None:
                    base_reg = ins.reg_name(mem.mem.base) if mem.mem.base else None
                    idx = mem.mem.index
                    if base_reg in R and R[base_reg] in s2regs:
                        if idx:
                            self.unresolved.append((va, f"{m} {ops}"))
                        else:
                            disp = mem.mem.disp
                            src = ins.operands[0]
                            self.stores.append((va, disp, ins.reg_name(src.reg) if src.type == ARM_OP_REG else "?",
                                                "strb" if mem.mem.lshift or m == "strb" else m))
                    # write-through: a field value used as the base
                    if base_reg in fields:
                        self.writethrough.append((va, fields[base_reg][1]))
            elif (m.startswith("ldr")) and len(ins.operands) >= 2 and ins.operands[1].type == ARM_OP_MEM:
                mem = ins.operands[1]
                base_reg = ins.reg_name(mem.mem.base) if mem.mem.base else None
                if base_reg in R and R[base_reg] in s2regs:
                    if mem.mem.index:
                        self.unresolved.append((va, f"{m} {ops}"))
                    else:
                        disp = mem.mem.disp
                        dest = ins.operands[0]
                        dreg = ins.reg_name(dest.reg) if dest.type == ARM_OP_REG else "?"
                        kind = "ldrb" if m == "ldrb" else ("ldrh" if m == "ldrh" else "ldr")
                        self.loads.append((va, disp, dreg, kind))
                        if dreg in R:
                            fields[dreg] = (self.base, disp)
                            field_loaded = True
            elif m in ("ldm", "ldmia", "ldmib", "ldmdb") and ins.operands:
                base_op = ins.operands[0]
                if base_op.type == ARM_OP_REG:
                    base_reg = ins.reg_name(base_op.reg)
                    if base_reg in R and R[base_reg] in s2regs:
                        # ldm register list: use the raw word bits 15:0
                        regs = reglist(w)
                        start_disp = 0 if m in ("ldm", "ldmia") else 4
                        for j, rr in enumerate(regs):
                            self.loads.append((va, start_disp + 4 * j, REGS[rr], "ldm"))
            elif m in ("stm", "stmia", "stmib", "stmdb") and ins.operands:
                base_op = ins.operands[0]
                if base_op.type == ARM_OP_REG:
                    base_reg = ins.reg_name(base_op.reg)
                    if base_reg in R and R[base_reg] in s2regs:
                        self.unresolved.append((va, f"{m} {ops}"))

            # -- blx/bx consumers -------------------------------------- #
            if m in ("blx", "bx") and ins.operands and ins.operands[0].type == ARM_OP_REG:
                rr = ins.reg_name(ins.operands[0].reg)
                if rr in fields:
                    self.calls.append((va, fields[rr][1], m))
                elif rr in R and R[rr] in s2regs:
                    self.escapes.append((va, rr, f"{m} base pointer"))

            # -- argument / stack escapes ------------------------------ #
            # A BL/BLX operand list is the branch target, not the arguments;
            # the arguments are whatever r0..r3 hold in the state at the call.
            if m in ("bl", "blx"):
                if m == "bl":
                    for i in range(4):
                        rr = REGS[i]
                        if rr in fields:
                            if i <= 1:
                                self.args.append((va, fields[rr][1], f"r{i}"))
                            else:
                                self.liveins.append(
                                    (va, rr, f"field+{fields[rr][1]:#x} live in r{i}"))
                        elif rr in R and R[rr] in s2regs:
                            # r0/r1 are the callee's first two argument
                            # registers: a strong escape.  r2/r3 are called
                            # caller-saved scratch in this firmware's call
                            # sites: record as a named live-in blind spot.
                            if i <= 1:
                                self.escapes.append((va, rr, f"passed in r{i}"))
                            else:
                                self.liveins.append((va, rr, f"live in r{i}"))
            if m == "str" and ins.operands and ins.operands[0].type == ARM_OP_REG:
                rr = ins.reg_name(ins.operands[0].reg)
                if rr in R and R[rr] in s2regs:
                    self.escapes.append((va, rr, f"stored {ops}"))

            # -- transfer ------------------------------------------------ #
            new_s2 = set(s2regs)
            if m in ("mov", "movw") and len(ins.operands) >= 2:
                dst, src = ins.operands[0], ins.operands[1]
                if dst.type == ARM_OP_REG and src.type == ARM_OP_REG:
                    d, s = ins.reg_name(dst.reg), ins.reg_name(src.reg)
                    if d in R:
                        if s in R and R[s] in s2regs:
                            new_s2.add(R[d])
                        else:
                            new_s2.discard(R[d])
                        if s in fields:
                            fields[d] = fields[s]
                        else:
                            fields.pop(d, None)
                else:
                    if dst.type == ARM_OP_REG and ins.reg_name(dst.reg) in R:
                        new_s2.discard(R[ins.reg_name(dst.reg)])
                        fields.pop(ins.reg_name(dst.reg), None)
            elif m in ("add", "sub") and len(ins.operands) >= 3:
                dst, src, imm = ins.operands[0], ins.operands[1], ins.operands[2]
                if dst.type == ARM_OP_REG and src.type == ARM_OP_REG and imm.type == ARM_OP_IMM:
                    d, s = ins.reg_name(dst.reg), ins.reg_name(src.reg)
                    if d in R:
                        new_s2.discard(R[d])
                        if s in R and R[s] in s2regs and imm.imm == 0:
                            new_s2.add(R[d])
                        if s in fields:
                            # a field value plus an offset is NOT another S2
                            # field; record the arithmetic and drop the tag
                            self.arith.append((va, fields[s][1], imm.imm))
                            fields.pop(d, None)
                        else:
                            fields.pop(d, None)
            elif m in ("bl", "blx"):
                # both BL and BLX clobber the AAPCS caller-saved registers
                for i in range(4):
                    new_s2.discard(i)
                for rr in ("r12", "lr"):
                    if rr in R:
                        new_s2.discard(R[rr])
                for rr in ("r0", "r1", "r2", "r3", "r12", "lr"):
                    fields.pop(rr, None)
            elif m in ("ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldm", "ldmia",
                       "ldmib", "ldmdb", "pop"):
                if ins.operands:
                    dst = ins.operands[0]
                    if dst.type == ARM_OP_REG and m.startswith("ldr"):
                        rr = ins.reg_name(dst.reg)
                        if rr in R:
                            new_s2.discard(R[rr])
                            # a field tag survives only for the S2-base field
                            # load recorded above; any other load replaces it
                            if not field_loaded:
                                fields.pop(rr, None)
                    if m.startswith("ldm") or m == "pop":
                        for rr in reglist(w):
                            nm = REGS[rr]
                            if nm in R:
                                new_s2.discard(rr)
                                fields.pop(nm, None)
            else:
                # any other instruction writing a register clears its tags
                if ins.operands and ins.operands[0].type == ARM_OP_REG:
                    rr = ins.reg_name(ins.operands[0].reg)
                    if rr in R and m not in ("cmp", "cmn", "tst", "teq", "push",
                                             "str", "strb", "strh", "blx", "bx"):
                        new_s2.discard(R[rr])
                        fields.pop(rr, None)

            state = (frozenset(new_s2), frozenset(fields.items()))
            # successors
            nxt = va + 4
            succ = []
            if is_bx_reg(w) or is_pop_pc(w) or is_ldr_pc(w):
                succ = []
            elif is_blx_reg(w):
                succ = [nxt]
            elif is_branch(w):
                t = branch_target(va, w)
                if is_bl_w(w):
                    succ = [nxt]
                elif cond(w) == 0xE:
                    succ = [t]
                else:
                    succ = [nxt, t]
            else:
                succ = [nxt]
            for s in succ:
                if lo <= s < hi:
                    work.append((s, state[0], state[1]))


# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #
def main(argv):
    verbose = "-v" in argv
    markdown = "--markdown" in argv
    data = load_artifacts()
    img = Img(data)
    dec = Decoder(img)
    index = xhalf.FunctionIndex()
    recs = index.all()
    starts = [r["va"] for r in recs]

    def containing(va):
        i = bisect.bisect_right(starts, va) - 1
        if i >= 0 and recs[i]["va"] <= va < recs[i]["end_va"]:
            return recs[i]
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

    print("T-197  dispatcher-wide store sweep 0x4038DDB0-0x4038E204  (APP + index verified)")
    print(f"  slice sha256 {APP_SHA}")
    print(f"  index sha256 {INDEX_SHA}")
    print(f"  tools: Python {sys.version.split()[0]}, Capstone {Cs.__module__} 5.x, "
          f"xhalf (hash-pinned)")

    # ---- 1. entry-register model --------------------------------------- #
    push1 = img.word(DISPATCH_LO)
    push2 = img.word(DISPATCH_LO + 4)
    ctl("e1 push#1 is STMDB sp! {r0-r3}", push1, 0xE92D000F)
    ctl("e2 push#2 is STMDB sp! {r0,r1,r2,r4-r7,lr}", push2, 0xE92D40F7)
    regs1 = reglist(push1)
    regs2 = reglist(push2)
    n1, n2 = len(regs1), len(regs2)
    sp0 = 0
    sp1 = sp0 - 4 * n1
    sp2 = sp1 - 4 * n2
    ctl("e3 push#1 saves r0..r3", regs1, [0, 1, 2, 3])
    ctl("e4 push#2 saves r0,r1,r2,r4..r7,lr", regs2, [0, 1, 2, 4, 5, 6, 7, 14])
    ctl("e5 sp1 = sp0-16, sp2 = sp0-48", [sp1, sp2], [-0x10, -0x30])
    # caller-r0..r3 slots in the first push (ascending EA)
    slots = {k: sp1 + 4 * k for k in range(4)}
    ctl("e6 caller slots map to sp2+0x20..0x2c",
        [slots[k] - sp2 for k in range(4)], [0x20, 0x24, 0x28, 0x2C])
    ctl("e7 dispatcher reloads caller r0",
        img.word(0x4038DDB8), 0xE59D2020)
    ctl("e8 dispatcher forms &caller-r1", img.word(0x4038DDC0), 0xE28D3024)
    print(f"\n  entry model: caller r0(ID)/r1/r2/r3 at sp2+0x20/0x24/0x28/0x2c; "
          f"r3 = &caller-r1-slot at 0x4038DDC0")

    # ---- 2. store census (raw mask + Capstone) ------------------------- #
    stores = []
    cap_store = []
    for va in range(DISPATCH_LO, DISPATCH_HI, 4):
        w = img.word(va)
        ins = dec.one(va)
        if w is None or ins is None:
            continue
        if ins.mnemonic == "push":
            cap_store.append((va, "push"))
            stores.append({"va": va, "kind": "push", "word": w, "ins": ins})
            continue
        raw = raw_store_fields(w)
        if ins.mnemonic in STORE_MNEMONICS:
            cap_store.append((va, ins.mnemonic))
            stores.append({"va": va, "kind": ins.mnemonic, "word": w, "ins": ins,
                           "raw": raw})
    body = [s for s in stores if s["kind"] != "push"]
    print(f"\n  memory-writing instructions in the extent: {len(stores)} "
          f"({len(body)} body stores + {len(stores) - len(body)} prologue pushes)")
    print("    " + ", ".join(f"{s['va']:#x}:{s['kind']}" for s in stores))
    # raw/Capstone agreement on body stores
    disagree = [s["va"] for s in body if s["raw"] is None]
    ctl("s1 every body store decodes to a raw store form", disagree, [])
    ctl("s2 body store count", len(body), 10)

    # ---- 3. per-store value / destination resolution ------------------- #
    chain = DispatchChain(img, dec)
    win = Window(img, dec, DISPATCH_LO, DISPATCH_HI, hint=DISPATCH_LO)

    def dest_of(store):
        ins = store["ins"]
        va = store["va"]
        if store["kind"] == "push":
            return ("STACK_SAVE", None)
        ops = ins.operands
        if len(ops) < 2 or ops[1].type != ARM_OP_MEM:
            return ("UNKNOWN", None)
        mem = ops[1]
        base = ins.reg_name(mem.mem.base) if mem.mem.base else None
        disp = mem.mem.disp
        if mem.mem.index:
            return ("REG_INDEXED", (base, disp))
        if base == "sp":
            return ("FRAME", disp)
        if base in R:
            bt = win.value(R[base], va)
            if bt[0] == "CONST":
                if bt[1] == S2:
                    return ("S2", disp)
                if bt[1] == G1:
                    return ("G1", disp)
                return ("CONST", (bt[1] + disp) & 0xFFFFFFFF)
            if bt[0] == "S2":
                return ("S2", disp)
            if bt[0] == "G1":
                return ("G1", disp)
            if bt[0] == "FRAME":
                return ("FRAME", bt[1] + disp)
            if bt[0] == "ARGPTR":
                return ("ARGPTR", bt[1], disp)
            if bt[0] == "CALLER":
                return ("CALLER_PTR", bt[1], disp)
        return ("UNKNOWN", (base, disp))

    def val_of(store):
        ins = store["ins"]
        va = store["va"]
        if store["kind"] == "push":
            # entry frame save: regs 0..3 carry caller-supplied values
            regs = reglist(store["word"])
            return ("PUSH", [rr for rr in regs if rr <= 3],
                    [rr for rr in regs if rr > 3])
        src = ins.operands[0]
        if src.type == ARM_OP_REG:
            rr = ins.reg_name(src.reg)
            if rr in R:
                return win.value(R[rr], va)
        if src.type == ARM_OP_IMM:
            return ("CONST", src.imm & 0xFFFFFFFF)
        return TOP

    rows = []
    for s in stores:
        v = val_of(s)
        d = dest_of(s)
        h, ids = (None, None)
        if s["kind"] != "push" and DISPATCH_LO <= s["va"] < DISPATCH_HI:
            try:
                h, ids = chain.case_of(s["va"])
            except RuntimeError:
                pass
        rows.append({"store": s, "value": v, "dest": d, "handler": h, "ids": ids})

    def vstr(v):
        if v is TOP or v == TOP:
            return "TOP"
        if isinstance(v, list):
            return "{" + ",".join(f"caller r{t[1]}" for t in v) + "}"
        kind = v[0]
        if kind == "CONST":
            return f"const {v[1]:#010x}"
        if kind == "CALLER":
            return f"caller r{v[1]}"
        if kind == "ARGPTR":
            return f"&argslot[{v[1]}]" + (f"+{v[2]:#x}" if v[2] else "")
        if kind == "FRAME":
            return f"&frame[{v[1]:#x}]"
        if kind == "S2":
            return "S2"
        if kind == "G1":
            return "G1"
        if kind == "PUSH":
            return f"caller{{{','.join(f'r{r}' for r in v[1])}}}"
        return str(v)

    def dstr(d):
        kind = d[0]
        if kind == "STACK_SAVE":
            return "stack (entry save)"
        if kind == "CONST":
            return f"[{d[1]:#010x}]"
        if kind == "S2":
            return f"S2+{d[1]:#x}"
        if kind == "G1":
            return f"G1+{d[1]:#x}"
        if kind == "FRAME":
            return f"sp2+{d[1]:#x}"
        if kind == "ARGPTR":
            return f"[&argslot[{d[1]}]+{d[2]:#x}]"
        if kind == "REG_INDEXED":
            return f"reg-indexed {d[1]}"
        return f"UNKNOWN {d[1]}"

    caller_stores = [r for r in rows if isinstance(r["value"], tuple)
                     and r["value"][0] == "CALLER"]

    print("\n  per-store table")
    header = f"    {'store':10s} {'kind':7s} {'destination':22s} {'value':18s} {'ID case':10s}"
    print(header)
    for r in rows:
        s = r["store"]
        ids = ",".join(f"{i:#x}" for i in r["ids"]) if r["ids"] else "-"
        print(f"    {s['va']:#010x} {s['kind']:7s} {dstr(r['dest']):22s} "
              f"{vstr(r['value']):18s} {ids:10s}")
    print(f"\n  caller-derived body stores: "
          f"{[f'{r['store']['va']:#x}' for r in caller_stores]}")

    # ---- 4. verify the caller-value dataflow for each caller store ----- #
    caller_checks = []
    for r in caller_stores:
        s = r["store"]
        va = s["va"]
        # the value must come from ldr rd,[r3] with r3 = &caller-r1
        # walk back for the defining ldr/ldm of the source register
        ins = s["ins"]
        src = ins.operands[0]
        reg = src.reg
        defs, boundary = win.defs(R[ins.reg_name(reg)], va)
        detail = []
        for dva, mn, op_str, c in defs:
            dv = win.value(R[ins.reg_name(reg)], dva + 4)
            detail.append((dva, mn, op_str, c, dv))
        caller_checks.append((va, detail, boundary))
    print("\n  caller-value reaching definitions")
    for va, detail, boundary in caller_checks:
        print(f"    {va:#010x}: " + "; ".join(
            f"{d[0]:#x} {d[1]} {d[2]} -> {vstr(d[4])}" + (" cond" if d[3] else "")
            for d in detail) + ("  BOUNDARY" if boundary else ""))
    ctl("v1 all four caller stores resolve to caller r1",
        [r["value"] for r in caller_stores], [("CALLER", 1)] * 4)

    # ---- 5. message-ID attribution -------------------------------------- #
    print("\n  handler blocks (compare-chain simulation, IDs 0x80..0x800)")
    ctl("m1 31 handler cases", len(chain.handlers), 31)
    for h in chain.handlers:
        ids = chain.id_to_handler.get(h)
        if ids:
            g = []
            for i in ids:
                if g and i == g[-1][1] + 1:
                    g[-1][1] = i
                else:
                    g.append([i, i])
            print(f"    {h:#010x}: " + ", ".join(
                f"{a:#x}" if a == b else f"{a:#x}-{b:#x}" for a, b in g))
    for target_h, want_id in ((0x4038DF64, 0x103), (0x4038DF74, 0x104),
                              (0x4038E0E0, 0x200), (0x4038E184, 0x401)):
        ctl(f"m2 handler {target_h:#x} is ID {want_id:#x}",
            chain.id_to_handler.get(target_h), [want_id])

    # ---- 6. direct-caller re-verification (targeted, not a re-sweep) ---- #
    direct = []
    for va in range(VA_BASE, SLICE_END, 4):
        w = img.word(va)
        if w is not None and is_branch(w) and branch_target(va, w) == DISPATCH_LO:
            direct.append(va)
    ctl("d1 53 direct B/BL sites (T-195 census)", len(direct), 53)
    # resolve r0 at each direct site with a bounded local CFG
    direct_ids = []
    for site in direct:
        rec = containing(site)
        hint = rec["va"] if rec else None
        if hint is None:
            # nearest push {...,lr} prologue within 0x2000
            va = site - 4
            while va >= max(VA_BASE, site - 0x2000):
                if is_push_lr(img.word(va) or 0):
                    prev = img.word(va - 4)
                    if prev is None or is_pop_pc(prev) or (is_branch(prev) and cond(prev) == 0xE) \
                            or is_bx_reg(prev) or is_ldr_pc(prev):
                        hint = va
                        break
                va -= 4
        lo = max(VA_BASE, (hint - 0x10) if hint else (site - 0x800))
        w2 = Window(img, dec, lo, site + 0x10, hint=hint)
        v = w2.value(0, site)
        direct_ids.append((site, v))
    id_hist = defaultdict(list)
    for site, v in direct_ids:
        id_hist[v].append(site)
    print("\n  direct-caller ID re-verification (T-195's 53 sites, targeted)")
    for v, sites in sorted(id_hist.items(), key=lambda kv: str(kv[0])):
        print(f"    {vstr(v):18s} {len(sites):2d}  {[hex(x) for x in sites][:6]}"
              f"{'...' if len(sites) > 6 else ''}")
    ctl("d2 one direct site with ID 0x200",
        len(id_hist.get(("CONST", 0x200), [])), 1)
    ctl("d3 zero direct sites with ID 0x103", id_hist.get(("CONST", 0x103), []), [])
    ctl("d4 zero direct sites with ID 0x104", id_hist.get(("CONST", 0x104), []), [])
    ctl("d5 zero direct sites with ID 0x401", id_hist.get(("CONST", 0x401), []), [])
    ctl("d6 zero direct sites with runtime ID",
        [s for s, v in direct_ids if v == TOP], [])

    # ---- 7. destination census: S2 fields ------------------------------- #
    s2_refs = xhalf.get_slice("app").literal_refs(S2)
    ctl("c1 21 S2 literal materialisations", len(s2_refs), 21)
    census = FieldCensus(img, dec, S2)
    for h in s2_refs:
        site = h["va"]
        rec = containing(site)
        lo = rec["va"] if rec else max(VA_BASE, site - 0x40)
        hi = rec["end_va"] if rec else min(SLICE_END, site + 0x800)
        # widen unindexed windows enough to cover the observed consumers
        if rec is None:
            lo = max(VA_BASE, site - 0x100)
            hi = min(SLICE_END, site + 0x800)
        census.run(site, h["rt"], lo, hi)

    def uniq(items):
        out = []
        seen = set()
        for it in items:
            if it not in seen:
                seen.add(it)
                out.append(it)
        return out

    loads = uniq(census.loads)
    stores_s2 = uniq(census.stores)
    calls = uniq(census.calls)
    wt = uniq(census.writethrough)
    args = uniq(census.args)
    escapes = uniq(census.escapes)
    liveins = uniq(census.liveins)
    unresolved = uniq(census.unresolved)
    print("\n  S2 field census (all materialisation sites)")
    print("    loads: " + ", ".join(f"{va:#x}[+{d:#x}]->{rg}" for va, d, rg, k in loads))
    print("    stores: " + ", ".join(f"{va:#x}[+{d:#x}]<-{rg}" for va, d, rg, k in stores_s2))
    print("    blx/bx consumers: " + (", ".join(f"{va:#x}[+{d:#x}] {k}" for va, d, k in calls) or "none"))
    print("    write-through: " + (", ".join(f"{va:#x}[+{d:#x}]" for va, d in wt) or "none"))
    print("    passed as argument: " + (", ".join(f"{va:#x}[+{d:#x}] {a}" for va, d, a in args) or "none"))
    print("    strong escapes (stored / r0-r1): " + (", ".join(f"{va:#x} {rg} {w}" for va, rg, w in escapes) or "none"))
    print("    live-ins r2/r3 at BL (named blind spot): " + (", ".join(f"{va:#x} {rg} {w}" for va, rg, w in liveins) or "none"))
    print("    unresolved/register-indexed: " + (", ".join(f"{va:#x} {t}" for va, t in unresolved) or "none"))

    def by_disp(d):
        return uniq([(va, k) for va, dd, rg, k in loads if dd == d])

    print("\n  destination resolution")
    for name, disp in (("S2+8", 8), ("S2+0x14", 0x14), ("S2+0x20", 0x20)):
        ld = by_disp(disp)
        cs = uniq([(va, k) for va, dd, k in calls if dd == disp])
        w2 = uniq([va for va, dd in wt if dd == disp])
        ar = uniq([(va, a) for va, dd, a in args if dd == disp])
        print(f"    {name}: loads {[(hex(a), b) for a, b in ld]}; "
              f"blx/bx {[(hex(a), b) for a, b in cs]}; write-through {[hex(a) for a in w2]}; "
              f"args {[(hex(a), b) for a, b in ar]}")

    # writer/load/consumer controls
    ctl("c2 only writer of S2+0x20 in the census is the dispatcher",
        [va for va, d, rg, k in stores_s2 if d == 0x20], [0x4038E18C])
    ctl("c3 only writer of S2+0x14 in the census is the dispatcher",
        [va for va, d, rg, k in stores_s2 if d == 0x14], [0x4038E01C])
    ctl("c4 only writer of S2+8 in the census is the dispatcher",
        [va for va, d, rg, k in stores_s2 if d == 8], [0x4038E0E8])
    ctl("c5 S2+0x20 is blx-called at 0x4038DD6C",
        [(va, k) for va, d, k in calls if d == 0x20], [(0x4038DD6C, "blx")])
    ctl("c6 S2+8 is blx-called at the two T-192 sites",
        sorted((va, k) for va, d, k in calls if d == 8),
        [(0x4038D81C, "blx"), (0x4038D8F8, "blx")])
    ctl("c7 S2+0x14 is never blx/bx-called",
        [(va, k) for va, d, k in calls if d == 0x14], [])
    ctl("c7b S2+0x20 has exactly one load", [va for va, d, rg, k in loads if d == 0x20],
        [0x4038DD58])
    ctl("c7c S2+0x14 has exactly two loads",
        [va for va, d, rg, k in loads if d == 0x14], [0x4038DAA8, 0x4038DAEC])
    ctl("c7d S2+8 has exactly two loads",
        [va for va, d, rg, k in loads if d == 8], [0x4038D80C, 0x4038D8E8])
    ctl("c8 S2+0x14 is used as a write-through pointer",
        [va for va, d in wt if d == 0x14], [0x4038DAF4])
    ctl("c9 no strong S2-pointer escape (stored, or passed in r0/r1)",
        escapes, [])
    ctl("c10 no register-indexed S2 access found", unresolved, [])
    print(f"    live-ins r2/r3 at BL are a named blind spot: "
          f"{[(hex(a), b, c) for a, b, c in liveins]}")

    # exact instruction words for the called-slot consumers
    ctl("w1 0x4038DD54 = ldr r3,[pc,#0x50] (S2)", img.word(0x4038DD54), 0xE59F3050)
    ctl("w2 [0x4038DDAC] = S2", img.word(0x4038DDAC), S2)
    ctl("w3 0x4038DD58 = ldr r3,[r3,#0x20]", img.word(0x4038DD58), 0xE5933020)
    ctl("w4 0x4038DD5C = cmp r3,#0", img.word(0x4038DD5C), 0xE3530000)
    ctl("w5 0x4038DD6C = blx r3", img.word(0x4038DD6C), 0xE12FFF33)
    ctl("w6 0x4038E184 = ldr r2,[r3]", img.word(0x4038E184), 0xE5932000)
    ctl("w7 0x4038E188 = ldr r3,[pc,#0x78] (S2)", img.word(0x4038E188), 0xE59F3078)
    ctl("w8 0x4038E18C = str r2,[r3,#0x20]", img.word(0x4038E18C), 0xE5832020)
    ctl("w9 0x4038D808/0x4038D80C/0x4038D81C",
        [img.word(0x4038D808), img.word(0x4038D80C), img.word(0x4038D81C)],
        [0xE59F317C, 0xE5933008, 0xE12FFF33])
    ctl("w10 0x4038D8E8/0x4038D8F8",
        [img.word(0x4038D8E8), img.word(0x4038D8F8)],
        [0xE5953008, 0xE12FFF33])
    ctl("w11 0x4038DAA8/0x4038DAEC/0x4038DAF4",
        [img.word(0x4038DAA8), img.word(0x4038DAEC), img.word(0x4038DAF4)],
        [0xE5943014, 0xE5946014, 0xE5860000])

    # scope of the destination census
    ctl("c11 no literal names S2+8", xhalf.get_slice("app").literal_refs(S2 + 8), [])
    ctl("c12 no literal names S2+0x14", xhalf.get_slice("app").literal_refs(S2 + 0x14), [])
    ctl("c13 no literal names S2+0x20", xhalf.get_slice("app").literal_refs(S2 + 0x20), [])
    raw_hits = {}
    for tgt in (S2, S2 + 8, S2 + 0x14, S2 + 0x20):
        raw_hits[tgt] = sum(1 for va in range(VA_BASE, SLICE_END, 4)
                            if img.word(va) == tgt)
    ctl("c14 raw-dword counts S2/S2+8/+0x14/+0x20",
        [raw_hits[S2], raw_hits[S2 + 8], raw_hits[S2 + 0x14], raw_hits[S2 + 0x20]],
        [8, 0, 0, 0])

    # ---- 8. destination census: the fixed in-image global G1 ------------ #
    g1_refs = xhalf.get_slice("app").literal_refs(G1)
    ctl("g1 two literal references name 0x40E01288",
        [(h["va"], h["pool_va"]) for h in g1_refs],
        [(0x4038D934, 0x4038D998), (0x4038DF68, 0x4038E204)])
    gcensus = FieldCensus(img, dec, G1)
    for h in g1_refs:
        site = h["va"]
        rec = containing(site)
        lo = rec["va"] if rec else max(VA_BASE, site - 0x100)
        hi = rec["end_va"] if rec else min(SLICE_END, site + 0x200)
        gcensus.run(site, h["rt"], lo, hi)
    g1_loads = uniq(gcensus.loads)
    g1_calls = uniq(gcensus.calls)
    g1_args = uniq(gcensus.args)
    g1_esc = uniq(gcensus.escapes)
    print("\n  G1 (0x40E01288) census")
    print("    loads: " + (", ".join(f"{va:#x}[+{d:#x}]" for va, d, rg, k in g1_loads) or "none"))
    print("    blx/bx: " + (", ".join(f"{va:#x}[+{d:#x}]" for va, d, k in g1_calls) or "none"))
    print("    passed as argument: " + (", ".join(f"{va:#x}[+{d:#x}] {a}" for va, d, a in g1_args) or "none"))
    print("    escapes: " + (", ".join(f"{va:#x} {rg} {w}" for va, rg, w in g1_esc) or "none"))
    ctl("g2 G1 is loaded at 0x4038D93C", [va for va, d, rg, k in g1_loads], [0x4038D93C])
    ctl("g3 G1 is never blx/bx-called", g1_calls, [])
    ctl("g4 G1 value is passed to the delay callee 0x4000C450",
        [(va, a) for va, d, a in g1_args], [(0x4038D940, "r0")])
    ctl("g5 G1 initial word is 0x1f4 (a counter, not a code pointer)", img.word(G1), 0x1F4)

    # ---- 9. dispatcher has no indirect transfer but the epilogue --------- #
    ind = [va for va in range(DISPATCH_LO, DISPATCH_HI, 4)
           if is_ldr_pc(img.word(va) or 0) or is_bx_reg(img.word(va) or 0)
           or is_blx_reg(img.word(va) or 0)]
    ctl("i1 dispatcher indirect transfers are the epilogue only",
        ind, [0x4038E200])
    ctl("i2 0x4038E200 = bx lr", img.word(0x4038E200), 0xE12FFF1E)

    # ---- 9b. independent raw-word decode of the four caller stores ------ #
    raw_expect = {
        0x4038DF6C: ("str", 2, 3, 0x0),   # str r2,[r3]      G1
        0x4038E01C: ("str", 6, 3, 0x14),  # str r6,[r3,#0x14]
        0x4038E0E8: ("str", 1, 2, 0x8),   # str r1,[r2,#8]
        0x4038E18C: ("str", 2, 3, 0x20),  # str r2,[r3,#0x20]
    }
    raw_ok = []
    for va, want in raw_expect.items():
        got = raw_store_fields(img.word(va))
        raw_ok.append((va, got[:4] if got else None, want))
    print("\n  raw-word decode of the caller stores")
    for va, got, want in raw_ok:
        print(f"    {va:#010x}: raw {img.word(va):08x} -> {got} (want {want})")
    ctl("r1 raw store fields agree",
        [(va, got) for va, got, want in raw_ok],
        [(va, want) for va, got, want in raw_ok])
    src_expect = {
        0x4038DF64: ("ldr", 2, 3, 0x0),   # ldr r2,[r3]
        0x4038DF80: ("ldr", 6, 3, 0x0),   # ldr r6,[r3]
        0x4038E0E0: ("ldr", 1, 3, 0x0),   # ldr r1,[r3]
        0x4038E184: ("ldr", 2, 3, 0x0),   # ldr r2,[r3]
    }
    src_ok = []
    for va, want in src_expect.items():
        got = raw_load_fields(img.word(va))
        src_ok.append((va, got[:4] if got else None, want))
    ctl("r2 raw source-load fields agree",
        [(va, got) for va, got, want in src_ok],
        [(va, want) for va, got, want in src_ok])
    ctl("r3 0x4038DDC0 = add r3,sp,#0x24 (raw)", img.word(0x4038DDC0), 0xE28D3024)
    ctl("r4 caller-store destination set",
        sorted((r["store"]["va"], dstr(r["dest"])) for r in caller_stores),
        sorted([(0x4038DF6C, "G1+0x0"), (0x4038E01C, "S2+0x14"),
                (0x4038E0E8, "S2+0x8"), (0x4038E18C, "S2+0x20")]))

    # consumer function extent and its only direct caller
    ctl("w12 S2+0x20 consumer entry 0x4038DC10 = push {r4,r5,lr}",
        img.word(0x4038DC10), 0xE92D4030)
    ctl("w13 S2+0x20 consumer end 0x4038DDA8 = pop {r4,r5,pc}",
        img.word(0x4038DDA8), 0xE8BD8030)
    consumer_callers = [va for va in range(VA_BASE, SLICE_END, 4)
                        if img.word(va) is not None and is_branch(img.word(va))
                        and branch_target(va, img.word(va)) == 0x4038DC10]
    ctl("w14 consumer has one direct BL caller 0x4031D7F4",
        consumer_callers, [0x4031D7F4])

    # ---- 10. verdict ---------------------------------------------------- #
    # a caller-derived store is "called" when its S2 destination disp matches
    # a blx/bx consumer recorded by the destination census
    called_by_disp = {d: [(va, k) for va, dd, k in calls if dd == d] for d in (8, 0x14, 0x20)}
    called_dests = []
    for r in caller_stores:
        d = r["dest"]
        if d[0] == "S2" and called_by_disp.get(d[1]):
            called_dests.append((r, "S2+%#x" % d[1], called_by_disp[d[1]]))
    print("\n  verdict")
    desc = ", ".join(f"{r['store']['va']:#x}->{name}" for r, name, _ in called_dests)
    print(f"    caller-derived stores: {len(caller_stores)}; called destinations: "
          f"{desc or 'none'}")
    if called_dests:
        print("    PASS-called-slot-found:")
        for r, name, consumers in called_dests:
            ids = ",".join(f"{i:#x}" for i in r["ids"]) if r["ids"] else "?"
            at = ",".join(f"{va:#x} {k}" for va, k in consumers)
            print(f"      {r['store']['va']:#x} installs caller r1 into {name} "
                  f"(message ID {ids}); consumed at {at}")
    else:
        print("    PASS-no-called-slot")

    if markdown:
        print("\n  | store | form | destination | value | message ID |")
        print("  |---|---|---|---|---|")
        for r in rows:
            s = r["store"]
            ids = ",".join(f"{i:#x}" for i in r["ids"]) if r["ids"] else "chain/all"
            print(f"  | `{s['va']:#010x}` | {s['kind']} | {dstr(r['dest'])} | "
                  f"{vstr(r['value'])} | {ids} |")
        print("\n  | destination | writer | loads | consumer | verdict |")
        print("  |---|---|---|---|---|")
        for name, disp, verdict in (
            ("G1 (0x40E01288)", None, "not called (delay parameter)"),
            ("S2+0x14", 0x14, "not called (write-through data pointer)"),
            ("S2+0x08", 0x08, "blx-called"),
            ("S2+0x20", 0x20, "blx-called"),
        ):
            if disp is None:
                wl = "0x4038DF6C"
                ld = ", ".join(f"`{va:#x}`" for va, d, rg, k in g1_loads)
                cs = "none (passed to 0x4000C450)"
            else:
                wl = ", ".join(f"`{va:#x}`" for va, d, rg, k in stores_s2 if d == disp)
                ld = ", ".join(f"`{va:#x}`" for va, d, rg, k in loads if d == disp)
                cs = ", ".join(f"`{va:#x}` {k}" for va, d, k in calls if d == disp) or "none"
            print(f"  | {name} | {wl} | {ld} | {cs} | {verdict} |")

    print("\n  controls")
    for name, got, want, good in controls:
        print(f"    [{'PASS' if good else 'FAIL'}] {name}: got {got!r} want {want!r}")
    print(f"\n  {sum(1 for c in controls if c[3])} PASS, "
          f"{sum(1 for c in controls if not c[3])} FAIL")
    return 0 if ok else 3


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
