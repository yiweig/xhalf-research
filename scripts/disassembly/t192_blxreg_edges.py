#!/usr/bin/env python3
"""T-192 - resolve the three `blx reg` control-flow edges inside T-190's one-hop closure.

Question (one, falsifiable): for each of

    0x4000F4F0  (in 0x4000F458, r3 = [r2,#0x14], r2 loaded from the pool at 0x4000F4F8)
    0x4038D81C  (in 0x4038D764, r3 = [S2+8], S2 loaded from the pool at 0x4038D98C)
    0x4038D8F8  (in 0x4038D764, r3 = [S2+8], same base)

find the dominating pointer source, the indexed table/struct and the caller-derived
candidate values, and classify the target against the five chain addresses

    0x400DFE10 0x400DFD78 0x40207B60 0x400DEC84 0x40402574

Offline, read-only.  No device, no emulation, no firmware writes, no UPD access.
The APP slice is hash-pinned through scripts/analysis/xhalf.py; the script exits 2 on
any mismatch.  Nothing here promotes a claim: the lead owns canonical grades.

Method
------
* All three `blx` sites have the same shape: the target register is loaded from a
  literal-pool word that names an in-image RAM structure, then one field read.
    - 0x4000F4DC  `ldr r3,[r2,#0x14]` with r2 = [0x4000F4F8] = 0x40E49190 (S1)
    - 0x4038D808  `ldr r3,[pc,#0x17c]` (pool 0x4038D98C = 0x4138E5C4 = S2), `ldr r3,[r3,#8]`
    - 0x4038D8E8  `ldr r3,[r5,#8]` with r5 = [0x4038D98C] = S2
* S1 and S2 lie beyond the APP slice end (0x40000000 + 0xE38400 = 0x40E38400): they are
  RAM structures, so the image supplies no initial field value.  The only static route
  to the callback field is a store, and the base address must be materialised from one
  of the literal-pool words that contain S1/S2.  The script therefore
    1. enumerates every LDR-literal site whose pool word equals S1 or S2 (raw A32 mask,
       cross-checked with Capstone);
    2. runs a bounded constant-propagation interpreter from the containing function
       (index record) or, when unindexed, from the referencing block, and reports every
       store whose effective address is statically known, with the store's value class;
    3. identifies the writers of S1+0x14 (0x40E491A4) and S2+8 (0x4138E5CC);
    4. resolves the BL caller of a setter and its constant argument;
    5. classifies the resolved value against the five chain addresses.
* Entry states are TOP at every seed.  Values come only from instructions the
  interpreter itself executes; no caller-derived assumption is injected.
* A scoped negative: no other store with a statically known EA in the scanned extents
  targets the two slots; blind spots are named in the report (computed bases, other
  images, DMA, runtime message data).

Controls (printed; a control whose observed value differs from expectation is a FAIL)
------
  a  0x4000F4F8 pool word == 0x40E49190 and 0x4038D98C pool word == 0x4138E5C4
  b  the interpreter finds the S1+0x14 writer 0x4000F5AC
  c  the interpreter finds the S2+8 writer 0x4038E0E8
  d  raw-mask LDR-literal decoder and Capstone agree on all S1/S2 references
  e  0x4000F4DC computes [S1+0x14]; 0x4038D8E8 computes [S2+8]
  f  a store to S1+0x10 (0x4000F4E0) is not classified as a slot write
  g  the five chain addresses are pairwise distinct and none equals 0x40071D44
  h  the BL to the setter at 0x40071DE0 resolves r0 = 0x40071D44
  i  the message-ID 0x200 branch precedes the S2+8 writer (0x4038DE40 -> 0x4038E0E0)

Usage:  python3 scripts/disassembly/t192_blxreg_edges.py [-v]
Exit:   0 all controls PASS; 2 artifact/hash failure; 3 control failure.
"""

from __future__ import annotations

import struct
import sys
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts" / "analysis"))

import xhalf  # noqa: E402

try:
    from capstone import (  # noqa: E402
        CS_ARCH_ARM,
        CS_MODE_ARM,
        CS_MODE_LITTLE_ENDIAN,
        Cs,
    )
    from capstone.arm import (  # noqa: E402
        ARM_CC_AL,
        ARM_CC_INVALID,
        ARM_OP_IMM,
        ARM_OP_MEM,
        ARM_OP_REG,
    )
except ImportError as exc:  # pragma: no cover
    print(f"FATAL: Capstone is required for the second decoder: {exc}", file=sys.stderr)
    raise SystemExit(2)

VA_BASE = 0x40000000
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
SLICE_END = 0x40000000 + 0xE38400

S1 = 0x40E49190          # struct base loaded at 0x4000F4F8 (str at 0x4000F4E0 [S1+0x10])
S1_CB = S1 + 0x14        # 0x40E491A4, read by the blx at 0x4000F4F0
S2 = 0x4138E5C4          # struct base loaded at 0x4038D98C
S2_CB = S2 + 8           # 0x4138E5CC, read by both blx sites in 0x4038D764

SLOTS = {S1_CB: "S1+0x14", S2_CB: "S2+8"}

CHAIN = {
    0x400DFE10: "T-185 chain: host-entry / pump-side address",
    0x400DFD78: "T-185 chain: in-chain pool value 0x400DFE58",
    0x40207B60: "T-185 chain",
    0x400DEC84: "T-185 chain",
    0x40402574: "T-185 chain",
}

BLX_SITES = [
    (0x4000F4F0, S1_CB, "0x4000F458"),
    (0x4038D81C, S2_CB, "0x4038D764"),
    (0x4038D8F8, S2_CB, "0x4038D764"),
]

CLUSTERS = [(0x4000EF00, 0x4000F810), (0x4038D500, 0x4038E910)]

MAX_FN_BYTES = 0x600
MAX_STEPS = 60_000


# --------------------------------------------------------------------------- #
# artifact
# --------------------------------------------------------------------------- #
def load_image() -> bytes:
    sl = xhalf.load_slice("app")
    sl.verify()  # size + SHA-256; raises ArtifactError on mismatch
    if sl.sha256 != APP_SHA:
        print(f"FATAL: slice hash {sl.sha256} != pinned {APP_SHA}", file=sys.stderr)
        raise SystemExit(2)
    return sl.read(0, sl.size)


class Img:
    def __init__(self, data: bytes):
        self.data = data
        self.size = len(data)

    def word(self, va: int) -> int | None:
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


def is_branch_class(w: int) -> bool:
    return (w >> 27) & 1 == 1 and (w >> 25) & 7 == 5 and cond(w) != 0xF


def branch_target(va: int, w: int) -> int:
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return (va + 8 + (imm << 2)) & 0xFFFFFFFF


def is_bl(w: int) -> bool:
    return is_branch_class(w) and bool((w >> 24) & 1)


def is_bx_reg(w: int) -> bool:
    return (w & 0x0FFFFFF0) == 0x012FFF10


def is_blx_reg(w: int) -> bool:
    return (w & 0x0FFFFFF0) == 0x012FFF30


def is_ldr_literal(w: int) -> bool:
    """P=1 W=0 I=1 L=1 Rn=PC, any cond except 0xF."""
    if cond(w) == 0xF:
        return False
    if (w & 0x0C000000) != 0x04000000:  # bits 27:26 = 01
        return False
    if w & (1 << 25):  # I = 0 for immediate offset (literal form)
        return False
    if not (w & (1 << 24)):  # P = 1
        return False
    if w & (1 << 21):  # W = 0
        return False
    if not (w & (1 << 20)):  # L = 1
        return False
    if ((w >> 16) & 0xF) != 15:  # Rn = PC
        return False
    return True


def ldr_literal_addr(va: int, w: int) -> int:
    imm = w & 0xFFF
    if not (w & (1 << 23)):  # U
        imm = -imm
    return (va + 8 + imm) & 0xFFFFFFFF


def ldr_literal_rt(w: int) -> int:
    return (w >> 12) & 0xF


def is_push_lr(w: int) -> bool:
    # STMDB sp!, {..., lr}: cond 1110, 100 P=1 U=0 S=0 W=1 L=0 Rn=13
    return (w & 0xFFFF4000) == 0xE92D4000 and bool(w & (1 << 14))


def is_pop_pc(w: int) -> bool:
    return (w & 0xFFFF8000) == 0xE8BD8000


def is_terminator(w: int) -> bool:
    if is_branch_class(w) and not is_bl(w) and cond(w) != 0xF:
        # conditional B is not a terminator (falls through); treated by the CFG
        return cond(w) == 0xE
    if is_bx_reg(w):
        return cond(w) == 0xE
    if is_pop_pc(w):
        return True
    return False


# --------------------------------------------------------------------------- #
# Capstone decoder
# --------------------------------------------------------------------------- #
class Decoder:
    def __init__(self, img: Img):
        self.img = img
        self.md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
        self.md.detail = True

    def one(self, va: int):
        w = self.img.word(va)
        if w is None:
            return None
        for ins in self.md.disasm(struct.pack("<I", w), va):
            return ins
        return None

    def insns(self, start: int, end: int):
        data = self.img.data
        off = start - VA_BASE
        if off < 0 or off >= self.img.size:
            return
        end = min(end, SLICE_END)
        for ins in self.md.disasm(data[off : off + (end - start)], start):
            yield ins

    def reg(self, ins, name: str) -> int | None:
        for op in ins.operands:
            if op.type == ARM_OP_REG and ins.reg_name(op.reg) == name:
                return op.reg
        return None


# --------------------------------------------------------------------------- #
# function index
# --------------------------------------------------------------------------- #
class Index:
    def __init__(self):
        import json

        raw = (REPO / "research" / "tooling" / "firmware-2.00-app-index.json").read_bytes()
        import hashlib

        self.sha = hashlib.sha256(raw).hexdigest()
        doc = json.loads(raw)
        self.recs = sorted(doc["functions"], key=lambda r: r["va"])
        self.starts = [r["va"] for r in self.recs]

    def containing(self, va: int):
        import bisect

        i = bisect.bisect_right(self.starts, va) - 1
        if i >= 0:
            r = self.recs[i]
            if r["va"] <= va < r["va"] + r.get("size", 0):
                return r
        return None


# --------------------------------------------------------------------------- #
# abstract interpreter
# --------------------------------------------------------------------------- #
TOP = None

REGS = [f"r{i}" for i in range(13)] + ["sp", "lr", "pc"]
R = {n: i for i, n in enumerate(REGS)}


def merge(a, b):
    return a if a == b else TOP


@dataclass
class State:
    regs: tuple
    sp: int
    stack: tuple  # sorted tuple of (sp_offset, value)

    def to_key(self):
        return (self.regs, self.sp, self.stack)

    def with_regs(self, regs):
        return State(tuple(regs), self.sp, self.stack)

    def get(self, i):
        return self.regs[i]

    def set(self, i, v):
        r = list(self.regs)
        r[i] = v
        return State(tuple(r), self.sp, self.stack)

    def stack_get(self, off):
        for o, v in self.stack:
            if o == off:
                return v
        return TOP

    def stack_set(self, off, v):
        d = {o: x for o, x in self.stack}
        d[off] = v
        return State(self.regs, self.sp, tuple(sorted(d.items())))


def merge_state(s1: State | None, s2: State | None) -> State:
    if s1 is None:
        return s2
    if s2 is None:
        return s1
    regs = tuple(merge(a, b) for a, b in zip(s1.regs, s2.regs))
    if s1.sp != s2.sp:
        # different stack heights on merge is only possible across an unbalanced
        # path; collapse to TOP stack.
        return State(regs, s1.sp, ())
    keys = {o for o, _ in s1.stack} | {o for o, _ in s2.stack}
    stack = tuple(sorted((o, merge(s1.stack_get(o), s2.stack_get(o))) for o in keys))
    return State(regs, s1.sp, stack)


def rot_right(v: int, n: int) -> int:
    v &= 0xFFFFFFFF
    n &= 31
    return ((v >> n) | (v << (32 - n))) & 0xFFFFFFFF if n else v


def decode_imm_shift(w: int) -> int | None:
    """ARM modified-immediate expansion for data-processing instructions."""
    imm8 = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    return rot_right(imm8, rot)


class Interp:
    """Bounded constant-propagation interpreter over one function/block.

    Value domain: a 32-bit int or TOP.  Only values the interpreter itself computes
    are propagated; entry registers are TOP.  Stores are reported whenever the base
    register is a known constant.
    """

    def __init__(self, img: Img, dec: Decoder, index: Index, verbose=False):
        self.img = img
        self.dec = dec
        self.index = index
        self.verbose = verbose
        self.stores = []  # (site, ea, mnemonic, value, fn)
        self.loads = []   # (site, ea, mnemonic, value, fn)
        self.bl_calls = []  # (site, target, state, fn)
        self.computed_base_stores = []  # (site, base_name, base_value, mnemonic)
        self.pointer_escapes = []  # (site, value, kind)

    # -- one instruction ---------------------------------------------------- #
    def step(self, ins, st: State):
        w = ins.bytes
        m = ins.mnemonic
        cond_ok = ins.cc in (ARM_CC_AL, ARM_CC_INVALID)

        def apply(fn):
            new = fn(st)
            if cond_ok:
                return new
            return merge_state(st, new)

        # pc-relative literal load (all widths)
        if m in ("ldr", "ldrb", "ldrh", "ldrsb", "ldrsh") and len(ins.operands) >= 2:
            mem = ins.operands[1]
            if mem.type == ARM_OP_MEM and ins.reg_name(mem.mem.base) == "pc":
                raw = self.img.word(ins.address)
                # raw-word cross-check: this must be a P=1,W=0 LDR-literal form
                if raw is not None and is_ldr_literal(raw):
                    ea = ldr_literal_addr(ins.address, raw)
                    rt = ldr_literal_rt(raw)
                    dst_name = ins.reg_name(ins.operands[0].reg) if ins.operands[0].type == ARM_OP_REG else None
                    dst = R.get(dst_name) if dst_name else None
                    if dst is not None:
                        val = TOP
                        if self.img.in_slice(ea):
                            if m == "ldr":
                                val = self.img.word(ea)
                            elif m == "ldrsh":
                                val = struct.unpack_from("<h", self.img.data, ea - VA_BASE)[0] & 0xFFFFFFFF
                            elif m in ("ldrb",):
                                val = self.img.data[ea - VA_BASE]
                            elif m in ("ldrh",):
                                val = struct.unpack_from("<H", self.img.data, ea - VA_BASE)[0]
                        self.loads.append((ins.address, ea, m, val, None))
                        return apply(lambda s: s.set(dst, val))

        # LDM / STM
        if m.startswith("ldm") and len(ins.operands) >= 2:
            return apply(lambda s: self._ldm(ins, s))
        if m.startswith("stm") or m == "push":
            return st

        # register base load/store
        if len(ins.operands) >= 2 and ins.operands[1].type == ARM_OP_MEM:
            mem = ins.operands[1]
            base_name = ins.reg_name(mem.mem.base) if mem.mem.base else None
            idx_name = ins.reg_name(mem.mem.index) if mem.mem.index else None
            if base_name in R:
                if m.startswith("str"):
                    return self._store(ins, st, mem, base_name, idx_name, m)
                if m.startswith("ldr"):
                    return self._load(ins, st, mem, base_name, idx_name, m)
        # generic data-processing / move
        return apply(lambda s: self._write(ins, s))

    def _shifted(self, op, v):
        try:
            sh = op.shift
        except AttributeError:
            return v
        typ = getattr(sh, "type", None)
        amt = getattr(sh, "value", 0) or 0
        if v is TOP or not typ:
            return v
        amt &= 0xFF
        name = typ.name if hasattr(typ, "name") else str(typ)
        if "LSL" in name:
            return (v << amt) & 0xFFFFFFFF if amt < 32 else 0
        if "LSR" in name:
            return (v >> amt) if amt < 32 else 0
        if "ASR" in name:
            return (v >> amt) if amt < 32 else (0xFFFFFFFF if v & 0x80000000 else 0)
        if "ROR" in name:
            return rot_right(v, amt)
        if "RRX" in name:
            return ((v >> 1) | (0x80000000 if v & 1 else 0)) & 0xFFFFFFFF
        return v

    def _ea(self, ins, st: State, mem, base_name: str, idx_name: str | None):
        if base_name not in R:
            return None
        base = st.get(R[base_name])
        if base is TOP:
            return None
        disp = mem.mem.disp
        ea = (base + disp) & 0xFFFFFFFF
        if idx_name in R:
            iv = st.get(R[idx_name])
            if iv is TOP:
                return None
            try:
                iv = self._shifted(mem, iv)
            except Exception:
                pass
            ea = (ea + iv) & 0xFFFFFFFF
        return ea

    def _store(self, ins, st, mem, base_name, idx_name, m):
        ea = self._ea(ins, st, mem, base_name, idx_name)
        if ea is None:
            basev = st.get(R[base_name]) if base_name in R else TOP
            if basev in (S1, S2):
                self.computed_base_stores.append((ins.address, base_name, basev, m))
            return st
        val = TOP
        if ins.operands[0].type == ARM_OP_REG:
            rn = ins.reg_name(ins.operands[0].reg)
            if rn in R:
                val = st.get(R[rn])
        if ea in SLOTS:
            self.stores.append((ins.address, ea, m, val, None))
        if val in (S1, S2):
            self.pointer_escapes.append((ins.address, val, f"{m} stores the base"))
        return st

    def _load(self, ins, st, mem, base_name, idx_name, m):
        dst_name = ins.reg_name(ins.operands[0].reg) if ins.operands[0].type == ARM_OP_REG else None
        dst = R.get(dst_name) if dst_name else None
        if dst is None:
            return st
        ea = self._ea(ins, st, mem, base_name, idx_name)
        if ea is None:
            return st.set(dst, TOP)
        val = TOP
        if self.img.in_slice(ea):
            if m == "ldr":
                val = self.img.word(ea)
            elif m == "ldrb":
                val = self.img.data[ea - VA_BASE]
            elif m == "ldrh":
                val = struct.unpack_from("<H", self.img.data, ea - VA_BASE)[0]
        if ea in SLOTS:
            self.loads.append((ins.address, ea, m, val, None))
        return State(st.regs, st.sp, st.stack).set(dst, val)

    def _ldm(self, ins, st: State):
        if not ins.operands:
            return st
        bop = ins.operands[0]
        if bop.type != ARM_OP_REG:
            return st
        bname = ins.reg_name(bop.reg)
        base = st.get(R[bname]) if bname in R else TOP
        if bname == "sp":
            return st
        for i, op in enumerate(ins.operands[1:]):
            if op.type != ARM_OP_REG:
                continue
            rn = ins.reg_name(op.reg)
            if rn not in R:
                continue
            val = TOP
            if base is not TOP:
                ea = (base + 4 * i) & 0xFFFFFFFF
                if self.img.in_slice(ea):
                    val = self.img.word(ea)
            st = st.set(R[rn], val)
        return st

    def _write(self, ins, st: State):
        """Conservative single-destination data-processing model."""
        ops = ins.operands
        m = ins.mnemonic
        if m in ("nop", "cmp", "cmn", "tst", "teq", "bx", "blx", "b", "bl", "svc", "udf"):
            return st
        if not ops or ops[0].type != ARM_OP_REG:
            return st
        dst = ops[0].reg
        dname = ins.reg_name(dst)
        if dname not in R:
            return st
        di = R[dname]

        def regval(op):
            if op.type == ARM_OP_REG:
                rn = ins.reg_name(op.reg)
                v = st.get(R[rn]) if rn in R else TOP
                return self._shifted(op, v)
            if op.type == ARM_OP_IMM:
                return op.imm & 0xFFFFFFFF
            return TOP

        if m in ("push",):
            # handled by CFG stack model below; here only destination guard
            return st
        if m in ("mov", "movw", "mvn"):
            v = regval(ops[1]) if len(ops) > 1 else TOP
            if m == "mvn" and v is not TOP:
                v = (~v) & 0xFFFFFFFF
            if m == "movw" and v is not TOP:
                v = v & 0xFFFF
            return st.set(di, v)
        if m == "movt" and len(ops) > 1:
            v = regval(ops[1])
            old = st.get(di)
            if v is not TOP and old is not TOP:
                v = ((old & 0xFFFF) | ((v & 0xFFFF) << 16)) & 0xFFFFFFFF
            else:
                v = TOP
            return st.set(di, v)
        if m in ("add", "sub") and len(ops) >= 3 and ops[1].type == ARM_OP_REG \
                and ins.reg_name(ops[1].reg) == "pc" and ops[2].type == ARM_OP_IMM:
            imm = ops[2].imm & 0xFFFFFFFF
            v = (ins.address + 8 + imm) if m == "add" else (ins.address + 8 - imm)
            return st.set(di, v & 0xFFFFFFFF)
        if m == "adr" and len(ops) >= 2 and ops[1].type == ARM_OP_IMM:
            return st.set(di, (ins.address + 8 + ops[1].imm) & 0xFFFFFFFF)
        if m in ("add", "sub", "rsb", "and", "orr", "eor", "bic"):
            if len(ops) < 3:
                return st.set(di, TOP)
            a = regval(ops[1])
            b = regval(ops[2])
            if a is TOP or b is TOP:
                return st.set(di, TOP)
            if m == "add":
                v = (a + b) & 0xFFFFFFFF
            elif m == "sub":
                v = (a - b) & 0xFFFFFFFF
            elif m == "rsb":
                v = (b - a) & 0xFFFFFFFF
            elif m == "and":
                v = a & b
            elif m == "orr":
                v = a | b
            elif m == "eor":
                v = a ^ b
            else:
                v = a & ~b & 0xFFFFFFFF
            return st.set(di, v)
        if m in ("lsl", "lsr", "asr", "ror", "rrx"):
            a = regval(ops[1]) if len(ops) > 1 else TOP
            b = regval(ops[2]) if len(ops) > 2 else TOP
            if a is TOP or b is TOP:
                return st.set(di, TOP)
            b &= 0xFF
            if m == "lsl":
                v = (a << b) & 0xFFFFFFFF if b < 32 else 0
            elif m == "lsr":
                v = (a >> b) if b < 32 else 0
            elif m == "asr":
                v = (a >> b) if b < 32 else (0xFFFFFFFF if a & 0x80000000 else 0)
            elif m == "ror":
                v = rot_right(a, b)
            else:
                v = ((a >> 1) | (0x80000000 if a & 1 else 0)) & 0xFFFFFFFF
            return st.set(di, v)
        if m in ("adr",):
            v = regval(ops[1]) if len(ops) > 1 else TOP
            if v is not TOP:
                v = (v + 8) & 0xFFFFFFFF  # approximate; Capstone prints resolved adr
            return st.set(di, TOP)
        # any other instruction that writes rd: poison it (safe direction)
        return st.set(di, TOP)

    # -- run one bounded function ------------------------------------------ #
    def run(self, entry: int, end: int, label: str, seeds=None):
        """Worklist CFG interpretation in [entry,end)."""
        work = [(entry, State(tuple([TOP] * len(REGS)), 0, ()))]
        for s in seeds or []:
            work.append((s, State(tuple([TOP] * len(REGS)), 0, ())))
        seen = {}
        steps = 0
        while work:
            va, st = work.pop()
            if va < entry or va >= min(end, entry + MAX_FN_BYTES) or not self.img.in_slice(va):
                continue
            prev = seen.get(va)
            if prev is not None:
                merged = merge_state(prev, st)
                if merged.to_key() == prev.to_key():
                    continue
                seen[va] = merged
                st = merged
            else:
                seen[va] = st
            ins = self.dec.one(va)
            if ins is None:
                continue
            steps += 1
            if steps > MAX_STEPS:
                break
            w = self.img.word(va) or 0
            nxt = va + 4

            # stack / push / pop bookkeeping before generic step
            if ins.mnemonic == "push":
                reglist = w & 0xFFFF
                n = bin(reglist).count("1")
                st2 = State(st.regs, st.sp - 4 * n, st.stack)
                # store each register in order (lowest offset first)
                off = st.sp - 4 * n
                regs = []
                for i in range(16):
                    if reglist & (1 << i):
                        regs.append(i)
                for i, ri in enumerate(regs):
                    rn = REGS[ri] if ri < len(REGS) else None
                    v = st.get(ri) if rn else TOP
                    st2 = st2.stack_set(off + 4 * i, v)
                st = st2
                if nxt < end:
                    work.append((nxt, st))
                continue
            if ins.mnemonic == "pop":
                reglist = w & 0xFFFF
                n = bin(reglist).count("1")
                regs = [i for i in range(16) if reglist & (1 << i)]
                st2 = State(st.regs, st.sp + 4 * n, st.stack)
                for i, ri in enumerate(regs):
                    if ri < len(REGS):
                        st2 = st2.set(ri, st.stack_get(st.sp + 4 * i))
                st = st2
                if reglist & (1 << 15):
                    continue  # pc loaded: path ends
                if nxt < end:
                    work.append((nxt, st))
                continue
            if ins.mnemonic in ("sub", "add") and len(ins.operands) >= 3 and \
                    ins.operands[0].type == ARM_OP_REG and ins.reg_name(ins.operands[0].reg) == "sp":
                imm = ins.operands[2].imm if ins.operands[2].type == ARM_OP_IMM else None
                if imm is not None:
                    delta = imm if ins.mnemonic == "add" else -imm
                    st = State(st.regs, st.sp + delta, st.stack)
                else:
                    st = State(st.regs, st.sp, st.stack)

            new_st = self.step(ins, st)
            if new_st is not None:
                st = new_st

            # control flow
            if is_branch_class(w):
                tgt = branch_target(va, w)
                if is_bl(w):
                    # record call with current r0..r3
                    self.bl_calls.append((va, tgt, st, label))
                    for rr in ("r0", "r1", "r2", "r3"):
                        if st.get(R[rr]) in (S1, S2):
                            self.pointer_escapes.append((va, st.get(R[rr]), f"{rr} passed to {tgt:#x}"))
                    # calls clobber r0-r3, r12, lr
                    st2 = st
                    for rr in ("r0", "r1", "r2", "r3", "r12", "lr"):
                        st2 = st2.set(R[rr], TOP)
                    if nxt < end:
                        work.append((nxt, st2))
                elif cond(w) == 0xE:
                    if tgt < end:
                        work.append((tgt, st))
                else:
                    if tgt < end:
                        work.append((tgt, st))
                    if nxt < end:
                        work.append((nxt, st))
                continue
            if is_bx_reg(w) or is_blx_reg(w):
                if is_blx_reg(w):
                    if nxt < end:
                        work.append((nxt, st))
                continue
            if w in (0xE12FFF1E,):  # bx lr
                continue
            if nxt < end:
                work.append((nxt, st))
        return seen


# --------------------------------------------------------------------------- #
# census helpers
# --------------------------------------------------------------------------- #
def ldr_literal_sites(img: Img, dec: Decoder, want_values):
    """All (site, pool_va, value, dst) whose pool word is in want_values."""
    out = []
    for va in range(VA_BASE, SLICE_END, 4):
        w = img.word(va)
        if w is None or not is_ldr_literal(w):
            continue
        ea = ldr_literal_addr(va, w)
        if not img.in_slice(ea):
            continue
        val = img.word(ea)
        if val in want_values:
            out.append((va, ea, val, ldr_literal_rt(w), w))
    # Capstone cross-check
    checked = 0
    for site, pool, val, rt, w in out:
        ins = dec.one(site)
        if ins is None or ins.mnemonic != "ldr":
            raise SystemExit(f"CONTROL FAIL: raw LDR-literal at {site:#x} not decoded by Capstone")
        mem = ins.operands[1]
        if mem.type != ARM_OP_MEM or ins.reg_name(mem.mem.base) != "pc":
            raise SystemExit(f"CONTROL FAIL: Capstone disagrees at {site:#x}")
        if (site + 8 + mem.mem.disp) & 0xFFFFFFFF != pool:
            raise SystemExit(f"CONTROL FAIL: pool address mismatch at {site:#x}")
        checked += 1
    return out, checked


def block_start(img: Img, dec: Decoder, site: int, lo: int) -> int:
    """Nearest plausible block start at or before `site`, bounded by `lo`.

    A literal-pool word immediately before the site is the strongest signal: the
    compiler emits pools between functions, so the site is the block start.
    """
    va = site
    while va - 4 >= lo:
        prev = img.word(va - 4)
        if prev is None:
            break
        if prev in (S1, S2):
            return va
        if is_terminator(prev) or is_push_lr(prev):
            return va
        va -= 4
    return max(va, lo)


def classify(value):
    if value is TOP:
        return "UNRESOLVED (runtime value)"
    if value in CHAIN:
        return f"CHAIN TARGET {value:#010x}"
    if value in (S1, S2):
        return "struct base, not a target"
    if S1 <= value < S1 + 0x40 or S2 <= value < S2 + 0x40:
        return "field of S1/S2, not a code target"
    if VA_BASE <= value < SLICE_END:
        return f"in-image address {value:#010x}"
    return f"constant {value:#010x}"


# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #
def main(argv):
    verbose = "-v" in argv or "--verbose" in argv
    data = load_image()
    img = Img(data)
    dec = Decoder(img)
    index = Index()

    ok = True
    controls = []

    def ctl(name, got, want):
        nonlocal ok
        good = got == want
        controls.append((name, got, want, good))
        if not good:
            ok = False

    print("T-192  blx-reg edge resolution  (APP slice hash verified)")
    print(f"  slice sha256 {APP_SHA}")
    print(f"  index sha256 {index.sha}")

    # --- a: pool words ----------------------------------------------------- #
    ctl("a S1 pool word @0x4000F4F8", img.word(0x4000F4F8), S1)
    ctl("a S2 pool word @0x4038D98C", img.word(0x4038D98C), S2)
    print(f"  slice end VA {SLICE_END:#010x}; S1 {S1:#010x}; S2 {S2:#010x}"
          f" -> {'RAM (beyond slice)' if S1 > SLICE_END else 'in slice'}")

    # --- d: LDR-literal census -------------------------------------------- #
    sites, checked = ldr_literal_sites(img, dec, {S1, S2})
    print(f"  LDR-literal sites naming S1/S2: {len(sites)} "
          f"(Capstone raw-mask cross-check on {checked})")
    for s in sites:
        print(f"    site {s[0]:#010x} -> pool {s[1]:#010x} = {s[2]:#010x}  dst r{s[3]}")
    ctl("d raw-mask vs Capstone agreement", checked, len(sites))

    # --- b/c/e/f: interpret the base users -------------------------------- #
    writers = defaultdict(list)
    all_stores = []
    computed_base_stores = []
    escapes = []
    for site, pool_va, val, rt, raw in sites:
        rec = index.containing(site)
        if rec:
            entry, end, label = rec["va"], rec["va"] + rec.get("size", 0x100), f"idx:{rec['va']:#x}"
        else:
            lo = max(VA_BASE, site - 0x200)
            entry = block_start(img, dec, site, lo)
            end = min(SLICE_END, site + 0x100)
            label = f"blk:{entry:#x}"
        it = Interp(img, dec, index, verbose)
        it.run(entry, max(end, site + 8), label)
        for st in it.stores:
            all_stores.append((st[0], st[1], st[2], st[3], label))
            if st[1] in SLOTS:
                writers[st[1]].append((st[0], st[2], st[3], label))
        computed_base_stores.extend(it.computed_base_stores)
        escapes.extend(it.pointer_escapes)

    # De-duplicate (same site may be reached from several seeds)
    w1 = sorted({w[0]: w for w in writers.get(S1_CB, [])}.values())
    w2 = sorted({w[0]: w for w in writers.get(S2_CB, [])}.values())
    print(f"  writers of S1+0x14 ({S1_CB:#010x}): {[(hex(s), m, classify(v), lbl) for s,m,v,lbl in w1]}")
    print(f"  writers of S2+8   ({S2_CB:#010x}): {[(hex(s), m, classify(v), lbl) for s,m,v,lbl in w2]}")
    print(f"  stores with base S1/S2 but computed (unknown) EA: {[(hex(a), b, classify(v)) for a, b, v, _ in computed_base_stores]}")
    print(f"  pointer escapes (S1/S2 stored or passed as argument): "
          f"{[(hex(a), classify(v), k) for a, v, k in sorted(set(escapes))]}")
    ctl("b found S1+0x14 writer 0x4000F5AC", any(s == 0x4000F5AC for s, _, _, _ in w1), True)
    ctl("c found S2+8 writer 0x4038E0E8", any(s == 0x4038E0E8 for s, _, _, _ in w2), True)

    # e: the reads themselves
    it = Interp(img, dec, index)
    it.run(0x4000F458, 0x4000F4F8, "F458")
    r1 = [(s, ea, m, v) for s, ea, m, v, _ in it.loads if ea == S1_CB]
    ctl("e 0x4000F4DC reads S1+0x14", any(s == 0x4000F4DC for s, *_ in r1), True)
    it2 = Interp(img, dec, index)
    it2.run(0x4038D764, 0x4038D98C, "D764")
    r2 = [(s, ea, m, v) for s, ea, m, v, _ in it2.loads if ea == S2_CB]
    ctl("e 0x4038D8E8 reads S2+8", any(s == 0x4038D8E8 for s, *_ in r2), True)

    # f: a different field is not a slot write
    ctl("f S1+0x10 not classified as slot", S1 + 0x10 not in SLOTS, True)

    # --- g: chain classification ----------------------------------------- #
    ctl("g five chain addresses distinct", len(set(CHAIN)), 5)
    ctl("g 0x40071D44 not a chain address", 0x40071D44 in CHAIN, False)

    # --- h: setter caller ------------------------------------------------ #
    setter = 0x4000F5A8
    call_sites = []
    for va in range(VA_BASE, SLICE_END, 4):
        w = img.word(va)
        if w is None or not is_branch_class(w):
            continue
        if branch_target(va, w) == setter:
            call_sites.append((va, "BL" if is_bl(w) else "B"))
    print(f"  direct B/BL sites -> setter {setter:#x}: {[(hex(a), k) for a, k in call_sites]}")
    arg_values = []
    for cs, kind in call_sites:
        rec = index.containing(cs)
        if rec:
            entry, end = rec["va"], rec["va"] + rec.get("size", 0x100)
        else:
            entry = block_start(img, dec, cs, max(VA_BASE, cs - 0x100))
            end = cs + 8
        it = Interp(img, dec, index)
        it.run(entry, max(end, cs + 8), f"setter-caller:{entry:#x}")
        # find r0 at the call site by re-running and reading the state at cs
        # (the interpreter records calls with the pre-call state)
        vals = [c[2].get(R["r0"]) for c in it.bl_calls if c[0] == cs]
        if vals:
            arg_values.append((cs, vals[-1]))
    print(f"  setter argument r0 at call sites: {[(hex(a), classify(v) if v is not TOP else 'TOP') for a, v in arg_values]}")
    ctl("h setter caller resolves r0 = 0x40071D44", any(v == 0x40071D44 for _, v in arg_values), True)

    # --- i: message-id 0x200 branch -------------------------------------- #
    wcmp = img.word(0x4038DE3C)
    wbeq = img.word(0x4038DE40)
    ctl("i 0x4038DE3C is cmp r2,#0x200", wcmp, 0xE3520C02)
    tgt = branch_target(0x4038DE40, wbeq) if wbeq and is_branch_class(wbeq) else None
    ctl("i 0x4038DE40 beq -> 0x4038E0E0", tgt, 0x4038E0E0)
    # and the writer block
    ctl("i writer reads payload word [r3]", img.word(0x4038E0E0), 0xE5931000)
    ctl("i writer loads S2 base", img.word(0x4038E0E4), 0xE59F211C)
    ctl("i dispatcher loads ID from [sp+0x20]", img.word(0x4038DDB8), 0xE59D2020)
    ctl("i dispatcher sets payload ptr = sp+0x24", img.word(0x4038DDC0), 0xE28D3024)
    # the only in-slice producer of ID 0x200
    ctl("i producer 0x405E67CC passes r1 = 0x405E6688", img.word(0x405E67D8), 0x405E6688)
    ctl("i [0x405E6688] = instruction word", img.word(0x405E6688), 0xE92D4038)

    # --- site-level provenance ------------------------------------------- #
    print("\n  per-site provenance")
    prov = {
        0x4000F4F0: (
            "0x4000F458: push; r4=[0x4000F4F8]=S1; ...; 0x4000F4D4 r2=[0x4000F4F8]=S1; "
            "0x4000F4DC r3=[S1+0x14]; cmp r3,#0; 0x4000F4F0 blx r3"
        ),
        0x4038D81C: (
            "0x4038D764 r4==1 path: r5=[0x4038D98C]=S2; ldrb [S2+4]; ...; "
            "0x4038D808 r3=[0x4038D98C]=S2; 0x4038D80C r3=[S2+8]; cmp r3,#0; "
            "mov r0,#1; 0x4038D81C blx r3"
        ),
        0x4038D8F8: (
            "0x4038D764 r4==0 path: r5=[0x4038D98C]=S2; ...; 0x4038D8E8 r3=[S2+8]; "
            "cmp r3,#0; mov r0,r6; 0x4038D8F8 blx r3"
        ),
    }
    for site, slot, fn in BLX_SITES:
        print(f"    {site:#010x} in {fn}  slot {SLOTS[slot]}  {prov[site]}")

    # --- caller argument census (entry states of the containing functions) -- #
    print("\n  caller entry states (r0 at direct call sites, indexed callers only)")
    for target, note in [
        (0x4000F458, "r0 is the priority/select argument; it feeds r5 only"),
        (0x4038D764, "r0==1 selects the 0x4038D81C path; r0==0 selects 0x4038D8F8"),
    ]:
        vals = []
        for va in range(VA_BASE, SLICE_END, 4):
            w = img.word(va)
            if w is None or not is_branch_class(w) or not is_bl(w):
                continue
            if branch_target(va, w) != target:
                continue
            rec = index.containing(va)
            if not rec or rec.get("size", 0) > 0x900:
                vals.append((va, "unindexed/large"))
                continue
            it = Interp(img, dec, index)
            it.run(rec["va"], rec["va"] + rec["size"], f"caller:{rec['va']:#x}")
            got = [c[2].get(R["r0"]) for c in it.bl_calls if c[0] == va]
            vals.append((va, classify(got[-1]) if got else "unreached"))
        consts = {}
        for _, v in vals:
            consts[v] = consts.get(v, 0) + 1
        print(f"    -> {target:#x}: {note}")
        print(f"       {len(vals)} BL sites; r0 classes {consts}")

    # --- dispatcher (ID source) call-site census -------------------------- #
    dsite = 0x4038DDB0
    dsites = []
    for va in range(VA_BASE, SLICE_END, 4):
        w = img.word(va)
        if w is None or not is_branch_class(w):
            continue
        if branch_target(va, w) == dsite:
            dsites.append(va)
    dclasses = {}
    dconst200 = []
    for va in dsites:
        rec = index.containing(va)
        if not rec or rec.get("size", 0) > 0x900:
            dclasses["unindexed/large"] = dclasses.get("unindexed/large", 0) + 1
            continue
        it = Interp(img, dec, index)
        it.run(rec["va"], rec["va"] + rec["size"], f"disp-caller:{rec['va']:#x}")
        got = [c[2].get(R["r0"]) for c in it.bl_calls if c[0] == va]
        if not got:
            dclasses["unreached"] = dclasses.get("unreached", 0) + 1
            continue
        v = got[-1]
        if v is TOP:
            dclasses["TOP"] = dclasses.get("TOP", 0) + 1
        else:
            k = f"const {v:#x}"
            dclasses[k] = dclasses.get(k, 0) + 1
            if v == 0x200:
                dconst200.append(va)
    print(f"\n  dispatcher {dsite:#x} call sites: {len(dsites)}; r0 classes {dclasses}")
    print(f"  sites statically passing ID 0x200: {[hex(a) for a in dconst200]}")

    # --- j: exact instruction words and PC arithmetic --------------------- #
    j_words = [
        (0x4000F4D4, 0xE59F201C),  # ldr r2,[pc,#0x1c]
        (0x4000F4DC, 0xE5923014),  # ldr r3,[r2,#0x14]
        (0x4000F4F0, 0xE12FFF33),  # blx r3
        (0x4038D808, 0xE59F317C),  # ldr r3,[pc,#0x17c]
        (0x4038D80C, 0xE5933008),  # ldr r3,[r3,#8]
        (0x4038D81C, 0xE12FFF33),  # blx r3
        (0x4038D87C, 0xE59F5108),  # ldr r5,[pc,#0x108]
        (0x4038D8E8, 0xE5953008),  # ldr r3,[r5,#8]
        (0x4038D8F8, 0xE12FFF33),  # blx r3
    ]
    for va, want in j_words:
        ctl(f"j word {va:#x}", img.word(va), want)
    for ctl_name, got, want in [
        ("j 0x4000F4D4 PC+8+0x1c", 0x4000F4D4 + 8 + 0x1C, 0x4000F4F8),
        ("j 0x4038D808 PC+8+0x17c", 0x4038D808 + 8 + 0x17C, 0x4038D98C),
        ("j 0x4038D87C PC+8+0x108", 0x4038D87C + 8 + 0x108, 0x4038D98C),
        ("j 0x4038D9A8 PC+8+0xe8", 0x4038D9A8 + 8 + 0xE8, 0x4038DA98),
    ]:
        ctl(ctl_name, got, want)

    # --- verdict ---------------------------------------------------------- #
    print("\n  verdict")
    s1_writer_sites = {s for s, _, _, _ in w1}
    s1_args = {v for _, v in arg_values if v is not TOP}
    s1_resolved = (s1_writer_sites == {0x4000F5AC} and len(call_sites) == 1
                   and s1_args == {0x40071D44})
    s2_static = bool(w2) and all(v is TOP for _, _, v, _ in w2)
    if s1_resolved:
        print("    edge 0x4000F4F0: PASS-off-chain  the only static writer (0x4000F5AC in "
              "the setter 0x4000F5A8) receives 0x40071D44 from its only BL caller "
              "(0x40071DE0); in-image code, not a chain address")
    else:
        print("    edge 0x4000F4F0: INCONCLUSIVE")
    if s2_static:
        print("    edges 0x4038D81C / 0x4038D8F8: INCONCLUSIVE  the only static writer "
              "0x4038E0E8 copies the first payload word of message ID 0x200; the value is "
              "runtime message data, not a static image constant.")
        print("      Note: the only in-slice producer of ID 0x200 (0x405E67CC) passes "
              "r1=0x405E6688, a function entry; [0x405E6688]=0xE92D4038 (an instruction "
              "word).  That path therefore does not install a plausible callback, let alone "
              "a chain address; other producers (indirect calls, other images/IPC) are the "
              "named residual.")
    else:
        print("    edges 0x4038D81C / 0x4038D8F8: review writers")
    print("    overall fork: INCONCLUSIVE (two of three edges are runtime-data-driven); "
          "no two-hop static closure is warranted for a runtime target")

    print("\n  controls")
    for name, got, want, good in controls:
        print(f"    [{'PASS' if good else 'FAIL'}] {name}: got {got!r} want {want!r}")
    print(f"\n  {sum(1 for c in controls if c[3])} PASS, "
          f"{sum(1 for c in controls if not c[3])} FAIL")
    return 0 if ok else 3


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
