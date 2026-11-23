#!/usr/bin/env python3
"""T-190 — one-hop callee closure of the mount-arm / startup blocks, base+const check.

Question (T-190 / Linear XHF-343).  T-186 (`a90a154`) closed the mount-arm
regions R1/R2 and the startup closure C1..C7: R1 has zero stores, the closure's
30 stores are all resolved off-chain, and slice-wide no static form materialises
any of the five chain targets.  Its only named residual (N3) is: the *shared
callees* of R1's calls and of C1/C3/C7 were never censused for a same-basic-block
base+const construction of a chain address.

This script does two things:

(a) runs the CFG-aware abstract interpreter over the one-hop callee closure of
    R1 [0x4001CDA8,0x4001CDFC) and C1 [0x4040771C,0x40407770),
    C3 [0x4006A0E4,0x4006A194), C7 [0x40407398,0x40407694), with UNKNOWN entry
    states (all 16 registers TOP).  Every reachable store is recorded with its
    effective address and value set and resolved against the five targets;

(b) re-derives a slice-wide base+const co-occurrence candidate set and filters
    it by same-basic-block dominance: a materialisation M of base B and an
    ADD/SUB/RSB site A whose result is B (+/-) const == target must be in the
    same straight-line block, with M the nearest defining write of the base
    register and no intervening call clobber.

Positive controls are re-demonstrated (a real base+const add, a real store
address, the synthetic 0x400DF000+0xE10 -> 0x400DFE10 construction, MOVW/MOVT,
a non-target control, a separated MOVW/MOVT pair, a real store inside the
closure, and same-block positive/negative pairs) so that a zero result is not a
silent "no".

Deterministic, bounded, read-only.  Imports the shared hash-pinned ``xhalf``
slice (fails closed on hash/size mismatch).  Capstone 5.0.7 is a second decoder
and operand source; every load-bearing word and every branch target is
re-derived from raw bytes with independent masks.  Writes nothing.

Run::

    python3 scripts/disassembly/t190_callee_closure_baseconst.py
    python3 scripts/disassembly/t190_callee_closure_baseconst.py -v

Exit 0 = every check passed; 1 = at least one FAIL; 2 = artifact failure.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import struct
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ANALYSIS_DIR = os.path.normpath(os.path.join(SCRIPT_DIR, "..", "analysis"))
if ANALYSIS_DIR not in sys.path:
    sys.path.insert(0, ANALYSIS_DIR)

import xhalf  # noqa: E402

try:
    import capstone
    from capstone import (
        Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN, CS_GRP_JUMP,
    )
    from capstone.arm import (
        ARM_OP_REG, ARM_OP_IMM, ARM_OP_MEM,
        ARM_REG_R0, ARM_REG_PC, ARM_REG_SP, ARM_REG_LR, ARM_REG_R12,
        ARM_CC_AL, ARM_SFT_LSL, ARM_SFT_LSR, ARM_SFT_ASR, ARM_SFT_ROR,
    )
except Exception:  # pragma: no cover
    Cs = None
    capstone = None

EXPECTED_SLICE_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
EXPECTED_INDEX_SHA256 = "323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5"
CONTAINER_BASE = 0x8FE3D20
VA_BASE = 0x40000000
SLICE_SIZE = 14_910_464

# --- the four chain addresses (T-185) + the queue-1 pump -------------------
LAUNCHER = 0x400DFE10
HOST_ENTRY = 0x400DFD78
STUB = 0x40207B60
APP_MAIN = 0x400DEC84
PUMP = 0x40402574

TARGETS = {
    LAUNCHER: "launcher 0x400DFE10",
    HOST_ENTRY: "host thread entry 0x400DFD78",
    STUB: "stub 0x40207B60",
    APP_MAIN: "App_Main 0x400DEC84",
    PUMP: "queue-1 pump 0x40402574",
}

# --- the input blocks whose callees are followed (T-186 extents) -----------
INPUT_BLOCKS = [
    (0x4001CDA8, 0x4001CDFC, "R1 byte==1 block"),
    (0x4040771C, 0x40407770, "C1 thread/timer setup"),
    (0x4006A0E4, 0x4006A194, "C3 event/timer registration"),
    (0x40407398, 0x40407694, "C7 100 ms tick body"),
]
# Functions already censused by T-186; a call edge into one is recorded but the
# body is not re-censused here.
ALREADY_CENSUSED = {
    0x404077A8, 0x4040771C, 0x40041138, 0x4006A0E4, 0x40406C30,
    0x4006E49C, 0x404076BC, 0x40407398,
}

PASS = 0
FAIL = 0
VERBOSE = False
DUMP_STORES = False
HITS = []  # (source, va, kind, values)


def check(ok: bool, msg: str, detail: str = "") -> bool:
    global PASS, FAIL
    if ok:
        PASS += 1
        print("PASS  %s%s" % (msg, ("  [" + detail + "]" if detail else "")))
    else:
        FAIL += 1
        print("FAIL  %s%s" % (msg, ("  [" + detail + "]" if detail else "")))
    return ok


def hx(v) -> str:
    if v is None:
        return "TOP"
    return "0x%08X" % (v & 0xFFFFFFFF)


def vrepr(v) -> str:
    """Render a value-domain element."""
    if v is None:
        return "TOP"
    if len(v) == 1:
        return hx(next(iter(v)))
    return "{" + ",".join(hx(x) for x in sorted(v)) + "}"


def ror32(value: int, rot: int) -> int:
    rot &= 31
    if rot == 0:
        return value & 0xFFFFFFFF
    return ((value >> rot) | (value << (32 - rot))) & 0xFFFFFFFF


def arm_imm8_rot(imm12: int) -> int:
    return ror32(imm12 & 0xFF, ((imm12 >> 8) & 0xF) * 2)


# ---------------------------------------------------------------------------
# A32 raw-mask helpers (independent of Capstone)
# ---------------------------------------------------------------------------


def is_branch_word(w: int) -> bool:
    """B / BL / BLX(immediate) (cond != 0xF for B/BL)."""
    return ((w >> 25) & 0x7) == 0x5 and (w >> 28) != 0xF


def is_blx_imm_word(w: int) -> bool:
    return ((w >> 28) & 0xF) == 0xF and ((w >> 25) & 0x7) == 0x5


def branch_kind(w: int) -> str:
    if is_blx_imm_word(w):
        return "blx"
    return "bl" if (w >> 24) & 1 else "b"


def is_bx_word(w: int) -> bool:
    return (w & 0x0FFFFFF0) == 0x012FFF10


def is_blx_reg_word(w: int) -> bool:
    return (w & 0x0FFFFFF0) == 0x012FFF30


def is_ldr_pc_literal(w: int):
    """LDR pc,[pc,#+/-imm] (word) -> pool VA or None."""
    f = xhalf._ldr_literal_fields(w, 0)
    if f is None:
        return None
    rt, pool_va = f
    return pool_va if rt == 15 else None


def is_ldr_pc_reg(w: int) -> bool:
    """LDR pc,[pc, Rm, LSL #n] (switch-table dispatch).

    Encoding: cond != 0xF, bits27:26 = 01, I = 1 (register offset),
    P = 1, B = 0, W = 0, L = 1, Rn = 1111, Rd = 1111, shift type = LSL,
    bit4 = 0.
    """
    if ((w >> 28) & 0xF) == 0xF:
        return False
    if ((w >> 26) & 0x3) != 0x1:
        return False
    if not ((w >> 25) & 1):          # I = 1: register offset
        return False
    if not ((w >> 24) & 1):          # P = 1
        return False
    if (w >> 22) & 1:                # B = 0 (word)
        return False
    if (w >> 21) & 1:                # W = 0
        return False
    if not ((w >> 20) & 1):          # L = 1
        return False
    if ((w >> 16) & 0xF) != 0xF:     # Rn = PC
        return False
    if ((w >> 12) & 0xF) != 0xF:     # Rd = PC
        return False
    if (w >> 5) & 0x3:               # shift type LSL only
        return False
    if (w >> 4) & 1:                 # shift by immediate
        return False
    return (w & 0xF) != 0xF          # Rm != PC


def is_pop_pc(w: int) -> bool:
    # LDM sp!, {...pc} (POP)
    return ((w >> 28) & 0xF) != 0xF and ((w >> 25) & 0x7) == 0x4 and \
        ((w >> 20) & 1) == 1 and ((w >> 16) & 0xF) == 13 and \
        ((w >> 21) & 1) == 1 and bool(w & 0x8000)


def is_ldm_pc(w: int) -> bool:
    return ((w >> 28) & 0xF) != 0xF and ((w >> 25) & 0x7) == 0x4 and \
        ((w >> 20) & 1) == 1 and bool(w & 0x8000)


# ---------------------------------------------------------------------------
# Store classifier (A32, all memory-writing classes)
# ---------------------------------------------------------------------------


def classify_store(word: int):
    cond = (word >> 28) & 0xF
    b27_26 = (word >> 26) & 0x3

    # single data transfer, L=0
    if b27_26 == 0x1 and not (word & (1 << 20)):
        i = (word >> 25) & 1
        if i and (word & 0x10):        # media instruction (BFI/BFC/UXTB)
            return None
        p = (word >> 24) & 1
        u = (word >> 23) & 1
        b = (word >> 22) & 1
        w = (word >> 21) & 1
        return {
            "class": "strb" if b else "str",
            "kind": "single",
            "addressing": ("imm" if i == 0 else "reg") + ("_post" if p == 0 else "_pre"),
            "rn": (word >> 16) & 0xF,
            "stored_regs": [(word >> 12) & 0xF],
            "cond": cond, "P": p, "U": u, "I": i, "W": w,
            "imm12": word & 0xFFF, "rm": word & 0xF,
        }

    # extra load/store, L=0
    if ((word >> 25) & 0x7) == 0x0 and not (word & (1 << 20)):
        if ((word >> 4) & 0xF) in (0xB, 0xD, 0xF):
            s = (word >> 6) & 1
            h = (word >> 5) & 1
            p = (word >> 24) & 1
            u = (word >> 23) & 1
            i = (word >> 22) & 1
            imm4h = (word >> 8) & 0xF
            imm4l = word & 0xF
            mode = ("imm" if i == 1 else "reg") + ("_post" if p == 0 else "_pre")
            if (s, h) == (0, 1):
                return {"class": "strh", "kind": "single", "addressing": mode,
                        "rn": (word >> 16) & 0xF,
                        "stored_regs": [(word >> 12) & 0xF],
                        "cond": cond, "P": p, "U": u, "I": i,
                        "imm12": (imm4h << 4) | imm4l, "rm": word & 0xF}
            if (s, h) == (1, 1):
                rd = (word >> 12) & 0xF
                return {"class": "strd", "kind": "single", "addressing": mode,
                        "rn": (word >> 16) & 0xF,
                        "stored_regs": [rd, (rd + 1) & 0xF],
                        "cond": cond, "P": p, "U": u, "I": i,
                        "imm12": (imm4h << 4) | imm4l, "rm": word & 0xF}

    # block transfer, L=0
    if ((word >> 25) & 0x7) == 0x4 and not (word & (1 << 20)):
        p = (word >> 24) & 1
        u = (word >> 23) & 1
        w = (word >> 21) & 1
        rn = (word >> 16) & 0xF
        reglist = word & 0xFFFF
        kind = "push" if (rn == 13 and p == 1 and u == 0 and w == 1) else "stm"
        return {"class": kind, "kind": "multi", "addressing": "P%dU%dW%d" % (p, u, w),
                "rn": rn, "P": p, "U": u, "W": w,
                "stored_regs": [r for r in range(16) if reglist & (1 << r)],
                "cond": cond, "reglist": reglist}

    # coprocessor store
    if ((word >> 25) & 0x7) == 0x6 and not (word & (1 << 20)):
        return {"class": "coproc_store", "kind": "coproc",
                "addressing": "coproc%d" % ((word >> 8) & 0xF),
                "rn": (word >> 16) & 0xF, "stored_regs": [], "cond": cond}

    # STREX
    if ((word >> 20) & 0xFF) == 0x18:
        if ((word >> 8) & 0xF) == 0xF and ((word >> 4) & 0xF) == 0x9:
            return {"class": "strex", "kind": "single", "addressing": "exclusive",
                    "rn": (word >> 16) & 0xF, "stored_regs": [word & 0xF], "cond": cond}

    # SWP / SWPB
    if ((word >> 20) & 0xFB) == 0x10:
        if ((word >> 8) & 0xF) == 0x0 and ((word >> 4) & 0xF) == 0x9:
            return {"class": "swp", "kind": "single", "addressing": "atomic",
                    "rn": (word >> 16) & 0xF, "stored_regs": [word & 0xF], "cond": cond}

    return None


# ---------------------------------------------------------------------------
# Value domain
# ---------------------------------------------------------------------------

MAX_SET = 8


def v_const(x):
    return frozenset([x & 0xFFFFFFFF])


def v_merge(a, b):
    if a is None or b is None:
        return None
    u = a | b
    return u if len(u) <= MAX_SET else None


def _product(sets):
    if not sets:
        yield ()
        return
    head, rest = sets[0], sets[1:]
    for x in head:
        for tail in _product(rest):
            yield (x,) + tail


def v_apply(fn, *sets):
    if any(s is None for s in sets):
        return None
    out = set()
    for combo in _product(list(sets)):
        try:
            out.add(fn(*combo) & 0xFFFFFFFF)
        except Exception:
            return None
    return frozenset(out) if len(out) <= MAX_SET else None


def rnum(i: int) -> int:
    if 0 <= i <= 12:
        return i
    return {13: 13, 14: 14, 15: 15}[i]


def reg_index(rid: int):
    if rid == ARM_REG_PC:
        return 15
    if rid == ARM_REG_SP:
        return 13
    if rid == ARM_REG_LR:
        return 14
    if ARM_REG_R0 <= rid <= ARM_REG_R0 + 12:
        return rid - ARM_REG_R0
    return None


# ---------------------------------------------------------------------------
# Model
# ---------------------------------------------------------------------------


class Model:
    def __init__(self) -> None:
        self.s = xhalf.load_slice("app")
        self.blob = self.s.read(0, self.s.size)
        self.n = self.s.size
        self.base = VA_BASE
        self.md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN) if Cs else None
        if self.md is not None:
            self.md.detail = True

    def word(self, va: int) -> int:
        return struct.unpack_from("<I", self.blob, va - VA_BASE)[0]

    def bytes_at(self, va: int, size: int) -> bytes:
        return self.blob[va - VA_BASE: va - VA_BASE + size]

    def in_slice(self, va: int) -> bool:
        return self.base <= va <= self.base + self.n - 4

    def decode(self, lo: int, hi: int):
        if self.md is None or hi <= lo:
            return []
        return list(self.md.disasm(self.blob[lo - VA_BASE: hi - VA_BASE], lo))

    def raw_occurrences(self, value: int):
        pattern = struct.pack("<I", value & 0xFFFFFFFF)
        out = []
        start = 0
        while True:
            idx = self.blob.find(pattern, start)
            if idx < 0:
                return out
            out.append(VA_BASE + idx)
            start = idx + 1

    def all_branch_targets(self):
        """Set of every direct branch/call target in the slice."""
        out = set()
        for i in range(0, self.n & ~3, 4):
            w = struct.unpack_from("<I", self.blob, i)[0]
            if is_branch_word(w) or is_blx_imm_word(w):
                out.add(xhalf.branch_target(w, VA_BASE + i))
        return out


# ---------------------------------------------------------------------------
# Recursive-descent extent derivation
# ---------------------------------------------------------------------------

TERMINAL_MNEM = {"bx", "blx"}


def derive_extent(m: Model, start: int, cap: int = 0x1000):
    """Extent by bounded recursive descent from a function entry.

    Follows fall-through, conditional and unconditional direct branches; on a
    switch dispatch (``ldr pc,[pc,Rm,LSL #2]``) reads the inline table (bounded)
    and enqueues its in-slice targets.  Stops a path at bx/blx(reg), pull/pop
    pc, ldr pc, or any other computed write to pc.  Returns
    ``(lo, hi, switch_targets, indirect_ops)`` with ``lo = start`` and ``hi``
    end-exclusive (highest visited instruction + 4).
    """
    if m.md is None:
        return start, start + 4, set(), []
    seen = set()
    work = [start]
    hi = start
    switch_targets = set()
    indirect = []
    while work:
        pc = work.pop()
        while start <= pc < start + cap:
            if pc in seen:
                break
            seen.add(pc)
            w = m.word(pc)
            cond = (w >> 28) & 0xF
            unconditional = (cond == 0xE)
            # switch dispatch: ldr pc,[pc,Rm,lsl#2]
            if is_ldr_pc_reg(w):
                indirect.append((pc, "ldr_pc_table"))
                table = pc + 8
                # bound the table by the register range: read up to 32 entries
                for k in range(32):
                    t = m.word(table + 4 * k)
                    if not m.in_slice(t) or (t & 3):
                        break
                    if start <= t < start + cap:
                        switch_targets.add(t)
                        work.append(t)
                    else:
                        break
                hi = max(hi, pc + 4)
                if unconditional:
                    break
                pc += 4
                continue
            if is_ldr_pc_literal(w) is not None:
                indirect.append((pc, "ldr_pc_literal"))
                hi = max(hi, pc + 4)
                if unconditional:
                    break
                pc += 4
                continue
            if is_bx_word(w) or is_blx_reg_word(w):
                if is_bx_word(w):
                    rm = w & 0xF
                    indirect.append((pc, "ret" if rm == 14 else "bx_reg"))
                    hi = max(hi, pc + 4)
                    if unconditional:
                        break
                    pc += 4
                    continue
                # BLX(register) is a call: execution returns and falls through
                indirect.append((pc, "blx_reg"))
                hi = max(hi, pc + 4)
                pc += 4
                continue
            if is_pop_pc(w) or is_ldm_pc(w):
                hi = max(hi, pc + 4)
                if unconditional:
                    break
                pc += 4
                continue
            if is_branch_word(w):
                link = (w >> 24) & 1
                tgt = xhalf.branch_target(w, pc)
                hi = max(hi, pc + 4)
                if unconditional and not link:          # unconditional B
                    if start <= tgt < start + cap:
                        work.append(tgt)
                    break
                if link:                              # BL: call, fall through
                    pc += 4
                    continue
                # conditional B: both edges
                if start <= tgt < start + cap:
                    work.append(tgt)
                pc += 4
                continue
            hi = max(hi, pc + 4)
            pc += 4
    return start, hi, switch_targets, indirect


# ---------------------------------------------------------------------------
# Abstract interpreter
# ---------------------------------------------------------------------------

ALU_FN = {
    "add": lambda a, b: a + b,
    "sub": lambda a, b: a - b,
    "rsb": lambda a, b: b - a,
    "and": lambda a, b: a & b,
    "orr": lambda a, b: a | b,
    "eor": lambda a, b: a ^ b,
    "bic": lambda a, b: a & ~b,
    "adc": lambda a, b: a + b,
    "sbc": lambda a, b: a - b,
    "mul": lambda a, b: a * b,
}


def shift_value(value: int, shift_type, amount: int) -> int:
    if amount == 0:
        return value & 0xFFFFFFFF
    if shift_type == ARM_SFT_LSL:
        return (value << amount) & 0xFFFFFFFF
    if shift_type == ARM_SFT_LSR:
        return (value & 0xFFFFFFFF) >> amount
    if shift_type == ARM_SFT_ASR:
        sv = value & 0xFFFFFFFF
        if sv & 0x80000000:
            sv -= 1 << 32
        return (sv >> amount) & 0xFFFFFFFF
    if shift_type == ARM_SFT_ROR:
        return ror32(value, amount)
    return value & 0xFFFFFFFF


def op_value(op, state):
    if op.type == ARM_OP_IMM:
        return v_const(op.imm)
    if op.type == ARM_OP_REG:
        k = reg_index(op.reg)
        return state.get(k) if k is not None else None
    return None


def op_value_shifted(op, state):
    val = op_value(op, state)
    if val is None:
        return None
    if op.type == ARM_OP_REG and op.shift.type:
        return v_apply(lambda x: shift_value(x, op.shift.type, op.shift.value), val)
    return val


def new_events():
    return {"materialisations": set(), "alu_values": set(), "indirect": set()}


def step(state, insn, model, events, record):
    m = insn.mnemonic.split(".")[0]
    ops = insn.operands
    n = len(ops)

    def put(idx, val):
        k = reg_index(ops[idx].reg)
        if k is not None:
            state[k] = val
        if record and val is not None:
            for v in val:
                events["materialisations"].add((insn.address, m, v))

    if m in ("mov", "mvn") and n == 2 and ops[1].type == ARM_OP_IMM:
        val = ops[1].imm & 0xFFFFFFFF
        if m == "mvn":
            val = (~val) & 0xFFFFFFFF
        put(0, v_const(val))
        return
    if m == "mov" and n == 2 and ops[1].type == ARM_OP_REG:
        k = reg_index(ops[1].reg)
        put(0, state.get(k) if k is not None else None)
        return
    if m == "movw" and n == 2 and ops[1].type == ARM_OP_IMM:
        put(0, v_const(ops[1].imm & 0xFFFF))
        return
    if m == "movt" and n == 2 and ops[1].type == ARM_OP_IMM:
        k = reg_index(ops[0].reg)
        lo = state.get(k) if k is not None else None
        val = None if lo is None else v_apply(
            lambda x: ((ops[1].imm & 0xFFFF) << 16) | (x & 0xFFFF), lo)
        put(0, val)
        return
    if m == "adr" and n == 2 and ops[1].type == ARM_OP_IMM:
        put(0, v_const(ops[1].imm))
        return

    if m in ALU_FN and n >= 3:
        rd = reg_index(ops[0].reg)
        a = op_value(ops[1], state)
        if ops[1].type == ARM_OP_REG and ops[1].reg == ARM_REG_PC:
            a = v_const(insn.address + 8)
        b = op_value_shifted(ops[2], state)
        val = v_apply(ALU_FN[m], a, b) if (a is not None and b is not None) else None
        if rd is not None:
            state[rd] = val
        if record and val is not None:
            for v in val:
                events["alu_values"].add((insn.address, v))
        if record:
            for v in (val or ()):
                events["materialisations"].add((insn.address, m, v))
        return

    if m in ("lsl", "lsr", "asr", "ror") and n == 3:
        rd = reg_index(ops[0].reg)
        a = op_value(ops[1], state)
        b = op_value(ops[2], state)
        st = {"lsl": ARM_SFT_LSL, "lsr": ARM_SFT_LSR,
              "asr": ARM_SFT_ASR, "ror": ARM_SFT_ROR}[m]
        val = v_apply(lambda x, y: shift_value(x, st, y & 0xFF), a, b) \
            if (a is not None and b is not None) else None
        if rd is not None:
            state[rd] = val
        return

    if m in ("ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldrd") and n >= 2:
        rd = reg_index(ops[0].reg)
        val = None
        if ops[1].type == ARM_OP_MEM:
            mem = ops[1].mem
            if mem.base == ARM_REG_PC:
                pool = insn.address + 8 + mem.disp
                if model.in_slice(pool):
                    word = model.word(pool)
                    if m == "ldr":
                        val = v_const(word)
                    elif m == "ldrb":
                        val = v_const(word & 0xFF)
                    elif m == "ldrh":
                        val = v_const(word & 0xFFFF)
                    if record and val is not None:
                        for v in val:
                            events["materialisations"].add((insn.address, "ldr_literal", v))
        if rd is not None:
            state[rd] = val
        if m == "ldrd" and rd is not None:
            state[(rd + 1) & 0xF] = None
        if rd == 15:
            pass
        return

    if m in ("str", "strb", "strh", "strd", "stm", "stmdb", "stmia", "stmib",
             "stmda", "push", "vstr", "vstm", "vpush", "stc", "stc2",
             "strex", "swp", "swpb"):
        return

    if m in ("bl", "blx"):
        state[14] = v_const(insn.address + insn.size)
        for r in (0, 1, 2, 3, 12):
            state[r] = None
        return
    if m == "bx":
        return
    if m in ("pop", "ldm", "ldmia", "ldmdb", "ldmib", "ldmda"):
        for op in ops:
            if op.type == ARM_OP_REG:
                k = reg_index(op.reg)
                if k is not None:
                    state[k] = None
        return
    if m in ("cmp", "cmn", "tst", "teq", "nop", "it", "dmb", "dsb", "isb"):
        return

    for op in ops:
        if op.type == ARM_OP_REG and (op.access & 2):
            k = reg_index(op.reg)
            if k is not None:
                state[k] = None


def successors(insn, lo, hi):
    """CFG successors.  A conditional PC-writing instruction also falls through."""
    m = insn.mnemonic.split(".")[0]
    nxt = insn.address + insn.size
    fall = [nxt] if lo <= nxt < hi else []
    cond = insn.cc != ARM_CC_AL
    if m in ("bl", "blx"):
        return fall, "call"
    if insn.group(CS_GRP_JUMP):
        target = None
        for op in insn.operands:
            if op.type == ARM_OP_IMM:
                target = op.imm
                break
        if target is None:
            return fall if cond else [], "jump"
        tgt = [target] if lo <= target < hi else []
        if cond:
            return tgt + fall, "cond_jump"
        return tgt, "jump"
    if m == "bx":
        return fall if cond else [], "ret"
    if m in ("pop", "ldm", "ldmia", "ldmdb", "ldmib", "ldmda"):
        if any(op.type == ARM_OP_REG and op.reg == ARM_REG_PC for op in insn.operands):
            return fall if cond else [], "ret"
        return fall, "seq"
    if m in ("ldr", "ldrb", "ldrh") and insn.operands:
        if insn.operands[0].type == ARM_OP_REG and insn.operands[0].reg == ARM_REG_PC:
            return fall if cond else [], "ret"
    return fall, "seq"


def build_blocks(insns, extra_leaders=()):
    if not insns:
        return {}, [], {}
    addrs = [i.address for i in insns]
    addr_set = set(addrs)
    by_addr = {i.address: i for i in insns}
    leaders = {addrs[0]}
    for extra in extra_leaders:
        if extra in addr_set:
            leaders.add(extra)
    for insn in insns:
        succ, kind = successors(insn, addrs[0], addrs[-1] + insn.size)
        if kind in ("jump", "cond_jump", "call", "ret"):
            for s in succ:
                if s in addr_set:
                    leaders.add(s)
            nxt = insn.address + insn.size
            if nxt in addr_set:
                leaders.add(nxt)
    starts = sorted(leaders)
    blocks = {}
    for idx, start in enumerate(starts):
        end = starts[idx + 1] if idx + 1 < len(starts) else addrs[-1] + 4
        blocks[start] = [by_addr[a] for a in addrs if start <= a < end]
    succ_map = {}
    for start, block in blocks.items():
        last = block[-1]
        succ_map[start] = successors(last, addrs[0], addrs[-1] + 4)[0]
    return blocks, starts, succ_map


def merge_state(dst, src):
    if src is None:
        return dst
    if dst is None:
        return dict(src)
    keys = set(dst) | set(src)
    return {k: v_merge(dst.get(k), src.get(k)) for k in keys}


def initial_state(entry):
    st = {r: None for r in range(16)}
    for k, v in entry.items():
        st[k] = v if isinstance(v, frozenset) else v_const(v)
    return st


def analyse_region(model, lo, hi, extra_entries, label):
    """CFG-aware abstract interpretation with UNKNOWN entry state."""
    insns = model.decode(lo, hi)
    if not insns:
        return [], set(), set(), set(), set()
    blocks, starts, succ_map = build_blocks(insns, extra_leaders=extra_entries)
    addrs = {i.address for i in insns}
    entries = [lo] + sorted(t for t in extra_entries if t in addrs)
    in_states = {}
    worklist = []
    for e in entries:
        st = initial_state({})  # all registers TOP: unknown entry state
        in_states[e] = st if e not in in_states else merge_state(in_states[e], st)
        worklist.append(e)
    guard = 0
    while worklist and guard < 5000:
        guard += 1
        start = worklist.pop()
        block = blocks[start]
        state = dict(in_states[start])
        for insn in block:
            before = dict(state)
            step(state, insn, model, new_events(), False)
            if insn.cc != ARM_CC_AL:
                for r in set(before) | set(state):
                    if before.get(r) != state.get(r):
                        state[r] = v_merge(before.get(r), state.get(r))
        for s in succ_map.get(start, []):
            old = in_states.get(s)
            new = merge_state(old, state)
            if old is None or new != old:
                in_states[s] = new
                worklist.append(s)

    stores = []
    events = new_events()
    for start in starts:
        if start not in in_states:
            continue
        state = dict(in_states[start])
        for insn in blocks[start]:
            rec = classify_store(int.from_bytes(insn.bytes, "little"))
            if rec:
                stores.append((insn.address, rec, dict(state)))
            before = dict(state)
            step(state, insn, model, events, True)
            if insn.cc != ARM_CC_AL:
                for r in set(before) | set(state):
                    if before.get(r) != state.get(r):
                        state[r] = v_merge(before.get(r), state.get(r))
    return (stores, events["materialisations"], events["alu_values"],
            events["indirect"], {s: dict(v) for s, v in in_states.items()})


def store_address(rec, state):
    base = state.get(rec["rn"])
    if rec["rn"] == 13:
        return "stack"
    if base is None:
        return None
    if rec["kind"] == "multi":
        n = len(rec["stored_regs"])
        if rec.get("P") == 1 and rec.get("U") == 0:
            off = -4 * n
        elif rec.get("P") == 0 and rec.get("U") == 1:
            off = 0
        elif rec.get("P") == 1 and rec.get("U") == 1:
            off = 4
        else:
            off = -4 * n + 4
        return v_apply(lambda b: b + off, base)
    if rec.get("I") == 0:
        if rec["class"] in ("strh", "strd"):
            off = rec.get("imm12", 0) & 0xFF
        else:
            off = arm_imm8_rot(rec.get("imm12", 0))
        sign = 1 if rec.get("U", 1) else -1
        if rec.get("P", 1) == 0:
            return base
        return v_apply(lambda b: b + sign * off, base)
    return None


def addr_str(a) -> str:
    if a is None:
        return "?"
    if isinstance(a, str):
        return a
    return "/".join(hx(x) for x in sorted(a))


# ---------------------------------------------------------------------------
# Call-edge extraction
# ---------------------------------------------------------------------------


def call_edges(m: Model, lo: int, hi: int):
    """All direct call / tail-transfer edges in [lo, hi)."""
    edges = []
    for va in range(lo, hi, 4):
        w = m.word(va)
        if is_blx_imm_word(w):
            edges.append((va, "blx_imm", xhalf.branch_target(w, va)))
        elif is_branch_word(w):
            edges.append((va, branch_kind(w), xhalf.branch_target(w, va)))
        elif is_blx_reg_word(w):
            edges.append((va, "blx_reg", None))
        elif is_bx_word(w):
            edges.append((va, "bx_reg", None))
    return edges


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------


def c0_provenance(m: Model):
    print("\n== C0  provenance and decoder controls ==")
    check(m.s.sha256.lower() == EXPECTED_SLICE_SHA256,
          "APP slice SHA-256 matches the pinned value", m.s.sha256)
    check(m.s.size == SLICE_SIZE, "APP slice size is 14,910,464 B (0x%X)" % SLICE_SIZE,
          "0x%X" % m.s.size)
    idx = xhalf.FunctionIndex()
    with open(idx.path, "rb") as fh:
        digest = hashlib.sha256(fh.read()).hexdigest()
    check(digest == EXPECTED_INDEX_SHA256, "function index SHA-256 matches INDEX.md", digest)
    check(m.md is not None, "Capstone available as second decoder",
          getattr(capstone, "__version__", "?"))
    print("INFO  Python %s; VA = 0x40000000 + file_offset (PROVISIONAL); "
          "container offset = 0x%X + slice offset" % (sys.version.split()[0], CONTAINER_BASE))
    print("INFO  every range is end-exclusive [start, end)")
    # re-derive T-186 C6's raw-dword premise (the only static occurrence of a
    # target is the host entry's own in-chain pool word)
    occ = {t: m.raw_occurrences(t) for t in TARGETS}
    check(occ[HOST_ENTRY] == [0x400DFE80],
          "host entry has exactly one raw dword, its in-chain pool 0x400DFE80",
          str([hx(x) for x in occ[HOST_ENTRY]]))
    others = {t: occ[t] for t in TARGETS if t != HOST_ENTRY}
    check(all(not v for v in others.values()),
          "the other four targets have zero raw dword occurrences in the slice",
          str({hx(k): [hx(x) for x in v] for k, v in others.items()}))

    # mode/endianness control on R1's first word
    pro = m.bytes_at(0x4001CDA8, 4)
    a32 = list(Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN).disasm(pro, 0x4001CDA8))
    check(bool(a32) and a32[0].mnemonic == "mov" and "r6" in a32[0].op_str,
          "A32 little-endian decodes 0x4001CDA8 as mov r0,r6",
          (a32[0].mnemonic + " " + a32[0].op_str) if a32 else "?")
    t32 = list(Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN).disasm(pro, 0x4001CDA8))
    check(not (t32 and t32[0].mnemonic == "mov" and "r6" in t32[0].op_str),
          "Thumb decode of the same bytes is not the A32 instruction",
          (t32[0].mnemonic + " " + t32[0].op_str) if t32 else "?")


def c1_inputs(m: Model):
    print("\n== C1  input blocks and call edges ==")
    all_edges = []
    for lo, hi, label in INPUT_BLOCKS:
        edges = call_edges(m, lo, hi)
        calls = [e for e in edges if e[1] in ("bl", "blx_imm")]
        tails = [e for e in edges if e[1] == "b"]
        indirect = [e for e in edges if e[1] in ("bx_reg", "blx_reg")]
        print("INFO  %-26s [0x%08X,0x%08X): %d call site(s), %d tail(s), %d indirect" %
              (label, lo, hi, len(calls), len(tails), len(indirect)))
        if VERBOSE or label.startswith("R1"):
            for va, kind, tgt in calls + tails + indirect:
                print("      0x%08X %-8s %s" % (va, kind, hx(tgt) if tgt else "(reg)"))
        all_edges.append((label, lo, hi, edges))

    r1_calls = [e for e in all_edges[0][3] if e[1] in ("bl", "blx_imm")]
    r1_tails = [e for e in all_edges[0][3] if e[1] == "b"]
    r1_distinct = sorted({e[2] for e in r1_calls})
    check(len(r1_calls) == 10, "R1 has 10 direct call sites (BL)",
          str(len(r1_calls)))
    check(len(r1_distinct) == 9, "R1's 10 call sites name 9 distinct targets",
          ", ".join(hx(x) for x in r1_distinct))
    check([e[2] for e in r1_tails] == [0x404077A8],
          "R1 has exactly one tail transfer, B 0x404077A8 (the shared starter R2)",
          str([(hx(a), hx(t)) for a, _, t in r1_tails]))
    print("INFO  T-186's 'R1's 11 calls' = 10 BL sites + the tail B to R2 "
          "(11 control transfers, 10 call sites).")

    # expected edge sets (re-derived, used as a fixed point for the closure)
    expected_c1 = {0x40123AB8, 0x40123ADC, 0x4006E474, 0x40041138}
    expected_c3 = {0x40069C94, 0x40069BC8, 0x4007FFF0, 0x4007FF14,
                   0x40004064, 0x40069C28}
    got_c1 = {e[2] for e in all_edges[1][3] if e[1] in ("bl", "blx_imm")}
    got_c3 = {e[2] for e in all_edges[2][3] if e[1] in ("bl", "blx_imm")}
    check(got_c1 == expected_c1, "C1's call targets re-derived",
          ", ".join(hx(x) for x in sorted(got_c1)))
    check(got_c3 == expected_c3, "C3's call targets re-derived",
          ", ".join(hx(x) for x in sorted(got_c3)))
    c7 = [e for e in all_edges[3][3] if e[1] in ("bl", "blx_imm")]
    check(len(c7) == 36 and len({e[2] for e in c7}) == 23,
          "C7 has 36 call sites naming 23 distinct targets",
          "%d/%d" % (len(c7), len({e[2] for e in c7})))
    return all_edges


def c2_closure(m: Model, all_edges):
    print("\n== C2  one-hop callee closure and extents ==")
    fi = xhalf.FunctionIndex()
    closure = {}   # target -> provenance list
    for label, lo, hi, edges in all_edges:
        for va, kind, tgt in edges:
            if kind in ("bl", "blx_imm") or kind == "b":
                if tgt is None:
                    continue
                closure.setdefault(tgt, []).append((label, va, kind))

    resolved = []
    for tgt in sorted(closure):
        prov = closure[tgt]
        inside = [lab for (lo, hi, lab) in INPUT_BLOCKS if lo <= tgt < hi]
        if tgt in ALREADY_CENSUSED or inside:
            why = "already-censused" if tgt in ALREADY_CENSUSED else "internal:%s" % inside[0]
            resolved.append((tgt, why, 0, 0, set(), []))
            continue
        if not m.in_slice(tgt):
            check(False, "callee 0x%08X is in the slice (fail closed)" % tgt)
            continue
        d_lo, d_hi, sw, ind = derive_extent(m, tgt)
        # cap the derived extent at the next indexed function start, which is a
        # stronger boundary than an unterminated fall-through
        next_start = None
        for rec in fi.all():
            if rec["va"] > tgt:
                next_start = rec["va"]
                break
        if next_start is not None and d_hi > next_start > d_lo:
            d_hi = next_start
        rec = fi.by_addr(tgt)
        idx = (rec["va"], rec["end_va"]) if rec else None
        if idx is not None:
            check(idx[0] == tgt, "index record for callee 0x%08X starts at the target" % tgt,
                  "0x%X..0x%X" % idx)
            check(idx[0] <= d_lo and idx[1] <= d_hi,
                  "derived extent of 0x%08X contains the index extent" % tgt,
                  "index 0x%X..0x%X derived 0x%X..0x%X" % (idx[0], idx[1], d_lo, d_hi))
            # An index record can truncate at an inline switch table (e.g.
            # 0x400428C4: Ghidra stops at 0x400428E4, where the 5-entry table
            # begins).  Keep the derived extent only when the words at the
            # index end are in-slice code pointers into the derived region;
            # otherwise the derived extent has run into a neighbouring
            # function and the Ghidra boundary is the better one.
            table_follows = any(
                m.in_slice(m.word(idx[1] + 4 * k)) and
                idx[1] <= m.word(idx[1] + 4 * k) < d_hi and
                (m.word(idx[1] + 4 * k) & 3) == 0
                for k in range(4)
            ) if d_hi > idx[1] else False
            if d_hi > idx[1] and not table_follows:
                d_hi = idx[1]
        check(d_hi > d_lo, "callee 0x%08X has a non-empty extent" % tgt,
              "0x%X..0x%X" % (d_lo, d_hi))
        resolved.append((tgt, "derived", d_lo, d_hi, sw, ind))

    n_run = sum(1 for r in resolved if r[1] == "derived")
    n_pre = len(resolved) - n_run
    print("INFO  %d distinct one-hop targets: %d new, %d already censused / internal" %
          (len(resolved), n_run, n_pre))
    # the 39 derived extents must be in-slice, aligned and pairwise disjoint,
    # or the store totals would double-count or run off the image
    derived = sorted((lo, hi, tgt) for tgt, prov, lo, hi, sw, ind in resolved
                     if prov == "derived")
    for lo, hi, tgt in derived:
        check(m.base <= lo < hi <= m.base + m.n and lo % 4 == 0 and hi % 4 == 0,
              "callee 0x%08X extent is in-slice and 4-byte aligned" % tgt,
              "0x%X..0x%X" % (lo, hi))
    overlaps = [(x[2], y[2]) for x, y in zip(derived, derived[1:]) if y[0] < x[1]]
    check(not overlaps, "the derived callee extents are pairwise disjoint",
          str([(hx(a), hx(b)) for a, b in overlaps]))
    if VERBOSE:
        for tgt, prov, lo, hi, sw, ind in resolved:
            print("      0x%08X %-18s [0x%X,0x%X) switch=%s" % (
                tgt, prov, lo, hi, ",".join(hx(x) for x in sorted(sw))))
    return resolved


def c3_callee_census(m: Model, resolved):
    print("\n== C3  callee store census (unknown entry states) ==")
    rows = []
    all_stores = []
    for tgt, prov, lo, hi, sw, ind in resolved:
        if prov != "derived":
            continue
        if lo == hi:
            check(False, "callee 0x%08X extent established" % tgt)
            continue
        stores, mats, alu, indirect, states = analyse_region(m, lo, hi, sw, hx(tgt))
        # every store's values and destination
        for va, rec, state in stores:
            vals = {}
            for r in rec["stored_regs"]:
                vals[r] = state.get(r)
            dest = store_address(rec, state)
            hit = [r for r, v in vals.items() if v and (set(v) & set(TARGETS))]
            all_stores.append((tgt, va, rec, dest, vals, hit))
            rows.append((tgt, va, rec, dest, vals, hit))
        # materialisations / ALU values equal to a target
        mat_hits = sorted({(va, kind, v) for va, kind, v in mats if v in TARGETS})
        alu_hits = sorted({(va, v) for va, v in alu if v in TARGETS})
        if mat_hits or alu_hits:
            HITS.append(("callee", tgt, "mat/alu", (mat_hits, alu_hits)))
        check(not mat_hits, "callee 0x%08X: no materialised constant is a chain target" % tgt,
              str([(hx(a), k, hx(v)) for a, k, v in mat_hits]))
        check(not alu_hits, "callee 0x%08X: no ALU result is a chain target" % tgt,
              str([(hx(a), hx(v)) for a, v in alu_hits]))
        if ind:
            real = [(a, k) for a, k in ind if k in ("bx_reg", "blx_reg", "ldr_pc_table")]
            if real:
                print("INFO  callee 0x%08X indirect control transfers: %s" %
                      (tgt, ", ".join("%s@%s" % (k, hx(a)) for a, k in real)))
        if not stores:
            continue
        print("INFO  callee 0x%08X [0x%X,0x%X): %d reachable store(s)" %
              (tgt, lo, hi, len(stores)))
        if VERBOSE:
            for va, rec, state in stores:
                vals = {}
                for r in rec["stored_regs"]:
                    vals[r] = state.get(r)
                print("      0x%08X %-5s %-9s -> %-12s %s" % (
                    va, rec["class"], rec["addressing"],
                    addr_str(store_address(rec, state)),
                    " ".join("r%d=%s" % (r, vrepr(v)) for r, v in sorted(vals.items()))))

    print("INFO  reachable stores across the new one-hop callees: %d" % len(all_stores))
    # target resolution over every store
    bad = [(t, va, r, h) for t, va, r, d, v, h in all_stores if h]
    check(not bad, "no store in the one-hop callee closure writes a chain address",
          str([(hx(t), hx(va), h) for t, va, _, h in bad]))
    # how many stores have a statically known (non-TOP) value?
    known = [r for r in all_stores if any(v is not None for v in r[4].values())]
    print("INFO  stores with at least one statically-known value: %d / %d" %
          (len(known), len(all_stores)))
    # interesting: stores of pointer-like values
    ptr = [(t, va, rec, d, v) for t, va, rec, d, v, _ in all_stores
           if any(x is not None and any(y >= 0x40000000 for y in x) for x in v.values())]
    print("INFO  stores with a pointer-like known value: %d" % len(ptr))
    for t, va, rec, d, v in ptr:
        print("      callee 0x%08X store 0x%08X %s -> %s  %s" % (
            t, va, rec["class"], addr_str(d),
            " ".join("r%d=%s" % (r, vrepr(x)) for r, x in sorted(v.items()))))
    if DUMP_STORES:
        print("\n|--- callee | store | class | destination | value(s) | target? |")
        print("|---|---|---|---|---|---|")
        for t, va, rec, d, v, hit in all_stores:
            val = " ".join("r%d=%s" % (r, vrepr(x)) for r, x in sorted(v.items()))
            print("| 0x%08X | 0x%08X | %s | %s | %s | %s |" % (
                t, va, rec["class"], addr_str(d), val,
                "HIT" if hit else "no"))
    return all_stores


# ---------------------------------------------------------------------------
# Positive controls
# ---------------------------------------------------------------------------

_SYNTH_BASE = 0x40100000


class _Synth:
    def __init__(self, blob):
        self.blob = blob
        self.n = len(blob)
        self.base = _SYNTH_BASE

    def word(self, va):
        return struct.unpack_from("<I", self.blob, va - _SYNTH_BASE)[0]

    def in_slice(self, va):
        return _SYNTH_BASE <= va < _SYNTH_BASE + self.n


def _run_synthetic(words, entry=None):
    if Cs is None:
        return None, None
    blob = b"".join(struct.pack("<I", w) for w in words)
    model = _Synth(blob)
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    insns = list(md.disasm(blob, _SYNTH_BASE))
    state = initial_state(entry or {})
    events = new_events()
    for insn in insns:
        step(state, insn, model, events, True)   # record=True: controls assert events
    return state, events


def c4_positive_controls(m: Model):
    print("\n== C4  resolver positive controls (T-186's six, re-demonstrated) ==")
    # (a) real base+const add: add r1,r4,#4 with r4 = 0x40D650E4
    state, ev = _run_synthetic([
        0xE59F4000,  # ldr r4,[pc] -> 0x40D650E4
        0xE2841004,  # add r1,r4,#4 -> 0x40D650E8
        0x40D650E4,
    ])
    check(state is not None and state.get(1) == v_const(0x40D650E8),
          "control (a): 0x40D650E4 + 4 = 0x40D650E8",
          vrepr(state[1]) if state else "?")

    # (b) real validated store address: the gate's strb r0,[r3,#0xD]
    stores, _, _, _, _ = analyse_region(m, 0x4001D0DC, 0x4001D1B4, set(), "gate")
    gate = [s for s in stores if s[0] == 0x4001D190]
    check(len(gate) == 1, "control (b): gate store 0x4001D190 is reachable")
    if gate:
        _, rec, st = gate[0]
        check(store_address(rec, st) == v_const(0x40E4AE5D),
              "control (b): store address 0x40E4AE50 + 0xD = 0x40E4AE5D",
              addr_str(store_address(rec, st)))

    # (c) synthetic base+const construction of a chain address IS flagged
    state, ev = _run_synthetic([
        0xE59F0008,  # ldr r0,[pc,#8] -> 0x400DF000
        0xE2800EE1,  # add r0,r0,#0xE10 -> 0x400DFE10
        0xE1A00000,
        0xE1A00000,
        0x400DF000,
    ])
    hit = ev is not None and any(v == LAUNCHER for _, v in ev["alu_values"])
    check(hit, "control (c): 0x400DF000 + 0xE10 is flagged as 0x400DFE10")
    check(state is not None and state.get(0) == v_const(LAUNCHER),
          "control (c): final r0 == 0x400DFE10")

    # (d) MOVW/MOVT materialisation is recorded
    state, ev = _run_synthetic([0xE30F0E10, 0xE344000D])
    check(ev is not None and any(v == LAUNCHER for _, _, v in ev["materialisations"]),
          "control (d): MOVW/MOVT materialisation of 0x400DFE10 is recorded")

    # (e) negative: another base+const is not flagged
    state, ev = _run_synthetic([
        0xE59F0008, 0xE2800E10, 0xE1A00000, 0xE1A00000, 0x400DF000,
    ])
    check(not (ev and any(v in TARGETS for _, v in ev["alu_values"])),
          "control (e): 0x400DF000 + 0x10 is not misreported")

    # (f) separated MOVW/MOVT pair is combined by the windowed scanner
    mov16 = [(0x40100000, "movw", 0, 0xFE10),
             (0x40100004, "nop", 0, 0),
             (0x40100008, "movt", 0, 0x400D)]
    check(mov16_window_hits(mov16, {LAUNCHER}, 16) == [(0x40100000, 0x40100008, LAUNCHER)],
          "control (f): separated MOVW/MOVT combines to 0x400DFE10")

    # (g) real store inside the one-hop closure: 0x4067D3E0
    lo, hi, sw, _ = derive_extent(m, 0x4067D3D8)
    stores, _, _, _, _ = analyse_region(m, lo, hi, sw, "0x4067D3D8")
    r = [s for s in stores if s[0] == 0x4067D3E0]
    check(len(r) == 1, "control (g): 0x4067D3E0 store inside a one-hop callee is reachable")
    if r:
        _, rec, st = r[0]
        check(store_address(rec, st) == v_const(0x412C702C),
              "control (g): 0x4067D3E0 writes pool 0x4067880C to [0x412C702C]",
              addr_str(store_address(rec, st)))
        check(not (set(st.get(rec["stored_regs"][0]) or set()) & set(TARGETS)),
              "control (g): that stored value is not a chain target")


def mov16_fields(word: int):
    if (word & 0x0FF00000) == 0x03000000 and ((word >> 4) & 0xF) == 0:
        kind = "movw"
    elif (word & 0x0FF00000) == 0x03400000 and ((word >> 4) & 0xF) == 0:
        kind = "movt"
    else:
        return None
    imm16 = (((word >> 16) & 0xF) << 12) | (word & 0xFFF)
    return kind, (word >> 12) & 0xF, imm16


def mov16_window_hits(mov16, targets, window=16):
    hits = []
    for idx, (va, kind, rd, imm) in enumerate(mov16):
        if kind != "movw":
            continue
        for va2, kind2, rd2, imm2 in mov16[idx + 1:]:
            if va2 > va + 4 * window:
                break
            if rd2 != rd:
                continue
            if kind2 == "movt":
                val = imm | (imm2 << 16)
                if val in targets:
                    hits.append((va, va2, val))
                break
    return hits


# ---------------------------------------------------------------------------
# (b) Slice-wide base+const co-occurrence, filtered by same basic block
# ---------------------------------------------------------------------------


def materialisations(m: Model):
    """Every static constant materialisation site -> (value, register, kind)."""
    out = []
    addrs = []
    for va in range(VA_BASE, VA_BASE + (m.n & ~3), 4):
        w = m.word(va)
        addrs.append((va, w))
    mov16 = []
    for va, w in addrs:
        if (w >> 28) == 0xF:
            continue
        # LDR-literal (word)
        f = xhalf._ldr_literal_fields(w, va)
        if f is not None:
            rt, pool = f
            if m.in_slice(pool):
                out.append((va, m.word(pool), rt, "ldr_literal"))
            continue
        mf = mov16_fields(w)
        if mf:
            mov16.append((va, mf[0], mf[1], mf[2]))
            continue
        # MOV/MVN immediate
        if (w & 0x0FE00000) == 0x03A00000:
            imm = arm_imm8_rot(w & 0xFFF)
            if (w >> 23) & 1:
                imm = (~imm) & 0xFFFFFFFF
            out.append((va, imm, (w >> 12) & 0xF, "mov_imm"))
            continue
        # ADR: add/sub immediate, Rn = PC
        if ((w >> 26) & 0x3) == 0 and ((w >> 25) & 1) == 1:
            opc = (w >> 21) & 0xF
            if opc in (0x4, 0x2) and ((w >> 16) & 0xF) == 0xF:
                imm = arm_imm8_rot(w & 0xFFF)
                val = (va + 8 + imm) & 0xFFFFFFFF if opc == 0x4 else (va + 8 - imm) & 0xFFFFFFFF
                out.append((va, val, (w >> 12) & 0xF, "adr"))
    # windowed MOVW/MOVT (all values, not just targets)
    mov16_hits = []
    for idx, (va, kind, rd, imm) in enumerate(mov16):
        if kind != "movw":
            continue
        for va2, kind2, rd2, imm2 in mov16[idx + 1:]:
            if va2 > va + 4 * 16:
                break
            if rd2 != rd:
                continue
            if kind2 == "movt":
                mov16_hits.append((va, imm | (imm2 << 16), rd, "movw_movt"))
                break
    out.extend(mov16_hits)
    out.sort()
    return out


def writes_register(w: int, reg: int) -> bool:
    """Conservative 'does this word write integer register reg?'."""
    if reg == 15:
        return False
    # data-processing register / immediate
    if ((w >> 26) & 0x3) == 0:
        opc = (w >> 21) & 0xF
        s = (w >> 20) & 1
        rd = (w >> 12) & 0xF
        if opc in (0x8, 0x9, 0xA, 0xB):   # TST/TEQ/CMP/CMN: no write
            return False
        if opc in (0xD, 0xE, 0xF):
            pass
        return rd == reg
    # single data transfer / extra / block / coproc
    if ((w >> 26) & 0x3) == 0x1:
        return ((w >> 12) & 0xF) == reg
    if ((w >> 25) & 0x7) == 0x0:
        return ((w >> 12) & 0xF) == reg or (((w >> 12) & 0xF) + 1) % 16 == reg
    if ((w >> 25) & 0x7) == 0x4:
        return bool(w & (1 << reg))
    if ((w >> 25) & 0x7) == 0x5:
        return reg == 14   # BL writes lr
    if (w & 0x0FFFFFF0) == 0x012FFF10 or (w & 0x0FFFFFF0) == 0x012FFF30:
        return False
    if (w & 0x0FF00000) == 0x03000000 or (w & 0x0FF00000) == 0x03400000:
        return ((w >> 12) & 0xF) == reg
    if (w & 0x0FC000F0) == 0x00000090:  # MUL/MLA
        return ((w >> 16) & 0xF) == reg
    return False


def is_control_flow_word(w: int) -> bool:
    return (is_branch_word(w) or is_blx_imm_word(w) or is_bx_word(w) or
            is_blx_reg_word(w) or is_pop_pc(w) or is_ldm_pc(w) or
            is_ldr_pc_literal(w) is not None or is_ldr_pc_reg(w))


def clobbers_on_call(w: int, reg: int) -> bool:
    if not (is_branch_word(w) and branch_kind(w) in ("bl", "blx")) and not is_blx_imm_word(w):
        return False
    return reg in (0, 1, 2, 3, 12, 14)


def dominating_const(m: Model, addrs_set, site: int, reg: int):
    """Nearest same-block defining constant of ``reg`` before ``site``.

    Walks backwards from ``site - 4`` until a block boundary (a direct branch
    target, a control-flow instruction, or 64 instructions).  A definition that
    is a static materialisation returns its value; any other definition, or a
    call clobber, returns None (unknown).  ``mov rd,rm`` is followed one level
    deep.
    """
    return _dominating_const(m, addrs_set, site, reg, 3)


def _dominating_const(m: Model, addrs_set, site: int, reg: int, depth: int):
    va = site - 4
    steps = 0
    while steps < 64 and m.in_slice(va):
        w = m.word(va)
        if writes_register(w, reg):
            # is this definition a materialisation of a constant?
            f = xhalf._ldr_literal_fields(w, va)
            if f is not None and f[0] == reg:
                return m.word(f[1]) if m.in_slice(f[1]) else None
            if (w & 0x0FE00000) == 0x03A00000 and ((w >> 12) & 0xF) == reg:
                imm = arm_imm8_rot(w & 0xFFF)
                if (w >> 23) & 1:
                    imm = (~imm) & 0xFFFFFFFF
                return imm
            if (w & 0x0FF00000) == 0x03000000 and ((w >> 12) & 0xF) == reg:
                # MOVW: need a MOVT to the same Rd within 16 words forward
                for k in range(1, 17):
                    w2 = m.word(va + 4 * k)
                    if (w2 & 0x0FF00000) == 0x03400000 and ((w2 >> 12) & 0xF) == reg:
                        imm16 = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
                        imm16h = (((w2 >> 16) & 0xF) << 12) | (w2 & 0xFFF)
                        return (imm16h << 16) | imm16
                return None
            if (w & 0x0FF00000) == 0x03400000 and ((w >> 12) & 0xF) == reg:
                # MOVT seen first (walking back): look back for its MOVW
                for k in range(1, 17):
                    if va - 4 * k < VA_BASE:
                        break
                    w2 = m.word(va - 4 * k)
                    if (w2 & 0x0FF00000) == 0x03000000 and ((w2 >> 12) & 0xF) == reg:
                        imm16 = (((w2 >> 16) & 0xF) << 12) | (w2 & 0xFFF)
                        imm16h = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
                        return (imm16h << 16) | imm16
                return None
            if ((w >> 26) & 0x3) == 0 and ((w >> 25) & 1) == 1 and ((w >> 21) & 0xF) in (0x4, 0x2) \
                    and ((w >> 16) & 0xF) == 0xF and ((w >> 12) & 0xF) == reg:
                imm = arm_imm8_rot(w & 0xFFF)
                return (va + 8 + imm) & 0xFFFFFFFF if ((w >> 21) & 0xF) == 0x4 \
                    else (va + 8 - imm) & 0xFFFFFFFF
            # mov rd, rm  (data-processing opc MOV, Rn=0, register operand)
            if ((w >> 26) & 0x3) == 0 and ((w >> 25) & 1) == 0 and \
                    ((w >> 21) & 0xF) == 0xD and ((w >> 16) & 0xF) == 0 and \
                    ((w >> 12) & 0xF) == reg and ((w >> 4) & 1) == 0 and depth > 0:
                return _dominating_const(m, addrs_set, va, w & 0xF, depth - 1)
            return None
        if va in addrs_set:
            return None                      # block entry: value unknown
        if is_control_flow_word(w):
            return None                      # block boundary
        if clobbers_on_call(w, reg):
            return None
        va -= 4
        steps += 1
    return None


def alu_sites(m: Model):
    """All ADD/SUB/RSB sites with their operand shape (immediate or register)."""
    out = []
    for va in range(VA_BASE, VA_BASE + (m.n & ~3), 4):
        w = m.word(va)
        if (w >> 28) == 0xF:
            continue
        if ((w >> 26) & 0x3) != 0:
            continue
        opc = (w >> 21) & 0xF
        if opc not in (0x4, 0x2, 0x3):   # ADD, SUB, RSB
            continue
        rd = (w >> 12) & 0xF
        rn = (w >> 16) & 0xF
        i = (w >> 25) & 1
        if i:
            imm = arm_imm8_rot(w & 0xFFF)
            out.append((va, "add" if opc == 4 else ("sub" if opc == 2 else "rsb"),
                        rd, rn, imm, None))
        else:
            rm = w & 0xF
            shift_type = (w >> 5) & 0x3
            shift_amt = (w >> 7) & 0x1F
            if (w >> 4) & 1:              # register-specified shift: not a const
                continue
            out.append((va, "add" if opc == 4 else ("sub" if opc == 2 else "rsb"),
                        rd, rn, None, (rm, shift_type, shift_amt)))
    return out


def c5_sameblock_filter(m: Model, controls: bool = True):
    print("\n== C5  slice-wide base+const co-occurrence, same-basic-block filter ==")
    mats = materialisations(m)
    print("INFO  static materialisation sites: %d" % len(mats))
    direct = sorted({(va, v) for va, v, reg, kind in mats if v in TARGETS})
    # T-186's one qualification: the host thread entry has its own in-chain
    # literal-pool load at the launcher 0x400DFE58.  Everything else is zero.
    check(direct == [(0x400DFE58, HOST_ENTRY)],
          "the only static materialisation of a target is the in-chain host-entry "
          "load 0x400DFE58 (T-186 qualification re-derived)",
          str([(hx(a), hx(v)) for a, v in direct]))
    by_value = {}
    for va, value, reg, kind in mats:
        by_value.setdefault(value, []).append((va, reg, kind))
    addrs_set = m.all_branch_targets()
    sites = alu_sites(m)
    print("INFO  ADD/SUB/RSB sites: %d" % len(sites))

    cooccur = []   # (target, alu site, required base, materialisation site, reg)
    sameblock = []
    for t in TARGETS:
        for va, op, rd, rn, imm, sh in sites:
            if rn == 15:
                continue
            if imm is not None:
                # base +/- imm = target
                if op == "add":
                    need = (t - imm) & 0xFFFFFFFF
                elif op == "sub":
                    need = (t + imm) & 0xFFFFFFFF
                else:  # rsb rd, rn, #imm  => imm - rn = target
                    need = (imm - t) & 0xFFFFFFFF
                for mva, mreg, mkind in by_value.get(need, []):
                    if mreg != rn:
                        continue
                    cooccur.append((t, va, need, mva, rn, op, imm))
            else:
                rm, st, amt = sh
                if rm == 15:
                    continue
                # both operands must be constants in-block
                if op == "rsb":
                    continue
                a = dominating_const(m, addrs_set, va, rn)
                b = dominating_const(m, addrs_set, va, rm)
                if a is None or b is None:
                    continue
                b = shift_value(b, [ARM_SFT_LSL, ARM_SFT_LSR, ARM_SFT_ASR, ARM_SFT_ROR][st], amt)
                res = (a + b) if op == "add" else (a - b)
                res &= 0xFFFFFFFF
                if res == t:
                    cooccur.append((t, va, a, None, rn, op, (rm, b)))
    # same-block test for the immediate candidates
    for t, va, need, mva, rn, op, imm in cooccur:
        if mva is None:
            sameblock.append((t, va, need, mva, rn, op, imm))
            continue
        dom = dominating_const(m, addrs_set, va, rn)
        if dom == need:
            sameblock.append((t, va, need, mva, rn, op, imm))

    print("INFO  co-occurrence candidates (base materialised anywhere, same reg): %d" %
          len(cooccur))
    fi = xhalf.FunctionIndex()
    in_code = [c for c in cooccur if fi.by_addr(c[1]) is not None]
    print("INFO    of those, the ADD/SUB site is inside an indexed function extent: %d" %
          len(in_code))
    print("INFO  candidates surviving the same-basic-block dominance filter: %d" %
          len(sameblock))
    for row in cooccur[:20]:
        print("      COOCC %s @0x%08X need=%s mat=%s rn=r%d op=%s imm=%s" % (
            hx(row[0]), row[1], hx(row[2]), hx(row[3]) if row[3] else "-",
            row[4], row[5], row[6] if not isinstance(row[6], tuple) else row[6]))
    for row in sameblock:
        print("      SAMEBLOCK %s @0x%08X need=%s mat=%s rn=r%d" % (
            hx(row[0]), row[1], hx(row[2]), hx(row[3]) if row[3] else "-", row[4]))
        HITS.append(("filter", row[1], "sameblock", row))
    # breakdown of the co-occurrence candidates by (required base, materialisation)
    from collections import Counter
    groups = Counter((row[0], row[2], row[3]) for row in cooccur)
    print("INFO  candidate breakdown (target, required base, materialisation, count):")
    for (t, need, mva), count in groups.most_common(8):
        print("      %s need=%s mat=%s x%d" % (
            hx(t), hx(need), hx(mva) if mva else "-", count))
    check(not sameblock, "no same-basic-block base+const construction yields a chain target",
          str([(hx(t), hx(va)) for t, va, *_ in sameblock]))

    # ---- filter controls ----
    if not controls:
        return
    # positive control: a synthetic pair in the same block is found when the
    # synthetic bytes are scanned as a block (lexical model test, not firmware).
    blob = b"".join(struct.pack("<I", w) for w in [
        0xE59F0008,   # ldr r0,[pc,#8] -> 0x400DF000
        0xE2800EE1,   # add r0,r0,#0xE10 -> 0x400DFE10
        0xE1A00000,
        0xE1A00000,
        0x400DF000,
    ])

    class _Sm:
        n = len(blob)
        base = _SYNTH_BASE

        def word(self, va):
            return struct.unpack_from("<I", self.blob, va - _SYNTH_BASE)[0]

        def in_slice(self, va):
            return _SYNTH_BASE <= va < _SYNTH_BASE + self.n

    sm = _Sm()
    sm.blob = blob
    dom = dominating_const(sm, set(), _SYNTH_BASE + 4, 0)
    check(dom == 0x400DF000,
          "filter control: dominating_const recovers 0x400DF000 at the add site",
          hx(dom))
    # negative control: the same pair separated by an unconditional branch is
    # not dominating (block boundary).
    blob2 = b"".join(struct.pack("<I", w) for w in [
        0xE59F0008,   # ldr r0,[pc,#8] -> 0x400DF000
        0xEA000000,   # b +8 (to 0x4010000C)
        0xE1A00000,
        0xE1A00000,
        0x400DF000,
    ])

    class _Sm2(_Sm):
        def __init__(self):
            self.blob = blob2
            self.n = len(blob2)

        def word(self, va):
            return struct.unpack_from("<I", self.blob, va - _SYNTH_BASE)[0]

    sm2 = _Sm2()
    # the add site would be 0x4010000C here; there is no add, so test that the
    # backward walk from 0x4010000C stops at the B and returns None for r0.
    dom2 = dominating_const(sm2, set(), _SYNTH_BASE + 0x0C, 0)
    check(dom2 is None, "filter control: a B between materialisation and use breaks dominance",
          hx(dom2))

    # real-code positive control for the backward resolver: 0x4001CA00's
    # ldr r5,[pc,#0x68] -> 0x40ADD5D4, then add r4,r5,#0x4F in the same block.
    dom3 = dominating_const(m, addrs_set, 0x4001CA0C, 5)
    check(dom3 == 0x40ADD5D4,
          "filter control: real code 0x4001CA04 ldr r5,=0x40ADD5D4 dominates 0x4001CA0C",
          hx(dom3))
    check(((dom3 or 0) + 0x4F) & 0xFFFFFFFF not in TARGETS,
          "filter control: that same-block result 0x40ADD623 is not a chain target")

    # real negative: the only ADD-immediate >= 0x40000000 in the closure is
    # 0x4000F4C8 addne ip,ip,#0x40000000; ip is not a materialised constant, so
    # no same-block candidate exists.
    w = m.word(0x4000F4C8)
    check((w >> 28) == 0x1 and ((w >> 21) & 0xF) == 0x4 and
          arm_imm8_rot(w & 0xFFF) == 0x40000000,
          "real ADD-imm control: 0x4000F4C8 is addne ip,ip,#0x40000000",
          hx(w))


T186_REGIONS = [
    ("R1", 0x4001CDA8, 0x4001CDFC, {4: 0, 5: 0x40E4AE50, 6: 1}, 0),
    ("R2", 0x404077A8, 0x404077C8,
     {0: frozenset({0x64, 0x14}), 14: frozenset({0x400035EC, 0x40400FFC})}, 1),
    ("C1", 0x4040771C, 0x40407770, {0: frozenset({0x14, 0x64}), 14: 0x404077B4}, 3),
    ("C2", 0x40041138, 0x40041188,
     {0: 0x40B8FF69, 1: 0x404076BC, 2: 0, 3: 4, 14: 0x40407768}, 4),
    ("C3", 0x4006A0E4, 0x4006A194,
     {0: 0, 1: frozenset({0x14, 0x64}), 2: 0x40406C30, 14: 0x400035EC}, 6),
    ("C4", 0x40406C30, 0x40406C40, {}, 0),
    ("C5", 0x4006E49C, 0x4006E4A4, {0: 0x413ACA60}, 0),
    ("C6", 0x404076BC, 0x40407714, {}, 2),
    ("C7", 0x40407398, 0x40407694, {}, 15),
]


def c4b_t186_reproduction(m: Model):
    print("\n== C4b  the corrected resolver reproduces T-186's nine regions ==")
    # T-186's store table (C1..C7 = 3,4,6,0,0,2,15; R2 = 1; R1 = 0).  A match
    # shows the instrument has not changed its answer on already-censused code,
    # so the callee numbers are comparable; it also shows the conditional-
    # return correction (this script) does not disturb those regions.
    counts = {}
    for name, lo, hi, entry, want in T186_REGIONS:
        stores, _, _, _, _ = analyse_region(m, lo, hi, set(), name)
        counts[name] = len(stores)
        check(len(stores) == want,
              "control (h): %s reproduces T-186's %d store(s)" % (name, want),
              str(len(stores)))
    print("INFO  reproduced counts: %s" %
          ", ".join("%s=%d" % (k, counts[k]) for k, _, _, _, _ in T186_REGIONS))


# ---------------------------------------------------------------------------
# Verdict
# ---------------------------------------------------------------------------


def c6_verdict(m: Model, resolved, stores):
    print("\n== C6  verdict ==")
    n_run = sum(1 for r in resolved if r[1] == "derived")
    print("INFO  one-hop callees censused: %d new" % n_run)
    print("INFO  reachable stores in those callees: %d" % len(stores))
    bad = [s for s in stores if s[5]]
    print("INFO  stores whose value set contains a chain target: %d" % len(bad))
    check(not HITS and not bad,
          "no one-hop callee store / materialisation / ALU result / same-block "
          "construction resolves to any of the five chain targets")


def main() -> int:
    global VERBOSE, DUMP_STORES
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--stores", action="store_true",
                    help="print the full one-hop store census as a Markdown table")
    args = ap.parse_args()
    VERBOSE = args.verbose
    DUMP_STORES = args.stores
    try:
        m = Model()
    except Exception as exc:
        print("ARTIFACT FAILURE: %s" % exc, file=sys.stderr)
        return 2
    c0_provenance(m)
    edges = c1_inputs(m)
    resolved = c2_closure(m, edges)
    stores = c3_callee_census(m, resolved)
    c4_positive_controls(m)
    c4b_t186_reproduction(m)
    c5_sameblock_filter(m)
    c6_verdict(m, resolved, stores)
    print("\n== RESULT ==")
    print("%d PASS, %d FAIL" % (PASS, FAIL))
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
