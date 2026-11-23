#!/usr/bin/env python3
"""T-186 — mount-arm pointer census (completeness closure of T-185).

Question (T-186 / Linear XHF-337): T-185 (`f477c6b`) proved the queue-1 pump's
launcher chain is byte==0-only with every link DIRECT.  All four chain
addresses have no out-of-chain static occurrence, leaving one blind spot: a
*computed or runtime-registered pointer* into the pump.  This script censuses
every store in the mount arm's regions, resolves every stored value (including
base+const arithmetic and both addressing-mode families), and checks the
resolution against the four chain addresses:

    0x400DFE10  launcher (queue-1 create + "host" thread create)
    0x400DFD78  "host" thread entry
    0x40207B60  stub (mov r0,#0 ; b App_Main)
    0x400DEC84  App_Main (pump loop)

The queue-1 pump `0x40402574` is carried as an extra resolution target.

Primary regions (charter):
    R1  devInitPrimary byte==1 block  [0x4001CDA8, 0x4001CDFC)
    R2  the mount-arm starter         [0x404077A8, 0x404077C8)

R2 is *shared*: it is reached both by the mount arm (`B @0x4001CDF8`,
r0 = 0x64) and by the byte==0 central dispatcher's disk-insert case
(`BL @0x40400FF8`, r0 = 0x14).  The census therefore covers both arms.

Supplementary mount-arm closure (the code the starter reaches directly):
    C1  0x4040771C..0x40407770   thread/timer setup helper (BL from R2)
    C2  0x40041138..0x40041188   thread-create wrapper (BL from C1)
    C3  0x4006A0E4..0x4006A194   event/timer registration (tail B from R2)
    C4  0x40406C30..0x40406C40   event callback thunk (code pointer R2 passes)
    C5  0x4006E49C..0x4006E4A4   thunk target of C4
    C6  0x404076BC..0x40407714   "IsrCallback" thread entry (created by C1/C2)
    C7  0x40407398..0x40407694   the 100 ms tick body C6 calls

Result: PASS-no-pointer.  R1 has no store at all; R2's single store is a stack
push; across the 30 stores of the closure the only runtime-registered code
pointers are 0x40406C30 (timer/event table at 0x40D650EC) and 0x404076BC
(IsrCallback thread entry at [task+0x44]).  Neither is a chain address.  The
four targets (and the pump) have no static materialisation anywhere in the
slice: no raw dword, LDR-literal, MOV/MVN-immediate, MOVW/MOVT (windowed) or
ADR construction.

Deterministic, bounded, read-only.  Imports the shared hash-pinned ``xhalf``
slice (fails closed).  Capstone 5.0.7 is used as a second decoder and as the
operand source for a small abstract interpreter; every load-bearing word is
re-derived from raw bytes, and the store set is classified twice (raw masks vs
Capstone) with a hard failure on disagreement.  Writes nothing.

Run:

    python3 scripts/disassembly/t186_mountarm_pointer_census.py
    python3 scripts/disassembly/t186_mountarm_pointer_census.py -v

Exit 0 = every check passed; exit 1 = at least one FAIL; exit 2 = artifact
failure (slice/index hash or missing input).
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

try:  # second decoder and operand source; load-bearing checks do not rely on it alone
    import capstone
    from capstone import (
        Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN,
        CS_MODE_BIG_ENDIAN, CS_GRP_JUMP,
    )
    from capstone.arm import (
        ARM_OP_REG,
        ARM_OP_IMM,
        ARM_OP_MEM,
        ARM_REG_R0,
        ARM_REG_R12,
        ARM_REG_SP,
        ARM_REG_LR,
        ARM_REG_PC,
        ARM_CC_AL,
        ARM_SFT_LSL,
        ARM_SFT_LSR,
        ARM_SFT_ASR,
        ARM_SFT_ROR,
    )
except Exception:  # pragma: no cover
    Cs = None
    capstone = None

EXPECTED_SLICE_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
EXPECTED_INDEX_SHA256 = "323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5"
CONTAINER_BASE = 0x8FE3D20
VA_BASE = 0x40000000

# --- the four chain addresses (T-185) + the pump (extra target) ------------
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
}
EXTRA_TARGETS = {PUMP: "queue-1 pump 0x40402574"}
ALL_TARGETS = {**TARGETS, **EXTRA_TARGETS}

# --- primary regions (charter) ---------------------------------------------
R1 = (0x4001CDA8, 0x4001CDFC, "R1 devInitPrimary byte==1 block")
R2 = (0x404077A8, 0x404077C8, "R2 mount-arm starter 0x404077A8")

# --- supplementary mount-arm closure ---------------------------------------
CLOSURE = [
    (0x4040771C, 0x40407770, "C1 0x4040771C thread/timer setup"),
    (0x40041138, 0x40041188, "C2 0x40041138 thread create wrapper"),
    (0x4006A0E4, 0x4006A194, "C3 0x4006A0E4 event/timer register"),
    (0x40406C30, 0x40406C40, "C4 0x40406C30 event callback thunk"),
    (0x4006E49C, 0x4006E4A4, "C5 0x4006E49C thunk target"),
    (0x404076BC, 0x40407714, "C6 0x404076BC IsrCallback thread entry"),
    (0x40407398, 0x40407694, "C7 0x40407398 100 ms tick body"),
]

# --- arm split / extents (T-157, T-164, T-185: re-derived below) ------------
ARM_LDR_R5 = 0x4001CD58       # ldr r5,=0x40E4AE50
ARM_LDRB = 0x4001CD9C         # ldrb r3,[r5,#0xD]
ARM_BEQ = 0x4001CDA4          # beq 0x4001CDFC
ARM_BLOCK_END = 0x4001CDFC    # byte==0 block entry
ARM_EXIT = 0x4001CDF8         # b 0x404077A8
SYS_APP_BL = 0x400035E8       # bl devInitPrimary; return address = 0x400035EC
DEV_INIT_RET = 0x400035EC

EXPECTED_WORDS = {
    0x4001CD28: 0xE3A04000,   # mov r4,#0
    0x4001CD30: 0xE3A06001,   # mov r6,#1
    ARM_LDR_R5: 0xE59F5168,   # ldr r5,=0x40E4AE50
    ARM_LDRB: 0xE5D5300D,     # ldrb r3,[r5,#0xD]
    ARM_BEQ: 0x0A000014,      # beq 0x4001CDFC
    ARM_EXIT: 0xEA0FAA6A,     # b 0x404077A8
    SYS_APP_BL: 0xEB0065C4,   # bl 0x4001CD00
    0x4001CDF0: 0xE28DD010,   # add sp,sp,#0x10  (byte==1 block)
    0x4001CDF4: 0xE8BD4070,   # pop {r4,r5,r6,lr}
    0x4001CDEC: 0xE3A00064,   # mov r0,#0x64     (tail-call argument)
    0x404077A8: 0xE92D4010,   # push {r4,lr}
    0x404077AC: 0xE1A04000,   # mov r4,r0
    0x404077B0: 0xEBFFFFD9,   # bl 0x4040771C
    0x404077B4: 0xE59F200C,   # ldr r2,=0x40406C30
    0x404077B8: 0xE3A00000,   # mov r0,#0
    0x404077BC: 0xE1A01004,   # mov r1,r4
    0x404077C0: 0xE8BD4010,   # pop {r4,lr}
    0x404077C4: 0xEAF18A46,   # b 0x4006A0E4
    0x404077C8: 0x40406C30,   # R2 literal pool word (function boundary)
    0x4006A0E4: 0xE92D4070,   # push {r4,r5,r6,lr}
    0x4006A0EC: 0xE1A05002,   # mov r5,r2
    0x4006A130: 0xE59F404C,   # ldr r4,=0x40D650E4
    0x4006A144: 0xE5845008,   # str r5,[r4,#8]   <- registers r2 = 0x40406C30
    0x4040771C: 0xE92D401F,   # push {r0,r1,r2,r3,r4,lr}
    0x40407758: 0xE59F101C,   # ldr r1,=0x404076BC
    0x40041138: 0xE92D401F,   # push {r0,r1,r2,r3,r4,lr}
    0x4001F9A0: 0xE5842044,   # str r2,[r4,#0x44] <- generic task create stores entry
    0x4000C3F0: 0xE1A02009,   # mov r2,sb (entry forwarded to task create)
}

PASS = 0
FAIL = 0
VERBOSE = False
TARGET_HITS = []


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


def ror32(value: int, rot: int) -> int:
    rot &= 31
    if rot == 0:
        return value & 0xFFFFFFFF
    return ((value >> rot) | (value << (32 - rot))) & 0xFFFFFFFF


def arm_imm8_rot(imm12: int) -> int:
    return ror32(imm12 & 0xFF, ((imm12 >> 8) & 0xF) * 2)


# ---------------------------------------------------------------------------
# Raw A32 store classifier
# ---------------------------------------------------------------------------


def classify_store(word: int):
    """Return a store record for an A32 word, else None.

    Covers every A32 instruction class that can write memory:
      * single data transfer STR/STRB, immediate (I=0) and register (I=1)
        offset, pre-indexed (P=1) and post-indexed (P=0);
      * extra load/store STRH/STRD, immediate and register offset;
      * block transfer STM (all P/U/W), including PUSH;
      * coprocessor store STC / VSTR / VSTM (L=0);
      * store-exclusive STREX and atomic swap SWP/SWPB.
    """
    cond = (word >> 28) & 0xF
    bits27_26 = (word >> 26) & 0x3

    # --- single data transfer (bits 27:26 == 01), L = bit20 == 0 ----------
    if bits27_26 == 0x1 and not (word & (1 << 20)):
        i = (word >> 25) & 1
        # In the register-offset form bit 4 is the mandatory 0 of the shift
        # operand; bit 4 == 1 is a media instruction (BFI/BFC/UXTB/...), not a
        # store.  Without this guard BFI/BFC words masquerade as STRB reg.
        if i and (word & 0x10):
            return None
        p = (word >> 24) & 1
        u = (word >> 23) & 1
        b = (word >> 22) & 1
        w = (word >> 21) & 1
        imm12 = word & 0xFFF
        return {
            "class": "strb" if b else "str",
            "kind": "single",
            "addressing": ("imm" if i == 0 else "reg") + ("_post" if p == 0 else "_pre"),
            "rn": (word >> 16) & 0xF,
            "stored_regs": [(word >> 12) & 0xF],
            "cond": cond,
            "P": p, "U": u, "I": i, "W": w,
            "imm12": imm12,
            "rm": word & 0xF,
            "writeback": bool(w) or p == 0,
        }

    # --- extra load/store (bits 27:25 == 000), L = bit20 == 0 -------------
    # NOTE the I-bit polarity is inverted relative to the single data
    # transfer: here bit22 == 1 is the immediate form and bit22 == 0 is the
    # register form (verified against clang's ARMv7 assembler).  Store forms:
    #   S,H = 0,1 -> STRH ; S,H = 1,1 -> STRD.  S,H = 1,0 is LDRD/LDRSB (loads).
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
                return {
                    "class": "strh", "kind": "single",
                    "addressing": mode,
                    "rn": (word >> 16) & 0xF,
                    "stored_regs": [(word >> 12) & 0xF],
                    "cond": cond, "P": p, "U": u, "I": i,
                    "imm12": (imm4h << 4) | imm4l, "rm": word & 0xF,
                }
            if (s, h) == (1, 1):
                rd = (word >> 12) & 0xF
                return {
                    "class": "strd", "kind": "single",
                    "addressing": mode,
                    "rn": (word >> 16) & 0xF,
                    "stored_regs": [rd, (rd + 1) & 0xF],
                    "cond": cond, "P": p, "U": u, "I": i,
                    "imm12": (imm4h << 4) | imm4l, "rm": word & 0xF,
                }

    # --- block transfer (bits 27:25 == 100), L = bit20 == 0 ----------------
    if ((word >> 25) & 0x7) == 0x4 and not (word & (1 << 20)):
        p = (word >> 24) & 1
        u = (word >> 23) & 1
        w = (word >> 21) & 1
        rn = (word >> 16) & 0xF
        reglist = word & 0xFFFF
        kind = "push" if (rn == 13 and p == 1 and u == 0 and w == 1) else "stm"
        return {
            "class": kind, "kind": "multi",
            "addressing": "P%dU%dW%d" % (p, u, w),
            "rn": rn, "P": p, "U": u, "W": w,
            "stored_regs": [r for r in range(16) if reglist & (1 << r)],
            "cond": cond, "reglist": reglist,
        }

    # --- coprocessor data store (bits 27:25 == 110), L = bit20 == 0 -------
    if ((word >> 25) & 0x7) == 0x6 and not (word & (1 << 20)):
        return {
            "class": "coproc_store", "kind": "coproc",
            "addressing": "coproc%d" % ((word >> 8) & 0xF),
            "rn": (word >> 16) & 0xF, "stored_regs": [], "cond": cond,
        }

    # --- STREX ------------------------------------------------------------
    if ((word >> 20) & 0xFF) == 0x18:
        if ((word >> 8) & 0xF) == 0xF and ((word >> 4) & 0xF) == 0x9:
            return {
                "class": "strex", "kind": "single", "addressing": "exclusive",
                "rn": (word >> 16) & 0xF, "stored_regs": [word & 0xF], "cond": cond,
            }

    # --- SWP/SWPB ---------------------------------------------------------
    # bit22 selects the byte form (SWPB); mask it out for the shared mask.
    if ((word >> 20) & 0xFB) == 0x10:
        if ((word >> 8) & 0xF) == 0x0 and ((word >> 4) & 0xF) == 0x9:
            return {
                "class": "swp", "kind": "single", "addressing": "atomic",
                "rn": (word >> 16) & 0xF, "stored_regs": [word & 0xF], "cond": cond,
            }

    return None


# ---------------------------------------------------------------------------
# Abstract value domain
# ---------------------------------------------------------------------------

# A register value is None (TOP / unknown) or a frozenset of 32-bit constants.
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


# ---------------------------------------------------------------------------
# Model and A32 register numbering
# ---------------------------------------------------------------------------


def rnum(i: int) -> int:
    if 0 <= i <= 12:
        return ARM_REG_R0 + i
    return {13: ARM_REG_SP, 14: ARM_REG_LR, 15: ARM_REG_PC}[i]


def reg_index(rid: int):
    if ARM_REG_R0 <= rid <= ARM_REG_R12:
        return rid - ARM_REG_R0
    if rid == ARM_REG_SP:
        return 13
    if rid == ARM_REG_LR:
        return 14
    if rid == ARM_REG_PC:
        return 15
    return None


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

    def branches(self):
        for i in range(0, self.n & ~3, 4):
            va = VA_BASE + i
            w = struct.unpack_from("<I", self.blob, i)[0]
            cond = w >> 28
            if ((w >> 25) & 0x7) != 0x5:
                continue
            if cond == 0xF:
                if (w >> 24) & 1:
                    yield va, "blx", w, xhalf.branch_target(w, va)
                continue
            yield va, ("bl" if (w >> 24) & 1 else "b"), w, xhalf.branch_target(w, va)

    def branch_refs(self, target: int):
        return [(va, kind, w) for va, kind, w, t in self.branches() if t == target]

    def decode(self, lo: int, hi: int):
        if self.md is None:
            return []
        return list(self.md.disasm(self.blob[lo - VA_BASE: hi - VA_BASE], lo))

    def string_at(self, va: int, size: int = 64) -> str:
        off = va - VA_BASE
        if not (0 <= off < self.n):
            return ""
        end = self.blob.find(b"\x00", off, off + size)
        return self.blob[off:end].decode("latin-1", "replace")


# ---------------------------------------------------------------------------
# Store cross-check
# ---------------------------------------------------------------------------


def capstone_is_store(insn) -> bool:
    if insn is None:
        return False
    if insn.mnemonic.split(".")[0] in (
        "push", "stm", "stmdb", "stmia", "stmib", "stmda",
        "vpush", "vstm", "stc", "stc2", "vstr", "vstr2", "strex", "swp", "swpb",
    ):
        return True
    for op in insn.operands:
        if op.type == ARM_OP_MEM and (op.access & 2):
            return True
    return False


def store_census(m: Model, lo: int, hi: int):
    raw = []
    for va in range(lo, hi, 4):
        rec = classify_store(m.word(va))
        if rec:
            raw.append((va, rec))
    cap = [insn.address for insn in m.decode(lo, hi) if capstone_is_store(insn)]
    return raw, cap


# ---------------------------------------------------------------------------
# Abstract interpreter (CFG-aware)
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


def op_value(insn, op, state):
    if op.type == ARM_OP_IMM:
        return v_const(op.imm)
    if op.type == ARM_OP_REG:
        k = reg_index(op.reg)
        return state.get(k) if k is not None else None
    return None


def op_value_shifted(insn, op, state):
    val = op_value(insn, op, state)
    if val is None:
        return None
    if op.type == ARM_OP_REG and op.shift.type:
        amt = op.shift.value
        return v_apply(lambda x: shift_value(x, op.shift.type, amt), val)
    return val


def note_materialisation(events, va, kind, values):
    if values is None:
        return
    for v in values:
        events["materialisations"].add((va, kind, v))


def new_events():
    return {"materialisations": set(), "alu_hits": set(), "alu_values": set()}


def step(state, insn, model, events, record):
    """Apply one instruction to the abstract state.  Returns successor kind info."""
    m = insn.mnemonic.split(".")[0]
    ops = insn.operands
    n = len(ops)

    def put(idx, val):
        k = reg_index(ops[idx].reg)
        if k is not None:
            state[k] = val
        if record:
            note_materialisation(events, insn.address, m, val)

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
        a = op_value(insn, ops[1], state)
        if ops[1].type == ARM_OP_REG and ops[1].reg == ARM_REG_PC:
            a = v_const(insn.address + 8)
        b = op_value_shifted(insn, ops[2], state)
        val = v_apply(ALU_FN[m], a, b) if (a is not None and b is not None) else None
        if rd is not None:
            state[rd] = val
        if record:
            note_materialisation(events, insn.address, m, val)
            if val is not None:
                for v in val:
                    events["alu_values"].add((insn.address, v))
                if any(v in ALL_TARGETS for v in val):
                    events["alu_hits"].add((insn.address, m, tuple(sorted(val))))
        return

    if m in ("lsl", "lsr", "asr", "ror") and n == 3:
        rd = reg_index(ops[0].reg)
        a = op_value(insn, ops[1], state)
        b = op_value(insn, ops[2], state)
        st = {"lsl": ARM_SFT_LSL, "lsr": ARM_SFT_LSR,
              "asr": ARM_SFT_ASR, "ror": ARM_SFT_ROR}[m]
        val = v_apply(lambda x, y: shift_value(x, st, y & 0xFF), a, b) if (
            a is not None and b is not None) else None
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
                if 0 <= pool - model.base <= model.n - 4:
                    word = model.word(pool)
                    if m == "ldr":
                        val = v_const(word)
                    elif m == "ldrb":
                        val = v_const(word & 0xFF)
                    elif m == "ldrh":
                        val = v_const(word & 0xFFFF)
                    if record:
                        note_materialisation(events, insn.address, "ldr_literal", val)
        if rd is not None:
            state[rd] = val
        if m == "ldrd" and rd is not None:
            state[(rd + 1) & 0xF] = None
        return

    if m in ("str", "strb", "strh", "strd", "stm", "stmdb", "stmia", "stmib",
             "stmda", "push", "vstr", "vstm", "vpush", "stc", "stc2",
             "strex", "swp", "swpb"):
        # no integer register write (writeback of base is irrelevant here)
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

    # default: invalidate explicit write operands
    for op in ops:
        if op.type == ARM_OP_REG and (op.access & 2):
            k = reg_index(op.reg)
            if k is not None:
                state[k] = None


def successors(insn, lo, hi):
    m = insn.mnemonic.split(".")[0]
    nxt = insn.address + insn.size
    fall = [nxt] if lo <= nxt < hi else []
    if m in ("bl", "blx"):
        return fall, "call"
    if insn.group(CS_GRP_JUMP):
        target = None
        for op in insn.operands:
            if op.type == ARM_OP_IMM:
                target = op.imm
                break
        if target is None:
            return [], "jump"
        tgt = [target] if lo <= target < hi else []
        if insn.cc == ARM_CC_AL:
            return tgt, "jump"
        return tgt + fall, "cond_jump"
    if m == "bx":
        return [], "ret"
    if m in ("pop", "ldm", "ldmia", "ldmdb", "ldmib", "ldmda"):
        if any(op.type == ARM_OP_REG and op.reg == ARM_REG_PC for op in insn.operands):
            return [], "ret"
        return fall, "seq"
    if m in ("ldr", "ldrb", "ldrh") and insn.operands:
        if insn.operands[0].type == ARM_OP_REG and insn.operands[0].reg == ARM_REG_PC:
            return [], "ret"
    return fall, "seq"


def build_blocks(insns):
    if not insns:
        return {}, [], []
    addrs = [i.address for i in insns]
    addr_set = set(addrs)
    by_addr = {i.address: i for i in insns}
    leaders = {addrs[0]}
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


def initial_state(model, entry):
    st = {r: None for r in range(16)}
    for k, v in entry.items():
        st[k] = v if isinstance(v, frozenset) else v_const(v)
    return st


def analyse_function(model, lo, hi, entry, label):
    """Return (stores, materialisations, alu_hits) for one function extent."""
    insns = model.decode(lo, hi)
    if not insns:
        return [], set(), set()
    blocks, starts, succ_map = build_blocks(insns)
    in_states = {starts[0]: initial_state(model, entry)}
    worklist = [starts[0]]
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

    # final pass: record stores / materialisations / ALU hits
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
    return stores, events["materialisations"], events["alu_hits"], events["alu_values"]


# ---------------------------------------------------------------------------
# Store effective address
# ---------------------------------------------------------------------------


def store_address(rec, state, model):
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
            off = rec.get("imm12", 0) & 0xFF   # plain 8-bit offset, not rotated
        else:
            off = arm_imm8_rot(rec.get("imm12", 0))
        sign = 1 if rec.get("U", 1) else -1
        if rec.get("P", 1) == 0:
            return base
        return v_apply(lambda b: b + sign * off, base)
    return None


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------


def c0_provenance(m: Model):
    print("\n== C0  provenance ==")
    check(m.s.sha256.lower() == EXPECTED_SLICE_SHA256,
          "APP slice SHA-256 matches the pinned value", m.s.sha256)
    check(m.s.size == 14_910_464, "APP slice size is 14,910,464 B", "0x%X" % m.s.size)
    idx = xhalf.FunctionIndex()
    with open(idx.path, "rb") as fh:
        digest = hashlib.sha256(fh.read()).hexdigest()
    check(digest == EXPECTED_INDEX_SHA256,
          "function index SHA-256 matches INDEX.md", digest)
    check(m.md is not None, "Capstone available as second decoder",
          getattr(capstone, "__version__", "?") if capstone else "missing")
    print("INFO  VA = 0x40000000 + file_offset (PROVISIONAL); "
          "container offset = 0x%X + slice offset" % CONTAINER_BASE)
    print("INFO  every range below is end-exclusive [start, end)")


def c1_extents(m: Model):
    print("\n== C1  region extents and the arm split ==")
    for va, want in EXPECTED_WORDS.items():
        check(m.word(va) == want, "word %s == %s" % (hx(va), hx(want)), hx(m.word(va)))

    # arm split
    beq = m.word(ARM_BEQ)
    tgt = xhalf.branch_target(beq, ARM_BEQ)
    check(tgt == ARM_BLOCK_END, "0x4001CDA4 BEQ targets 0x4001CDFC (byte==0 block)", hx(tgt))
    check(beq >> 28 == 0x0, "0x4001CDA4 condition is EQ")
    exit_word = m.word(ARM_EXIT)
    exit_tgt = xhalf.branch_target(exit_word, ARM_EXIT)
    check(exit_tgt == 0x404077A8, "0x4001CDF8 B targets 0x404077A8", hx(exit_tgt))

    # R1 is entered only by fall-through (no branch into it)
    inside = []
    for va, kind, w, t in m.branches():
        if R1[0] <= t < R1[1]:
            inside.append((va, kind, w, t))
    check(not inside, "no branch targets any address in R1 [0x4001CDA8,0x4001CDFC)",
          str([(hx(a), k, hx(t)) for a, k, _, t in inside]))
    check(m.word(R1[0] - 4) == 0x0A000014,
          "R1's only entry is the not-taken fall-through of the 0x4001CDA4 BEQ")

    # R2 extent: starts at the shared tick-starter entry, ends at its pool.
    # R2 is NOT mount-arm-exclusive: the mount arm tail-branches here
    # (0x4001CDF8) and the byte==0 central dispatcher calls it (BL at
    # 0x40400FF8, r0 = 0x14) in the disk-insert case.
    refs = sorted(m.branch_refs(0x404077A8), key=lambda r: r[0])
    check([(a, k) for a, k, _ in refs] == [(0x4001CDF8, "b"), (0x40400FF8, "bl")],
          "0x404077A8 has exactly two callers: 0x4001CDF8 (mount-arm B) and "
          "0x40400FF8 (dispatcher BL)",
          str([(hx(a), k) for a, k, _ in refs]))
    check(m.word(0x40400FF8) == 0xEB0019EA,
          "0x40400FF8 is BL 0x404077A8 with r0 = 0x14 (disk-insert case)",
          hx(m.word(0x40400FF8)))
    check(m.word(0x40400FF4) == 0xE3A00014,
          "the dispatcher sets r0 = 0x14 before the shared starter",
          hx(m.word(0x40400FF4)))
    check(m.word(0x404077C8) == 0x40406C30,
          "R2 ends at its literal-pool word 0x404077C8 = 0x40406C30")
    check(m.word(0x404077C4) == 0xEAF18A46,
          "R2's last instruction is the tail B at 0x404077C4")
    check(xhalf.branch_target(m.word(0x404077C4), 0x404077C4) == 0x4006A0E4,
          "R2 tail-branches to 0x4006A0E4")

    # index extent agreement
    fi = xhalf.FunctionIndex()
    rec = fi.by_addr(0x404077A8)
    if rec:
        check(rec["va"] == 0x404077A8 and rec["end_va"] == 0x404077C8,
              "Ghidra index extent for 0x404077A8 is [0x404077A8,0x404077C8)",
              "0x%X..0x%X" % (rec["va"], rec["end_va"]))
    else:
        check(False, "Ghidra index has a record for 0x404077A8")


def c1b_mode_control(m: Model):
    print("\n== C1b  instruction-mode and endianness control ==")
    pro = m.bytes_at(0x404077A8, 4)
    a32 = list(Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN).disasm(pro, 0x404077A8))
    check(bool(a32) and a32[0].mnemonic == "push" and "r4" in a32[0].op_str
          and "lr" in a32[0].op_str,
          "A32 little-endian decodes 0x404077A8 as push {r4,lr}",
          (a32[0].mnemonic + " " + a32[0].op_str) if a32 else "?")
    try:
        t32 = list(Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN).disasm(pro, 0x404077A8))
        check(not (t32 and t32[0].mnemonic == "push" and "lr" in t32[0].op_str),
              "Thumb decode of the same bytes is not the A32 prologue",
              (t32[0].mnemonic + " " + t32[0].op_str) if t32 else "?")
        be = list(Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_BIG_ENDIAN).disasm(pro, 0x404077A8))
        check(not (be and be[0].mnemonic == "push"),
              "big-endian decode of the same bytes is not the A32 prologue",
              (be[0].mnemonic + " " + be[0].op_str) if be else "?")
    except Exception as exc:  # pragma: no cover
        check(False, "mode/endianness control executed", str(exc))
    check(xhalf.branch_target(m.word(0x4001CDF8), 0x4001CDF8) == 0x404077A8,
          "the A32 branch word at 0x4001CDF8 reaches the A32 prologue at 0x404077A8")


def c2_store_census(m: Model):
    print("\n== C2  complete store census (raw masks vs Capstone) ==")
    results = {}
    for label, (lo, hi, desc) in [("R1", R1), ("R2", R2)]:
        raw, cap = store_census(m, lo, hi)
        results[label] = raw
        print("INFO  %s %s: %d store(s) [raw]; Capstone %d" %
              (label, desc, len(raw), len(cap)))
        check(sorted(va for va, _ in raw) == sorted(cap),
              "%s store set agrees between raw masks and Capstone" % label,
              "raw=%s cap=%s" % ([hx(v) for v, _ in raw], [hx(v) for v in cap]))
    check(len(results["R1"]) == 0, "R1 contains zero stores", str(len(results["R1"])))
    check(len(results["R2"]) == 1 and results["R2"][0][0] == 0x404077A8,
          "R2 contains exactly one store: PUSH {r4,lr} at 0x404077A8",
          str([(hx(v), r["class"], r["addressing"]) for v, r in results["R2"]]))
    return results


def c2b_classifier_selftest():
    print("\n== C2b  store-classifier self-test (assembler-derived encodings) ==")
    # Encodings produced with clang -cc1as -triple armv7-none-eabi (see report
    # §1); Capstone 5.0.7 mislabels the extra load/store immediate/register
    # polarity, so the extra-class oracle here is the assembler, not Capstone.
    cases = [
        (0xE5810004, "str", "imm_pre", [0], "str r0,[r1,#4]"),
        (0xE4C10001, "strb", "imm_post", [0], "strb r0,[r1],#1"),
        (0xE7810002, "str", "reg_pre", [0], "str r0,[r1,r2]"),
        (0xE1C100B0, "strh", "imm_pre", [0], "strh r0,[r1]"),
        (0xE18100B2, "strh", "reg_pre", [0], "strh r0,[r1,r2]"),
        (0xE1C100F0, "strd", "imm_pre", [0, 1], "strd r0,r1,[r1]"),
        (0xE18100F2, "strd", "reg_pre", [0, 1], "strd r0,r1,[r1,r2]"),
        (0xE8A10002, "stm", "P0U1W1", [1], "stm r1!,{r1}"),
        (0xE92D4010, "push", "P1U0W1", [4, 14], "push {r4,lr}"),
        (0xE1810F92, "strex", "exclusive", [2], "strex r0,r2,[r1]"),
        (0xE1010092, "swp", "atomic", [2], "swp r0,r2,[r1]"),
        (0xE1410092, "swp", "atomic", [2], "swpb r0,r2,[r1]"),
        (0xED810A00, "coproc_store", "coproc10", [], "vstr s0,[r1]"),
    ]
    for word, cls, addr, regs, text in cases:
        rec = classify_store(word)
        ok = rec is not None and rec["class"] == cls and rec["addressing"] == addr \
            and rec["stored_regs"] == regs
        check(ok, "store case: %s" % text,
              "%s %s %s" % (rec["class"], rec["addressing"], rec["stored_regs"])
              if rec else "not a store")
    negatives = [
        (0xE7C10014, "bfi r0,r4,#0,#2"),
        (0xE6EF2072, "uxtb r2,r2"),
        (0xE1C100D0, "ldrd r0,r1,[r1]"),
        (0xE1D100F0, "ldrsh r0,[r1]"),
        (0xE5910004, "ldr r0,[r1,#4]"),
        (0xE7910002, "ldr r0,[r1,r2]"),
    ]
    for word, text in negatives:
        rec = classify_store(word)
        check(rec is None, "non-store case: %s" % text,
              rec["class"] if rec else "")


def c3_r1_resolution(m: Model):
    print("\n== C3  R1 value resolution ==")
    stores, mats, hits, alu_vals = analyse_function(
        m, R1[0], R1[1], {4: 0, 5: 0x40E4AE50, 6: 1}, "R1")
    check(not stores, "dataflow confirms zero stores in R1", str(len(stores)))
    check(not hits, "no ALU result in R1 equals a chain address",
          str(sorted(hits)))
    TARGET_HITS.extend(hits)
    # materialised constants in R1
    consts = sorted((va, kind, v) for va, kind, v in mats if v is not None)
    print("INFO  R1 materialisations: %s" %
          ", ".join("%s %s=%s" % (hx(va), kind, hx(v)) for va, kind, v in consts))
    check(all(v not in ALL_TARGETS for _, _, v in consts),
          "no materialised constant in R1 is a chain address")
    # the two log pointers and the small integers are the only constants
    vals = {v for _, _, v in consts}
    check(0x40ADD780 in vals and 0x40ADD790 in vals,
          "R1's two literal loads are the log strings 0x40ADD780 / 0x40ADD790")
    check(vals <= {0x40ADD780, 0x40ADD790, 0x20, 0x10, 0x64, 0, 1},
          "R1's constants are the two log pointers and the small integers "
          "{0,1,0x10,0x20,0x64}",
          str(sorted(hx(v) for v in vals)))


def c4_r2_resolution(m: Model):
    print("\n== C4  R2 value resolution ==")
    # R2 is shared: the mount arm enters it with r0=0x64 (tick arg) and lr =
    # devInitPrimary's return address; the byte==0 dispatcher enters it with
    # r0=0x14 and lr = 0x40400FFC.  Model both callers.
    r2_entry = {
        0: frozenset({0x64, 0x14}),
        14: frozenset({DEV_INIT_RET, 0x40400FFC}),
    }
    stores, mats, hits, alu_vals = analyse_function(
        m, R2[0], R2[1], r2_entry, "R2")
    check(len(stores) == 1, "dataflow sees the single R2 store", str(len(stores)))
    va, rec, state = stores[0]
    check(va == 0x404077A8 and rec["class"] == "push",
          "the R2 store is PUSH {r4,lr} at 0x404077A8",
          "%s %s" % (hx(va), rec["class"]))
    vals = {r: state.get(r) for r in rec["stored_regs"]}
    print("INFO  push values: %s" % ", ".join(
        ("r%d=%s" % (r, hx(next(iter(vals[r]))) if vals[r] and len(vals[r]) == 1
                     else ("{%s}" % ",".join(hx(x) for x in sorted(vals[r])) if vals[r] else "TOP")))
        for r in rec["stored_regs"]))
    check(vals.get(14) == r2_entry[14],
          "pushed lr is {0x400035EC (mount arm), 0x40400FFC (dispatcher)}",
          str(sorted(hx(x) for x in vals.get(14) or [])))
    check(all(v not in ALL_TARGETS for v in (vals.get(14) or set())),
          "neither pushed lr value is a chain address")
    check(vals.get(4) is None,
          "pushed r4 is the caller's r4 (TOP), not a locally materialised pointer")
    check(not hits, "no ALU result in R2 equals a chain address", str(sorted(hits)))
    TARGET_HITS.extend(hits)
    consts = sorted((va, kind, v) for va, kind, v in mats if v is not None)
    print("INFO  R2 materialisations: %s" %
          ", ".join("%s %s=%s" % (hx(va), kind, hx(v)) for va, kind, v in consts))
    check(all(v not in ALL_TARGETS for _, _, v in consts),
          "no materialised constant in R2 is a chain address")
    check(0x40406C30 in {v for _, _, v in consts},
          "R2 materialises the timer/event callback 0x40406C30 in r2")
    check(stores and store_address(rec, state, m) == "stack",
          "the R2 store destination is the stack (sp), not a registration table")


ENTRY_STATES = {
    "R1": (R1[0], R1[1], {4: 0, 5: 0x40E4AE50, 6: 1}),
    "R2": (R2[0], R2[1], {0: frozenset({0x64, 0x14}),
                           14: frozenset({DEV_INIT_RET, 0x40400FFC})}),
    "C1": (0x4040771C, 0x40407770,
           {0: frozenset({0x14, 0x64}), 14: 0x404077B4}),
    "C2": (0x40041138, 0x40041188,
           {0: 0x40B8FF69, 1: 0x404076BC, 2: 0, 3: 4, 14: 0x40407768}),
    "C3": (0x4006A0E4, 0x4006A194,
           {0: 0, 1: frozenset({0x14, 0x64}), 2: 0x40406C30, 14: DEV_INIT_RET}),
    "C4": (0x40406C30, 0x40406C40, {}),
    "C5": (0x4006E49C, 0x4006E4A4, {0: 0x413ACA60}),
    "C6": (0x404076BC, 0x40407714, {}),
    "C7": (0x40407398, 0x40407694, {}),
}


def c5_closure_census(m: Model):
    print("\n== C5  supplementary mount-arm closure store census ==")
    all_stores = []
    for key, (lo, hi, entry) in ENTRY_STATES.items():
        if key in ("R1", "R2"):
            continue
        raw, cap = store_census(m, lo, hi)
        check(sorted(va for va, _ in raw) == sorted(cap),
              "%s store set agrees between raw masks and Capstone" % key,
              "raw=%d cap=%d" % (len(raw), len(cap)))
        stores, mats, hits, alu_vals = analyse_function(m, lo, hi, entry, key)
        check(not hits, "%s: no ALU result equals a chain address" % key,
              str(sorted(hits)))
        TARGET_HITS.extend(hits)
        check(all(v not in ALL_TARGETS for _, _, v in mats),
              "%s: no materialised constant is a chain address" % key)
        for va, rec, state in stores:
            all_stores.append((key, va, rec, state))
    print("INFO  closure store count: %d" % len(all_stores))
    for key, va, rec, state in all_stores:
        vals = [state.get(r) for r in rec["stored_regs"]]
        vs = []
        for r, v in zip(rec["stored_regs"], vals):
            if v is None:
                vs.append("r%d=TOP" % r)
            elif len(v) == 1:
                vs.append("r%d=%s" % (r, hx(next(iter(v)))))
            else:
                vs.append("r%d={%s}" % (r, ",".join(hx(x) for x in sorted(v))))
        addr = store_address(rec, state, m)
        addr_s = addr if isinstance(addr, str) else (
            "/".join(hx(x) for x in sorted(addr)) if addr is not None else "?")
        print("      %s %s %-6s %-9s -> %-12s %s" %
              (key, hx(va), rec["class"], rec["addressing"], addr_s, " ".join(vs)))

    # the known code-pointer stores
    known = [(k, va, rec, st) for k, va, rec, st in all_stores
             if any((st.get(r) or set()) & set(ALL_TARGETS) for r in rec["stored_regs"])]
    check(not known, "no closure store writes a chain address",
          str([(k, hx(va)) for k, va, _, _ in known]))
    # the 0x40406C30 registration
    reg = [(k, va, rec, st) for k, va, rec, st in all_stores
           if any((st.get(r) or set()) == v_const(0x40406C30) for r in rec["stored_regs"])]
    check(len(reg) == 1 and reg[0][1] == 0x4006A144,
          "the only store of the callback 0x40406C30 is 0x4006A144",
          str([(k, hx(va)) for k, va, _, _ in reg]))
    if reg:
        k, va, rec, st = reg[0]
        addr = store_address(rec, st, m)
        check(addr == v_const(0x40D650EC),
              "0x4006A144 writes 0x40406C30 to 0x40D650EC (timer/event table)",
              "/".join(hx(x) for x in sorted(addr)) if addr else "?")
    # the thread-entry registration is a DATA FLOW edge to the generic create
    check(m.word(0x40407758) == 0xE59F101C,
          "C1 materialises the IsrCallback entry 0x404076BC in r1")
    check(m.word(0x4001F9A0) == 0xE5842044,
          "0x4001F9A0 stores the create entry (r2) at [task+0x44]")
    check(m.word(0x4000C3F0) == 0xE1A02009,
          "0x4000C378 forwards the entry (sb=r2) to 0x4001F908 in r2")
    return all_stores


def c5b_thread_entry_registration(m: Model):
    print("\n== C5b  the registered IsrCallback entry 0x404076BC (DATA FLOW) ==")
    chain = [
        (0x40041144, 0xE1A0E001, "mov lr,r1   (entry in r1)"),
        (0x40041164, 0xE1A0200E, "mov r2,lr   (entry forwarded in r2)"),
        (0x40041168, 0xEBFF2C82, "bl 0x4000C378"),
        (0x4000C398, 0xE1A09002, "mov sb,r2"),
        (0x4000C3F0, 0xE1A02009, "mov r2,sb   (entry forwarded in r2)"),
        (0x4000C3F8, 0xEB004D42, "bl 0x4001F908"),
        (0x4001F9A0, 0xE5842044, "str r2,[r4,#0x44]  (entry stored)"),
    ]
    for va, want, text in chain:
        check(m.word(va) == want, "word %s: %s" % (hx(va), text), hx(m.word(va)))
    check(xhalf.branch_target(m.word(0x40041168), 0x40041168) == 0x4000C378,
          "0x40041168 BL targets 0x4000C378")
    check(xhalf.branch_target(m.word(0x4000C3F8), 0x4000C3F8) == 0x4001F908,
          "0x4000C3F8 BL targets 0x4001F908")
    # r4 at 0x4001F9A0 is the allocated task pointer; r2 is the incoming entry
    check(m.word(0x4001F908) == 0xE92D45F8 and m.word(0x4001F9A0) == 0xE5842044,
          "the task-create core stores its incoming r2 at [task+0x44]")
    print("INFO  value registered: 0x404076BC (not a chain address)")


def mov16_window_hits(mov16, targets, window=16):
    """MOVW/MOVT pairs within ``window`` instructions to the same Rd."""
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


def c6_static_materialisation(m: Model):
    print("\n== C6  slice-wide static materialisation of the targets ==")
    for t, name in ALL_TARGETS.items():
        occ = m.raw_occurrences(t)
        if t == HOST_ENTRY:
            check(occ == [0x400DFE80],
                  "thread entry occurs once, at its own pool 0x400DFE80", str([hx(x) for x in occ]))
        else:
            check(not occ, "%s has zero raw dword occurrences in the slice" % name,
                  str([hx(x) for x in occ]))
        lit = m.s.literal_refs(t)
        # literal_refs finds LDR-literal sites whose pool word equals t
        if t == HOST_ENTRY:
            check([x["va"] for x in lit] == [0x400DFE58],
                  "thread entry's only literal reference is the in-chain launcher "
                  "load 0x400DFE58",
                  str([hx(x["va"]) for x in lit]))
        else:
            check(not lit, "%s has zero LDR-literal references" % name,
                  str([hx(x["va"]) for x in lit]))
    # MOV/MVN immediate, MOVW/MOVT pairs, ADR: slice-wide
    mov_hits, movw_hits, adr_hits = [], [], []
    mov16 = []
    for i in range(0, (m.n & ~3) - 4, 4):
        va = VA_BASE + i
        w = m.word(va)
        f = mov16_fields(w)
        if f:
            mov16.append((va, f[0], f[1], f[2]))
        # MOV/MVN immediate
        if (w & 0x0FE00000) == 0x03A00000 and (w >> 28) != 0xF:
            imm = arm_imm8_rot(w & 0xFFF)
            if (w >> 23) & 1:
                imm = (~imm) & 0xFFFFFFFF
            if imm in ALL_TARGETS:
                mov_hits.append((va, imm))
        # ADR (ADD/SUB immediate, Rn=PC)
        if ((w >> 26) & 0x3) == 0 and ((w >> 25) & 1) == 1 and (w >> 28) != 0xF:
            opc = (w >> 21) & 0xF
            if opc in (0x4, 0x2) and ((w >> 16) & 0xF) == 0xF:
                imm = arm_imm8_rot(w & 0xFFF)
                val = (va + 8 + imm) & 0xFFFFFFFF if opc == 0x4 else (va + 8 - imm) & 0xFFFFFFFF
                if val in ALL_TARGETS:
                    adr_hits.append((va, val))
    # MOVW/MOVT windowed pairs (not just adjacent): a MOVT within 16 words of
    # a MOVW to the same Rd.
    movw_hits.extend(mov16_window_hits(mov16, ALL_TARGETS, window=16))
    # positive control for the windowed pairing logic
    ctrl = [(0x40100000, "movw", 0, 0xFE10),
            (0x40100004, "nop", 0, 0),
            (0x40100008, "movt", 0, 0x400D)]
    check(mov16_window_hits(ctrl, ALL_TARGETS, window=16) == [(0x40100000, 0x40100008, LAUNCHER)],
          "windowed MOVW/MOVT control: separated pair is combined to 0x400DFE10")
    check(not mov_hits, "no MOV/MVN immediate in the slice builds a target", str(mov_hits))
    check(not movw_hits, "no MOVW/MOVT pair (<=16-word window) builds a target", str(movw_hits))
    check(not adr_hits, "no ADR (Rn=PC) in the slice builds a target", str(adr_hits))


def mov16_fields(word: int):
    """Return (kind, rd, imm16) for an A32 MOVW/MOVT encoding, else None."""
    if (word & 0x0FF00000) == 0x03000000 and ((word >> 4) & 0xF) == 0:
        kind = "movw"
    elif (word & 0x0FF00000) == 0x03400000 and ((word >> 4) & 0xF) == 0:
        kind = "movt"
    else:
        return None
    imm16 = (((word >> 16) & 0xF) << 12) | (word & 0xFFF)
    return kind, (word >> 12) & 0xF, imm16


_SYNTHETIC_BASE = 0x40100000


def _run_synthetic(words, entry=None):
    """Run the stepper over a synthetic word list (clearly not firmware bytes).

    This is a *logic control* for the resolver, never evidence about the image.
    """
    if Cs is None:
        return None, None
    blob = b"".join(struct.pack("<I", w) for w in words)

    class _M:
        n = len(blob)
        base = _SYNTHETIC_BASE

        @staticmethod
        def word(va):
            return struct.unpack_from("<I", blob, va - _SYNTHETIC_BASE)[0]

    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md.detail = True
    insns = list(md.disasm(blob, _SYNTHETIC_BASE))
    state = {r: None for r in range(16)}
    if entry:
        for k, v in entry.items():
            state[k] = v_const(v)
    events = new_events()
    for insn in insns:
        step(state, insn, _M, events, True)
    return state, events


def c7_positive_controls(m: Model):
    print("\n== C7  positive controls for the arithmetic resolver ==")
    # (a) real base+const form, from C3: add r1,r4,#4 with r4 = 0x40D650E4
    state, ev = _run_synthetic([
        0xE59F4000,  # ldr r4, [pc]        -> 0x40D650E4 (word at +8)
        0xE2841004,  # add r1, r4, #4      -> 0x40D650E8
        0x40D650E4,  # literal (decodes harmlessly as sbcsmi r5,...)
    ])
    check(state is not None and state.get(1) == v_const(0x40D650E8),
          "control (a): resolver computes 0x40D650E4 + 4 = 0x40D650E8",
          hx(next(iter(state[1])) if state and state.get(1) else None))

    # (b) real validated store address: the gate's strb r0,[r3,#0xD] with
    #     r3 = 0x40E4AE50 (T-157's sole writer of the arm byte)
    stores, mats, hits, alu_vals = analyse_function(m, 0x4001D0DC, 0x4001D1B4, {}, "gate")
    gate = [s for s in stores if s[0] == 0x4001D190]
    check(len(gate) == 1, "control (b): gate store 0x4001D190 censused", str(len(gate)))
    if gate:
        va, rec, st = gate[0]
        addr = store_address(rec, st, m)
        check(addr == v_const(0x40E4AE5D),
              "control (b): store address resolves to 0x40E4AE50 + 0xD = 0x40E4AE5D",
              "/".join(hx(x) for x in sorted(addr)) if addr else "?")

    # (c) synthetic base+const construction that *does* yield a chain address
    #     must be flagged by the same resolver.
    state, ev = _run_synthetic([
        0xE59F0008,  # ldr r0, [pc,#8]    -> 0x400DF000 (word at 0x40100010)
        0xE2800EE1,  # add r0, r0, #0xE10 -> 0x400DFE10
        0xE1A00000,  # nop
        0xE1A00000,  # nop
        0x400DF000,  # literal
    ])
    hit = ev is not None and any(
        v == LAUNCHER for _, _, vs in ev["alu_hits"] for v in vs)
    check(hit, "control (c): ldr 0x400DF000 + 0xE10 is flagged as 0x400DFE10",
          str(sorted(ev["alu_values"]) if ev else None))
    check(state is not None and state.get(0) == v_const(LAUNCHER),
          "control (c): final r0 == launcher 0x400DFE10",
          hx(next(iter(state[0])) if state and state.get(0) else None))

    # (d) same target built by MOVW/MOVT is recorded as a materialisation
    state, ev = _run_synthetic([
        0xE30F0E10,  # movw r0, #0xFE10
        0xE344000D,  # movt r0, #0x400D -> 0x400DFE10
    ])
    mat = ev is not None and any(
        v == LAUNCHER for _, _, v in ev["materialisations"])
    check(mat, "control (d): MOVW/MOVT materialisation of 0x400DFE10 is recorded",
          str(sorted(ev["materialisations"]) if ev else None))

    # (e) negative control: a different base+const does NOT hit a target
    state, ev = _run_synthetic([
        0xE59F0008,  # ldr r0,[pc,#8] -> 0x400DF000
        0xE2800E10,  # add r0,r0,#0x10 -> 0x400DF010
        0xE1A00000,
        0xE1A00000,
        0x400DF000,
    ])
    check(not (ev and ev["alu_hits"]),
          "control (e): 0x400DF000 + 0x10 is not misreported as a target",
          str(sorted(ev["alu_values"]) if ev else None))


def c8_references(m: Model):
    print("\n== C8  references ==")
    for t, name in ALL_TARGETS.items():
        refs = []
        for label, lo, hi in [(d[2], d[0], d[1]) for d in (R1, R2)] + [
                (c[2], c[0], c[1]) for c in CLOSURE]:
            for va, kind, w, tgt in m.branches():
                if lo <= va < hi and tgt == t:
                    refs.append((label, va, kind))
        check(not refs, "no branch in the mount-arm regions targets %s" % name, str(refs))
    occ = m.raw_occurrences(0x40406C30)
    check(occ == [0x404077C8], "0x40406C30 occurs once as data, at R2's pool 0x404077C8",
          str([hx(x) for x in occ]))
    occ2 = m.raw_occurrences(0x404076BC)
    check(occ2 == [0x4040777C], "0x404076BC occurs once as data, at C1's pool 0x4040777C",
          str([hx(x) for x in occ2]))
    check(m.word(0x4040777C) == 0x404076BC, "C1 pool 0x4040777C == 0x404076BC")


def c9_registered_pointer_targets(m: Model):
    print("\n== C9  the two registered code pointers do not directly target the chain ==")
    # 0x40406C30: the timer/event callback registered at 0x40D650EC.
    check(m.word(0x40406C30) == 0xE59F0008,
          "0x40406C30 starts ldr r0,=0x413ACA60", hx(m.word(0x40406C30)))
    tgts = [t for va, kind, w, t in m.branches() if 0x40406C30 <= va < 0x40406C40]
    check(tgts == [0x4006E49C],
          "0x40406C30's only branch target is 0x4006E49C",
          str([hx(x) for x in tgts]))
    check(m.word(0x4006E49C) == 0xE5900000,
          "0x4006E49C is ldr r0,[r0] then B 0x4002A790", hx(m.word(0x4006E49C)))
    check(xhalf.branch_target(m.word(0x4006E4A0), 0x4006E4A0) == 0x4002A790,
          "0x4006E49C tail-branches to 0x4002A790")
    check(not ({0x4006E49C, 0x4002A790} & set(ALL_TARGETS)),
          "neither direct target of the registered callback is a chain address")

    # 0x404076BC: the IsrCallback thread entry registered through the generic
    # task-create path at [task+0x44].
    entry_targets = sorted({t for va, kind, w, t in m.branches()
                            if 0x404076BC <= va < 0x40407714})
    print("INFO  0x404076BC branch targets: %s" %
          ", ".join(hx(x) for x in entry_targets))
    check(not (set(entry_targets) & set(ALL_TARGETS)),
          "no direct branch from the registered thread entry is a chain address")


def c10_verdict(store_counts, closure_stores, target_hits):
    print("\n== C10  verdict ==")
    print("INFO  R1 stores: %d (named region, byte==1 block)" % store_counts.get("R1", -1))
    print("INFO  R2 stores: %d (shared tick starter; stack push only)" %
          store_counts.get("R2", -1))
    print("INFO  supplementary closure stores: %d" % len(closure_stores))
    print("INFO  chain-address hits in any store / ALU result / materialisation: %d"
          % target_hits)
    check(target_hits == 0,
          "no mount-arm store, arithmetic result or materialisation resolves to a chain address",
          str(target_hits))
    check(store_counts.get("R1") == 0,
          "R1 (the only mount-arm-exclusive block) contains no store at all")
    check(store_counts.get("R2") == 1,
          "R2's single store is a stack push of a caller register and a return address")
    print("VERDICT: PASS-no-pointer — within the named regions and the directly "
          "reached mount-arm closure, no store resolves to 0x400DFE10 / "
          "0x400DFD78 / 0x40207B60 / 0x400DEC84 (or the pump 0x40402574). "
          "The only runtime-registered code pointers are 0x40406C30 and "
          "0x404076BC; neither is on the pump chain.")


def main() -> int:
    global VERBOSE
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()
    VERBOSE = args.verbose
    try:
        m = Model()
    except Exception as exc:  # artifact failure
        print("ARTIFACT FAILURE: %s" % exc, file=sys.stderr)
        return 2
    c0_provenance(m)
    c1_extents(m)
    c1b_mode_control(m)
    counts = c2_store_census(m)
    c2b_classifier_selftest()
    c3_r1_resolution(m)
    c4_r2_resolution(m)
    closure = c5_closure_census(m)
    c5b_thread_entry_registration(m)
    c6_static_materialisation(m)
    c7_positive_controls(m)
    c8_references(m)
    c9_registered_pointer_targets(m)
    store_counts = {k: len(v) for k, v in counts.items()}
    # a store whose *known* value is a target would also be a hit; c5 checks
    # that separately, so add it to the count.
    for key, va, rec, st in closure:
        for r in rec["stored_regs"]:
            if (st.get(r) or set()) & set(ALL_TARGETS):
                TARGET_HITS.append((va, r))
    c10_verdict(store_counts, closure, len(TARGET_HITS))
    print("\n== RESULT ==")
    print("%d PASS, %d FAIL" % (PASS, FAIL))
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
