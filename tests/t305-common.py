#!/usr/bin/env python3
"""T-305 (XHF-519) shared helpers for the negatives-inventory controls.

Validator-owned.  Read-only: firmware slices are opened "rb", hash-pinned
(fail closed, exit 2), and only ever copied into in-memory bytearrays for
planted-instance controls.  Nothing under firmware/ is written.

Contents
  load()          hash-pinned loader for the two extracted 2.00 slices
  MemSlice        an in-memory stand-in exposing the xhalf.Slice read API,
                  used to re-invoke ORIGINAL validator logic on a planted copy
  import_test()   import a hyphen-named tests/*.py module by path
  Emu             a tiny capstone-driven A32 interpreter for the straight-line
                  integer subset used by the snippets audited here (mov/movw/
                  movt/ldr-literal/ldr/ldrb/str/strb/add/sub/cmp/orr(s)/b/bl).
                  Unsupported instructions raise, never silently skip.
  scanners        aligned-literal, MOVW/MOVT pair, ADR, and any-condition
                  branch censuses (used for widened scans)

VA = 0x40000000 + slice offset (PROVISIONAL, inherited).  A32 little-endian.
Ranges are end-exclusive [start, end).
"""
from __future__ import annotations

import hashlib
import importlib.util
import os
import struct
import sys

import capstone
from capstone import arm_const as A

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
VA = 0x40000000
PINS = {
    "upd": ("firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin",
            "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976", 666112),
    "app": ("firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin",
            "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923", 14910464),
}


_CACHE = {}


def load(name: str) -> bytes:
    if name in _CACHE:
        return _CACHE[name]
    rel, sha, size = PINS[name]
    with open(os.path.join(ROOT, rel), "rb") as f:
        b = f.read()
    got = hashlib.sha256(b).hexdigest()
    if got != sha or len(b) != size:
        print("HASH GATE FAIL %s: %s (%d B)" % (name, got, len(b)), file=sys.stderr)
        sys.exit(2)
    _CACHE[name] = b
    return b


class MemSlice:
    """Minimal xhalf.Slice look-alike over an in-memory buffer."""

    def __init__(self, data: bytes, va_base: int = VA):
        self._d = bytes(data)
        self.size = len(self._d)
        self.va_base = va_base
        self.sha256 = hashlib.sha256(self._d).hexdigest()

    def read(self, off: int, n: int) -> bytes:
        return self._d[off:off + n]

    def verify(self):
        return self


def import_test(fname: str, modname: str):
    spec = importlib.util.spec_from_file_location(modname, os.path.join(HERE, fname))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[modname] = mod
    spec.loader.exec_module(mod)
    return mod


def w32(b, va):
    return struct.unpack_from("<I", b, va - VA)[0]


def put32(buf: bytearray, va: int, w: int):
    struct.pack_into("<I", buf, va - VA, w)


# ---------------------------------------------------------------------------
# Branch decoding (own, from the A32 encoding: PC = VA + 8)
# ---------------------------------------------------------------------------
def btarget(w: int, va: int):
    if ((w >> 25) & 7) != 5:
        return None
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 1 << 24
    t = va + 8 + (imm << 2)
    if (w >> 28) == 0xF:                      # BLX(imm): H bit
        t += ((w >> 24) & 1) << 1
    return t & 0xFFFFFFFF


def branch_sites(b: bytes, target: int, lo=None, hi=None):
    lo = VA if lo is None else lo
    hi = VA + len(b) if hi is None else hi
    out = []
    for va in range(lo, hi - 3, 4):
        if btarget(w32(b, va), va) == target:
            out.append(va)
    return out


def lit_words(b: bytes, value: int, lo=None, hi=None):
    lo = VA if lo is None else lo
    hi = VA + len(b) if hi is None else hi
    return [va for va in range(lo, hi - 3, 4) if w32(b, va) == value]


def movw_movt_values(b: bytes, lo=None, hi=None, window=16):
    """Yield (movt_va, rd, value) for each A32 MOVT whose register received a
    MOVW within the previous `window` words (any condition code)."""
    lo = VA if lo is None else lo
    hi = VA + len(b) if hi is None else hi
    last_movw = {}
    for va in range(lo, hi - 3, 4):
        w = w32(b, va)
        if (w & 0x0FF00000) == 0x03000000:            # MOVW
            rd = (w >> 12) & 0xF
            last_movw[rd] = (va, ((w >> 4) & 0xF000) | (w & 0xFFF))
        elif (w & 0x0FF00000) == 0x03400000:          # MOVT
            rd = (w >> 12) & 0xF
            if rd in last_movw and va - last_movw[rd][0] <= window * 4:
                hi16 = ((w >> 4) & 0xF000) | (w & 0xFFF)
                yield va, rd, (hi16 << 16) | last_movw[rd][1]


def rot_imm(w: int):
    imm = w & 0xFF
    r = ((w >> 8) & 0xF) * 2
    return ((imm >> r) | (imm << (32 - r))) & 0xFFFFFFFF if r else imm


def adr_values(b: bytes, lo=None, hi=None):
    """Yield (va, value) for ADD/SUB Rd, PC, #imm (ADR), any condition."""
    lo = VA if lo is None else lo
    hi = VA + len(b) if hi is None else hi
    for va in range(lo, hi - 3, 4):
        w = w32(b, va)
        if (w & 0x0E000000) != 0x02000000 or ((w >> 16) & 0xF) != 15:
            continue
        op = (w >> 21) & 0xF
        if op == 4:
            yield va, (va + 8 + rot_imm(w)) & 0xFFFFFFFF
        elif op == 2:
            yield va, (va + 8 - rot_imm(w)) & 0xFFFFFFFF


def ldr_literal_values(b: bytes, lo, hi):
    """Yield (va, pool_va, value) for word LDR Rt,[PC,#+/-imm12] (any cond)."""
    for va in range(lo, hi - 3, 4):
        w = w32(b, va)
        if (w & 0x0F7F0000) == 0x051F0000 and (w >> 28) != 0xF:
            imm = w & 0xFFF
            pool = va + 8 + (imm if (w >> 23) & 1 else -imm)
            if VA <= pool < VA + len(b) - 3:
                yield va, pool, w32(b, pool)


# ---------------------------------------------------------------------------
# Tiny A32 interpreter (capstone-decoded; integer subset only)
# ---------------------------------------------------------------------------
class EmuError(Exception):
    pass


class Emu:
    def __init__(self, code: bytes, mem_regions=None):
        self.code = code
        self.md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        self.md.detail = True
        self.r = [0] * 16
        self.N = self.Z = self.C = self.V = 0
        self.mem = {}                 # byte-addressed sparse RAM
        self.ro = {}                  # extra read-only regions {base: bytes}
        for base, data in (mem_regions or {}).items():
            self.ro[base] = data
        self.trace = []

    # memory
    def rb(self, a):
        a &= 0xFFFFFFFF
        if a in self.mem:
            return self.mem[a]
        if VA <= a < VA + len(self.code):
            return self.code[a - VA]
        for base, data in self.ro.items():
            if base <= a < base + len(data):
                return data[a - base]
        raise EmuError("read of unmapped byte 0x%08X" % a)

    def wb(self, a, v):
        self.mem[a & 0xFFFFFFFF] = v & 0xFF

    def rw(self, a):
        return sum(self.rb(a + i) << (8 * i) for i in range(4))

    def ww(self, a, v):
        for i in range(4):
            self.wb(a + i, v >> (8 * i))

    def cond_ok(self, cc):
        N, Z, C, V = self.N, self.Z, self.C, self.V
        return {A.ARM_CC_AL: True, A.ARM_CC_INVALID: True, A.ARM_CC_EQ: Z == 1,
                A.ARM_CC_NE: Z == 0, A.ARM_CC_HS: C == 1, A.ARM_CC_LO: C == 0,
                A.ARM_CC_MI: N == 1, A.ARM_CC_PL: N == 0, A.ARM_CC_VS: V == 1,
                A.ARM_CC_VC: V == 0, A.ARM_CC_HI: C == 1 and Z == 0,
                A.ARM_CC_LS: C == 0 or Z == 1, A.ARM_CC_GE: N == V,
                A.ARM_CC_LT: N != V, A.ARM_CC_GT: Z == 0 and N == V,
                A.ARM_CC_LE: Z == 1 or N != V}[cc]

    def op_val(self, op, pc):
        if op.type == A.ARM_OP_IMM:
            return op.imm & 0xFFFFFFFF
        if op.type == A.ARM_OP_REG:
            if op.shift.type not in (0, A.ARM_SFT_INVALID) and op.shift.value:
                raise EmuError("shifted register operand unsupported")
            return pc + 8 if op.reg == A.ARM_REG_PC else self.r[self.ri(op.reg)]
        raise EmuError("operand type %d" % op.type)

    _REGS = None

    def ri(self, reg):
        if Emu._REGS is None:
            Emu._REGS = {A.ARM_REG_R0 + i: i for i in range(13)}
            Emu._REGS.update({A.ARM_REG_SP: 13, A.ARM_REG_LR: 14, A.ARM_REG_PC: 15})
        return Emu._REGS[reg]

    def addr(self, mop, pc):
        base = pc + 8 if mop.base == A.ARM_REG_PC else self.r[self.ri(mop.base)]
        if mop.index != 0:
            raise EmuError("register-offset addressing unsupported")
        return (base + mop.disp) & 0xFFFFFFFF

    def setnz(self, v):
        self.N = (v >> 31) & 1
        self.Z = int(v == 0)

    def run(self, pc, stops, bl_stubs, max_steps=4000):
        """Run from pc until pc in `stops`; returns the stop VA.
        bl_stubs: {target: callable(emu)} invoked instead of following BL."""
        for _ in range(max_steps):
            if pc in stops:
                return pc
            insn = next(self.md.disasm(self.code[pc - VA:pc - VA + 4], pc), None)
            if insn is None:
                raise EmuError("undecodable word at 0x%08X" % pc)
            self.trace.append(pc)
            m, ops, cc = insn.insn_name(), insn.operands, insn.cc
            nxt = pc + 4
            if not self.cond_ok(cc):
                pc = nxt
                continue
            base, setf = m, bool(insn.update_flags) and m != "cmp"
            if base in ("b", "bl"):
                t = ops[0].imm
                if base == "bl":
                    if t not in bl_stubs:
                        raise EmuError("unstubbed bl 0x%08X at 0x%08X" % (t, pc))
                    bl_stubs[t](self)
                    pc = nxt
                else:
                    pc = t
                continue
            if base == "mov":
                v = self.op_val(ops[1], pc)
                self.r[self.ri(ops[0].reg)] = v
                if setf:
                    self.setnz(v)
            elif base == "movw":
                self.r[self.ri(ops[0].reg)] = ops[1].imm & 0xFFFF
            elif base == "movt":
                i = self.ri(ops[0].reg)
                self.r[i] = (self.r[i] & 0xFFFF) | ((ops[1].imm & 0xFFFF) << 16)
            elif base in ("add", "sub", "orr", "and"):
                a = self.op_val(ops[1], pc) if len(ops) == 3 else self.r[self.ri(ops[0].reg)]
                bv = self.op_val(ops[-1], pc)
                if base == "add":
                    full = a + bv
                    v = full & 0xFFFFFFFF
                    if setf:
                        self.C = int(full > 0xFFFFFFFF)
                        self.V = int(((a ^ v) & (bv ^ v)) >> 31 & 1)
                elif base == "sub":
                    v = (a - bv) & 0xFFFFFFFF
                    if setf:
                        self.C = int(a >= bv)
                        self.V = int(((a ^ bv) & (a ^ v)) >> 31 & 1)
                elif base == "orr":
                    v = a | bv
                else:
                    v = a & bv
                self.r[self.ri(ops[0].reg)] = v
                if setf:
                    self.setnz(v)
            elif m == "cmp":
                a = self.op_val(ops[0], pc)
                bv = self.op_val(ops[1], pc)
                v = (a - bv) & 0xFFFFFFFF
                self.setnz(v)
                self.C = int(a >= bv)
                self.V = int(((a ^ bv) & (a ^ v)) >> 31 & 1)
            elif m in ("ldr", "ldrb", "str", "strb"):
                if insn.writeback or len(ops) != 2:
                    raise EmuError("writeback/post-index unsupported at 0x%08X" % pc)
                a = self.addr(ops[1].mem, pc)
                rt = self.ri(ops[0].reg)
                if m == "ldr":
                    self.r[rt] = self.rw(a)
                elif m == "ldrb":
                    self.r[rt] = self.rb(a)
                elif m == "str":
                    self.ww(a, self.r[rt])
                else:
                    self.wb(a, self.r[rt])
            else:
                raise EmuError("unsupported %s %s at 0x%08X" % (m, insn.op_str, pc))
            pc = nxt
        raise EmuError("step budget exhausted")


class Report:
    def __init__(self):
        self.rows = []

    def check(self, cid, ok, detail=""):
        self.rows.append((cid, bool(ok), detail))
        print("%-4s %-34s %s" % ("PASS" if ok else "FAIL", cid, detail))

    def finish(self):
        bad = [r for r in self.rows if not r[1]]
        print("SUMMARY checks=%d failed=%d" % (len(self.rows), len(bad)))
        return 1 if bad else 0


# ---------------------------------------------------------------------------
# Re-invoking the ORIGINAL tests/t302-validation.py check functions on an
# in-memory (possibly planted) UPD copy.  The module's own decoders and
# predicates run unchanged; only its UPD/APP globals are replaced.
# ---------------------------------------------------------------------------
class T302Slice(MemSlice):
    def __init__(self, data, name):
        super().__init__(data)
        self.expected_size = self.size
        self.name = name

    def word_at_va(self, va):
        return struct.unpack_from("<I", self._d, va - VA)[0]

    def word_at_off(self, off):
        return struct.unpack_from("<I", self._d, off)[0]

    def string_at_va(self, va, limit=128):
        return self._d[va - VA:va - VA + limit].split(b"\0")[0].decode("ascii", "replace")


_T302 = None


def t302_run(upd_bytes, checks, app_bytes=None):
    """Run the named t302 check functions; return the list of failure strings."""
    global _T302
    if _T302 is None:
        _T302 = import_test("t302-validation.py", "t302v")
    m = _T302
    m.UPD = T302Slice(upd_bytes, "upd")
    m.APP = T302Slice(app_bytes if app_bytes is not None else load("app"), "app")
    m.S = m.Suite()
    for c in checks:
        getattr(m, c)()
    return list(m.S.failures)
