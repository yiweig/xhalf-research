#!/usr/bin/env python3
"""T-311 (Linear XHF-527) -- address/base mutant gate retrofit (owner item 4, F107).

For every branch-selecting compare or load that the T-297 selection logic, the
T-300 strap decode and the T-302 B1/B2 claims depend on, this script

  1. EXECUTES the real instruction bytes of the hash-pinned slice with a small
     A32 interpreter written for this task (Capstone 5.0.7 is the decoder, the
     semantics are this file's own), with external calls stubbed by declared
     models, and derives a verdict (which arm is taken);
  2. reproduces the claim's verdict on the unmodified bytes (the correct model);
  3. plants ADDRESS/BASE mutants (load displacement, base register, literal-pool
     word, index/stride literal) into an in-memory copy and requires the verdict
     to CHANGE (the gate bites) -- or, where a mutant is equivalent on the given
     input, records that explicitly with the input that does discriminate;
  4. keeps branch-only / constant-only mutants for contrast.

Every mutant word is re-decoded and its intended text asserted, and the
critical original words are cross-decoded with an independent bit-field
decoder (second decoder) before anything is graded.

Read-only, deterministic, offline.  Inputs are SHA-256 pinned; any mismatch
exits 2 before analysis.  Nothing is written.  Mutations exist only in
in-memory bytearrays.

Usage:  python3 -I tests/t311-address-gate.py [--verbose]
Exit:   0 all checks pass, 1 a check failed, 2 an input pin failed.
Convention: VA = 0x40000000 + slice offset (PROVISIONAL, inherited).  A32 LE.
"""
from __future__ import annotations

import hashlib
import mmap
import os
import struct
import sys

sys.dont_write_bytecode = True     # leave no __pycache__ behind (read-only task)

import capstone
from capstone import arm_const as AC

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VA = 0x40000000

PINS = {
    "upd": ("firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin", 666112,
            "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"),
    "app": ("firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin", 14910464,
            "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"),
    "c200": ("firmware/original/2.00/FPUPDATE.DAT", 165795434,
             "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"),
    "rsvcap": ("research/captures/f100-discriminator-2026-12-03.bin", 568,
               "9638e9a249651e78a0dc58d74f61856db6f95c87a6f10ff0744e9f91f55cc6dd"),
    # (2026-12-04, lead) the capture file was appended with the dated F107 correction
    # note (the owner's item D, commit b9ecae8): size 1094 -> 1899, hash 5053c2f2... ->
    # 711fd24d...; the NUMERIC capture lines are unchanged (see the record note in
    # research/validation/T-311.md). Pin updated to the current file.
    "strapcap": ("research/captures/t300-strap-block-2026-12-03.txt", 1899,
                 "711fd24defc8c386148c7b592e9085465cfd47fb8b66a52ca7dc6497ce3426a6"),
    "driver": ("scripts/disassembly/t300_strap_read_session.py", None,
               "976495baaee80a3f082ace835887f11fba2ccef705ebd23030db70719431fb3f"),
}

VERBOSE = "--verbose" in sys.argv
RESULTS: list[tuple[str, bool, str]] = []


def check(cid: str, ok: bool, detail: str = "") -> bool:
    RESULTS.append((cid, bool(ok), detail))
    if VERBOSE or not ok:
        print("%-44s %s  %s" % (cid, "PASS" if ok else "FAIL", detail))
    return bool(ok)


def sha_file(path: str) -> tuple[int, str]:
    h = hashlib.sha256()
    n = 0
    with open(path, "rb") as fh:
        while True:
            b = fh.read(1 << 22)
            if not b:
                break
            h.update(b)
            n += len(b)
    return n, h.hexdigest()


def verify_inputs() -> None:
    for key, (rel, size, sha) in PINS.items():
        p = os.path.join(REPO, rel)
        try:
            n, d = sha_file(p)
        except OSError as exc:
            print("INPUT ERROR %s: %s" % (key, exc))
            sys.exit(2)
        if (size is not None and n != size) or d != sha:
            print("INPUT ERROR %s: size %d sha %s (want %s %s)" % (key, n, d, size, sha))
            sys.exit(2)


# ===========================================================================
# A32 interpreter (this task's own semantics; Capstone only decodes)
# ===========================================================================

class Fault(Exception):
    pass


class Unsupported(Exception):
    pass


REGMAP = {AC.ARM_REG_R0 + i: i for i in range(13)}
REGMAP.update({AC.ARM_REG_SP: 13, AC.ARM_REG_LR: 14, AC.ARM_REG_PC: 15})
MASK = 0xFFFFFFFF
RET_SENTINEL = 0xFFFF0000


class Mem:
    def __init__(self) -> None:
        self.regions: list[list] = []   # [base, size, buf, writable, name]
        self.heap_next = 0x60000000
        self.log_writes: list[tuple[int, int, int]] = []

    def map(self, base, size, buf=None, writable=True, name=""):
        if buf is None:
            buf = bytearray(size)
        self.regions.append([base, size, buf, writable, name])
        return base

    def _find(self, addr, n):
        for r in self.regions:
            if r[0] <= addr and addr + n <= r[0] + r[1]:
                return r
        raise Fault("unmapped access %08x+%d" % (addr, n))

    def read(self, addr, n):
        r = self._find(addr & MASK, n)
        o = (addr & MASK) - r[0]
        return bytes(r[2][o:o + n])

    def write(self, addr, data):
        r = self._find(addr & MASK, len(data))
        if not r[3]:
            raise Fault("write to read-only %s %08x" % (r[4], addr))
        o = (addr & MASK) - r[0]
        r[2][o:o + len(data)] = data
        self.log_writes.append((addr & MASK, len(data), int.from_bytes(data, "little")))

    def r32(self, a):
        return struct.unpack("<I", self.read(a, 4))[0]

    def r16(self, a):
        return struct.unpack("<H", self.read(a, 2))[0]

    def r8(self, a):
        return self.read(a, 1)[0]

    def w32(self, a, v):
        self.write(a, struct.pack("<I", v & MASK))

    def cstr(self, a, limit=0x400):
        out = bytearray()
        while len(out) < limit:
            c = self.r8(a + len(out))
            if c == 0:
                break
            out.append(c)
        return bytes(out)

    def malloc(self, n):
        base = self.heap_next
        self.heap_next += 0x01000000      # exact-size regions, unmapped gaps
        self.map(base, max(n, 1), name="heap")
        return base


_MD = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
_MD.detail = True
_DCACHE: dict[tuple[int, int], object] = {}


def decode(addr: int, word: int):
    key = (addr, word)
    if key not in _DCACHE:
        ins = list(_MD.disasm(struct.pack("<I", word), addr))
        _DCACHE[key] = ins[0] if ins else None
    return _DCACHE[key]


def text(addr: int, word: int) -> str:
    i = decode(addr, word)
    return "?" if i is None else ("%s %s" % (i.mnemonic, i.op_str)).strip()


class CPU:
    def __init__(self, mem: Mem):
        self.m = mem
        self.r = [0] * 16
        self.N = self.Z = self.C = self.V = 0
        self.calls: list[tuple[int, list[int]]] = []

    # -- helpers -----------------------------------------------------------
    def reg(self, cs_reg, ia):
        i = REGMAP[cs_reg]
        return (ia + 8) & MASK if i == 15 else self.r[i]

    def setreg(self, cs_reg, v):
        self.r[REGMAP[cs_reg]] = v & MASK

    def cond(self, cc):
        N, Z, C, V = self.N, self.Z, self.C, self.V
        return {
            AC.ARM_CC_AL: True, AC.ARM_CC_INVALID: True,
            AC.ARM_CC_EQ: Z == 1, AC.ARM_CC_NE: Z == 0,
            AC.ARM_CC_HS: C == 1, AC.ARM_CC_LO: C == 0,
            AC.ARM_CC_MI: N == 1, AC.ARM_CC_PL: N == 0,
            AC.ARM_CC_VS: V == 1, AC.ARM_CC_VC: V == 0,
            AC.ARM_CC_HI: C == 1 and Z == 0, AC.ARM_CC_LS: C == 0 or Z == 1,
            AC.ARM_CC_GE: N == V, AC.ARM_CC_LT: N != V,
            AC.ARM_CC_GT: Z == 0 and N == V, AC.ARM_CC_LE: Z == 1 or N != V,
        }[cc]

    def shift(self, v, st, amt, ia):
        """Return (value, carry_out) for operand shift type st."""
        c = self.C
        if st in (AC.ARM_SFT_ASR_REG, AC.ARM_SFT_LSL_REG, AC.ARM_SFT_LSR_REG,
                  AC.ARM_SFT_ROR_REG, AC.ARM_SFT_RRX_REG):
            amt = self.reg(amt, ia) & 0xFF
            st = {AC.ARM_SFT_ASR_REG: AC.ARM_SFT_ASR, AC.ARM_SFT_LSL_REG: AC.ARM_SFT_LSL,
                  AC.ARM_SFT_LSR_REG: AC.ARM_SFT_LSR, AC.ARM_SFT_ROR_REG: AC.ARM_SFT_ROR,
                  AC.ARM_SFT_RRX_REG: AC.ARM_SFT_RRX}[st]
            if amt == 0:
                return v, c
        if st in (0, AC.ARM_SFT_INVALID):
            return v, c
        if st == AC.ARM_SFT_LSL:
            if amt == 0:
                return v, c
            if amt > 32:
                return 0, 0
            return (v << amt) & MASK, (v >> (32 - amt)) & 1
        if st == AC.ARM_SFT_LSR:
            if amt >= 33:
                return 0, 0
            return (v >> amt) & MASK, (v >> (amt - 1)) & 1
        if st == AC.ARM_SFT_ASR:
            sv = v - (1 << 32) if v & 0x80000000 else v
            amt = min(amt, 32)
            return (sv >> amt) & MASK, (sv >> (amt - 1)) & 1
        if st == AC.ARM_SFT_ROR:
            amt &= 31
            if amt == 0:
                return v, (v >> 31) & 1
            return ((v >> amt) | (v << (32 - amt))) & MASK, (v >> (amt - 1)) & 1
        if st == AC.ARM_SFT_RRX:
            return ((c << 31) | (v >> 1)) & MASK, v & 1
        raise Unsupported("shift type %d" % st)

    def opval(self, op, ia):
        if op.type == AC.ARM_OP_IMM:
            return op.imm & MASK, self.C
        if op.type == AC.ARM_OP_REG:
            v = self.reg(op.reg, ia)
            return self.shift(v, op.shift.type, op.shift.value, ia)
        raise Unsupported("operand type %d" % op.type)

    def nz(self, v):
        self.N = (v >> 31) & 1
        self.Z = 1 if (v & MASK) == 0 else 0

    def addc(self, a, b, cin):
        res = a + b + cin
        r32 = res & MASK
        self.C = 1 if res > MASK else 0
        self.V = 1 if ((a ^ r32) & (b ^ r32) & 0x80000000) else 0
        self.nz(r32)
        return r32

    def memaddr(self, ins, ia):
        mop = ins.operands[1]
        base = self.reg(mop.mem.base, ia)
        if mop.mem.index != 0:
            idx = self.reg(mop.mem.index, ia)
            idx, _ = self.shift(idx, mop.shift.type, mop.shift.value, ia)
            off = -idx if (mop.subtracted or mop.mem.scale == -1) else idx
        else:
            off = mop.mem.disp
        if ins.post_index:
            return base, mop.mem.base, base + self.postoff(ins, ia)
        addr = (base + off) & MASK
        return addr, mop.mem.base, addr if ins.writeback else None

    def postoff(self, ins, ia):
        op = ins.operands[2]
        if op.type == AC.ARM_OP_IMM:
            v = op.imm
        else:
            v, _ = self.opval(op, ia)
        return -v if op.subtracted else v

    # -- execution ----------------------------------------------------------
    def run(self, pc, stops=None, stubs=None, max_steps=200000):
        stops = stops or {}
        stubs = stubs or {}
        self.r[15] = pc
        for _ in range(max_steps):
            pc = self.r[15]
            if pc in stops:
                return stops[pc]
            if pc == RET_SENTINEL:
                return "return"
            if pc in stubs:
                self.calls.append((pc, self.r[0:4]))
                stubs[pc](self)
                self.r[15] = self.r[14]
                continue
            word = self.m.r32(pc)
            ins = decode(pc, word)
            if ins is None:
                raise Unsupported("undecodable %08x %08x" % (pc, word))
            self.r[15] = (pc + 4) & MASK
            if not self.cond(ins.cc):
                continue
            self.exec(ins, pc)
        return "step-limit"

    def exec(self, ins, ia):
        i = ins.id
        ops = ins.operands
        S = ins.update_flags
        if i in (AC.ARM_INS_B, AC.ARM_INS_BL):
            if i == AC.ARM_INS_BL:
                self.r[14] = (ia + 4) & MASK
            self.r[15] = ops[0].imm & MASK
            return
        if i in (AC.ARM_INS_BX, AC.ARM_INS_BLX):
            tgt = ops[0].imm & MASK if ops[0].type == AC.ARM_OP_IMM else self.reg(ops[0].reg, ia)
            if i == AC.ARM_INS_BLX:
                self.r[14] = (ia + 4) & MASK
            self.r[15] = tgt & ~1
            return
        if i in (AC.ARM_INS_MOV, AC.ARM_INS_MVN):
            v, c = self.opval(ops[1], ia)
            if i == AC.ARM_INS_MVN:
                v = ~v & MASK
            self.wr(ops[0].reg, v)
            if S:
                self.nz(v)
                self.C = c
            return
        if i == AC.ARM_INS_MOVW:
            self.wr(ops[0].reg, ops[1].imm & 0xFFFF)
            return
        if i == AC.ARM_INS_MOVT:
            old = self.reg(ops[0].reg, ia)
            self.wr(ops[0].reg, (old & 0xFFFF) | ((ops[1].imm & 0xFFFF) << 16))
            return
        if i in (AC.ARM_INS_LSL, AC.ARM_INS_LSR, AC.ARM_INS_ASR, AC.ARM_INS_ROR):
            if len(ops) == 2:            # Capstone 5: "lsr rd, rm, #n" -> rm carries the shift
                res, c = self.opval(ops[1], ia)
            else:
                v = self.reg(ops[1].reg, ia)
                if ops[2].type == AC.ARM_OP_IMM:
                    amt = ops[2].imm
                else:
                    amt = self.reg(ops[2].reg, ia) & 0xFF
                st = {AC.ARM_INS_LSL: AC.ARM_SFT_LSL, AC.ARM_INS_LSR: AC.ARM_SFT_LSR,
                      AC.ARM_INS_ASR: AC.ARM_SFT_ASR, AC.ARM_INS_ROR: AC.ARM_SFT_ROR}[i]
                if amt == 0:
                    res, c = v, self.C
                else:
                    res, c = self.shift(v, st, amt, ia)
            self.wr(ops[0].reg, res)
            if S:
                self.nz(res)
                self.C = c
            return
        if i in (AC.ARM_INS_ADD, AC.ARM_INS_ADC, AC.ARM_INS_SUB, AC.ARM_INS_SBC,
                 AC.ARM_INS_RSB, AC.ARM_INS_AND, AC.ARM_INS_ORR, AC.ARM_INS_EOR,
                 AC.ARM_INS_BIC):
            if len(ops) == 2:
                a = self.reg(ops[0].reg, ia)
                b, c = self.opval(ops[1], ia)
            else:
                a = self.reg(ops[1].reg, ia)
                b, c = self.opval(ops[2], ia)
            if i == AC.ARM_INS_ADD:
                res = self.addc(a, b, 0) if S else (a + b) & MASK
            elif i == AC.ARM_INS_ADC:
                res = self.addc(a, b, self.C) if S else (a + b + self.C) & MASK
            elif i == AC.ARM_INS_SUB:
                res = self.addc(a, ~b & MASK, 1) if S else (a - b) & MASK
            elif i == AC.ARM_INS_SBC:
                res = self.addc(a, ~b & MASK, self.C) if S else (a - b - 1 + self.C) & MASK
            elif i == AC.ARM_INS_RSB:
                res = self.addc(b, ~a & MASK, 1) if S else (b - a) & MASK
            else:
                res = {AC.ARM_INS_AND: a & b, AC.ARM_INS_ORR: a | b,
                       AC.ARM_INS_EOR: a ^ b, AC.ARM_INS_BIC: a & ~b}[i] & MASK
                if S:
                    self.nz(res)
                    self.C = c
            self.wr(ops[0].reg, res)
            return
        if i in (AC.ARM_INS_CMP, AC.ARM_INS_CMN, AC.ARM_INS_TST, AC.ARM_INS_TEQ):
            a = self.reg(ops[0].reg, ia)
            b, c = self.opval(ops[1], ia)
            if i == AC.ARM_INS_CMP:
                self.addc(a, ~b & MASK, 1)
            elif i == AC.ARM_INS_CMN:
                self.addc(a, b, 0)
            else:
                self.nz(a & b if i == AC.ARM_INS_TST else a ^ b)
                self.C = c
            return
        if i == AC.ARM_INS_MUL:
            self.wr(ops[0].reg, self.reg(ops[1].reg, ia) * self.reg(ops[2].reg, ia))
            return
        if i == AC.ARM_INS_MLA:
            self.wr(ops[0].reg, self.reg(ops[1].reg, ia) * self.reg(ops[2].reg, ia)
                    + self.reg(ops[3].reg, ia))
            return
        if i == AC.ARM_INS_SMULBB:
            def s16(x):
                x &= 0xFFFF
                return x - 0x10000 if x & 0x8000 else x
            self.wr(ops[0].reg, s16(self.reg(ops[1].reg, ia)) * s16(self.reg(ops[2].reg, ia)))
            return
        if i == AC.ARM_INS_UBFX:
            v = self.reg(ops[1].reg, ia)
            self.wr(ops[0].reg, (v >> ops[2].imm) & ((1 << ops[3].imm) - 1))
            return
        if i == AC.ARM_INS_UXTH:
            self.wr(ops[0].reg, self.reg(ops[1].reg, ia) & 0xFFFF)
            return
        if i in (AC.ARM_INS_LDR, AC.ARM_INS_LDRB, AC.ARM_INS_LDRH,
                 AC.ARM_INS_STR, AC.ARM_INS_STRB, AC.ARM_INS_STRH):
            addr, basereg, wb = self.memaddr(ins, ia)
            if i == AC.ARM_INS_LDR:
                v = self.m.r32(addr)
            elif i == AC.ARM_INS_LDRB:
                v = self.m.r8(addr)
            elif i == AC.ARM_INS_LDRH:
                v = self.m.r16(addr)
            else:
                v = self.reg(ops[0].reg, ia)
                n = {AC.ARM_INS_STR: 4, AC.ARM_INS_STRB: 1, AC.ARM_INS_STRH: 2}[i]
                self.m.write(addr, (v & ((1 << (8 * n)) - 1)).to_bytes(n, "little"))
            if wb is not None:
                self.setreg(basereg, wb)
            if i in (AC.ARM_INS_LDR, AC.ARM_INS_LDRB, AC.ARM_INS_LDRH):
                self.wr(ops[0].reg, v)
            return
        if i in (AC.ARM_INS_PUSH, AC.ARM_INS_POP, AC.ARM_INS_LDM, AC.ARM_INS_STM):
            if i in (AC.ARM_INS_PUSH, AC.ARM_INS_POP):
                base_cs, regs = AC.ARM_REG_SP, [o.reg for o in ops]
                wb = True
            else:
                base_cs, regs = ops[0].reg, [o.reg for o in ops[1:]]
                wb = ins.writeback
            regs = sorted(regs, key=lambda r: REGMAP[r])
            base = self.reg(base_cs, ia)
            n = len(regs)
            if i == AC.ARM_INS_PUSH:
                start = base - 4 * n
                for k, rr in enumerate(regs):
                    self.m.w32(start + 4 * k, self.reg(rr, ia))
                self.setreg(base_cs, start)
                return
            if i == AC.ARM_INS_STM:
                for k, rr in enumerate(regs):
                    self.m.w32(base + 4 * k, self.reg(rr, ia))
                if wb:
                    self.setreg(base_cs, base + 4 * n)
                return
            vals = [self.m.r32(base + 4 * k) for k in range(n)]
            if wb:
                self.setreg(base_cs, base + 4 * n)
            for rr, v in zip(regs, vals):
                self.wr(rr, v)
            return
        raise Unsupported("insn %s %s at %08x" % (ins.mnemonic, ins.op_str, ia))

    def wr(self, cs_reg, v):
        idx = REGMAP[cs_reg]
        self.r[idx] = v & MASK
        if idx == 15:
            self.r[15] &= ~1


# ===========================================================================
# Machine set-up and library stubs (declared models, not traced code)
# ===========================================================================

STACK_TOP = 0x70008000
DEV = 0x7E000000           # fake device object
STUBF = 0x7F000000         # fake function addresses (stub-only)


class Machine:
    def __init__(self, upd: bytes, extra_regions=()):
        self.mem = Mem()
        self.mem.map(VA, len(upd), bytearray(upd), True, "upd")
        self.mem.map(VA + len(upd), 0x40400000 - (VA + len(upd)), None, True, "bss")
        self.mem.map(0x10000000, 0x00500000, None, True, "mmio")
        self.mem.map(0x20000000, 0x1000, None, True, "mmio-alt")
        self.mem.map(STACK_TOP - 0x8000, 0x10000, None, True, "stack")
        self.mem.map(DEV, 0x1000, None, True, "dev")
        for base, size, buf, wr, name in extra_regions:
            self.mem.map(base, size, buf, wr, name)
        self.cpu = CPU(self.mem)
        self.cpu.r[13] = STACK_TOP
        self.cpu.r[14] = RET_SENTINEL
        self.printed: list[bytes] = []
        self.stubs = self.libc()

    def libc(self):
        m = self.mem

        def ret(c, v):
            c.r[0] = v & MASK

        def s_strcmp(c):
            a, b = m.cstr(c.r[0]), m.cstr(c.r[1])
            ret(c, 0 if a == b else (1 if a > b else -1))

        def s_strncmp(c):
            n = c.r[2]
            a, b = m.cstr(c.r[0])[:n], m.cstr(c.r[1])[:n]
            ret(c, 0 if a == b else (1 if a > b else -1))

        def s_strlen(c):
            ret(c, len(m.cstr(c.r[0])))

        def s_strcpy(c):
            m.write(c.r[0], m.cstr(c.r[1]) + b"\x00")

        def s_memcpy(c):
            if c.r[2]:
                m.write(c.r[0], m.read(c.r[1], c.r[2]))

        def s_memset(c):
            if c.r[2]:
                m.write(c.r[0], bytes([c.r[1] & 0xFF]) * c.r[2])

        def s_printf(c):
            try:
                self.printed.append(m.cstr(c.r[0]))
            except Fault:
                self.printed.append(b"?")
            ret(c, 0)

        def s_malloc(c):
            ret(c, m.malloc(c.r[0]))

        def s_zero(c):
            ret(c, 0)

        return {
            0x40088324: s_strcmp, 0x40088178: s_strncmp, 0x400821AC: s_strlen,
            0x40088340: s_strcpy, 0x400881B4: s_memcpy, 0x40088230: s_memset,
            0x4007AC04: s_printf, 0x4007F6DC: s_malloc, 0x4000E568: s_malloc,
            0x4007F830: s_zero, 0x4000E564: s_zero,
        }


def patched(base: bytes, patches) -> bytes:
    b = bytearray(base)
    for va, old, new in patches:
        cur = struct.unpack_from("<I", b, va - VA)[0]
        if cur != old:
            raise SystemExit("patch precondition failed at %08x: %08x != %08x" % (va, cur, old))
        struct.pack_into("<I", b, va - VA, new)
    return bytes(b)


# ===========================================================================
# Independent second decoder for the critical words (bit fields only)
# ===========================================================================

def indep(word: int) -> dict:
    """Own A32 field decode for the classes the gate sites use."""
    cond = word >> 28
    if (word >> 26) & 3 == 1 and not (word >> 25) & 1:          # LDR/STR imm
        u = (word >> 23) & 1
        imm = word & 0xFFF
        return {"cls": "ls_imm", "L": (word >> 20) & 1, "B": (word >> 22) & 1,
                "rn": (word >> 16) & 0xF, "rd": (word >> 12) & 0xF,
                "off": imm if u else -imm, "P": (word >> 24) & 1, "W": (word >> 21) & 1,
                "cond": cond}
    if (word >> 25) & 7 == 0 and (word >> 22) & 1 and (word >> 4) & 0xF in (0xB, 0xD, 0xF) \
            and (word >> 7) & 1:                                          # LDRH imm
        u = (word >> 23) & 1
        imm = ((word >> 4) & 0xF0) | (word & 0xF)
        return {"cls": "lsh_imm", "L": (word >> 20) & 1, "rn": (word >> 16) & 0xF,
                "rd": (word >> 12) & 0xF, "off": imm if u else -imm, "cond": cond}
    if (word >> 26) & 3 == 0:                                         # data processing
        op = (word >> 21) & 0xF
        if (word >> 25) & 1:
            rot = ((word >> 8) & 0xF) * 2
            imm = word & 0xFF
            imm = ((imm >> rot) | (imm << (32 - rot))) & MASK if rot else imm
            return {"cls": "dp_imm", "op": op, "rn": (word >> 16) & 0xF,
                    "rd": (word >> 12) & 0xF, "imm": imm, "cond": cond}
        if not (word >> 4) & 1:
            return {"cls": "dp_reg", "op": op, "rn": (word >> 16) & 0xF,
                    "rd": (word >> 12) & 0xF, "rm": word & 0xF,
                    "shimm": (word >> 7) & 0x1F, "sht": (word >> 5) & 3, "cond": cond}
    return {"cls": "other"}


def cap_fields(va: int, word: int) -> dict:
    """The same fields read from Capstone's operand detail (first decoder)."""
    ins = decode(va, word)
    ops = ins.operands
    out = {"id": ins.id}
    if ops and ops[-1].type == AC.ARM_OP_MEM:
        mo = ops[-1]
        out.update(rn=REGMAP[mo.mem.base], rd=REGMAP[ops[0].reg], off=mo.mem.disp)
    elif len(ops) >= 2:
        out.update(rd=REGMAP[ops[0].reg])
        last = ops[-1]
        if last.type == AC.ARM_OP_IMM:
            out.update(imm=last.imm & MASK)
        elif last.type == AC.ARM_OP_REG:
            out.update(rm=REGMAP[last.reg])
        if len(ops) == 3 and ops[1].type == AC.ARM_OP_REG:
            out.update(rn=REGMAP[ops[1].reg])
        elif ins.id in (AC.ARM_INS_CMP, AC.ARM_INS_CMN, AC.ARM_INS_TST):
            out.update(rn=REGMAP[ops[0].reg])
    return out


def cross_decode(upd: bytes, sites) -> None:
    for va in sites:
        w = struct.unpack_from("<I", upd, va - VA)[0]
        a, b = indep(w), cap_fields(va, w)
        ok = a["cls"] != "other"
        if a["cls"] in ("ls_imm", "lsh_imm"):
            ok = ok and (a["rn"], a["rd"], a["off"]) == (b.get("rn"), b.get("rd"), b.get("off"))
        elif a["cls"] == "dp_imm" and 8 <= a["op"] <= 11:          # TST/TEQ/CMP/CMN
            ok = ok and a["imm"] == b.get("imm") and a["rn"] == b.get("rd")
        elif a["cls"] == "dp_imm":
            ok = ok and a["imm"] == b.get("imm") and a["rd"] == b.get("rd", a["rd"])
        elif a["cls"] == "dp_reg":
            ok = ok and a["rm"] == b.get("rm") and a["rd"] == b.get("rd", a["rd"])
        check("X2.%08x" % va, ok, "%08x %s | own=%s" % (w, text(va, w), a))


# ===========================================================================
# Claim models (each returns a verdict tuple from executing the bytes)
# ===========================================================================

def _mmio(mach, values: dict):
    for addr, (width, v) in values.items():
        mach.mem.write(addr, v.to_bytes(width, "little"))


def run_gate(img, mmio):
    """0x400009C4: [0x10001300] gate, bit 7 of 0x10004054, strap byte B4."""
    mach = Machine(img)
    _mmio(mach, mmio)
    stops = {0x400010C0: "MONITOR(no boot attempt)", 0x40000D0C: "CARDPATH(skip)",
             0x40000C68: "REGISTER(unconditional)", 0x40000A08: "KEYGATE(armed)"}
    return mach.cpu.run(0x400009C4, stops, mach.stubs, 5000)


def run_keyloop(img, mmio, key_state_bits):
    """Full 0x400009C4 run through the button loop; key getter returns a model."""
    mach = Machine(img)
    _mmio(mach, mmio)
    t = [0]

    def s_time(c):
        t[0] += 50
        c.r[0] = t[0]

    def s_getkey(c):
        mach.mem.w32(c.r[2], key_state_bits)
        c.r[0] = 0

    stubs = dict(mach.stubs)
    stubs.update({0x40001AB8: s_time, 0x4006573C: s_getkey,
                  0x4007AC44: lambda c: None, 0x4007AA54: lambda c: None})
    stops = {0x40000D08: "SKIP_LOAD_FW", 0x40000C68: "REGISTER", 0x400010C0: "MONITOR",
             0x40000D0C: "CARDPATH(bit7)"}
    return mach.cpu.run(0x400009C4, stops, stubs, 200000)


def run_cardpath(img, strap: bytes):
    """0x40000D0C default name copy, then the name build and the extension
    compares from 0x40000F0C (the [0x40000D1C, 0x40000F0C) gap has no sp-relative
    access and no sp-derived pointer -- see X3 -- so the buffer is unchanged)."""
    mach = Machine(img)
    mach.mem.write(0x100040B4, strap[:16].ljust(16, b"\x00"))
    stubs = dict(mach.stubs)
    stubs.update({0x40041728: lambda c: c.r.__setitem__(0, 0),     # file exists
                  0x40009CA0: lambda c: c.r.__setitem__(0, 0)})
    cpu = mach.cpu
    v = cpu.run(0x40000D0C, {0x40000D1C: "copied"}, stubs, 100)
    assert v == "copied", v
    stops = {0x4000FC70: "ISP(0x4000FC70)", 0x4000F270: "GENERIC(0x4000F270)",
             0x40001094: "ABSENT(reboot)"}
    v = cpu.run(0x40000F0C, stops, stubs, 5000)
    path = mach.mem.cstr(cpu.r[0], 0x20) if v != "ABSENT(reboot)" else b""
    return v, path


def run_media(img, strap58):
    mach = Machine(img)
    mach.mem.write(0x10000058, struct.pack("<H", strap58))
    mach.mem.write(0x2000005A, struct.pack("<H", 0))
    mach.mem.write(0x1000005A, struct.pack("<H", 0x00C0))
    called = []
    stubs = dict(mach.stubs)
    for a, n in ((0x4002BDE8, "nand_pre"), (0x4001BE6C, "NAND"), (0x4001DBE8, "SPI"),
                 (0x4001BAA8, "SD"), (0x4001D7F0, "eMMC")):
        stubs[a] = (lambda name: (lambda c: called.append(name)))(n)
    v = mach.cpu.run(0x40000C80, {0x40000D0C: "CARDPATH"}, stubs, 500)
    arm = [x for x in called if x != "nand_pre"]
    return v, (arm[0] if arm else ("unknown-media" if b"unknown" in b"".join(mach.printed)
                                   or mach.printed else "none"))


def run_nand_validator(img, hdr: bytes, ctx_nrblks, ctx84=0x7777):
    hb = 0x50000000
    mach = Machine(img, [(hb, 0x400, bytearray(hdr.ljust(0x400, b"\x00")), True, "hdr")])
    ctx1 = DEV + 0x400
    mach.mem.w32(ctx1 + 0x80, ctx_nrblks)
    mach.mem.w32(ctx1 + 0x84, ctx84)
    stubs = dict(mach.stubs)
    stubs[0x400301D8] = lambda c: c.r.__setitem__(0, ctx1 if c.r[0] == 1 else DEV + 0x800)
    stubs[0x4007BF4C] = lambda c: None
    mach.cpu.r[0] = hb
    return mach.cpu.run(0x4002F834, {0x4002F8AC: "FAIL(return 1)",
                                     0x4002F8B4: "PASS(sig,chk,nrBlks)"}, stubs, 500)


def run_tokens(img, token: bytes):
    """0x4000F270 entry: the token compares; descriptor r4 at 0x4000F440."""
    mach = Machine(img)
    s = mach.mem.malloc(0x40)
    mach.mem.write(s, token + b"\x00")
    stubs = dict(mach.stubs)
    stubs[0x4001A874] = lambda c: c.r.__setitem__(0, DEV)
    cpu = mach.cpu
    cpu.r[0], cpu.r[1] = s, 0
    v = cpu.run(0x4000F270, {0x4000F440: "desc", 0x4000F408: "VFS-OPEN"}, stubs, 2000)
    return (v, cpu.r[4]) if v == "desc" else (v, None)


def run_noboot(img, token: bytes, record_string: bytes):
    """0x4000F270 through RawCBootGet (stubbed: returns 0, copies a record
    string) to the ':NO_BOOT' compare at 0x4000F588."""
    mach = Machine(img)
    s = mach.mem.malloc(0x40)
    mach.mem.write(s, token + b"\x00")
    got = {}

    def s_rcget(c):
        got["index"] = c.r[0]
        mach.mem.write(c.r[1], record_string + b"\x00")
        c.r[0] = 0

    stubs = dict(mach.stubs)
    stubs.update({0x4001A874: lambda c: c.r.__setitem__(0, DEV), 0x4001C78C: s_rcget})
    cpu = mach.cpu
    cpu.r[0], cpu.r[1] = s, 0
    v = cpu.run(0x4000F270, {0x4000FBD4: "NO_BOOT(return)", 0x4000F59C: "CONTINUE(boot)",
                             0x4000F408: "VFS-OPEN"}, stubs, 3000)
    return v, got.get("index")


def run_chain(img, ed70_model):
    """0x40000888 auto-boot chain; returns the token sequence handed to
    0x4000F270 (stubbed) and the volume-init calls."""
    mach = Machine(img)
    seq, vols = [], []
    t = [0]

    def s_ed70(c):
        rv, sval = ed70_model(c.r[1])
        mach.mem.write(c.r[2], sval + b"\x00")
        c.r[0] = rv

    def s_f270(c):
        seq.append(mach.mem.cstr(c.r[0]).decode("latin1"))
        c.r[0] = 1

    def s_time(c):
        t[0] += 1
        c.r[0] = t[0]

    stubs = dict(mach.stubs)
    stubs.update({0x4000ED70: s_ed70, 0x4000F270: s_f270, 0x40001AB8: s_time,
                  0x4000E5A4: lambda c: vols.append(c.r[0])})
    v = mach.cpu.run(0x40000888, {}, stubs, 20000)
    return v, tuple(seq), tuple(vols)


def rawc_area(records):
    """0x1000-byte RawCBoot area: magic at 0, record k string at k*0x2A0+0x40,
    valid word at k*0x2A0+0x64 (positions from the code under test, not from
    any report); word 0x3C compensates the additive sum to 0."""
    a = bytearray(0x1000)
    a[0:9] = b"RawCBoot\x00"
    for k, (valid, sval) in records.items():
        b = k * 0x2A0
        a[b + 0x40:b + 0x40 + len(sval) + 1] = sval + b"\x00"
        struct.pack_into("<I", a, b + 0x64, valid)
    s = sum(struct.unpack("<1024I", bytes(a))) & MASK
    struct.pack_into("<I", a, 0x3C, (-s) & MASK)
    assert sum(struct.unpack("<1024I", bytes(a))) & MASK == 0
    return bytes(a)


def run_rawcget(img, area: bytes, index: int):
    mach = Machine(img)
    stubs = dict(mach.stubs)
    stubs[0x4001A874] = lambda c: c.r.__setitem__(0, DEV)
    mach.mem.w32(DEV + 0x60, STUBF + 0x60)
    stubs[STUBF + 0x60] = lambda c: c.r.__setitem__(0, 0)          # op4 -> 0

    def s_read(c):
        mach.mem.write(c.r[0], area[:c.r[1]])
        c.r[0] = 0

    mach.mem.w32(0x400A3A6C, STUBF + 0x100)
    stubs[STUBF + 0x100] = s_read
    out = mach.mem.malloc(0x2A0)
    cpu = mach.cpu
    cpu.r[0], cpu.r[1], cpu.r[2] = index, out, MASK
    v = cpu.run(0x4001C78C, {}, stubs, 200000)
    return v, cpu.r[0], mach.mem.read(out, 16)


def run_app_gate(app: bytes):
    mach = Machine(b"\x00" * 4)
    mach.mem.regions[0] = [VA, len(app), bytearray(app), True, "app"]
    mach.mem.regions[1] = [VA + len(app), 0x100, bytearray(0x100), True, "pad"]
    v = mach.cpu.run(0x40000200, {0x4000022C: "end"}, {}, 50)
    return v, [(a, n, x) for a, n, x in mach.mem.log_writes if 0x10000000 <= a < 0x10500000]


def run_upd_gate(img, mmio):
    mach = Machine(img)
    _mmio(mach, mmio)
    v = mach.cpu.run(0x40000200, {}, {}, 400)
    w = [(a, x) for a, n, x in mach.mem.log_writes if a == 0x10001300]
    return ("WRITE %08X" % w[-1][1]) if w and v == "return" else ("SPIN" if v == "step-limit" else v)


def run_rmw(img, value, mask, initial):
    mach = Machine(img)
    mach.mem.write(0x10004054, struct.pack("<H", initial))
    mach.cpu.r[0], mach.cpu.r[1] = value, mask
    mach.cpu.run(0x4006B1A4, {}, {}, 50)
    return mach.mem.r16(0x10004054), mach.mem.r16(0x10004056)


# ---- T-302 B2: parser / checksum / storage on the real 2.00 container ----

FILEBUF = 0x80000000


class Container:
    def __init__(self, path):
        self.fh = open(path, "rb")
        self.mm = mmap.mmap(self.fh.fileno(), 0, access=mmap.ACCESS_READ)
        self.size = len(self.mm)


def parser_machine(img, cont: Container):
    mach = Machine(img, [(FILEBUF, cont.size, cont.mm, False, "container")])
    arg = mach.mem.malloc(0x18)
    mach.mem.w32(arg + 0x0, 0x1234)
    mach.mem.w32(arg + 0x8, 0)
    mach.mem.w32(arg + 0xC, cont.size)
    mach.mem.w32(arg + 0x10, FILEBUF)
    stubs = dict(mach.stubs)

    def s_sprintf(c):
        mach.mem.write(c.r[0], b"%04x.BIN" % (c.r[2] & 0xFFFF) + b"\x00")
        c.r[0] = 8

    stubs[0x4007A9B0] = s_sprintf
    stubs[0x40016718] = lambda c: None        # handle free on the reject path
    return mach, arg, stubs


def run_parser(img, cont):
    mach, arg, stubs = parser_machine(img, cont)
    mach.cpu.r[0] = arg
    try:
        v = mach.cpu.run(0x40016758, {}, stubs, 400000)
    except Fault as exc:
        return "FAULT(%s)" % str(exc).split(" ")[-1], None, mach
    h = mach.cpu.r[0]
    return ("ACCEPT" if (v == "return" and h) else "REJECT"), (h or None), mach


def run_checksum(img, cont, handle_img=None):
    """0x4001831C..0x40018404 with r1 = the parser's handle (parsed with the
    UNMUTATED parser unless handle_img given), r0 = the in-memory container,
    whole-file window [0, size).  0x4006B130 is replaced by a fast LE word-sum
    model whose equality with the real helper is checked separately (K0)."""
    v, h, pm = run_parser(handle_img or UPD0, cont)
    assert v == "ACCEPT"
    return checksum_core(img, pm.mem.read(h, 0x280), cont.mm, cont.size)


def synth_handle(content_len, file_size):
    """Minimal handle for a synthetic file: the fields the checksum loop reads
    (+0x10 length, +0x268.. the copied arg struct: +0x270 window start, +0x274
    window end) laid out as the parser run on the real container produced."""
    hb = bytearray(0x280)
    struct.pack_into("<I", hb, 0x10, content_len)
    struct.pack_into("<I", hb, 0x268, 0x1234)
    struct.pack_into("<I", hb, 0x270, 0)
    struct.pack_into("<I", hb, 0x274, file_size)
    struct.pack_into("<I", hb, 0x278, FILEBUF)
    return bytes(hb)


def checksum_core(img, hbytes, mm, size):
    mach = Machine(img, [(FILEBUF, size, mm, False, "container")])
    hd = mach.mem.malloc(0x280)
    mach.mem.write(hd, hbytes)
    calls = []

    def s_sum(c):
        off, n = c.r[0] - FILEBUF, c.r[1]
        calls.append((off, n))
        nw = n // 4
        a = memoryview(mm)[off:off + nw * 4].cast("I") if off % 4 == 0 else None
        s = sum(a) if a is not None else sum(struct.unpack_from("<%dI" % nw, mm, off))
        tail = mm[off + nw * 4: off + n]
        s += int.from_bytes(tail, "little")
        c.r[0] = s & MASK

    stubs = dict(mach.stubs)
    stubs[0x4006B130] = s_sum
    stubs[0x40017654] = lambda c: (_ for _ in ()).throw(Unsupported("read fallback"))
    mach.cpu.r[0], mach.cpu.r[1] = FILEBUF, hd
    v = mach.cpu.run(0x4001831C, {0x4001A1AC: "ACCEPT(sum==0)",
                                  0x40018408: "REJECT(chksum err)"}, stubs, 10000)
    return v, calls


def run_storage(img, cont, devtype: bytes, parse_img=None):
    v, h, pm = run_parser(parse_img or UPD0, cont)
    assert v == "ACCEPT"
    hbytes = pm.mem.read(h, 0x280)
    mach = Machine(img)
    hd = mach.mem.malloc(0x280)
    mach.mem.write(hd, hbytes)
    tstr = mach.mem.malloc(0x20)
    mach.mem.write(tstr, devtype + b"\x00")
    stubs = dict(mach.stubs)
    stubs[0x4001A874] = lambda c: c.r.__setitem__(0, DEV)
    mach.mem.w32(DEV + 0x5C, STUBF + 0x5C)
    stubs[STUBF + 0x5C] = lambda c: c.r.__setitem__(0, tstr)
    mach.cpu.r[4] = hd
    v = mach.cpu.run(0x4001845C, {0x4001A0F4: "MATCH", 0x4001A104: "MISMATCH"}, stubs, 2000)
    return v, struct.unpack_from("<I", hbytes, 0x214)[0]


# ===========================================================================
# Mutant runner
# ===========================================================================

def mutants(cid, fn, base_verdict, rows):
    """rows: (name, kind, [(va, old, new, want_text)], expect) with expect in
    {'differs', 'same'}."""
    for name, kind, pts, expect in rows:
        for va, old, new, want in pts:
            got = text(va, new) if va < VA + len(UPD0) and want else want
            check("%s.%s.decode@%08x" % (cid, name, va), got == want,
                  "%08x->%08x '%s'" % (old, new, got))
        img = patched(UPD0, [(va, old, new) for va, old, new, _ in pts])
        try:
            v = fn(img)
        except (Fault, Unsupported) as exc:
            v = "FAULT(%s)" % exc
        ok = (v != base_verdict) if expect == "differs" else (v == base_verdict)
        check("%s.%s[%s]" % (cid, name, kind), ok,
              "base=%r mutant=%r expect=%s" % (base_verdict, v, expect))


UPD0 = b""


def main() -> int:
    global UPD0
    verify_inputs()
    check("I.capstone", capstone.__version__ == "5.0.7", capstone.__version__)
    UPD0 = open(os.path.join(REPO, PINS["upd"][0]), "rb").read()
    APP0 = open(os.path.join(REPO, PINS["app"][0]), "rb").read()

    # ---- X: second decoder on the decision-critical words -------------------
    crit = [0x400009C8, 0x400009D0, 0x400009E0, 0x400009E8, 0x400009EC, 0x4006B194,
            0x4006B198, 0x40000BAC, 0x40000F0C, 0x40000F14, 0x40000F18, 0x40000F20,
            0x40000F28, 0x40000F30, 0x40000F38, 0x40001004, 0x40001008, 0x4000100C,
            0x40001010, 0x40001018, 0x40001024, 0x40001030, 0x40000C84, 0x40000C88,
            0x4002F854, 0x4002F870, 0x4002F888, 0x4002F88C, 0x4001C8C4, 0x4001C8D0,
            0x4001C8E8, 0x4001C910, 0x4000F550, 0x40000964, 0x400167D8, 0x40016800,
            0x40016814, 0x40016898, 0x40016970, 0x40016980, 0x40016870, 0x40016864,
            0x40018330, 0x40018320, 0x40018464, 0x4000021C, 0x40000210, 0x4006B1AC]
    cross_decode(UPD0, crit)
    # X3: the teleport premise -- no sp-relative access or sp-derived pointer in
    # [0x40000D1C, 0x40000F0C) (the gap between the name copy and the name build).
    bad = []
    for va in range(0x40000D1C, 0x40000F0C, 4):
        w = struct.unpack_from("<I", UPD0, va - VA)[0]
        ins = decode(va, w)
        if ins is None or VA <= w < VA + len(UPD0):      # jump-table data words
            continue
        for o in ins.operands:
            if (o.type == AC.ARM_OP_REG and o.reg == AC.ARM_REG_SP) or \
               (o.type == AC.ARM_OP_MEM and o.mem.base == AC.ARM_REG_SP):
                bad.append(va)
    check("X3.no_sp_use_in_gap", bad == [], str([hex(x) for x in bad]))

    # ======================================================================
    # CLAIM SET 1 -- T-297
    # ======================================================================
    LIVE = {0x10001300: (4, 0x12345678), 0x10001304: (1, 0x01), 0x10004054: (2, 0x0100)}
    # 1a. the [0x10001300] gate at 0x400009C8/D0/D4/D8
    g0 = {0x10001300: (4, 0), 0x10001304: (1, 1), 0x10004054: (2, 0)}
    base = run_gate(UPD0, g0)
    check("T297.1a.base(gate=0)", base == "MONITOR(no boot attempt)", base)
    check("T297.1a.base(gate!=0)", run_gate(UPD0, {**g0, 0x10001300: (4, 0x88888888)})
          == "REGISTER(unconditional)")
    mutants("T297.1a", lambda im: run_gate(im, g0), base, [
        ("disp_0x300->0x304", "address", [(0x400009D0, 0xE5933300, 0xE5933304,
                                           "ldr r3, [r3, #0x304]")], "differs"),
        ("pool_0x10001000->0x10001004", "base", [(0x400010EC, 0x10001000, 0x10001004, None)],
         "differs"),
        ("beq->bne", "branch-only", [(0x400009D8, 0x0A0001B8, 0x1A0001B8, "bne #0x400010c0")],
         "differs"),
    ])
    # 1b. bit 7 of 0x10004054 (accessor 0x4006B194) at 0x400009E0/E4
    b7 = {0x10001300: (4, 1), 0x10004054: (2, 0x0080), 0x10004056: (2, 0x0000)}
    base = run_gate(UPD0, b7)
    check("T297.1b.base(bit7=1)", base == "CARDPATH(skip)", base)
    check("T297.1b.base(bit7=0,live 0x0100)",
          run_gate(UPD0, {**b7, 0x10004054: (2, 0x0100)}) == "REGISTER(unconditional)")
    mutants("T297.1b", lambda im: run_gate(im, b7), base, [
        ("accessor_disp_0x54->0x56", "address", [(0x4006B198, 0xE1D305B4, 0xE1D305B6,
                                                  "ldrh r0, [r3, #0x56]")], "differs"),
        ("accessor_pool_0x10004000->0x10004002", "base",
         [(0x4006B1A0, 0x10004000, 0x10004002, None)], "differs"),
        ("tst_0x80->0x40", "mask(contrast)", [(0x400009E0, 0xE3100080, 0xE3100040,
                                               "tst r0, #0x40")], "differs"),
        ("bne->beq", "branch-only", [(0x400009E4, 0x1A0000C8, 0x0A0000C8, "beq #0x40000d0c")],
         "differs"),
    ])
    # 1c. strap byte 0x100040B4 at 0x400009E8/EC/A04
    kb = {0x10001300: (4, 1), 0x10004054: (2, 0), 0x100040B4: (1, 0x00), 0x100040B5: (1, 0x21)}
    base = run_gate(UPD0, kb)
    check("T297.1c.base(B4=0,B5!=0)", base == "REGISTER(unconditional)", base)
    mutants("T297.1c", lambda im: run_gate(im, kb), base, [
        ("ldrb_disp_0xB4->0xB5", "address", [(0x400009EC, 0xE5D310B4, 0xE5D310B5,
                                              "ldrb r1, [r3, #0xb5]")], "differs"),
        ("pool_0x10004000->0x10004001", "base", [(0x400010F0, 0x10004000, 0x10004001, None)],
         "differs"),
        ("beq->bne", "branch-only", [(0x40000A04, 0x0A000097, 0x1A000097, "bne #0x40000c68")],
         "differs"),
    ])
    # 1d. the "skip load FW" key loop 0x40000A08..0x40000C64 (B4!=0)
    #     B4=0x21: code 1, polarity bit5=1; B5=0 (no 2nd key); B6 low nibble 3 = bit
    #     index; B7 high nibble 1 = shortest hold time.  Key state word = 1<<3.
    kl = {0x10001300: (4, 1), 0x10004054: (2, 0), 0x100040B4: (1, 0x21), 0x100040B5: (1, 0),
          0x100040B6: (1, 0x03), 0x100040B7: (1, 0x10)}
    held = run_keyloop(UPD0, kl, 1 << 3)
    rel = run_keyloop(UPD0, kl, 0)
    check("T297.1d.base(held)", held == "SKIP_LOAD_FW", held)
    check("T297.1d.base(released)", rel == "REGISTER", rel)
    mutants("T297.1d", lambda im: run_keyloop(im, kl, 1 << 3), held, [
        ("polarity_slot_sp+0x18->0x1c", "address",
         [(0x40000BAC, 0xE59D3018, 0xE59D301C, "ldr r3, [sp, #0x1c]")], "differs"),
        ("ldrb_B6_disp_0xB6->0xB8", "address",
         [(0x40000A00, 0xE5D320B6, 0xE5D320B8, "ldrb r2, [r3, #0xb8]")], "differs"),
        ("cmp_r5_beq->bne", "branch-only",
         [(0x40000C64, 0x0A000027, 0x1A000027, "bne #0x40000d08")], "differs"),
    ])

    # 1e. the F107 site: card-path name/extension compares 0x40000F0C..0x40001044
    blank = b"\x00" * 16
    base = run_cardpath(UPD0, blank)
    check("T297.1e.base(blank strap) -> generic loader", base[0] == "GENERIC(0x4000F270)"
          and base[1] == b"D:\\firmware.brn", repr(base))
    full = b"\x00" * 5 + b"RECOVERY" + b"\x00" * 3        # B9..C0 = name, C1..C3 = 0
    v8 = run_cardpath(UPD0, full)
    check("T297.1e.base(8-byte name, ext blank->brn) -> ISP", v8[0] == "ISP(0x4000FC70)"
          and v8[1] == b"D:\\RECOVERY.brn", repr(v8))
    for i in range(1, 8):
        nm = b"ABCDEFGH"[:i]
        vi = run_cardpath(UPD0, b"\x00" * 5 + nm.ljust(8, b"\x00") + b"\x00" * 3)
        check("T297.1e.base(i=%d) -> ISP" % i, vi[0] == "ISP(0x4000FC70)"
              and vi[1] == b"D:\\" + nm + b".brn", repr(vi))
    vbin = run_cardpath(UPD0, b"\x00" * 5 + b"RECOVERY" + b"BIN")
    check("T297.1e.base(8-byte name, ext BIN) -> generic", vbin[0] == "GENERIC(0x4000F270)"
          and vbin[1] == b"D:\\RECOVERY.BIN", repr(vbin))
    # A hand-written FIXED-base model (the T-297-validation/T-302 reading): the
    # four compares test buf[11..14].  It gives the WRONG verdict for i = 0.
    fixed = "ISP(0x4000FC70)" if b"D:\\firmware.brn"[11:15] == b".brn" else "GENERIC(0x4000F270)"
    check("T297.1e.fixed_buffer+11_model_disagrees_for_i=0", fixed != base[0],
          "fixed-model=%s bytes=%s" % (fixed, base[0]))
    mutants("T297.1e", lambda im: run_cardpath(im, blank)[0], base[0], [
        ("add_r4,r3,r4->add_r4,r3,#8 (FIXED buf+11)", "base",
         [(0x40001008, 0xE0834004, 0xE2834008, "add r4, r3, #8")], "differs"),
        ("index_literal_0xEFFFBF47->0xEFFFBF4F", "base(literal)",
         [(0x40001120, 0xEFFFBF47, 0xEFFFBF4F, None)], "differs"),
        ("ldrb_disp_-0xd->-0x5 ('.' at buf[11] when i=0)", "address",
         [(0x4000100C, 0xE554300D, 0xE5543005, "ldrb r3, [r4, #-5]")], "same"),
        ("bne->beq ('.') [masked by the 'b' compare on this input]", "branch-only",
         [(0x40001014, 0x1A000018, 0x0A000018, "beq #0x4000107c")], "same"),
    ])
    mutants("T297.1e.full", lambda im: run_cardpath(im, full)[0], v8[0], [
        ("bne->beq ('n')", "branch-only",
         [(0x40001038, 0x1A00000F, 0x0A00000F, "beq #0x4000107c")], "differs")])
    # the -0xd -> -0x5 row above is EXPECTED 'same': moving only the '.' compare to
    # buf[11] makes '.' match, but 'b' is still read at buf[4+i] = 'i' -> generic.
    # Discriminating companion: move all four compares (+8) -> ISP.
    allfour = [(0x4000100C, 0xE554300D, 0xE5543005, "ldrb r3, [r4, #-5]"),
               (0x40001018, 0xE554300C, 0xE5543004, "ldrb r3, [r4, #-4]"),
               (0x40001024, 0xE554300B, 0xE5543003, "ldrb r3, [r4, #-3]"),
               (0x40001030, 0xE554300A, 0xE5543002, "ldrb r3, [r4, #-2]")]
    mutants("T297.1e", lambda im: run_cardpath(im, blank)[0], base[0], [
        ("all4_disp_+8 (buf[11..14] when i=0)", "address", allfour, "differs")])
    # name-read base literal (0x100040B9): equivalent on the live all-NUL strap,
    # discriminating on a strap with B9==0 and BA!=0.
    odd = b"\x00" * 6 + b"X" * 7 + b"\x00" * 3              # B9 = 0, BA..C0 = "XXXXXXX"
    mutants("T297.1e.liveNUL", lambda im: run_cardpath(im, blank)[0], base[0], [
        ("name_pool_0x100040B9->0x100040BA (index literal no longer cancels: i=1)",
         "base(literal)", [(0x40001118, 0x100040B9, 0x100040BA, None)], "differs")])
    vodd = run_cardpath(UPD0, odd)
    check("T297.1e.B9=0,BA!=0 -> default name, generic", vodd[0] == "GENERIC(0x4000F270)"
          and vodd[1] == b"D:\\firmware.brn", repr(vodd))
    mutants("T297.1e.oddstrap", lambda im: run_cardpath(im, odd)[0], vodd[0], [
        ("name_pool_0x100040B9->0x100040BA", "base(literal)",
         [(0x40001118, 0x100040B9, 0x100040BA, None)], "differs")])

    # 1f. token compares in 0x4000F270
    toks = [(b":RAWCBOOT%d" % k, (k + 1) << 28) for k in range(6)] + [
        (b":DEF_FW1", 0x01000000), (b":DEF_FW2", 0x02000000), (b":MB_FW1", 0x81000000),
        (b":MB_FW2", 0x82000000), (b":DEF_RAWC3", 0x08000000), (b":MB_RAWC1", 0x88000000)]
    for tk, want in toks:
        got = run_tokens(UPD0, tk)
        check("T297.1f.base(%s)" % tk.decode(), got == ("desc", want), repr(got))
    check("T297.1f.base(D:\\firmware.brn)", run_tokens(UPD0, b"D:\\firmware.brn")[0]
          == "VFS-OPEN")
    t1 = run_tokens(UPD0, b":RAWCBOOT1")
    mutants("T297.1f", lambda im: run_tokens(im, b":RAWCBOOT1"), t1, [
        ("pool_word_RAWCBOOT1->RAWCBOOT2_str", "literal-pool",
         [(0x4000FBEC, 0x400936F4, 0x400936FF, None)], "differs"),
        ("ldr_r1_disp_0x930->0x934", "address",
         [(0x4000F2B4, 0xE59F1930, 0xE59F1934, "ldr r1, [pc, #0x934]")], "differs"),
        ("moveq_r4_0x20000000->0x30000000", "constant(contrast)",
         [(0x4000F2C4, 0x03A04202, 0x03A04203, "moveq r4, #0x30000000")], "differs"),
    ])
    t2 = run_tokens(UPD0, b":DEF_FW2")
    mutants("T297.1f", lambda im: run_tokens(im, b":DEF_FW2"), t2, [
        ("pool_DEF_FW2->DEF_FW1_str", "literal-pool",
         [(0x4000FC04, 0x4008F044, 0x4009372B, None)], "differs")])
    # index derivation and the ':NO_BOOT' record compare at 0x4000F588
    nb = run_noboot(UPD0, b":RAWCBOOT3", b":NO_BOOT")
    ok = run_noboot(UPD0, b":RAWCBOOT3", b":DEF_FW2")
    check("T297.1f.noboot.base", nb == ("NO_BOOT(return)", 3), repr(nb))
    check("T297.1f.noboot.base(other)", ok == ("CONTINUE(boot)", 3), repr(ok))
    mutants("T297.1f.noboot", lambda im: run_noboot(im, b":RAWCBOOT3", b":NO_BOOT"), nb, [
        ("pool_NO_BOOT->'A:'", "literal-pool", [(0x4000FC30, 0x4008F027, 0x4008F030, None)],
         "differs"),
        ("index_lsr#28->lsr#27", "address(index)",
         [(0x4000F550, 0xE1A05E2B, 0xE1A05DAB, "lsr r5, fp, #0x1b")], "differs"),
    ])
    # 1g. the auto-boot chain 0x40000888: tokens, ':NO_BOOT' abort, slot skip
    plain = lambda k: (0, b"")
    seq = run_chain(UPD0, plain)
    want = tuple(":RAWCBOOT%d" % k for k in range(6)) + (":DEF_FW2",)
    check("T297.1g.base(seq)", seq[0] == "return" and seq[1] == want, repr(seq))
    skip2 = run_chain(UPD0, lambda k: (1 if k == 2 else 0, b""))
    check("T297.1g.ED70!=0 skips slot 2", skip2[1] == tuple(x for x in want if x != ":RAWCBOOT2"),
          repr(skip2))
    abort3 = run_chain(UPD0, lambda k: (0, b":NO_BOOT" if k == 3 else b""))
    check("T297.1g.':NO_BOOT' at slot 3 aborts (no :DEF_FW2)",
          abort3[1] == want[:3], repr(abort3))
    mutants("T297.1g", lambda im: run_chain(im, lambda k: (0, b":NO_BOOT" if k == 3 else b"")),
            abort3, [
                ("pool_NO_BOOT->'A:'", "literal-pool",
                 [(0x400009A8, 0x4008F027, 0x4008F030, None)], "differs")])
    mutants("T297.1g", lambda im: run_chain(im, plain), seq, [
        ("template_pool_RAWCBOOT0->RAWCBOOT1", "literal-pool",
         [(0x400009BC, 0x4008F039, 0x400936F4, None)], "differs"),
        ("digit_index_len-1->len-2", "address(index)",
         [(0x40000964, 0xE2400001, 0xE2400002, "sub r0, r0, #2")], "differs"),
        ("tail_pool_DEF_FW2->DEF_FW1(0x4009372B)", "literal-pool",
         [(0x400009C0, 0x4008F044, 0x4009372B, None)], "differs"),
    ])
    # 1h. RawCBootGet 0x4001C78C: magic, checksum, stride, valid word, +0x40 string
    area = rawc_area({0: (1, b":DEF_FW2"), 1: (0, b""), 2: (0, b":NO_BOOT"), 3: (1, b"X")})
    r0 = run_rawcget(UPD0, area, 0)
    r1 = run_rawcget(UPD0, area, 1)
    r2 = run_rawcget(UPD0, area, 2)
    r3 = run_rawcget(UPD0, area, 3)
    check("T297.1h.base(slot0 valid)", r0[:2] == ("return", 0) and r0[2].startswith(b":DEF_FW2"),
          repr(r0))
    check("T297.1h.base(slot1 absent)", r1[:2] == ("return", 1), repr(r1))
    check("T297.1h.base(slot2 invalid but ':NO_BOOT' -> returned)",
          r2[:2] == ("return", 0) and r2[2].startswith(b":NO_BOOT"), repr(r2))
    check("T297.1h.base(slot3 valid)", r3[:2] == ("return", 0) and r3[2].startswith(b"X"),
          repr(r3))
    bad_area = bytearray(area)
    bad_area[0] ^= 0x20
    check("T297.1h.bad magic -> absent", run_rawcget(UPD0, bytes(bad_area), 0)[1] == 1)
    bad_sum = bytearray(area)
    bad_sum[0xF00] ^= 1
    check("T297.1h.bad sum -> absent", run_rawcget(UPD0, bytes(bad_sum), 0)[1] == 1)
    mutants("T297.1h.slot0", lambda im: run_rawcget(im, area, 0), r0, [
        ("magic_pool_->'disk_cmd_rawc.c'", "literal-pool",
         [(0x4001C944, 0x4009534B, 0x4009533B, None)], "differs"),
        ("valid_disp_0x64->0x60", "address",
         [(0x4001C8D0, 0xE5933064, 0xE5933060, "ldr r3, [r3, #0x60]")], "differs"),
        ("copy_src_+0x40->+0x44", "address",
         [(0x4001C910, 0xE2811040, 0xE2811044, "add r1, r1, #0x44")], "differs"),
        ("valid_beq->bne", "branch-only",
         [(0x4001C8D8, 0x0A000002, 0x1A000002, "bne #0x4001c8e8")], "differs"),
    ])
    mutants("T297.1h.slot3", lambda im: run_rawcget(im, area, 3), r3, [
        ("stride_0x2A0->0x2A4", "address(stride)",
         [(0x4001C8C4, 0xE3A00E2A, 0xE3A00FA9, "mov r0, #0x2a4")], "differs")])
    mutants("T297.1h.slot2", lambda im: run_rawcget(im, area, 2), r2, [
        ("noboot_str_+0x40->+0x44", "address",
         [(0x4001C8E8, 0xE2800040, 0xE2800044, "add r0, r0, #0x44")], "differs")])

    # 1i. NAND RSV validation 0x4002F834 on the T-293 captured header
    cap = open(os.path.join(REPO, PINS["rsvcap"][0]), "rb").read()
    hdr = cap[0x14:]
    check("T297.1i.capture(NAND RSV,0xBEEF,0x32)", hdr[:8] == b"NAND RSV"
          and struct.unpack_from("<H", hdr, 8)[0] == 0xBEEF and hdr[0x40] == 0x32
          and struct.unpack_from("<I", hdr, 0x24)[0] != struct.unpack_from("<I", hdr, 0x28)[0],
          "+0x24=%08x +0x28=%08x" % struct.unpack_from("<II", hdr, 0x24))
    nrb = struct.unpack_from("<I", hdr, 0x24)[0]
    vbase = run_nand_validator(UPD0, hdr, nrb)
    check("T297.1i.base(valid)", vbase == "PASS(sig,chk,nrBlks)", vbase)
    check("T297.1i.base(nrBlks mismatch)", run_nand_validator(UPD0, hdr, nrb + 1)
          == "FAIL(return 1)")
    mutants("T297.1i", lambda im: run_nand_validator(im, hdr, nrb), vbase, [
        ("sig_disp_8->0xA", "address", [(0x4002F854, 0xE1D420B8, 0xE1D420BA,
                                         "ldrh r2, [r4, #0xa]")], "differs"),
        ("chk_disp_0x40->0x41", "address", [(0x4002F870, 0xE5D43040, 0xE5D43041,
                                             "ldrb r3, [r4, #0x41]")], "differs"),
        ("hdr_nrblks_disp_0x24->0x28", "address", [(0x4002F88C, 0xE5942024, 0xE5942028,
                                                    "ldr r2, [r4, #0x28]")], "differs"),
        ("ctx_nrblks_disp_0x80->0x84", "base(ctx)", [(0x4002F888, 0xE5961080, 0xE5961084,
                                                     "ldr r1, [r6, #0x84]")], "differs"),
        ("movw_0xBEEF->0xBEEE", "constant(contrast)", [(0x4002F858, 0xE30B3EEF, 0xE30B3EEE,
                                                        "movw r3, #0xbeee")], "differs"),
        ("chk_beq->bne", "branch-only", [(0x4002F878, 0x0A000002, 0x1A000002,
                                          "bne #0x4002f888")], "differs"),
    ])

    # ======================================================================
    # CLAIM SET 2 -- T-300 strap decode (live values from the S65 capture)
    # ======================================================================
    capt = open(os.path.join(REPO, PINS["strapcap"][0]), "rb").read().decode()
    check("T300.capture.values", "round 1a src 0x10004054: 00000100" in capt
          and "round 1b src 0x100040b4: 00000000 00000000 00000000 00000000" in capt
          and "round 2a src 0x10001300: 12345678" in capt
          and "round 2b src 0x10001304: 00000001" in capt)
    live = {0x10001300: (4, 0x12345678), 0x10001304: (1, 1), 0x10004054: (2, 0x0100)}
    live_strap = b"\x00" * 16
    vg = run_gate(UPD0, {**live, 0x100040B4: (1, 0)})
    check("T300.2a.live -> gate passes, bit7 clear, B4=0 -> REGISTER", vg
          == "REGISTER(unconditional)", vg)
    vc = run_cardpath(UPD0, live_strap)
    check("T300.2b.live name all-NUL -> default name to GENERIC 0x4000F270 (not ISP)",
          vc == ("GENERIC(0x4000F270)", b"D:\\firmware.brn"), repr(vc))
    # the driver's own decode of the same capture (imported, not executed live)
    import importlib.util
    spec = importlib.util.spec_from_file_location("t311drv", os.path.join(REPO, PINS["driver"][0]))
    drv = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(drv)
    caps_live = {0x10004054: [0x00000100], 0x100040B4: [0, 0, 0, 0], 0x10001300: [0x12345678],
                 0x10001304: [0x00000001]}
    dtxt = drv._decode(caps_live)
    check("T300.2b.driver_decode_claims_row6_not_live_and_default_brn",
          "DEFAULT card name" in dtxt and "NOT live" in dtxt, "")
    check("T300.2b.CONTRADICTED_by_bytes(F107-inherited)",
          vc[0] == "GENERIC(0x4000F270)",
          "driver/plan: default -> .brn ISP class, row-6 volatile route not live; "
          "bytes: default name -> 0x4000F270 (volatile generic loader)")
    # descriptor interpretation: firmware gates on B4 only.  T-314 (XHF-530):
    # the driver's any(B4..B8) divergence recorded by T-311 is FIXED (single
    # LDRB semantics), so this check now asserts AGREEMENT, not divergence.
    caps_b5 = dict(caps_live)
    caps_b5[0x100040B4] = [int.from_bytes(bytes([0, 0x21, 0, 0]), "little"), 0, 0, 0]
    fw = run_gate(UPD0, {**live, 0x100040B4: (1, 0), 0x100040B5: (1, 0x21)})
    check("T300.2c.decode_agreement B4=0,B5!=0: firmware REGISTER, driver NO key gate",
          fw == "REGISTER(unconditional)" and "no key gate" in drv._decode(caps_b5)
          and "the key gate is ARMED" not in drv._decode(caps_b5), fw)
    # name interpretation: firmware gates on B9 only.  T-314 (XHF-530): the
    # driver's any(B9..C3) divergence is FIXED, so this check asserts agreement.
    caps_odd = dict(caps_live)
    caps_odd[0x100040B4] = [int.from_bytes(odd[i:i + 4], "little") for i in range(0, 16, 4)]
    check("T300.2d.decode_agreement B9=0,BA!=0: firmware default name, driver 'all NUL'",
          run_cardpath(UPD0, odd)[1] == b"D:\\firmware.brn"
          and "all NUL" in drv._decode(caps_odd)
          and "STRAP NAME IS LIVE" not in drv._decode(caps_odd))
    # 0x10001300 = 0x12345678: which writer? APP 0x40000228 stores it at 0x10001300
    va, wr = run_app_gate(APP0)
    check("T300.2e.APP gate copy stores 0x12345678 at 0x10001300",
          (0x10001300, 4, 0x12345678) in wr, repr([(hex(a), n, hex(x)) for a, n, x in wr]))
    app_mut = bytearray(APP0)
    struct.pack_into("<I", app_mut, 0x204, 0xE3802A02)        # orr r2,r0,#0x2000
    check("T300.2e.mutant.decode", text(0x40000204, 0xE3802A02) == "orr r2, r0, #0x2000")
    _, wrm = run_app_gate(bytes(app_mut))
    check("T300.2e.mutant(base 0x10001000->0x10002000)[base] check fails",
          (0x10001300, 4, 0x12345678) not in wrm)
    # 0x10001304 auth byte read by the UPD gate 0x40000200 at 0x4000021C
    ga = {0x10401D18: (1, 0x00), 0x10001304: (1, 0x01), 0x10001300: (4, 0)}
    vbase = run_upd_gate(UPD0, ga)
    check("T300.2f.base(auth byte !=0, D18[6]=0) -> writes 0x88888888",
          vbase == "WRITE 88888888", vbase)
    check("T300.2f.base(auth byte 0, D18[6]=0) -> spins",
          run_upd_gate(UPD0, {**ga, 0x10001304: (1, 0)}) == "SPIN")
    mutants("T300.2f", lambda im: run_upd_gate(im, ga), vbase, [
        ("auth_disp_0x304->0x300", "address",
         [(0x4000021C, 0xE5D21304, 0xE5D21300, "ldrb r1, [r2, #0x300]")], "differs"),
        ("auth_bne->beq", "branch-only",
         [(0x40000224, 0x1A000002, 0x0A000002, "beq #0x40000234")], "differs"),
    ])
    ga2 = {0x10401D18: (1, 0x00), 0x10401D19: (1, 0x40), 0x10001304: (1, 0x00),
           0x10001300: (4, 0)}
    vspin = run_upd_gate(UPD0, ga2)
    check("T300.2f.base(arm1 D18[6]=0, auth 0) -> spins", vspin == "SPIN", vspin)
    mutants("T300.2f", lambda im: run_upd_gate(im, ga2), vspin, [
        ("arm1_disp_0xD18->0xD19 (D19 bit6 set)", "address",
         [(0x40000210, 0xE5D31D18, 0xE5D31D19, "ldrb r1, [r3, #0xd19]")], "differs"),
    ])
    # bit 7 at APP time: the success path of 0x4000F270 (0x4000FB24..FB3C) RMWs
    # 0x10004054 with mask 0x82 and value 0x80/0x82 -> bit 7 SET.  Live = 0x0100.
    after80 = run_rmw(UPD0, 0x80, 0x82, 0x0100)
    after82 = run_rmw(UPD0, 0x82, 0x82, 0x0100)
    check("T300.2g.held-code RMW sets bit 7 (pred 0x0180/0x0182 != live 0x0100)",
          after80[0] == 0x0180 and after82[0] == 0x0182, "%r %r" % (after80, after82))
    mut = patched(UPD0, [(0x4006B1C4, 0x10004000, 0x10004002)])
    am = run_rmw(mut, 0x80, 0x82, 0x0100)
    check("T300.2g.mutant(RMW pool base +2)[base] -> 0x10004054 unchanged (gate bites)",
          am[0] == 0x0100 and am[1] == 0x0080, repr(am))

    # ======================================================================
    # CLAIM SET 3 -- T-302 B1 / B2
    # ======================================================================
    # B1 media dispatch [0x10000058] & 0xE0 at 0x40000C80/84/88
    arms = {}
    for v in (0x00, 0x20, 0x40, 0x60, 0x80, 0xA0, 0xC0, 0xE0):
        arms[v] = run_media(UPD0, v)
    check("T302.B1.base(all arms reach 0x40000D0C)",
          all(a[0] == "CARDPATH" for a in arms.values()), repr(arms))
    check("T302.B1.base(arm map)", [arms[v][1] for v in (0x00, 0x20, 0x40, 0x80, 0xA0, 0xC0)]
          == ["NAND", "NAND", "NAND", "SD", "eMMC", "SPI"], repr(arms))
    mutants("T302.B1.arm(0x80)", lambda im: run_media(im, 0x80)[1], arms[0x80][1], [
        ("ldrh_disp_0x58->0x5A", "address", [(0x40000C84, 0xE1D315B8, 0xE1D315BA,
                                              "ldrh r1, [r3, #0x5a]")], "differs"),
        ("base_0x10000000->0x20000000", "base", [(0x40000C80, 0xE3A03201, 0xE3A03202,
                                                  "mov r3, #0x20000000")], "differs"),
    ])
    mutants("T302.B1.reach(0x80)", lambda im: run_media(im, 0x80)[0], "CARDPATH", [
        ("ldrh_disp_0x58->0x5A", "address", [(0x40000C84, 0xE1D315B8, 0xE1D315BA,
                                              "ldrh r1, [r3, #0x5a]")], "same"),
        ("base_0x10000000->0x20000000", "base", [(0x40000C80, 0xE3A03201, 0xE3A03202,
                                                  "mov r3, #0x20000000")], "same"),
    ])
    # B2 parser on the real 2.00 container
    cont = Container(os.path.join(REPO, PINS["c200"][0]))
    pv, ph, pm = run_parser(UPD0, cont)
    check("T302.B2.parser.base(2.00) ACCEPT", pv == "ACCEPT", pv)
    hb = pm.mem.read(ph, 0x280)
    check("T302.B2.handle+0x214 == HDR1+0x20 == 5", struct.unpack_from("<I", hb, 0x214)[0] == 5
          and struct.unpack_from("<I", cont.mm, 0xA2C00 + 0x20)[0] == 5)
    check("T302.B2.handle+0x238..0x244 == HDR1+0x74..0x80 (size-fit args)",
          hb[0x238:0x244] == cont.mm[0xA2C00 + 0x74:0xA2C00 + 0x80], hb[0x238:0x244].hex())
    pfn = lambda im: run_parser(im, cont)[0]
    mutants("T302.B2.parser", pfn, pv, [
        ("HDR1_field_disp_0x14->0x18", "address",
         [(0x400167D8, 0xE5945014, 0xE5945018, "ldr r5, [r4, #0x18]")], "differs"),
        ("HDR1_base_add_r5,r6,r5->add_r5,r4,r5", "base",
         [(0x40016814, 0xE0865005, 0xE0845005, "add r5, r4, r5")], "differs"),
        ("HDR1_magic_pool->'SUNP BURN HDR 2'", "literal-pool",
         [(0x40016C08, 0x4009451A, 0x4009452A, None)], "differs"),
        ("HDR2_base_add_r5,r6,r5->add_r5,r4,r5", "base",
         [(0x40016898, 0xE0865005, 0xE0845005, "add r5, r4, r5")], "differs"),
        ("HDR3_field_disp_0x24->0x20", "address",
         [(0x40016970, 0xE5943024, 0xE5943020, "ldr r3, [r4, #0x20]")], "differs"),
        ("FILE_magic_pool->'ICAT BURN FILE'", "literal-pool",
         [(0x40016BFC, 0x400944FC, 0x4009450B, None)], "differs"),
        ("HDR1_field_base_r4->r6 (copy vs file: same bytes)", "base(equivalent)",
         [(0x400167D8, 0xE5945014, 0xE5965014, "ldr r5, [r6, #0x14]")], "same"),
        ("HDR1_bne->beq", "branch-only",
         [(0x40016840, 0x1A0000E0, 0x0A0000E0, "beq #0x40016bc8")], "differs"),
    ])
    # B2 checksum 0x4001831C..0x40018404
    # K0: the fast sum model equals the REAL helper 0x4006B130 executed by the
    # interpreter on synthetic buffers (aligned/unaligned, all tail lengths).
    for n, align in ((0, 0), (1, 0), (2, 0), (3, 0), (4, 0), (7, 0), (64, 0), (13, 1), (9, 2)):
        buf = bytes((i * 37 + 11) & 0xFF for i in range(n + 3))
        m = Machine(UPD0, [(0x51000000, 0x100, bytearray(buf.ljust(0x100, b"\0")), True, "b")])
        m.cpu.r[0], m.cpu.r[1] = 0x51000000 + align, n
        m.cpu.run(0x4006B130, {}, {}, 5000)
        seg = buf[align:align + n]
        model = sum(struct.unpack_from("<%dI" % (n // 4), seg, 0)) + \
            int.from_bytes(seg[n // 4 * 4:], "little")
        check("T302.B2.K0.helper==model(n=%d,a=%d)" % (n, align), m.cpu.r[0] == model & MASK,
              "%08x %08x" % (m.cpu.r[0], model & MASK))
    kv, kcalls = run_checksum(UPD0, cont)
    hlen = struct.unpack_from("<I", cont.mm, 0x10)[0]
    check("T302.B2.checksum.base(2.00) ACCEPT over [0,hdr[0x10]) only",
          kv == "ACCEPT(sum==0)" and sum(n for _, n in kcalls) == hlen and kcalls[0][0] == 0,
          "%s %r len=%#x" % (kv, kcalls, hlen))
    kfn = lambda im: run_checksum(im, cont)[0]
    mutants("T302.B2.checksum", kfn, kv, [
        ("length_disp_0x10->0x14", "address",
         [(0x40018330, 0xE5917010, 0xE5917014, "ldr r7, [r1, #0x14]")], "differs"),
        ("start_offset_0->4", "base(offset)",
         [(0x40018320, 0xE3A05000, 0xE3A05004, "mov r5, #4")], "differs"),
        ("sum_beq->bne", "branch-only",
         [(0x40018404, 0x0A000768, 0x1A000768, "bne #0x4001a1ac")], "differs"),
    ])
    # B2 checksum: WHAT does the guard at 0x400183D4 read?  Its Z flag is set by
    # `adds r8, r8, r0` at 0x400183C8 (the running sum after the aligned part);
    # 0x400183CC rsb and 0x400183D0 add do NOT set flags.  So when the content
    # length is not a multiple of 4 and the aligned words sum to 0, the gate
    # accepts WITHOUT adding the 1..3 tail bytes.
    for va, sbit in ((0x400183C8, 1), (0x400183CC, 0), (0x400183D0, 0)):
        w = struct.unpack_from("<I", UPD0, va - VA)[0]
        check("T302.B2.K.Sbit@%08x" % va, (w >> 20) & 1 == sbit
              and bool(decode(va, w).update_flags) == bool(sbit), "%08x %s" % (w, text(va, w)))
    for v_, ws_, tl_ in (("2.00", 0xFFFF0001, 0x0000FFFF),):
        L = struct.unpack_from("<I", cont.mm, 0x10)[0]
        a = memoryview(cont.mm)[:L & ~3].cast("I")
        check("T302.B2.K.real(%s): aligned-part sum %08x != 0 -> guard not taken; full sum 0"
              % (v_, ws_), L & 3 == 2 and sum(a) & MASK == ws_
              and int.from_bytes(cont.mm[L & ~3:L], "little") == tl_)
    syn = bytearray(0x3E)
    for k in range(14):
        struct.pack_into("<I", syn, 4 * k, (0x01010101 * (k + 1)) & MASK)
    struct.pack_into("<I", syn, 0x38, (-sum(struct.unpack_from("<14I", syn, 0))) & MASK)
    syn[0x3C:0x3E] = b"\x12\x34"
    syn = bytes(syn)
    check("T302.B2.K.synth: aligned sum 0, full sum 0x3412",
          sum(struct.unpack_from("<15I", syn, 0)) & MASK == 0)
    t302_rule = "ACCEPT" if (sum(struct.unpack_from("<15I", syn, 0))
                             + int.from_bytes(syn[0x3C:], "little")) & MASK == 0 else "REJECT"
    ksyn = checksum_core(UPD0, synth_handle(0x3E, 0x3E), syn, 0x3E)[0]
    check("T302.B2.K.synth bytes ACCEPT (guard 0x400183D4) vs stated rule REJECT",
          ksyn == "ACCEPT(sum==0)" and t302_rule == "REJECT", "bytes=%s rule=%s" % (ksyn, t302_rule))
    mutants("T302.B2.K.synth", lambda im: checksum_core(im, synth_handle(0x3E, 0x3E), syn, 0x3E)[0],
            ksyn, [
                ("adds->add (flag source removed)", "flag-source",
                 [(0x400183C8, 0xE0988000, 0xE0888000, "add r8, r8, r0")], "differs"),
                ("guard_beq->bne", "branch-only",
                 [(0x400183D4, 0x0A000774, 0x1A000774, "bne #0x4001a1ac")], "differs"),
            ])
    # B2 storage-type gate 0x40018464 (+ the parser copy that fills handle+0x214)
    sv = run_storage(UPD0, cont, b"Nand")
    check("T302.B2.storage.base(Nand device, type 5) MATCH", sv == ("MATCH", 5), repr(sv))
    check("T302.B2.storage.base(eMMC device) MISMATCH", run_storage(UPD0, cont, b"eMMC")[0]
          == "MISMATCH")
    sfn = lambda im: run_storage(im, cont, b"Nand")[0]
    mutants("T302.B2.storage", sfn, sv[0], [
        ("field_disp_0x214->0x21C (HDR1+0x40=0xFFFFFFFF)", "address",
         [(0x40018464, 0xE5945214, 0xE594521C, "ldr r5, [r4, #0x21c]")], "differs"),
        ("field_disp_0x214->0x210 (HDR1+0x10=0 -> table[0]='Nand')", "address(equivalent-on-input)",
         [(0x40018464, 0xE5945214, 0xE5945210, "ldr r5, [r4, #0x210]")], "same"),
    ])
    sfn2 = lambda im: run_storage(UPD0, cont, b"Nand", parse_img=im)[0]
    mutants("T302.B2.storage.copy", sfn2, sv[0], [
        ("copy_stride_+0x10->+0x20 (handle+0x214<-HDR1+0x40)", "address(parser copy)",
         [(0x40016870, 0xE2855010, 0xE2855020, "add r5, r5, #0x20")], "differs")])
    # size-fit sources: the args passed to device op 0 come from HDR1+0x74 via the
    # parser copy at 0x40016844; the fit verdict itself is device-side.
    _, h2, pm2 = run_parser(patched(UPD0, [(0x40016844, 0xE2851074, 0xE2851078)]), cont)
    check("T302.B2.sizefit.mutant(src +0x74->+0x78) changes op0 args",
          pm2.mem.read(h2, 0x280)[0x238:0x244] != hb[0x238:0x244])
    check("T302.B2.sizefit.mutant.decode", text(0x40016844, 0xE2851078) == "add r1, r5, #0x78")

    # ---- summary -------------------------------------------------------------
    failed = [r for r in RESULTS if not r[1]]
    print("t311-address-gate: checks=%d failed=%d" % (len(RESULTS), len(failed)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
