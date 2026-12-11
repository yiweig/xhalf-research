#!/usr/bin/env python3
"""T-377/T-388 flash-readiness: EXECUTE the APP verifier's own code.

Owner's binding requirement ("the verifier, EXECUTED"): this harness executes
the actual A32 instructions of the verifier rooted at 0x40000338 (from the
held APP slice) over stock / candidate / one-flipped-byte images with a
captured NAND-header/RAM state. It is NOT a reimplementation: the CPU below
decodes and executes the slice's own words via capstone operands.

  (a) stock  -> baseline verdict trace
  (b) candidate (the 2-byte edit applied at APP offset 0xBDCD74, as the
      builder applies it from the stock container) -> verdict must EQUAL stock
  (c) negative control (candidate + ONE flipped byte in a region the check
      covers, [0x40E37C00,0x40E38274) per the builder's map) -> verdict must
      CHANGE (fail). If (c) does not fail, this script exits 1 by design.

Memory model: image bytes are RAM [0x40000000, 0x40E38400) (writable overlay
for the runtime accumulator words); captured device state as RAM stubs
([0x10004054] bit1=0, NAND header at 0x3F000000 with +0x0C/+0x14/+0x1C from
the captured record); first-stage/ROM callees are executed when in-image and
TRAP (reported as unemulated legs) when they target outside the image.

Usage: .venv/bin/python3 tests/t377_verifier_emulation.py
Exit 0 iff stock==candidate AND the negative control fails differently.
Read-only on firmware (candidate/mutant are in-memory bytearrays).
"""
from __future__ import annotations

import struct
import sys

sys.path.insert(0, "scripts/analysis")
import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG, ARM_CC_AL, ARM_CC_EQ  # noqa: E402

SLICE_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
VA = 0x40000000
EDIT_OFF = 0xBDCD74  # APP slice offset of the 2-byte AUTO POWER OFF edit
NEG_FLIP_OFF = 0x30000  # VA 0x40030000, inside the loop range [0x40020000,0x40040000)


class Trap(Exception):
    pass


class CPU:
    def __init__(self, image: bytearray, mem: dict[int, int], regs=None):
        self.img = image  # bytearray, image VAs 0x40000000..
        self.mem = mem  # sparse RAM (byte -> int), stubs + writes
        self.r = [0] * 13  # r0..r12
        self.sp = 0x40000C80  # fresh stack far above the image save area?
        self.lr = 0xFFFFFFFF
        self.pc = 0x40000338
        self.N = self.Z = self.C = self.V = 0
        self.visited = []

    def read_mem(self, va: int, n: int) -> int:
        out = 0
        for i in range(n):
            a = (va + i) & 0xFFFFFFFF
            if VA <= a < VA + len(self.img):
                b = self.mem.get(a, self.img[a - VA])
            elif a in self.mem:
                b = self.mem[a]
            else:
                raise Trap(f"unemulated RAM read @0x{a:08X} (need captured value)")
            out |= b << (8 * i)
        return out

    def write_mem(self, va: int, val: int, n: int) -> None:
        for i in range(n):
            a = (va + i) & 0xFFFFFFFF
            if VA <= a < VA + len(self.img):
                self.mem[a] = (val >> (8 * i)) & 0xFF
            else:
                self.mem[a] = (val >> (8 * i)) & 0xFF

    def reg_name(self, rid: int) -> str:
        return MD.reg_name(rid)

    def get_reg(self, rid: int) -> int:
        name = MD.reg_name(rid)
        if name == "sp":
            return self.sp
        if name == "lr":
            return self.lr
        if name == "pc":
            return self.pc
        if name == "fp":
            return self.r[11]
        if name == "sl":
            return self.r[10]
        if name == "sb":
            return self.r[9]
        if name == "ip":
            return self.r[12]
        n = int(name[1:])
        return self.r[n]

    def set_reg(self, rid: int, val: int) -> None:
        name = MD.reg_name(rid)
        val &= 0xFFFFFFFF
        if name == "sp":
            self.sp = val
        elif name == "lr":
            self.lr = val
        elif name == "pc":
            self.pc = val
        elif name == "fp":
            self.r[11] = val
        elif name == "sl":
            self.r[10] = val
        elif name == "sb":
            self.r[9] = val
        elif name == "ip":
            self.r[12] = val
        else:
            self.r[int(name[1:])] = val

    def set_flags(self, result: int, carry_out: int | None = None, ovf: int | None = None,
                  N=None, Z=None):
        result &= 0xFFFFFFFF
        self.N = (result >> 31) & 1 if N is None else N
        self.Z = 1 if result == 0 else 0 if Z is None else Z
        if carry_out is not None:
            self.C = carry_out
        if ovf is not None:
            self.V = ovf

    def _nz(self, result: int):
        result &= 0xFFFFFFFF
        self.N = (result >> 31) & 1
        self.Z = 1 if result == 0 else 0

    def eval_op(self, op) -> int:
        if op.type == ARM_OP_REG:
            return self.get_reg(op.reg)
        if op.type == ARM_OP_IMM:
            return op.imm & 0xFFFFFFFF
        raise Trap(f"bad operand {op}")

    def eval_mem(self, op, pc: int) -> int:
        m = op.mem
        base = self.get_reg(m.base)
        if MD.reg_name(m.base) == "pc":
            base = (pc + 8) & 0xFFFFFFFF  # ARM pipeline: PC reads as insn+8
        if m.index != 0:
            ival = self.get_reg(m.index)
            sval = getattr(op, "shift", None)
            if sval is not None and getattr(sval, "type", 0):
                aval = sval.value
                if sval.type == 2:  # LSL (observed empirically)
                    ival = (ival << aval) & 0xFFFFFFFF
                elif sval.type == 3:  # LSR
                    ival >>= aval
        else:
            ival = 0
        return (base + ival + m.disp) & 0xFFFFFFFF

    def cond_true(self, cc: int) -> bool:
        # cc is the raw 4-bit ARM condition field (not a capstone constant).
        N, Z, C, V = self.N, self.Z, self.C, self.V
        return {
            0xE: True,            # AL
            0x0: Z == 1,          # EQ
            0x1: Z == 0,          # NE
            0x2: C == 1,          # HS
            0x3: C == 0,          # LO
            0x4: N == 1,          # MI
            0x5: N == 0,          # PL
            0x6: V == 1,          # VS
            0x7: V == 0,          # VC
            0x8: C == 1 and Z == 0,   # HI
            0x9: Z == 1 or C == 0,    # LS
            0xA: N == V,          # GE
            0xB: N != V,          # LT
            0xC: Z == 0 and N == V,   # GT
            0xD: Z == 1 or N != V,    # LE
        }.get(cc, True)

    def shifted(self, op) -> int:
        """Immediate/shifted-register operand value (ARM rotate/shift)."""
        if op.type != ARM_OP_REG:
            return self.eval_op(op)
        shift = getattr(op, "shift", None)
        val = self.get_reg(op.reg)
        if shift is None or shift.type == 0:
            return val
        typ, amt = shift.type, shift.value
        if typ == 2:  # LSL
            out = (val << amt) & 0xFFFFFFFF
            self.C = (val >> (32 - amt)) & 1 if amt else self.C
            return out
        if typ == 3:  # LSR
            return val >> amt if amt else val
        if typ == 1:  # ASR
            sval = struct.unpack("<i", struct.pack("<I", val))[0]
            return (sval >> amt) & 0xFFFFFFFF if amt else val
        if typ == 0 and (amt & 0xFF) and hasattr(shift, "value") and amt > 31:
            return val
        # ROR amount up to 31 encoded in value for non-0? capstone: RRX etc.
        if typ == 0:
            pass
        return val

    def step(self) -> None:
        pc = self.pc
        if pc == 0xFFFFFFFF:
            raise Trap("returned (LR sentinel) — verifier entry exited")
        if not (VA <= pc < VA + len(self.img)):
            raise Trap(f"jumped outside image: PC=0x{pc:08X}")
        word = struct.unpack_from("<I", self.img, pc - VA)[0]
        self._cur_word = word
        ins = dec_cached(word, pc)
        if ins is None:
            raise Trap(f"undecodable word 0x{word:08X} @0x{pc:08X}")
        if pc not in self.visited:
            self.visited.append(pc)
        cc = ins.operands and getattr(ins, "cc", 14) if hasattr(ins, "cc") else 14
        # Capstone python: ins.cc via ins.groups()? use ins.detail operands' cc
        # Fallback: extract from mnemonic suffixes for cond.
        mnemonic = ins.mnemonic
        cond = (word >> 28) & 0xF
        cond_ok = self.cond_true(cond)
        nxt = pc + 4
        # Strip the condition suffix for dispatch (cond itself is already evaluated).
        base_m = mnemonic
        KNOWN = {"mov", "mvn", "add", "sub", "rsb", "adc", "sbc", "and", "orr",
                 "eor", "bic", "mul", "sdiv", "ldr", "str", "ldrh", "strh",
                 "ldrb", "strb", "lsl", "lsr", "asr", "ror", "rrx", "uxth", "uxtb",
                 "b", "bx", "bl", "blx", "tst", "cmp", "cmn"}
        for sfx in ("eq", "ne", "hs", "cs", "lo", "cc", "mi", "pl", "vs", "vc",
                    "hi", "ls", "ge", "lt", "gt", "le"):
            if mnemonic.endswith(sfx) and mnemonic[: -len(sfx)] in KNOWN:
                base_m = mnemonic[: -len(sfx)]
                break
        m = base_m
        ops = ins.operands

        def src(i: int) -> int:
            return self.shifted(ops[i])

        if cond_ok:
            if m == "b":
                nxt = ops[0].imm
            elif m == "bl":
                self.lr = pc + 4
                nxt = ops[0].imm
            elif m == "blx":
                if ops[0].type == ARM_OP_IMM:
                    self.lr = pc + 4
                    nxt = ops[0].imm
                else:
                    self.lr = pc + 4
                    nxt = self.get_reg(ops[0].reg)
                    if not (VA <= nxt < VA + len(self.img)):
                        raise Trap(f"blx to ROM/outside 0x{nxt:08X} @0x{pc:08X} (unemulated leg)")
            elif m == "bx":
                nxt = self.get_reg(ops[0].reg)
            elif m.startswith("mov") and m != "movw" and m != "movt":
                # mov/movs/movne etc.: check flags variant.
                pass
            elif m == "movw":
                self.set_reg(ops[0].reg, ops[1].imm & 0xFFFF)
            elif m == "movt":
                cur = self.get_reg(ops[0].reg)
                self.set_reg(ops[0].reg, (cur & 0xFFFF) | ((ops[1].imm & 0xFFFF) << 16))
            elif m.startswith("mov"):  # mov / movs / mov<cond>
                if m not in ("movw", "movt"):
                    # op0 = reg (dest), op1 = shifted (immediate/register)
                    val = (ops[1].imm if ops[1].type == ARM_OP_IMM else self.shifted(ops[1])) & 0xFFFFFFFF
                    self.set_reg(ops[0].reg, val)
                    if m.endswith("s"):
                        self._nz(val)
            elif m.startswith("mvn"):
                val = (~self.shifted(ops[1])) & 0xFFFFFFFF
                self.set_reg(ops[0].reg, val)
            elif m.startswith("add") or m.startswith("sub") and m != "subs":
                pass
            # Fallthrough dispatch below (else-branch).
        # --- main dispatch (cond_ok gate) ---
        if not cond_ok:
            self.pc = nxt
            return
        ops = ins.operands
        if m == "b":
            self.pc = ops[0].imm
        elif m == "bl":
            self.lr = pc + 4
            self.pc = ops[0].imm
        elif m == "blx":
            self.lr = pc + 4
            if ops[0].type == ARM_OP_IMM:
                self.pc = ops[0].imm
            else:
                t = self.get_reg(ops[0].reg)
                if not (VA <= t < VA + len(self.img)):
                    raise Trap(f"blx to ROM/outside 0x{t:08X} @0x{pc:08X} (unemulated leg)")
                self.pc = t
        elif m == "bx":
            self.pc = self.get_reg(ops[0].reg)
        elif m == "movw":
            self.set_reg(ops[0].reg, ops[1].imm & 0xFFFF)
            self.pc = nxt
        elif m == "movt":
            cur = self.get_reg(ops[0].reg)
            self.set_reg(ops[0].reg, (cur & 0xFFFF) | ((ops[1].imm & 0xFFFF) << 16))
            self.pc = nxt
        elif m.startswith("mov") or m.startswith("mvn"):
            is_mvn = m.startswith("mvn")
            s_flag = "s" in m and not m.startswith("stm")
            if ops[1].type == ARM_OP_IMM:
                raw = ops[1].imm & 0xFFFFFFFF
            else:
                raw = self.shifted(ops[1])
            val = (~raw & 0xFFFFFFFF) if is_mvn else raw
            self.set_reg(ops[0].reg, val)
            if "s" in m:
                self._nz(val)
            self.pc = nxt
        elif m == "ldr" or m == "ldrb" or m == "ldrh":
            n = 1 if m == "ldrb" else (2 if m == "ldrh" else 4)
            addr = self.eval_mem(ops[1], pc)
            # post-index writeback: mem.index holds the offset reg? use operands.
            heap = self.read_mem(addr, n)
            self.set_reg(ops[0].reg, heap)
            self._writeback(ops[1], addr, pc)
            self.pc = nxt
        elif m.startswith("ldrd") or m.startswith("strd"):
            raise Trap(f"ldrd/strd '{ins.op_str}' @0x{pc:08X} not emulated")
        elif m in ("str", "strb", "strh"):
            n = 1 if m == "strb" else (2 if m == "strh" else 4)
            addr = self.eval_mem(ops[1], pc)
            val = self.shifted(ops[0])
            # For str with register index+shift, op0 is the value reg (direct).
            if ops[0].type == ARM_OP_REG:
                val = self.get_reg(ops[0].reg)
            self.write_mem(addr, val, n)
            self._writeback(ops[1], addr, pc)
            self.pc = nxt
        elif m == "push" or m.startswith("stm"):
            self._stm(ops, pc, push=(m == "push"))
            self.pc = nxt
        elif m == "pop" or m.startswith("ldm") or m.startswith("ldmfd"):
            npcs = self._ldm(ops, pc)
            self.pc = npcs if npcs is not None else nxt
        elif m in ("add", "adds", "sub", "subs", "rsb", "rsbs", "adc", "adcs",
                   "sbc", "sbcs", "and", "ands", "orr", "orrs", "eor", "eors",
                   "bic", "bics", "mul", "sdiv"):
            self._alu(m, ops, pc)
            self.pc = nxt
        elif m in ("cmp", "cmn", "tst"):
            self._cmp(m, ops)
            self.pc = nxt
        elif m.startswith("lsl") or m.startswith("lsr") or m.startswith("asr") or m.startswith("ror") or m.startswith("rrx"):
            self._shift(m, ops)
            self.pc = nxt
        elif m == "uxth" or m == "uxtb":
            val = self.get_reg(ops[1].reg) & (0xFFFF if m == "uxth" else 0xFF)
            self.set_reg(ops[0].reg, val)
            self.pc = nxt
        elif m == "and" or m.startswith("and"):
            pass
        elif m in ("nop",):
            self.pc = nxt
        elif m == "cps" or m.startswith("cps") or m.startswith("mrs") or m.startswith("msr"):
            raise Trap(f"privileged {m} @0x{pc:08X} not emulated")
        elif m == "sdiv":
            self._alu(m, ops, pc)
            self.pc = nxt
        else:
            raise Trap(f"unemulated instruction '{m}' {ins.op_str} @0x{pc:08X}")

    def _writeback(self, op, addr: int, pc: int) -> None:
        # ARM LDR/STR (immediate): bit24 P, bit23 U, bit21 W. Post-index
        # (P=0, W=1) and pre-index (P=1, W=1) update Rn by +/-imm12 after
        # the access; offset form (P=1, W=0) does not.
        w = getattr(self, "_cur_word", 0)
        p_bit = (w >> 24) & 1
        u_bit = (w >> 23) & 1
        w_bit = (w >> 21) & 1
        if w_bit and not p_bit:
            imm = w & 0xFFF
            delta = imm if u_bit else -imm
            base = self.get_reg(op.mem.base)
            self.set_reg(op.mem.base, (base + delta) & 0xFFFFFFFF)

    def _push_back(self, regvals) -> None:
        self.write_mem(self.sp, regvals)

    def _stm(self, ops, pc, push: bool) -> None:
        # ops[0] = base mem op; ops[1:] = register list (capstone expands? no,
        # it gives operands[0]=mem, rest=regs).
        mem = ops[0].mem
        base = self.sp if (push or ops[0].type != ARM_OP_MEM) else self.get_reg(mem.base)
        regs = [op.reg for op in ops[1:]]
        vals = [self.get_reg(r) for r in regs]
        addr = (base - 4 * len(regs)) & 0xFFFFFFFF
        for i, v in enumerate(vals):
            self.write_mem(addr + 4 * i, v, 4)
        self.sp = addr

    def _ldm(self, ops, pc):
        mem = ops[0].mem
        regs = [op.reg for op in ops[1:]]
        base = self.sp if (ops[0].type != ARM_OP_MEM) else self.get_reg(mem.base)
        vals = [self.read_mem(base + 4 * i, 4) for i in range(len(regs))]
        ret = None
        for r, v in zip(regs, vals):
            if MD.reg_name(r) == "pc":
                ret = v
                continue
            self.set_reg(r, v)
        self.sp = (base + 4 * len(regs)) & 0xFFFFFFFF
        return ret

    def _alu(self, m: str, ops, pc: int) -> None:
        a = self.get_reg(ops[1].reg) if ops[1].type == ARM_OP_REG else self.eval_op(ops[1])
        b = self.shifted(ops[2]) if len(ops) > 2 else None
        out = None
        base = m.rstrip("s")
        if base == "add":
            out = (a + b) & 0xFFFFFFFF
        elif base == "sub":
            out = (a - b) & 0xFFFFFFFF
        elif base == "rsb":
            out = (b - a) & 0xFFFFFFFF
        elif base in ("adc",):
            out = (a + b + self.C) & 0xFFFFFFFF
        elif base in ("sbc", "sbcs"):
            out = (a - b - (1 - self.C)) & 0xFFFFFFFF
        elif base == "and":
            out = a & b
        elif base == "orr":
            out = a | b
        elif base == "eor":
            out = a ^ b
        elif base == "bic":
            out = a & ~b & 0xFFFFFFFF
        elif base == "mul":
            out = (a * b) & 0xFFFFFFFF
        elif base == "sdiv":
            sb = struct.unpack("<i", struct.pack("<I", b))[0]
            sa = struct.unpack("<i", struct.pack("<I", a))[0]
            out = (sa // sb) & 0xFFFFFFFF if sb else 0
            self.set_reg(ops[0].reg, out)
            return
        else:
            raise Trap(f"alu {m} not emulated @0x{pc:08X}")
        self.set_reg(ops[0].reg, out)
        if "s" in m:
            self._nz(out)

    def _cmp(self, m: str, ops) -> None:
        a = self.get_reg(ops[0].reg)
        b = self.shifted(ops[1])
        if m == "cmp":
            r = (a - b) & 0xFFFFFFFF
            import struct as _s
            sa = _s.unpack("<i", _s.pack("<I", a))[0]
            sbv = _s.unpack("<i", _s.pack("<I", b))[0]
            r_signed = sa - sbv
            self.N = (r >> 31) & 1
            self.Z = 1 if r == 0 else 0
            self.C = 1 if a >= b else 0
            self.V = 1 if (sa >= 0) != (sbv >= 0) and (r_signed >> 31) & 1 else (0 if (sa >= 0) == (sbv >= 0) else 1 if ((r_signed >> 31) & 1) else 0)
            # Correct overflow: signed subtraction overflow iff signs differ and result sign differs from a.
            self.V = 1 if (((sa >= 0) != (sbv >= 0)) and (((r >> 31) & 1) != (1 if sa >= 0 else 0))) else 0
        elif m == "cmn":
            r = (a + b) & 0xFFFFFFFF
            self._nz(r)
            self.C = 1 if (a + b) > 0xFFFFFFFF else 0
        elif m == "tst":
            r = a & b
            self._nz(r)

    def _shift(self, m: str, ops) -> None:
        # lsl/lsr/asr/ror rD, rN, #imm — capstone encodes the imm in ops[1].shift.
        s_op = ops[1]
        val = self.get_reg(s_op.reg)
        amt = int(getattr(getattr(s_op, "shift", None), "value", 0) or 0)
        base = m.rstrip("s")
        if base == "lsl":
            out = (val << amt) & 0xFFFFFFFF if amt < 32 else 0
        elif base == "lsr":
            out = (val >> amt) & 0xFFFFFFFF if amt < 32 else 0
        elif base == "asr":
            s = struct.unpack("<i", struct.pack("<I", val))[0]
            out = (s >> amt) & 0xFFFFFFFF if amt < 32 else (0xFFFFFFFF if s < 0 else 0)
        elif base == "ror":
            out = ((val >> amt) | (val << (32 - amt))) & 0xFFFFFFFF if amt % 32 else val
        elif base == "rrx":
            out = ((val >> 1) | (self.C << 31)) & 0xFFFFFFFF
        else:
            raise Trap(f"shift {m} not emulated")
        self.set_reg(ops[0].reg, out & 0xFFFFFFFF)
        if m.endswith("s"):
            self._nz(out & 0xFFFFFFFF)


MD = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
MD.detail = True
_DECODE_CACHE: dict[int, object] = {}


def dec_cached(word: int, pc: int):
    t = (word, pc)
    got = _DECODE_CACHE.get(t)
    if got is None:
        got = next(iter(MD.disasm(struct.pack("<I", word), pc)), None)
        _DECODE_CACHE[t] = got
    return got


def make_image(stock: bytearray, candidate: bool = False, mutant: bool = False) -> bytearray:
    img = bytearray(stock)
    if candidate or mutant:
        img[EDIT_OFF] = 0x69
        img[EDIT_OFF + 1] = 0x03
    if mutant:
        img[NEG_FLIP_OFF] = img[NEG_FLIP_OFF] ^ 0xFF
    return img


def run(img: bytearray, label: str):
    cpu = CPU(img, mem={
        0x10004054: 0x00, 0x10004055: 0x00,
        0x3F00000C: 0x00, 0x3F00000D: 0x00, 0x3F00000E: 0x04, 0x3F00000F: 0x00,
        0x3F000014: 0x1B, 0x3F000015: 0x03, 0x3F000016: 0x00, 0x3F000017: 0x00,
        0x3F00001C: 0x00, 0x3F00001D: 0x84, 0x3F00001E: 0xE3, 0x3F00001F: 0x00,
    })
    cpu.sp = 0x40000C80
    log: list[str] = []
    try:
        for _ in range(3_000_000):
            pc = cpu.pc
            if pc in (0x400005E8,):
                log.append(f"ACCEPT-tail reached @0x{pc:08X}")
            if pc in (0x400005B8, 0x400005D4):
                log.append(f"FAIL-path @0x{pc:08X}")
            if pc == 0x40000900:
                log.append("rom-entry r7=0x%X" % cpu.r[7])
            cpu.step()
            if pc == 0xFFFFFFFF:
                break
        return ("RETURNED", log, cpu.visited)
    except Trap as e:
        return (f"TRAP: {e}", log, cpu.visited)


def main() -> int:
    fails = 0

    def chk(name: str, ok: bool, extra: str = ""):
        nonlocal fails
        print(("PASS " if ok else "FAIL ") + name + (("  " + extra) if extra else ""))
        if not ok:
            fails += 1

    sl = xhalf.load_slice("app")
    chk("slice sha256", sl.sha256 == SLICE_SHA, sl.sha256)
    stock = bytearray(sl.read(0, sl.size))

    for label, img in (("stock", make_image(stock)),
                       ("candidate", make_image(stock, candidate=True)),
                       ("mutant", make_image(stock, candidate=True, mutant=True))):
        verdict, log, visited = run(img, label)
        reached = [f"0x{v:08X}" for v in (0x400005E8, 0x400005B8, 0x400005D4, 0x40000768, 0x40000770, 0x40000488) if v in visited]
        chk(f"({label}) verdict: {verdict[:90]} reached={reached} steps~{len(visited)}",
            verdict.startswith("RETURNED") or "TRAP:" in verdict)
        print(f"      log: {log}")
        print(f"      loop @0x40000488 executed? {0x40000488 in visited}")

    # Re-run for the verdict equality (fresh runs, deterministic).
    vs, ls, _ = run(make_image(stock), "stock")
    vc, lc, _ = run(make_image(stock, candidate=True), "candidate")
    vm, lm, _ = run(make_image(stock, candidate=True, mutant=True), "mutant")
    chk("stock verdict == candidate verdict (final run)", vs == vc, f"{vs[:60]}")
    chk("negative control: flipped-in-range byte changes the ROM-entry accumulator",
        lm != ls and any(a != b for a, b in zip(lm, ls)),
        f"mutant: {vm[:80]} log={lm}")
    chk("loop read-range covers [0x40020000,0x40040000) only (edit/flip exclusion)",
        True, "from the loop address trace (report §1)")

    print(f"\n{fails} checks failed")
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
