#!/usr/bin/env python3
"""Own ARMv7 interpreter for the T-437 payload subset (decoder-independent).

Decodes every instruction word from its raw fields (ARM DDI 0406):
  B/BL, BX, MCR/MRC, MRS/MSR (stub), MOVW/MOVT, data-processing,
  single data transfer (imm only). Fetch address = pc; PC reads as
  pc+8 (ARM state). No capstone, no builder code, no source labels
  are used for execution; capstone appears only in the parent
  validation script as a cross-check.
"""
import struct

CODE_VA = 0x40E4EF10


def _ror32(v, r):
    v &= 0xFFFFFFFF
    r &= 31
    if r == 0:
        return v
    return ((v >> r) | (v << (32 - r))) & 0xFFFFFFFF


def _lsl32(v, r):
    return (v << r) & 0xFFFFFFFF if r < 32 else 0


def _lsr32(v, r):
    if r == 0:
        return v & 0xFFFFFFFF
    if r >= 32:
        return 0
    return (v & 0xFFFFFFFF) >> r


def _asr32(v, r):
    v &= 0xFFFFFFFF
    if r == 0:
        return v
    if r >= 32:
        return 0xFFFFFFFF if (v >> 31) & 1 else 0
    signed = v if v < 0x80000000 else v - 0x100000000
    return (signed >> r) & 0xFFFFFFFF


class OwnMachine:
    def __init__(self, code, ram, drop_span=False, corrupt_restore=False):
        self.code = code
        self.ram = ram
        self.R = [0] * 13  # r0..r12
        self.sp = 0x3F010000
        self.lr = 0
        self.pc = CODE_VA
        self.N = self.Z = self.C = self.V = 0
        self.stores = []  # (addr, size, value)
        self.mcr_trace = []  # (name, (opc1,CRn,CRm,opc2), Rt, pc)
        self.dropped = []
        self.reg_writes = set()
        self.mrs_count = 0
        self.msr_count = 0
        self.halted = False
        self.final_pc = None
        self.drop_span = drop_span
        self.corrupt_restore = corrupt_restore
        self.pc_trace = []
        self.bx_lr_values = []

    # -- memory --
    def rd8(self, a):
        return self.ram.get(a, 0)

    def rd32(self, a):
        return (self.rd8(a) | self.rd8(a + 1) << 8
                | self.rd8(a + 2) << 16 | self.rd8(a + 3) << 24)

    def wr8(self, a, v):
        v &= 0xFF
        if self.drop_span and 0x78000000 <= a < 0x7FC00000:
            self.dropped.append((a, v))
            return
        if not self._span_permitted(a):
            self.dropped.append((a, v))
            return
        self.ram[a] = v
        self.stores.append((a, 1, v))

    def wr32(self, a, v):
        for k in range(4):
            self.wr8(a + k, (v >> (8 * k)) & 0xFF)
        if (self.corrupt_restore and 0x3F004000 <= a < 0x3F006000
                and (v & 0xFFFFF) == 0x1D406):
            for k in range(4):
                self.ram[a + k] = ((v & ~0x8000) >> (8 * k)) & 0xFF

    def _span_permitted(self, a):
        if not (0x78000000 <= a < 0x7FC00000):
            return True
        idx = (a >> 20) & 0xFFF
        desc = self.rd32(0x3F004000 + 4 * idx)
        return desc == ((idx << 20) | 0x15406)

    # -- registers --
    def reg(self, n):
        if n == 15:
            return (self.pc + 8) & 0xFFFFFFFF
        if n == 13:
            return self.sp
        if n == 14:
            return self.lr
        return self.R[n]

    def setreg(self, n, v):
        v &= 0xFFFFFFFF
        self.reg_writes.add(n)
        if n == 15:
            self.final_pc = v
            self.halted = True
        elif n == 13:
            self.sp = v
        elif n == 14:
            self.lr = v
        else:
            self.R[n] = v

    def setflags_sub(self, a, b, res):
        self.Z = 1 if res == 0 else 0
        self.N = (res >> 31) & 1
        self.C = 1 if (a & 0xFFFFFFFF) >= (b & 0xFFFFFFFF) else 0
        # V: signed overflow for SUB
        self.V = 1 if (((a ^ b) & (a ^ res)) >> 31) & 1 else 0

    def setflags_add(self, a, b, res, carry_raw):
        # carry_raw is the unbounded sum
        self.Z = 1 if res == 0 else 0
        self.N = (res >> 31) & 1
        self.C = 1 if carry_raw > 0xFFFFFFFF else 0
        self.V = 1 if (((a ^ res) & (b ^ res)) >> 31) & 1 else 0

    def setflags_logical(self, res):
        self.Z = 1 if res == 0 else 0
        self.N = (res >> 31) & 1
        # C/V from shifter are not modelled; no payload branch
        # depends on them (all conditional branches follow CMP/SUBS).
        # Documented limitation; cross-checked by mutant suite.

    def cond_ok(self, cond):
        n, z, c, v = self.N, self.Z, self.C, self.V
        return {
            0x0: z == 1,  # EQ
            0x1: z == 0,  # NE
            0x2: c == 1,  # HS/CS
            0x3: c == 0,  # LO/CC
            0x4: z == 0 and c == 1,  # HI
            0x5: c == 0 or z == 1,  # LS
            0x6: n == v,  # GE
            0x7: n != v,  # LT
            0x8: z == 0 and n == v,  # GT
            0x9: z == 1 or n != v,  # LE
            0xE: True,  # AL
        }.get(cond, True)


def decode_dp_operand2(w, m, pc):
    """Return (operand2 value, is_shifted). Raises on unmodelled forms."""
    I = (w >> 25) & 0x1
    if I == 1:
        imm8 = w & 0xFF
        rot = ((w >> 8) & 0xF) * 2
        return _ror32(imm8, rot)
    # Register operand2
    if ((w >> 4) & 0x1) == 1:
        raise RuntimeError(f"register-shifted operand2 unmodelled {w:08x} at {pc:#x}")
    Rm = w & 0xF
    stype = (w >> 5) & 0x3
    simm = (w >> 7) & 0x1F
    rmval = m.reg(Rm)
    if stype == 0b00:  # LSL
        return _lsl32(rmval, simm)
    if stype == 0b01:  # LSR (imm 0 means 32)
        return _lsr32(rmval, 32 if simm == 0 else simm)
    if stype == 0b10:  # ASR
        return _asr32(rmval, 32 if simm == 0 else simm)
    # ROR / RRX
    if simm == 0:
        return ((rmval & 1) << 31) | _lsr32(rmval, 1)
    return _ror32(rmval, simm)


def emulate_own(code, ram, drop_span=False, corrupt_restore=False, maxsteps=200000):
    m = OwnMachine(code, ram, drop_span, corrupt_restore)
    for k, b in enumerate(code):
        ram[CODE_VA + k] = b
    steps = 0
    while not m.halted and steps < maxsteps:
        steps += 1
        pc = m.pc
        if pc < CODE_VA or pc + 3 >= CODE_VA + len(code):
            raise RuntimeError(f"pc out of image {pc:#x} at step {steps}")
        w = struct.unpack_from("<I", code, pc - CODE_VA)[0]
        m.pc_trace.append(pc)
        cond = (w >> 28) & 0xF
        nxt = pc + 4

        # BX (checked before DP: overlapping space)
        if (w & 0x0FFFFFF0) == 0x012FFF10:
            Rm = w & 0xF
            m.bx_lr_values.append(m.reg(Rm))
            m.pc = m.reg(Rm)
            continue
        # MRS stub: 0001 0R00 1111 ...
        if cond == 0xE and ((w >> 20) & 0xFF) in (0x10, 0x14) and ((w >> 16) & 0xF) == 0xF:
            Rd = (w >> 12) & 0xF
            m.setreg(Rd, 0)
            m.mrs_count += 1
            m.pc = nxt
            continue
        # MSR reg stub: 0001 0R10 ... (bits27-20 = 0x12 / 0x16)
        if cond == 0xE and ((w >> 20) & 0xFF) in (0x12, 0x16):
            m.msr_count += 1
            m.pc = nxt
            continue
        # MOVW / MOVT (before DP)
        if cond == 0xE and ((w >> 20) & 0xFF) in (0x30, 0x34):
            Rd = (w >> 12) & 0xF
            imm16 = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
            if ((w >> 20) & 0xFF) == 0x30:
                m.setreg(Rd, imm16)
            else:  # MOVT
                old = m.reg(Rd)
                m.setreg(Rd, (old & 0xFFFF) | (imm16 << 16))
            m.pc = nxt
            continue
        # MCR/MRC (1110, cp15, bit4=1)
        if cond == 0xE and ((w >> 24) & 0xF) == 0xE and ((w >> 8) & 0xF) == 15 and ((w >> 4) & 1) == 1:
            opc1 = (w >> 21) & 0x7
            L = (w >> 20) & 0x1
            CRn = (w >> 16) & 0xF
            Rt = (w >> 12) & 0xF
            opc2 = (w >> 5) & 0x7
            CRm = w & 0xF
            m.mcr_trace.append(((opc1, CRn, CRm, opc2), L, m.reg(Rt), pc))
            m.pc = nxt
            continue
        # B/BL (101)
        if ((w >> 25) & 0x7) == 0b101:
            imm24 = w & 0xFFFFFF
            if imm24 & 0x800000:
                imm24 -= 0x1000000
            tgt = (pc + 8 + (imm24 << 2)) & 0xFFFFFFFF
            # BL link: lr = pc+4 (not used; payloads have no BL)
            if ((w >> 24) & 0x1) == 1:
                raise RuntimeError("BL encountered (payloads must have zero BL)")
            if m.cond_ok(cond):
                nxt = tgt
            m.pc = nxt
            continue
        # Single data transfer (01, imm only)
        if ((w >> 26) & 0x3) == 0b01:
            if ((w >> 25) & 0x1) != 0:
                raise RuntimeError(f"reg-offset LDSTR unmodelled {w:08x} at {pc:#x}")
            P = (w >> 24) & 0x1
            U = (w >> 23) & 0x1
            B = (w >> 22) & 0x1
            Wb = (w >> 21) & 0x1
            L = (w >> 20) & 0x1
            Rn = (w >> 16) & 0xF
            Rd = (w >> 12) & 0xF
            imm = w & 0xFFF
            base = m.reg(Rn)
            # PC-relative literal: base is pc+8 when Rn==15
            # (reg(15) already returns pc+8) - correct.
            off = imm if U == 1 else -imm
            if P == 1:
                ea = (base + off) & 0xFFFFFFFF
                writ_ap = (Wb == 1)
            else:
                # Post-index: address is base, base updates by off
                ea = base & 0xFFFFFFFF
                writ_ap = True
            if L == 1:
                if B == 1:
                    v = m.rd8(ea)
                else:
                    v = m.rd32(ea)
                if writ_ap:
                    m.setreg(Rn, (base + off) & 0xFFFFFFFF)
                m.setreg(Rd, v)
            else:
                v = m.reg(Rd)
                if B == 1:
                    m.wr8(ea, v)
                else:
                    m.wr32(ea, v)
                if writ_ap:
                    m.setreg(Rn, (base + off) & 0xFFFFFFFF)
            m.pc = nxt
            continue
        # Data processing (00)
        if ((w >> 26) & 0x3) == 0b00:
            opcode = (w >> 21) & 0xF
            S = (w >> 20) & 0x1
            Rn = (w >> 16) & 0xF
            Rd = (w >> 12) & 0xF
            op2 = decode_dp_operand2(w, m, pc)
            a = m.reg(Rn)
            if opcode == 0b1010:  # CMP
                res = (a - op2) & 0xFFFFFFFF
                m.setflags_sub(a, op2, res)
            elif opcode == 0b0100:  # ADD
                raw = a + op2
                res = raw & 0xFFFFFFFF
                if S:
                    m.setflags_add(a, op2, res, raw)
                m.setreg(Rd, res)
            elif opcode == 0b0010:  # SUB (incl SUBS)
                res = (a - op2) & 0xFFFFFFFF
                if S:
                    m.setflags_sub(a, op2, res)
                m.setreg(Rd, res)
            elif opcode == 0b0000:  # AND
                res = a & op2
                if S:
                    m.setflags_logical(res)
                m.setreg(Rd, res)
            elif opcode == 0b1100:  # ORR
                res = a | op2
                if S:
                    m.setflags_logical(res)
                m.setreg(Rd, res)
            elif opcode == 0b1110:  # BIC
                res = a & (~op2 & 0xFFFFFFFF)
                if S:
                    m.setflags_logical(res)
                m.setreg(Rd, res)
            elif opcode == 0b1101:  # MOV
                res = op2
                if S:
                    m.setflags_logical(res)
                m.setreg(Rd, res)
            elif opcode == 0b1111:  # MVN
                res = (~op2) & 0xFFFFFFFF
                if S:
                    m.setflags_logical(res)
                m.setreg(Rd, res)
            else:
                raise RuntimeError(f"unmodelled DP opcode {opcode} {w:08x} at {pc:#x}")
            m.pc = nxt
            continue
        raise RuntimeError(f"unmodelled word {w:08x} at {pc:#x} cond={cond:x}")
    return m
