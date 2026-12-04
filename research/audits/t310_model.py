#!/usr/bin/env python3
"""T-310 section 2: execute the UPD card-path block from the raw bytes.

This is a small A32 interpreter for exactly the instruction classes present in
UPD [0x40000D0C, 0x40001094).  It executes the real instructions; calls to
functions outside the audited block are replaced by stubs that record the hit
and return a declared value.  Before executing, the three callees that run
between the index computation and its use are checked statically for r4
preservation.

Read-only.  No prior audit/task script is imported.
Runs: python3 -I -B research/audits/t310_model.py
"""
import hashlib
import os
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
from capstone import arm as A

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
UPD = os.path.join(REPO, "firmware", "extracted", "2.00",
                   "updater_0x000200-0x0A2C00.bin")
UPD_SHA256 = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
UPD_SIZE = 666112
BASE = 0x40000000
SP = 0x40100000
BUF = SP + 0x18
STRAP = 0x100040B9
EXT = 0x100040C1
DEFAULT_NAME_VA = 0x4008F105
DEFAULT_NAME_LEN = 0x10

MD = Cs(CS_ARCH_ARM, CS_MODE_ARM)
MD.detail = True

CC = {
    A.ARM_CC_EQ: lambda f: f["Z"],
    A.ARM_CC_NE: lambda f: not f["Z"],
    A.ARM_CC_HS: lambda f: f["C"],
    A.ARM_CC_LO: lambda f: not f["C"],
    A.ARM_CC_MI: lambda f: f["N"],
    A.ARM_CC_PL: lambda f: not f["N"],
    A.ARM_CC_VS: lambda f: f["V"],
    A.ARM_CC_VC: lambda f: not f["V"],
    A.ARM_CC_HI: lambda f: f["C"] and not f["Z"],
    A.ARM_CC_LS: lambda f: (not f["C"]) or f["Z"],
    A.ARM_CC_GE: lambda f: f["N"] == f["V"],
    A.ARM_CC_LT: lambda f: f["N"] != f["V"],
    A.ARM_CC_GT: lambda f: (not f["Z"]) and (f["N"] == f["V"]),
    A.ARM_CC_LE: lambda f: f["Z"] or (f["N"] != f["V"]),
    A.ARM_CC_AL: lambda f: True,
}

REG_TO_IDX = {A.ARM_REG_R0 + i: i for i in range(13)}
REG_TO_IDX[A.ARM_REG_SP] = 13
REG_TO_IDX[A.ARM_REG_LR] = 14
REG_TO_IDX[A.ARM_REG_PC] = 15


def ridx(capreg):
    return REG_TO_IDX.get(capreg, capreg)


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def load():
    with open(UPD, "rb") as f:
        d = f.read()
    assert len(d) == UPD_SIZE, (len(d), UPD_SIZE)
    assert sha256_file(UPD) == UPD_SHA256
    return d


def cstr(d, va):
    o = va - BASE
    e = d.index(b"\x00", o)
    return d[o:e]


def writes_rd(ins):
    """Return the explicit destination register index, or None.

    Covers the instruction classes in the three callees checked here.
    """
    m = ins.mnemonic
    if not ins.operands:
        return None
    if m in ("mov", "movw", "movt", "mvn", "add", "adc", "sub", "sbc",
             "rsb", "and", "orr", "eor", "bic", "lsl", "lsr", "asr",
             "ror", "uxtb", "uxth", "sxtb", "sxth", "ldr", "ldrb", "ldrh",
             "ldrsb", "ldrsh"):
        op = ins.operands[0]
        return op.reg if op.type == A.ARM_OP_REG else None
    if m in ("adds", "subs", "ands", "orrs", "eors", "bics"):
        op = ins.operands[0]
        return op.reg if op.type == A.ARM_OP_REG else None
    return None


def callee_r4_check(d, entry, max_words=120):
    """Decode from entry until a return terminator and report r4 handling."""
    insns = []
    for ins in MD.disasm(d[entry - BASE:entry - BASE + 4 * max_words], entry):
        insns.append(ins)
        if ins.mnemonic == "bx" and ins.op_str == "lr":
            break
        if ins.mnemonic == "pop" and "pc" in ins.op_str:
            break
        if ins.mnemonic == "b" and not ins.op_str.startswith("#"):
            break
    pushes = [i for i in insns if i.mnemonic == "push" and "r4" in i.op_str]
    pops = [i for i in insns if i.mnemonic == "pop" and "r4" in i.op_str]
    direct_writes = [i for i in insns if writes_rd(i) == A.ARM_REG_R4]
    term = insns[-1]
    preserved = True
    reason = []
    if direct_writes and not (pushes and pops):
        preserved = False
        reason.append("writes r4 without a push/pop pair")
    if pushes and not pops:
        preserved = False
        reason.append("pushes r4 but no pop restores it")
    if not direct_writes and not pushes:
        reason.append("does not write r4 at all")
    if pushes and pops:
        reason.append("push/pop restores r4")
    return {
        "entry": entry,
        "n": len(insns),
        "terminator": f"{term.address:08X} {term.mnemonic} {term.op_str}",
        "pushes_r4": bool(pushes),
        "pops_r4": bool(pops),
        "direct_r4_writes": [f"{i.address:08X} {i.mnemonic} {i.op_str}"
                             for i in direct_writes],
        "preserved": preserved,
        "reason": "; ".join(reason),
    }


class CPU:
    def __init__(self, d, strap8, ext3, exists=1):
        self.d = d
        self.r = [0] * 16
        self.r[13] = SP
        self.mem = {}
        self.flags = {"N": 0, "Z": 0, "C": 0, "V": 0}
        self.events = []
        self.trace = []
        self.test_probes = []
        self.exists = exists
        for i, b in enumerate(strap8):
            self.mem[STRAP + i] = b & 0xFF
        for i, b in enumerate(ext3):
            self.mem[EXT + i] = b & 0xFF

    # ---- memory -------------------------------------------------------
    def read8(self, a):
        a &= 0xFFFFFFFF
        if a in self.mem:
            return self.mem[a]
        if BASE <= a < BASE + len(self.d):
            return self.d[a - BASE]
        return 0

    def read16(self, a):
        return self.read8(a) | (self.read8(a + 1) << 8)

    def read32(self, a):
        return (self.read8(a) | (self.read8(a + 1) << 8)
                | (self.read8(a + 2) << 16) | (self.read8(a + 3) << 24))

    def write8(self, a, v):
        self.mem[a & 0xFFFFFFFF] = v & 0xFF

    def write16(self, a, v):
        self.write8(a, v)
        self.write8(a + 1, v >> 8)

    def write32(self, a, v):
        for i in range(4):
            self.write8(a + i, (v >> (8 * i)) & 0xFF)

    def read_buf(self, n=24):
        return bytes(self.read8(BUF + i) for i in range(n))

    # ---- registers ----------------------------------------------------
    def reg(self, i, pc):
        i = ridx(i)
        if i == 15:
            return (pc + 8) & 0xFFFFFFFF
        if i == 13:
            return self.r[13]
        if i == 14:
            return self.r[14]
        return self.r[i]

    def setreg(self, i, v):
        i = ridx(i)
        v &= 0xFFFFFFFF
        if i == 13:
            self.r[13] = v
        elif i == 14:
            self.r[14] = v
        elif i != 15:
            self.r[i] = v

    # ---- operands -----------------------------------------------------
    def shift(self, ins, op, v):
        t, n = op.shift.type, op.shift.value
        if t == A.ARM_SFT_ASR:
            return (v >> n) if not (v & 0x80000000) else ((v >> n) | (0xFFFFFFFF << (32 - n)))
        if t == A.ARM_SFT_LSL:
            return (v << n) & 0xFFFFFFFF
        if t == A.ARM_SFT_LSR:
            return v >> n
        if t == A.ARM_SFT_ROR:
            return ((v >> n) | (v << (32 - n))) & 0xFFFFFFFF
        if t == A.ARM_SFT_RRX:
            return ((v >> 1) | (self.flags["C"] << 31)) & 0xFFFFFFFF
        return v

    def opval(self, ins, op, pc, width=32):
        if op.type == A.ARM_OP_REG:
            return self.shift(ins, op, self.reg(op.reg, pc))
        if op.type == A.ARM_OP_IMM:
            return op.imm & 0xFFFFFFFF
        if op.type == A.ARM_OP_MEM:
            base = 0
            if op.mem.base:
                base = self.reg(op.mem.base, pc)
            idx = 0
            if op.mem.index:
                idx = self.shift(ins, op, self.reg(op.mem.index, pc))
            a = (base + op.mem.disp + idx) & 0xFFFFFFFF
            if width == 8:
                return self.read8(a)
            if width == 16:
                return self.read16(a)
            return self.read32(a)
        raise RuntimeError(f"unsupported operand type {op.type}")

    def memaddr(self, ins, op, pc):
        base = self.reg(op.mem.base, pc) if op.mem.base else 0
        idx = 0
        if op.mem.index:
            idx = self.shift(ins, op, self.reg(op.mem.index, pc))
        return (base + op.mem.disp + idx) & 0xFFFFFFFF

    # ---- flags --------------------------------------------------------
    def set_nz(self, v, carry=None):
        self.flags["N"] = 1 if (v & 0x80000000) else 0
        self.flags["Z"] = 1 if v == 0 else 0
        if carry is not None:
            self.flags["C"] = carry

    def do_add(self, a, b, setflags=True):
        s = a + b
        if setflags:
            self.flags["C"] = 1 if s > 0xFFFFFFFF else 0
            sa = a - 0x100000000 if a & 0x80000000 else a
            sb = b - 0x100000000 if b & 0x80000000 else b
            ss = sa + sb
            self.flags["V"] = 1 if ss < -0x80000000 or ss > 0x7FFFFFFF else 0
        s &= 0xFFFFFFFF
        if setflags:
            self.set_nz(s)
        return s

    def do_sub(self, a, b, setflags=True):
        s = (a - b) & 0xFFFFFFFF
        if setflags:
            self.flags["C"] = 1 if a >= b else 0
            sa = a - 0x100000000 if a & 0x80000000 else a
            sb = b - 0x100000000 if b & 0x80000000 else b
            ss = sa - sb
            self.flags["V"] = 1 if ss < -0x80000000 or ss > 0x7FFFFFFF else 0
            self.set_nz(s)
        return s

    def cond(self, ins):
        fn = CC.get(ins.cc)
        return True if fn is None else fn(self.flags)

    # ---- call stubs ---------------------------------------------------
    def stub(self, target, pc, lr):
        name = {
            0x400881B4: "memcpy",
            0x4007AC04: "log",
            0x40041728: "file_exists",
            0x40009CA0: "pre_isp",
            0x4000FC70: "CARD_ISP_0x4000FC70",
            0x4000F270: "GENERIC_0x4000F270",
        }.get(target, f"unknown_{target:08X}")
        self.events.append({"pc": pc, "target": target, "name": name,
                            "r4": self.r[4], "buf": self.read_buf()})
        if target == 0x400881B4:
            src, dst, n = self.r[1], self.r[0], self.r[2]
            for i in range(n):
                self.write8(dst + i, self.read8(src + i))
            self.r[0] = dst
        elif target == 0x40041728:
            # 0x4004175C sets r5=0 after a successful open, so 0 = success;
            # nonzero takes the "file not exist" path at 0x40000FF8.
            self.r[0] = 0 if self.exists else 1
        elif target in (0x4007AC04, 0x40009CA0, 0x4000FC70, 0x4000F270):
            self.r[0] = 0
        else:
            raise RuntimeError(f"no stub for 0x{target:08X} called from 0x{pc:08X}")
        return lr

    # ---- run ----------------------------------------------------------
    def run(self, start, stop_pcs, max_steps=5000):
        pc = start
        for _ in range(max_steps):
            if pc in stop_pcs:
                return pc, "stop"
            code = bytes(self.read8(pc + i) for i in range(4))
            ins = next(MD.disasm(code, pc), None)
            if ins is None:
                raise RuntimeError(f"undecodable at 0x{pc:08X}")
            self.trace.append((pc, ins.mnemonic, ins.op_str))
            taken = self.cond(ins)
            if not taken:
                pc += 4
                continue
            m = ins.mnemonic
            ops = ins.operands

            # probes at the four extension compares
            if pc in (0x4000100C, 0x40001018, 0x40001024, 0x40001030):
                disp = {0x4000100C: 0x0D, 0x40001018: 0x0C,
                        0x40001024: 0x0B, 0x40001030: 0x0A}[pc]
                a = (self.r[4] - disp) & 0xFFFFFFFF
                self.test_probes.append(
                    {"pc": pc, "test_addr": a, "byte": self.read8(a),
                     "char": chr(self.read8(a)) if 32 <= self.read8(a) < 127 else "."})

            if m in ("b", "beq", "bne", "bhs", "blo", "bmi", "bpl",
                     "bvs", "bvc", "bhi", "bls", "bge", "blt", "bgt",
                     "ble"):
                pc = int(ins.op_str[1:], 16)
            elif m in ("bl", "blne", "bleq", "blge", "blgt",
                       "blle", "blhi", "blls", "blmi", "blpl"):
                target = int(ins.op_str[1:], 16)
                lr = pc + 4
                if target in (0x400881B4, 0x4007AC04, 0x40041728,
                              0x40009CA0, 0x4000FC70, 0x4000F270):
                    if target in (0x4000FC70, 0x4000F270):
                        self.stub(target, pc, lr)
                        return target, "loader"
                    pc = self.stub(target, pc, lr)
                else:
                    self.r[14] = lr
                    pc = target
            elif m == "bx":
                if ins.op_str == "lr":
                    pc = self.r[14]
                else:
                    pc = self.reg(ops[0].reg, pc)
            elif m in ("mov", "movw", "movt", "mvn"):
                rd = ops[0].reg
                if m == "movw":
                    v = ops[1].imm
                elif m == "movt":
                    v = (self.reg(rd, pc) & 0xFFFF) | ((ops[1].imm & 0xFFFF) << 16)
                elif m == "mvn":
                    v = (~self.opval(ins, ops[1], pc)) & 0xFFFFFFFF
                else:
                    v = self.opval(ins, ops[1], pc)
                self.setreg(rd, v)
                pc += 4
            elif m in ("add", "adds", "sub", "subs", "rsb", "rsbs"):
                rd = ops[0].reg
                a = self.opval(ins, ops[1], pc)
                b = self.opval(ins, ops[2], pc)
                if m.startswith("add"):
                    v = self.do_add(a, b, setflags=m.endswith("s"))
                elif m.startswith("sub"):
                    v = self.do_sub(a, b, setflags=m.endswith("s"))
                else:
                    v = self.do_sub(b, a, setflags=m.endswith("s"))
                self.setreg(rd, v)
                pc += 4
            elif m in ("cmp", "cmn", "tst", "teq"):
                a = self.opval(ins, ops[0], pc)
                b = self.opval(ins, ops[1], pc)
                if m == "cmp":
                    self.do_sub(a, b)
                elif m == "cmn":
                    self.do_add(a, b)
                elif m == "tst":
                    self.set_nz(a & b)
                else:
                    self.set_nz(a ^ b)
                pc += 4
            elif m in ("and", "ands", "orr", "orrs", "eor", "eors",
                       "bic", "bics"):
                rd = ops[0].reg
                a = self.opval(ins, ops[1], pc)
                b = self.opval(ins, ops[2], pc)
                if m.startswith("and"):
                    v = a & b
                elif m.startswith("orr"):
                    v = a | b
                elif m.startswith("eor"):
                    v = a ^ b
                else:
                    v = a & (~b & 0xFFFFFFFF)
                self.setreg(rd, v)
                if m.endswith("s"):
                    self.set_nz(v)
                pc += 4
            elif m in ("lsl", "lsr", "asr", "ror"):
                rd = ops[0].reg
                a = self.reg(ops[1].reg, pc)
                b = self.opval(ins, ops[2], pc)
                if m == "lsl":
                    v = (a << b) & 0xFFFFFFFF
                elif m == "lsr":
                    v = a >> b
                elif m == "asr":
                    v = (a >> b) if not (a & 0x80000000) else ((a >> b) | (0xFFFFFFFF << (32 - b)))
                else:
                    v = ((a >> b) | (a << (32 - b))) & 0xFFFFFFFF
                self.setreg(rd, v)
                pc += 4
            elif m in ("uxtb", "uxth", "sxtb", "sxth"):
                rd = ops[0].reg
                v = self.opval(ins, ops[1], pc)
                if m == "uxtb":
                    v &= 0xFF
                elif m == "uxth":
                    v &= 0xFFFF
                elif m == "sxtb":
                    v &= 0xFF
                    v = v - 0x100 if v & 0x80 else v
                else:
                    v &= 0xFFFF
                    v = v - 0x10000 if v & 0x8000 else v
                self.setreg(rd, v)
                pc += 4
            elif m in ("ldr", "ldrb", "ldrh", "ldrsb", "ldrsh"):
                rd = ops[0].reg
                width = 8 if m in ("ldrb", "ldrsb") else 16 if m in ("ldrh", "ldrsh") else 32
                v = self.opval(ins, ops[1], pc, width)
                if m in ("ldrsb", "ldrsh"):
                    bits = 8 if m == "ldrsb" else 16
                    if v & (1 << (bits - 1)):
                        v -= 1 << bits
                self.setreg(rd, v)
                pc += 4
            elif m in ("str", "strb", "strh"):
                width = 8 if m == "strb" else 16 if m == "strh" else 32
                v = self.opval(ins, ops[0], pc)
                a = self.memaddr(ins, ops[1], pc)
                if width == 8:
                    self.write8(a, v)
                elif width == 16:
                    self.write16(a, v)
                else:
                    self.write32(a, v)
                pc += 4
            elif m in ("push", "pop"):
                raise RuntimeError("push/pop not expected in audited block")
            elif m == "nop":
                pc += 4
            else:
                raise RuntimeError(f"unhandled instruction at 0x{pc:08X}: "
                                   f"{m} {ins.op_str}")
        return pc, "max_steps"


def run_case(d, name, strap8, ext3, exists=1):
    cpu = CPU(d, strap8, ext3, exists=exists)
    # 1. execute the real default-name copy at 0x40000D0C..0x40000D1C
    pc, why = cpu.run(0x40000D0C, {0x40000D1C})
    assert pc == 0x40000D1C, (pc, why)
    default_buf = cpu.read_buf()
    # 2. execute the strap override + extension + dispatch block
    cpu.trace.clear()
    cpu.events.clear()
    cpu.test_probes.clear()
    cpu.r[4] = 0
    pc, why = cpu.run(0x40000F0C, {0x40001094})
    buf = cpu.read_buf()
    events = [e["name"] for e in cpu.events]
    return {
        "case": name,
        "default_buf_after_copy": default_buf,
        "strap": bytes(strap8),
        "ext": bytes(ext3),
        "exists": exists,
        "final_pc": pc,
        "stop": why,
        "r4_at_stop": cpu.r[4],
        "buf": buf,
        "events": events,
        "probes": cpu.test_probes,
        "trace_len": len(cpu.trace),
    }


def ascii_name(b):
    return b.split(b"\x00")[0].decode("latin1")


def main():
    print("T-310 section 2: execute the card-path block from the raw bytes")
    print("=" * 72)
    d = load()
    print(f"input {UPD}")
    print(f"size {len(d)}  sha256 {UPD_SHA256}")
    print()

    # --- static r4-preservation checks for the calls between the index
    # --- computation and its use in the extension test.
    print("Callee-saved r4 checks (calls between 0x40000F18 and 0x40001008):")
    all_ok = True
    for entry, why in ((0x400881B4, "default-name copy (before r4 is set)"),
                       (0x4007AC04, "log call at 0x40000FE4"),
                       (0x40041728, "file-exists call at 0x40000FEC")):
        c = callee_r4_check(d, entry)
        print(f"  0x{entry:08X} ({why}): {c['n']} insns, term {c['terminator']}")
        print(f"    push_r4={c['pushes_r4']} pop_r4={c['pops_r4']} "
              f"r4_writes={c['direct_r4_writes']}")
        print(f"    preserved={c['preserved']} ({c['reason']})")
        all_ok &= c["preserved"]
    print(f"[{'PASS' if all_ok else 'FAIL'}] r4 survives every intervening call")
    print()

    cases = [
        ("blank-strap default", bytes(8), b"", 1),
        ("blank-strap, strap ext nonzero", bytes(8), b"brn", 1),
        ("full 8-byte name + brn", b"firmware", b"brn", 1),
        ("full 8-byte name + empty ext", b"firmware", b"", 1),
        ("full 8-byte name + txt", b"firmware", b"txt", 1),
        ("full 8-byte name + BRN", b"firmware", b"BRN", 1),
        ("three-byte name + brn", b"abc" + bytes(5), b"brn", 1),
        ("seven-byte name + brn", b"abcdefg" + bytes(1), b"brn", 1),
        ("one nonzero byte, rest NUL", b"X" + bytes(7), b"", 1),
        ("blank-strap, file absent", bytes(8), b"", 0),
    ]

    rows = []
    for name, strap, ext, exists in cases:
        r = run_case(d, name, strap, ext, exists)
        rows.append(r)
        print(f"--- {name} ---")
        print(f"  strap bytes   : {r['strap'].hex(' ')}")
        print(f"  ext bytes     : {r['ext'].hex(' ')}")
        print(f"  buffer        : {r['buf'][:20].hex(' ')}  {ascii_name(r['buf'])!r}")
        print(f"  r4 at stop    : {r['r4_at_stop']}")
        print(f"  test probes   : " + ", ".join(
            f"0x{p['test_addr']:08X}={p['byte']:02X}({p['char']})"
            for p in r["probes"]))
        print(f"  calls         : {r['events']}")
        print(f"  final pc      : 0x{r['final_pc']:08X} ({r['stop']})")
        print()

    # --- counterfactual control: the index literal is load-bearing -----
    # Change [0x40001120] from -0x100040B9 to -0x100040B9 + 8 in an
    # in-memory copy.  With a blank strap the test should then read
    # buf[11]='.' and route to the ISP.  The original file is untouched.
    d2 = bytearray(d)
    struct.pack_into("<I", d2, 0x1120, 0xEFFFBF3F)
    cf = run_case(bytes(d2), "COUNTERFACTUAL blank + r4=8", bytes(8), b"", 1)
    print(f"--- {cf['case']} ---")
    print(f"  buffer        : {cf['buf'][:20].hex(' ')}  {ascii_name(cf['buf'])!r}")
    print(f"  r4 at stop    : {cf['r4_at_stop']}")
    print(f"  test probes   : " + ", ".join(
        f"0x{p['test_addr']:08X}={p['byte']:02X}({p['char']})" for p in cf["probes"]))
    print(f"  calls         : {cf['events']}")
    print()

    # --- verdicts ------------------------------------------------------
    def has(r, name):
        return name in r["events"]

    by = {r["case"]: r for r in rows}
    checks = []
    r0 = by["blank-strap default"]
    checks.append(("blank strap routes to 0x4000F270",
                   has(r0, "GENERIC_0x4000F270") and not has(r0, "CARD_ISP_0x4000FC70")))
    checks.append(("blank strap, nonzero ext bytes still default-name",
                   by["blank-strap, strap ext nonzero"]["buf"][:15] == b"D:\\firmware.brn"))
    checks.append(("full name + brn routes to ISP",
                   has(by["full 8-byte name + brn"], "CARD_ISP_0x4000FC70")))
    checks.append(("full name + empty ext appends brn and routes to ISP",
                   has(by["full 8-byte name + empty ext"], "CARD_ISP_0x4000FC70")))
    checks.append(("full name + txt routes to generic",
                   has(by["full 8-byte name + txt"], "GENERIC_0x4000F270")
                   and not has(by["full 8-byte name + txt"], "CARD_ISP_0x4000FC70")))
    checks.append(("full name + BRN routes to generic",
                   has(by["full 8-byte name + BRN"], "GENERIC_0x4000F270")
                   and not has(by["full 8-byte name + BRN"], "CARD_ISP_0x4000FC70")))
    checks.append(("three-byte name + brn routes to ISP",
                   has(by["three-byte name + brn"], "CARD_ISP_0x4000FC70")))
    checks.append(("seven-byte name + brn routes to ISP",
                   has(by["seven-byte name + brn"], "CARD_ISP_0x4000FC70")))
    checks.append(("one nonzero byte gives i=1 and ISP",
                   has(by["one nonzero byte, rest NUL"], "CARD_ISP_0x4000FC70")))
    checks.append(("missing file takes neither loader",
                   not has(by["blank-strap, file absent"], "CARD_ISP_0x4000FC70")
                   and not has(by["blank-strap, file absent"], "GENERIC_0x4000F270")))
    checks.append(("counterfactual r4=8 flips blank case to ISP",
                   has(cf, "CARD_ISP_0x4000FC70")))

    print("Verdicts:")
    ok = True
    for label, val in checks:
        ok &= val
        print(f"  [{'PASS' if val else 'FAIL'}] {label}")
    print()
    print("RESULT:", "PASS" if ok and all_ok else "FAIL")
    return 0 if ok and all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
