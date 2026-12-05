#!/usr/bin/env python3
"""T-325 independent validation of T-324 (XHF-549) -- Mandates A and B.

READ-ONLY, offline, no USB, no device, nothing sent, nothing armed.
Independent of the analyst's gate/driver emulation: this file has its OWN
A32 hand decoder, its OWN instruction interpreter (Machine325), its OWN
capture parsers and its OWN read-mutants.  The analyst's driver/gate are
run only as black-box evidence (subprocess --plan/--run, stub trace via
the driver's StubIO for the command count), never trusted for semantics.

Exit 0 iff every check below passes.  The vehicle-adequacy expectation
here is that the pinned m4c copies 0 words (the T-324 blocker, reproduced);
a check asserts that defect, so exit 0 means "T-324's claims reproduce",
NOT "ready for the owner's go" (the go is BLOCKED -- see the report).

Pins are hard/fail-closed: driver, tool, m4c/m4/m4i images, plan, the
three C' captures, the t300 reference, the gate and the T-324 report.
"""
import contextlib
import hashlib
import importlib.util
import io
import os
import re
import struct
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(REPO, "tools/h12/sidc-payload.py")
DRIVER = os.path.join(REPO, "scripts/disassembly/t323_pa0_tail_probe.py")
GATE = os.path.join(REPO, "scripts/disassembly/t324_pa0_tail_gates.py")
REPORT324 = os.path.join(REPO, "research/disassembly/T-324-pa0-tail-driver-delta.md")
PLAN = os.path.join(REPO, "research/plans/2026-12-04-pa0-tail-probe-plan.md")
T300 = os.path.join(REPO, "scripts/disassembly/t300_strap_read_session.py")
CAP1 = os.path.join(REPO, "research/captures/cprime-round1-capture-2026-12-02.txt")
CAPC = os.path.join(REPO, "research/captures/cprime-continuation-capture-2026-12-02.txt")
CAPS = os.path.join(REPO, "research/captures/cprime-service-region-2026-12-02.txt")

PIN = {
    DRIVER: "03eeeb382e10d8c85a3a93d283c25ec0eae309d23d3035600ce178bd88fe5553",
    TOOL: "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3",
    GATE: "694c1313b78974cfe7d6cabf58c843477af16cf87e1e2c3e1ee488f6b58275af",
    REPORT324: "03ea09c7deda4bda7b7855761bcb6d25924ea1efba8815be10c3dbc5896141ae",
    PLAN: "85d771bff0b19d0f1619b32d2ae2506190bcafb77bb5bd2efccb2bb532767f8f",
    T300: "976495baaee80a3f082ace835887f11fba2ccef705ebd23030db70719431fb3f",
    CAP1: "7ab1fc43c85203e6bfaa8635041285e63150fe5809100aa5a7dc2f4230c87efd",
    CAPC: "013ab71402e0e76d20f87535e69a2d0916d61c813247a515b68e64d900e9d74a",
    CAPS: "2e4ac05dcff4af2df5400ff6b4a70a09948c88bc143bb8a7223d5529fae27906",
}
M4C_SHA = "76a9fef7dc3115357c8a30cd69232c6cdf0dbb1d917f6f5d725c314e67df6c72"
M4_SHA = "2f583e99103733c1209724c1e63aad33eebd15e171f63e6aef7d003c0c3e3337"
M4I_SHA = "93beb5c8a5f1589bac3b62e514db30a65eb49783746924af76d213f4475897b1"
TRACE_SHA = "c54c900d199243a6ae005dcff940dc6b68e434e3f80b829b081edc0c8a64a477"
PLAN_SHA = "04c32c2bd1b4ff08894349007118a3177fbecbd37c1c1263f510509ab309dbb8"

N = 0
FAILS = []


def ck(ok, name, detail=""):
    global N
    N += 1
    if not ok:
        FAILS.append(name)
    print(f"{'ok  ' if ok else 'FAIL'} {name}" + (f"  [{detail}]" if detail else ""))


def sha_file(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def run_sub(args, timeout=1200):
    try:
        r = subprocess.run([sys.executable, "-I"] + args, capture_output=True,
                           text=True, timeout=timeout)
        return r.returncode, r.stdout or "", r.stderr or ""
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, "", str(exc)


# ---------------------------------------------------------------------------
# Own A32 hand decoder (primary; capstone is the second decoder for key words)
# ---------------------------------------------------------------------------
def ror32(v, n):
    n &= 31
    return ((v >> n) | (v << (32 - n))) & 0xFFFFFFFF if n else v & 0xFFFFFFFF


def imm_expand(w):
    return ror32(w & 0xFF, ((w >> 8) & 0xF) * 2)


def is_ldr_imm(w, rd=None, rn=None, off=None, load=True):
    if ((w >> 26) & 3) != 1 or ((w >> 25) & 1) != 0 or ((w >> 24) & 1) != 1 \
            or ((w >> 23) & 1) != 1 or ((w >> 22) & 1) != 0 \
            or ((w >> 21) & 1) != 0 or ((w >> 20) & 1) != (1 if load else 0):
        return False
    if rd is not None and ((w >> 12) & 0xF) != rd:
        return False
    if rn is not None and ((w >> 16) & 0xF) != rn:
        return False
    if off is not None and (w & 0xFFF) != off:
        return False
    return True


def branch_target(w, va):
    off = w & 0xFFFFFF
    if off & 0x800000:
        off -= 0x1000000
    return (va + 8 + 4 * off) & 0xFFFFFFFF


def dp_fields(w):
    return {"cond": (w >> 28) & 0xF, "opc": (w >> 21) & 0xF,
            "s": (w >> 20) & 1, "rn": (w >> 16) & 0xF, "rd": (w >> 12) & 0xF,
            "imm": (w >> 25) & 1}


# ---------------------------------------------------------------------------
# Own interpreter over the measured-machine model (Machine325)
# ---------------------------------------------------------------------------
OUT = 0x40E4EB00
A = 0x40E4EF10
TTB = 0x3F004000
L2B = 0x3F006000
L1E = 0x3F006001
L2W = 0x5615
TTBR0 = 0x3F00404A
TTBCR = 0x21
DACR = 1
CPSR0 = 0x6000001F
SEED = 0x5A5A0000
REQ_MAGIC = 0x52455100
RES_MAGIC = 0x52454144
RAW = {0xF10C00C0: "cpsid", 0xF57FF04F: "dsb", 0xF57FF06F: "isb",
       0xF57FF05F: "dmb", 0xE320F000: "nop"}


class Abort325(RuntimeError):
    pass


class Machine325:
    def __init__(self, words, page0, l1=None, l2=None, ttbr0=TTBR0,
                 ttbcr=TTBCR, dacr=DACR, prefill=None):
        self.words = list(words)
        self.mem = {}
        if prefill:
            for va, v in prefill.items():
                self.mem[va] = v & 0xFFFFFFFF
        self.page0 = dict(page0)
        self.l1 = dict(l1 or {})
        self.l2 = dict(l2) if l2 is not None else {i: L2W for i in range(16)}
        self.walker = dict(self.l1)
        self.tlb = {}
        self.ttbr0, self.ttbcr, self.dacr = ttbr0, ttbcr, dacr
        self.regs = [0] * 16
        self.regs[0] = 0x40E50000
        self.regs[1] = 0x40E62C70
        self.cpsr = CPSR0
        self.writes = []
        self.l1_writes = 0
        self.cp15 = 0
        self.steps = 0

    def _mapped(self, va):
        return (A <= va < A + 4 * len(self.words)) or \
               (OUT <= va < OUT + 0x1A0) or (0x3F000000 <= va < 0x3F010000)

    def read(self, va):
        va &= 0xFFFFFFFF
        if TTB <= va < TTB + 0x2000:
            return self.l1.get(va - TTB, 0)
        if L2B <= va < L2B + 0x400:
            return self.l2.get((va - L2B) // 4, 0)
        if self._mapped(va):
            return self.mem.get(va, 0)
        if 0 <= va < 0x10000:
            page = va & ~0xFFFF
            if page in self.tlb:
                pa = self.tlb[page] + (va & 0xFFFF)
                if pa not in self.page0:
                    raise Abort325(f"abort at TLB-resolved PA {pa:#x}")
                return self.page0[pa]
            if self.walker.get(0, 0) != L1E:
                raise Abort325(f"walk L1[0]={self.walker.get(0,0):#x} VA {va:#x}")
            if self.l2.get((va >> 16) & 0xF, 0) != L2W:
                raise Abort325("walk L2 entry mismatch")
            if va not in self.page0:
                raise Abort325(f"abort at PA {va:#x}")
            self.tlb[page] = 0
            return self.page0[va]
        raise Abort325(f"unmapped read {va:#x}")

    def write(self, va, val):
        va &= 0xFFFFFFFF
        val &= 0xFFFFFFFF
        if self._mapped(va):
            self.mem[va] = val
            self.writes.append(va)
            if TTB <= va < TTB + 0x2000:
                self.l1[va - TTB] = val
                if va == TTB:
                    self.l1_writes += 1
            elif L2B <= va < L2B + 0x400:
                self.l2[(va - L2B) // 4] = val
            return
        if 0 <= va < 0x10000:
            raise Abort325(f"permission fault write VA {va:#x}")
        raise Abort325(f"unmapped write {va:#x}")

    def nzcv(self):
        return ((self.cpsr >> 31) & 1, (self.cpsr >> 30) & 1,
                (self.cpsr >> 29) & 1, (self.cpsr >> 28) & 1)

    def set_nzcv(self, n, z, c):
        self.cpsr = (self.cpsr & ~0xF0000000) | (n << 31) | (z << 30) | (c << 29)

    def cond_true(self, cond):
        n, z, c, v = self.nzcv()
        return {0x0: z, 0x1: not z, 0x2: c, 0x3: not c, 0x4: n, 0x5: not n,
                0x6: v, 0x7: not v, 0x8: c and not z, 0x9: (not c) or z,
                0xA: n == v, 0xB: n != v, 0xC: (not z) and n == v,
                0xD: z or n != v, 0xE: True}.get(cond, False)

    def run(self, max_steps=10000):
        pc = A
        while True:
            self.steps += 1
            if self.steps > max_steps:
                raise RuntimeError("step budget exceeded")
            w = self.words[(pc - A) // 4]
            if w in RAW:
                if w == 0xF10C00C0:
                    self.cpsr |= 0xC0
                elif w == 0xF57FF04F:
                    self.walker = dict(self.l1)
                pc += 4
                continue
            if w == 0xE59FF000:
                return {"tail": self.read(pc + 8), "steps": self.steps}
            if (w & 0x0FFF0FFF) == 0x010F0000:      # mrs
                self.regs[(w >> 12) & 0xF] = self.cpsr
                pc += 4
                continue
            if (w & 0x0FF0F000) == 0x0120F000:      # msr cpsr_c
                v = self.regs[w & 0xF]
                self.cpsr = (self.cpsr & ~0xFF) | (v & 0xFF)
                pc += 4
                continue
            if (w & 0x0FF00000) == 0x03000000:      # movw
                self.regs[(w >> 12) & 0xF] = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
                pc += 4
                continue
            cond = (w >> 28) & 0xF
            if cond != 0xE and not self.cond_true(cond):
                pc += 4
                continue
            if (w & 0x0F000000) == 0x0A000000:      # B
                pc = branch_target(w, pc) if self.cond_true(cond) else pc + 4
                continue
            if (w & 0x0C000000) == 0x04000000:      # ldr/str imm
                load = (w >> 20) & 1
                post = ((w >> 24) & 1) == 0
                up = (w >> 23) & 1
                rn_i = (w >> 16) & 0xF
                rn = self.regs[rn_i] if rn_i != 15 else pc + 8
                rd = (w >> 12) & 0xF
                off = w & 0xFFF
                delta = off if up else -off
                addr = rn if post else (rn + delta) & 0xFFFFFFFF
                if load:
                    self.regs[rd] = self.read(addr)
                else:
                    self.write(addr, self.regs[rd])
                if post:
                    self.regs[rn_i] = (rn + delta) & 0xFFFFFFFF
                pc += 4
                continue
            if (w & 0x0C000000) == 0:                # data processing
                f = dp_fields(w)
                rn = self.regs[f["rn"]] if f["rn"] != 15 else pc + 8
                if f["imm"]:
                    b = imm_expand(w)
                else:
                    if (w >> 4) & 0xFF:
                        raise RuntimeError(f"shifted reg operand at {pc:#x}")
                    b = self.regs[w & 0xF]
                opc = f["opc"]
                if opc == 0xD:
                    res = b
                elif opc == 0x4:
                    res = rn + b
                elif opc in (0x2, 0xA):
                    res = rn - b
                elif opc == 0x0:
                    res = rn & b
                elif opc == 0xC:
                    res = rn | b
                elif opc == 0xE:
                    res = rn & (~b & 0xFFFFFFFF)
                elif opc == 0xF:
                    res = ~b & 0xFFFFFFFF
                elif opc == 0x1:
                    res = rn ^ b
                else:
                    raise RuntimeError(f"DP opc {opc} at {pc:#x}")
                res &= 0xFFFFFFFF
                if opc in (0xA, 0x8, 0x9, 0xB) or f["s"]:
                    if opc in (0x2, 0xA):
                        carry = int(rn >= b)
                    elif opc == 0x4:
                        carry = int(rn + b > 0xFFFFFFFF)
                    else:
                        carry = 0
                    self.set_nzcv((res >> 31) & 1, int(res == 0), carry)
                if opc not in (0xA, 0x8, 0x9, 0xB):
                    self.regs[f["rd"]] = res
                pc += 4
                continue
            if (w & 0x0F000010) == 0x0E000010:      # mrc/mcr
                self.cp15 += 1
                L = (w >> 20) & 1
                opc1 = (w >> 21) & 7
                crn = (w >> 16) & 0xF
                rd = (w >> 12) & 0xF
                crm = w & 0xF
                opc2 = (w >> 5) & 7
                if L:
                    if (opc1, crn, crm, opc2) == (0, 2, 0, 0):
                        self.regs[rd] = self.ttbr0
                    elif (opc1, crn, crm, opc2) == (0, 2, 0, 2):
                        self.regs[rd] = self.ttbcr
                    elif (opc1, crn, crm, opc2) == (0, 3, 0, 0):
                        self.regs[rd] = self.dacr
                    else:
                        raise RuntimeError(f"unhandled MRC at {pc:#x}")
                else:
                    if (opc1, crn, crm, opc2) == (0, 8, 7, 1):
                        self.tlb.pop(self.regs[rd] & ~0xFFFF, None)
                    elif (opc1, crn, crm, opc2) in ((0, 7, 11, 1), (0, 7, 14, 1)):
                        pass
                    else:
                        raise RuntimeError(f"unhandled MCR at {pc:#x}")
                pc += 4
                continue
            raise RuntimeError(f"unhandled word {w:#010x} at {pc:#x}")


def emu(words, arg0, arg1, page0, *, mode=4, n=1, l1=None, l2=None,
        ttbr0=None, prefill_data=None):
    """One request on the validator's own Machine325. Returns a result dict."""
    flat = [0] * (0x1A0 // 4)
    flat[0] = REQ_MAGIC
    flat[1] = mode & 0xFFFFFFFF
    flat[2] = arg0 & 0xFFFFFFFF
    flat[3] = arg1 & 0xFFFFFFFF
    flat[5] = (mode + arg0 + arg1 + 0x5A5A5A5A) & 0xFFFFFFFF
    flat[0x20 // 4] = (SEED + (0 if n == 1 else n - 1)) & 0xFFFFFFFF
    if prefill_data is not None:
        for i in range(0x160 // 4):
            flat[0x40 // 4 + i] = prefill_data[i] & 0xFFFFFFFF
    pre = {OUT + 4 * i: w for i, w in enumerate(flat)}
    for i, w in enumerate(words):
        pre[A + 4 * i] = w & 0xFFFFFFFF
    kw = {}
    if ttbr0 is not None:
        kw["ttbr0"] = ttbr0
    m = Machine325(words, page0, l1=l1, l2=l2, prefill=pre, **kw)
    # Machine325 seeds regs[0]/[1] like the hook entry; r12 starts 0 in run()
    abort = None
    try:
        m.run()
    except Abort325 as exc:
        abort = str(exc)
    out = [m.mem.get(OUT + 4 * i, 0) for i in range(0x1A0 // 4)]
    return {"flat": out, "abort": abort, "steps": m.steps, "writes": m.writes,
            "l1": m.l1, "l1_writes": m.l1_writes, "cp15": m.cp15,
            "data": out[0x40 // 4:0x40 // 4 + 0x160 // 4]}


def capstone_agrees(words):
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    want = {13: ("ldr", "r1, [ip, #8]"), 14: ("ldr", "r2, [ip, #0xc]"),
            18: ("mov", "r0, #0x10000"), 19: ("add", "r3, r1, #0x160"),
            20: ("cmp", "r3, r0"), 22: ("str", "r3, [ip, #0x3c]"),
            60: ("add", "r0, ip, #0x40"), 61: ("ldr", "r1, [ip, #8]"),
            62: ("mov", "ip, #0"), 63: ("ldr", "r2, [ip, #0x3c]"),
            64: ("cmp", "r1, r2"), 66: ("ldr", "r2, [r1], #4"),
            67: ("str", "r2, [r0], #4"), 68: ("add", "ip, ip, r2")}
    for idx, (mnem, ops) in want.items():
        ins = list(md.disasm(struct.pack("<I", words[idx]), A + 4 * idx))
        if not ins or ins[0].mnemonic != mnem or ins[0].op_str != ops:
            return False, idx
    return True, None


# ---------------------------------------------------------------------------
def parse_round1(path):
    flat = {}
    pat = re.compile(r"^0x([0-9a-fA-F]{8})\s+((?:[0-9a-fA-F]{8}\s*)+)$")
    with open(path) as fh:
        for line in fh:
            m = pat.match(line.strip())
            if not m:
                continue
            base = int(m.group(1), 16)
            for i, x in enumerate(m.group(2).split()):
                flat[base + 4 * i] = int(x, 16)
    return flat


def parse_pa_capture(path):
    out = {}
    pat = re.compile(r"([0-9a-fA-F]{4}):([0-9a-fA-F]{8})")
    with open(path) as fh:
        for line in fh:
            for a, w in pat.findall(line):
                out[int(a, 16)] = int(w, 16)
    return out


def main():
    print("# T-325 independent validation (offline, read-only, no USB)")
    # ---- pins (fail-closed) ----
    pin_ok = True
    for path, want in PIN.items():
        got = sha_file(path) if os.path.exists(path) else "(missing)"
        ok = got == want
        pin_ok &= ok
        ck(ok, f"A pin {os.path.relpath(path, REPO)}", f"{got[:12]}..")
    if not pin_ok:
        print(f"T325 VALIDATION: FAIL -- pin gate, {N} checks, {len(FAILS)} FAIL")
        return 1
    tool = load("sidc_t325", TOOL)
    tool.use_memread_layout_b()

    def words_of(sel):
        sel()
        return list(tool.MR_IMAGE_WORDS), tool.MR_IMAGE_LEN, tool.MR_IMAGE_SHA256

    Wc, nbytes_c, sha_c = words_of(tool.use_m4c_image)
    M4, nbytes_4, sha_4 = words_of(tool.use_m4_image)
    M4I, nbytes_i, sha_i = words_of(tool.use_m4i_image)
    tool.use_m4c_image()
    ck(len(Wc) == 107 and nbytes_c == 428 and sha_c == M4C_SHA, "A m4c 107w/428B sha")
    ck(len(M4) == 106 and nbytes_4 == 424 and sha_4 == M4_SHA, "A m4 (round-1 image) 106w sha")
    ck(len(M4I) == 112 and nbytes_i == 448 and sha_i == M4I_SHA, "A m4i 112w sha")
    ck(tool.abi_gate_current() == [], "A abi_gate_current() empty (m4c)")
    # host pre-state: the tool writes zeros into the data area (the prestate
    # that an inert copy leaves untouched)
    pre = tool.mr_prestate_words(4, 0x160, 0x160)
    ck(all(w == 0 for w in pre[tool.MR_DATA_OFF // 4:]), "A host pre-state data area is all zero")
    ck("mr_prestate_blocks" in open(TOOL).read(), "A tool writes the pre-state blocks")

    # ---- B: own decode of the m4c decisive words ----
    ck(Wc[13] == 0xE59C1008 and is_ldr_imm(Wc[13], rd=1, rn=12, off=8),
       "B w13 ldr r1,[r12,#8] = arg0")
    ck(Wc[14] == 0xE59C200C and is_ldr_imm(Wc[14], rd=2, rn=12, off=0xC),
       "B w14 ldr r2,[r12,#0xC] = arg1")
    arg1_loads = [i for i, w in enumerate(Wc) if is_ldr_imm(w, rn=12, off=0xC)]
    ck(arg1_loads == [14], "B arg1 is loaded from [r12,#0xC] exactly once (w14)", str(arg1_loads))
    # no r2 read between w14 and the bound compare (w15..w21 use neither Rn nor Rm = r2)
    r2_reads = []
    for i in range(15, 22):
        f = dp_fields(Wc[i])
        if (Wc[i] & 0x0C000000) == 0 and f["opc"] not in (0xD,) and \
                (f["rn"] == 2 or ((Wc[i] >> 25) & 1) == 0 and (Wc[i] & 0xF) == 2):
            r2_reads.append(i)
        if is_ldr_imm(Wc[i], rn=2) or is_ldr_imm(Wc[i], load=False, rn=2):
            r2_reads.append(i)
    ck(not r2_reads, "B w15..w21 never read r2 (arg1) on the bound path", str(r2_reads))
    ck(Wc[18] == 0xE3A00801 and imm_expand(Wc[18]) == 0x10000, "B w18 mov r0,#0x10000")
    f19 = dp_fields(Wc[19])
    ck(Wc[19] == 0xE2813E16 and f19["opc"] == 4 and f19["rn"] == 1 and f19["rd"] == 3
       and imm_expand(Wc[19]) == 0x160, "B w19 add r3,r1,#0x160 (FIXED end, base arg0)")
    ck(Wc[20] == 0xE1530000, "B w20 cmp r3,r0")
    ck(Wc[21] == 0x8A000045 and ((Wc[21] >> 28) & 0xF) == 8
       and branch_target(Wc[21], A + 4 * 21) == A + 4 * 92,
       "B w21 bhi -> w92 (the refusal store)")
    ck(Wc[22] == 0xE58C303C and is_ldr_imm(Wc[22], rn=12, off=0x3C, load=False),
       "B w22 str r3,[r12,#0x3C] (the end stash at OUT+0x3C)")
    ck(Wc[60] == 0xE28C0040 and dp_fields(Wc[60])["rn"] == 12, "B w60 dest = OUT+0x40")
    ck(Wc[61] == 0xE59C1008 and is_ldr_imm(Wc[61], rd=1, rn=12, off=8),
       "B w61 src = arg0 (reloaded)")
    ck(Wc[62] == 0xE3A0C000 and dp_fields(Wc[62])["rd"] == 12 and imm_expand(Wc[62]) == 0,
       "B w62 mov r12,#0 (r12 = checksum; the block pointer is destroyed)")
    ck(Wc[63] == 0xE59C203C and is_ldr_imm(Wc[63], rd=2, rn=12, off=0x3C),
       "B w63 ldr r2,[r12,#0x3C] (with r12=0 this is VA 0x3C, not the stash)")
    f64 = dp_fields(Wc[64])
    ck(Wc[64] == 0xE1510002 and f64["opc"] == 0xA and f64["rn"] == 1 and (Wc[64] & 0xF) == 2,
       "B w64 cmp r1,r2")
    ck(Wc[65] == 0x2A000003 and ((Wc[65] >> 28) & 0xF) == 2
       and branch_target(Wc[65], A + 4 * 65) == A + 4 * 70, "B w65 bhs -> w70 (rdone)")
    ck(Wc[68] == 0xE08CC002 and dp_fields(Wc[68])["rd"] == 12,
       "B w68 add r12,r12,r2 (the checksum lives in r12)")
    ck(Wc[69] == 0xEAFFFFF8 and branch_target(Wc[69], A + 4 * 69) == A + 4 * 63,
       "B w69 b -> w63 (the loop head)")
    ck(Wc[92] == 0xE58C2024 and is_ldr_imm(Wc[92], rn=12, off=0x24, load=False),
       "B w92 str r2,[r12,#0x24] (the refusal store: RES_STATE = r2)")
    ok_cap, bad = capstone_agrees(Wc)
    ck(ok_cap, "B capstone (second decoder) agrees on the decisive words", f"bad {bad}")
    # the base m4 / m4i loops compare against an immediate, not memory
    for name, Wx in (("m4", M4), ("m4i", M4I)):
        imm_cmps = [i for i, w in enumerate(Wx)
                    if dp_fields(w)["opc"] == 0xA and ((w >> 25) & 1) == 1
                    and dp_fields(w)["rn"] == 1 and imm_expand(w) == 0x160]
        mem3c = [i for i, w in enumerate(Wx) if is_ldr_imm(w, rn=12, off=0x3C)]
        ck(bool(imm_cmps) and not mem3c,
           f"B {name}: loop end is cmp r1,#0x160 (immediate); no [r12,#0x3C] load",
           f"imm_cmps {imm_cmps} mem3c {mem3c}")

    # ---- C: captures (own parsers) ----
    r1 = parse_round1(CAP1)
    data1 = [r1[OUT + 0x40 + 4 * i] for i in range(88)]
    want1 = [0xEA00007E, 0xEA0000CD, 0xEA0000D0, 0xEA0000D7, 0xEA0000DA,
             0xEA0000DD, 0xEA0000DD, 0xE24EE004, 0xE88D4009, 0xE3A00007, 0xEA0000E1]
    ck(data1[:11] == want1 and all(w == 0 for w in data1[11:]),
       "C round-1 (m4, sound): 11-word 44-byte table then zeros [0x2C,0x160)")
    ck(r1[OUT + 0x40 + 0x3C] == 0, "C round-1: PA 0x3C == 0 (word at OUT+0x40+0x3C)")
    ck((sum(data1) & 0xFFFFFFFF) == r1[OUT + 0x2C] == 0xFE7C267B,
       "C round-1 checksum recomputes (0xFE7C267B)")
    ck(r1[OUT + 0x24] == 1 and r1[OUT + 0x28] == 88 and r1[OUT + 0x30] == RES_MAGIC
       and r1[OUT + 0x34] == 0 and r1[OUT + 0x38] == CPSR0 and r1[OUT + 0x3C] == 0,
       "C round-1 status words (state/count/magic/obs/CPSR/L1_post)")
    cont = parse_pa_capture(CAPC)
    svc = parse_pa_capture(CAPS)
    ck(len(cont) == 264 and min(cont) == 0x160 and max(cont) == 0x57C
       and all(w == 0 for w in cont.values()),
       "C continuation FILE is 264 all-zero words [0x160,0x580) (content = prestate?)")
    ck(len(svc) == 440 and min(svc) == 0x580 and max(svc) == 0xC5C
       and all(w == 0 for w in svc.values()) and svc.get(0xB34) == 0,
       "C service-region FILE is 440 all-zero words [0x580,0xC60), incl. 0xB34")

    # ---- D: own emulation -- positive controls, canary, refusals, grid ----
    # positive control: the base m4 image really copies [0,0x160)
    can4 = {4 * i: 0xB0000000 | (i * 0x01010101 & 0xFFFFFFFF) for i in range(88)}
    can4 = {4 * i: (0xA5A50000 + i) & 0xFFFFFFFF for i in range(88)}
    rp = emu(M4, 0, 0x160, can4)
    ck(rp["abort"] is None and rp["data"] == [can4[4 * i] for i in range(88)]
       and rp["flat"][0x24 // 4] == 1 and rp["l1"].get(0, 0) == 0,
       "D positive control: the base m4 copies all 88 canary words")
    rpi = emu(M4I, 0, 0x160, can4)
    ck(rpi["abort"] is None and rpi["data"] == [can4[4 * i] for i in range(88)],
       "D positive control: the m4i also copies all 88 (fixed [0,0x160) only)")
    # the mandated canary: nonzero PA [0xC60,0xC70), PA 0x3C = 0 (live value),
    # host data pre-filled with a sentinel so "not copied" is distinguishable
    # from "copied zeros".
    sentinel = [0xA5A50000 + i for i in range(88)]
    canary = {0x3C: 0}
    want_c = [0xC0DE0000 | (0xC60 + 4 * i) for i in range(88)]
    for i in range(88):
        canary[0xC60 + 4 * i] = want_c[i]
    rc1 = emu(Wc, 0xC60, 0x160, canary, prefill_data=sentinel)
    copied = sum(1 for a, b in zip(rc1["data"], want_c) if a == b)
    ck(rc1["abort"] is None and copied == 0 and rc1["data"] == sentinel,
       "D CANARY: the m4c copies 0 words (canary [0xC60,0xC70) absent; "
       "sentinel prestate untouched)", f"copied {copied}/88 steps {rc1['steps']}")
    ck(rc1["flat"][0x24 // 4] == 1 and rc1["flat"][0x28 // 4] == 88
       and rc1["flat"][0x2C // 4] == 0 and rc1["flat"][0x30 // 4] == RES_MAGIC
       and rc1["flat"][0x34 // 4] == 0 and rc1["flat"][0x38 // 4] == CPSR0
       and rc1["flat"][0x3C // 4] == 0 and rc1["l1"].get(0, 0) == 0
       and rc1["l1_writes"] == 2,
       "D canary round still reports state=1/count=88/sum=0/magic/L1 restored")
    # zero prestate (the live rounds): data stays zero for the same reason
    rz = emu(Wc, 0xC60, 0x160, canary)
    ck(all(w == 0 for w in rz["data"]), "D zero prestate stays zero (the live captures' shape)")
    # the tool's own sweep cannot see it (with the live zero prestate, the
    # inert round's sum=0 matches the untouched zeros, so it labels PASS)
    flat = rz["flat"]
    state = [flat[0x18 // 4], flat[0x1C // 4], flat[0x20 // 4], flat[0x24 // 4]]
    blocks = [flat[4 * i:4 * i + 4] for i in range(26)]
    ck(tool.memread_sweep(state, blocks, 1, 4, 0xC60, 0x160)["label"] == "PASS",
       "D the tool sweep labels the inert canary round PASS (cannot distinguish)")
    # nonzero PA 0x3C: the loop follows PA 0x3C, copies one word, then the
    # checksum in r12 makes the next reload abort at (copied_word + 0x3C)
    nz = {0x3C: 0x5000, 0x4FC0: 0x5000}
    rnz = emu(Wc, 0x4FC0, 0x40, nz)
    ck(rnz["abort"] is not None and "0x503c" in rnz["abort"]
       and rnz["data"][0] == 0x5000,
       "D nonzero PA 0x3C: copies 1 word then aborts at PA 0x503C (end is VA 0x3C)",
       str(rnz["abort"]))
    # edge the analyst's absolute wording misses: a first copied word equal
    # to OUT makes the second reload read the stash -- two words, then abort.
    edge = {0x3C: 0x5000, 0x4FC0: OUT, 0x4FC4: 0xDEADBEEF}
    re_ = emu(Wc, 0x4FC0, 0x40, edge)
    ck(re_["abort"] is not None and re_["data"][:2] == [OUT, 0xDEADBEEF],
       "D edge: first word == OUT copies 2 words before aborting (analyst B2 qualifier)",
       str(re_["abort"]))
    # the bound: fixed 0x160, arg1 ignored as a length, leaked as refusal code
    rb1 = emu(Wc, 0x4FC0, 0x40, {0x3C: 0})
    ck(rb1["flat"][0x24 // 4] == 1 and rb1["flat"][0x28 // 4] == 88,
       "D bound accepts arg0=0x4FC0 arg1=0x40 (0x4FC0+0x160 <= 0x10000), fixed count 88")
    for a1 in (0x40, 0x160, 0x9999):
        ra = emu(Wc, 0x4FC0, a1, {0x3C: 0}, prefill_data=sentinel)
        ck(ra["flat"][0x24 // 4] == 1 and ra["data"] == sentinel,
           f"D arg1={a1:#x} is ignored as a length (same accepted inert result)")
    ck(emu(Wc, 0xFEA0, 0x160, {0x3C: 0})["flat"][0x24 // 4] == 1,
       "D bound accepts the last full chunk 0xFEA0")
    for a0 in (0xFEA4, 0xFF00):
        rr = emu(Wc, a0, 0x160, {0x3C: 0})
        ck(rr["flat"][0x24 // 4] == 0x160 and rr["l1_writes"] == 0,
           f"D bound refusal at {a0:#x} stores arg1 (0x160), not 0xE0")
    ck(emu(Wc, 0xFF00, 0x40, {0x3C: 0})["flat"][0x24 // 4] == 0x40,
       "D bound refusal stores whatever arg1 is (0x40 here) -- the D5 leak")
    # refusals
    ck(emu(Wc, 0x160, 0x160, {0x3C: 0}, l1={0: L1E})["flat"][0x24 // 4] == 0xE3,
       "D L1[0]!=0 -> 0xE3")
    bad_l2 = {i: L2W for i in range(16)}
    bad_l2[0] = 0x5614
    ck(emu(Wc, 0x160, 0x160, {0x3C: 0}, l2=bad_l2)["flat"][0x24 // 4] == 0xE4,
       "D L2[0] mismatch -> 0xE4")
    ck(emu(Wc, 0x160, 0x160, {0x3C: 0}, ttbr0=TTBR0 ^ 4)["flat"][0x24 // 4] == 0xE2,
       "D TTBR0 mismatch -> 0xE2")
    ck(emu(Wc, 0x160, 0x160, {0x3C: 0}, mode=5)["flat"][0x24 // 4] == 0xE0,
       "D mode!=4 -> 0xE0")
    for nm, kw in (("L1", {"l1": {0: L1E}}), ("L2", {"l2": bad_l2}),
                   ("TTBR0", {"ttbr0": TTBR0 ^ 4}), ("mode", {"mode": 5})):
        ck(emu(Wc, 0x160, 0x160, {0x3C: 0}, **kw)["l1_writes"] == 0,
           f"D refusal {nm} makes no L1 write")
    # n==2 no-op
    r2 = emu(Wc, 0x160, 0x160, {0x3C: 0}, n=2)
    ck(r2["abort"] is None and r2["steps"] < 20 and r2["cp15"] == 0
       and r2["l1_writes"] == 0 and r2["l1"].get(0, 0) == 0
       and set(r2["writes"]) <= {OUT + 0x18, OUT + 0x1C, OUT + 0x20},
       "D n==2: <20 steps, no CP15, no MMU write, save/counter slots only",
       f"steps {r2['steps']} writes {[hex(x) for x in r2['writes']]}")
    # the full 50-request grid on the validator's own machine
    grid = [(0xC60 + k * 0x160, 0x160) for k in range(49)] + [(0x4EA0, 0x160)]
    drv = load("t323_t325", DRIVER)
    ck(list(drv.CHUNKS) == grid, "D driver CHUNKS == the recomputed 49+shifted grid")
    allzero = {a: 0 for a in range(0, 0x10000, 4)}
    ok50 = 0
    for a0, a1 in grid:
        r = emu(Wc, a0, a1, allzero)
        f = r["flat"]
        good = (r["abort"] is None and f[0x24 // 4] == 1 and f[0x28 // 4] == 88
                and f[0x2C // 4] == 0 and f[0x30 // 4] == RES_MAGIC
                and f[0x34 // 4] == 0 and f[0x38 // 4] == CPSR0
                and f[0x3C // 4] == 0 and r["l1"].get(0, 0) == 0
                and r["l1_writes"] == 2 and all(w == 0 for w in r["data"])
                and all(v == TTB or OUT <= v < OUT + 0x1A0 for v in r["writes"]))
        ok50 += int(good)
    ck(ok50 == 50, "D all 50 grid requests: fields, L1[0] restored, in-window writes only",
       f"{ok50}/50")
    cov = sorted((a, a + 0x160) for a, _ in grid)
    cur, gap = cov[0][0], None
    for lo, hi in cov:
        if lo > cur:
            gap = (cur, lo)
            break
        cur = max(cur, hi)
    ck(gap is None and cur == 0x5000 and cov[0][0] == 0xC60,
       "D grid covers [0xC60,0x5000) exactly (0x120 overlap, no over-read)")

    # ---- E: driver dry-run, --run refusal, guard port ----
    rc, out, _ = run_sub([DRIVER, "--plan"])
    ck(rc == 0 and hashlib.sha256(out.encode()).hexdigest() == PLAN_SHA,
       "E driver --plan deterministic (sha 04c32c2b..)", f"rc {rc}")
    rc2, out2, _ = run_sub([DRIVER, "--plan"])
    ck(rc2 == 0 and out2 == out, "E driver --plan byte-identical twice")
    ck(len([ln for ln in out.splitlines() if ln.startswith("CMD ")]) == 12753,
       "E --plan prints 12,753 CMD lines")
    ck("VEHICLE ADEQUACY: FAIL" in out and "# PLAN RESULT: BLOCKED" in out,
       "E --plan reports the vehicle blocker (not READY)")
    rc, out, _ = run_sub([DRIVER])
    ck(rc == 0 and out == out2, "E default mode is plan (sends nothing, byte-identical)")
    rc, out, _ = run_sub([DRIVER, "--run"])
    ck(rc == 2 and "requires --i-understand-this-is-owner-gated" in out,
       "E --run without the owner flag refuses rc 2")
    rc, out, _ = run_sub([DRIVER, "--run", "--i-understand-this-is-owner-gated"])
    ck(rc == 2 and "VEHICLE ADEQUACY: FAIL" in out and "no USB device opened" in out,
       "E --run WITH the owner flag still refuses rc 2 (adequacy gate, no USB)")
    # the command-tuple trace through the driver's stub (count + hash only;
    # semantics above are the validator's own machine)
    def build_trace():
        stub = drv.StubIO(tool)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            if not drv._brn_guard(tool, stub):
                return None, None
            gs = {"at": stub.generation()}
            rcx, recs = drv.execute_session(tool, stub, gs, emit=lambda *a, **k: None)
        return (rcx, stub.cmds, [r["arg0"] for r in recs]), buf.getvalue()

    t1, _ = build_trace()
    t2, _ = build_trace()
    ck(t1 is not None and t1[0] == 0 and len(t1[2]) == 50 and len(t1[1]) == 12753,
       "E stub trace: 50 rounds, 12,753 commands")
    lines = []
    for rnd, kind, op, detail in t1[1]:
        if kind in ("R", "W"):
            lines.append(f"{rnd}|{kind}|{op:04X}|{detail & 0xFFFF:04X}")
        else:
            lines.append(f"{rnd}|{kind}|{op:04X}|" + ",".join(f"{p:08X}" for p in detail))
    tx = "\n".join(lines) + "\n"
    ck(hashlib.sha256(tx.encode()).hexdigest() == TRACE_SHA,
       "E trace sha == c54c900d199243a6.. (the claimed byte-identical trace)")
    ck(t1[1] == t2[1], "E two stub traces are identical")
    ck(all(op in (0x1002, 0x1014, 0x1027, 0x1007, 0x1008, 0x1009)
           for _r, _k, op, _d in t1[1]), "E only the allowed PTP ops appear")
    ck([(k, op) for _r, k, op, _d in t1[1][:3]] == [("C", 0x1007), ("C", 0x1008), ("C", 0x1008)],
       "E trace opens with the .brn guard")
    # guard behaviour (own stub scenarios)
    clean = drv.StubIO(tool)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        g_clean = drv._brn_guard(tool, clean)
    ck(g_clean is True, "E guard passes a clean card")
    dirty = drv.StubIO(tool)
    dirty.add_object(3, 0x3000, "UPDATE.BRN")
    with contextlib.redirect_stdout(buf):
        g_dirty = drv._brn_guard(tool, dirty)
    ck(g_dirty is False, "E guard refuses a card with UPDATE.BRN")
    reg = drv.StubIO(tool)
    with contextlib.redirect_stdout(buf):
        drv._brn_guard(tool, reg)
    gs = {"at": reg.generation()}
    reg.gen = 1
    reg.add_object(4, 0x3000, "NEW.BRN")
    with contextlib.redirect_stdout(buf):
        rcx, _recs = drv.execute_session(tool, reg, gs, emit=lambda *a, **k: None)
    ck(rcx != 0, "E C-3 re-guard refuses after a reconnect with a .brn object")
    # guard port: t323 vs the t300 reference (own source comparison)
    t300 = load("t300_t325", T300)
    import inspect

    def norm(src):
        return src.replace("T300", "TXXX").replace("T323", "TXXX")
    g300 = norm(inspect.getsource(t300._brn_guard))
    g323 = norm(inspect.getsource(drv._brn_guard))
    keys = ["0x1007", "0x1008", 'b".\\x00b\\x00r\\x00n\\x00"', "sorted(handles)",
            "unread", "_go_parse_handles", "generation() != gen0", "if not handles"]
    ck(all(k in g300 and k in g323 for k in keys),
       "E .brn guard port: t323 carries the t300 fail-closed structure (all keys)")
    s300 = inspect.getsource(t300._round)
    s323 = inspect.getsource(drv._round)
    gkeys = ["guard=lambda: _brn_guard", "guard_generation=io.generation",
             'guarded_at=gstate["at"]', 'gstate["at"] = res["guard_gen"]']
    ck(all(k in s300 and k in s323 for k in gkeys),
       "E generation plumbing port: both _rounds pass guard/guard_generation/guarded_at")
    # --run refusal precedes any USB load in the source order
    src = open(DRIVER).read()
    run_live = src[src.index("def run_live"):]
    ck(run_live.index("vehicle_adequacy(mod)") < run_live.index("_load_writer()")
       and run_live.index("vehicle_adequacy(mod)") < run_live.index("Link("),
       "E run_live: the adequacy refusal precedes _load_writer/Link (no USB on refusal)")
    ck("def plan_only" in src and "_load_writer" not in src[src.index("def plan_only"):src.index("def run_live")],
       "E plan_only never loads the USB writer")

    # ---- F: standing suites (parsed counts only) ----
    rc, out, _ = run_sub([os.path.join(REPO, "tests/t300-abi-gates.py")])
    m = re.search(r"(\d+) checks, (\d+) FAIL", out)
    ck(rc == 0 and m and m.group(2) == "0", "F tests/t300-abi-gates.py green",
       m.group(0) if m else "no summary")
    rc, out, _ = run_sub([os.path.join(REPO, "tests/t289c-m4c-image-audit.py")])
    m = re.search(r"(\d+) checks, (\d+) FAIL", out)
    ck(rc == 0 and m and m.group(2) == "0", "F tests/t289c-m4c-image-audit.py green",
       m.group(0) if m else "no summary")
    rc, out, _ = run_sub([os.path.join(REPO, "tests/t306-driver-safety.py")])
    m = re.search(r"T306 SUMMARY: (\d+)/(\d+) properties PASS", out)
    ck(rc == 0 and m and m.group(1) == m.group(2) == "145",
       "F tests/t306-driver-safety.py 145/145", m.group(0) if m else "no summary")
    rc, out, _ = run_sub([os.path.join(REPO, "tests/t306-mutation-controls.py")])
    m = re.search(r"T306 CONTROLS: (\d+)/(\d+) bite", out)
    ck(rc == 0 and m and m.group(1) == m.group(2) == "20",
       "F tests/t306-mutation-controls.py 20/20 bite", m.group(0) if m else "no summary")
    rc, out, _ = run_sub([GATE])
    ck(rc == 1 and "84 checks, 1 FAIL" in out and "G1 VEHICLE ADEQUACY" in out,
       "F the analyst gate reproduces: 84 checks, only G1 FAIL, exit 1")

    # ---- G: Failure-F107 read-mutants (own set; each changes WHAT IS READ) ----
    def one(name, good, orig, mut, fault=None):
        total_ok = orig(good) is True
        flip = mut(good) is not orig(good)
        miss = fault is not None and orig(fault) is False and mut(fault) is True
        ck(total_ok, f"G {name}: the check reads the right source")
        ck(flip or miss, f"G {name}: the read-mutant bites", f"flip={flip} miss={miss}")
        return flip or miss

    bites = 0
    bites += one("bound-addend-word", Wc,
                 lambda w: imm_expand(w[19]) == 0x160,
                 lambda w: imm_expand(w[18]) == 0x160)
    bites += one("bound-base-reg", Wc,
                 lambda w: dp_fields(w[19])["rn"] == 1,
                 lambda w: dp_fields(w[19])["rn"] == 2)
    bites += one("arg0-offset", Wc,
                 lambda w: (w[13] & 0xFFF) == 8,
                 lambda w: (w[13] & 0xFFF) == 0xC)
    bites += one("arg1-load-count", Wc,
                 lambda w: sum(1 for x in w if is_ldr_imm(x, rn=12, off=0xC)) == 1,
                 lambda w: sum(1 for x in w if is_ldr_imm(x, rn=12, off=8)) == 1)
    bites += one("loop-end-index", Wc,
                 lambda w: w[63] == 0xE59C203C,
                 lambda w: w[61] == 0xE59C203C)
    bites += one("loop-end-offset", Wc,
                 lambda w: (w[63] & 0xFFF) == 0x3C,
                 lambda w: (w[63] & 0xFFF) == 0x38)
    bites += one("loop-back-target", Wc,
                 lambda w: branch_target(w[69], A + 4 * 69) == A + 4 * 63,
                 lambda w: branch_target(w[69], A + 4 * 69) == A + 4 * 62)
    bites += one("cmp-operands", Wc,
                 lambda w: dp_fields(w[64])["rn"] == 1 and (w[64] & 0xF) == 2,
                 lambda w: dp_fields(w[64])["rn"] == 2 and (w[64] & 0xF) == 1)
    bites += one("bound-branch-target", Wc,
                 lambda w: branch_target(w[21], A + 4 * 21) == A + 4 * 92,
                 lambda w: branch_target(w[21], A + 4 * 21) == A + 4 * 93)
    bites += one("stash-vs-loop-address", {"stash": OUT + 0x3C, "loop": 0x3C},
                 lambda v: v["stash"] != v["loop"],
                 lambda v: v["stash"] == v["loop"])
    bites += one("refusal-L1-index", {0: L1E, 1: 0},
                 lambda l: l.get(0, 0) != 0,
                 lambda l: l.get(1, 0) != 0)
    bites += one("refusal-L2-start", {i: L2W for i in range(17)},
                 lambda l: all(l.get(i, 0) == L2W for i in range(16)),
                 lambda l: all(l.get(i, 0) == L2W for i in range(1, 17)),
                 {**{i: L2W for i in range(17)}, 0: 0x5614})
    bites += one("restore-verify-index", {0: 0, 1: 0},
                 lambda l: l.get(0, 0) == 0,
                 lambda l: l.get(1, 0) == 0,
                 {0: L1E, 1: 0})
    bites += one("ttbr0-pool-word", Wc,
                 lambda w: w[102] == TTBR0,
                 lambda w: w[103] == TTBR0)
    bites += one("brn-needle", "CARD".encode("utf-16-le") + b".\x00b\x00r\x00n\x00",
                 lambda d: b".\x00b\x00r\x00n\x00" in d.lower(),
                 lambda d: b".\x00j\x00p\x00g\x00" in d.lower())
    bites += one("grid-end", grid,
                 lambda cs: cs[-1][0] + 0x160 == 0x5000,
                 lambda cs: cs[-2][0] + 0x160 == 0x5000)
    bites += one("driver-sha-live", {"live": PIN[DRIVER], "cached": PIN[DRIVER]},
                 lambda v: v["live"] == PIN[DRIVER],
                 lambda v: v["cached"] == PIN[DRIVER],
                 {"live": "00" * 32, "cached": PIN[DRIVER]})
    bites += one("prestate-data-offset", pre,
                 lambda v: all(w == 0 for w in v[tool.MR_DATA_OFF // 4:]),
                 lambda v: all(w == 0 for w in v[tool.MR_DATA_OFF // 4 + 4:]),
                 [0] * (0x40 // 4) + [1] + [0] * 100)
    ck(bites == 18, "G SUMMARY: 18/18 own Failure-F107 read-mutants bite", f"{bites}/18")

    print(f"\nT325 VALIDATION: {'PASS' if not FAILS else 'FAIL'} -- {N} checks, {len(FAILS)} FAIL")
    if FAILS:
        for f in FAILS:
            print(f"  FAILED: {f}")
    return 0 if not FAILS else 1


if __name__ == "__main__":
    sys.exit(main())
