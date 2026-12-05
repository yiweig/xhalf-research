#!/usr/bin/env python3
"""T-329 (XHF-554) independent validation of T-326 @ e2b5b0e.

Static, emulator-only, read-only, no USB.  This validator does NOT reuse the
analyst's S4 Machine (t289_cprime_image.Machine) or its canary harness as
validation: it re-derives the corrected image from the report's own word list,
decodes it by hand + capstone, and executes it on its OWN small A32 interpreter
(MyMachine below, written from the ARM A32 encoding, not copied from the
analyst's executor), with its OWN canary page formula and its OWN mutant
patching (bit-field patches, brute-force modified-immediate re-encoding).

The analyst's scripts are re-run (builder, gates, t306, driver --plan/--run,
sentinel demo via the driver's StubIO) as reproduction, not as the verdict.

Exit: 0 all checks pass; 1 a check fails; 2 a pin is missing/mismatched
(fail closed, no verdict).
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
BUILDER = os.path.join(REPO, "scripts/disassembly/t326_m4c2_image.py")
REPORT = os.path.join(REPO, "research/disassembly/T-326-corrected-m4c.md")
T325 = os.path.join(REPO, "tests/t325-validation.py")

PINS = {
    "image": ("80f4f0ac341848637ee1f62502af71987f572c07fa19ec0e2cb038c34afd29db", None),
    "module": ("47f8661007541a8c9bdd9b60a46ee34bac71fae4a0aca3aaddc7da60bcc5aad8", BUILDER),
    "gates": ("8c3e95182aec27c53c32658782a77c3bc00803f3521c7252af0077fbea0b5112",
              os.path.join(REPO, "scripts/disassembly/t326_pa0_tail_gates2.py")),
    "driver": ("725a779c24cf6b58aa0fa2857bed64b4ee9875ea5aeaf1e366405d730d72f038", DRIVER),
    "tool": ("5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3", TOOL),
    "broken": ("76a9fef7dc3115357c8a30cd69232c6cdf0dbb1d917f6f5d725c314e67df6c72", None),
}
# The report's own pin table (section 1) prints a DIFFERENT gate sha; that is
# recorded as defect Q1 in the report, not silently corrected here.

A = 0x40E4EF10
OUT = 0x40E4EB00
OUT_LEN = 0x1A0
TTB = 0x3F004000
L2BASE = 0x3F006000
L1E = 0x3F006001
TTBR0M = 0x3F00404A
TTBCRM = 0x21
DACRM = 1
SEED = 0x5A5A0000
CPSR0 = 0x6000001F

N = 0
FAILS = []


def ck(ok, name, detail=""):
    global N
    N += 1
    if not ok:
        FAILS.append(name)
    print(f"{'ok  ' if ok else 'FAIL'} {name}" + (f"  [{detail}]" if detail else ""))
    return bool(ok)


def sha_file(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


# ===========================================================================
# Hand decode helpers (own, from the A32 encoding)
# ===========================================================================
def ror32(v, r):
    r &= 31
    return ((v >> r) | (v << (32 - r))) & 0xFFFFFFFF if r else v & 0xFFFFFFFF


def dec_imm(w):
    rot = ((w >> 8) & 0xF) * 2
    return ror32(w & 0xFF, rot)


def enc_imm(value):
    """Brute-force modified-immediate encoding (own search)."""
    for rot in range(16):
        for imm8 in range(256):
            if ror32(imm8, rot * 2) == value:
                return (rot << 8) | imm8
    raise ValueError(value)


def is_ldr_str_imm(w):
    return ((w >> 26) & 3) == 1


def ls_fields(w):
    # LDR/STR immediate: L w20, P w24, U w23, B w22, W w21, Rn 19-16, Rd 15-12
    return dict(L=(w >> 20) & 1, P=(w >> 24) & 1, U=(w >> 23) & 1, B=(w >> 22) & 1,
                W=(w >> 21) & 1, Rn=(w >> 16) & 0xF, Rd=(w >> 12) & 0xF, off=w & 0xFFF)


def dp_fields(w):
    return dict(opc=(w >> 21) & 0xF, S=(w >> 20) & 1, Rn=(w >> 16) & 0xF,
                Rd=(w >> 12) & 0xF, I=(w >> 25) & 1, Rm=w & 0xF)


def branch_target(addr, w):
    off = w & 0xFFFFFF
    if off & 0x800000:
        off -= 0x1000000
    return addr + 8 + 4 * off


# ===========================================================================
# MyMachine: my own A32 interpreter (not the analyst's Machine)
# ===========================================================================
class Abort(Exception):
    pass


class MyMachine:
    def __init__(self, words, page0, l1=None, l2=None, ttbr0=TTBR0M, ttbcr=TTBCRM, dacr=DACRM):
        self.words = list(words)
        self.page0 = dict(page0)
        self.l1 = dict(l1 or {})
        self.l2 = dict(l2) if l2 is not None else {i: 0x5615 for i in range(16)}
        self.walker = dict(self.l1)
        self.tlb = {}
        self.ttbr0, self.ttbcr, self.dacr = ttbr0, ttbcr, dacr
        self.regs = [0] * 16
        self.cpsr = CPSR0
        self.mem = {}
        for i, w in enumerate(self.words):
            self.mem[A + 4 * i] = w & 0xFFFFFFFF
        self.writes = []
        self.events = []
        self.l1_writes = 0
        self.steps = 0
        self.tail = None
        self.abort = None

    def _in(self, va, base, ln):
        return base <= va and va + 4 <= base + ln

    def read(self, va):
        if TTB <= va < TTB + 0x2000:
            return self.l1.get(va - TTB, 0) & 0xFFFFFFFF
        if L2BASE <= va < L2BASE + 0x400:
            return self.l2.get((va - L2BASE) // 4, 0) & 0xFFFFFFFF
        if self._in(va, A, 4 * len(self.words)) or self._in(va, OUT, OUT_LEN):
            return self.mem.get(va, 0) & 0xFFFFFFFF
        if 0 <= va < 0x10000:
            page = va & ~0xFFFF
            if page in self.tlb:
                pa = self.tlb[page] + (va & 0xFFFF)
                if pa not in self.page0:
                    raise Abort(f"tlb abort PA {pa:#x}")
                return self.page0[pa] & 0xFFFFFFFF
            if self.walker.get(0, 0) != L1E:
                raise Abort(f"walk L1[0]={self.walker.get(0,0):#x} VA {va:#x}")
            if self.l2.get((va >> 16) & 0xF, 0) != 0x5615:
                raise Abort("walk L2 not PA-0 page")
            pa = va & 0xFFFF
            if pa not in self.page0:
                raise Abort(f"walk abort PA {pa:#x}")
            self.tlb[page] = 0
            return self.page0[pa] & 0xFFFFFFFF
        raise Abort(f"unmapped read {va:#x}")

    def write(self, va, val):
        val &= 0xFFFFFFFF
        self.writes.append(va)  # attempted writes counted (an aborting write is a write attempt)
        if self._in(va, OUT, OUT_LEN) or self._in(va, A, 4 * len(self.words)):
            self.mem[va] = val
            return
        if 0x3F000000 <= va < 0x3F010000:
            if TTB <= va < TTB + 0x2000:
                self.l1[va - TTB] = val
                if va == TTB:
                    self.l1_writes += 1
                    self.events.append(f"L1[0]<={val:#010x}")
            elif L2BASE <= va < L2BASE + 0x400:
                self.l2[(va - L2BASE) // 4] = val
            return
        if 0 <= va < 0x10000:
            raise Abort(f"write fault PA-0 VA {va:#x}")
        raise Abort(f"unmapped write {va:#x}")

    def _flags(self):
        return ((self.cpsr >> 31) & 1, (self.cpsr >> 30) & 1,
                (self.cpsr >> 29) & 1, (self.cpsr >> 28) & 1)

    def _set_flags(self, res, carry=None, overflow=None):
        n = (res >> 31) & 1
        z = int((res & 0xFFFFFFFF) == 0)
        c = self._flags()[2] if carry is None else carry
        v = self._flags()[3] if overflow is None else overflow
        self.cpsr = (self.cpsr & ~0xF0000000) | (n << 31) | (z << 30) | (c << 29) | (v << 28)

    def _cond(self, cond):
        n, z, c, v = self._flags()
        return {0: bool(z), 1: not z, 2: bool(c), 3: not c, 4: bool(n), 5: not n,
                6: bool(v), 7: not v, 8: bool(c and not z), 9: bool((not c) or z),
                10: n == v, 11: n != v, 12: bool((not z) and n == v),
                13: bool(z or n != v), 14: True}.get(cond, False)

    @staticmethod
    def _sub_flags(a, b):
        res = (a - b) & 0xFFFFFFFF
        carry = int(a >= b)
        overflow = int(((a ^ b) & (a ^ res) & 0x80000000) != 0)
        return res, carry, overflow

    @staticmethod
    def _add_flags(a, b):
        full = a + b
        res = full & 0xFFFFFFFF
        carry = int(full > 0xFFFFFFFF)
        overflow = int(((~(a ^ b) & (a ^ res)) & 0x80000000) != 0)
        return res, carry, overflow

    def run(self, max_steps=6000):
        pc = A
        try:
            while True:
                self.steps += 1
                if self.steps > max_steps:
                    raise Abort("step budget (hang shape)")
                if not (A <= pc < A + 4 * len(self.words)):
                    raise Abort(f"pc out of image {pc:#x}")
                w = self.words[(pc - A) // 4]
                # raw specials by exact word
                if w == 0xE320F000:
                    pc += 4
                    continue
                if w == 0xF10C00C0:
                    self.cpsr |= 0xC0
                    self.events.append("cpsid")
                    pc += 4
                    continue
                if w == 0xF57FF04F:
                    self.walker = dict(self.l1)
                    self.events.append("dsb")
                    pc += 4
                    continue
                if w == 0xF57FF06F:
                    self.events.append("isb")
                    pc += 4
                    continue
                if w == 0xE59FF000:  # ldr pc,[pc,#0]
                    self.tail = self.read(pc + 8)
                    self.events.append(f"tail->{self.tail:#010x}")
                    return
                if (w & 0x0FFF0FFF) == 0x010F0000:  # mrs rd,cpsr
                    self.regs[(w >> 12) & 0xF] = self.cpsr
                    pc += 4
                    continue
                if (w & 0x0FF0F000) == 0x0120F000:  # msr cpsr_c, rm
                    v = self.regs[w & 0xF]
                    self.cpsr = (self.cpsr & ~0xFF) | (v & 0xFF)
                    self.events.append("msr")
                    pc += 4
                    continue
                if (w & 0x0FF00000) == 0x03000000:  # movw
                    self.regs[(w >> 12) & 0xF] = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
                    pc += 4
                    continue
                if not self._cond((w >> 28) & 0xF):
                    pc += 4
                    continue
                if ((w >> 25) & 7) == 5:  # B/BL
                    pc = branch_target(pc, w)
                    continue
                if ((w >> 26) & 3) == 1:  # LDR/STR imm
                    f = ls_fields(w)
                    rn_val = (pc + 8) if f["Rn"] == 15 else self.regs[f["Rn"]]
                    off = f["off"] if f["U"] else -f["off"]
                    if f["P"]:
                        addr = (rn_val + off) & 0xFFFFFFFF
                        if f["W"]:
                            self.regs[f["Rn"]] = addr
                    else:
                        addr = rn_val & 0xFFFFFFFF
                    if f["L"]:
                        val = self.read(addr)
                        if f["Rd"] == 15:
                            pc = val
                        else:
                            self.regs[f["Rd"]] = val
                            pc += 4
                    else:
                        self.write(addr, self.regs[f["Rd"]])
                        pc += 4
                    if not f["P"]:
                        self.regs[f["Rn"]] = (rn_val + off) & 0xFFFFFFFF
                    continue
                if ((w >> 24) & 0xF) == 0xE and (w & 0x10):  # MRC/MCR
                    L = (w >> 20) & 1
                    opc1 = (w >> 21) & 7
                    crn = (w >> 16) & 0xF
                    rd = (w >> 12) & 0xF
                    crm = w & 0xF
                    opc2 = (w >> 5) & 7
                    key = (opc1, crn, crm, opc2)
                    if L:
                        if key == (0, 2, 0, 0):
                            self.regs[rd] = self.ttbr0
                        elif key == (0, 2, 0, 2):
                            self.regs[rd] = self.ttbcr
                        elif key == (0, 3, 0, 0):
                            self.regs[rd] = self.dacr
                        else:
                            raise Abort(f"unhandled MRC {key} at {pc:#x}")
                    else:
                        if key == (0, 8, 7, 1):
                            self.tlb.pop(self.regs[rd] & ~0xFFFF, None)
                            self.events.append("tlbi")
                        elif key == (0, 7, 11, 1):
                            self.events.append("dccmvau")
                        else:
                            raise Abort(f"unhandled MCR {key} at {pc:#x}")
                    pc += 4
                    continue
                if ((w >> 26) & 3) == 0:  # data processing
                    f = dp_fields(w)
                    rn_val = (pc + 8) if f["Rn"] == 15 else self.regs[f["Rn"]]
                    operand = dec_imm(w) if f["I"] else self.regs[f["Rm"]]
                    opc = f["opc"]
                    if opc == 0xD:  # MOV
                        res = operand
                        if f["S"]:
                            n_, z_, _, _ = self._flags()
                            self._set_flags(res)
                        self.regs[f["Rd"]] = res & 0xFFFFFFFF
                    elif opc == 0x4:  # ADD
                        res, carry, ovf = self._add_flags(rn_val, operand)
                        if f["S"]:
                            self._set_flags(res, carry, ovf)
                        self.regs[f["Rd"]] = res
                    elif opc == 0x2:  # SUB
                        res, carry, ovf = self._sub_flags(rn_val, operand)
                        if f["S"]:
                            self._set_flags(res, carry, ovf)
                        self.regs[f["Rd"]] = res
                    elif opc == 0xA:  # CMP
                        res, carry, ovf = self._sub_flags(rn_val, operand)
                        self._set_flags(res, carry, ovf)
                    else:
                        raise Abort(f"unsupported DP opc {opc:#x} at {pc:#x} w {w:#010x}")
                    pc += 4
                    continue
                raise Abort(f"unhandled word {w:#010x} at {pc:#x}")
        except Abort as exc:
            self.abort = str(exc)


SENTINELS = {4: 0xC0DE0004, 5: 0xC0DE0005, 6: 0xC0DE0006, 7: 0xC0DE0007,
             8: 0xC0DE0008, 9: 0xC0DE0009, 10: 0xC0DE000A, 11: 0xC0DE000B,
             13: 0xD00D0000, 14: 0xE11E0000}


def my_run(words, arg0, arg1, page0, *, mode=4, n=1, l1=None, l2=None,
           ttbr0=TTBR0M, ttbcr=TTBCRM, dacr=DACRM):
    m = MyMachine(words, page0, l1=l1, l2=l2, ttbr0=ttbr0, ttbcr=ttbcr, dacr=dacr)
    pre = [0] * (OUT_LEN // 4)
    pre[0x00 // 4] = 0x52455100
    pre[0x04 // 4] = mode & 0xFFFFFFFF
    pre[0x08 // 4] = arg0 & 0xFFFFFFFF
    pre[0x0C // 4] = arg1 & 0xFFFFFFFF
    pre[0x14 // 4] = (4 + arg0 + arg1 + 0x5A5A5A5A) & 0xFFFFFFFF
    pre[0x20 // 4] = (SEED + (0 if n == 1 else n - 1)) & 0xFFFFFFFF
    for i, wv in enumerate(pre):
        m.mem[OUT + 4 * i] = wv
    m.regs[0] = 0x40E50000
    m.regs[1] = 0x40E62C70
    for r, v in SENTINELS.items():
        m.regs[r] = v
    m.run()
    flat = [m.mem.get(OUT + 4 * i, 0) for i in range(OUT_LEN // 4)]
    return dict(machine=m, flat=flat, data=flat[0x40 // 4:0x40 // 4 + 88],
                abort=m.abort, steps=m.steps, writes=list(m.writes),
                l1_writes=m.l1_writes, l1=dict(m.l1), tail=m.tail,
                sentinel_ok=all(m.regs[r] == v for r, v in SENTINELS.items()),
                regs=list(m.regs), events=list(m.events))


def my_page():
    # OWN formula: 0xA5A50000 ^ (pa<<16) ^ pa -- injective in pa (pa recoverable
    # from the low half) and never zero (low half pa == 0 would need high == 0xA5A5).
    return {pa: (0xA5A50000 ^ (pa << 16) ^ pa) & 0xFFFFFFFF for pa in range(0, 0x10000, 4)}


def my_canary(words, arg0, arg1=0x160, pa3c=0):
    page = my_page()
    page[0x3C] = pa3c & 0xFFFFFFFF
    want = [page[arg0 + 4 * i] for i in range(arg1 // 4)]
    mk = {0: 0xC0DE0001, (arg1 // 4) // 2: 0xC0DE0002, arg1 // 4 - 1: 0xC0DE0003}
    for i, v in mk.items():
        page[arg0 + 4 * i] = v
        want[i] = v
    page[arg0 + arg1] = 0xDEAD0000
    r = my_run(words, arg0, arg1, page)
    data = r["data"]
    dest = [va for va in r["writes"] if OUT + 0x40 <= va < OUT + 0x40 + arg1]
    past = [va for va in r["writes"] if OUT + 0x40 + arg1 <= va <= OUT + OUT_LEN]
    ok = (r["abort"] is None and data == want
          and dest == [OUT + 0x40 + 4 * i for i in range(arg1 // 4)]
          and not past and r["flat"][0x28 // 4] == 88
          and r["flat"][0x2C // 4] == (sum(want) & 0xFFFFFFFF)
          and r["flat"][0x24 // 4] == 1
          and r["l1_writes"] == 2 and r["l1"].get(0, 0) == 0
          and r["flat"][0x3C // 4] == 0 and r["sentinel_ok"])
    return ok, dict(copied=sum(1 for a, b in zip(data, want) if a == b),
                    dest=len(dest), past=len(past), abort=r["abort"],
                    sumv=r["flat"][0x2C // 4], data=data, want=want, r=r)


def report_words():
    txt = open(REPORT).read()
    m = re.search(r"## 3\. The full corrected image.*?```(.*?)```", txt, re.S)
    if not m:
        return None
    return [int(x, 16) for x in re.findall(r"0x[0-9A-Fa-f]{8}", m.group(1))]


def main():
    print("# T-329 independent validation (own emulator/decoder, no USB)")
    # ---- fail-closed pins (files + derived image/broken words) ----
    for key in ("module", "gates", "driver", "tool"):
        want, path = PINS[key]
        if not os.path.exists(path):
            print(f"pin missing {key}: {path}")
            return 2
        got = sha_file(path)
        if got != want:
            print(f"pin mismatch {key}: {got} != {want}")
            return 2
    ck(True, "P pins: module/gates/driver/tool files match the sealed pins")

    tool = load("sidc_t329", TOOL)
    tool.use_memread_layout_b()
    bld = load("t326_t329", BUILDER)
    drv = load("t323_t329", DRIVER)

    # report word list -> image sha (the image pin is derived, fail closed)
    rw = report_words()
    ck(rw is not None and len(rw) == 105, "P1 the report lists 105 words", str(len(rw) if rw else None))
    rw_bytes = b"".join(struct.pack("<I", w) for w in rw)
    ck(hashlib.sha256(rw_bytes).hexdigest() == PINS["image"][0],
       "P2 the report word list hashes to the pinned image sha",
       hashlib.sha256(rw_bytes).hexdigest()[:16] + "..")
    ck(list(bld.WORDS) == rw, "P3 the builder WORDS are byte-identical to the report list")
    ck(bld.IMAGE_SHA256 == PINS["image"][0] and bld.IMAGE_LEN == 420,
       "P4 the builder image is 420 B and sha-pinned")
    tool.use_m4c_image()
    broken_words = list(tool.MR4C_IMAGE_WORDS)
    broken_sha = hashlib.sha256(b"".join(struct.pack("<I", w) for w in broken_words)).hexdigest()
    ck(broken_sha == PINS["broken"][0] and len(broken_words) == 107,
       "P5 the pinned broken m4c re-hashes (107 words)", broken_sha[:16] + "..")

    W = rw
    # ---- own static decode ----
    ck(W[14] == 0xE3A020E0, "1 D5: w14 = mov r2,#0xE0", f"{W[14]:#010x}")
    # arg1 load scan with OWN full LDR-imm decode (not the analyst's mask lambda)
    def arg1_loads(ws):
        out = []
        for i, w in enumerate(ws):
            if is_ldr_str_imm(w):
                f = ls_fields(w)
                if f["L"] == 1 and f["P"] == 1 and f["Rn"] == 12 and f["off"] == 0x0C and f["B"] == 0:
                    out.append(i)
        return out
    ck(arg1_loads(W) == [] and arg1_loads(broken_words) == [14],
       "2 arg1 never read: no LDR [r12,#0xC] in corrected; broken w14 is the positive control",
       f"{arg1_loads(W)} / {arg1_loads(broken_words)}")
    # any [r12,#0x3C] load (own decode)
    def load_r12_off(ws, off):
        return [i for i, w in enumerate(ws) if is_ldr_str_imm(w)
                and ls_fields(w)["L"] == 1 and ls_fields(w)["Rn"] == 12 and ls_fields(w)["off"] == off]
    ck(load_r12_off(W, 0x3C) == [], "3 no [r12,#0x3C] reload anywhere in the corrected image")
    # loop head discovery by own decode: cmp r1,r3
    li = None
    for i, w in enumerate(W[:-7]):
        if ((w >> 26) & 3) == 0 and dp_fields(w)["opc"] == 0xA and dp_fields(w)["Rn"] == 1 and (w & 0xF) == 3 and dp_fields(w)["I"] == 0:
            li = i
            break
    ck(li == 61, "4 the loop head is at w61 (own decode finds cmp r1,r3 there)", str(li))
    ck(W[li] == 0xE1510003 and W[li + 1] == 0x2A000003, "5 loop head bytes cmp r1,r3; bhs")
    ck(branch_target(A + 4 * (li + 1), W[li + 1]) == A + 4 * 67,
       "6 bhs targets rdone (w67) by own branch arithmetic",
       hex(branch_target(A + 4 * (li + 1), W[li + 1])))
    ck(branch_target(A + 4 * (li + 5), W[li + 5]) == A + 4 * li,
       "7 the back-branch targets the head w61")
    ck(W[li - 2] == 0xE2813E16 and W[li - 1] == 0xE3A0C000,
       "8 loop setup: add r3,r1,#0x160 then mov r12,#0 (end recomputed, sum zeroed)")
    ck(dp_fields(W[li - 2])["Rd"] == 3 and dp_fields(W[li - 2])["Rn"] == 1 and dec_imm(W[li - 2]) == 0x160,
       "9 the end add reads r1 (arg0 reload) and adds the fixed 0x160 into r3")
    ck(W[li + 2] == 0xE4912004 and W[li + 3] == 0xE4802004,
       "10 loop body: ldr r2,[r1],#4 ; str r2,[r0],#4")
    f_add = dp_fields(W[li + 4])
    ck(W[li + 4] == 0xE08CC002 and f_add["opc"] == 4 and f_add["Rd"] == 12 and f_add["Rn"] == 12 and (W[li + 4] & 0xF) == 2,
       "11 the checksum add is add r12,r12,r2 (never r3)")
    # no loop instruction writes r3 (own decode over w61..w66)
    def writes_rd(w):
        if is_ldr_str_imm(w) and ls_fields(w)["L"]:
            return ls_fields(w)["Rd"]
        if ((w >> 26) & 3) == 0 and dp_fields(w)["opc"] != 0xA:
            return dp_fields(w)["Rd"]
        if (w & 0x0FF00000) == 0x03000000:
            return (w >> 12) & 0xF
        return None
    ck(all(writes_rd(w) != 3 for w in W[li:li + 6]), "12 no loop instruction writes r3")
    # no [r12,#k] load IN THE LOOP (the scoped claim; elsewhere r12 loads exist)
    ck(not any(is_ldr_str_imm(w) and ls_fields(w)["L"] and ls_fields(w)["Rn"] == 12 for w in W[li:li + 6]),
       "13 no [r12,#k] load in the loop (scoped claim)")
    # rdone reloads r3 = TTB: w67.. find ldr-literal r3 whose target is the TTB pool word
    pools = W[-7:]
    ck(pools == [OUT, 0x5A5A0001, TTBR0M, L2BASE, TTB, L1E, 0x52454144],
       "14 the pool is OUT,SEED1,TTBR0,L2,TTB,L1E,RES in first-use order", str([hex(x) for x in pools]))
    # w76 (rdone+9?) find first ldr-lit r3 after rdone with literal == TTB
    rdone_i = (branch_target(A + 4 * (li + 1), W[li + 1]) - A) // 4
    found_ttb_reload = False
    for i in range(rdone_i, rdone_i + 12):
        w = W[i]
        if is_ldr_str_imm(w) and ls_fields(w)["L"] and ls_fields(w)["Rd"] == 3 and ls_fields(w)["Rn"] == 15:
            tgt = (A + 4 * i + 8) + ls_fields(w)["off"]
            if W[(tgt - A) // 4] == TTB:
                found_ttb_reload = True
    ck(found_ttb_reload, "15 rdone reloads r3 = TTB before the unmap (own literal decode)")
    # bound block w17..w21
    ck(W[17] == 0xE3A00801 and dec_imm(W[17]) == 0x10000 and W[18] == 0xE2813E16
       and W[19] == 0xE1530000 and W[20] == 0x8A000044,
       "16 the bound is arg0+0x160 <= 0x10000 (mov/cmp/bhi bytes)")
    ck(branch_target(A + 4 * 20, W[20]) == A + 4 * 90, "17 the bound bhi targets store (w90)")
    ck(W[15] == 0xE3500004 and dec_imm(W[15]) == 4 and W[12] == 0xE59C0004 and W[13] == 0xE59C1008,
       "18 mode/arg0 loads and cmp r0,#4 decode")
    # layout / tail
    ck(len(W) == 105 and 105 * 4 <= 0x1B0 and A + 420 <= 0x40E4F0E8 and (0x40E4F0E8 - (A + 420)) == 0x34,
       "19 size: 105 words/420 B fits 432-B span; clear of object-1+0x400 by 0x34 (report prints 0x38: defect Q2)",
       f"margin {0x1B0-420} B, clear {0x40E4F0E8-(A+420):#x}")
    ck(W[95:99] == [0xE59FF000, 0xE320F000, 0x4005B90C, OUT] and W[97] == 0x4005B90C,
       "20 the ldr pc;nop;TAIL;OUT tail contract holds (own word check)")
    # capstone second decoder over the whole program stream (exclude pool data)
    try:
        import capstone
        md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        texts = []
        for i, w in enumerate(W[:-7]):
            ins = list(md.disasm(struct.pack("<I", w), A + 4 * i))
            texts.append(ins[0].mnemonic + " " + ins[0].op_str if ins else "???")
        ck(texts[li].startswith("cmp") and texts[li + 1].startswith("bhs")
           and texts[li + 4].startswith("add") and ("r12, r12, r2" in texts[li + 4] or "ip, ip, r2" in texts[li + 4])
           and texts[14] == "mov r2, #0xe0",
           "21 capstone (second decoder) agrees on the loop, sum and D5 words",
           f"{texts[li]} / {texts[li+4]} / {texts[14]}")
        # every word capstone-decodes to something (no ???)
        ck(all(not t.startswith("???") for t in texts), "22 capstone decodes every program word")
    except ImportError:
        ck(False, "21 capstone missing (fail closed)")

    # ---- own emulator: canary ----
    page = my_page()
    ck(all(v != 0 for v in page.values()) and len(set(page.values())) == len(page),
       "23 own canary page: every word nonzero and distinct (permutation formula)")
    for name, a0 in (("[0x160,0x2C0)", 0x160), ("[0x2C0,0x420)", 0x2C0),
                     ("[0x27E0,0x2940)", 0x27E0), ("[0x4D00,0x4E60)", 0x4D00),
                     ("[0x4EA0,0x5000)", 0x4EA0)):
        ok, d = my_canary(W, a0)
        ck(ok, f"24 canary {name}: 88/88 in order on MY emulator",
           f"copied {d['copied']}/88 dest {d['dest']} sum {d['sumv']:#010x} abort {d['abort']}")
    ok, d = my_canary(W, 0x27E0)
    ck(d["data"][0] == 0xC0DE0001 and d["data"][44] == 0xC0DE0002 and d["data"][87] == 0xC0DE0003,
       "25 markers at data[0]/[44]/[87]")
    # X113 mutants on MY emulator (mutant bytes are test vectors; verdict is mine)
    reload_words = list(bld.mutant_reload_words())
    ok, d = my_canary(reload_words, 0x160)
    ck(not ok and d["copied"] == 0 and d["dest"] == 0,
       "26 the X113 reload mutant FAILS on my emulator (0/88, 0 dest writes)",
       f"copied {d['copied']} dest {d['dest']} abort {d['abort']}")
    # own end-corrupt mutant: patch Rd of the checksum add r12->r3 by bit field
    ec = list(W)
    ec[li + 4] = (ec[li + 4] & ~(0xF << 12)) | (3 << 12)
    ok, d = my_canary(ec, 0x160)
    ck(not ok and d["past"] >= 1 and d["abort"] is not None,
       "27 the own end-corruption mutant FAILS (over-copies past the window then aborts)",
       f"past {d['past']} abort {d['abort']} copied {d['copied']}")
    ok, d = my_canary(broken_words, 0x160)
    ck(not ok and d["copied"] == 0 and d["dest"] == 0 and d["abort"] is None,
       "28 the pinned broken m4c FAILS on my emulator (0/88, negative control)",
       f"copied {d['copied']} abort {d['abort']}")
    ok, d = my_canary(W, 0x160, pa3c=0x5000)
    ck(ok, "29 PA 0x3C=0x5000 does not change the copy (end is r3, never loaded)")
    # arg1 inertness on my emulator
    ra = my_run(W, 0x160, 0x40, my_page())
    rb = my_run(W, 0x160, 0x9999, my_page())
    rc_ = my_run(W, 0x160, 0x160, my_page())
    ck(ra["data"] == rb["data"] == rc_["data"] and ra["flat"][0x28 // 4] == 88,
       "30 arg1 inert on my emulator (0x40/0x160/0x9999 copy the same 88 words)")

    # ---- own emulator: S4 sweep, all 58 ----
    expected_chunks = [(0x160 + k * 0x160, 0x160) for k in range(57)] + [(0x4EA0, 0x160)]
    ck(list(drv.CHUNKS) == expected_chunks, "31 the driver grid is exactly the claimed 58 pairs")
    ok_rounds = 0
    datas = {}
    for arg0, arg1 in expected_chunks:
        r = my_run(W, arg0, arg1, my_page())
        want = [page[arg0 + 4 * i] for i in range(88)]
        good = (r["abort"] is None and r["flat"][0x24 // 4] == 1 and r["flat"][0x28 // 4] == 88
                and r["flat"][0x2C // 4] == (sum(want) & 0xFFFFFFFF)
                and r["flat"][0x30 // 4] == 0x52454144 and r["flat"][0x34 // 4] == 0
                and r["flat"][0x38 // 4] == CPSR0 and r["flat"][0x3C // 4] == 0
                and r["l1_writes"] == 2 and r["l1"].get(0, 0) == 0 and r["data"] == want
                and all(va == TTB or OUT <= va < OUT + OUT_LEN for va in r["writes"])
                and r["sentinel_ok"])
        # the tool's own sweep on MY flat
        state = (r["flat"][0x18 // 4], r["flat"][0x1C // 4], r["flat"][0x20 // 4], r["flat"][0x24 // 4])
        blocks = [r["flat"][4 * i:4 * i + 4] for i in range(tool.MR_OUT_BLOCKS)]
        sweep = tool.memread_sweep(state, blocks, 1, 4, arg0, arg1)
        if good and sweep["label"] == "PASS":
            ok_rounds += 1
            datas[arg0] = r["data"]
        else:
            ck(False, f"32 S4 round {arg0:#06x}", f"good={good} sweep={sweep['label']} abort={r['abort']}")
    ck(ok_rounds == 58, "32 all 58 requests: exact copy, sums, restore, in-window, tool sweep PASS",
       f"{ok_rounds}/58")
    d57, d58 = datas.get(0x4E60), datas.get(0x4EA0)
    ck(d57 and d58 and all(d57[(0x4EA0 - 0x4E60) // 4 + i] == d58[i] for i in range(0x120 // 4)),
       "33 the 72-word overlap [0x4EA0,0x4FC0) agrees between rounds 57/58")
    seen = set()
    for a0, a1 in expected_chunks:
        seen.update(range(a0, a0 + a1))
    ck(seen == set(range(0x160, 0x5000)), "34 the union is exactly [0x160,0x5000) (no over-read)")
    ck(drv.PLAN_SHORT_ROUND == (0x4FC0, 0x40) and (0x4FC0, 0x40) not in expected_chunks
       and 0x4FC0 + 0x160 > 0x5000,
       "35 the (0x4FC0,0x40) short round is recorded and excluded (would end 0x5120)")

    # ---- own emulator: refusals ----
    def refusal(name, code, **kw):
        arg0 = kw.pop("arg0", 0x160)
        r = my_run(W, arg0, 0x160, my_page(), **kw)
        ok = (r["flat"][0x24 // 4] == code and r["abort"] is None and r["sentinel_ok"])
        if code in (0xE0, 0xE2, 0xE3, 0xE4):
            ok = ok and r["l1_writes"] == 0
        ck(ok, f"36 refusal {name} -> {code:#04x}", f"state {r['flat'][0x24//4]:#x} ab {r['abort']}")
    refusal("mode=5", 0xE0, mode=5)
    refusal("bound arg0=0xFF00 (D5: 0xE0 not arg1)", 0xE0, arg0=0xFF00)
    refusal("ttbr0", 0xE2, ttbr0=TTBR0M ^ 4)
    refusal("ttbcr", 0xE2, ttbcr=0x20)
    refusal("dacr", 0xE2, dacr=3)
    refusal("l2", 0xE4, l2={0: 0x5614, **{i: 0x5615 for i in range(1, 16)}})
    refusal("l1[0]!=0", 0xE3, l1={0: 0x1D406})
    # restore-verify: nop the unmap store (second E5832000) with own patch
    idxs = [i for i, w in enumerate(W) if w == 0xE5832000]
    rv = list(W)
    rv[idxs[1]] = 0xE320F000
    r = my_run(rv, 0x160, 0x160, my_page())
    ck(len(idxs) == 2 and r["flat"][0x24 // 4] == 0xE5 and r["l1_writes"] == 1,
       "37 the restore-verify path is REACHABLE (surviving L1[0] -> 0xE5)",
       f"state {r['flat'][0x24//4]:#x} writes {r['l1_writes']}")

    # ---- n==2, ABI sentinels, static ABI scan ----
    r2 = my_run(W, 0x160, 0x160, my_page(), n=2)
    allowed = {OUT + 0x18, OUT + 0x1C, OUT + 0x20}
    banned = [e for e in r2["events"] if e in ("dsb", "tlbi", "cpsid", "msr") or e.startswith("L1")]
    ck(r2["abort"] is None and r2["steps"] < 20 and r2["l1_writes"] == 0
       and set(r2["writes"]) <= allowed and r2["tail"] == 0x4005B90C and r2["sentinel_ok"]
       and r2["flat"][0x20 // 4] == (SEED + 2) & 0xFFFFFFFF and not banned,
       "38 n==2: short no-op, no MMU/CP15/barrier event, sentinels intact",
       f"steps {r2['steps']} writes {[hex(x) for x in r2['writes']]}")
    # static ABI write scan over INSTRUCTION words only: w0..w96 (the TAIL data
    # word w97 and the 7 pool words w98..w104 are data, not instructions)
    bad_regs = []
    for i, w in enumerate(W[:97]):
        rd = writes_rd(w)
        if rd is not None and rd in (4, 5, 6, 7, 8, 9, 10, 11, 13, 14):
            bad_regs.append((i, hex(w), rd))
    ck(bad_regs == [], "39 static AAPCS scan: no write to r4-r11/sp/lr in the program words",
       str(bad_regs[:4]))
    ck(W.count(0xF10C00C0) == 1 and W.count(0xE121F002) == 1, "40 IRQ/FIQ masked once, CPSR restored once")

    # ---- Failure-F107 read-mutants on MY emulator (patch = bit-field, own) ----
    def patch_ls_offset(w, new_off):
        return (w & ~0xFFF) | new_off

    def patch_dp_rn(w, new_rn):
        return (w & ~(0xF << 16)) | (new_rn << 16)

    def patch_dp_rm(w, new_rm):
        return (w & ~0xF) | new_rm

    def patch_dp_imm(w, new_val):
        return (w & ~0xFFF) | enc_imm(new_val)

    def run_prop(words, arg0, prop):
        r = my_run(words, arg0, 0x160, my_page())
        return prop(r)

    # bound-base mutant (the required ADDRESS/BASE mutant): add r3,r1,#0x160 -> r2 base
    m = list(W); m[18] = patch_dp_rn(W[18], 2)
    ck(run_prop(W, 0xFF00, lambda r: r["flat"][0x24 // 4] == 0xE0 and r["l1_writes"] == 0)
       and not run_prop(m, 0xFF00, lambda r: r["flat"][0x24 // 4] == 0xE0 and r["l1_writes"] == 0),
       "41 F107 address/base mutant: bound base r1->r2 (real refuses 0xFF00, mutant does not)")
    # bound addend mutant: 0x160 -> 0x164 refuses in-range 0xFEA0
    m = list(W); m[18] = patch_dp_imm(W[18], 0x164)
    ck(run_prop(W, 0xFEA0, lambda r: r["flat"][0x24 // 4] == 1)
       and not run_prop(m, 0xFEA0, lambda r: r["flat"][0x24 // 4] == 1),
       "42 F107 mutant: bound addend 0x160->0x164 bites on 0xFEA0")
    # mode load offset mutant: [r12,#4]->[r12,#8]
    m = list(W); m[12] = patch_ls_offset(W[12], 0x08)
    ck(run_prop(W, 0x160, lambda r: r["flat"][0x24 // 4] == 1)
       and not run_prop(m, 0x160, lambda r: r["flat"][0x24 // 4] == 1),
       "43 F107 mutant: mode load offset bites")
    # counter load offset mutant: [r12,#0x20]->[r12,#0x1C] breaks n==1 and n==2
    m = list(W); m[3] = patch_ls_offset(W[3], 0x1C)
    real_n1 = my_run(W, 0x160, 0x160, my_page()); mut_n1 = my_run(m, 0x160, 0x160, my_page())
    real_n2 = my_run(W, 0x160, 0x160, my_page(), n=2); mut_n2 = my_run(m, 0x160, 0x160, my_page(), n=2)
    ck(real_n1["flat"][0x24 // 4] == 1 and real_n2["steps"] < 20
       and not (mut_n1["flat"][0x24 // 4] == 1 and mut_n2["steps"] < 20),
       "44 F107 mutant: counter load offset bites (n==1 completes and n==2 no-ops only on real)")
    # arg0 source offset mutant: copy source [r12,#8]->[r12,#0xC] (arg1)
    src_i = [i for i in range(li - 6, li) if W[i] == 0xE59C1008][-1]
    m = list(W); m[src_i] = patch_ls_offset(W[src_i], 0x0C)
    ok_r, _ = my_canary(W, 0x4EA0); ok_m, _ = my_canary(m, 0x4EA0)
    ck(ok_r and not ok_m, "45 F107 mutant: arg0 source offset [r12,#8]->[r12,#0xC] bites")
    # loop compare register mutant: cmp r1,r3 -> r2
    m = list(W); m[li] = patch_dp_rm(W[li], 2)
    ok_r, _ = my_canary(W, 0x160); ok_m, _ = my_canary(m, 0x160)
    ck(ok_r and not ok_m, "46 F107 mutant: loop compare register r3->r2 bites")
    # loop end addend mutant: 0x160->0x164 over-copies
    m = list(W); m[li - 2] = patch_dp_imm(W[li - 2], 0x164)
    rr = my_run(W, 0x160, 0x160, my_page()); rm_ = my_run(m, 0x160, 0x160, my_page())
    dest_r = [x for x in rr["writes"] if OUT + 0x40 <= x <= OUT + OUT_LEN]
    dest_m = [x for x in rm_["writes"] if OUT + 0x40 <= x <= OUT + OUT_LEN]
    ck(rr["abort"] is None and len(dest_r) == 88 and not (rm_["abort"] is None and len(dest_m) == 88),
       "47 F107 mutant: loop end addend 0x160->0x164 bites (over-copy/abort)")
    # loop-back target mutant: back-branch -> rdone (one word)
    m = list(W)
    back_off = ((rdone_i - (li + 5) - 2) & 0xFFFFFF)
    m[li + 5] = (0xE << 28) | (5 << 24) | back_off
    want_sum = (sum(my_page()[0x160 + 4 * i] for i in range(88)) & 0xFFFFFFFF)
    ck(run_prop(W, 0x160, lambda r: r["flat"][0x2C // 4] == want_sum)
       and not run_prop(m, 0x160, lambda r: r["flat"][0x2C // 4] == want_sum),
       "48 F107 mutant: loop-back target bites")

    # ---- analyst re-runs (reproduction) ----
    rb = subprocess.run([sys.executable, "-I", BUILDER], capture_output=True, text=True)
    ck(rb.returncode == 0 and "21/21" in rb.stdout, "49 analyst builder re-run: 21/21 exit 0")
    rg = subprocess.run([sys.executable, "-I", os.path.join(REPO, "scripts/disassembly/t326_pa0_tail_gates2.py")],
                        capture_output=True, text=True)
    ck(rg.returncode == 0 and "159 checks, 0 FAIL" in rg.stdout, "50 analyst gates re-run: 159/159 exit 0")
    r306 = subprocess.run([sys.executable, "-I", os.path.join(REPO, "tests/t306-driver-safety.py")],
                          capture_output=True, text=True)
    m306 = re.search(r"T306 SUMMARY: (\d+)/(\d+)", r306.stdout)
    ck(r306.returncode == 0 and m306 and m306.group(1) == m306.group(2) == "145",
       "51 t306 driver-safety re-run: 145/145", m306.group(0) if m306 else "no summary")
    rctl = subprocess.run([sys.executable, "-I", os.path.join(REPO, "tests/t306-mutation-controls.py")],
                          capture_output=True, text=True)
    mctl = re.search(r"T306 CONTROLS: (\d+)/(\d+)", rctl.stdout)
    ck(rctl.returncode == 0 and mctl and mctl.group(1) == mctl.group(2) == "20",
       "52 t306 mutation controls re-run: 20/20 bite", mctl.group(0) if mctl else "no summary")
    rabi = subprocess.run([sys.executable, "-I", os.path.join(REPO, "tests/t300-abi-gates.py")],
                          capture_output=True, text=True)
    ck(rabi.returncode == 0 and "0 FAIL" in rabi.stdout, "53 t300 ABI gates re-run green")
    raud = subprocess.run([sys.executable, "-I", os.path.join(REPO, "tests/t289c-m4c-image-audit.py")],
                          capture_output=True, text=True)
    ck(raud.returncode == 0 and "0 FAIL" in raud.stdout, "54 t289c audit re-run green (pin-only, broken image)")

    # ---- driver: dry-run, default, --run, sentinel ----
    rp1 = subprocess.run([sys.executable, "-I", DRIVER, "--plan"], capture_output=True, text=True)
    rp2 = subprocess.run([sys.executable, "-I", DRIVER, "--plan"], capture_output=True, text=True)
    ck(rp1.returncode == 0 and rp1.stdout == rp2.stdout and "commands: 14793" in rp1.stdout
       and "VEHICLE ADEQUACY: PASS" in rp1.stdout,
       "55 --plan twice byte-identical, 14,793 commands, adequacy PASS")
    cnt = rp1.stdout.count("CMD op=")
    ck(cnt == 14793, "56 the --plan CMD line count is 14,793 (own count)", str(cnt))
    rd0 = subprocess.run([sys.executable, "-I", DRIVER], capture_output=True, text=True)
    ck(rd0.returncode == 0 and rd0.stdout == rp1.stdout, "57 the default mode sends nothing (= --plan)")
    rr = subprocess.run([sys.executable, "-I", DRIVER, "--run", "--i-understand-this-is-owner-gated"],
                        capture_output=True, text=True)
    ck(rr.returncode == 2 and "REFUSED" in rr.stdout and "no USB device opened" in rr.stdout,
       "58 --run with flag: rc 2, no USB (SESSION_APPROVED gate)", f"rc {rr.returncode}")
    rr = subprocess.run([sys.executable, "-I", DRIVER, "--run"], capture_output=True, text=True)
    ck(rr.returncode == 2 and "REFUSED" in rr.stdout,
       "58b --run no flag: rc 2 at the argument gate (never reaches run_live/USB)", f"rc {rr.returncode}")
    src = open(DRIVER).read()
    ri = src.find("def run_live(mod):")
    ck(0 <= src.find("if not SESSION_APPROVED:", ri) < src.find("mod._load_writer()", ri) < src.find("mod.Link(", ri)
       and "SESSION_APPROVED = False" in src,
       "59 source order: SESSION_APPROVED refusal precedes _load_writer/Link")
    ck('OUT_TXT = "firmware/extracted/' in src, "60 the capture path is the git-ignored firmware/extracted/ tree")
    # sentinel: own formula check + the driver's stub demo (re-run)
    sw = drv.sentinel_words(0x160, 0x160)
    ck(len(sw) == 88 and len(set(sw)) == 88 and all(w != 0 for w in sw)
       and sw[0] == (0x5EED0000 | 0x160) and sw[-1] == (0x5EED0000 | (0x160 + 4 * 87)),
       "61 the sentinel pattern is 88 distinct nonzero round-derived words")
    stub = drv.StubIO(tool)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        drv._brn_guard(tool, stub)
        gs = {"at": stub.generation()}
        rc_s, recs_s = drv.execute_session(tool, stub, gs, emit=lambda *a, **k: None,
                                           installer=drv.install_broken)
    ck(rc_s == 1 and len(recs_s) == 0 and "NOTHING COPIED (ANOMALY)" in buf.getvalue(),
       "62 the broken image in the harness reports NOTHING COPIED (ANOMALY) at round 1")
    stub2 = drv.StubIO(tool)
    buf2 = io.StringIO()
    with contextlib.redirect_stdout(buf2):
        drv._brn_guard(tool, stub2)
        gs2 = {"at": stub2.generation()}
        with drv.SentinelPrestate(tool):
            rec2 = drv._round(tool, stub2, 1, 0x160, 0x160, gs2, emit=lambda *a, **k: None)
    ck(rec2 is not None and "NOTHING COPIED" not in buf2.getvalue() and rec2["sentinels_matched"] < 88,
       "63 the corrected image overwrites the sentinel (no false NOTHING COPIED)",
       f"sentinels {rec2['sentinels_matched']}/88" if rec2 else "no record")

    # ---- stale t325 pin adjudication evidence ----
    r325 = subprocess.run([sys.executable, "-I", T325], capture_output=True, text=True)
    ck(r325.returncode == 1 and "FAIL A pin scripts/disassembly/t323_pa0_tail_probe.py" in r325.stdout,
       "64 tests/t325-validation.py is red on the old driver pin (by design; adjudicated in the report)",
       f"rc {r325.returncode}")

    print(f"\nT329 VALIDATION: {'PASS' if not FAILS else 'FAIL'} -- {N} checks, {len(FAILS)} FAIL")
    for f in FAILS:
        print(f"  FAILED: {f}")
    return 0 if not FAILS else 1


if __name__ == "__main__":
    sys.exit(main())
