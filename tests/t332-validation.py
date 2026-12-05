#!/usr/bin/env python3
"""T-332 (XHF-558) independent validation of T-331 @ 6a64394.

Static, emulator-only, read-only, no USB.  The T-331 report is the CLAIM LIST,
never evidence: the bound is re-decoded by hand, the ARM flags are recomputed
by a fresh implementation, capstone is a second decoder, and the image bytes
are EXECUTED on this validator's OWN A32 interpreter (Quad below, written
from the A32 encodings, not copied from t289_cprime_image.Machine or from
the gates) with its OWN canary-page formula and its OWN bit-field mutants.
The analyst's scripts (gates, driver) are re-run / imported as artifacts
under test, not as oracles.  The tool's memread_sweep is used only as a
secondary cross-check after my own exact-data comparison.

Exit: 0 all checks pass; 1 a check fails; 2 a pin is missing/mismatched
(fail closed, no verdict).
"""
import contextlib
import hashlib
import importlib.util
import io
import os
import struct
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(REPO, "tools/h12/sidc-payload.py")
DRIVER = os.path.join(REPO, "scripts/disassembly/t323_pa0_tail_probe.py")
BUILDER = os.path.join(REPO, "scripts/disassembly/t326_m4c2_image.py")
GATES = os.path.join(REPO, "scripts/disassembly/t326_pa0_tail_gates2.py")
REPORT = os.path.join(REPO, "research/disassembly/T-331-extension-delta.md")
T329 = os.path.join(REPO, "tests/t329-validation.py")

PINS = {
    "driver": ("13b912645b8e711bc4c2217fd5ec5525661c4904e08b77a2a9c7ed74c25b9957", DRIVER),
    "gates": ("cbabd76fda98d6ac00a42bd48b8dc729111badc3fd5408127256e7f58982a5db", GATES),
    "builder": ("47f8661007541a8c9bdd9b60a46ee34bac71fae4a0aca3aaddc7da60bcc5aad8", BUILDER),
    "tool": ("5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3", TOOL),
    "report": ("36d46027e2474012524137d237068699d24272e3833a0f1a0013e21e0900354c", REPORT),
    "t329": ("20477f23e68240ef137297a77c748ae096b14a7b493296e3f6ed63368cd2805c", T329),
    "image": ("80f4f0ac341848637ee1f62502af71987f572c07fa19ec0e2cb038c34afd29db", None),
    "broken": ("76a9fef7dc3115357c8a30cd69232c6cdf0dbb1d917f6f5d725c314e67df6c72", None),
}

A = 0x40E4EF10
OUT = 0x40E4EB00
OUT_LEN = 0x1A0
TTB = 0x3F004000
L2B = 0x3F006000
L1E = 0x3F006001
TTBR0V = 0x3F00404A
TTBCRV = 0x21
DACRV = 1
SEED = 0x5A5A0000
CPSR0 = 0x6000001F
RES_MAGIC = 0x52454144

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


def words_sha(words):
    return hashlib.sha256(b"".join(struct.pack("<I", w & 0xFFFFFFFF) for w in words)).hexdigest()


# ===========================================================================
# Hand decode (own, from the A32 encoding)
# ===========================================================================
def ror32(v, r):
    r &= 31
    return (((v >> r) | (v << (32 - r))) & 0xFFFFFFFF) if r else v & 0xFFFFFFFF


def imm_of(w):
    return ror32(w & 0xFF, ((w >> 8) & 0xF) * 2)


def enc_imm(value):
    """Own brute-force modified-immediate search."""
    for rot in range(16):
        for imm8 in range(256):
            if ror32(imm8, rot * 2) == value:
                return (rot << 8) | imm8
    raise ValueError(hex(value))


def ls(w):
    return dict(L=(w >> 20) & 1, P=(w >> 24) & 1, U=(w >> 23) & 1,
                Rn=(w >> 16) & 0xF, Rd=(w >> 12) & 0xF, off=w & 0xFFF)


def dp(w):
    return dict(opc=(w >> 21) & 0xF, S=(w >> 20) & 1, Rn=(w >> 16) & 0xF,
                Rd=(w >> 12) & 0xF, I=(w >> 25) & 1, Rm=w & 0xF)


def is_ls(w):
    return ((w >> 26) & 3) == 1


def b_target(addr, w):
    off = w & 0xFFFFFF
    if off & 0x800000:
        off -= 0x1000000
    return addr + 8 + 4 * off


def hand_bhi(a, b):
    """ARM CMP a,b then HI (C=1,Z=0): SUBS flags, C = a>=b unsigned, Z = a==b.
    N/V are irrelevant to HI.  Returns (taken, N, Z, C)."""
    d = (a - b) & 0xFFFFFFFF
    n, z, c = (d >> 31) & 1, int(d == 0), int(a >= b)
    return (bool(c and not z), n, z, c)


# ===========================================================================
# Quad: my own A32 interpreter over the S4 machine model
# ===========================================================================
class Fault(Exception):
    pass


class Quad:
    def __init__(self, words, page0, l1=None, l2=None, ttbr0=TTBR0V, ttbcr=TTBCRV, dacr=DACRV):
        self.words = [w & 0xFFFFFFFF for w in words]
        self.page0 = dict(page0)
        self.l1 = dict(l1 or {})
        self.l2 = dict(l2) if l2 is not None else {i: 0x5615 for i in range(16)}
        self.walk_l1 = dict(self.l1)          # table-walk view; DSB drains stores into it
        self.tlb = {}
        self.ttbr0, self.ttbcr, self.dacr = ttbr0, ttbcr, dacr
        self.r = [0] * 16
        self.cpsr = CPSR0
        self.mem = {A + 4 * i: w for i, w in enumerate(self.words)}
        self.writes = []
        self.events = []
        self.l1w = 0
        self.steps = 0
        self.tail = None
        self.abort = None
        self.pa_reads = []

    def _nz(self):
        return ((self.cpsr >> 31) & 1, (self.cpsr >> 30) & 1,
                (self.cpsr >> 29) & 1, (self.cpsr >> 28) & 1)

    def _setnz(self, n, z, c, v):
        self.cpsr = (self.cpsr & ~0xF0000000) | (n << 31) | (z << 30) | (c << 29) | (v << 28)

    def _cond(self, cnd):
        n, z, c, v = self._nz()
        return {0: z == 1, 1: z == 0, 2: c == 1, 3: c == 0, 4: n == 1, 5: n == 0,
                6: v == 1, 7: v == 0, 8: c == 1 and z == 0, 9: c == 0 or z == 1,
                10: n == v, 11: n != v, 12: z == 0 and n == v, 13: z == 1 or n != v,
                14: True}.get(cnd, False)

    @staticmethod
    def _subf(a, b):
        res = (a - b) & 0xFFFFFFFF
        return res, int(a >= b), int(((a ^ b) & (a ^ res) & 0x80000000) != 0)

    @staticmethod
    def _addf(a, b):
        full = a + b
        res = full & 0xFFFFFFFF
        return res, int(full > 0xFFFFFFFF), int(((~(a ^ b) & (a ^ res)) & 0x80000000) != 0)

    def read(self, va):
        if TTB <= va < TTB + 0x2000:
            return self.l1.get(va - TTB, 0)
        if L2B <= va < L2B + 0x400:
            return self.l2.get((va - L2B) // 4, 0)
        if (A <= va < A + 4 * len(self.words)) or (OUT <= va < OUT + OUT_LEN):
            return self.mem.get(va, 0)
        if 0 <= va < 0x10000:
            page = va & ~0xFFFF
            if page in self.tlb:
                pa = self.tlb[page] | (va & 0xFFFF)
                self.pa_reads.append(pa)
                if pa not in self.page0:
                    raise Fault(f"tlb fault PA {pa:#x}")
                return self.page0[pa]
            if self.walk_l1.get(0, 0) != L1E:
                raise Fault(f"walk L1[0]={self.walk_l1.get(0, 0):#x}")
            if self.l2.get((va >> 16) & 0xF, 0) != 0x5615:
                raise Fault("walk L2 not the PA-0 page")
            pa = va & 0xFFFF
            self.pa_reads.append(pa)
            if pa not in self.page0:
                raise Fault(f"walk fault PA {pa:#x}")
            self.tlb[page] = 0
            return self.page0[pa]
        raise Fault(f"unmapped read {va:#x}")

    def write(self, va, val):
        val &= 0xFFFFFFFF
        self.writes.append(va)
        if (OUT <= va < OUT + OUT_LEN) or (A <= va < A + 4 * len(self.words)):
            self.mem[va] = val
            return
        if 0x3F000000 <= va < 0x3F010000:
            if TTB <= va < TTB + 0x2000:
                self.l1[va - TTB] = val
                if va == TTB:
                    self.l1w += 1
                    self.events.append(f"L1[0]<={val:#010x}")
            elif L2B <= va < L2B + 0x400:
                self.l2[(va - L2B) // 4] = val
            return
        if 0 <= va < 0x10000:
            raise Fault(f"write fault PA-0 VA {va:#x}")
        raise Fault(f"unmapped write {va:#x}")

    def run(self, max_steps=8000):
        pc = A
        try:
            while True:
                self.steps += 1
                if self.steps > max_steps:
                    raise Fault("step budget (hang shape)")
                if not (A <= pc < A + 4 * len(self.words)):
                    raise Fault(f"pc out of image {pc:#x}")
                w = self.words[(pc - A) // 4]
                if w == 0xE320F000:
                    pc += 4
                    continue
                if w == 0xF10C00C0:
                    self.cpsr |= 0xC0
                    self.events.append("cpsid")
                    pc += 4
                    continue
                if w == 0xF57FF04F:
                    self.walk_l1 = dict(self.l1)
                    self.events.append("dsb")
                    pc += 4
                    continue
                if w == 0xF57FF06F:
                    self.events.append("isb")
                    pc += 4
                    continue
                if w == 0xE59FF000:
                    self.tail = self.read(pc + 8)
                    self.events.append(f"tail->{self.tail:#010x}")
                    return
                if (w & 0x0FFF0FFF) == 0x010F0000:
                    self.r[(w >> 12) & 0xF] = self.cpsr
                    pc += 4
                    continue
                if (w & 0x0FF0F000) == 0x0120F000:
                    v = self.r[w & 0xF]
                    self.cpsr = (self.cpsr & ~0xFF) | (v & 0xFF)
                    self.events.append("msr")
                    pc += 4
                    continue
                if (w & 0x0FF00000) == 0x03000000:
                    self.r[(w >> 12) & 0xF] = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
                    pc += 4
                    continue
                if not self._cond((w >> 28) & 0xF):
                    pc += 4
                    continue
                if ((w >> 25) & 7) == 5:
                    pc = b_target(pc, w)
                    continue
                if ((w >> 26) & 3) == 1:
                    f = ls(w)
                    base = (pc + 8) if f["Rn"] == 15 else self.r[f["Rn"]]
                    off = f["off"] if f["U"] else -f["off"]
                    if f["P"]:
                        addr = (base + off) & 0xFFFFFFFF
                    else:
                        addr = base & 0xFFFFFFFF
                    if f["L"]:
                        val = self.read(addr)
                        if f["Rd"] == 15:
                            pc = val
                        else:
                            self.r[f["Rd"]] = val
                            pc += 4
                    else:
                        self.write(addr, self.r[f["Rd"]])
                        pc += 4
                    if not f["P"]:
                        self.r[f["Rn"]] = (base + off) & 0xFFFFFFFF
                    continue
                if ((w >> 24) & 0xF) == 0xE and (w & 0x10):
                    L = (w >> 20) & 1
                    key = ((w >> 21) & 7, (w >> 16) & 0xF, w & 0xF, (w >> 5) & 7)
                    rd = (w >> 12) & 0xF
                    if L:
                        if key == (0, 2, 0, 0):
                            self.r[rd] = self.ttbr0
                        elif key == (0, 2, 0, 2):
                            self.r[rd] = self.ttbcr
                        elif key == (0, 3, 0, 0):
                            self.r[rd] = self.dacr
                        else:
                            raise Fault(f"unhandled MRC {key} at {pc:#x}")
                    else:
                        if key == (0, 8, 7, 1):
                            self.tlb.pop(self.r[rd] & ~0xFFFF, None)
                        elif key == (0, 7, 11, 1):
                            self.events.append("dccmvau")
                        else:
                            raise Fault(f"unhandled MCR {key} at {pc:#x}")
                    pc += 4
                    continue
                if ((w >> 26) & 3) == 0:
                    f = dp(w)
                    rn_val = (pc + 8) if f["Rn"] == 15 else self.r[f["Rn"]]
                    operand = imm_of(w) if f["I"] else self.r[f["Rm"]]
                    if f["opc"] == 0xD:      # MOV
                        res = operand & 0xFFFFFFFF
                        if f["S"]:
                            n_, z_, c_, v_ = self._nz()
                            self._setnz((res >> 31) & 1, int(res == 0), c_, v_)
                        self.r[f["Rd"]] = res
                    elif f["opc"] == 0x4:    # ADD
                        res, cy, ov = self._addf(rn_val, operand)
                        if f["S"]:
                            self._setnz((res >> 31) & 1, int(res == 0), cy, ov)
                        self.r[f["Rd"]] = res
                    elif f["opc"] == 0x2:    # SUB
                        res, cy, ov = self._subf(rn_val, operand)
                        if f["S"]:
                            self._setnz((res >> 31) & 1, int(res == 0), cy, ov)
                        self.r[f["Rd"]] = res
                    elif f["opc"] == 0xA:    # CMP
                        res, cy, ov = self._subf(rn_val, operand)
                        self._setnz((res >> 31) & 1, int(res == 0), cy, ov)
                    else:
                        raise Fault(f"DP opc {f['opc']:#x} at {pc:#x} w {w:#010x}")
                    pc += 4
                    continue
                raise Fault(f"unhandled word {w:#010x} at {pc:#x}")
        except Fault as exc:
            self.abort = str(exc)


SENT = {4: 0xC0DE0004, 5: 0xC0DE0005, 6: 0xC0DE0006, 7: 0xC0DE0007,
        8: 0xC0DE0008, 9: 0xC0DE0009, 10: 0xC0DE000A, 11: 0xC0DE000B,
        13: 0xD00D0000, 14: 0xE11E0000}


def qrun(words, arg0, arg1, page0, *, mode=4, n=1, l1=None, l2=None,
         ttbr0=TTBR0V, ttbcr=TTBCRV, dacr=DACRV):
    m = Quad(words, page0, l1=l1, l2=l2, ttbr0=ttbr0, ttbcr=ttbcr, dacr=dacr)
    pre = [0] * (OUT_LEN // 4)
    pre[0x00 // 4] = 0x52455100
    pre[0x04 // 4] = mode & 0xFFFFFFFF
    pre[0x08 // 4] = arg0 & 0xFFFFFFFF
    pre[0x0C // 4] = arg1 & 0xFFFFFFFF
    pre[0x14 // 4] = (4 + arg0 + arg1 + 0x5A5A5A5A) & 0xFFFFFFFF
    pre[0x20 // 4] = (SEED + (0 if n == 1 else n - 1)) & 0xFFFFFFFF
    for i, wv in enumerate(pre):
        m.mem[OUT + 4 * i] = wv
    m.r[0] = 0x40E50000
    m.r[1] = 0x40E62C70
    for r, v in SENT.items():
        m.r[r] = v
    m.run()
    flat = [m.mem.get(OUT + 4 * i, 0) for i in range(OUT_LEN // 4)]
    return dict(m=m, flat=flat, data=flat[0x40 // 4:0x40 // 4 + 88],
                abort=m.abort, steps=m.steps, writes=list(m.writes),
                l1w=m.l1w, l1=dict(m.l1), tail=m.tail,
                sent_ok=all(m.r[r] == v for r, v in SENT.items()),
                pa_reads=list(m.pa_reads), events=list(m.events))


def qpage():
    """OWN formula: (pa * 0x9E3779B1 + 0x1234567) mod 2^32 -- odd multiplier,
    injective over the page, never zero-checked by the test itself."""
    return {pa: (pa * 0x9E3779B1 + 0x01234567) & 0xFFFFFFFF
            for pa in range(0, 0x10000, 4)}


def qcanary(words, arg0, arg1=0x160, pa3c=0, decoy=True):
    page = qpage()
    page[0x3C] = pa3c & 0xFFFFFFFF
    want = [page[arg0 + 4 * i] for i in range(arg1 // 4)]
    mk = {0: 0xC0DE0001, (arg1 // 4) // 2: 0xC0DE0002, arg1 // 4 - 1: 0xC0DE0003}
    for i, v in mk.items():
        page[arg0 + 4 * i] = v
        want[i] = v
    if decoy:
        page[arg0 + arg1] = 0xDEAD0000
    r = qrun(words, arg0, arg1, page)
    dest = [va for va in r["writes"] if OUT + 0x40 <= va < OUT + 0x40 + arg1]
    past = [va for va in r["writes"] if OUT + 0x40 + arg1 <= va <= OUT + OUT_LEN]
    ok = (r["abort"] is None and r["data"] == want
          and dest == [OUT + 0x40 + 4 * i for i in range(arg1 // 4)] and not past
          and r["flat"][0x28 // 4] == 88
          and r["flat"][0x2C // 4] == (sum(want) & 0xFFFFFFFF)
          and r["flat"][0x24 // 4] == 1 and r["l1w"] == 2 and r["l1"].get(0, 0) == 0
          and r["flat"][0x3C // 4] == 0 and r["sent_ok"]
          and all(pa < 0x10000 for pa in r["pa_reads"])
          and all(w != 0xDEAD0000 for w in r["data"]))
    return ok, dict(copied=sum(1 for a, b in zip(r["data"], want) if a == b),
                    dest=len(dest), past=len(past), abort=r["abort"],
                    sumv=r["flat"][0x2C // 4], data=r["data"], want=want, r=r)


def accepted(r):
    return (r["abort"] is None and r["flat"][0x24 // 4] == 1
            and r["flat"][0x28 // 4] == 88 and r["l1w"] == 2 and r["l1"].get(0, 0) == 0)


def refused_e0(r):
    return (r["abort"] is None and r["flat"][0x24 // 4] == 0xE0
            and r["l1w"] == 0 and r["flat"][0x28 // 4] == 0 and r["sent_ok"])


def main():
    print("# T-332 independent validation of T-331 (own emulator/decoder, no USB)")
    for key in ("driver", "gates", "builder", "tool", "report", "t329"):
        want, path = PINS[key]
        if not os.path.exists(path):
            print(f"pin missing {key}: {path}")
            return 2
        got = sha_file(path)
        if got != want:
            print(f"pin mismatch {key}: {got} != {want}")
            return 2
    ck(True, "P0 pins: driver/gates/builder/tool/report/t329 match the sealed pins")

    tool = load("sidc_t332", TOOL)
    tool.use_memread_layout_b()
    bld = load("t326_t332", BUILDER)
    drv = load("t323_t332", DRIVER)
    tool_b = load("sidc_t332_broken", TOOL)
    tool_b.use_m4c_image()
    bld.install(tool)   # the tool's mode-4 sweep branch (M4CREAD) for the cross-check
    W = list(bld.WORDS)
    broken = list(tool_b.MR4C_IMAGE_WORDS)
    ck(words_sha(W) == PINS["image"][0] and len(W) == 105,
       "P1 the builder image is 105 words hashing to 80f4f0ac..", words_sha(W)[:16] + "..")
    ck(words_sha(broken) == PINS["broken"][0] and len(broken) == 107,
       "P2 the pinned broken m4c re-hashes (107 words, 76a9fef7..)")

    # ---- Claim 1: the corrected grid (own arithmetic) ----
    ck(0x10000 - 0x5000 == 0xB000 == 45056 and 45056 == 128 * 0x160,
       "1 the span arithmetic: 0x10000-0x5000 == 0xB000 == 45,056 == 128 x 0x160")
    grid = [(0x5000 + k * 0x160, 0x160) for k in range(128)]
    ck(grid[0] == (0x5000, 0x160) and grid[32] == (0x7C00, 0x160) and grid[-1] == (0xFEA0, 0x160),
       "2 own grid: first (0x5000,0x160), round 33 (0x7C00,0x160), last (0xFEA0,0x160)")
    ck(list(drv.HI_CHUNKS) == grid and drv.HI_START == 0x5000 and drv.HI_END == 0x10000
       and drv.HI_ROUNDS == 128,
       "3 the driver's HI_CHUNKS is exactly the own grid")
    seen = set()
    for a0, a1 in grid:
        seen.update(range(a0, a0 + a1))
    ck(seen == set(range(0x5000, 0x10000)) and grid[-1][0] + grid[-1][1] == 0x10000,
       "4 own tiling: union exactly [0x5000,0x10000), last round ends AT 0x10000, no gap/overlap")

    # ---- Claim 2: the bound words, hand flags, capstone ----
    ck(W[17] == 0xE3A00801 and imm_of(W[17]) == 0x10000 and ((W[17] >> 12) & 0xF) == 0,
       "5 w17 by own decode: mov r0,#0x10000", f"{W[17]:#010x}")
    f18 = dp(W[18])
    ck(f18["opc"] == 4 and f18["Rn"] == 1 and f18["Rd"] == 3 and imm_of(W[18]) == 0x160
       and ((W[18] >> 26) & 3) == 0 and f18["I"] == 1,
       "6 w18 by own decode: add r3,r1,#0x160 (base r1 = arg0, fixed addend 0x160)",
       f"{W[18]:#010x}")
    f19 = dp(W[19])
    ck(f19["opc"] == 0xA and f19["Rn"] == 3 and (W[19] & 0xF) == 0 and f19["I"] == 0,
       "7 w19 by own decode: cmp r3,r0", f"{W[19]:#010x}")
    ck(((W[20] >> 28) & 0xF) == 0x8 and ((W[20] >> 25) & 7) == 5,
       "8 w20 by own decode: branch with cond 0x8 (HI)", f"{W[20]:#010x}")
    store_idx = [i for i, w in enumerate(W) if is_ls(w) and ls(w)["L"] == 0
                 and ls(w)["Rn"] == 12 and ls(w)["Rd"] == 2 and ls(w)["off"] == 0x24]
    ck(len(store_idx) == 2 and b_target(A + 4 * 20, W[20]) == A + 4 * store_idx[1],
       "9 w20's target recomputes (own arithmetic) to the refusal store (2nd RES_STATE store)",
       f"target {b_target(A + 4 * 20, W[20]):#x} store w{store_idx[1] if len(store_idx) > 1 else '?'}")
    ck(hand_bhi(0x10000, 0x10000) == (False, 0, 1, 1),
       "10 hand flags at equality: (taken,N,Z,C)=(False,0,1,1) -- bhi NOT taken, the read proceeds")
    ck(hand_bhi(0x10010, 0x10000)[0] and hand_bhi(0x10060, 0x10000)[0]
       and not hand_bhi(0xFFFF, 0x10000)[0],
       "11 hand flags past the grid: FEB0-end 0x10010 -> bhi taken; below-bound -> not taken")
    try:
        import capstone
        md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        txt = []
        for i, w in enumerate(W[:-7]):
            ins = list(md.disasm(struct.pack("<I", w), A + 4 * i))
            txt.append(ins[0].mnemonic + " " + ins[0].op_str if ins else "???")
        ck(txt[17] == "mov r0, #0x10000" and txt[18] == "add r3, r1, #0x160"
           and txt[19] == "cmp r3, r0" and txt[20].startswith("bhi") and "0x40e4f078" in txt[20],
           "12 capstone (second decoder) agrees: mov/add/cmp/bhi 0x40e4f078",
           f"{txt[17]} | {txt[18]} | {txt[19]} | {txt[20]}")
        ck(all(not t.startswith("???") for t in txt),
           "13 capstone decodes every program word (no ???)")
    except ImportError:
        ck(False, "12 capstone missing (fail closed)")

    # ---- Claim 2 (execution): equality copies, past-grid refused, decoy unread ----
    page = qpage()
    ck(all(v != 0 for v in page.values()) and len(set(page.values())) == len(page),
       "14 own canary page: every word nonzero and distinct (odd-multiplier formula)")
    ok, d = qcanary(W, 0xFEA0)
    ck(ok, "15 THE EQUALITY CASE on my emulator: [0xFEA0,0x10000) copies 88/88 in order, "
           "sum/count/restore, no write at/past OUT+0x1A0, no PA read >= 0x10000, decoy unread",
       f"copied {d['copied']}/88 dest {d['dest']} past {d['past']} abort {d['abort']}")
    bad = []
    for a0 in (0xFEB0, 0xFF00, 0x10000):
        r = qrun(W, a0, 0x160, dict(page))
        if not refused_e0(r):
            bad.append((hex(a0), hex(r["flat"][0x24 // 4]), r["l1w"], r["abort"]))
    ck(not bad, "16 past-grid starts 0xFEB0/0xFF00/0x10000 REFUSED on my emulator: state 0xE0, "
                "l1_writes 0, RES_COUNT 0, sentinels intact, no abort", str(bad))
    okb, db = qcanary(broken, 0xFEA0)
    ck(not okb and db["copied"] == 0 and db["dest"] == 0,
       "17 the pinned broken m4c at the equality window: 0/88 on my emulator (negative control)")
    # decoy PA 0x10000 present in the page model: must not be read
    page_dec = dict(page)
    page_dec[0x10000] = 0xDEAD1000
    r = qrun(W, 0xFEA0, 0x160, page_dec)
    ck(r["abort"] is None and 0xDEAD1000 not in r["data"] and 0x10000 not in r["pa_reads"],
       "18 a PA-0x10000 decoy word is NOT read by the equality round (pa_reads has no 0x10000)")
    # boundary precision: 0xFEA0 accepted, 0xFEA4 (one word past) refused
    ra = qrun(W, 0xFEA0, 0x160, dict(page))
    rb = qrun(W, 0xFEA4, 0x160, dict(page))
    ck(accepted(ra) and refused_e0(rb),
       "19 boundary precision on my emulator: 0xFEA0 accepted, 0xFEA4 (one word past) refused 0xE0")

    # ---- Claim 3/N: 128-round S4 sweep on my emulator ----
    ok_rounds = 0
    seen = set()
    datas = {}
    for arg0, arg1 in grid:
        r = qrun(W, arg0, arg1, dict(page))
        want = [page[arg0 + 4 * i] for i in range(88)]
        good = (r["abort"] is None and r["flat"][0x24 // 4] == 1
                and r["flat"][0x28 // 4] == 88
                and r["flat"][0x2C // 4] == (sum(want) & 0xFFFFFFFF)
                and r["flat"][0x30 // 4] == RES_MAGIC
                and r["flat"][0x34 // 4] == 0 and r["flat"][0x38 // 4] == CPSR0
                and r["flat"][0x3C // 4] == 0 and r["l1w"] == 2 and r["l1"].get(0, 0) == 0
                and r["data"] == want and r["sent_ok"]
                and all(va == TTB or OUT <= va < OUT + OUT_LEN for va in r["writes"]))
        state = (r["flat"][0x18 // 4], r["flat"][0x1C // 4], r["flat"][0x20 // 4],
                 r["flat"][0x24 // 4])
        blocks = [r["flat"][4 * i:4 * i + 4] for i in range(tool.MR_OUT_BLOCKS)]
        try:
            sweep = tool.memread_sweep(state, blocks, 1, 4, arg0, arg1)
            sweep_ok = sweep["label"] == "PASS"
        except Exception:
            sweep_ok = False
        if good and sweep_ok:
            ok_rounds += 1
            datas[arg0] = r["data"]
            seen.update(range(arg0, arg0 + arg1))
        else:
            ck(False, f"20 S4 round {arg0:#06x} on my emulator",
               f"good={good} sweep_ok={sweep_ok} abort={r['abort']}")
    ck(ok_rounds == 128, "20 all 128 extension requests on MY emulator: exact copy, sums, "
                          "L1[0] restore, in-window writes, tool sweep PASS", f"{ok_rounds}/128")
    ck(seen == set(range(0x5000, 0x10000)),
       "21 the emulated copies cover exactly [0x5000,0x10000) (own byte-set)")
    ck(datas.get(0x5000) and datas[0x5000][0] == page[0x5000]
       and datas.get(0xFEA0) and datas[0xFEA0][0] == page[0xFEA0]
       and datas[0xFEA0][-1] == page[0xFFFC],
       "22 first/last words: PA 0x5000 first, PA 0xFEA0 first and PA 0xFFFC last (own page)")
    r2 = qrun(W, 0xFEA0, 0x160, dict(page), n=2)
    allowed = {OUT + 0x18, OUT + 0x1C, OUT + 0x20}
    banned = [e for e in r2["events"] if e in ("dsb", "cpsid", "msr") or e.startswith("L1")]
    ck(r2["abort"] is None and r2["steps"] < 20 and r2["l1w"] == 0
       and set(r2["writes"]) <= allowed and r2["tail"] == 0x4005B90C and r2["sent_ok"]
       and r2["flat"][0x20 // 4] == (SEED + 2) & 0xFFFFFFFF and not banned,
       "23 n==2 no-op at the equality request on my emulator",
       f"steps {r2['steps']} writes {[hex(x) for x in r2['writes']]}")
    for nm, kw, code in (("mode=5", dict(mode=5), 0xE0), ("L1[0]!=0", dict(l1={0: 0x1D406}), 0xE3)):
        r = qrun(W, 0xFEA0, 0x160, dict(page), **kw)
        ck(r["flat"][0x24 // 4] == code and r["l1w"] == 0 and r["abort"] is None and r["sent_ok"],
           f"24 refusal {nm} reachable at 0xFEA0 on my emulator -> {code:#04x}")

    # ---- Claim 3/O: canary windows + loop mutants on my emulator ----
    for nm, a0 in (("[0x5000,0x5160)", 0x5000), ("[0x8000,0x8160)", 0x8000),
                   ("[0xDE00,0xDF60)", 0xDE00), ("[0xFEA0,0x10000)", 0xFEA0)):
        ok, d = qcanary(W, a0)
        ck(ok, f"25 canary {nm} 88/88 on MY emulator",
           f"copied {d['copied']}/88 dest {d['dest']} sum {d['sumv']:#010x} abort {d['abort']}")
    ok, d = qcanary(W, 0xFEA0)
    ck(d["data"][0] == 0xC0DE0001 and d["data"][44] == 0xC0DE0002 and d["data"][87] == 0xC0DE0003,
       "26 markers at data[0]/[44]/[87] in the equality window (own canary)")
    reload_words = list(bld.mutant_reload_words())
    ok, d = qcanary(reload_words, 0x5000)
    ck(not ok and d["copied"] == 0 and d["dest"] == 0,
       "27 the X113 reload mutant FAILS on my emulator at 0x5000 (0/88)",
       f"copied {d['copied']} dest {d['dest']} abort {d['abort']}")
    ec = list(W)
    li = next(i for i in range(len(W)) if W[i] == 0xE1510003)   # own find: cmp r1,r3
    ck(li == 61, "28 own scan finds the loop head cmp r1,r3 at w61", str(li))
    ec[li + 4] = (ec[li + 4] & ~(0xF << 12)) | (3 << 12)        # add r12,r12,r2 -> r3
    ok, d = qcanary(ec, 0x5000)
    ck(not ok and d["past"] >= 1 and d["abort"] is not None,
       "29 own end-corruption mutant (sum into r3) FAILS on my emulator",
       f"past {d['past']} abort {d['abort']} copied {d['copied']}")
    ok, d = qcanary(ec, 0xFEA0)
    ck(not ok, "30 the end-corruption mutant also FAILS at the equality window",
       f"past {d['past']} abort {d['abort']}")
    ok, d = qcanary(broken, 0x5000)
    ck(not ok and d["copied"] == 0, "31 the pinned broken m4c FAILS the extension canary (0/88)")
    ok, d = qcanary(W, 0x8000, pa3c=0x5000)
    ck(ok, "32 PA 0x3C=0x5000 does not change an extension copy on my emulator")

    # ---- Claim 3/P: the Failure-F107 read-mutants (ADDRESS/BASE gate) ----
    def patch_imm(w, new_val):
        return (w & ~0xFFF) | enc_imm(new_val)

    def patch_rn(w, new_rn):
        return (w & ~(0xF << 16)) | (new_rn << 16)

    def patch_off(w, new_off):
        return (w & ~0xFFF) | new_off

    def two(name, real_r, mut_r, prop):
        g, b = prop(real_r), prop(mut_r)
        ck(g is True and b is not True, f"33 F107 mutant {name} bites on my emulator",
           f"real={g} mutant={b}")

    m = list(W); m[18] = patch_imm(W[18], 0x164)
    two("bound addend 0x160->0x164", qrun(W, 0xFEA0, 0x160, dict(page)),
        qrun(m, 0xFEA0, 0x160, dict(page)), accepted)
    m = list(W); m[17] = patch_imm(W[17], 0xFF00)
    two("bound page 0x10000->0xFF00", qrun(W, 0xFEA0, 0x160, dict(page)),
        qrun(m, 0xFEA0, 0x160, dict(page)), accepted)
    m = list(W); m[18] = patch_rn(W[18], 2)   # THE address/base mutant: r1 -> r2
    two("bound base r1->r2 (ADDRESS/BASE)", qrun(W, 0xFEB0, 0x160, dict(page)),
        qrun(m, 0xFEB0, 0x160, dict(page)), refused_e0)
    arg0_loads = [i for i, w in enumerate(W) if is_ls(w) and ls(w)["L"] == 1
                  and ls(w)["Rn"] == 12 and ls(w)["off"] == 8]
    ck(arg0_loads == [13, 58], "34 own scan: [r12,#8] arg0 loads at w13 (bound) and w58 (copy)",
       str(arg0_loads))
    m = list(W); m[13] = patch_off(W[13], 0x0C)
    two("arg0 field w13 [r12,#8]->[r12,#0xC]", qrun(W, 0xFEB0, 0x160, dict(page)),
        qrun(m, 0xFEB0, 0x160, dict(page)), refused_e0)
    m = list(W); m[58] = patch_off(W[58], 0x0C)
    want_eq = [page[0xFEA0 + 4 * i] for i in range(88)]
    two("copy source w58 [r12,#8]->[r12,#0xC]", qrun(W, 0xFEA0, 0x160, dict(page)),
        qrun(m, 0xFEA0, 0x160, dict(page)),
        lambda r: r["abort"] is None and r["data"] == want_eq)
    ck(grid[-1][0] + grid[-1][1] == 0x10000 and grid[-2][0] + grid[-2][1] != 0x10000,
       "35 grid-end predicate: true on the real grid's last round, false on the second-to-last")

    # grid-guard mutants (driver as artifact under test)
    def raises_sysexit(fn):
        try:
            fn()
        except SystemExit as exc:
            return exc.code not in (0, None)
        return False

    ck(not raises_sysexit(lambda: drv.check_chunks(grid, 0x5000, 0x10000)),
       "36 the driver ACCEPTS the extension grid")
    for nm, badgrid in (("last round at 0xFEB0", grid[:-1] + [(0xFEB0, 0x160)]),
                        ("dropped round (gap)", grid[:5] + grid[6:]),
                        ("non-0x160 round", grid[:-1] + [(0xFEA0, 0x140)]),
                        ("start before 0x5000", [(0x4F00, 0x160)] + grid[1:])):
        ck(raises_sysexit(lambda bg=badgrid: drv.check_chunks(bg, 0x5000, 0x10000)),
           f"37 the driver REFUSES {nm}")
    ck(raises_sysexit(lambda: drv.check_chunks([(0xFF00, 0x160)], 0xFF00, 0x10160)),
       "38 the driver REFUSES a range whose end leaves the 64-KiB page")

    # ---- Claim 3/Q: dry runs (own counts, subprocess) ----
    def run_driver(*args):
        return subprocess.run([sys.executable, "-I", DRIVER, *args],
                              capture_output=True, text=True)

    r1 = run_driver("--plan", "--range", "hi")
    r2 = run_driver("--plan", "--range", "hi")
    ck(r1.returncode == 0 and r1.stdout == r2.stdout,
       "39 --plan --range hi byte-identical twice",
       f"sha {hashlib.sha256(r1.stdout.encode()).hexdigest()[:16]}..")
    cmdn = r1.stdout.count("CMD op=")
    ck(cmdn == 32643 == 3 + 128 * 255, "40 own CMD count of the hi plan is 32,643 (3 + 128x255)",
       str(cmdn))
    ck("ROUND 128" in r1.stdout and "arg0 0xfea0" in r1.stdout and "commands: 32643" in r1.stdout
       and "VEHICLE ADEQUACY: PASS" in r1.stdout and "T323 CAPTURE:" not in r1.stdout,
       "41 the hi plan completes 128/128, adequacy PASS, writes nothing")
    rl = run_driver("--plan")
    ck(rl.returncode == 0 and rl.stdout.count("CMD op=") == 14793
       and "ROUND 58" in rl.stdout and "EXCLUDED (it would read past 0x5000)" in rl.stdout,
       "42 the lo plan is unchanged: 14,793 commands (own count), Round 58, short round excluded")
    r0 = run_driver()
    ck(r0.returncode == 0 and r0.stdout == rl.stdout,
       "43 the default mode sends nothing (= --plan lo)")
    rr = run_driver("--run", "--range", "hi", "--i-understand-this-is-owner-gated")
    ck(rr.returncode == 2 and "REFUSED" in rr.stdout and "no USB device opened" in rr.stdout,
       "44 --run --range hi with flag: rc 2, no USB", f"rc {rr.returncode}")
    rn = run_driver("--run", "--range", "hi")
    ck(rn.returncode == 2 and "REFUSED" in rn.stdout, "45 --run --range hi without flag: rc 2")
    rr = run_driver("--run", "--i-understand-this-is-owner-gated")
    ck(rr.returncode == 2 and "REFUSED" in rr.stdout and "no USB device opened" in rr.stdout,
       "46 --run (lo) with flag: rc 2, no USB")
    # stub command count, own tally
    stub = drv.StubIO(tool)
    with contextlib.redirect_stdout(io.StringIO()):
        drv._brn_guard(tool, stub)
        gs = {"at": stub.generation()}
        rc_s, recs_s = drv.execute_session(tool, stub, gs, emit=lambda *a, **k: None,
                                           chunks=grid)
    ck(rc_s == 0 and len(recs_s) == 128 and len(stub.cmds) == 32643,
       "47 the stub session body: 128 rounds, 32,643 commands (own tally)",
       f"rc {rc_s} rounds {len(recs_s)} cmds {len(stub.cmds)}")

    # ---- Claim 3/R: renderer + sentinel (driver as artifact; own union as oracle) ----
    stub = drv.StubIO(tool)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        drv._brn_guard(tool, stub)
        gs = {"at": stub.generation()}
        rc_b, recs_b = drv.execute_session(tool, stub, gs, emit=lambda *a, **k: None,
                                           installer=drv.install_broken, chunks=grid)
    ck(rc_b == 1 and len(recs_b) == 0 and "NOTHING COPIED (ANOMALY)" in buf.getvalue()
       and "0x5000" in buf.getvalue(),
       "48 the broken image at the extension's first round is NOTHING COPIED (ANOMALY), "
       "never zeros (driver's stub)")
    stub2 = drv.StubIO(tool)
    buf2 = io.StringIO()
    with contextlib.redirect_stdout(buf2):
        drv._brn_guard(tool, stub2)
        gs2 = {"at": stub2.generation()}
        with drv.SentinelPrestate(tool):
            rec2 = drv._round(tool, stub2, 128, 0xFEA0, 0x160, gs2, emit=lambda *a, **k: None)
    ck(rec2 is not None and "NOTHING COPIED" not in buf2.getvalue() and rec2["sentinels_matched"] < 88,
       "49 the corrected image overwrites the sentinel at the equality round",
       f"sentinels {rec2['sentinels_matched'] if rec2 else '-'}/88")
    recs3 = recs_s
    blob = drv._render_readback(recs3, 0x5000, 0x10000)
    own = bytearray(0xB000)
    for rec in recs3:
        for i, w in enumerate(rec["data"]):
            struct.pack_into("<I", own, rec["arg0"] + 4 * i - 0x5000, w)
    ck(len(blob) == 45056 and blob == bytes(own),
       "50 the driver's 45,056-byte readback is exactly the tiling of the 128 records' "
       "data at their arg0 offsets (my own byte placement)", f"{len(blob)} B")
    stub_page = {pa: (0xB0B00000 | pa) & 0xFFFFFFFF for pa in range(0, 0x10000, 4)}
    ck(all(struct.unpack_from("<I", blob, pa - 0x5000)[0] == stub_page[pa]
           for pa in (0x5000, 0x8000, 0xDE00, 0xFEA0, 0xFFFC)),
       "51 readback words at PA 0x5000/0x8000/0xDE00/0xFEA0/0xFFFC equal the stub page "
       "(the stub's own page formula, recomputed here)")
    ck(drv._render_readback(recs3, 0x5000, 0x10000) == blob, "52 the renderer is deterministic")
    try:
        drv._render_readback(recs3[:-1], 0x5000, 0x10000)
        inc = False
    except ValueError:
        inc = True
    ck(inc, "53 a missing round is REFUSED (incomplete union)")
    r0d = dict(recs3[0])
    r0d["data"] = [(w + 1) & 0xFFFFFFFF for w in r0d["data"]]
    try:
        drv._render_readback(recs3 + [r0d], 0x5000, 0x10000)
        ov = False
    except ValueError:
        ov = True
    ck(ov, "54 a disagreeing duplicate is REFUSED (overlap must agree)")
    stub4 = drv.StubIO(tool)
    with contextlib.redirect_stdout(io.StringIO()):
        drv._brn_guard(tool, stub4)
        gs4 = {"at": stub4.generation()}
        rc4, recs4 = drv.execute_session(tool, stub4, gs4, emit=lambda *a, **k: None)
    blob_lo = drv._render_readback(recs4, drv.START, drv.END)
    ck(rc4 == 0 and len(recs4) == 58 and len(blob_lo) == 20128,
       "55 the lo renderer: 58 rounds -> the exact 20,128-byte union (overlap written once)",
       f"{len(blob_lo)} B")

    # ---- Claim 4: the driver delta (source as artifact) ----
    src = open(DRIVER).read()
    ck(drv.SESSION_APPROVED is False and drv.SESSION_APPROVAL_SCOPE is None,
       "56 SESSION_APPROVED is False and SESSION_APPROVAL_SCOPE is None (fail-closed)")
    ck(drv.RANGES["lo"]["out_bin"] is None and drv.RANGES["lo"]["out_txt"] == drv.OUT_TXT
       and drv.RANGES["hi"]["out_bin"] == "firmware/extracted/t326-pa0-readback-hi-<date>.bin"
       and drv.RANGES["hi"]["out_txt"] == "firmware/extracted/t326-pa0-tail-hi-<date>.txt",
       "57 the first union is immutable (lo out_bin None); hi writes its OWN new paths")
    ri = src.find("def run_live(mod")
    appr = src.find("if not SESSION_APPROVED:", ri)
    scope = src.find("SESSION_APPROVAL_SCOPE != sel", ri)
    ex = src.find("os.path.exists(p)", ri)
    ld = src.find("mod._load_writer()", ri)
    lk = src.find("mod.Link(", ri)
    ck(0 <= appr < scope < ex < ld < lk,
       "58 source order in run_live: approval -> scope -> overwrite refusal -> _load_writer/Link",
       f"{appr}<{scope}<{ex}<{ld}<{lk}")
    ck("--range" in src and "choices=tuple(RANGES)" in src and 'default="lo"' in src,
       "59 the --range selection is explicit with default lo")
    ck("check_extension()" in src and "HI_START != END" in src and "HI_END != HI_PAGE_LIMIT" in src,
       "60 check_extension enforces HI_START==END and HI_END==page limit")

    # ---- Claim 5: re-pins / stale suites ----
    r329 = subprocess.run([sys.executable, "-I", T329], capture_output=True, text=True)
    ck(r329.returncode == 2 and "pin mismatch gates:" in r329.stdout,
       "61 tests/t329-validation.py exits 2 at its (stale) gates pin, no side effect",
       r329.stdout.strip().splitlines()[0][:100] if r329.stdout else "")
    rg = subprocess.run([sys.executable, "-I", GATES], capture_output=True, text=True)
    ck(rg.returncode == 0 and "239 checks, 0 FAIL" in rg.stdout,
       "62 analyst gates re-run: 239/239 exit 0 (reproduction)",
       hashlib.sha256(rg.stdout.encode()).hexdigest()[:16] + "..")
    r306 = subprocess.run([sys.executable, "-I", os.path.join(REPO, "tests/t306-driver-safety.py")],
                          capture_output=True, text=True)
    import re
    m306 = re.search(r"T306 SUMMARY: (\d+)/(\d+)", r306.stdout)
    ck(r306.returncode == 0 and m306 and m306.group(1) == m306.group(2) == "145",
       "63 t306 suite re-run: 145/145", m306.group(0) if m306 else "no summary")
    rctl = subprocess.run([sys.executable, "-I", os.path.join(REPO, "tests/t306-mutation-controls.py")],
                          capture_output=True, text=True)
    mctl = re.search(r"T306 CONTROLS: (\d+)/(\d+)", rctl.stdout)
    ck(rctl.returncode == 0 and mctl and mctl.group(1) == mctl.group(2) == "20",
       "64 t306 mutation controls re-run: 20/20", mctl.group(0) if mctl else "no summary")

    print(f"\nT332 VALIDATION: {'PASS' if not FAILS else 'FAIL'} -- {N} checks, {len(FAILS)} FAIL")
    for f in FAILS:
        print(f"  FAILED: {f}")
    return 0 if not FAILS else 1


if __name__ == "__main__":
    sys.exit(main())
