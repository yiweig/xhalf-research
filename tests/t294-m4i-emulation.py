#!/usr/bin/env python3
"""T-294 S4: the instruction-level emulation of the m4i (the C'-invalidate variant).

The standing S4 mandate: every new or patched payload image is EXECUTED at its
live address, with the live entry registers and the request block, before any
live arm. This gate emulates the m4i's whole flow -- the saves, the seed gate
(the n==2 no-op), the mode/args gates, the TTBR0/TTBCR/DACR pre-checks, the
16-word L2 check, the L1[0]==0 precondition, the map (the builder's word + the
maintenance), THE SIX-LINE DCCIMVAC SWEEP (its exact VA sequence asserted), the
88-word PA-0 read through the modeled low page, the result slots, the verified
restore, and the tail -- for the session's actual request plus every refusal
path plus the planted-defect negative control.

Modeling (documented, deliberate):
  - the CP15 reads return the measured words (TTBR0 0x3F00404A, TTBCR 0x21,
    DACR 1); the CP15 writes are recorded as sequence-checked steps (the map's
    DCCMVAU/TLBIMVA and the sweep's DCCIMVACs) with the modeled table effects;
  - the low page is modeled as an identity VA->PA map while L1[0] holds the
    builder's word, with a canary PA-0 content so the read-back proves the
    translation path;
  - the mrs/msr pair is a modeled save/restore of the APSR.
"""
import importlib.util
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
N = 0
FAILS = []


def ck(ok, label, detail=""):
    global N
    N += 1
    if not ok:
        FAILS.append(label)
        print(f"FAIL {label} [{detail}]")
    else:
        print(f"ok   {label}")


spec = importlib.util.spec_from_file_location(
    "sidc", os.path.join(REPO, "tools", "h12", "sidc-payload.py"))
tool = importlib.util.module_from_spec(spec)
sys.modules["sidc"] = tool
spec.loader.exec_module(tool)
tool.use_memread_layout_b()
tool.use_m4i_image()

IMG = [int(w) & 0xFFFFFFFF for w in tool.MR4I_IMAGE_WORDS]
BASE = tool.MR_B_A_VA
OUT = tool.MR_OUT_VA
L1_TTB = 0x3F004000
L2_BASE = 0x3F006000
BUILDER = 0x3F006001


class Model:
    """The modeled machine for the m4i's flow."""

    def __init__(self, mode=4, arg0=0, arg1=0x160, seed=0x5A5A0000,
                 ttbr0=0x3F00404A, ttbcr=0x21, dacr=1, l1_0=0,
                 l2=None, pa0_word=lambda i: 0x5A5A0000 + i, img=None):
        w = img if img is not None else IMG
        self.img = w
        self.r = {i: 0 for i in range(13)}
        self.r[0] = 0x4185B700
        self.r[1] = 0x40E62C58
        self.r[12] = OUT
        self.flags = {"c": False, "z": False}
        self.mem = {}
        for off, val in ((0x00, tool.MR_REQ_MAGIC), (0x04, mode), (0x08, arg0),
                         (0x0C, arg1), (0x10, 0),
                         (0x14, tool.mr_request_check(mode, arg0, arg1)),
                         (0x20, seed), (0x24, 0)):
            self.mem[OUT + off] = val
        self.cp15 = {(2, 0, 0): ttbr0, (2, 0, 2): ttbcr, (3, 0, 0): dacr}
        self.l1 = {L1_TTB: l1_0}
        for i in range(16):
            self.mem[L2_BASE + 4 * i] = (l2[i] if l2 else 0x5615)
        self.pa0_word = pa0_word
        self.apsr = 0x1F0
        self.cpsid = False
        self.cp15_writes = []          # (kind, operand) in execution order
        self.stores = []                # (addr, val) outside the modeled tables
        self.steps = 0

    def read(self, addr):
        if addr in self.mem:
            return self.mem[addr]
        if addr == L1_TTB:
            return self.l1[L1_TTB]
        if OUT <= addr < OUT + tool.MR_OUT_LEN:
            return 0
        if BASE <= addr < BASE + len(self.img) * 4:
            return self.img[(addr - BASE) // 4]
        l1 = self.l1[L1_TTB]
        if l1 == BUILDER and 0 <= addr < 0x10000 and addr % 4 == 0:
            return self.pa0_word(addr // 4)
        return None

    def write(self, addr, val):
        if addr == L1_TTB:
            self.l1[L1_TTB] = val
            return True
        if OUT <= addr < OUT + tool.MR_OUT_LEN:
            self.mem[addr] = val
            self.stores.append((addr, val))
            return True
        return False

    def exit_kind(self):
        return ("done", self.r, self.stores, self.cp15_writes)


def run(m, max_steps=3000):
    w = m.img
    r = m.r
    flags = m.flags
    pc = 0
    end = len(w) - 5          # the pool begins at len-8; stop at the ldr pc
    while pc < end and m.steps < max_steps:
        m.steps += 1
        word = w[pc]
        cond = (word >> 28) & 0xF
        # ---- the unconditional extension space ----
        if cond == 0xF:
            if word == 0xF57FF04F or word == 0xF57FF06F:
                pc += 1                      # dsb / isb: modeled barrier
                continue
            if word == 0xF10C00C0:          # cpsid if -- the interrupt mask (capstone-verified)
                m.cpsid = True
                pc += 1
                continue
            return "fault", f"unmodelled 0xF-space word {word:#010x} at w{pc}", []
        # ---- the CP15 forms ----
        if (word & 0x0F000000) == 0x0E000000 and (word >> 24) == 0xEE:
            rd = (word >> 12) & 0xF
            crn = (word >> 16) & 0xF
            crm = word & 0xF
            op2 = (word >> 5) & 7
            mrc = (word >> 20) & 1
            if mrc:
                val = m.cp15.get((crn, crm, op2))
                if val is None:
                    return "fault", f"unmodelled MRC {word:#010x} at w{pc}", []
                r[rd] = val
            else:
                m.cp15_writes.append(((crn, crm, op2), r[rd]))
            pc += 1
            continue
        # ---- mrs / msr ----
        if (word & 0x0FFF0FFF) == 0x010F0000:     # mrs rd, apsr
            r[(word >> 12) & 0xF] = m.apsr
            pc += 1
            continue
        if (word & 0x0FFF0FF0) == 0x01210000:      # msr cpsr_c, rm
            m.apsr = r[word & 0xF]
            pc += 1
            continue
        if word == 0xE320F000:                    # nop
            pc += 1
            continue
        # ---- branches first (a branch word is never a pc form) ----
        if (word >> 25) & 7 == 5:
            off = word & 0xFFFFFF
            if off & 0x800000:
                off -= 1 << 24
            tgt = pc + 2 + off
            taken = {0xE: True}.get(cond)
            if taken is None:
                taken = {0x1: not flags["z"], 0x8: flags["c"] and not flags["z"],
                         0xA: flags["c"] and not flags["z"],
                         0x2: flags["c"], 0x0: flags["z"]}.get(cond)
            if taken is None:
                return "fault", f"unmodelled branch cond {cond:#x} at w{pc}", []
            pc = tgt if taken else pc + 1
            continue
        # ---- the pc form ends the emulation ----
        if ((word >> 12) & 0xF) == 15 or (word & 0x0FF0FFF0) == 0x012FFF10:
            return "exit", (r, m.stores, m.cp15_writes, pc), m.stores
        # ---- LDR/STR ----
        if (word >> 26) & 3 == 1:
            L = (word >> 20) & 1
            P = (word >> 24) & 1
            U = (word >> 23) & 1
            rn = (word >> 16) & 0xF
            rd = (word >> 12) & 0xF
            imm = word & 0xFFF
            rbase = (BASE + 4 * pc + 8) if rn == 15 else r[rn]
            addr = (rbase + (imm if U else -imm)) & 0xFFFFFFFF if P else rbase
            if cond != 0xE:
                ok = {0x1: not flags["z"], 0x3: not flags["c"]}.get(cond, True)
                if not ok:
                    if not P and rn != 15:
                        r[rn] = (r[rn] + (imm if U else -imm)) & 0xFFFFFFFF
                    pc += 1
                    continue
            if L:
                v = m.read(addr)
                if v is None:
                    return "fault", f"unmapped read {addr:#010x} at w{pc}", []
                r[rd] = v
            else:
                if not m.write(addr, r[rd]):
                    return "fault", f"STORE OUTSIDE at {addr:#010x} (w{pc})", []
            if not P and rn != 15:
                r[rn] = (r[rn] + (imm if U else -imm)) & 0xFFFFFFFF
            pc += 1
            continue
        # ---- data processing ----
        imm_form = ((word >> 25) & 1) == 1 and ((word >> 26) & 3) == 0
        reg_form = ((word >> 25) & 1) == 0 and ((word >> 26) & 3) == 0 \
            and ((word >> 4) & 1) == 0
        if imm_form or reg_form:
            opc = (word >> 21) & 0xF
            rn = (word >> 16) & 0xF
            rd = (word >> 12) & 0xF
            if cond != 0xE:
                ok = {0x1: not flags["z"], 0x3: not flags["c"]}.get(cond, True)
                if not ok:
                    pc += 1
                    continue
            if (word & 0x0FF00000) == 0x03000000:      # MOVW (Rd at [15:12], imm4<<12 | imm12)
                r[rd] = ((word & 0xF0000) >> 4) | (word & 0xFFF)
                pc += 1
                continue
            if imm_form:
                rot = (word >> 8) & 0xF
                imm8 = word & 0xFF
                val = (((imm8 >> (2 * rot)) | (imm8 << (32 - 2 * rot)))
                       & 0xFFFFFFFF) if rot else imm8
            else:
                val = r.get(word & 0xF, 0)
                sh = (word >> 7) & 0x1F
                typ = (word >> 5) & 0x3
                if typ == 0 and sh:
                    val = (val << sh) & 0xFFFFFFFF
                elif typ == 1 and sh:
                    val = val >> sh
                elif typ == 3 and sh:
                    val = ((val >> sh) | (val << (32 - sh))) & 0xFFFFFFFF
                elif typ == 2:
                    return "fault", f"unmodelled ASR at w{pc}", []
            a = r[rn] if rn != 15 else 0
            if opc == 0x0:
                res = a & val
            elif opc == 0x2:
                res = (a - val) & 0xFFFFFFFF
            elif opc == 0x4:
                res = (a + val) & 0xFFFFFFFF
            elif opc == 0x3:
                res = (val - a) & 0xFFFFFFFF
            elif opc == 0xA:
                flags["z"] = ((a - val) & 0xFFFFFFFF) == 0
                flags["c"] = a >= val
                pc += 1
                continue
            elif opc == 0xD:
                res = val
            elif opc == 0x1:
                res = a | val
            else:
                return "fault", f"unmodelled DP {opc:#x} at w{pc}", []
            if (word >> 20) & 1:        # the S bit
                flags["z"] = res == 0
                if opc == 0x2:
                    flags["c"] = a >= val
                elif opc == 0x4:
                    flags["c"] = (a + val) > 0xFFFFFFFF
                else:
                    return "fault", f"unmodelled S-form at w{pc}", []
            r[rd] = res
            pc += 1
            continue
        return "fault", f"unmodelled word {word:#010x} at w{pc}", []
    if m.steps >= max_steps:
        return "runoff", "the step bound hit", m.stores
    return "fallthrough", pc, m.stores


# ---- E1: the session's actual request ----
m = Model(mode=4, arg0=0, arg1=0x160)
kind, info, stores = run(m)
ck(kind == "exit", "E1a the PASS flow reaches the image's own exit", f"{kind} {info}")
if kind != "exit":
    print(f"{N} checks, {len(FAILS) + 1} FAIL (aborting)")
    sys.exit(1)
r, st, cp, exit_pc = info
data = [a for a, _ in st if a >= OUT + tool.MR_DATA_OFF]
ck(len(data) == 0x160 // 4, "E1b the read loop copied 88 words", str(len(data)))
got = {a: v for a, v in st}
ck(all(got.get(OUT + 0x40 + 4 * i) == 0x5A5A0000 + i for i in range(88)),
   "E1c the copied data equals the modeled PA-0 canary (the translation path)")
ck(got.get(OUT + 0x24) == 1, "E1d the status slot says PASS", hex(got.get(OUT + 0x24, -1)))
ck(got.get(OUT + 0x28) == 88, "E1e the count slot", "")
ck(got.get(OUT + 0x30) == 0x52454144, "E1f the READ magic", "")
ck(got.get(OUT + 0x34) == 0, "E1g the saved original L1[0] (RES_ARG0 slot at +0x34)", "")
ck(got.get(OUT + 0x3C) == 0, "E1h the verified restore (RES_DESC == 0)", "")
ck(m.l1[L1_TTB] == 0, "E1i the modeled L1[0] restored to 0")
sweep = [op for op in cp if op[0] == (7, 14, 1)]
ck([op[1] for op in sweep] == [0x140, 0x100, 0xC0, 0x80, 0x40, 0x0],
   "E1j THE SWEEP: exactly six DCCIMVACs, the VAs 0x140 down to 0x00",
   str([hex(op[1]) for op in sweep]))
ck(all(OUT <= a < OUT + tool.MR_OUT_LEN for a, _ in st),
   "E1k every store landed in the output region", "")
tlbimva = [op for op in cp if op[0] == (8, 7, 1)]
ck(len(tlbimva) == 2, "E1l the two TLBIMVAs (the map + the restore)", str(len(tlbimva)))

# ---- E2: the n==2 no-op (the second invocation) ----
m = Model(mode=4, arg0=0, arg1=0x160, seed=0x5A5A0001)
kind, info, stores = run(m)
ck(kind == "exit", "E2a the second invocation exits cleanly", f"{kind} {info}")
if kind != "exit":
    print(f"{N} checks, {len(FAILS) + 1} FAIL (aborting)")
    sys.exit(1)
r, st, cp, _ = info
ck(len(cp) == 0, "E2b the no-op touches NO CP15 (no map, no sweep)", str(len(cp)))
ck(len(st) == 3, "E2c the no-op's stores: the two saves + the seed increment", str(len(st)))

# ---- E3: the refusal paths ----
cases = [
    ("the wrong mode", Model(mode=2), 0xE0),
    ("arg0 != 0", Model(mode=4, arg0=0x10), 0xE0),
    ("the wrong length", Model(mode=4, arg1=0x100), 0xE0),
    ("the TTBR0 mismatch", Model(mode=4, ttbr0=0x3F004040), 0xE2),
    ("the TTBCR mismatch", Model(mode=4, ttbcr=0x20), 0xE2),
    ("the DACR mismatch", Model(mode=4, dacr=0), 0xE2),
    ("the L2 word mismatch", Model(mode=4, l2=[0x5615] * 15 + [0x11111111]), 0xE4),
    ("the L1[0] != 0 precondition", Model(mode=4, l1_0=0x1D406), 0xE3),
]
for name, mm, want in cases:
    l1_initial = mm.l1[L1_TTB]
    kind, info, stores = run(mm)
    got = {a: v for a, v in mm.stores}.get(OUT + 0x24)
    ck(kind == "exit" and got == want, f"E3 {name} -> the refusal {want:#x}",
       f"{kind} got {got if got is None else hex(got)}")
    ck(mm.l1[L1_TTB] == l1_initial and len(mm.cp15_writes) == 0,
       f"E3 {name}: the map was never performed (no CP15 writes)")

# ---- E4: the planted-defect negative control (the gate must be able to fail) ----
bad = list(IMG)
bad[63] = 0x1AFFFFFC          # the naive bne form: misses the 0x00 line
m = Model(img=bad)
kind, info, stores = run(m)
sweep_bad = [op for op in m.cp15_writes if op[0] == (7, 14, 1)]
ck([op[1] for op in sweep_bad] != [0x140, 0x100, 0xC0, 0x80, 0x40, 0x0],
   "E4 the planted bne defect FAILS the sweep assertion (5 lines, not 6)",
   str([hex(op[1]) for op in sweep_bad]))

# ---- E5: the restore-failure path (0xE5 reachable) ----
class Stuck(Model):
    def read(self, addr):
        if addr == L1_TTB and self.l1[L1_TTB] == 0 and len(
                [o for o in self.cp15_writes if o[0] == (8, 7, 1)]) >= 2:
            return 0xDEAD            # the stuck-bit simulation after the restore
        return Model.read(self, addr)

m = Stuck()
kind, info, stores = run(m)
got = {a: v for a, v in m.stores}.get(OUT + 0x24)
ck(kind == "exit" and got == 0xE5, "E5 the restore-verify failure -> the 0xE5 refusal",
   f"{kind} {got if got is None else hex(got)}")

print()
print(f"{N} checks, {len(FAILS)} FAIL")
sys.exit(1 if FAILS else 0)
