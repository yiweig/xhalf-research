#!/usr/bin/env python3
"""T-442 independent validation -- check 1 (lr-clobber) + check 3 (SBZ DSB/ISB).

Independent evidence only:
  * APP slice firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin
    (hash-pinned, read-only, never executed on a camera -- decoded and
    emulated in this host-side interpreter, which is not the payload
    running on hardware)
  * payload binaries in build/payloads/ (hash-pinned, decode/emulate only)
  * C' image built by scripts/disassembly/t289_cprime_image.py assemble()

The gate the T-433/T-437/T-440 chain lacked: lr is initialised to the
non-zero sentinel 0x4005C6F0 (the return address the hook caller
0x4005C6EC: blx r3 installs) and asserted UNCHANGED at the payload's
tail `ldr pc, =0x4005B8C4` site.  Every prior emulator initialised
lr=0 and halted at the tail without asserting lr, so a clobber was
invisible to them by construction.

Expected (proved here, not assumed):
  clobbering (intended/main path): t433_swap_p2, t437_slice,
      t437_verify, t440_alias  -> gate FAILS (lr != sentinel)
  clean: t433_swap_p1, t422_read_code, t424_sweep_code, C' -> PASS
  early-refusal paths (counter guard) are clean for ALL payloads:
      the clobber is path-dependent, not unconditional.  The report
      states this scoping explicitly.
  a planted lr-clobber mutant on the clean p1 is caught by the gate.

Exit 0 iff every check passes; any failure exits 1 (fail closed).
"""
import hashlib
import importlib.util
import os
import struct
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))

M32 = 0xFFFFFFFF
SENTINEL_LR = 0x4005C6F0     # 0x4005C6EC (blx r3) + 4
TAIL_VA = 0x4005B8C4
CODE_VA = 0x40E4EF10        # driver-pinned payload entry (all payloads)
OUT_VA = 0x40E4EB00         # payload data block (decoded from payload pools)
PLACE_VA = 0x40E4E900
SPARE_VA = 0x40E4EB40       # OUT+0x40
REQ_VA = 0x40E4EAC8         # HDR (decoded from payload pools for swap payloads)
TTB_VA = 0x3F004000
STACK_VA = 0x40E4F800

PINS = {
    "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin":
        "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923",
    "build/payloads/t433_swap_p1.bin":
        "60abdfb69bb9903ca1583f34f0509b2b9830aa12895a4419e02b7f65af8e33ed",
    "build/payloads/t433_swap_p2.bin":
        "66147bc298052ff823e894661c355116153483cc9776230bdfa9ffa30ed2c7e4",
    "build/payloads/t437_slice.bin":
        "0414a29477781aaa8f56c8152cbb46d68550a024151e3dc293bef72e3382a0e0",
    "build/payloads/t437_verify.bin":
        "1b6877c5052e99c6ae0f820e01e9fee409cd73c2b39ed3b11b316fe9c8f82eda",
    "build/payloads/t440_alias.bin":
        "e30892594ca5d1b3537a9fdc27959423bd3ffdf9ade74989a61b2eba13150249",
    "build/payloads/t422_read_code.bin":
        "79f8e71daf5b2e62441d11e6c72fe4e75520b7fe58a052fe238a976599eefef2",
    "build/payloads/t424_sweep_code.bin":
        "468c6a1b3fbcf11e8ff017938e90fcfe25a68534a6b028baec371a18c9d1594f",
}

fails = 0
oks = 0

def chk(name, cond, detail=""):
    global fails, oks
    print(("PASS " if cond else "FAIL ") + name + (f" -- {detail}" if detail else ""))
    oks += bool(cond)
    fails += (not cond)

def sha_of(rel):
    with open(os.path.join(REPO, rel), "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()

for rel, want in PINS.items():
    got = sha_of(rel)
    chk(f"pin {rel}", got == want, got[:16])

APP = open(os.path.join(REPO, "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"), "rb").read()
APP_BASE = 0x40000000

def app_word(va):
    return struct.unpack_from("<I", APP, va - APP_BASE)[0]

# ---------------------------------------------------------------------------
# Own A32 decoder (independent of capstone; capstone is used only as a
# second decoder cross-check below).
# ---------------------------------------------------------------------------

def sign_extend(v, bits):
    return v - (1 << bits) if v & (1 << (bits - 1)) else v

def expand_imm(w):
    imm8 = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    if rot == 0:
        return imm8
    return ((imm8 >> rot) | (imm8 << (32 - rot))) & M32

def shift_val(val, stype, amount, carry_in):
    """Return (value, carry_out) for an immediate shift."""
    val &= M32
    if amount == 0:
        # LSR/ASR #0 means #32; ROR #0 means RRX
        if stype == 0:   # LSL #0: no shift
            return val, carry_in
        if stype == 3:   # ROR #0: RRX
            return ((carry_in << 31) | (val >> 1)) & M32, (val & 1)
        amount = 32
    if stype == 0:
        return (val << amount) & M32, (val >> (32 - amount)) & 1 if amount < 32 else (val & 1 if amount == 32 else carry_in)
    if stype == 1:
        return (val >> amount) & M32, (val >> (amount - 1)) & 1
    if stype == 2:
        sv = val - (1 << 32) if val & 0x80000000 else val
        r = (sv >> amount) & M32
        return r, (sv >> (amount - 1)) & 1
    # ROR
    return ((val >> amount) | (val << (32 - amount))) & M32, (val >> (amount - 1)) & 1

def cond_true(cond, n, z, c, v):
    return {0x0: z, 0x1: not z, 0x2: c, 0x3: not c, 0x4: n, 0x5: not n,
            0x6: v, 0x7: not v, 0x8: c and not z, 0x9: (not c) or z,
            0xA: n == v, 0xB: n != v, 0xC: (not z) and n == v,
            0xD: z or n != v, 0xE: True, 0xF: True}.get(cond, False)

# Destination-register extraction for the classes these images use.
# Returns Rd (0..15) when the instruction writes a general register,
# else None.  This is the static lr-write census primitive.
def rd_of(w):
    cond = (w >> 28) & 0xF
    # B / BL / BLX-imm: no GPR destination (BL writes lr, handled by caller check)
    if ((w >> 25) & 0x7) == 0b101:
        return None
    # LDR/STR immediate & register: bits 27:26 == 01, L bit20
    if ((w >> 26) & 0x3) == 0b01:
        if (w >> 20) & 1:      # load
            return (w >> 12) & 0xF
        return None
    # DP imm/reg: bits 27:26 == 00 (and bit25 selects imm); test ops have no Rd
    if ((w >> 26) & 0x3) == 0b00 and cond != 0xF:
        opc = (w >> 21) & 0xF
        if opc in (0x8, 0x9, 0xA, 0xB):   # TST TEQ CMP CMN
            return None
        # multiply etc. not present in these images; treat unknown DP as Rd
        return (w >> 12) & 0xF
    # MOVW/MOVT: bits 27:24 == 0011
    if ((w >> 24) & 0xF) == 0x3:
        return (w >> 12) & 0xF
    # MRS: cond 0001 0R00 1111 Rd 000000000000 (R is bit 22)
    if (w & 0x0FB00000) == 0x01000000 and ((w >> 16) & 0xF) == 0xF and (w & 0xFFF) == 0:
        return (w >> 12) & 0xF
    return None

def mcr_fields(w):
    """(opc1, L, crn, rt, crm, opc2) if w is MCR/MRC, else None."""
    if ((w >> 24) & 0xF) != 0xE:
        return None
    # MCR/MRC: ... Rt 1111 opc2 1 CRm  (bit4 is the fixed 1; bit0 is CRm[0])
    if ((w >> 8) & 0xF) != 0xF or ((w >> 4) & 1) != 1:
        return None
    return ((w >> 21) & 7, (w >> 20) & 1, (w >> 16) & 0xF,
            (w >> 12) & 0xF, w & 0xF, (w >> 5) & 7)

# ---------------------------------------------------------------------------
# Interpreter (decode/emulate only; nothing is executed on hardware)
# ---------------------------------------------------------------------------

class Abort(Exception):
    def __init__(self, kind, va):
        super().__init__(f"{kind} at {va:#010x}")
        self.kind = kind
        self.va = va

class Mem:
    def __init__(self, mapped):
        self.b = {}
        self.mapped = mapped   # list of (lo, hi) end-exclusive
    def ok(self, va, size=1):
        return any(lo <= va and va + size <= hi for lo, hi in self.mapped)
    def load(self, va, data):
        for i, byte in enumerate(data):
            self.b[va + i] = byte
    def r8(self, va):
        if not self.ok(va, 1):
            raise Abort("DataAbort", va)
        return self.b.get(va, 0)
    def w8(self, va, val):
        if not self.ok(va, 1):
            raise Abort("DataAbort", va)
        self.b[va] = val & 0xFF
    def r32(self, va):
        return self.r8(va) | (self.r8(va + 1) << 8) | (self.r8(va + 2) << 16) | (self.r8(va + 3) << 24)
    def w32(self, va, val):
        for i in range(4):
            self.w8(va + i, (val >> (8 * i)) & 0xFF)
    def fetch(self, va):
        if not self.ok(va, 4):
            raise Abort("PrefetchAbort", va)
        return self.r32(va)

class Cpu:
    def __init__(self, mem, code_ranges):
        self.mem = mem
        self.r = [0] * 16
        self.r[13] = STACK_VA + 0x100
        self.n = self.z = self.c = self.v = False
        self.cpsr = 0x6000001F
        self.code_ranges = code_ranges
        self.steps = 0
        self.at_tail = False
        self.tail_lr = None

    def set_flags_logical(self, res, carry):
        self.n = bool(res & 0x80000000)
        self.z = (res & M32) == 0
        self.c = bool(carry)

    def set_flags_add(self, a, b, res, carry_out):
        self.n = bool(res & 0x80000000)
        self.z = (res & M32) == 0
        self.c = bool(carry_out)
        self.v = (not ((a ^ b) & 0x80000000)) and bool(((a ^ res) & 0x80000000))

    def set_flags_sub(self, a, b, res):
        self.n = bool(res & 0x80000000)
        self.z = (res & M32) == 0
        self.c = a >= b
        self.v = bool(((a ^ b) & 0x80000000)) and bool(((a ^ res) & 0x80000000))

    def step(self):
        pc = self.r[15]
        w = self.mem.fetch(pc)
        self.steps += 1
        if self.steps > 200000:
            raise RuntimeError("step budget exceeded")
        cond = (w >> 28) & 0xF
        # unconditional space: dsb/isb/dmb sy, cpsid, blx-imm
        if w in (0xF57FF04F, 0xF57FF06F, 0xF57FF05F, 0xF10C00C0, 0xE320F000):
            self.r[15] = pc + 4
            return
        if cond != 0xF and not cond_true(cond, self.n, self.z, self.c, self.v):
            self.r[15] = pc + 4
            return
        # BX / BLX register
        if (w & 0x0FFFFFF0) == 0x012FFF10:
            self.r[15] = self.r[w & 0xF]
            return
        if (w & 0x0FFFFFF0) == 0x012FFF30:
            self.r[14] = (pc + 4) & M32
            self.r[15] = self.r[w & 0xF]
            return
        # B / BL
        if ((w >> 25) & 0x7) == 0b101 and cond != 0xF:
            off = sign_extend(w & 0xFFFFFF, 24) * 4
            if (w >> 24) & 1:
                self.r[14] = (pc + 4) & M32
            self.r[15] = (pc + 8 + off) & M32
            return
        # MRS: cond 0001 0R00 1111 Rd 000000000000
        if (w & 0x0FB00000) == 0x01000000 and ((w >> 16) & 0xF) == 0xF and (w & 0xFFF) == 0:
            self.r[(w >> 12) & 0xF] = self.cpsr
            self.r[15] = pc + 4
            return
        # MSR register: cond 0001 0R10 mask 1111 00000000 Rm (mask=bits19:16)
        if (w & 0x0FB00000) == 0x01200000 and ((w >> 12) & 0xF) == 0xF and ((w >> 4) & 0xFF) == 0:
            self.cpsr = self.r[w & 0xF] & M32
            self.r[15] = pc + 4
            return
        # MCR/MRC: no architectural effect in this model
        if mcr_fields(w) is not None:
            self.r[15] = pc + 4
            return
        # PUSH/POP (STMDB/LDMIA): bits 27:25 == 100
        if ((w >> 25) & 0x7) == 0b100:
            reglist = w & 0xFFFF
            regs = [i for i in range(16) if reglist & (1 << i)]
            pu = ((w >> 24) & 1, (w >> 23) & 1, (w >> 21) & 1)
            sp = self.r[13]
            if pu == (1, 0, 1):      # STMDB sp! (push)
                sp = (sp - 4 * len(regs)) & M32
                self.r[13] = sp
                for i, rn in enumerate(regs):
                    self.mem.w32((sp + 4 * i) & M32, self.r[rn])
            elif pu == (0, 1, 1):    # LDMIA sp! (pop)
                for i, rn in enumerate(regs):
                    self.r[rn] = self.mem.r32((sp + 4 * i) & M32)
                self.r[13] = (sp + 4 * len(regs)) & M32
            else:
                raise RuntimeError(f"unhandled stm/ldm {w:#010x} at {pc:#x}")
            if self.r[15] == pc:   # pop did not load pc (fallthrough)
                self.r[15] = pc + 4
            return
        # LDR/STR
        if ((w >> 26) & 0x3) == 0b01:
            load = (w >> 20) & 1
            byte = (w >> 22) & 1
            pre = (w >> 24) & 1
            up = (w >> 23) & 1
            wbit = (w >> 21) & 1
            rn = (w >> 16) & 0xF
            rd = (w >> 12) & 0xF
            base = (pc + 8) & M32 if rn == 15 else self.r[rn]
            if (w >> 25) & 1:      # register offset
                rm = w & 0xF
                amt = (w >> 7) & 0x1F
                sty = (w >> 5) & 0x3
                offv, _ = shift_val(self.r[rm], sty, amt, self.c)
            else:
                offv = w & 0xFFF
            # Pre-index: transfer at base+/-off.  Post-index: transfer
            # at base, THEN base advances by +/-off (loading from
            # base+off in post-index mode is the classic off-by-one).
            if pre:
                addr = (base + offv) & M32 if up else (base - offv) & M32
            else:
                addr = base
            # tail capture: ldr pc, [pc, #imm] whose pool word is TAIL_VA
            if rd == 15 and load and rn == 15:
                pool_val = self.mem.r32(addr)
                if pool_val == TAIL_VA:
                    self.at_tail = True
                    self.tail_lr = self.r[14]
                    self.tail_r0 = self.r[0]
                    self.tail_r1 = self.r[1]
                    self.tail_r4 = self.r[4]
                    self.tail_sp = self.r[13]
                    self.tail_regs = list(self.r)
                    return
            if pre:
                if load:
                    self.r[rd] = self.mem.r8(addr) if byte else self.mem.r32(addr)
                else:
                    if byte:
                        self.mem.w8(addr, self.r[rd])
                    else:
                        self.mem.w32(addr, self.r[rd])
                if wbit:
                    self.r[rn] = addr
            else:                  # post-index: base advances after transfer
                if load:
                    self.r[rd] = self.mem.r8(addr) if byte else self.mem.r32(addr)
                else:
                    if byte:
                        self.mem.w8(addr, self.r[rd])
                    else:
                        self.mem.w32(addr, self.r[rd])
                self.r[rn] = (base + offv) & M32 if up else (base - offv) & M32
            if rd != 15:
                self.r[15] = pc + 4
            return
        # MOVW / MOVT: bits27:20 == 00110000 / 00110100 exactly
        # (DP-immediate ORR/MOV also have bits27:24 == 0011; the
        # bits23:20 = 0000/0100 discriminator is essential)
        if ((w >> 20) & 0xFF) in (0x30, 0x34) and cond != 0xF:
            rd = (w >> 12) & 0xF
            imm16 = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
            if ((w >> 20) & 0xFF) == 0x30:
                self.r[rd] = imm16
            else:
                self.r[rd] = (self.r[rd] & 0xFFFF) | (imm16 << 16)
            self.r[15] = pc + 4
            return
        # Data processing
        if ((w >> 26) & 0x3) == 0b00 and cond != 0xF:
            opc = (w >> 21) & 0xF
            s = (w >> 20) & 1
            rn = (w >> 16) & 0xF
            rd = (w >> 12) & 0xF
            a = (pc + 8) & M32 if rn == 15 else self.r[rn]
            if (w >> 25) & 1:      # immediate
                sh = expand_imm(w)
                carry = self.c
            else:                  # register operand with shift
                rm = w & 0xF
                rmv = self.r[rm]
                if (w >> 4) & 1:   # register shift
                    rs = self.r[(w >> 8) & 0xF] & 0xFF
                    sty = (w >> 5) & 0x3
                    sh, carry = shift_val(rmv, sty, rs, self.c)
                else:
                    amt = (w >> 7) & 0x1F
                    sty = (w >> 5) & 0x3
                    sh, carry = shift_val(rmv, sty, amt, self.c)
            res = None
            if opc == 0x0:   res = a & sh
            elif opc == 0x1: res = a ^ sh
            elif opc == 0x2: res = (a - sh) & M32
            elif opc == 0x3: res = (sh - a) & M32
            elif opc == 0x4: res = (a + sh) & M32
            elif opc == 0xA: res = (a - sh) & M32     # CMP
            elif opc == 0xC: res = a | sh              # ORR
            elif opc == 0xD: res = sh                  # MOV
            elif opc == 0xE: res = (~a) & sh if False else (a & ~sh) & M32  # BIC: Rn & ~sh
            else:
                raise RuntimeError(f"unhandled DP opc {opc:#x} {w:#010x} at {pc:#x}")
            if opc == 0xE:
                res = (a & (~sh)) & M32
            if s or opc == 0xA:
                if opc in (0x0, 0x1, 0xC, 0xD, 0xE):
                    self.set_flags_logical(res, carry)
                elif opc == 0x4:
                    self.set_flags_add(a, sh, res, (a + sh) > M32)
                else:
                    self.set_flags_sub(a, sh, res)
            if opc != 0xA and rd != 15:
                self.r[rd] = res & M32
            self.r[15] = pc + 4
            return
        raise RuntimeError(f"undecoded word {w:#010x} at {pc:#010x}")

    def run_until_tail(self):
        while not self.at_tail:
            self.step()
        return self.tail_lr

# ---------------------------------------------------------------------------
# 1a. APP slice: hook entry, tail-callee, memset
# ---------------------------------------------------------------------------
print("=== 1a. APP slice decode ===")
hook_w = app_word(0x4005C6EC)
chk("hook 0x4005C6EC word == 0xE12FFF33 (blx r3)",
    hook_w == 0xE12FFF33, f"{hook_w:#010x}")
chk("hook Rm == r3", (hook_w & 0xF) == 3)
# caller context: r3 = [r2,#0x88C]; cmp r3,#0; beq skip; r0=r5; r1=r4; blx r3
chk("hook caller loads r3=[r2,#0x88C] and guards it non-zero",
    app_word(0x4005C6D8) == 0xE592388C and app_word(0x4005C6DC) == 0xE3530000
    and app_word(0x4005C6E0) == 0x0A00000A)
chk("hook caller sets r0=r5, r1=r4 before blx",
    app_word(0x4005C6E4) == 0xE1A00005 and app_word(0x4005C6E8) == 0xE1A01004)
# BLX register: lr = pc+4 (next instruction)
chk("hook installs lr == 0x4005C6F0", 0x4005C6EC + 4 == SENTINEL_LR)
chk("hook next word is subs r7,r0,#0 (return point)",
    app_word(0x4005C6F0) == 0xE2507000, f"{app_word(0x4005C6F0):#010x}")

tail_words = [app_word(0x4005B8C4 + 4 * i) for i in range(8)]
chk("tail 0x4005B8C4 push {r4,lr} == 0xE92D4010", tail_words[0] == 0xE92D4010,
    f"{tail_words[0]:#010x}")
chk("tail mov r0,r1 / mov r4,r1", tail_words[1] == 0xE1A00001 and tail_words[2] == 0xE1A04001)
chk("tail r2=0x18, r1=0", tail_words[3] == 0xE3A02018 and tail_words[4] == 0xE3A01000)
bl_w = tail_words[5]
bl_tgt = 0x4005B8D8 + 8 + sign_extend(bl_w & 0xFFFFFF, 24) * 4
chk("tail bl target == memset 0x4000CDF0", bl_tgt == 0x4000CDF0, f"{bl_tgt:#x}")
chk("tail mov r0,r4 before pop", tail_words[6] == 0xE1A00004, f"{tail_words[6]:#010x}")
chk("tail pop {r4,pc} == 0xE8BD8010", tail_words[7] == 0xE8BD8010,
    f"{tail_words[7]:#010x}")
# push list 0x4010 = bits 4,14 -> {r4,lr}; pop list 0x8010 = bits 4,15 -> {r4,pc}
chk("tail reglists push=0x4010 {r4,lr}, pop=0x8010 {r4,pc}",
    (tail_words[0] & 0xFFFF) == 0x4010 and (tail_words[7] & 0xFFFF) == 0x8010)

memset_w0 = app_word(0x4000CDF0)
chk("memset entry mov ip,r0 == 0xE1A0C000", memset_w0 == 0xE1A0C000, f"{memset_w0:#010x}")

# capstone second decoder over the three sites
try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    def dis1(va):
        code = APP[va - APP_BASE: va - APP_BASE + 4]
        return list(md.disasm(code, va))[0]
    d_hook = dis1(0x4005C6EC)
    chk("capstone: hook is blx r3", d_hook.mnemonic == "blx" and d_hook.op_str == "r3",
        f"{d_hook.mnemonic} {d_hook.op_str}")
    d_push = dis1(0x4005B8C4)
    chk("capstone: tail push {r4, lr}", d_push.mnemonic == "push" and "lr" in d_push.op_str,
        d_push.op_str)
    d_pop = dis1(0x4005B8E0)
    chk("capstone: tail pop {r4, pc}", d_pop.mnemonic == "pop" and "pc" in d_pop.op_str,
        d_pop.op_str)
    d_bl = dis1(0x4005B8D8)
    chk("capstone: tail bl -> 0x4000cdf0", d_bl.mnemonic == "bl" and "0x4000cdf0" in d_bl.op_str,
        d_bl.op_str)
except Exception as e:
    chk("capstone cross-check available", False, repr(e))

# ---------------------------------------------------------------------------
# 1b. Static lr-write census + behaviour emulation per payload
# ---------------------------------------------------------------------------
print("=== 1b. payload lr census + emulation ===")

def tail_ldr_pc_offset(blob):
    """Offset of the `ldr pc,[pc,#imm]` whose pool word is TAIL_VA."""
    for off in range(0, len(blob) - 4, 4):
        w = struct.unpack_from("<I", blob, off)[0]
        if ((w >> 28) & 0xF) == 0xE and ((w >> 26) & 0x3) == 1 and not ((w >> 25) & 1) \
                and ((w >> 24) & 1) and not ((w >> 22) & 1) and not ((w >> 21) & 1) \
                and ((w >> 20) & 1) and ((w >> 16) & 0xF) == 0xF and ((w >> 12) & 0xF) == 0xF:
            imm = w & 0xFFF
            pool = off + 8 + (imm if (w >> 23) & 1 else -imm)
            if 0 <= pool < len(blob) - 3:
                if struct.unpack_from("<I", blob, pool)[0] == TAIL_VA:
                    return off
    raise RuntimeError("tail ldr pc not found")

def lr_writes(blob):
    """[(off, word, kind)] for GPR-lr writes in reachable code [0, tail+4)."""
    tail = tail_ldr_pc_offset(blob)
    out = []
    for off in range(0, tail + 4, 4):
        w = struct.unpack_from("<I", blob, off)[0]
        if rd_of(w) == 14:
            out.append((off, w))
    return out, tail

EXPECTED_LR_WRITES = {
    "t433_swap_p1": [],
    "t433_swap_p2": [0xC8, 0xEC],
    "t437_slice": [0x7C, 0xF8, 0x118, 0x15C],
    "t437_verify": [0xB8, 0xD8],
    "t440_alias": [0xE4, 0x114, 0x158],
    "t422_read_code": [],
    "t424_sweep_code": [],
}

payloads = {}
for name in EXPECTED_LR_WRITES:
    blob = open(os.path.join(REPO, "build/payloads", name + ".bin"), "rb").read()
    payloads[name] = blob
    writes, tail = lr_writes(blob)
    offs = [o for o, _ in writes]
    chk(f"lr-write census {name}", offs == EXPECTED_LR_WRITES[name],
        f"got {[hex(o) for o in offs]} tail@{tail:#x}")
    # encoding class of each writer (verified against capstone too)
    for off, w in writes:
        kind = ("ldrb" if ((w >> 22) & 1) and ((w >> 26) & 3) == 1 else
                "mov/add-dp" if ((w >> 26) & 3) == 0 else "other")
        print(f"    {name}+{off:#06x} {w:#010x} {kind} -> lr")

# capstone cross-check of the census (second decoder)
try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    for name, blob in payloads.items():
        tail = tail_ldr_pc_offset(blob)
        cs_writes = []
        for ins in md.disasm(blob[:tail + 4], 0):
            mn = ins.mnemonic
            # write mnemonics whose first operand is lr (reads: cmp/strb/bx
            # take lr as a source and are excluded by requiring a writing
            # mnemonic; strb is a store, bx a branch)
            if mn in ("mov", "add", "sub", "ldr", "ldrb", "movw", "orr", "and", "bic", "subs", "adds"):
                if ins.op_str.split(",")[0].strip() == "lr":
                    cs_writes.append(ins.address)
        own = [o for o, _ in lr_writes(blob)[0]]
        chk(f"capstone census agrees {name}", cs_writes == own,
            f"capstone={[hex(o) for o in cs_writes]} own={[hex(o) for o in own]}")
except Exception as e:
    chk("capstone census cross-check", False, repr(e))

# --- scenario setup ---------------------------------------------------------
TV = 0x7840033E
SEC = 0x784
EV = (SEC << 20) | 0x1D406
L1ADDR = TTB_VA + SEC * 4
PAT1 = b"A" * 336
PAT2 = b"B" * 114 + b"\x0A"     # last compared/copied byte is 0x0A
FULL = PAT1 + PAT2

def base_mem(extra_ranges=()):
    mapped = [
        (0x3F004000, 0x3F008000),
        (0x40E4DF02, 0x40E4F300),
        (0x40E4F800, 0x40E4FA00),
        (0x20000000, 0x20001000),
        (0x78400000, 0x78500000),
        (0xFFE00000, 0xFFFFFFFF),
        (CODE_VA, CODE_VA + 0x200),
    ] + list(extra_ranges)
    return Mem(mapped)

def setup_swap(mem, kind, name="t437_slice"):
    """kind: 'intended' (all pre-checks pass) or 'counter' (early refusal).

    Live-state notes decoded from the payload bytes (not assumed):
      * REQ+8 (EV) is the driver's held stock entry; the payloads that
        compare the CURRENT live entry against REQ+8 (slice/verify/alias)
        need L1 == EV at entry.
      * t433_swap_p2 instead constructs (sec<<20)|0x15406 and compares
        the current live entry against THAT -- the remapped entry left
        by p1, which stored 0x15406 and never restored.  So p2's entry
        state is L1 == (sec<<20)|0x15406.
      * OUT+0x34 is the original-entry record written by p1/slice/alias
        and read back by p2/verify; pre-seed it with EV (the record
        persists across pops in the OUT block).
    """
    # OUT block + counter
    mem.w32(OUT_VA + 0x20, 0x5A5A0000 if kind == "intended" else 0)
    mem.w32(OUT_VA + 0x34, EV)   # recorded original (see docstring)
    # REQ header at REQ_VA
    req = bytearray(32)
    struct.pack_into("<I", req, 0, 0x53573433)
    struct.pack_into("<I", req, 4, TV)
    struct.pack_into("<I", req, 8, EV)
    struct.pack_into("<I", req, 12, 451)
    struct.pack_into("<I", req, 16, 0)      # slice offset
    struct.pack_into("<I", req, 20, 336)    # slice length
    struct.pack_into("<I", req, 24, PLACE_VA)
    mem.load(REQ_VA, bytes(req))
    mem.w32(L1ADDR, (SEC << 20) | 0x15406 if name == "t433_swap_p2" else EV)
    mem.load(PLACE_VA, PAT1)
    mem.load(SPARE_VA, PAT2)
    mem.load(TV, FULL)                       # target pre-image == source
    if kind == "memcmp_fail":
        mem.w8(TV, 0x5A)                     # first target byte differs

def setup_t422(mem, kind):
    tab = 0x40E4F050
    mem.w32(OUT_VA + 0x20, 0x5A5A0000 if kind == "intended" else 0)
    mem.w32(tab + 0, 0x52475431)
    mem.w32(tab + 4, 1)
    mem.w32(tab + 8, 16)
    desc = (0x40E << 20) | 0x1D406
    mem.w32(tab + 0xC + 0, 0x40E4E900)
    mem.w32(tab + 0xC + 4, 16)
    mem.w32(tab + 0xC + 8, desc)
    mem.w32(tab + 0xC + 12, 0)
    mem.w32(tab + 0xC + 16, 0)
    mem.w32(tab + 0xC + 20, 0)
    mem.w32(0x3F004FC0, 0x3F006401)
    mem.w32(TTB_VA + 0x40E * 4, desc)
    mem.load(0x40E4E900, b"Z" * 32)

def setup_t424(mem, kind):
    mem.w32(OUT_VA + 0x20, 0x5A5A0000 if kind == "intended" else 0)
    tv = 0xFFE00010
    sec = 0xFFE
    req = bytearray(32)
    struct.pack_into("<I", req, 0, 0x31505753)
    struct.pack_into("<I", req, 4, tv)
    struct.pack_into("<I", req, 8, 0x200000)
    mem.load(REQ_VA, bytes(req))
    mem.w32(TTB_VA + sec * 4, (sec << 20) | 0x1D406)
    mem.w8(tv, ord("X"))

def emulate(name, blob, kind):
    mem = base_mem()
    mem.load(CODE_VA, blob)
    if name in ("t422_read_code",):
        setup_t422(mem, kind)
    elif name in ("t424_sweep_code",):
        setup_t424(mem, kind)
    else:
        setup_swap(mem, "memcmp_fail" if kind == "memcmp_fail" else kind, name)
        if kind == "memcmp_fail":
            # counter must still pass to reach the memcmp
            mem.w32(OUT_VA + 0x20, 0x5A5A0000)
    cpu = Cpu(mem, [(CODE_VA, CODE_VA + len(blob))])
    cpu.r[0] = 0x11111111
    cpu.r[1] = 0x22222222
    for i in range(4, 12):
        cpu.r[i] = 0xA4000000 + i
    cpu.r[14] = SENTINEL_LR
    cpu.r[15] = CODE_VA
    lr = cpu.run_until_tail()
    status = mem.r32(OUT_VA + 0x24) if mem.ok(OUT_VA + 0x24, 4) else None
    return lr, status, cpu

print("=== 1c. sentinel-lr gate (intended path + early refusal) ===")
INTENDED = {
    "t433_swap_p1": (True, None),
    "t433_swap_p2": (False, 0x0A),
    "t437_slice": (False, CODE_VA + 0x164),      # 0x40E4F074
    "t437_verify": (False, 0x0A),
    "t440_alias": (False, CODE_VA + 0x160),      # 0x40E4F070 (not 0xF074)
    "t422_read_code": (True, None),
    "t424_sweep_code": (True, None),
}
for name, blob in payloads.items():
    clean_want, lr_want = INTENDED[name]
    lr, status, cpu = emulate(name, blob, "intended")
    gate_pass = (lr == SENTINEL_LR)
    chk(f"gate intended {name}: clean={clean_want}",
        gate_pass == clean_want,
        f"lr_at_tail={lr:#010x} sentinel={SENTINEL_LR:#010x} status={status:#x}" if status is not None else f"lr_at_tail={lr:#010x}")
    if lr_want is not None:
        chk(f"gate intended {name}: exact clobbered lr", lr == lr_want,
            f"lr={lr:#010x} want={lr_want:#010x}")
    # r4-r11 + sp preservation (the old gate's checks, kept green)
    regs_ok = all(cpu.tail_regs[i] == 0xA4000000 + i for i in range(4, 12)) and cpu.tail_sp == STACK_VA + 0x100
    chk(f"r4-r11/sp preserved {name}", regs_ok)
    # early-refusal path: counter guard fails -> direct exit, lr clean
    lr2, _, _ = emulate(name, blob, "counter")
    chk(f"gate counter-refusal {name}: lr clean", lr2 == SENTINEL_LR, f"lr={lr2:#010x}")

# memcmp-fail paths still clobber (first compared byte)
for name in ("t433_swap_p2", "t437_verify"):
    lr, status, _ = emulate(name, payloads[name], "memcmp_fail")
    chk(f"gate memcmp-fail {name}: lr clobbered to data byte",
        lr != SENTINEL_LR and lr <= 0xFF,
        f"lr={lr:#x} status={status:#x}")

# planted mutant: clean p1 with one instruction's Rd flipped r3 -> lr
mut = bytearray(payloads["t433_swap_p1"])
off = 0x184
w = struct.unpack_from("<I", mut, off)[0]
chk("mutant site is mov r3,#1", w == 0xE3A03001, f"{w:#010x}")
struct.pack_into("<I", mut, off, 0xE3A0E001)   # mov lr,#1
lr_m, _, _ = emulate("t433_swap_p1", bytes(mut), "intended")
chk("planted lr-clobber mutant is caught by the gate", lr_m != SENTINEL_LR,
    f"mutant lr={lr_m:#010x}")

# negative control for the gate itself: a payload that never reaches the
# tail must not be reported as passing (emulator raises / no tail)
try:
    mem = base_mem()
    mem.load(CODE_VA, payloads["t433_swap_p1"])
    cpu = Cpu(mem, [(CODE_VA, CODE_VA + len(payloads["t433_swap_p1"]))])
    cpu.r[15] = CODE_VA + 0x1B4     # start at the tail load itself is fine;
    # instead start mid-pool: no tail should be found
    cpu.r[15] = CODE_VA + 0x1B8
    cpu.r[14] = SENTINEL_LR
    try:
        cpu.run_until_tail()
        chk("gate negative control (pool start finds no tail)", False, "it wrongly found a tail")
    except Exception:
        chk("gate negative control (pool start finds no tail)", True)
except Exception as e:
    chk("gate negative control (pool start finds no tail)", False, repr(e))

# ---------------------------------------------------------------------------
# 1d. APP tail-callee + memset: the two abort mechanisms, emulated
# ---------------------------------------------------------------------------
print("=== 1d. tail-callee/memset mechanism ===")

def app_mem(extra_code_ranges):
    mapped = [(0x3F004000, 0x3F008000), (0x40E4DF02, 0x40E4F300),
              (0x40E4F800, 0x40E4FA00), (0x4005B8C4, 0x4005B8E4),
              (0x4000CDF0, 0x4000CEB0)] + list(extra_code_ranges)
    mem = Mem(mapped)
    mem.load(0x4005B8C4, APP[0x4005B8C4 - APP_BASE: 0x4005B8E4 - APP_BASE])
    mem.load(0x4000CDF0, APP[0x4000CDF0 - APP_BASE: 0x4000CEB0 - APP_BASE])
    return mem

def run_tail(lr_in, payload_blob=None, payload_off=None):
    """Run 0x4005B8C4 with lr=lr_in.  Returns (outcome, cpu, mem, r3_after_memset)."""
    extra = []
    mem = app_mem(extra)
    if payload_blob is not None:
        mem.mapped.append((CODE_VA, CODE_VA + len(payload_blob)))
        mem.load(CODE_VA, payload_blob)
    cpu = Cpu(mem, [(0x4005B8C4, 0x4005B8E4), (0x4000CDF0, 0x4000CEB0),
                    (CODE_VA, CODE_VA + (len(payload_blob) if payload_blob else 0))])
    cpu.r[1] = OUT_VA
    cpu.r[4] = 0xA4000004
    cpu.r[13] = STACK_VA + 0x100
    cpu.r[14] = lr_in
    cpu.r[15] = 0x4005B8C4
    r3_after = None
    outcome = None
    try:
        while True:
            if cpu.r[15] == 0x4005B8DC:      # first insn after bl memset
                r3_after = cpu.r[3]
            if cpu.r[14] == SENTINEL_LR and cpu.r[15] == SENTINEL_LR and cpu.steps > 0:
                outcome = "return-to-hook"
                break
            if payload_blob is not None and cpu.r[15] == CODE_VA + payload_off:
                # re-entry reached: emulate one more step of payload code
                cpu.step()
                outcome = "re-entered-payload"
                break
            cpu.step()
    except Abort as e:
        outcome = f"{e.kind}@{e.va:#x}"
    return outcome, cpu, mem, r3_after

# clean: lr = sentinel -> pop pc = 0x4005C6F0, the hook caller's next insn
out, cpu, _, r3a = run_tail(SENTINEL_LR)
chk("tail with sentinel lr returns to hook (pc=0x4005C6F0)",
    cpu.r[15] == SENTINEL_LR and r3a == 0,
    f"pc={cpu.r[15]:#x} r3_after_memset={r3a}")

# run-5 P2 mechanism: lr = 0x0A (last PEM byte) -> pc = 0x0A, prefetch abort
out, cpu, _, r3a = run_tail(0x0A)
chk("tail with lr=0x0A -> PrefetchAbort at 0x0A",
    out == "PrefetchAbort@0xa" and r3a == 0, f"outcome={out} r3={r3a}")

# run-6 S1 mechanism (t437_slice): lr = CODE+0x164 -> re-enter payload,
# memset leaves r3=0, the re-entry insn is ldr r2,[r3] -> DataAbort at 0
out, cpu, _, r3a = run_tail(CODE_VA + 0x164, payloads["t437_slice"], 0x164)
chk("tail with slice after_maint2 lr -> re-enter + DataAbort at 0",
    out == "DataAbort@0x0" and r3a == 0, f"outcome={out} r3={r3a}")

# t440_alias: lr = CODE+0x160, same shape
out, cpu, _, r3a = run_tail(CODE_VA + 0x160, payloads["t440_alias"], 0x160)
chk("tail with alias after_maint2 lr -> re-enter + DataAbort at 0",
    out == "DataAbort@0x0" and r3a == 0, f"outcome={out} r3={r3a}")

# verify the re-entry instruction really is ldr r2,[r3] in both payloads
for name, off in (("t437_slice", 0x164), ("t440_alias", 0x160)):
    w = struct.unpack_from("<I", payloads[name], off)[0]
    chk(f"re-entry insn {name}+{off:#x} is ldr r2,[r3]", w == 0xE5932000, f"{w:#010x}")

# ---------------------------------------------------------------------------
# 3. SBZ DSB/ISB encodings (MCR c7,c10,4 / c7,c5,4 with Rt != 15)
# ---------------------------------------------------------------------------
print("=== 3. SBZ DSB/ISB ===")

def mcr_census(blob):
    dsb, isb, ic = [], [], []
    for off in range(0, len(blob) - 3, 4):
        w = struct.unpack_from("<I", blob, off)[0]
        f = mcr_fields(w)
        if f is None or f[1] != 0:      # MCR (L=0) only
            continue
        opc1, _L, crn, rt, crm, opc2 = f
        if crn == 7 and crm == 10 and opc2 == 4:
            dsb.append((off, rt))
        elif crn == 7 and crm == 5 and opc2 == 4:
            isb.append((off, rt))
        elif crn == 7 and crm == 1 and opc2 == 0:
            ic.append((off, rt))
    return dsb, isb, ic

for name in ("t437_slice", "t440_alias"):
    dsb, isb, ic = mcr_census(payloads[name])
    chk(f"{name}: DSB MCR c7,c10,4 present with Rt!=15",
        len(dsb) >= 2 and all(rt != 15 for _, rt in dsb),
        f"dsb={[(hex(o), rt) for o, rt in dsb]}")
    chk(f"{name}: ISB MCR c7,c5,4 present with Rt!=15",
        len(isb) >= 1 and all(rt != 15 for _, rt in isb),
        f"isb={[(hex(o), rt) for o, rt in isb]}")
    chk(f"{name}: no ICIALLUIS c7,c1,0 (frozen control absent)", len(ic) == 0,
        f"ic={ic}")

# frozen control: p1/p2 still carry the c7,c1,0 ICIALLUIS encodings
for name in ("t433_swap_p1", "t433_swap_p2"):
    dsb, isb, ic = mcr_census(payloads[name])
    chk(f"frozen control {name}: ICIALLUIS c7,c1,0 present", len(ic) >= 1,
        f"ic={[(hex(o), rt) for o, rt in ic]}")
    chk(f"frozen control {name}: DSB also Rt!=15", all(rt != 15 for _, rt in dsb),
        f"dsb={[(hex(o), rt) for o, rt in dsb]}")

# verify payload has no MCR at all
dsb, isb, ic = mcr_census(payloads["t437_verify"])
chk("t437_verify: no DSB/ISB/ICIALLUIS MCR", dsb == [] and isb == [] and ic == [])

# capstone second decoder for one DSB and one ISB site in each payload
try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    for name, dsb_off, isb_off in (("t437_slice", 0x180, 0x18C), ("t440_alias", 0x178, 0x184)):
        blob = payloads[name]
        d = list(md.disasm(blob[dsb_off:dsb_off + 4], dsb_off))[0]
        i = list(md.disasm(blob[isb_off:isb_off + 4], isb_off))[0]
        chk(f"capstone {name} DSB is mcr c7,c10,4", d.mnemonic == "mcr" and "c10" in d.op_str and d.op_str.split(",")[2].strip() != "r15",
            f"{d.mnemonic} {d.op_str}")
        chk(f"capstone {name} ISB is mcr c7,c5,4", i.mnemonic == "mcr" and "c5" in i.op_str,
            f"{i.mnemonic} {i.op_str}")
except Exception as e:
    chk("capstone DSB/ISB cross-check", False, repr(e))

# C' image: architectural dsb sy / isb sy 0xF57FF04F / 0xF57FF06F (Rt=15)
spec = importlib.util.spec_from_file_location(
    "t289", os.path.join(REPO, "scripts/disassembly/t289_cprime_image.py"))
t289 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(t289)
words, labels, lit_addr = t289.assemble()
chk("C' dsb sy word present", words.count(0xF57FF04F) >= 1, f"count={words.count(0xF57FF04F)}")
chk("C' isb sy word present", words.count(0xF57FF06F) >= 1, f"count={words.count(0xF57FF06F)}")
chk("C' dsb/isb Rt field == 15", ((0xF57FF04F >> 12) & 0xF) == 15 and ((0xF57FF06F >> 12) & 0xF) == 15)
# C' program writes no lr: scan PROGRAM destinations
cprime_lr = []
for label, kind, args in t289.PROGRAM:
    flat = str(args)
    if kind in ("ldr_lit", "ldr", "ldr_p") and args[0] == "lr":
        cprime_lr.append((label, kind, args))
    if kind in ("add_i", "add_r", "subs_i", "mov_i", "movne_i", "mov_r", "movw") and args[0] == "lr":
        cprime_lr.append((label, kind, args))
chk("C' PROGRAM writes no lr", cprime_lr == [], f"{cprime_lr}")
# C' exit sequence: ... ldr pc, nop, TAIL word
idx = words.index(t289.TAIL)
chk("C' exit is ldr pc + nop + TAIL", words[idx - 2] == 0xE59FF000 and words[idx - 1] == 0xE320F000,
    f"idx={idx}")

print(f"\nt442-lr-gate: {oks} pass, {fails} fail")
sys.exit(1 if fails else 0)
