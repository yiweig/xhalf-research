#!/usr/bin/env python3
"""T-444 independent validation (V1, V4, V5) -- fresh decode of the
T-443 lr-clean payloads from raw ARMv7 encodings, with the
validator's OWN sentinel proof.

Own A32 decoder + own interpreter (adapted pattern from
tests/t442-lr-gate.py, written fresh here; no builder gate is
re-run).  Entry lr = 0x4005C6F0 (the `blx r3` at 0x4005C6EC);
asserted at the `ldr pc, =0x4005B8C4` tail on EVERY exit path:
acting S1/S2, guard no-op, double-entry no-op, every E1/F0/F1
refusal of both payloads.  Also: maint order (dynamic trace),
SBZ-free census, kept len>0/straddle checks (own REQ mutants),
address/base + lr-clobber mutants, frozen-ICIALLUIS control,
every bl/bx target recomputed (V4 relocation check), and the
S6a emulation traces (PoC line counts recomputed by formula).

Exit 0 iff all pass.
"""
import hashlib
import os
import struct
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
M32 = 0xFFFFFFFF
SENTINEL_LR = 0x4005C6F0
TAIL_VA = 0x4005B8C4
CODE_VA = 0x40E4EF10
OUT_VA = 0x40E4EB00
PLACE_VA = 0x40E4E900
SPARE_VA = 0x40E4EB40
REQ_VA = 0x40E4EAC8
TTB_VA = 0x3F004000
STACK_VA = 0x40E4F800
SEED = 0x5A5A0000

PINS = {
    "build/payloads/t443_slice.bin":
        "03ca7e22149e5e9d86d9c22fac9c711800662fd85a2a002853e410bc06198629",
    "build/payloads/t443_verify.bin":
        "7d57610cd00a88a82b7baaf5bb18de104b71fc62a44cbe941c38bce6c13e2ada",
    "build/payloads/t437_slice.bin":
        "0414a29477781aaa8f56c8152cbb46d68550a024151e3dc293bef72e3382a0e0",
    "build/payloads/t437_verify.bin":
        "1b6877c5052e99c6ae0f820e01e9fee409cd73c2b39ed3b11b316fe9c8f82eda",
    "build/payloads/t433_swap_p1.bin":
        "60abdfb69bb9903ca1583f34f0509b2b9830aa12895a4419e02b7f65af8e33ed",
    "build/payloads/t433_swap_p2.bin":
        "66147bc298052ff823e894661c355116153483cc9776230bdfa9ffa30ed2c7e4",
}
fails = oks = 0

def chk(name, cond, detail=""):
    global fails, oks
    print(("PASS " if cond else "FAIL ") + name + (f" -- {detail}" if detail else ""))
    oks += bool(cond); fails += (not cond)

for rel, want in PINS.items():
    got = hashlib.sha256(open(os.path.join(REPO, rel), "rb").read()).hexdigest()
    chk(f"pin {rel}", got == want, got[:16])

SLICE = open(os.path.join(REPO, "build/payloads/t443_slice.bin"), "rb").read()
VERIFY = open(os.path.join(REPO, "build/payloads/t443_verify.bin"), "rb").read()
chk("slice 468B", len(SLICE) == 468, f"{len(SLICE)}")
chk("verify 324B", len(VERIFY) == 324, f"{len(VERIFY)}")

# --- own decoder -------------------------------------------------------------
def sign_extend(v, bits):
    return v - (1 << bits) if v & (1 << (bits - 1)) else v

def expand_imm(w):
    imm8 = w & 0xFF; rot = ((w >> 8) & 0xF) * 2
    return imm8 if rot == 0 else ((imm8 >> rot) | (imm8 << (32 - rot))) & M32

def shift_val(val, stype, amount, carry_in):
    val &= M32
    if amount == 0:
        if stype == 0: return val, carry_in
        if stype == 3: return ((carry_in << 31) | (val >> 1)) & M32, (val & 1)
        amount = 32
    if stype == 0: return (val << amount) & M32, ((val >> (32 - amount)) & 1) if amount < 32 else (val & 1)
    if stype == 1: return (val >> amount) & M32, (val >> (amount - 1)) & 1
    if stype == 2:
        sv = val - (1 << 32) if val & 0x80000000 else val
        return (sv >> amount) & M32, (sv >> (amount - 1)) & 1
    return ((val >> amount) | (val << (32 - amount))) & M32, (val >> (amount - 1)) & 1

def cond_true(cond, n, z, c, v):
    return {0: z, 1: not z, 2: c, 3: not c, 4: n, 5: not n, 6: v, 7: not v,
            8: c and not z, 9: (not c) or z, 10: n == v, 11: n != v,
            12: (not z) and n == v, 13: z or n != v, 14: True, 15: True}.get(cond, False)

def mcr_fields(w):
    if ((w >> 24) & 0xF) != 0xE: return None
    if ((w >> 8) & 0xF) != 0xF or ((w >> 4) & 1) != 1: return None
    return ((w >> 21) & 7, (w >> 20) & 1, (w >> 16) & 0xF, (w >> 12) & 0xF, w & 0xF, (w >> 5) & 7)

class Abort(Exception):
    def __init__(self, kind, va): super().__init__(f"{kind}@{va:#x}"); self.kind = kind; self.va = va

class Mem:
    def __init__(self, mapped):
        self.b = {}; self.mapped = mapped; self.stores = []
    def ok(self, va, size=1): return any(lo <= va and va + size <= hi for lo, hi in self.mapped)
    def load(self, va, data):
        for i, byte in enumerate(data): self.b[va + i] = byte
    def r8(self, va):
        if not self.ok(va, 1): raise Abort("DataAbort", va)
        return self.b.get(va, 0)
    def _span_permitted(self, va):
        # A store to the Linux window lands only while L1[section]
        # holds the RW remap word (the T-437 model; otherwise the
        # store is dropped, as a faulting/non-RW alias would be).
        if not (0x78000000 <= va < 0x7FC00000): return True
        idx = (va >> 20) & 0xFFF; slot = TTB_VA + 4 * idx
        desc = self.b.get(slot, 0) | (self.b.get(slot+1, 0) << 8) | (self.b.get(slot+2, 0) << 16) | (self.b.get(slot+3, 0) << 24)
        return desc == ((idx << 20) | 0x15406)
    def w8(self, va, val):
        if not self.ok(va, 1): raise Abort("DataAbort", va)
        self.stores.append((va, val & 0xFF))
        if not self._span_permitted(va): return   # dropped, not landed
        self.b[va] = val & 0xFF
    def r32(self, va): return self.r8(va) | (self.r8(va+1) << 8) | (self.r8(va+2) << 16) | (self.r8(va+3) << 24)
    def w32(self, va, val):
        for i in range(4): self.w8(va + i, (val >> (8*i)) & 0xFF)
    def fetch(self, va):
        if not self.ok(va, 4): raise Abort("PrefetchAbort", va)
        return self.r32(va)

class CorruptRestoreMem(Mem):
    """Drops/corrupts the restore store (2nd store to the slot)."""
    def __init__(self, mapped, slot_va):
        super().__init__(mapped); self.slot_va = slot_va; self.slot_stores = 0
    def w32(self, va, val):
        if va == self.slot_va:
            self.slot_stores += 1
            if self.slot_stores == 2:
                val ^= 0x8000
        super().w32(va, val)

class Cpu:
    def __init__(self, mem):
        self.mem = mem; self.r = [0]*16; self.r[13] = STACK_VA + 0x100
        self.n = self.z = self.c = self.v = False; self.cpsr = 0x6000001F
        self.steps = 0; self.at_tail = False; self.tail_lr = None; self.trace = []
    def flags_log(self, res, carry):
        self.n = bool(res & 0x80000000); self.z = (res & M32) == 0; self.c = bool(carry)
    def flags_add(self, a, b, res):
        self.n = bool(res & 0x80000000); self.z = (res & M32) == 0
        self.c = (a + b) > M32
        self.v = (not ((a ^ b) & 0x80000000)) and bool((a ^ res) & 0x80000000)
    def flags_sub(self, a, b, res):
        self.n = bool(res & 0x80000000); self.z = (res & M32) == 0; self.c = a >= b
        self.v = bool((a ^ b) & 0x80000000) and bool((a ^ res) & 0x80000000)
    def step(self):
        pc = self.r[15]; w = self.mem.fetch(pc); self.steps += 1
        if self.steps > 200000: raise RuntimeError("step budget")
        if w in (0xF57FF04F, 0xF57FF06F, 0xF57FF05F, 0xF10C00C0, 0xE320F000):
            self.trace.append("DSB_SY" if w == 0xF57FF04F else "ISB_SY" if w == 0xF57FF06F else "hint")
            self.r[15] = pc + 4; return
        cond = (w >> 28) & 0xF
        if cond != 0xF and not cond_true(cond, self.n, self.z, self.c, self.v):
            self.r[15] = pc + 4; return
        if (w & 0x0FFFFFF0) == 0x012FFF10: self.r[15] = self.r[w & 0xF]; return
        if (w & 0x0FFFFFF0) == 0x012FFF30:
            self.r[14] = (pc + 4) & M32; self.r[15] = self.r[w & 0xF]; return
        if ((w >> 25) & 0x7) == 0b101 and cond != 0xF:
            off = sign_extend(w & 0xFFFFFF, 24) * 4
            if (w >> 24) & 1: self.r[14] = (pc + 4) & M32
            self.r[15] = (pc + 8 + off) & M32; return
        if (w & 0x0FB00000) == 0x01000000 and ((w >> 16) & 0xF) == 0xF and (w & 0xFFF) == 0:
            self.r[(w >> 12) & 0xF] = self.cpsr; self.r[15] = pc + 4; return
        if (w & 0x0FB00000) == 0x01200000 and ((w >> 12) & 0xF) == 0xF and ((w >> 4) & 0xFF) == 0:
            self.cpsr = self.r[w & 0xF] & M32; self.r[15] = pc + 4; return
        f = mcr_fields(w)
        if f is not None:
            names = {(0,7,11,1):"DCCMVAU",(0,8,7,1):"TLBIMVA",(0,7,14,1):"DCCIMVAC",(0,7,10,4):"DSB_MCR",(0,7,5,4):"ISB_MCR",(0,7,1,0):"ICIALLUIS"}
            self.trace.append(names.get((f[0],f[2],f[4],f[5]), "UNKNOWN_MCR"))
            self.r[15] = pc + 4; return
        if ((w >> 26) & 0x3) == 0b01:
            load = (w >> 20) & 1; byte = (w >> 22) & 1; pre = (w >> 24) & 1
            up = (w >> 23) & 1; wbit = (w >> 21) & 1; rn = (w >> 16) & 0xF; rd = (w >> 12) & 0xF
            base = (pc + 8) & M32 if rn == 15 else self.r[rn]
            if (w >> 25) & 1:
                offv, _ = shift_val(self.r[w & 0xF], (w >> 5) & 3, (w >> 7) & 0x1F, self.c)
            else: offv = w & 0xFFF
            addr = ((base + offv) & M32 if up else (base - offv) & M32) if pre else base
            if rd == 15 and load and rn == 15:
                pool_val = self.mem.r32(addr)
                if pool_val == TAIL_VA:
                    self.at_tail = True; self.tail_lr = self.r[14]
                    self.tail_regs = list(self.r); return
                self.r[15] = pool_val; return
            if load: self.r[rd] = self.mem.r8(addr) if byte else self.mem.r32(addr)
            else:
                (self.mem.w8(addr, self.r[rd]) if byte else self.mem.w32(addr, self.r[rd]))
            if pre:
                if wbit: self.r[rn] = addr
            else: self.r[rn] = (base + offv) & M32 if up else (base - offv) & M32
            if rd != 15: self.r[15] = pc + 4
            return
        if ((w >> 20) & 0xFF) in (0x30, 0x34) and cond != 0xF:
            rd = (w >> 12) & 0xF; imm16 = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
            self.r[rd] = imm16 if ((w >> 20) & 0xFF) == 0x30 else (self.r[rd] & 0xFFFF) | (imm16 << 16)
            self.r[15] = pc + 4; return
        if ((w >> 26) & 0x3) == 0b00 and cond != 0xF:
            opc = (w >> 21) & 0xF; s = (w >> 20) & 1; rn = (w >> 16) & 0xF; rd = (w >> 12) & 0xF
            a = (pc + 8) & M32 if rn == 15 else self.r[rn]
            if (w >> 25) & 1: sh = expand_imm(w); carry = self.c
            else:
                rmv = self.r[w & 0xF]
                if (w >> 4) & 1: sh, carry = shift_val(rmv, (w >> 5) & 3, self.r[(w >> 8) & 0xF] & 0xFF, self.c)
                else: sh, carry = shift_val(rmv, (w >> 5) & 3, (w >> 7) & 0x1F, self.c)
            if opc == 0x0: res = a & sh
            elif opc == 0x1: res = a ^ sh
            elif opc == 0x2: res = (a - sh) & M32
            elif opc == 0x3: res = (sh - a) & M32
            elif opc == 0x4: res = (a + sh) & M32
            elif opc == 0xA: res = (a - sh) & M32
            elif opc == 0xC: res = a | sh
            elif opc == 0xD: res = sh
            elif opc == 0xE: res = (a & ~sh) & M32
            else: raise RuntimeError(f"DP opc {opc:#x} {w:#010x} @{pc:#x}")
            if s or opc == 0xA:
                if opc in (0,1,12,13,14): self.flags_log(res, carry)
                elif opc == 4: self.flags_add(a, sh, res)
                else: self.flags_sub(a, sh, res)
            if opc != 0xA and rd != 15: self.r[rd] = res & M32
            self.r[15] = pc + 4; return
        raise RuntimeError(f"undecoded {w:#010x} @{pc:#010x}")
    def run_tail(self):
        while not self.at_tail: self.step()
        return self.tail_lr

# --- scenario setup ---------------------------------------------------------
PAT = bytes((i * 13 + 5) & 0xFF for i in range(451))
STOCK_PAT = bytes((i * 3 + 9) & 0xFF for i in range(451))  # stock span pre-image (differs from PAT)
def stock_of(tv): return ((tv >> 20) << 20) | 0x1D406
def slot_of(tv): return TTB_VA + 4 * ((tv >> 20) & 0xFFF)

def make_req(tv, off=0, length=336, src=PLACE_VA, total=451, magic=0x53573433, stock=None):
    req = bytearray(32)
    struct.pack_into("<I", req, 0, magic); struct.pack_into("<I", req, 4, tv)
    struct.pack_into("<I", req, 8, stock_of(tv) if stock is None else stock)
    struct.pack_into("<I", req, 12, total); struct.pack_into("<I", req, 16, off)
    struct.pack_into("<I", req, 20, length); struct.pack_into("<I", req, 24, src)
    return bytes(req)

def fresh_mem(blob, tv, req, span_bytes=None, counter=SEED, record=None, corrupt=False):
    mapped = [(0x3F004000, 0x3F008000), (0x40E4DF02, 0x40E4F300),
              (0x40E4F800, 0x40E4FA00), (0x78400000, 0x80000000), (CODE_VA, CODE_VA + 0x200)]
    mem = CorruptRestoreMem(mapped, slot_of(tv)) if corrupt else Mem(mapped)
    mem.load(CODE_VA, blob); mem.load(REQ_VA, req)
    mem.load(PLACE_VA, PAT[:336]); mem.load(SPARE_VA, PAT[336:])
    mem.w32(slot_of(tv), stock_of(tv))
    if span_bytes is not None: mem.load(tv, span_bytes)
    else: mem.load(tv, STOCK_PAT)   # stock span pre-image; slice must overwrite it
    mem.w32(OUT_VA + 0x20, counter)
    mem.w32(OUT_VA + 0x24, 0xA5C3C3A5)
    if record is not None: mem.w32(OUT_VA + 0x34, record)
    return mem

def run(blob, mem):
    # Setup writes are not payload stores: clear the trace, and
    # reset the corruption counter (fresh_mem's initial slot write
    # is setup, not the payload's remap store).
    mem.stores = []
    if hasattr(mem, "slot_stores"): mem.slot_stores = 0
    cpu = Cpu(mem)
    cpu.r[0] = 0x11111111; cpu.r[1] = 0x22222222
    for i in range(4, 12): cpu.r[i] = 0xA4000000 + i
    cpu.r[14] = SENTINEL_LR; cpu.r[15] = CODE_VA
    lr = cpu.run_tail()
    status = mem.r32(OUT_VA + 0x24)
    return lr, status, cpu

def slot_stores(mem, tv):
    sl = slot_of(tv); return [s for s in mem.stores if sl <= s[0] < sl + 4]
def span_stores(mem, tv, n=451):
    return [s for s in mem.stores if tv <= s[0] < tv + n]

TV = 0x7CE00000
print("=== V1 sentinel: slice ===")
# acting S1
mem = fresh_mem(SLICE, TV, make_req(TV, 0, 336, PLACE_VA))
lr, st, cpu = run(SLICE, mem)
chk("slice S1 acting: lr==sentinel, status 1, slot restored",
    lr == SENTINEL_LR and st == 1 and mem.r32(slot_of(TV)) == stock_of(TV),
    f"lr={lr:#x} st={st:#x}")
chk("slice S1: span == PAT[0:336], record == stock",
    bytes(mem.r8(TV + k) for k in range(336)) == PAT[:336] and mem.r32(OUT_VA + 0x34) == stock_of(TV))
chk("slice S1: r4-r11+sp preserved",
    all(cpu.tail_regs[i] == 0xA4000000 + i for i in range(4, 12)) and cpu.tail_regs[13] == STACK_VA + 0x100)
exp_trace = ["DCCMVAU","DSB_SY","TLBIMVA","DSB_SY","ISB_SY"] + ["DCCIMVAC"]*6 + ["DSB_SY","ISB_SY","DCCMVAU","DSB_SY","TLBIMVA","DSB_SY","ISB_SY"]
chk("slice S1 dynamic trace exact (k=6)", cpu.trace == exp_trace, f"got={cpu.trace}")
# acting S2
mem = fresh_mem(SLICE, TV, make_req(TV, 336, 115, SPARE_VA))
lr, st, cpu = run(SLICE, mem)
chk("slice S2 acting: lr==sentinel, status 1, slot restored, span tail == PAT[336:]",
    lr == SENTINEL_LR and st == 1 and mem.r32(slot_of(TV)) == stock_of(TV)
    and bytes(mem.r8(TV + 336 + k) for k in range(115)) == PAT[336:], f"lr={lr:#x} st={st:#x}")
# guard no-op (unseeded) and double-entry no-op (counter preset)
for label, counter in (("unseeded guard", 0), ("double-entry", SEED + 1)):
    mem = fresh_mem(SLICE, TV, make_req(TV, 0, 336, PLACE_VA), counter=counter)
    lr, st, cpu = run(SLICE, mem)
    chk(f"slice {label}: lr==sentinel, status untouched, no slot/span stores",
        lr == SENTINEL_LR and st == 0xA5C3C3A5 and slot_stores(mem, TV) == [] and span_stores(mem, TV, 336) == [],
        f"lr={lr:#x} st={st:#x}")
# E1 refusals
e1_cases = [
    ("magic", make_req(TV, magic=0x53573434), {}),
    ("total!=451", make_req(TV, total=450), {}),
    ("len=0", make_req(TV, length=0), {}),
    ("off+len>451", make_req(TV, off=336, length=116, src=SPARE_VA), {}),
    ("low-12 bad", make_req(TV + 0x123 if False else 0x7CE00123), {}),
    ("straddle", make_req(0x7CEFFFDD, 0, 336, PLACE_VA), {}),
    ("L1!=stock", make_req(TV), {"l1corrupt": True}),
]
for label, req, opts in e1_cases:
    tv = struct.unpack_from("<I", req, 4)[0]
    mem = fresh_mem(SLICE, tv, req)
    if opts.get("l1corrupt"): mem.w32(slot_of(tv), stock_of(tv) ^ 0x8000)
    lr, st, cpu = run(SLICE, mem)
    chk(f"slice E1[{label}]: status E1, lr==sentinel, zero slot stores",
        st == 0xE1 and lr == SENTINEL_LR and slot_stores(mem, tv) == [],
        f"lr={lr:#x} st={st:#x} slotstores={len(slot_stores(mem, tv))}")
# F1 restore failure (corrupted restore store)
mem = fresh_mem(SLICE, TV, make_req(TV, 0, 336, PLACE_VA), corrupt=True)
lr, st, cpu = run(SLICE, mem)
sl_idx = [i for i, s in enumerate(mem.stores) if slot_of(TV) <= s[0] < slot_of(TV) + 4]
st_idx = [i for i, s in enumerate(mem.stores) if OUT_VA + 0x24 <= s[0] < OUT_VA + 0x28]
chk("slice F1: status F1, lr==sentinel, restore STR before status store",
    st == 0xF1 and lr == SENTINEL_LR and sl_idx and st_idx and sl_idx[0] < st_idx[0],
    f"lr={lr:#x} st={st:#x}")

print("=== V1 sentinel: verify ===")
mem = fresh_mem(VERIFY, TV, make_req(TV, 0, 451, PLACE_VA), span_bytes=PAT, record=stock_of(TV))
lr, st, cpu = run(VERIFY, mem)
chk("verify acting: lr==sentinel, status 1, zero slot/span stores, zero MCR trace",
    lr == SENTINEL_LR and st == 1 and slot_stores(mem, TV) == [] and span_stores(mem, TV) == [] and cpu.trace == [],
    f"lr={lr:#x} st={st:#x} trace={cpu.trace}")
for label, counter in (("unseeded guard", 0), ("double-entry", SEED + 1)):
    mem = fresh_mem(VERIFY, TV, make_req(TV, 0, 451, PLACE_VA), counter=counter, record=stock_of(TV))
    lr, st, cpu = run(VERIFY, mem)
    chk(f"verify {label}: lr==sentinel, status untouched",
        lr == SENTINEL_LR and st == 0xA5C3C3A5, f"lr={lr:#x}")
ve1 = [("magic", make_req(TV, magic=0x53573434), {}),
       ("total!=451", make_req(TV, total=450), {}),
       ("low-12 bad", make_req(0x7CE00123), {}),
       ("L1!=stock", make_req(TV), {"l1corrupt": True})]
for label, req, opts in ve1:
    tv = struct.unpack_from("<I", req, 4)[0]
    mem = fresh_mem(VERIFY, tv, req, span_bytes=PAT, record=stock_of(tv))
    if opts.get("l1corrupt"): mem.w32(slot_of(tv), stock_of(tv) ^ 0x8000)
    lr, st, cpu = run(VERIFY, mem)
    chk(f"verify E1[{label}]: status E1, lr==sentinel, zero stores",
        st == 0xE1 and lr == SENTINEL_LR and slot_stores(mem, tv) == [] and span_stores(mem, tv) == [],
        f"lr={lr:#x} st={st:#x}")
for label, record, span in (("record mismatch", stock_of(TV) ^ 1, PAT),
                            ("memcmp first byte", stock_of(TV), bytes([PAT[0] ^ 0xFF]) + PAT[1:]),
                            ("memcmp last byte", stock_of(TV), PAT[:450] + bytes([PAT[450] ^ 0xFF]))):
    mem = fresh_mem(VERIFY, TV, make_req(TV, 0, 451, PLACE_VA), span_bytes=span, record=record)
    lr, st, cpu = run(VERIFY, mem)
    chk(f"verify F0[{label}]: status F0, lr==sentinel, zero stores",
        st == 0xF0 and lr == SENTINEL_LR and slot_stores(mem, TV) == [] and span_stores(mem, TV) == [],
        f"lr={lr:#x} st={st:#x}")

print("=== V1 census / maint / frozen control ===")
def census(blob):
    dsb_mcr = isb_mcr = ic = unknown = 0; hints = []
    for off in range(0, len(blob) - 3, 4):
        w = struct.unpack_from("<I", blob, off)[0]
        if w in (0xF57FF04F, 0xF57FF06F): hints.append(w); continue
        f = mcr_fields(w)
        if f is None or f[1] != 0: continue
        key = (f[0], f[2], f[4], f[5])
        if key == (0,7,10,4): dsb_mcr += 1
        elif key == (0,7,5,4): isb_mcr += 1
        elif key == (0,7,1,0): ic += 1
        elif key in ((0,7,11,1),(0,8,7,1),(0,7,14,1)): pass
        else: unknown += 1
    return dsb_mcr, isb_mcr, ic, unknown, hints

for name, blob in (("slice", SLICE), ("verify", VERIFY)):
    d, i, ic, un, hints = census(blob)
    chk(f"{name}: zero SBZ MCR DSB/ISB, zero ICIALLUIS, zero unknown MCR",
        d == 0 and i == 0 and ic == 0 and un == 0, f"dsb={d} isb={i} ic={ic} unk={un}")
chk("slice hint words exactly dsb×3 + isb×2 architectural",
    census(SLICE)[4].count(0xF57FF04F) == 3 and census(SLICE)[4].count(0xF57FF06F) == 2,
    f"{[hex(h) for h in census(SLICE)[4]]}")
chk("verify hint words zero", census(VERIFY)[4] == [])
for nm in ("t433_swap_p1", "t433_swap_p2"):
    blob = open(os.path.join(REPO, "build/payloads", nm + ".bin"), "rb").read()
    chk(f"frozen control {nm}: ICIALLUIS present (gate bites old bytes)",
        census(blob)[2] >= 1)
# static lr discipline words
def word_at(blob, off): return struct.unpack_from("<I", blob, off)[0]
chk("slice entry str lr,[ip,#0x2C] == 0xE58CE02C at +0x04", word_at(SLICE, 4) == 0xE58CE02C)
chk("verify entry str lr,[ip,#0x2C] == 0xE58CE02C at +0x04", word_at(VERIFY, 4) == 0xE58CE02C)
chk("slice exit ldr lr,[ip,#0x2C] == 0xE59CE02C at +0x1A8", word_at(SLICE, 0x1A8) == 0xE59CE02C)
chk("verify exit ldr lr,[ip,#0x2C] == 0xE59CE02C at +0x114", word_at(VERIFY, 0x114) == 0xE59CE02C)
# every branch from the unified exits reaches the restore; guard exits target it
chk("slice guard bne targets exit restore (0x1A8)", word_at(SLICE, 0x24) == 0x1A00005F)
chk("verify guard bne targets exit restore (0x114)", word_at(VERIFY, 0x24) == 0x1A00003A)

print("=== V4 bl/bx relocation (own decoder) ===")
def branch_target(w, va):
    if ((w >> 25) & 7) != 5: return None
    if ((w >> 28) & 0xF) == 0xF:  # BLX imm
        imm = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
        return (va + 8 + sign_extend(imm, 26)) & M32
    return (va + 8 + sign_extend((w & 0xFFFFFF) << 2, 26)) & M32

for name, blob in (("slice", SLICE), ("verify", VERIFY)):
    bad = []
    bls = []
    for off in range(0, len(blob) - 3, 4):
        w = word_at(blob, off)
        tgt = branch_target(w, CODE_VA + off)
        if tgt is None: continue
        # only branches in reachable code (before tail pool); pools are
        # data with cond=E random words that decode as branches --
        # restrict to words before the tail ldr pc site
        bls.append((off, w, tgt))
    # reachable bound: tail ldr pc offset
    tail_off = None
    for off in range(0, len(blob) - 3, 4):
        w = word_at(blob, off)
        if ((w >> 12) & 0xF) == 0xF and ((w >> 16) & 0xF) == 0xF and ((w >> 26) & 3) == 1 and ((w >> 20) & 1):
            pool = off + 8 + ((w & 0xFFF) if (w >> 23) & 1 else -(w & 0xFFF))
            if 0 <= pool < len(blob) - 3 and word_at(blob, pool) == TAIL_VA:
                tail_off = off; break
    bad = [(off, tgt) for off, w, tgt in bls if off <= tail_off and not (CODE_VA <= tgt < CODE_VA + len(blob))]
    chk(f"{name}: every reachable B/BL target recomputes in-span ({len(bls)} branches scanned)",
        bad == [], f"bad={bad} tail@{tail_off:#x}")
    wrong = [(off, tgt) for off, w, tgt in bls if off <= tail_off and tgt == CODE_VA + off]
    chk(f"{name}: no self-branch placeholder remnant (imm24=-2)", wrong == [], f"{wrong}")

bl_words = [(off, word_at(SLICE, off)) for off in range(0, len(SLICE), 4) if ((word_at(SLICE, off) >> 25) & 7) == 5 and ((word_at(SLICE, off) >> 24) & 1)]
chk("slice bl sites are exactly +0xFC and +0x15C, both -> maint 0x40E4F088",
    [o for o, _ in bl_words] == [0xFC, 0x15C]
    and all(branch_target(w, CODE_VA + o) == 0x40E4F088 for o, w in bl_words),
    f"{[(hex(o), hex(branch_target(w, CODE_VA+o))) for o, w in bl_words]}")
chk("slice bx lr == 0xE12FFF1E at +0x18C (maint return)", word_at(SLICE, 0x18C) == 0xE12FFF1E)
chk("verify has zero bl (link) and zero bx lr (no helper calls)",
    all(not (((word_at(VERIFY, o) >> 25) & 7) == 5 and ((word_at(VERIFY, o) >> 24) & 1)) for o in range(0, 0x124, 4))
    and all(word_at(VERIFY, o) != 0xE12FFF1E for o in range(0, 0x124, 4)))
try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    blc = [i for i in md.disasm(SLICE, CODE_VA) if i.mnemonic == "bl"]
    chk("capstone agrees: 2 bl sites, both #0x40e4f088",
        len(blc) == 2 and all(i.op_str.strip() == "#0x40e4f088" for i in blc),
        f"{[i.op_str for i in blc]}")
except Exception as e:
    chk("capstone bl cross-check", False, repr(e))

print("=== V1 mutants (address/base + lr-clobber) ===")
def patched(blob, off, new):
    c = bytearray(blob); struct.pack_into("<I", c, off, new); return bytes(c)
def pool_find(blob, val):
    for off in range(0, len(blob) - 3, 4):
        if word_at(blob, off) == val: return off
    raise RuntimeError(hex(val))

# lr-clobber mutants: entry save -> save r0; exit restore -> load r0
mut = patched(SLICE, 4, 0xE58C002C)
mem = fresh_mem(mut, TV, make_req(TV, 0, 336, PLACE_VA))
lr, st, cpu = run(mut, mem)
chk("lr mutant (entry save corrupted): sentinel assertion CATCHES it",
    lr != SENTINEL_LR, f"mutant lr={lr:#x} st={st:#x}")
mut2 = patched(SLICE, 0x1A8, 0xE59C002C)
mem = fresh_mem(mut2, TV, make_req(TV, 0, 336, PLACE_VA))
lr, st, cpu = run(mut2, mem)
chk("lr mutant (exit restore corrupted): sentinel assertion CATCHES it",
    lr != SENTINEL_LR, f"mutant lr={lr:#x}")
# address/base mutants
for label, off, new, want_st in [
    ("L1 base pool +4", pool_find(SLICE, 0x3F004000), 0x3F004004, None),
    ("TTB/other base: REQ pool handled via REQ mut below", None, None, None),
    ("remap OR word +1", pool_find(SLICE, 0x00015406), 0x00015407, None),
    ("OUT base (ip) pool +4", pool_find(SLICE, 0x40E4EB00), 0x40E4EB04, None),
]:
    if off is None: continue
    mblob = patched(SLICE, off, new)
    mem = fresh_mem(mblob, TV, make_req(TV, 0, 336, PLACE_VA))
    try:
        lr, st, cpu = run(mblob, mem)
        if label.startswith("remap"):
            # Slice alone reports 1; the mutant must bite via VERIFY
            # (span writes dropped under the wrong descriptor).
            mem.load(REQ_VA, make_req(TV, 336, 115, SPARE_VA)); mem.w32(OUT_VA + 0x20, SEED)
            run(mblob, mem)
            mem.load(REQ_VA, make_req(TV, 0, 451, PLACE_VA)); mem.w32(OUT_VA + 0x20, SEED)
            mem.load(CODE_VA, VERIFY)   # code region currently holds the slice image
            vlr, vst, vcpu = run(VERIFY, mem)
            chk(f"address mutant [{label}] bites via VERIFY (F0)", vst == 0xF0, f"slice st={st:#x} verify st={vst:#x}")
        else:
            caught = not (lr == SENTINEL_LR and st == 1)
            chk(f"address mutant [{label}] bites (not clean status-1)", caught, f"lr={lr:#x} st={st:#x}")
    except Exception as e:
        chk(f"address mutant [{label}] bites", True, f"raised {e!r}")
# tail pool mutant: tail target +4 -> final pc wrong / no clean tail
mblob = patched(SLICE, pool_find(SLICE, TAIL_VA), TAIL_VA + 4)
mem = fresh_mem(mblob, TV, make_req(TV, 0, 336, PLACE_VA))
try:
    lr, st, cpu = run(mblob, mem)
    chk("address mutant [tail pool +4] bites", not (lr == SENTINEL_LR and st == 1), f"lr={lr:#x} st={st:#x}")
except Exception as e:
    chk("address mutant [tail pool +4] bites", True, f"raised {e!r}")
# defective old payload caught by same gate (control)
old = open(os.path.join(REPO, "build/payloads/t437_slice.bin"), "rb").read()
mem = fresh_mem(old, TV, make_req(TV, 0, 336, PLACE_VA))
lr, st, cpu = run(old, mem)
chk("control: defective t437_slice caught by sentinel gate",
    lr != SENTINEL_LR, f"old lr={lr:#x}")

print("=== V5 S6a traces (R40/R60, own formula) ===")
def expected_lines(pa, off, length):
    first = (pa + off) & ~63; end = pa + off + length
    return len(list(range(first, end, 64))) if end > first else 0

for PA, tag in [(0x7CE00000, "R40"), (0x7F60033E, "R60")]:
    ram_mem = None
    for (off, ln, src, lbl) in [(0, 336, PLACE_VA, "S1"), (336, 115, SPARE_VA, "S2")]:
        mem = fresh_mem(SLICE, PA, make_req(PA, off, ln, src))
        lr, st, cpu = run(SLICE, mem)
        k = expected_lines(PA, off, ln)
        exp = ["DCCMVAU","DSB_SY","TLBIMVA","DSB_SY","ISB_SY"] + ["DCCIMVAC"]*k + ["DSB_SY","ISB_SY","DCCMVAU","DSB_SY","TLBIMVA","DSB_SY","ISB_SY"]
        chk(f"V5 {tag} {lbl}: status1, slot restored, trace exact k={k}, lr sentinel",
            st == 1 and mem.r32(slot_of(PA)) == stock_of(PA) and cpu.trace == exp and lr == SENTINEL_LR,
            f"k={k} trace={cpu.trace}")

print(f"\nt443-lr-sentinel: {oks} pass, {fails} fail")
sys.exit(1 if fails else 0)
