#!/usr/bin/env python3
"""T-308 helper: tiny A32 interpreter for the 2.00 first-stage (UPD) slice.

Read-only, deterministic, fail-closed:
  * the slice SHA-256 is pinned and checked before use;
  * any instruction outside the modelled subset raises Unmodelled;
  * any read of an address that is neither the slice, a declared zero-init
    window, nor written RAM raises Unmodelled.
Calls to addresses in `hle` are replaced by Python models (the models are
named and documented in t308_f270_plainfile.py; every one is a statement about
the callee, not a proof of it).
"""
import hashlib
import os
import struct

UPD_PATH = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
APP_PATH = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
BASE = 0x40000000
SENT = 0xFFFF0000


class Unmodelled(Exception):
    pass


class Halt(Exception):
    pass


def repo_root():
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.dirname(os.path.dirname(here))


def load_pinned(rel, sha):
    p = os.path.join(repo_root(), rel)
    b = open(p, "rb").read()
    h = hashlib.sha256(b).hexdigest()
    if h != sha:
        raise SystemExit("FAIL CLOSED: %s sha256 %s != pinned %s" % (rel, h, sha))
    return b


def s32(x):
    x &= 0xFFFFFFFF
    return x - (1 << 32) if x & 0x80000000 else x


class Mem:
    PAGE = 0xFFF

    def __init__(self, image, zero_windows):
        self.img = image
        self.pages = {}
        self.zw = zero_windows
        self.mmio_read = {}      # addr -> callable()/int
        self.mmio_log = []       # (kind, addr, value)

    def _img_has(self, a):
        return BASE <= a < BASE + len(self.img)

    def _page(self, a, create):
        k = a >> 12
        pg = self.pages.get(k)
        if pg is None and create:
            pg = bytearray(4096)
            lo = k << 12
            if self._img_has(lo):
                chunk = self.img[lo - BASE: lo - BASE + 4096]
                pg[:len(chunk)] = chunk
            self.pages[k] = pg
        return pg

    def rb(self, a):
        a &= 0xFFFFFFFF
        pg = self.pages.get(a >> 12)
        if pg is not None:
            return pg[a & 0xFFF]
        if self._img_has(a):
            return self.img[a - BASE]
        for lo, hi in self.zw:
            if lo <= a < hi:
                return 0
        raise Unmodelled("read of unmapped address 0x%08x" % a)

    def wb(self, a, v):
        a &= 0xFFFFFFFF
        pg = self._page(a, True)
        pg[a & 0xFFF] = v & 0xFF

    def r32(self, a):
        if a in self.mmio_read:
            v = self.mmio_read[a]
            v = v() if callable(v) else v
            self.mmio_log.append(("R32", a, v))
            return v
        if a & 3:
            raise Unmodelled("unaligned word read 0x%08x" % a)
        return self.rb(a) | self.rb(a + 1) << 8 | self.rb(a + 2) << 16 | self.rb(a + 3) << 24

    def w32(self, a, v):
        if a & 3:
            raise Unmodelled("unaligned word write 0x%08x" % a)
        for i in range(4):
            self.wb(a + i, (v >> (8 * i)) & 0xFF)

    def r8(self, a):
        if a in self.mmio_read:
            v = self.mmio_read[a]
            v = v() if callable(v) else v
            self.mmio_log.append(("R8", a, v))
            return v
        return self.rb(a)

    def r16(self, a):
        if a in self.mmio_read:
            v = self.mmio_read[a]
            v = v() if callable(v) else v
            self.mmio_log.append(("R16", a, v))
            return v
        if a & 1:
            raise Unmodelled("unaligned halfword read 0x%08x" % a)
        return self.rb(a) | self.rb(a + 1) << 8

    def write_bytes(self, a, data):
        for i, b in enumerate(data):
            self.wb(a + i, b)

    def bulk_write(self, a, data):
        """Fast path for large writes (file contents)."""
        i = 0
        n = len(data)
        while i < n:
            pg = self._page(a + i, True)
            off = (a + i) & 0xFFF
            k = min(4096 - off, n - i)
            pg[off:off + k] = data[i:i + k]
            i += k

    def read_bytes(self, a, n):
        return bytes(self.rb(a + i) for i in range(n))

    def cstr(self, a, limit=256):
        out = bytearray()
        for i in range(limit):
            b = self.rb(a + i)
            if b == 0:
                break
            out.append(b)
        return bytes(out).decode("latin1")


class CPU:
    def __init__(self, mem):
        self.m = mem
        self.r = [0] * 16
        self.N = self.Z = self.C = self.V = 0
        self.hle = {}
        self.log = []
        self.steps = 0
        self.pcs = set()
        self.cpsr_mode = 0x13   # model assumption: SVC, only used by mrs/msr
        self.irq_masked = None  # last cpsid i seen
        self.stop_at = {}       # addr -> label: stop and report instead of executing
        self.stop_outside = None  # (lo,hi): once set, a pc outside [lo,hi) that is not HLE ends the run

    # ---------------- helpers ----------------
    def cond(self, c):
        N, Z, C, V = self.N, self.Z, self.C, self.V
        t = (Z == 1, Z == 0, C == 1, C == 0, N == 1, N == 0, V == 1, V == 0,
             C == 1 and Z == 0, C == 0 or Z == 1, N == V, N != V,
             Z == 0 and N == V, Z == 1 or N != V, True)[c]
        return t

    def rd(self, n, pc):
        return (pc + 8) & 0xFFFFFFFF if n == 15 else self.r[n]

    @staticmethod
    def shifter(val, typ, amt, carry_in, imm_form):
        val &= 0xFFFFFFFF
        if typ == 0:  # LSL
            if amt == 0:
                return val, carry_in
            if amt < 32:
                return (val << amt) & 0xFFFFFFFF, (val >> (32 - amt)) & 1
            if amt == 32:
                return 0, val & 1
            return 0, 0
        if typ == 1:  # LSR
            if imm_form and amt == 0:
                amt = 32
            if amt == 0:
                return val, carry_in
            if amt < 32:
                return val >> amt, (val >> (amt - 1)) & 1
            if amt == 32:
                return 0, (val >> 31) & 1
            return 0, 0
        if typ == 2:  # ASR
            if imm_form and amt == 0:
                amt = 32
            if amt == 0:
                return val, carry_in
            sv = s32(val)
            if amt >= 32:
                return (0xFFFFFFFF if sv < 0 else 0), (1 if sv < 0 else 0)
            return (sv >> amt) & 0xFFFFFFFF, (val >> (amt - 1)) & 1
        # ROR / RRX
        if imm_form and amt == 0:
            return ((carry_in << 31) | (val >> 1)) & 0xFFFFFFFF, val & 1
        amt &= 31
        if amt == 0:
            return val, (val >> 31) & 1 if not imm_form else carry_in
        return ((val >> amt) | (val << (32 - amt))) & 0xFFFFFFFF, (val >> (amt - 1)) & 1

    def setnz(self, v):
        self.N = (v >> 31) & 1
        self.Z = 1 if (v & 0xFFFFFFFF) == 0 else 0

    # ---------------- run ----------------
    def call(self, addr, args=(), lr=SENT, max_steps=3_000_000, sp=0x4FFF0000):
        self.r = [0] * 16
        for i, a in enumerate(args):
            self.r[i] = a & 0xFFFFFFFF
        self.r[13] = sp
        self.r[14] = lr
        self.r[15] = addr
        return self.run(max_steps)

    def run(self, max_steps):
        n = 0
        while True:
            pc = self.r[15]
            if pc == SENT:
                return "return"
            if pc in self.stop_at:
                return "stop:" + self.stop_at[pc]
            if self.stop_outside and pc not in self.hle and not (self.stop_outside[0] <= pc < self.stop_outside[1]):
                return "stop:jump"
            if pc in self.hle:
                self.hle[pc](self)
                self.r[15] = self.r[14]
                continue
            self.step()
            n += 1
            self.steps += 1
            if n > max_steps:
                raise Unmodelled("step budget exceeded at pc=0x%08x" % self.r[15])

    # ---------------- single step ----------------
    def step(self):
        m = self.m
        pc = self.r[15]
        if pc & 3:
            raise Unmodelled("misaligned pc 0x%08x" % pc)
        w = m.r32(pc)
        self.pcs.add(pc)
        cc = w >> 28
        nxt = (pc + 4) & 0xFFFFFFFF
        if cc == 0xF:
            self.uncond(w, pc)
            self.r[15] = nxt
            return
        if not self.cond(cc):
            self.r[15] = nxt
            return
        r = self.r
        top = (w >> 25) & 7
        # ---- BX / BLX reg / MRS / MSR / misc (checked before DP) ----
        if (w & 0x0FFFFFF0) == 0x012FFF30:   # blx rm
            t = r[w & 15]
            if t & 1:
                raise Unmodelled("blx to Thumb target 0x%08x at 0x%08x" % (t, pc))
            r[14] = nxt
            r[15] = t
            return
        if (w & 0x0FFFFFF0) == 0x012FFF10:   # bx rm
            t = r[w & 15]
            if t & 1:
                raise Unmodelled("bx to Thumb target at 0x%08x" % pc)
            r[15] = t
            return
        if (w & 0x0FBF0FFF) == 0x010F0000:   # mrs rd, apsr/cpsr
            r[(w >> 12) & 15] = (self.N << 31 | self.Z << 30 | self.C << 29 | self.V << 28 | self.cpsr_mode)
            r[15] = nxt
            return
        if (w & 0x0FF0FFF0) == 0x0120F000:   # msr cpsr_<fields>, rm
            fm = (w >> 16) & 15
            if fm != 1:
                raise Unmodelled("msr with field mask %x at 0x%08x" % (fm, pc))
            self.log.append(("msr_cpsr_c", pc, r[w & 15] & 0xFF))
            r[15] = nxt
            return
        if (w & 0x0FF00000) == 0x03000000 or (w & 0x0FF00000) == 0x03400000:  # movw / movt
            imm = ((w >> 4) & 0xF000) | (w & 0xFFF)
            rd = (w >> 12) & 15
            if (w & 0x0FF00000) == 0x03000000:
                r[rd] = imm
            else:
                r[rd] = (r[rd] & 0xFFFF) | (imm << 16)
            r[15] = nxt
            return
        if (w & 0x0FE00070) == 0x07E00050:   # ubfx
            rd = (w >> 12) & 15
            lsb = (w >> 7) & 31
            wid = ((w >> 16) & 31) + 1
            r[rd] = (self.rd(w & 15, pc) >> lsb) & ((1 << wid) - 1)
            r[15] = nxt
            return
        if top in (0, 1):
            if top == 0 and (w & 0xF0) == 0x90:
                raise Unmodelled("multiply at 0x%08x" % pc)
            if top == 0 and (w & 0x90) == 0x90 and (w & 0x60):
                self.halfword(w, pc)
                r[15] = nxt
                return
            self.dataproc(w, pc)
            if r[15] == pc:
                r[15] = nxt
            return
        if top in (2, 3):
            if top == 3 and (w & 0x10):
                raise Unmodelled("media instruction 0x%08x at 0x%08x" % (w, pc))
            self.ldst(w, pc)
            if r[15] == pc:
                r[15] = nxt
            return
        if top == 4:
            self.ldm(w, pc)
            if r[15] == pc:
                r[15] = nxt
            return
        if top == 5:
            imm = w & 0xFFFFFF
            if imm & 0x800000:
                imm -= 1 << 24
            tgt = (pc + 8 + (imm << 2)) & 0xFFFFFFFF
            if w & 0x01000000:
                r[14] = nxt
            r[15] = tgt
            return
        raise Unmodelled("unmodelled word 0x%08x at 0x%08x" % (w, pc))

    def uncond(self, w, pc):
        if w == 0xF57FF04F or w == 0xF57FF06F or w == 0xF57FF05F:   # dsb/isb/dmb sy
            return
        if (w >> 20) == 0xF10 and ((w >> 18) & 3) == 3 and (w & 0x80):
            # cpsid i / cpsid if  (f10c0080, f10c00c0)
            self.log.append(("cpsid_i", pc))
            self.irq_masked = True
            return
        raise Unmodelled("unconditional-space word 0x%08x at 0x%08x" % (w, pc))

    def halfword(self, w, pc):
        r = self.r
        p, u, i, wb, l = (w >> 24) & 1, (w >> 23) & 1, (w >> 22) & 1, (w >> 21) & 1, (w >> 20) & 1
        sh = (w >> 5) & 3
        rn, rd = (w >> 16) & 15, (w >> 12) & 15
        off = (((w >> 4) & 0xF0) | (w & 0xF)) if i else r[w & 15]
        base = self.rd(rn, pc)
        addr = (base + off if u else base - off) & 0xFFFFFFFF if p else base
        if sh == 1 and not l:   # strh
            if rd == 15:
                raise Unmodelled("strh pc")
            self.m.mmio_log.append(("W16", addr, r[rd] & 0xFFFF))
            self.m.wb(addr, r[rd]); self.m.wb(addr + 1, r[rd] >> 8)
        elif sh == 1 and l:     # ldrh
            r[rd] = self.m.r16(addr)
        else:
            raise Unmodelled("halfword/dual variant sh=%d l=%d at 0x%08x" % (sh, l, pc))
        if (not p) or wb:
            nb = (base + off if u else base - off) & 0xFFFFFFFF
            r[rn] = nb

    def dataproc(self, w, pc):
        r = self.r
        op = (w >> 21) & 15
        S = (w >> 20) & 1
        rn = (w >> 16) & 15
        rd = (w >> 12) & 15
        if w & 0x02000000:
            imm = w & 0xFF
            rot = ((w >> 8) & 15) * 2
            op2 = ((imm >> rot) | (imm << (32 - rot))) & 0xFFFFFFFF if rot else imm
            sc = (op2 >> 31) & 1 if rot else self.C
        else:
            rm = w & 15
            typ = (w >> 5) & 3
            if w & 0x10:
                if rm == 15 or rn == 15:
                    raise Unmodelled("reg-shift with pc")
                amt = r[(w >> 8) & 15] & 0xFF
                op2, sc = self.shifter(r[rm], typ, amt, self.C, False)
            else:
                op2, sc = self.shifter(self.rd(rm, pc), typ, (w >> 7) & 31, self.C, True)
        a = self.rd(rn, pc)
        if op in (8, 9, 10, 11):   # tst teq cmp cmn
            if not S:
                raise Unmodelled("misc space DP word 0x%08x at 0x%08x" % (w, pc))
        if op == 0:
            res = a & op2; logical = True
        elif op == 1:
            res = a ^ op2; logical = True
        elif op == 12:
            res = a | op2; logical = True
        elif op == 13:
            res = op2; logical = True
        elif op == 14:
            res = a & ~op2 & 0xFFFFFFFF; logical = True
        elif op == 15:
            res = ~op2 & 0xFFFFFFFF; logical = True
        elif op == 8:
            res = a & op2; logical = True
        elif op == 9:
            res = a ^ op2; logical = True
        else:
            logical = False
            if op in (2, 10):      # sub / cmp
                x, y, cin = a, ~op2 & 0xFFFFFFFF, 1
            elif op == 3:          # rsb
                x, y, cin = op2, ~a & 0xFFFFFFFF, 1
            elif op in (4, 11):    # add / cmn
                x, y, cin = a, op2, 0
            elif op == 5:          # adc
                x, y, cin = a, op2, self.C
            elif op == 6:          # sbc
                x, y, cin = a, ~op2 & 0xFFFFFFFF, self.C
            else:                  # rsc
                x, y, cin = op2, ~a & 0xFFFFFFFF, self.C
            tot = x + y + cin
            res = tot & 0xFFFFFFFF
            cout = 1 if tot > 0xFFFFFFFF else 0
            ov = 1 if ((~(x ^ y)) & (x ^ res)) & 0x80000000 else 0
        if S:
            if rd == 15 and op not in (8, 9, 10, 11):
                raise Unmodelled("S-form write to pc at 0x%08x" % pc)
            self.setnz(res)
            if logical:
                self.C = sc
            else:
                self.C, self.V = cout, ov
        if op not in (8, 9, 10, 11):
            if rd == 15:
                if res & 1:
                    raise Unmodelled("DP write of Thumb target at 0x%08x" % pc)
                self.r[15] = res
            else:
                r[rd] = res

    def ldst(self, w, pc):
        r = self.r
        I, P, U, B, W, L = (w >> 25) & 1, (w >> 24) & 1, (w >> 23) & 1, (w >> 22) & 1, (w >> 21) & 1, (w >> 20) & 1
        rn, rd = (w >> 16) & 15, (w >> 12) & 15
        if I:
            if w & 0x10:
                raise Unmodelled("reg-shift ldst")
            off, _ = self.shifter(self.rd(w & 15, pc), (w >> 5) & 3, (w >> 7) & 31, self.C, True)
        else:
            off = w & 0xFFF
        base = self.rd(rn, pc)
        newb = (base + off if U else base - off) & 0xFFFFFFFF
        addr = newb if P else base
        if (not P) and W:
            raise Unmodelled("ldr/str T variant")
        if L:
            if B:
                v = self.m.r8(addr)
            else:
                v = self.m.r32(addr)
        else:
            val = self.rd(rd, pc) if rd == 15 else r[rd]
            if B:
                self.m.mmio_log.append(("W8", addr, val & 0xFF))
                self.m.wb(addr, val)
            else:
                self.m.mmio_log.append(("W32", addr, val))
                self.m.w32(addr, val)
        if (not P) or W:
            if rn == rd and L:
                pass
            else:
                r[rn] = newb
        if L:
            if rd == 15:
                if v & 1:
                    raise Unmodelled("ldr pc Thumb")
                self.r[15] = v
            else:
                r[rd] = v

    def ldm(self, w, pc):
        r = self.r
        P, U, S, W, L = (w >> 24) & 1, (w >> 23) & 1, (w >> 22) & 1, (w >> 21) & 1, (w >> 20) & 1
        rn = (w >> 16) & 15
        lst = [i for i in range(16) if w & (1 << i)]
        if S:
            raise Unmodelled("ldm/stm S bit")
        n = len(lst)
        base = r[rn]
        if U:
            start = base + (4 if P else 0)
            final = base + 4 * n
        else:
            start = base - 4 * n + (0 if P else 4)
            final = base - 4 * n
        a = start & 0xFFFFFFFF
        for i in lst:
            if L:
                v = self.m.r32(a)
                if i == 15:
                    if v & 1:
                        raise Unmodelled("pop pc Thumb")
                    self.r[15] = v
                else:
                    r[i] = v
            else:
                val = (pc + 12) & 0xFFFFFFFF if i == 15 else r[i]
                self.m.mmio_log.append(("W32", a, val))
                self.m.w32(a, val)
            a += 4
        if W and not (L and rn in lst):
            r[rn] = final & 0xFFFFFFFF


def classify(w):
    """major class of a word, mirroring CPU.step's dispatch order (used for the Capstone cross-check)."""
    cc = w >> 28
    if cc == 0xF:
        if (w >> 20) == 0xF10:
            return "cps"
        if (w & 0xFFFFFF00) == 0xF57FF000:
            return "barrier"
        return "?"
    if (w & 0x0FFFFFF0) == 0x012FFF30:
        return "blx_reg"
    if (w & 0x0FFFFFF0) == 0x012FFF10:
        return "bx"
    if (w & 0x0FBF0FFF) == 0x010F0000:
        return "mrs"
    if (w & 0x0FF0FFF0) == 0x0120F000:
        return "msr"
    if (w & 0x0FF00000) == 0x03000000:
        return "movw"
    if (w & 0x0FF00000) == 0x03400000:
        return "movt"
    if (w & 0x0FE00070) == 0x07E00050:
        return "ubfx"
    top = (w >> 25) & 7
    if top in (0, 1):
        if top == 0 and (w & 0x90) == 0x90 and (w & 0x60):
            return "halfword"
        return "dp"
    if top in (2, 3):
        return "ldst"
    if top == 4:
        return "ldm"
    if top == 5:
        return "bl" if w & 0x01000000 else "b"
    return "?"
