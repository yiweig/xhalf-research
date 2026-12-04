#!/usr/bin/env python3
"""T-309 (XHF-525): independent validation of T-308's claims about 0x4000F270's plain-file arm.

Static and offline.  Reads two hash-pinned slices, writes nothing.  It does NOT import or copy
the T-308 interpreter (scripts/disassembly/t308_a32.py) or harness.

Method (independent of T-308):
  * Capstone 5.0.7 is the instruction decoder.  A second, hand-written bit-field decoder
    (bf_*) re-derives every load-bearing word (branch targets, load/store base+offset,
    immediates, MRS/MSR/CPS fields) and must agree with Capstone.
  * A path-exploring abstract executor (class Exec) runs the REAL bytes of 0x4000F270 (and,
    separately, the boot task 0x4000F1B0 -> 0x4001219C -> imem stub 0x400123DC).
    Values are finite integer sets or TOP, each carrying taint tags.  Callees are NOT
    executed; every call returns TOP tagged with the callee, except the few whose result
    the claim depends on, which are modelled from the decoded callee bytes (see MODELS).
    A conditional instruction on TOP flags forks both ways, so every arm of F270 is
    explored (token arms, record arms, file arm, every rejection).
  * A heap pointer that is handed to any input call (vfsRead, device op, RawCBootGet)
    becomes content-bearing; a load through it, or passing it to another callee, yields
    a CONTENT tag.  A branch whose flags carry CONTENT is a content check.
  * Every PASS predicate is re-run on mutated images that change WHAT IS READ (offset,
    base register or literal) and must then fail (owner item 4 / F107 rule).

Run:  python3 -I -B tests/t309-f270-validate.py      (from the repo root)
"""
import hashlib, os, struct, sys, itertools
import capstone
from capstone import arm

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UPD = os.path.join(ROOT, 'firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin')
APP = os.path.join(ROOT, 'firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin')
UPD_SHA = '4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976'
APP_SHA = '80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923'
BASE = 0x40000000
S = 0x400A2CB8          # boot-loader state block (literal 0x4000FC3C)

RESULTS = []
def check(cid, ok, detail=''):
    RESULTS.append((cid, bool(ok)))
    print(f"{'PASS' if ok else 'FAIL'} {cid} {detail}")
    return bool(ok)

def load(path, sha):
    b = open(path, 'rb').read()
    h = hashlib.sha256(b).hexdigest()
    if h != sha:
        sys.exit(f'FATAL: {path} sha256 {h} != {sha}')
    return b

# --------------------------------------------------------------------------------------
# Second decoder: hand-written A32 bit fields (only the classes we rely on)
# --------------------------------------------------------------------------------------
def ror(v, r): return ((v >> r) | (v << (32 - r))) & 0xFFFFFFFF if r else v
def bf_branch(w, va):
    """B/BL (cond != 0xF): returns (link, target) or None."""
    if (w >> 28) == 0xF or ((w >> 25) & 7) != 5: return None
    imm = w & 0xFFFFFF
    if imm & 0x800000: imm -= 1 << 24
    return ((w >> 24) & 1, (va + 8 + imm * 4) & 0xFFFFFFFF)
def bf_ldst_imm(w):
    """LDR/STR/LDRB/STRB immediate offset (A1): (load, byte, Rn, Rt, signed offset, P, W)."""
    if ((w >> 25) & 7) != 2: return None
    P, U, Bb, W, L = (w >> 24) & 1, (w >> 23) & 1, (w >> 22) & 1, (w >> 21) & 1, (w >> 20) & 1
    return (L, Bb, (w >> 16) & 15, (w >> 12) & 15, (w & 0xFFF) * (1 if U else -1), P, W)
def bf_dp_imm(w):
    """Data-processing immediate: (opcode, S, Rn, Rd, imm32)."""
    if ((w >> 25) & 7) != 1 or ((w >> 23) & 3) == 2 and not ((w >> 20) & 1): return None
    return ((w >> 21) & 15, (w >> 20) & 1, (w >> 16) & 15, (w >> 12) & 15, ror(w & 0xFF, 2 * ((w >> 8) & 15)))
def bf_dp_reg(w):
    """Data-processing register, immediate shift: (opcode, S, Rn, Rd, Rm, shift type, amount)."""
    if ((w >> 25) & 7) != 0 or (w >> 4) & 1: return None
    return ((w >> 21) & 15, (w >> 20) & 1, (w >> 16) & 15, (w >> 12) & 15, w & 15, (w >> 5) & 3, (w >> 7) & 31)
def bf_movw(w):
    if (w & 0x0FF00000) != 0x03000000: return None
    return ((w >> 12) & 15, ((w >> 4) & 0xF000) | (w & 0xFFF))
def bf_mrs(w):
    """MRS (A1, non-banked): (R: 0=CPSR 1=SPSR, Rd)."""
    if (w & 0x0FBF0FFF) != 0x010F0000: return None
    return ((w >> 22) & 1, (w >> 12) & 15)
def bf_msr_reg(w):
    """MSR register (A1, non-banked): (R, mask nibble, Rm)."""
    if (w & 0x0FB0FFF0) != 0x0120F000: return None
    return ((w >> 22) & 1, (w >> 16) & 15, w & 15)
def bf_cps(w):
    """CPS (A1): (imod, M, A, I, F, mode)."""
    if (w & 0xFFF1FE20) != 0xF1000000: return None
    return ((w >> 18) & 3, (w >> 17) & 1, (w >> 8) & 1, (w >> 7) & 1, (w >> 6) & 1, w & 31)

# --------------------------------------------------------------------------------------
# Abstract values
# --------------------------------------------------------------------------------------
M32 = 0xFFFFFFFF
class V:
    __slots__ = ('s', 't')
    def __init__(self, s=None, t=()):
        self.s = None if s is None else frozenset(x & M32 for x in s)
        self.t = frozenset(t)
    def __repr__(self):
        if self.s is None: return f"TOP{sorted(self.t)}"
        return '{' + ','.join(hex(x) for x in sorted(self.s)[:6]) + ('..' if len(self.s) > 6 else '') + '}' + (str(sorted(self.t)) if self.t else '')
    def one(self):
        return next(iter(self.s)) if self.s is not None and len(self.s) == 1 else None
def C(x, t=()): return V([x], t)
def TOP(*t): return V(None, t)
def lift2(a, b, f, extra=()):
    tags = a.t | b.t | frozenset(extra)
    if a.s is None or b.s is None or len(a.s) * len(b.s) > 256: return V(None, tags)
    return V({f(x, y) & M32 for x in a.s for y in b.s}, tags)

FDSET = range(1, 23)     # AllocFileHandle 0x4004DC84 returns slot+1, slots 0..0x15 (decoded below)

# --------------------------------------------------------------------------------------
# Path-exploring abstract executor
# --------------------------------------------------------------------------------------
REGN = ['r0','r1','r2','r3','r4','r5','r6','r7','r8','sb','sl','fp','ip','sp','lr','pc']
CONDS = {arm.ARM_CC_EQ: lambda n,z,c,v: z, arm.ARM_CC_NE: lambda n,z,c,v: not z,
         arm.ARM_CC_HS: lambda n,z,c,v: c, arm.ARM_CC_LO: lambda n,z,c,v: not c,
         arm.ARM_CC_MI: lambda n,z,c,v: n, arm.ARM_CC_PL: lambda n,z,c,v: not n,
         arm.ARM_CC_HI: lambda n,z,c,v: c and not z, arm.ARM_CC_LS: lambda n,z,c,v: (not c) or z,
         arm.ARM_CC_GE: lambda n,z,c,v: n == v, arm.ARM_CC_LT: lambda n,z,c,v: n != v,
         arm.ARM_CC_GT: lambda n,z,c,v: (not z) and n == v, arm.ARM_CC_LE: lambda n,z,c,v: z or n != v}
INVERSE = {arm.ARM_CC_EQ: arm.ARM_CC_NE, arm.ARM_CC_NE: arm.ARM_CC_EQ, arm.ARM_CC_HS: arm.ARM_CC_LO,
           arm.ARM_CC_LO: arm.ARM_CC_HS, arm.ARM_CC_GE: arm.ARM_CC_LT, arm.ARM_CC_LT: arm.ARM_CC_GE,
           arm.ARM_CC_MI: arm.ARM_CC_PL, arm.ARM_CC_PL: arm.ARM_CC_MI, arm.ARM_CC_HI: arm.ARM_CC_LS,
           arm.ARM_CC_LS: arm.ARM_CC_HI, arm.ARM_CC_GT: arm.ARM_CC_LE, arm.ARM_CC_LE: arm.ARM_CC_GT}

class State:
    def __init__(self):
        self.r = {n: TOP('init:' + n) for n in REGN}
        self.flags = None          # frozenset of (n,z,c,v) tuples, or ('TOP', tags, assumptions)
        self.ftags = frozenset()   # taint of the operands that produced the flags
        self.mem = {}              # word address -> V
        self.ev = []               # event log
        self.visits = {}
        self.content_ptrs = set()  # heap tags that hold input bytes
        self.argslots = set()      # stack words written by str [sp,...] (outgoing stack arguments)
        self.cpsr = None
        self.fsrc = ()             # (reg, value object, value-if-Z) for EQ refinement
        self.fkey = None           # (id(tested TOP object), op, constant) of the last flag setter
        self.facts = {}            # fkey -> Z  (so a repeated test of the same unknown agrees)
    def clone(self):
        n = State.__new__(State)
        n.r = dict(self.r); n.flags = self.flags; n.ftags = self.ftags; n.mem = dict(self.mem)
        n.ev = list(self.ev); n.visits = dict(self.visits); n.content_ptrs = set(self.content_ptrs); n.argslots = set(self.argslots)
        n.cpsr = self.cpsr; n.fsrc = self.fsrc; n.fkey = self.fkey; n.facts = dict(self.facts)
        return n

class Exec:
    """Executes real A32 bytes of one routine; models calls via `models` (addr -> fn)."""
    def __init__(self, img, models, inline=(), max_visits=3, max_paths=40000):
        self.img = img; self.models = models; self.inline = set(inline)
        self.md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM); self.md.detail = True
        self.cache = {}; self.max_visits = max_visits; self.max_paths = max_paths
    def word(self, a): return struct.unpack_from('<I', self.img, a - BASE)[0]
    def dec(self, a):
        w = self.word(a)
        k = (a, w)
        if k not in self.cache:
            l = list(self.md.disasm(struct.pack('<I', w), a))
            self.cache[k] = l[0] if l else None
        return self.cache[k]
    # ---- operand helpers
    def rn(self, i, reg): return i.reg_name(reg)
    def get(self, st, name, i):
        if name == 'pc': return C(i.address + 8)
        return st.r[name]
    def op2(self, st, i, op):
        if op.type == arm.ARM_OP_IMM: return C(op.imm)
        v = self.get(st, self.rn(i, op.reg), i)
        if op.shift.type == 0 or op.shift.value == 0 and op.shift.type < 6: return v
        sh, amt = op.shift.type, op.shift.value
        if sh in (arm.ARM_SFT_LSL, arm.ARM_SFT_LSR, arm.ARM_SFT_ASR, arm.ARM_SFT_ROR):
            f = {arm.ARM_SFT_LSL: lambda x: x << amt, arm.ARM_SFT_LSR: lambda x: x >> amt,
                 arm.ARM_SFT_ASR: lambda x: (x - (1 << 32) if x >> 31 else x) >> amt,
                 arm.ARM_SFT_ROR: lambda x: ror(x, amt)}[sh]
            return V(None if v.s is None else {f(x) for x in v.s}, v.t)
        # register-specified shift
        rs = self.get(st, self.rn(i, amt), i)
        f = {arm.ARM_SFT_LSL_REG: lambda x, y: x << (y & 255) if (y & 255) < 32 else 0,
             arm.ARM_SFT_LSR_REG: lambda x, y: x >> (y & 255) if (y & 255) < 32 else 0}.get(sh)
        if f is None: raise RuntimeError(f'shift {sh} at {i.address:#x}')
        return lift2(v, rs, f)
    def addr(self, st, i, mem, neg=False, op=None):
        b = self.get(st, self.rn(i, mem.base), i)
        if mem.index:
            x = self.get(st, self.rn(i, mem.index), i)
            sh = mem.lshift or (op.shift.value if op is not None and op.shift.type == arm.ARM_SFT_LSL else 0)
            if op is not None and op.shift.type not in (0, arm.ARM_SFT_LSL): raise RuntimeError(f'index shift at {i.address:#x}')
            if sh: x = V(None if x.s is None else {y << sh for y in x.s}, x.t)
            return lift2(b, x, lambda p, q: p + q * (-1 if neg else 1)), b
        return lift2(b, C(mem.disp), lambda p, q: p + q), b
    # ---- flags
    def setflags(self, st, res, a=None, b=None, kind='logic'):
        tags = res.t | (a.t if a else frozenset()) | (b.t if b else frozenset())
        st.ftags = tags
        if kind == 'logic':
            if res.s is None: st.flags = ('TOP', tags, ()); return
            st.flags = frozenset((bool(x >> 31), x == 0, None, None) for x in res.s); return
        if a.s is None and 'NONZERO' in a.t and b.one() == 0 and kind == 'sub':
            st.flags = ('TOP', tags, ((arm.ARM_CC_EQ, False),)); return
        if a.s is None or b.s is None or len(a.s) * len(b.s) > 256:
            st.flags = ('TOP', tags, ()); return
        out = set()
        for x in a.s:
            for y in b.s:
                if kind == 'sub':
                    r = (x - y) & M32; c = x >= y
                    v = bool(((x ^ y) & (x ^ r)) >> 31)
                else:
                    r = (x + y) & M32; c = x + y > M32
                    v = bool((~(x ^ y) & (x ^ r)) >> 31)
                out.add((bool(r >> 31), r == 0, c, v))
        st.flags = frozenset(out)
    def cond(self, st, cc):
        """Returns True/False, or None (unknown -> fork)."""
        if cc == arm.ARM_CC_AL or cc == arm.ARM_CC_INVALID: return True
        f = st.flags
        if f is None: return None
        if isinstance(f, tuple) and st.fkey in st.facts and cc in (arm.ARM_CC_EQ, arm.ARM_CC_NE):
            z = st.facts[st.fkey]; return z if cc == arm.ARM_CC_EQ else not z
        if isinstance(f, tuple):
            for (acc, val) in f[2]:
                if acc == cc: return val
                if INVERSE.get(acc) == cc: return not val
            return None
        vals = set()
        for (n, z, c, v) in f:
            if cc in (arm.ARM_CC_HS, arm.ARM_CC_LO, arm.ARM_CC_HI, arm.ARM_CC_LS) and c is None:
                raise RuntimeError('carry unknown')
            vals.add(CONDS[cc](n, z, c, v))
        if len(vals) == 1: return vals.pop()
        return 'SPLIT'
    # ---- main loop
    def run(self, entry, st, stop_at=()):
        done = []; work = [(entry, st)]
        while work:
            if len(done) + len(work) > self.max_paths: raise RuntimeError('path explosion')
            pc, st = work.pop()
            while True:
                if pc in stop_at:
                    st.ev.append(('STOP', pc)); done.append(st); break
                st.visits[pc] = st.visits.get(pc, 0) + 1
                if st.visits[pc] > self.max_visits:
                    st.ev.append(('LOOPBOUND', pc)); done.append(st); break
                i = self.dec(pc)
                if i is None: raise RuntimeError(f'undecodable {pc:#x}')
                c = self.cond(st, i.cc)
                if c == 'SPLIT':
                    raise RuntimeError(f'set-valued condition split at {pc:#x} ftags={sorted(st.ftags)}')
                if c is None:
                    # fork: record the assumption on both sides
                    tags = st.flags[1] if isinstance(st.flags, tuple) else st.ftags
                    prior = st.flags[2] if isinstance(st.flags, tuple) else ()
                    s2 = st.clone()
                    st.flags = ('TOP', tags, prior + ((i.cc, True),))
                    s2.flags = ('TOP', tags, prior + ((i.cc, False),))
                    for (sx, truth) in ((st, True), (s2, False)):
                        if sx.fkey is not None and i.cc in (arm.ARM_CC_EQ, arm.ARM_CC_NE):
                            sx.facts[sx.fkey] = truth if i.cc == arm.ARM_CC_EQ else not truth
                        zero = (i.cc == arm.ARM_CC_EQ and truth) or (i.cc == arm.ARM_CC_NE and not truth)
                        if zero and sx.fsrc:
                            for (rname, obj, val) in sx.fsrc:
                                if sx.r.get(rname) is obj: sx.r[rname] = V([val], obj.t)
                    st.ev.append(('ASSUME', pc, True, tuple(sorted(tags))))
                    s2.ev.append(('ASSUME', pc, False, tuple(sorted(tags))))
                    if i.id == arm.ARM_INS_B: s2.ev.append(('BR', pc, False))
                    work.append((pc + 4, s2))
                elif c is False:
                    if i.id == arm.ARM_INS_B: st.ev.append(('BR', pc, False))
                    pc += 4; continue
                if i.id == arm.ARM_INS_B and i.cc not in (arm.ARM_CC_AL, arm.ARM_CC_INVALID): st.ev.append(('BR', pc, True))
                nxt = self.step(st, i)
                if nxt == 'END': done.append(st); break
                if isinstance(nxt, list):          # forked by a call model
                    for (p2, s3) in nxt[1:]: work.append((p2, s3))
                    pc, st = nxt[0]
                    continue
                pc = nxt
        return done
    def call(self, st, i, target):
        """Invoke a call model; returns list of (next_pc, state) (fork) or None."""
        args = [st.r['r0'], st.r['r1'], st.r['r2'], st.r['r3']]
        sp = st.r['sp'].one()
        stk = [st.mem.get(sp + 4 * k, TOP('stk')) if sp + 4 * k in st.argslots else TOP('stk') for k in range(2)] if sp is not None else []
        st.ev.append(('CALL', i.address, target, tuple(args), tuple(stk)))
        # content propagation: a content-bearing pointer handed to a non-whitelisted callee
        model = self.models.get(target)
        ptr_only = getattr(model, 'ptr_only', False)
        if not ptr_only:
            for a in args + stk:
                hit = {t for t in a.t if t in st.content_ptrs}
                if hit: st.ev.append(('CONTENT_PTR_TO_CALL', i.address, target, tuple(sorted(hit))))
        ret = model(st, i, args, stk) if model else None
        for r in ('r1', 'r2', 'r3', 'ip', 'lr'):
            st.r[r] = TOP('clobber')
        if isinstance(ret, list):
            outs = []
            for k, v in enumerate(ret):
                s2 = st if k == 0 else st.clone()
                s2.r['r0'] = v
                outs.append((i.address + 4, s2))
            return outs
        if ret is None:
            tag = f'ret:{target:#x}' if isinstance(target, int) else f'ret:{target}'
            extra = set()
            if not ptr_only:
                for a in args + stk:
                    for t in a.t:
                        if t in st.content_ptrs: extra.add('CONTENT:' + t)
            ret = TOP(tag, *extra)
        st.r['r0'] = ret
        return None
    def step(self, st, i):
        m, ops, a = i.id, i.operands, i.address
        R = lambda k: self.rn(i, ops[k].reg)
        if m == arm.ARM_INS_PUSH or (m == arm.ARM_INS_STMDB and R(0) == 'sp' and i.update_flags is False and '!' in i.op_str):
            regs = [self.rn(i, o.reg) for o in (ops if m == arm.ARM_INS_PUSH else ops[1:])]
            sp = st.r['sp'].one() - 4 * len(regs)
            for k, r in enumerate(regs): st.mem[sp + 4 * k] = st.r[r]; st.argslots.discard(sp + 4 * k)
            st.r['sp'] = C(sp); return a + 4
        if m == arm.ARM_INS_POP:
            regs = [self.rn(i, o.reg) for o in ops]
            sp = st.r['sp'].one()
            for k, r in enumerate(regs): st.r[r] = st.mem.get(sp + 4 * k, TOP('stk'))
            st.r['sp'] = C(sp + 4 * len(regs))
            if 'pc' in regs:
                st.ev.append(('RET', a, st.r['r0'])); return 'END'
            return a + 4
        if m in (arm.ARM_INS_B,):
            t = ops[0].imm
            if t == a: st.ev.append(('HANG', a)); return 'END'
            if t in self.models:                     # tail call
                r = self.call(st, i, t)
                st.ev.append(('RET', a, st.r['r0'])); return 'END'
            return t
        if m == arm.ARM_INS_BL or (m == arm.ARM_INS_BLX and ops[0].type == arm.ARM_OP_IMM):
            t = ops[0].imm
            if t in self.inline:
                st.r['lr'] = C(a + 4); st.ev.append(('INLINE', a, t)); return t
            r = self.call(st, i, t)
            return r if r else a + 4
        if m == arm.ARM_INS_BLX:
            tv = st.r[R(0)]
            t = tv.one() if tv.s is not None else None
            if t is not None and t in self.inline:
                st.r['lr'] = C(a + 4); st.ev.append(('INLINE', a, t)); return t
            r = self.call(st, i, t if t is not None else ('indirect', tuple(sorted(tv.t))))
            return r if r else a + 4
        if m == arm.ARM_INS_BX:
            if R(0) == 'lr': st.ev.append(('RET', a, st.r['r0'])); return 'END'
            raise RuntimeError(f'bx {i.op_str} at {a:#x}')
        if m == arm.ARM_INS_CPS:
            w = self.word(a); f = bf_cps(w)
            if st.cpsr is not None and f and f[3]:
                st.cpsr = V({(x | 0x80) if f[0] == 3 else (x & ~0x80) for x in st.cpsr.s})
            st.ev.append(('CPS', a, f)); return a + 4
        if m == arm.ARM_INS_MRS:
            w = self.word(a); f = bf_mrs(w)
            st.r[REGN[f[1]]] = (st.cpsr if f[0] == 0 else TOP('SPSR')) if st.cpsr is not None else TOP('psr')
            return a + 4
        if m == arm.ARM_INS_MSR:
            w = self.word(a); f = bf_msr_reg(w)
            v = st.r[REGN[f[2]]]
            if f[0] == 0 and f[1] == 1 and st.cpsr is not None:
                st.cpsr = V(None if v.s is None else {(x & 0xFF) for x in v.s}, v.t) if v.s is not None else TOP(*v.t)
            st.ev.append(('MSR', a, f, v)); return a + 4
        if m in (arm.ARM_INS_LDR, arm.ARM_INS_LDRB, arm.ARM_INS_LDRH, arm.ARM_INS_STR, arm.ARM_INS_STRB, arm.ARM_INS_STRH):
            mem = ops[1].mem
            ea, basev = self.addr(st, i, mem, getattr(ops[1], 'subtracted', False), ops[1])
            post = len(ops) > 2           # post-indexed: [rn], #imm
            if post: ea = basev
            load = m in (arm.ARM_INS_LDR, arm.ARM_INS_LDRB, arm.ARM_INS_LDRH)
            ptags = {t for t in ea.t if t in st.content_ptrs}
            if load:
                if R(0) == 'pc':
                    if ea.one() is None: raise RuntimeError(f'ldr pc with unknown index at {a:#x}')
                    st.ev.append(('JTAB', a, ea.one())); return self.word(ea.one())
                e = ea.one()
                if ptags: st.ev.append(('CONTENT_LOAD', a, tuple(sorted(ptags))))
                if e is not None and e in st.mem and m == arm.ARM_INS_LDR:
                    v = st.mem[e]
                elif e is not None and self.rn(i, mem.base) == 'pc':
                    v = C(self.word(e), ())      # literal pool of the slice
                elif e == 0x10003000 and m == arm.ARM_INS_LDRB:
                    v = C(1, ['mmio:dma-done'])  # MODEL: DMA status bit 0 reads 1 (completion)
                else:
                    v = TOP(f'mem@{e:#x}' if e is not None else 'mem@?', *(['CONTENT:' + t for t in ptags]))
                    if e is not None and m == arm.ARM_INS_LDR: st.mem[e] = v      # same address -> same unknown
                st.r[R(0)] = v
                st.ev.append(('LOAD', a, ea, v))
            else:
                e = ea.one(); v = st.r[R(0)]
                if m != arm.ARM_INS_STR and v.s is not None: v = V({x & (0xFF if m == arm.ARM_INS_STRB else 0xFFFF) for x in v.s}, v.t)
                if e is not None:
                    st.mem[e] = v
                    if self.rn(i, mem.base) == 'sp': st.argslots.add(e)
                st.ev.append(('STORE', a, ea, v))
            if post:
                st.r[self.rn(i, mem.base)] = lift2(basev, C(ops[2].imm if ops[2].type == arm.ARM_OP_IMM else 0), lambda p, q: p + q)
            elif i.writeback:
                st.r[self.rn(i, mem.base)] = ea
            return a + 4
        if m in (arm.ARM_INS_MOV, arm.ARM_INS_MVN, arm.ARM_INS_MOVW):
            v = self.op2(st, i, ops[1])
            if m == arm.ARM_INS_MVN: v = V(None if v.s is None else {~x for x in v.s}, v.t)
            st.r[R(0)] = v
            if i.update_flags: self.setflags(st, v); st.fsrc = ((R(0), v, 0),); st.fkey = None
            return a + 4
        if m in (arm.ARM_INS_LSL, arm.ARM_INS_LSR, arm.ARM_INS_ASR):
            if len(ops) == 2:                    # immediate form: Capstone folds the shift into op[1]
                v = self.op2(st, i, ops[1]); st.r[R(0)] = v
                if i.update_flags: self.setflags(st, v); st.fsrc = ((R(0), v, 0),)
                return a + 4
            src = st.r[R(1)]
            amt = self.op2(st, i, ops[2])
            f = {arm.ARM_INS_LSL: lambda x, y: (x << y) if y < 32 else 0, arm.ARM_INS_LSR: lambda x, y: (x >> y) if y < 32 else 0,
                 arm.ARM_INS_ASR: lambda x, y: ((x - (1 << 32) if x >> 31 else x) >> min(y, 31))}[m]
            v = lift2(src, amt, lambda x, y: f(x, y & 255))
            st.r[R(0)] = v
            if i.update_flags: self.setflags(st, v)
            return a + 4
        if m == arm.ARM_INS_UBFX:
            src = st.r[R(1)]; lsb, wid = ops[2].imm, ops[3].imm
            st.r[R(0)] = V(None if src.s is None else {(x >> lsb) & ((1 << wid) - 1) for x in src.s}, src.t); return a + 4
        if m in (arm.ARM_INS_UXTH, arm.ARM_INS_UXTB):
            src = st.r[R(1)]; mk = 0xFFFF if m == arm.ARM_INS_UXTH else 0xFF
            st.r[R(0)] = V(None if src.s is None else {x & mk for x in src.s}, src.t); return a + 4
        if m in (arm.ARM_INS_CMP, arm.ARM_INS_CMN, arm.ARM_INS_TST):
            x = st.r[R(0)] if ops[0].type == arm.ARM_OP_REG else C(ops[0].imm)
            y = self.op2(st, i, ops[1])
            kk = {arm.ARM_INS_TST: 'and', arm.ARM_INS_CMP: 'sub', arm.ARM_INS_CMN: 'add'}[m]
            st.fkey = (id(x), kk, y.one()) if (x.s is None and y.one() is not None) else None
            if m == arm.ARM_INS_TST: self.setflags(st, lift2(x, y, lambda p, q: p & q), x, y); st.fsrc = ()
            else:
                self.setflags(st, x, x, y, 'sub' if m == arm.ARM_INS_CMP else 'add')
                k = y.one()
                st.fsrc = ((R(0), x, (k if m == arm.ARM_INS_CMP else -k) & M32),) if (k is not None and ops[0].type == arm.ARM_OP_REG) else ()
            st.ev.append(('CMP', a, x, y)); return a + 4
        ALU = {arm.ARM_INS_ADD: (lambda p, q: p + q, 'add'), arm.ARM_INS_SUB: (lambda p, q: p - q, 'sub'),
               arm.ARM_INS_RSB: (lambda p, q: q - p, 'rsb'), arm.ARM_INS_AND: (lambda p, q: p & q, 'logic'),
               arm.ARM_INS_ORR: (lambda p, q: p | q, 'logic'), arm.ARM_INS_EOR: (lambda p, q: p ^ q, 'logic'),
               arm.ARM_INS_BIC: (lambda p, q: p & ~q, 'logic'), arm.ARM_INS_ADC: (None, None)}
        if m in ALU and ALU[m][0]:
            if len(ops) == 2: x, y = st.r[R(0)], self.op2(st, i, ops[1])
            else: x, y = (st.r[R(1)] if R(1) != 'pc' else C(a + 8)), self.op2(st, i, ops[2])
            f, kind = ALU[m]
            v = lift2(x, y, f)
            st.r[R(0)] = v
            if i.update_flags:
                st.fsrc = ((R(0), v, 0),)
                kk = {arm.ARM_INS_AND: 'and', arm.ARM_INS_SUB: 'sub', arm.ARM_INS_ADD: 'add'}.get(m, m)
                st.fkey = (id(x), kk, y.one()) if (x.s is None and y.one() is not None) else None
                if kind == 'logic': self.setflags(st, v, x, y)
                elif kind == 'rsb': self.setflags(st, v, y, x, 'sub')
                else: self.setflags(st, v, x, y, kind)
            return a + 4
        if m == arm.ARM_INS_CLZ:
            st.r[R(0)] = TOP('clz', *st.r[R(1)].t); return a + 4
        if m == arm.ARM_INS_BKPT:
            st.ev.append(('BKPT', a)); return 'END'
        raise RuntimeError(f'unmodelled {i.mnemonic} {i.op_str} at {a:#x}')


# --------------------------------------------------------------------------------------
# Call models (each one justified by the decoded callee; see report section "Models")
# --------------------------------------------------------------------------------------
def mk_models(size_mode, heap):
    """size_mode: None => file size TOP; int => concrete.  heap: None => malloc TOP, else
    (lo, hi) bump allocator with 64-byte alignment (alignment decoded from 0x4007F6C8..CC)."""
    M = {}
    def cstr(st, v):
        x = v.one()
        if x is None: return None
        if x in FAKESTR: return FAKESTR[x]
        if BASE <= x < BASE + len(IMG[0]):
            o = x - BASE; return bytes(IMG[0][o:o + 64]).split(b'\0')[0]
        return None
    def strcmp(st, i, a, s):                  # MODEL: C strcmp on resolvable strings, else TOP
        p, q = cstr(st, a[0]), cstr(st, a[1])
        if p is None or q is None: return [C(0, ['cmp']), TOP('ret:strcmp', 'NONZERO', *a[0].t, *a[1].t)]
        return C(0 if p == q else 1, ['cmp'])
    def strncmp(st, i, a, s):
        p, q, n = cstr(st, a[0]), cstr(st, a[1]), a[2].one()
        if p is None or q is None or n is None: return [C(0, ['cmp']), TOP('ret:strncmp', 'NONZERO', *a[0].t, *a[1].t)]
        return C(0 if p[:n] == q[:n] else 1, ['cmp'])
    def strlen(st, i, a, s):
        p = cstr(st, a[0]); return C(len(p)) if p is not None else TOP('strlen')
    M[0x40088324] = strcmp; M[0x40088178] = strncmp; M[0x400821AC] = strlen
    def vfsOpen(st, i, a, s):
        st.ev.append(('OPEN', i.address, a[0], a[1], a[2]))
        return [C(0, ['open']), V(FDSET, ['FD'])]       # 0x4004061C: 0 on failure, else fd 1..22
    M[0x4004061C] = vfsOpen
    def fsize(st, i, a, s):
        return TOP('SIZE') if size_mode is None else C(size_mode, ['SIZE'])
    M[0x4004151C] = fsize
    hp = {'p': None}
    def malloc(st, i, a, s):
        tag = f'heap@{i.address:#x}'
        if heap is None:          # symbolic mode: a distinct fake region per call site, or NULL
            sites = st.mem.setdefault('sites', {})
            k = sites.setdefault(i.address, len(sites))
            st.ev.append(('MALLOC', i.address, a[0].one(), 0x50000000 + k * 0x01000000))
            return [C(0x50000000 + k * 0x01000000, [tag, 'HEAP']), C(0, ['HEAPNULL'])]
        n = a[0].one()
        if n is None: return TOP(tag, 'HEAP')
        p = st.mem.get('brk', heap[0])  # bump allocator (MODEL)
        p = (p + 0x3F) & ~0x3F
        if p + n > heap[1]: return C(0, ['HEAPNULL'])
        st.mem['brk'] = p + n + 0x40
        st.ev.append(('MALLOC', i.address, n, p))
        return C(p, [tag, 'HEAP'])
    M[0x4007F6DC] = malloc
    def read(st, i, a, s):
        for t in a[1].t:
            if t.startswith('heap@'): st.content_ptrs.add(t)
        st.ev.append(('READ', i.address, a[0], a[1], a[2]))
        return TOP('RDRET')
    M[0x4004073C] = read
    def seek(st, i, a, s):
        st.ev.append(('SEEK', i.address, a[0], a[2], a[3], s[0] if s else None)); return TOP('seekret')
    M[0x40040820] = seek
    def task_create(st, i, a, s):
        st.ev.append(('TASK_CREATE', i.address, a[2], a[3], s[0] if s else None)); return TOP('task')
    M[0x40082474] = task_create
    def sem_wait(st, i, a, s):
        st.ev.append(('SEM_WAIT', i.address)); return TOP('semwait')
    M[0x40082868] = sem_wait
    def input_call(st, i, a, s):              # device ops / record getters: they fill buffers
        for v in a + s:
            for t in v.t:
                if t.startswith('heap@'): st.content_ptrs.add(t)
        return None
    input_call.ptr_only = True
    M[0x4001C78C] = input_call                # RawCBootGet(idx, rec, -1)
    M[('devop',)] = input_call
    def ptr_only(st, i, a, s): return None
    ptr_only.ptr_only = True
    for t in (0x4007F830, 0x4007AC04, 0x4007D854):   # free, printf (%x/%s of the PATH only), error log
        M[t] = ptr_only
    for t in (0x4001A874, 0x400406FC, 0x40066558, 0x40067A4C,
              0x40066B34, 0x4006A340, 0x400662B0, 0x400007C0, 0x4006B1A4, 0x4008281C, 0x400882F4,
              0x4007ACB0, 0x4001C708, 0x4006B108, 0x4006B130, 0x40087568, 0x4007AC44, 0x4007AA54):
        M.setdefault(t, None)
    return {k: v for k, v in M.items() if v is not None} | {k: None for k in M if M[k] is None}

class Models(dict):
    def get(self, k, d=None):
        if isinstance(k, tuple): return dict.get(self, ('devop',)) if k[0] == 'indirect' else None
        return dict.get(self, k, d)
    def __contains__(self, k): return dict.__contains__(self, k) and dict.get(self, k) is not None

FAKESTR = {}
IMG = [None]
def run_f270(img, r1=0, size_mode=None, heap=None, max_visits=2, path=b'D:\\firmware.brn'):
    IMG[0] = img
    FAKESTR.clear(); FAKESTR[0x60000000] = path
    models = Models({k: v for k, v in mk_models(size_mode, heap).items() if v is not None})
    ex = Exec(img, models, max_visits=max_visits)
    st = State()
    st.r['r0'] = C(0x60000000, ['ARG0path']); st.r['r1'] = C(r1) if r1 is not None else TOP('ARG1')
    st.r['sp'] = C(0x7E000000); st.r['lr'] = C(0x40001088)
    st.mem[S + 0x1C] = TOP('mem@S+1c')
    return ex.run(0x4000F270, st)

# ------------------------------------------------------------------------- path predicates
def events(p, kind): return [e for e in p.ev if e[0] == kind]
def calls_to(p, t): return [e for e in p.ev if e[0] == 'CALL' and e[2] == t]



# --------------------------------------------------------------------------------------
def main():
    upd = bytearray(load(UPD, UPD_SHA)); app = load(APP, APP_SHA)
    print(f'inputs ok: UPD {len(upd)} B, APP {len(app)} B; capstone {capstone.__version__}')
    w = lambda img, va: struct.unpack_from('<I', img, va - BASE)[0]
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    cs = lambda img, va: next(md.disasm(struct.pack('<I', w(img, va)), va))

    # ===================== A. two-decoder agreement on load-bearing words =================
    print('\n== A. load-bearing words: Capstone vs bit-field decoder ==')
    A = [  # (va, expected capstone text, bitfield check)
        (0x4000F274, 'cmp r1, #0', lambda x: bf_dp_imm(x) == (10, 1, 1, 0, 0)),
        (0x4000F278, 'moveq r1, #0x40000000', lambda x: x >> 28 == 0 and bf_dp_imm(x)[0] == 13 and bf_dp_imm(x)[3] == 1 and bf_dp_imm(x)[4] == 0x40000000),
        (0x4000F288, 'str r1, [sp, #0x1c]', lambda x: bf_ldst_imm(x) == (0, 0, 13, 1, 0x1C, 1, 0)),
        (0x4000F3FC, 'mov r1, #0', lambda x: bf_dp_imm(x) == (13, 0, 0, 1, 0)),
        (0x4000F408, 'bl #0x4004061c', lambda x: bf_branch(x, 0x4000F408) == (1, 0x4004061C)),
        (0x4000F440, 'ands r3, r4, #0x8000000', lambda x: bf_dp_imm(x) == (0, 1, 4, 3, 0x8000000)),
        (0x4000F514, 'ands fp, r4, #0x70000000', lambda x: bf_dp_imm(x) == (0, 1, 4, 11, 0x70000000)),
        (0x4000F5F4, 'cmp r5, #0', lambda x: bf_dp_imm(x) == (10, 1, 5, 0, 0)),
        (0x4000F61C, 'ldr r2, [sp, #0x1c]', lambda x: bf_ldst_imm(x) == (1, 0, 13, 2, 0x1C, 1, 0)),
        (0x4000F6F4, 'add sb, r5, #0x1fc', lambda x: bf_dp_imm(x) == (4, 0, 5, 9, 0x1FC)),
        (0x4000F708, 'bl #0x4007f6dc', lambda x: bf_branch(x, 0x4000F708) == (1, 0x4007F6DC)),
        (0x4000F714, 'str r0, [r3, #0x10]', lambda x: bf_ldst_imm(x) == (0, 0, 3, 0, 0x10, 1, 0)),
        (0x4000F77C, 'cmp fp, #0', lambda x: bf_dp_imm(x) == (10, 1, 11, 0, 0)),
        (0x4000F780, 'beq #0x4000fa34', lambda x: bf_branch(x, 0x4000F780) == (0, 0x4000FA34)),
        (0x4000F994, 'ldr r2, [r6, #0x9c]', lambda x: bf_ldst_imm(x) == (1, 0, 6, 2, 0x9C, 1, 0)),
        (0x4000F9AC, 'mov fp, #1', lambda x: bf_dp_imm(x) == (13, 0, 0, 11, 1)),
        (0x4000FA18, 'cmp fp, #0', lambda x: bf_dp_imm(x) == (10, 1, 11, 0, 0)),
        (0x4000FA1C, 'bne #0x4000fb14', lambda x: bf_branch(x, 0x4000FA1C) == (0, 0x4000FB14)),
        (0x4000FA34, 'ands r1, r4, #0xff', lambda x: bf_dp_imm(x) == (0, 1, 4, 1, 0xFF)),
        (0x4000FA5C, 'mov r2, r5', lambda x: bf_dp_reg(x) == (13, 0, 0, 2, 5, 0, 0)),
        (0x4000FA64, 'ldr r1, [r6, #0x10]', lambda x: bf_ldst_imm(x) == (1, 0, 6, 1, 0x10, 1, 0)),
        (0x4000FA68, 'bl #0x4004073c', lambda x: bf_branch(x, 0x4000FA68) == (1, 0x4004073C)),
        (0x4000FA6C, 'subs fp, r0, r5', lambda x: bf_dp_reg(x) == (2, 1, 0, 11, 5, 0, 0)),
        (0x4000FA74, 'b #0x4000fb0c', lambda x: bf_branch(x, 0x4000FA74) == (0, 0x4000FB0C)),
        (0x4000FB6C, 'ldr r3, [sp, #0x1c]', lambda x: bf_ldst_imm(x) == (1, 0, 13, 3, 0x1C, 1, 0)),
        (0x4000FB7C, 'str r3, [r6, #0x18]', lambda x: bf_ldst_imm(x) == (0, 0, 6, 3, 0x18, 1, 0)),
        (0x4000FBA0, 'ldr r2, [pc, #0xc0]', lambda x: bf_ldst_imm(x) == (1, 0, 15, 2, 0xC0, 1, 0)),
        (0x4000FBAC, 'bl #0x40082474', lambda x: bf_branch(x, 0x4000FBAC) == (1, 0x40082474)),
        (0x4000F240, 'ldr r0, [r4, #0x10]', lambda x: bf_ldst_imm(x) == (1, 0, 4, 0, 0x10, 1, 0)),
        (0x4000F244, 'ldr r3, [r4, #0x18]', lambda x: bf_ldst_imm(x) == (1, 0, 4, 3, 0x18, 1, 0)),
        (0x4000F248, 'bl #0x4001219c', lambda x: bf_branch(x, 0x4000F248) == (1, 0x4001219C)),
        (0x4001231C, 'cpsid i', lambda x: bf_cps(x) == (3, 0, 0, 1, 0, 0)),
        (0x40012358, 'blx r6', lambda x: x == 0xE12FFF36),
        (0x40012368, 'b #0x40012368', lambda x: bf_branch(x, 0x40012368) == (0, 0x40012368)),
        (0x400123E8, 'ldr r4, [r3, #8]', lambda x: bf_ldst_imm(x) == (1, 0, 3, 4, 8, 1, 0)),
        (0x4001249C, 'movw r3, #0xb34', lambda x: bf_movw(x) == (3, 0xB34)),
        (0x400124A4, 'mrs r3, apsr', lambda x: bf_mrs(x) == (0, 3)),
        (0x400124A8, 'and r3, r3, #0x7f', lambda x: bf_dp_imm(x) == (0, 0, 3, 3, 0x7F)),
        (0x400124AC, 'msr cpsr_c, r3', lambda x: bf_msr_reg(x) == (0, 1, 3)),
        (0x400124B0, 'cmp r4, #0x40000000', lambda x: bf_dp_imm(x) == (10, 1, 4, 0, 0x40000000)),
        (0x400124B8, 'ldr r3, [pc, #0x18]', lambda x: bf_ldst_imm(x) == (1, 0, 15, 3, 0x18, 1, 0)),
        (0x40001084, 'bl #0x4000f270', lambda x: bf_branch(x, 0x40001084) == (1, 0x4000F270)),
        (0x400010BC, 'bl #0x400874e8', lambda x: bf_branch(x, 0x400010BC) == (1, 0x400874E8)),
        (0x400010C0, 'bl #0x40069374', lambda x: bf_branch(x, 0x400010C0) == (1, 0x40069374)),
        (0x400010C4, 'b #0x400010e4', lambda x: bf_branch(x, 0x400010C4) == (0, 0x400010E4)),
    ]
    bad = []
    for va, txt, f in A:
        i = cs(upd, va); t = f'{i.mnemonic} {i.op_str}'
        if t != txt or not f(w(upd, va)): bad.append((hex(va), t, txt))
    check('A1', not bad, f'{len(A)} words agree between Capstone and the bit-field decoder {bad}')
    lit = {0x4000FC3C: S, 0x4000FC68: 0x4000F1B0, 0x4000FC6C: 0x400914F0, 0x400124D8: 0x40000200,
           0x400124C8: 0x3F00D000, 0x4000FC04: 0x4008F044, 0x4000114C: 0x10005000}
    check('A2', all(w(upd, k) == v for k, v in lit.items()), 'literal pool words (state block, task entry, "boot", stub entry 0x40000200, handoff block 0x3F00D000, ":DEF_FW2", 0x10005000)')

    # ===================== B. callee facts the models rely on =============================
    print('\n== B. decoded callee facts behind the models ==')
    # AllocFileHandle 0x4004DC84: slot loop bound cmp r4,#0x15 / ble, success returns r4+1
    fdok = (cs(upd, 0x4004DCE4).op_str == 'r4, #0x15' and cs(upd, 0x4004DCE8).mnemonic == 'ble'
            and cs(upd, 0x4004DCD0).op_str == 'r4, r4, r1' and cs(upd, 0x4004DCC8).op_str == 'r1, #1'
            and cs(upd, 0x4004DD14).op_str == 'r4, r4, r2' and cs(upd, 0x4004DD0C).op_str == 'r2, #1'
            and cs(upd, 0x4004DD48).op_str == 'r4, #0' and cs(upd, 0x4004DD48).mnemonic == 'mvn'
            and cs(upd, 0x4004DAF4).op_str == 'r5, #0x15')        # FreeFileHandle range check fd-1 <= 0x15
    check('B1', fdok, 'fd range: AllocFileHandle returns slot+1 with slot in [0,0x15] -> fd in [1,22]; posix_open returns it or -1; vfsOpen maps <0 to 0 (0x400406A8..D0)')
    vo = (cs(upd, 0x400406A8).op_str == 'r4, r0, #0' and cs(upd, 0x400406AC).mnemonic == 'bge'
          and cs(upd, 0x400406D0).op_str == 'r4, #0' and bf_branch(w(upd, 0x400406A4), 0x400406A4) == (1, 0x4004A9C0)
          and bf_branch(w(upd, 0x4004A9FC), 0x4004A9FC) == (1, 0x4004DC84) and cs(upd, 0x4004AC44).op_str == 'r0, r4')
    check('B2', vo, 'vfsOpen -> posix_open -> AllocFileHandle; return value is the fd or 0')
    ma = (cs(upd, 0x4007F6C8).op_str == 'r3, r3, #0x3f' and cs(upd, 0x4007F6CC).op_str == 'r3, r3, #0x3f'
          and cs(upd, 0x4007F6CC).mnemonic == 'bicne')
    check('B3', ma, 'malloc core 0x4007F620 rounds its result up to 64 bytes (addne #0x3f / bicne #0x3f)')
    brs = [(a, bf_branch(w(upd, a), a)) for a in range(0x4004073C, 0x4004078C, 4) if bf_branch(w(upd, a), a)]
    rd = (bf_branch(w(upd, 0x40040740), 0x40040740) == (1, 0x4004B394)
          and [t for a, (l, t) in brs if l == 1 and t == 0x4004B394] == [0x4004B394]
          and not [a for a, (l, t) in brs if l == 0 and t <= a]          # no backward branch: no retry loop
          and cs(upd, 0x40040764).op_str == 'r0, #0' and cs(upd, 0x40040764).mnemonic == 'mvn')
    check('B4', rd, 'vfsRead 0x4004073C: one posix_read call, no retry loop at this level; returns its count or -1')
    fs = (bf_branch(w(upd, 0x4004155C), 0x4004155C) == (1, 0x4004AD30) and cs(upd, 0x40041564).op_str == 'r5, [r4, #0x420]')
    check('B5', fs, 'vfsFileSizeGet: posix_finfo(fd,buf) return value IGNORED; size = low word [buf+0x420] (defect note D-4)')
    mw = (cs(upd, 0x4006B1AC).op_str == 'r2, [r3, #0x54]' and w(upd, 0x4006B1C4) == 0x10004000
          and cs(upd, 0x4006B1B4).mnemonic == 'bic' and cs(upd, 0x4006B1B8).mnemonic == 'orr')
    check('B6', mw, '0x4006B1A4(v,m): [0x10004054].h = (old & ~m) | (v & m); file arm passes (0x80,0x82)')
    gic = (w(upd, 0x4007F5D0) == 0x10401000 and cs(upd, 0x4007F5B0).op_str == 'r0, r3, #0x60'
           and cs(upd, 0x4007F5B8).op_str == 'r0, r3, #0xa0' and cs(upd, 0x4007F5C0).op_str == 'r3, #7'
           and cs(upd, 0x4007F5AC).op_str == 'r1, #0')
    check('B7', gic, '0x4007F5A4 (called at 0x40012324, after cpsid i) writes 0xFFFFFFFF to GICD+0x180..0x198 (ICENABLER0-6) and +0x280..0x298 (ICPENDR0-6)')
    clk = w(upd, 0x40066244) == 0x4009A7AA and bytes(upd[0x9A7AA:0x9A7AA + 27]) == b'hal_pwr/hal_phase_clk_set.c'
    check('B8', clk, '0x400662B0 -> 0x40066134 is a refcounted clock-gate helper (hal_phase_clk_set.c), not an IRQ mask')
    # DRAM write-monitor: 0x400874E8(0) -> 0x4006A064(ch,0,..) -> mode 0 -> range [0,0] no assert
    dm = (w(upd, 0x40087558) == 0x40000780 and w(upd, 0x40069EC4) == 0x4008E7BE
          and bytes(upd[0x8E7BE:0x8E7BE + 20]) == b'halDramWriteMonChCfg'
          and cs(upd, 0x4006A068).op_str == 'r1, #0' and cs(upd, 0x4006A0A4).op_str == 'r2, r1'
          and cs(upd, 0x40069FA8).op_str == 'r6, r7' and cs(upd, 0x40069FB0).mnemonic == 'bhs')
    check('B9', dm, '0x400874E8 = DRAM write-monitor channel config (halDramWriteMonChCfg); with arg 0 the range is [0,0], the low>high assert (0x40069FC8) is skipped, it returns')
    rtc = (bytes(upd[0x9AA03:0x9AA03 + 28]) == b'[ERR rtc] reg write time out' and w(upd, 0x400692AC) == 0x4009AA03
           and cs(upd, 0x40069268).op_str == 'r0, [r3, #0x988]' and cs(upd, 0x4006926C).op_str == 'r1, [r3, #0x98a]'
           and cs(upd, 0x40069270).op_str == 'r2, [r3, #0x984]' and cs(upd, 0x4006925C).op_str == 'r2, #1'
           and bf_branch(w(upd, 0x4006942C), 0x4006942C) == (1, 0x40069210) and bf_branch(w(upd, 0x4006943C), 0x4006943C) == (1, 0x40069210)
           and cs(upd, 0x4006937C).op_str == 'r5, [r3, #4]' and cs(upd, 0x40069384).mnemonic == 'bne')
    check('B10', rtc, '0x40069374 (called by the failure block at 0x400010C0) = RTC init: once-guarded by byte [0x400B9C84+4]; first call WRITES RTC regs 0xD0<-0, 0xC0<-0 (and 5,0,0,0x57,0x59 on the reg-4==0 arm) via 0x40069210 (addr 0x10000988, data 0x1000098A, cmd 0x10000984=1)')
    rst = all(cs(upd, a).op_str == t for a, t in ((0x400010A8, 'r0, [r3, #0x105]'), (0x400010AC, 'r1, [r2, #0x30]'),
              (0x400010B0, 'r1, [r2, #0x34]'), (0x400010B8, 'r2, [r3, #0x100]'), (0x4000109C, 'r2, #0x10000000'), (0x400010A0, 'r1, #8')))
    check('B11', rst, 'failure block stores: [0x10005105].b=0, [0x10000030]=8, [0x10000034]=8, [0x10005100].b=2 (no store to 0x1000003C)')
    # APP corroboration of the 0x10000030/34 pairing: same value to +0x30 then +0x34 around a delay
    appw = lambda va: struct.unpack_from('<I', app, va - BASE)[0]
    appcs = lambda va: next(md.disasm(struct.pack('<I', appw(va)), va))
    pair = [(0x4002515C, 0x40025168), (0x4000B858, 0x4000B870), (0x401E92E4, 0x401E92EC)]
    ok = all(appcs(x).op_str.endswith('#0x30]') and appcs(y).op_str.endswith('#0x34]') and appcs(x).op_str.split(',')[0] == appcs(y).op_str.split(',')[0] for x, y in pair)
    check('B12', ok, 'APP writes the same value to 0x10000030 then 0x10000034 with a delay between (3 sites): per-module set/clear pair, reset-pulse shape (PROVISIONAL role)')
    # task: 0x4001219C has no return path before blx r6 (only exit is b . after blx)
    rets = [a for a in range(0x4001219C, 0x4001236C, 4) if cs(upd, a).mnemonic.startswith('pop') or cs(upd, a).op_str == 'lr' and cs(upd, a).mnemonic == 'bx']
    check('B13', not rets, f'0x4001219C has no pop/bx-lr in [0x4001219C,0x4001236C); it ends blx r6; b . {rets}')

    # ===================== C. path exploration of 0x4000F270 (symbolic size / heap) ======
    print('\n== C. path exploration of 0x4000F270 over the real bytes ==')
    paths = run_f270(bytes(upd))
    print(f'   {len(paths)} paths explored')
    file_paths = [p for p in paths if any(e[0] == 'CALL' and e[1] == 0x4000F434 for e in p.ev)
                  and any(e[0] == 'CALL' and e[1] == 0x4000F408 for e in p.ev)]
    open_fail = [p for p in paths if any(e[0] == 'CALL' and e[1] == 0x4000F408 for e in p.ev) and p not in file_paths]
    handoff = [p for p in file_paths if events(p, 'TASK_CREATE')]
    print(f'   file-arm paths (open ok) {len(file_paths)}, of which reach the task create {len(handoff)}; open-fail paths {len(open_fail)}')
    res = evaluate_file_arm(paths)
    for k, (ok, d) in res.items(): check(k, ok, d)
    ctrl = evaluate_controls(bytes(upd))
    for k, (ok, d) in ctrl.items(): check(k, ok, d)

    # ===================== D. concrete arithmetic (sizes, align512, burn loop) ===========
    print('\n== D. concrete runs: read length, buffer size, burn-loop bound ==')
    dres = concrete_runs(bytes(upd))
    for k, (ok, d) in dres.items(): check(k, ok, d)

    # ===================== E. boot task -> 0x4001219C -> imem stub =======================
    print('\n== E. handoff chain over the real bytes ==')
    eres = run_handoff(bytes(upd))
    for k, (ok, d) in eres.items(): check(k, ok, d)

    # ===================== F. mutants that change WHAT IS READ ===========================
    print('\n== F. read-changing mutants (each must make the named check fail) ==')
    mutants(upd)

    # ===================== G. stock-image facts for Q5 ===================================
    print('\n== G. stock images at offset 0x200 / [0x1F0,0x200) ==')
    for name, img in (('APP', app), ('UPD', bytes(upd))):
        i = next(md.disasm(img[0x200:0x204], 0x40000200))
        check(f'G-{name}', img[0x1F0:0x200] == b'\0' * 16 and i.mnemonic == 'mov' and i.op_str == 'r0, #0x10000000',
              f'{name}: [0x1F0,0x200) zero, offset 0x200 = {i.mnemonic} {i.op_str}; size {len(img):#x}')

    nf = sum(1 for _, ok in RESULTS if not ok)
    print(f'\nSUMMARY: {len(RESULTS)} checks, {nf} FAIL')
    return nf

# --------------------------------------------------------------------------------------
def tagset(v): return set(v.t) if isinstance(v, V) else set()
def evaluate_file_arm(paths):
    out = {}
    fp = [p for p in paths if any(e[0] == 'CALL' and e[1] == 0x4000F434 for e in p.ev)
          and any(e[0] == 'CALL' and e[1] == 0x4000F408 for e in p.ev)]
    # Q1.2: open args on the file arm
    opens = [e for p in fp for e in p.ev if e[0] == 'OPEN' and e[1] == 0x4000F408]
    out['C1'] = (bool(opens) and all('ARG0path' in e[2].t and e[3].one() == 0 and e[4].one() == 0 for e in opens),
                 f'vfsOpen@0x4000F408 always gets (r0 = the caller path, r1 = 0, r2 = 0) [{len(opens)} paths]')
    # token compares on the way: all 13 compare results assumed "no match" on every file path
    tokcalls = {0x4000F29C, 0x4000F2B8, 0x4000F2D4, 0x4000F2F0, 0x4000F30C, 0x4000F328, 0x4000F344, 0x4000F360, 0x4000F388, 0x4000F3A4, 0x4000F3C0, 0x4000F3E8}
    ok = all({e[1] for e in p.ev if e[0] == 'CALL'} >= tokcalls for p in fp)
    out['C2'] = (ok, 'every file path first passes all 12 token string compares (6 RAWCBOOT, DEF_FW1/2, DEF_RAWC prefix, MB_FW1/2, MB_RAWC prefix)')
    # the fd-dependent branches are all decided identically for fd in 1..22 (no SPLIT raised => true)
    fdb = [e for p in fp for e in p.ev if e[0] == 'ASSUME' and 'FD' in e[3]]
    out['C3'] = (not fdb, f'no branch on the file arm depends on WHICH fd (1..22) was returned: {len(fdb)} fd-dependent forks')
    # read: exactly one, dest = the heap buffer stored at [S+0x10], length = SIZE, fd = low byte of fd
    rd_ok = True; nread = 0
    for p in fp:
        reads = events(p, 'READ')
        if not reads: continue
        nread += 1
        e = reads[0]
        st10 = [x for x in p.ev if x[0] == 'STORE' and x[2].one() == S + 0x10]
        # READ event = ('READ', site, fd, buf, len)
        dest_ok = st10 and e[3].s is not None and e[3].s == st10[-1][3].s and any(t.startswith('heap@0x4000f708') for t in e[3].t)
        seek = events(p, 'SEEK')
        rd_ok &= (len(reads) == 1 and bool(dest_ok) and 'SIZE' in e[4].t and e[2].s is not None and set(e[2].s) == set(FDSET)
                  and len(seek) == 1 and seek[0][2].s == e[2].s and seek[0][3].one() == 0 and seek[0][4].one() == 0 and seek[0][5].one() == 0)
    every = all(len(events(p, 'READ')) == 1 for p in fp if events(p, 'TASK_CREATE'))
    out['C4'] = (rd_ok and every and nread > 0, f'one seek(fd,0,0,0) then one vfsRead(fd 1..22, buf=[S+0x10] from malloc@0x4000F708, len=SIZE); every handoff path has exactly one read [{nread} read paths]')
    # Q2: no content check between the read and the task create
    viol = []
    for p in fp:
        r = [k for k, e in enumerate(p.ev) if e[0] == 'READ']
        t = [k for k, e in enumerate(p.ev) if e[0] == 'TASK_CREATE']
        if not r: continue
        seg = p.ev[r[0]:(t[0] if t else len(p.ev))]
        for e in seg:
            if e[0] == 'CONTENT_LOAD' or e[0] == 'CONTENT_PTR_TO_CALL': viol.append(e[:3])
            if e[0] == 'ASSUME' and any(x.startswith('CONTENT:') for x in e[3]): viol.append(e[:3])
    out['C5'] = (not viol, f'file arm: no load through the image buffer, no buffer pointer to any callee, no content-tagged branch between vfsRead and the task create {viol[:4]}')
    # which tags decide the file-arm branches after the read?
    after = set()
    for p in fp:
        r = [k for k, e in enumerate(p.ev) if e[0] == 'READ']
        if not r: continue
        for e in p.ev[r[0]:]:
            if e[0] == 'ASSUME' and e[2] is True: after.add((e[1], e[3]))
    allowed = {0x4000FA70, 0x4000FB10, 0x4000FB5C, 0x4000FB80, 0x4000FB64}
    out['C6'] = ({a for a, _ in after} <= allowed and any(a == 0x4000FA70 for a, _ in after),
                 f'after the read, the only forks are: read count (0x4000FA70/FB10: RDRET vs SIZE), op 0xA return (0x4000FB5C, print only), bootSem exists (0x4000FB80): {sorted((hex(a), t) for a, t in after)}')
    rc = [e for p in fp for e in p.ev if e[0] == 'ASSUME' and e[1] == 0x4000FA70]
    out['C7'] = (bool(rc) and all(set(e[3]) >= {'RDRET', 'SIZE'} for e in rc), 'the read-count decision is computed from vfsRead return and SIZE (subs fp,r0,r5)')
    # op 0xA return: both outcomes reach the task create
    both = set()
    for p in fp:
        for e in p.ev:
            if e[0] == 'ASSUME' and e[1] == 0x4000FB5C and events(p, 'TASK_CREATE'): both.add(e[2])
    out['C8'] = (both == {True, False}, f'"Header read error" (op 0xA != 0) is print-only: both outcomes reach the task create {both}')
    # Q1.4 / handoff block contents at the task create
    blk_ok = True; n = 0
    for p in fp:
        tc = events(p, 'TASK_CREATE')
        if not tc: continue
        n += 1
        k = p.ev.index(tc[0])
        stores = {x[2].one(): x[3] for x in p.ev[:k] if x[0] == 'STORE' and x[2].one() is not None}
        blk_ok &= (stores[S + 0x18].one() == 0x40000000 and 'SIZE' in stores[S + 0x14].t and set(stores[S].s or ()) == set(FDSET)
                   and tc[0][2].one() == 0x4000F1B0 and any(t.startswith('heap@0x4000f708') for t in stores[S + 0x10].t)
                   and any(t.startswith('heap@0x4000f66c') for t in stores[S + 4].t))
    out['C9'] = (blk_ok and n > 0, f'at the task create: [S]=fd, [S+4]=imem(malloc@F66C), [S+0x10]=image buf(malloc@F708), [S+0x14]=SIZE, [S+0x18]=0x40000000, entry 0x4000F1B0 [{n} paths]')
    # Q4: every file-arm return path returns 1
    rets = [e for p in fp for e in p.ev if e[0] == 'RET']
    out['C10'] = (bool(rets) and all(e[2].one() == 1 for e in rets), f'every file-arm return (incl. after the bootSem wait) returns r0 = 1 [{len(rets)} returns]')
    # rejection arms on the file path: list the deciding sites
    rej = set(); nlb = 0
    for p in fp:
        if events(p, 'LOOPBOUND'): nlb += 1; continue
        if events(p, 'TASK_CREATE'): continue
        last = [e for e in p.ev if e[0] == 'ASSUME']
        rej.add(last[-1][1] if last else None)
    exp = {0x4000F5F8, 0x4000F660, 0x4000F634, 0x4000F67C, 0x4000F718, 0x4000FA70, 0x4000FB10}
    out['C11'] = (rej <= exp | {0x4000F64C, 0x4000F650}, f'file-arm rejections are decided only at size==0, malloc==0 (burn loop/imem/image), read count: {sorted(hex(x) for x in rej if x)} ({nlb} burn-loop paths cut at the visit bound)')
    # read-error rejection leaks: no close/free on the read-error path
    rerr = [p for p in fp if events(p, 'READ') and not events(p, 'TASK_CREATE')]
    leak = all(not [e for e in p.ev[[k for k, e in enumerate(p.ev) if e[0] == 'READ'][0]:] if e[0] == 'CALL' and e[2] in (0x400406FC, 0x4007F830)] for p in rerr)
    out['C12'] = (bool(rerr) and leak, f'read-error rejection returns WITHOUT vfsClose and WITHOUT freeing imem/image/burn chunks [{len(rerr)} paths] (new observation)')
    return out

def evaluate_controls(img):
    out = {}
    paths = run_f270(img)
    df = run_f270(img, path=b':DEF_FW2')
    rc = run_f270(img, path=b':RAWCBOOT0')
    print(f'   control explorations: :DEF_FW2 {len(df)} paths, :RAWCBOOT0 {len(rc)} paths')
    # positive control 1: :DEF_FW2 arm has a content branch
    cb = [p for p in df if any(e[0] == 'ASSUME' and e[1] == 0x4000FAF8 and any(t.startswith('CONTENT:heap@0x4000f708') for t in e[3]) for e in p.ev)]
    out['K1'] = (len(cb) > 0, f'positive control: :DEF_FW2 paths DO show a content-tagged branch (sum16 vs expected at 0x4000FAF8) [{len(cb)}/{len(df)} paths]')
    bad = [p for p in cb if any(e[0] == 'ASSUME' and e[1] == 0x4000FAF8 and e[2] is False for e in p.ev) and events(p, 'TASK_CREATE')]
    out['K2'] = (not bad, ':DEF_FW2 checksum mismatch never reaches the task create')
    # record arm (RAWCBOOT0): sum32 vs [rec+0x9C]
    mism = [p for p in rc if any(e[0] == 'ASSUME' and e[1] == 0x4000F9A0 and e[2] is False for e in p.ev)]
    sumbr = [e for p in rc for e in p.ev if e[0] == 'ASSUME' and e[1] == 0x4000F9A0]
    content_both = all(any(t.startswith('CONTENT:heap@0x4000f708') for t in e[3]) and any(t.startswith('CONTENT:heap@0x4000f524') for t in e[3]) for e in sumbr)
    offs = True
    for p in rc:
        recs = [e for e in p.ev if e[0] == 'MALLOC' and e[1] == 0x4000F524]
        lds = [e for e in p.ev if e[0] == 'LOAD' and e[1] == 0x4000F994]
        sums = [e for e in p.ev if e[0] == 'CALL' and e[1] == 0x4000F990]
        for l in lds: offs &= bool(recs) and l[2].one() == recs[0][3] + 0x9C
        for c in sums: offs &= 'heap@0x4000f708' in c[3][0].t and 'SIZE' in ' '.join(c[3][1].t) or 'CONTENT:heap@0x4000f524' in c[3][1].t
    out['K3'] = (bool(sumbr) and content_both and offs, f'record arm: sum32(image buf, len) at 0x4000F990 compared at 0x4000F99C with the word at [rec+0x9C] (ea checked) [{len(sumbr)} decisions]')
    ok = bool(mism) and all(not events(p, 'TASK_CREATE') and all(e[2].one() == 1 for e in events(p, 'RET')) for p in mism)
    fa18 = all(any(e[0] == 'BR' and e[1] == 0x4000FA1C and e[2] is True for e in p.ev) for p in mism)
    out['K4'] = (ok and fa18, f'CORRECTION 1: every record-checksum mismatch path (0x4000F9A0 ne -> fp=1) takes 0x4000FA1C to "%s read error" and returns 1 with NO task create [{len(mism)} paths]')
    # negative control: open failure returns 1 without read
    of = [p for p in paths if any(e[0] == 'CALL' and e[1] == 0x4000F408 for e in p.ev) and not any(e[0] == 'CALL' and e[1] == 0x4000F434 for e in p.ev)]
    out['K5'] = (bool(of) and all(not events(p, 'READ') and events(p, 'RET')[0][2].one() == 1 for p in of), f'negative control: vfsOpen==0 -> "%s file open error", return 1, no read [{len(of)} paths]')
    # global: NOT every return of F270 returns 1 (token arms can return device-op codes)
    nonone = [p for p in df + rc if any(e[0] == 'RET' and e[2].one() != 1 for e in p.ev)]
    out['K6'] = (len(nonone) > 0, f'scope check: {len(nonone)} non-file paths return r0 != 1 (device-op/RawCBoot codes via 0x4000FBDC), so "returns 1" holds for the FILE arm only')
    return out

# --------------------------------------------------------------------------------------
def concrete_runs(img):
    out = {}
    HEAP = (0x400A3000 + 0x100000, 0x40000000 + 0x1F000000)    # assumed window for the arithmetic only
    rows = []
    good = True
    for size in (1, 0x1FF, 0x200, 0x201, 0x12345, 0xE38400):
        ps = run_f270(img, size_mode=size, heap=HEAP, max_visits=4000)
        fp = [p for p in ps if events(p, 'READ') and events(p, 'TASK_CREATE')]
        if not fp: good = False; rows.append((size, 'no handoff path')); continue
        p = fp[0]
        mallocs = events(p, 'MALLOC')
        img_alloc = [m for m in mallocs if m[1] == 0x4000F708][0]
        burn = [m for m in mallocs if m[1] in (0x4000F618, 0x4000F62C)]
        rd = events(p, 'READ')[0]
        align = (size + 0x1FF) & ~0x1FF
        last_burn = burn[-1][3]
        ok = img_alloc[2] == align and rd[4].one() == size and last_burn >= 0x40000000 + size and all(b[3] < 0x40000000 + size for b in burn[:-1]) \
             and img_alloc[3] % 64 == 0 and rd[3].one() == img_alloc[3]
        good &= ok
        rows.append((hex(size), hex(img_alloc[2]), len(burn), ok))
    out['D1'] = (good, f'image buffer = malloc(align512(size)); read length = size into it; burn loop stops at the first chunk >= 0x40000000+size: {rows}')
    ps = run_f270(img, size_mode=0, heap=HEAP, max_visits=10)
    z = [p for p in ps if any(e[0] == 'CALL' and e[1] == 0x4000F434 for e in p.ev)]
    out['D2'] = (bool(z) and all(not events(p, 'READ') and not events(p, 'TASK_CREATE') for p in z), 'size 0 rejected before any malloc/read ("file Size is 0")')
    ps = run_f270(img, size_mode=0xE38400, heap=(0x400A3000 + 0x100000, 0x40000000 + 0x01000000), max_visits=4000)
    fpp = [p for p in ps if any(e[0] == 'CALL' and e[1] == 0x4000F434 for e in p.ev)]
    out['D3'] = (bool(fpp) and all(not events(p, 'TASK_CREATE') for p in fpp), 'heap window too small for an APP-sized file -> "Buffer create error", no handoff (the cap is the heap, not a constant)')
    return out

# --------------------------------------------------------------------------------------
HSIZE = 0x250001       # odd, > 2 DMA chunks: exercises the even rounding and the chunk loop
def run_handoff(img):
    out = {}
    models = Models()
    def ptr_fn(mask):
        def f(st, i, a, s): return V(None if a[0].s is None else {x & ~0x40000000 for x in a[0].s}, a[0].t)
        f.ptr_only = True; return f
    def b34(st, i, a, s):
        st.ev.append(('B34', i.address, a[0], a[1])); return None
    def ptr_only(st, i, a, s): return None
    ptr_only.ptr_only = True
    models[0x4007E840] = ptr_fn(0); models[0x4007E8CC] = ptr_fn(0); models[0x4007E958] = ptr_fn(0)
    for t in (0x4007AC04, 0x40068ED0, 0x4008202C, 0x400881B4):
        models[t] = ptr_only
    models[0xB34] = b34
    ex = Exec(img, models, inline={0x4001219C, 0x400123DC}, max_visits=40)
    st = State()
    st.r['sp'] = C(0x7D000000); st.r['lr'] = C(0xDEAD0000)
    st.cpsr = V({0x13, 0x53, 0x1F, 0x5F})       # I clear/F any/mode any before the chain (unknown)
    st.mem[S] = V(FDSET, ['FD']); st.mem[S + 4] = C(0x41000000, ['heap@imem']); st.mem[S + 0x10] = C(0x42000000, ['heap@img'])
    st.mem[S + 0x14] = C(HSIZE, ['SIZE']); st.mem[S + 0x18] = C(0x40000000, ['BASE']); st.mem[S + 0x1C] = TOP('sem'); st.mem[S + 0x20] = TOP('task')
    st.content_ptrs.add('heap@img')
    # 0x4001219C blx r6 jumps to imem; the imem bytes are a DMA copy of 0x400123DC (0x400122D4..FC):
    # model that by inlining 0x400123DC when r6 = imem.
    orig_step = ex.step
    def step(st_, i):
        if i.address == 0x40012358:   # blx r6 (imem) -> stub copy
            st_.ev.append(('ENTER_STUB', i.address, st_.r['r6'])); st_.r['lr'] = C(i.address + 4); return 0x400123DC
        return orig_step(st_, i)
    ex.step = step
    paths = ex.run(0x4000F1B0, st)
    out['E0'] = (len(paths) >= 1, f'{len(paths)} paths through task -> 0x4001219C -> stub')
    jumps = []
    for p in paths:
        cl = [e for e in p.ev if e[0] == 'CALL' and isinstance(e[2], int)]
        j = [e for e in cl if e[2] in (0x40000200,) or (e[1] == 0x400124C0)]
        jumps.append(j)
    # final jump target
    finals = [[e for e in p.ev if e[0] == 'CALL' and e[1] in (0x400124BC, 0x400124C0)] for p in paths]
    out['E1'] = (all(f and f[0][1] == 0x400124BC and f[0][2] == 0x40000200 for f in finals),
                 f'stub jump: cmp r4(=[0x3F00D008]=[S+0x18]=0x40000000) -> blx 0x40000200 on every path')
    # 0xB34 called with (base, size) before the jump; its return value unused
    b = [[e for e in p.ev if e[0] == 'B34'] for p in paths]
    out['E2'] = (all(x and x[0][2].one() == 0x40000000 and 'SIZE' in x[0][3].t for x in b),
                 'blx 0xB34 receives r0 = base 0x40000000, r1 = size (the just-loaded image range); r0 is not consulted afterwards')
    # CPSR: after cpsid i then mrs/and #0x7f/msr cpsr_c, I == 0 and F, mode unchanged
    msr = [[e for e in p.ev if e[0] == 'MSR' and e[1] == 0x400124AC] for p in paths]
    ok = all(m and m[0][3].s is not None and all((x & 0x80) == 0 for x in m[0][3].s) and {x & 0x7F for x in m[0][3].s} == {0x13, 0x53, 0x1F, 0x5F} for m in msr)
    out['E3'] = (ok, 'at the jump CPSR.I = 0 (IRQ unmasked at the CPU); F and mode bits unchanged')
    gic = all(any(e[0] == 'CALL' and e[2] == 0x4007F5A4 and e[1] == 0x40012324 for e in p.ev) for p in paths)
    out['E4'] = (gic, '... but 0x4007F5A4 (all GIC SPI/PPI/SGI enables 0..223 cleared, pendings cleared) runs after cpsid i and before the jump')
    # DMA registers: src = img & ~0x40000000, dst = base & ~0x40000000 = 0
    ok = True; desc = ''
    for p in paths:
        regs = [(e[2].one(), e[3].one()) for e in p.ev if e[0] == 'STORE' and e[2].one() in (0x10003048, 0x1000304C, 0x10003050)]
        chunks = [tuple(v for _, v in regs[k:k + 3]) for k in range(0, len(regs), 3)]
        tot = sum(c[2] + 1 for c in chunks)
        ok &= (bool(chunks) and chunks[0][0] == 0x02000000 and chunks[0][1] == 0 and tot == HSIZE + 1
               and all(chunks[k + 1][0] == chunks[k][0] + chunks[k][2] + 1 and chunks[k + 1][1] == chunks[k][1] + chunks[k][2] + 1 for k in range(len(chunks) - 1)))
        desc = f'{len(chunks)} chunks, total {tot:#x}'
    out['E5'] = (ok, f'DMA: src 0x10003048 = image buffer & ~0x40000000, dst 0x1000304C = 0x40000000 & ~0x40000000 = 0, contiguous chunks <= 1 MiB totalling size rounded up to even ({desc})')
    # content: no load through the image buffer, no content branch, image ptr only to cache/DMA/print helpers
    viol = [e[:3] for p in paths for e in p.ev if e[0] in ('CONTENT_LOAD', 'CONTENT_PTR_TO_CALL')
            or (e[0] == 'ASSUME' and any(t.startswith('CONTENT:') for t in e[3]))]
    out['E6'] = (not viol, f'handoff chain: no load of image content, no content-dependent branch (callees given the pointer: printf %x, cache clean/inv, DMA) {viol[:3]}')
    # handoff block 0x3F00D000
    blk = [{e[2].one(): e[3] for e in p.ev if e[0] == 'STORE' and e[2].one() is not None and 0x3F00D000 <= e[2].one() < 0x3F00D014} for p in paths]
    ok = all(b[0x3F00D000].one() == 0x42000000 and b[0x3F00D008].one() == 0x40000000 for b in blk)
    out['E7'] = (ok, 'handoff block 0x3F00D000 = {image buffer, size(+1 if odd), base 0x40000000, [0x400A2F20], [0x400A2F24]}')
    # the sem post / task delete after 0x4001219C is unreachable on every path
    post = [p for p in paths if any(e[0] == 'CALL' and e[2] == 0x400828AC for e in p.ev)]
    out['E8'] = (not post, 'the bootSem post (0x4000F258) is never reached: the stub ends blx 0x40000200 (and b . if that returns)')
    # memcpy(0x3F000000, imem+0x800, 0x4000) source is imem (device header), not the image buffer
    mc = [[e for e in p.ev if e[0] == 'CALL' and e[2] == 0x400881B4] for p in paths]
    ok = all(m and m[0][3][0].one() == 0x3F000000 and m[0][3][1].one() == 0x41000800 and m[0][3][2].one() == 0x4000 for m in mc)
    out['E9'] = (ok, 'task memcpy(0x3F000000, imem+0x800, 0x4000): the "NAND RSV" header comes from the op-0xA device read into imem, not from the file')
    skip = all(not any(e[0] == 'CALL' and e[1] in (0x4000F1E0, 0x4000F1EC) for e in p.ev)
               and not any(e[0] == 'STORE' and e[2].one() in (0x3F0001F8, 0x3F0001FC) for e in p.ev) for p in paths)
    out['E10'] = (skip, 'file arm ([S]=fd>0, bit 27 clear): the task skips the two clock calls and the 0x3F0001F8/FC stores')
    return out

# --------------------------------------------------------------------------------------
def patch(img, va, word):
    b = bytearray(img); struct.pack_into('<I', b, va - BASE, word); return bytes(b)
def mutants(upd):
    base = bytes(upd)
    def c_file(img):
        ps = run_f270(img)
        return evaluate_file_arm(ps)
    def c_ctrl(img):
        return evaluate_controls(img)
    # (id, va, new word, description, which predicate must fail, runner)
    M = [
        ('M1', 0x4000FA64, 0xE5961004, 'ldr r1,[r6,#0x10] -> [r6,#4] (read destination offset)', 'C4', c_file),
        ('M2', 0x4000FA64, 0xE5971010, 'ldr r1,[r6,#0x10] -> [r7,#0x10] (read destination base reg)', 'C4', c_file),
        ('M3', 0x4000FA5C, 0xE1A02004, 'mov r2,r5 -> mov r2,r4 (read length from fd)', 'C4', c_file),
        ('M4', 0x4000FA6C, 0xE050B004, 'subs fp,r0,r5 -> subs fp,r0,r4 (read count vs fd)', 'C7', c_file),
        ('M5', 0x4000FB6C, 0xE59D3018, 'ldr r3,[sp,#0x1c] -> [sp,#0x18] (base slot)', 'C9', c_file),
        ('M6', 0x4000F274, 0xE3500000, 'cmp r1,#0 -> cmp r0,#0 (base default reads the path)', 'C9', c_file),
        ('M7', 0x4000F408, 0xEB00C483, 'IDENTITY (same word) -- must NOT change anything', None, c_file),
        ('M8a', 0x4000FB68, 0xE5961010, 'ldr r1,[r6,#0x1c] -> [r6,#0x10] (+M8b): the sem test reads image content', 'C5', None),
        ('M9', 0x4000FA34, 0xE21510FF, 'ands r1,r4,#0xff -> ands r1,r5,#0xff (file/token selector reads SIZE)', 'C4', c_file),
        ('M10', 0x4000F514, 0xE215B207, 'ands fp,r4,#0x70000000 -> ands fp,r5,... (record selector reads SIZE)', 'C5', c_file),
        ('M11', 0x4000F440, 0xE2183302, 'ands r3,r4,#0x8000000 -> ands r3,r8,... (RAWC selector reads the device handle)', 'C4', c_file),
        ('M12', 0x4000F994, 0xE5962098, 'ldr r2,[r6,#0x9c] -> [r6,#0x98] (record checksum field)', 'K3', c_ctrl),
        ('M13', 0x4000FA18, 0xE3590000, 'cmp fp,#0 -> cmp sb,#0 (rejection flag read from the RawCBootGet status)', 'K4', c_ctrl),
        ('M14', 0x4000FAE0, 0xE5960004, 'ldr r0,[r6,#0x10] -> [r6,#4] (sum16 over imem, not the image)', 'K1', c_ctrl),
        ('M15', 0x4000F40C, 0xE2574000, 'subs r4,r0,#0 -> subs r4,r7,#0 (handle taken from the path pointer)', 'C4', c_file),
        ('M16', 0x4000FA34, 0xE2141010, 'ands r1,r4,#0xff -> #0x10 (reads fd bit 4): fd-dependent arm must be detected', 'SPLIT', c_file),
        ('M17', 0x4000FBDC, 0xE1A00005, 'mov r0,fp -> mov r0,r5 (return value read from SIZE)', 'C10', c_file),
        ('M18', 0x4000F400, 0xE1A00008, 'mov r0,r7 -> mov r0,r8 (open path read from the device handle)', 'C1', c_file),
        ('M19', 0x4000FB58, 0xE3510000, 'cmp r0,#0 -> cmp r1,#0 at the op-0xA test: EXPECTED equivalent (print-only branch), C8 must still pass', 'C8+', c_file),
    ]
    for mid, va, nw, desc, pred, runner in M:
        if mid == 'M8a':
            img = patch(patch(base, 0x4000FB68, 0xE5961010), 0x4000FB6C, 0xE5911000)   # ldr r1,[r1]
            r = c_file(img); ok = not r['C5'][0]
            check(f'F-{mid}', ok, f'{desc} -> C5 {"FAILS" if ok else "still passes"}: {r["C5"][1][:160]}')
            continue
        img = patch(base, va, nw)
        try:
            r = runner(img)
            if pred == 'SPLIT':
                check(f'F-{mid}', False, f'{desc}: NOT detected'); continue
            if pred == 'C8+':
                check(f'F-{mid}', r['C8'][0], f'{desc}: C8 {"still passes (as expected)" if r["C8"][0] else "FAILS"}'); continue
            if pred is None:
                ok = all(v[0] for v in r.values())
                check(f'F-{mid}', ok, f'{desc}: all file-arm predicates still pass')
            else:
                ok = not r[pred][0]
                check(f'F-{mid}', ok, f'{desc} -> {pred} {"FAILS" if ok else "still passes"}')
        except RuntimeError as ex:
            if pred == 'SPLIT':
                check(f'F-{mid}', 'split' in str(ex), f'{desc} -> engine aborts: {ex}'); continue
            check(f'F-{mid}', pred not in (None, 'C8+'), f'{desc} -> analysis aborted ({ex}); counts as predicate failure')
    # handoff mutants
    def h(img): return run_handoff(img)
    HM = [('H1', 0x400123E8, 0xE593400C, 'stub ldr r4,[r3,#8] -> [r3,#0xc] (base slot)', 'E1'),
          ('H2', 0x400124D8, 0x40000300, 'stub literal 0x40000200 -> 0x40000300 (entry literal)', 'E1'),
          ('H3', 0x400124B0, 0xE3550101, 'stub cmp r4,#0x40000000 -> cmp r5,... (compares size)', 'E1'),
          ('H4', 0x4000F240, 0xE5940004, 'task ldr r0,[r4,#0x10] -> [r4,#4] (image buffer slot)', 'E5'),
          ('H5', 0x400124A4, 0xE14F3000, 'mrs r3,cpsr -> mrs r3,spsr (reads SPSR)', 'E3'),
          ('H6', 0x4000F1F0, 0xE5941010, 'task ldr r1,[r4,#4] -> [r4,#0x10] (memcpy source = image)', 'E9'),
          ('H7', 0x400123EC, 0xE5930004, 'stub ldr r0,[r3] -> [r3,#4] (clean/DMA source)', 'E5'),
          ('H8', 0x4000F1CC, 0xE5943020, 'task ldr r3,[r4] -> [r4,#0x20] (descriptor sign test reads the task id)', 'E10'),
          ('H9', 0x4000F204, 0xE594301C, 'task ldr r3,[r4] -> [r4,#0x1c] (bit-27 test reads the semaphore)', 'E10'),
          ('H10', 0x400123F0, 0xE5901000, 'stub mov r1,r5 -> ldr r1,[r0] (positive control: a load of image content)', 'E6')]
    for mid, va, nw, desc, pred in HM:
        try:
            r = h(patch(base, va, nw)); ok = not r[pred][0]
        except RuntimeError as ex:
            ok = True; desc += f' (aborted: {ex})'
        check(f'F-{mid}', ok, f'{desc} -> {pred} {"FAILS" if ok else "still passes"}')

if __name__ == '__main__':
    sys.exit(1 if main() else 0)
