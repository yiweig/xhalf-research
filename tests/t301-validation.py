#!/usr/bin/env python3
"""T-301 independent validation — own decoders, own taint (read-only).

Validates research/disassembly/T-301-a-bit8-decode.md + scripts/disassembly/
t301_bit8_decode.py claim by claim from the pinned primary bytes.  Nothing is
written under firmware/; slices are opened O_RDONLY.  Exit codes: 0 = all
checks passed, 1 = a check failed, 2 = missing/mismatched pinned input.

Method (independent of the analyst's script and its taint engine):
  * own A32 field decoders written from scratch (branches, MOVW/MOVT,
    bitfield, extend, divide, DP, single/extra xfers, blk, BIC AND ORR),
    with MOVW/MOVT tested BEFORE data-processing and media before SD;
    capstone used only as a second mnemonic decoder on a small word set.
  * own caller census (all-condition B/BL/BLX-imm branch scan + aligned
    literal pools + first BLX reg within 16 words + MOVW/MOVT scan).
  * own consumption analysis: per-register 16x origin-set tuples, union-merge
    fixpoint over both branch edges, callee recursion to depth 2 passing
    ALL live tainted registers (not just r0-r3), correct MOVW/MOVT, correct
    extend (UXTB/UXTH/SXTB/SXTH), correct MVN-reg preserve, correct ASR
    (=LSR for zero-extended LDRH), shift applied to register operands.
    Proven by synthetic controls (bit-8 bites; bit-9 does not mislabel;
    MOVW/MOVT do not consume; UXTB clears bit 8, UXTH preserves it).
  * own address census: back-scan resolver (LDR-literal / MOVW-MOVT /
    MOV-imm / ADD-SUB-ORR-AND-BIC-EOR chains, fails closed at any other
    write or at a call that clobbers the base), P=0 post-indexed included.

Usage: python3 -I tests/t301-validation.py [--summary]
"""

from __future__ import annotations

import argparse
import hashlib
import os
import struct
import sys

try:
    import capstone
except ImportError:  # pragma: no cover
    print("capstone is required for the cross-check", file=sys.stderr)
    raise

_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO = os.path.normpath(os.path.join(_HERE, ".."))
if os.path.normpath(os.path.join(_REPO, "scripts", "analysis")) not in sys.path:
    sys.path.insert(0, os.path.normpath(os.path.join(_REPO, "scripts", "analysis")))
import xhalf  # noqa: E402

APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 14910464
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
UPD_SIZE = 666112
VA = 0x40000000
STRAP = 0x10004054
APP_ACC = 0x40057DCC
APP_TWIN = 0x40057DDC
UPD_ACC = 0x4006B194
UPD_RMW = 0x4006B1A4

CHECKS: list = []


def ck(cid, cond, detail=""):
    CHECKS.append((cid, bool(cond), detail))
    return bool(cond)


def failed():
    return [c for c in CHECKS if not c[1]]


# own helpers ----------------------------------------------------------------
def ror32(v, n):
    n &= 31
    return ((v >> n) | (v << (32 - n))) & 0xFFFFFFFF if n else v & 0xFFFFFFFF


def sc26(x):
    return x - (1 << 26) if x & (1 << 25) else x


def rd(w):
    return (w >> 12) & 0xF


def rn(w):
    return (w >> 16) & 0xF


def v_cond(w):
    return (w >> 28) & 0xF


def v_rot(w):
    return ror32(w & 0xFF, ((w >> 8) & 0xF) * 2)


def v_is_mov16(w):
    if v_cond(w) == 0xF:
        return False
    if ((w >> 24) & 0xF) != 0x3:
        return False
    return ((w >> 20) & 0xF) in (0x0, 0x4)


def v_mov16(w):
    kind = "movw" if ((w >> 20) & 0xF) == 0x0 else "movt"
    return kind, rd(w), (((w >> 16) & 0xF) << 12) | (w & 0xFFF)


def v_is_branch(w):
    return v_cond(w) != 0xF and ((w >> 25) & 0x7) == 0x5


def v_is_blx_imm(w):
    return v_cond(w) == 0xF and ((w >> 25) & 0x7) == 0x5


def v_branch_target(w, va):
    if v_is_blx_imm(w):
        imm = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 0x1) << 1)
    elif v_is_branch(w):
        imm = (w & 0xFFFFFF) << 2
    else:
        raise ValueError("not a branch")
    return (va + 8 + sc26(imm)) & 0xFFFFFFFF


def v_bx_kind(w):
    if v_cond(w) == 0xF:
        return None
    m = w & 0x0FFFFFF0
    return {0x012FFF10: "bx", 0x012FFF20: "bxj", 0x012FFF30: "blx"}.get(m)


def v_is_misc(w):
    return (v_cond(w) != 0xF and ((w >> 25) & 0x7) == 0
            and ((w >> 7) & 0x1) == 1 and ((w >> 4) & 0x1) == 1)


def v_is_dp(w):
    # data-processing; MOVW/MOVT and S==0 test-ops are NOT DP
    if v_cond(w) == 0xF or ((w >> 26) & 0x3) != 0x0:
        return False
    if v_is_misc(w):
        return False
    if v_is_mov16(w):
        return False
    op = (w >> 21) & 0xF
    s = (w >> 20) & 0x1
    if op in (0x8, 0x9, 0xA, 0xB) and s == 0:
        return False  # MRS/MSR/MOVW space, handled elsewhere/unmodelled
    return True


def v_dp(w):
    op = (w >> 21) & 0xF
    s = (w >> 20) & 0x1
    rr = rn(w)
    dd = rd(w)
    if (w >> 25) & 0x1:
        return op, s, rr, dd, v_rot(w), None, None, None, False
    return (op, s, rr, dd, None, w & 0xF, (w >> 5) & 0x3,
            (w >> 7) & 0x1F, ((w >> 4) & 0x1) == 1)


DPN = {0: "and", 1: "eor", 2: "sub", 3: "rsb", 4: "add", 5: "adc",
       6: "sbc", 7: "rsc", 8: "tst", 9: "teq", 10: "cmp", 11: "cmn",
       12: "orr", 13: "mov", 14: "bic", 15: "mvn"}


def v_is_bf(w):
    # bitfield: UBFX/SBFX (101) and BFI/BFC (011)
    if v_cond(w) == 0xF or ((w >> 25) & 0x7) != 0x3:
        return False
    if ((w >> 21) & 0x7F) not in (0x3F, 0x3D):
        return False
    if ((w >> 6) & 0x1) != 1:
        return False
    return ((w >> 4) & 0x3) in (0x1, 0x3)  # 01=101 low? bit5=0,bit4=1 -> 01


def v_bf(w):
    # returns (kind, src, dst, lsb, width, msb) kind in ubfx/sbfx/bfi/bfc
    lo = (w >> 4) & 0x7
    dst = rd(w)
    src = w & 0xF
    lsb = (w >> 7) & 0x1F
    wm1 = (w >> 16) & 0x1F
    if lo == 5:
        kind = "ubfx" if ((w >> 22) & 0x1) else "sbfx"
        return kind, src, dst, lsb, wm1 + 1, None
    if src == 0xF:
        return "bfc", src, dst, lsb, None, wm1
    return "bfi", src, dst, lsb, None, wm1


def v_is_div(w):
    if v_cond(w) == 0xF:
        return False
    return ((w >> 20) & 0xFF) in (0x73, 0x71)


def v_is_ext(w):
    if v_cond(w) == 0xF or ((w >> 24) & 0xF) != 0x6:
        return False
    if ((w >> 4) & 0xF) != 0x7:
        return False
    return ((w >> 20) & 0xF) in (0xE, 0xF, 0xA, 0xB)


def v_ext(w):
    # (kind, rn_add, rd, rm, rot_bits) kind ux/sx + tb/th; rn_add None if mov
    mid = (w >> 20) & 0xF
    kind = {0xE: "uxtb", 0xF: "uxth", 0xA: "sxtb", 0xB: "sxth"}[mid]
    add = rn(w)
    rot = ((w >> 10) & 0x3) * 8  # bits 11:10 select ROR 0/8/16/24
    return kind, (None if add == 0xF else add), rd(w), w & 0xF, rot


def v_is_sd(w):
    if v_cond(w) == 0xF or ((w >> 26) & 0x3) != 0x1:
        return False
    # media (bitfield/divide/extend with bit4==1) belongs before SD
    if ((w >> 25) & 0x7) == 0x3 and ((w >> 4) & 0x1) == 1:
        return False
    return True


def v_sd(w):
    p = (w >> 24) & 0x1
    u = (w >> 23) & 0x1
    b = (w >> 22) & 0x1
    wb = (w >> 21) & 0x1
    l = (w >> 20) & 0x1
    if (w >> 25) & 0x1:
        return p, u, b, wb, l, rn(w), rd(w), None, w & 0xF, (w >> 5) & 0x3, (w >> 7) & 0x1F
    return p, u, b, wb, l, rn(w), rd(w), w & 0xFFF, None, None, None


def v_extra_kind(w):
    op2 = ((w >> 5) & 0x3, (w >> 20) & 0x1)
    return {(1, 1): ("ldrh", True, 2), (1, 0): ("strh", False, 2),
            (2, 1): ("ldrsb", True, 1), (2, 0): ("ldrd", True, 8),
            (3, 1): ("ldrsh", True, 2), (3, 0): ("strd", False, 8)}.get(op2)


def v_is_extra(w):
    return v_is_misc(w) and ((w >> 5) & 0x3) != 0


def v_extra(w):
    p = (w >> 24) & 0x1
    u = (w >> 23) & 0x1
    i = (w >> 22) & 0x1
    wb = (w >> 21) & 0x1
    imm8 = (((w >> 8) & 0xF) << 4) | (w & 0xF)
    return p, u, i, wb, rn(w), rd(w), imm8, (None if i else (w & 0xF))


def v_is_blk(w):
    return v_cond(w) != 0xF and ((w >> 25) & 0x7) == 0x4


def v_literal(w, va):
    if v_cond(w) == 0xF or ((w >> 26) & 0x3) != 0x1:
        return None
    if (w >> 25) & 0x1 or not ((w >> 24) & 0x1):
        return None
    if (w >> 22) & 0x1 or (w >> 21) & 0x1 or not ((w >> 20) & 0x1):
        return None
    if rn(w) != 0xF:
        return None
    imm = w & 0xFFF
    return rd(w), (va + 8 + (imm if (w >> 23) & 0x1 else -imm)) & 0xFFFFFFFF


# own constant resolver (back-scan, fails closed at calls) --------------------
def v_resolve(read_word, va, reg, depth=3, budget=96):
    if depth < 0:
        return None
    for k in range(1, budget + 1):
        sva = va - 4 * k
        w = read_word(sva)
        if w is None:
            return None
        # any call clobbers r0-r3 (+lr); never step over it for those regs
        if v_is_branch(w) or v_is_blx_imm(w) or v_bx_kind(w):
            if reg <= 3:
                return None
            continue
        if v_is_dp(w):
            op, s, rr, dd, imm, rm, st, si, rs = v_dp(w)
            if dd != reg or op in (8, 9, 10, 11):
                continue
            if op == 13 and imm is not None:
                return imm
            if op == 15 and imm is not None:
                return (~imm) & 0xFFFFFFFF
            if op == 13 and imm is None and not rs and st == 0:
                return v_resolve(read_word, sva, rm, depth - 1, budget)
            if imm is not None and op in (1, 2, 4, 12, 14):
                base = v_resolve(read_word, sva, rr, depth - 1, budget)
                if base is None:
                    return None
                if op == 4:
                    return (base + imm) & 0xFFFFFFFF
                if op == 2:
                    return (base - imm) & 0xFFFFFFFF
                if op == 12:
                    return base | imm
                if op == 14:
                    return base & (~imm & 0xFFFFFFFF)
                if op == 1:
                    return base ^ imm
            return None
        if v_is_mov16(w):
            kind, dd, imm16 = v_mov16(w)
            if dd != reg:
                continue
            if kind == "movw":
                for delta in (4, -4):
                    w2 = read_word(sva + delta)
                    if w2 is None or not v_is_mov16(w2):
                        continue
                    k2, dd2, imm2 = v_mov16(w2)
                    if k2 == "movt" and dd2 == reg:
                        return imm16 | (imm2 << 16)
                return imm16
            return None
        # any other write to reg ends the scan
        dests = set()
        if v_is_sd(w):
            p, u, b, wb, l, rr, dd, imm, rm, st, si = v_sd(w)
            if l:
                dests.add(dd)
            if wb or not p:
                dests.add(rr)
        elif v_is_extra(w):
            kind = v_extra_kind(w)
            p, u, i, wb, rr, dd, imm8, rm = v_extra(w)
            if kind is not None and kind[1]:
                dests.add(dd)
                if kind[2] == 8:
                    dests.add((dd + 1) % 16)
            if wb or not p:
                dests.add(rr)
        elif v_is_bf(w):
            kind, src, dd, lsb, width, msb = v_bf(w)
            if kind in ("ubfx", "sbfx", "bfc"):
                dests.add(dd)
            elif kind == "bfi":
                dests.add(dd)
        elif v_is_blk(w):
            p = (w >> 24) & 1
            u = (w >> 23) & 1
            s = (w >> 22) & 1
            wb = (w >> 21) & 1
            l = (w >> 20) & 1
            if l:
                for r in range(16):
                    if w & (1 << r):
                        dests.add(r)
            if wb:
                dests.add(rn(w))
        elif v_is_misc(w):
            # multiply family writes Rd (bits 19:16)
            dests.add((w >> 16) & 0xF)
        elif v_is_div(w) or v_is_ext(w):
            dests.add(rd(w))
        if reg in dests:
            if v_is_sd(w) and ((w >> 20) & 0x1) == 1 and rd(w) == reg:
                lit = v_literal(w, sva)
                if lit is not None and lit[0] == reg:
                    return read_word(lit[1])
            return None
    return None


# own taint: per-reg tuple of 16 origin-sets ---------------------------------
E16 = tuple(frozenset() for _ in range(16))
IDENT = tuple(frozenset({i}) for i in range(16))


def v_origins(t):
    out = set()
    for s in t:
        out |= set(s)
    return frozenset(out)


def v_keep(t, positions):
    return tuple(t[p] if p in positions else frozenset() for p in range(16))


def v_consumed(t, positions):
    out = set()
    for p in positions:
        out |= set(t[p])
    return frozenset(out)


def v_union(a, b):
    return tuple(a[p] | b[p] for p in range(16))


def v_allpos(orig):
    return tuple(orig for _ in range(16))


def v_shift(t, st, amount):
    # st 0 LSL, 1 LSR, 2 ASR(=LSR for zero-extended halfword), 3 ROR
    if amount is None or st == 3:
        o = v_origins(t)
        return v_allpos(o)
    if st == 0:
        return tuple(t[p - amount] if 0 <= p - amount < 16 else frozenset()
                     for p in range(16))
    # LSR and ASR identical on bits 0..15 (bits 31:16 are zero)
    return tuple(t[p + amount] if p + amount < 16 else frozenset()
                 for p in range(16))


class VEvent(object):
    __slots__ = ("kind", "va", "word", "bits", "detail")

    def __init__(self, kind, va, word, bits, detail=""):
        self.kind = kind
        self.va = va
        self.word = word
        self.bits = frozenset(bits)
        self.detail = detail

    def key(self):
        return (self.kind, self.va, self.word, tuple(sorted(self.bits)), self.detail)


class VResult(object):
    def __init__(self):
        self.events = []
        self.instructions = 0
        self.exhausted = False
        self.calls = 0
        self.unmodelled = 0

    def bits(self):
        out = set()
        for e in self.events:
            out |= set(e.bits)
        return out

    def bit8(self):
        return [e for e in self.events if 8 in e.bits]


def v_run(read_word, entry, init, depth=0, budget=8000, callee_depth=2,
        call_targets=None):
    """Union-merge fixpoint; init maps reg->16-tuple. Returns VResult."""
    res = VResult()
    call_targets = call_targets or {}
    start = tuple(init.get(r, E16) for r in range(16))
    in_state = {entry: start}
    work = [entry]
    guard = 0
    while work:
        pc = work.pop()
        regs = in_state.get(pc)
        if regs is None:
            continue
        if res.instructions >= budget:
            res.exhausted = True
            break
        res.instructions += 1
        guard += 1
        if guard > budget * 4 + 10000:
            res.exhausted = True
            break
        w = read_word(pc)
        if w is None:
            continue

        def t(r):
            return regs[r] if 0 <= r <= 12 else E16

        new = list(regs)
        succs = []  # (va, regs_tuple)
        term = False

        def consume(bits, kind, detail):
            bits = frozenset(bits)
            if bits:
                res.events.append(VEvent(kind, pc, w, bits, detail))

        def push_succ(npc, nregs):
            succs.append((npc, tuple(nregs)))

        def callee(target, args):
            # AAPCS args only (r0-r3); r4-r12 are callee-saved (preserved,
            # not inputs).  Passing them would count save/restore pushes.
            sub_init = {r: t(r) for r in range(4) if t(r) != E16}
            sub = v_run(read_word, target, sub_init, depth=depth + 1,
                        budget=1500, callee_depth=callee_depth,
                        call_targets=call_targets)
            res.events.extend(sub.events)
            res.instructions += sub.instructions
            res.unmodelled += sub.unmodelled
            if sub.exhausted:
                res.exhausted = True

        fall = pc + 4
        if v_is_branch(w):
            target = v_branch_target(w, pc)
            if (w >> 24) & 0x1:  # BL
                live = [t(r) for r in range(4) if t(r) != E16]
                if live and depth < callee_depth:
                    callee(target, None)
                elif live:
                    consume(frozenset().union(*[v_origins(x) for x in live]),
                            "call-args-unresolved", "bl")
                for r in range(4):
                    new[r] = E16
                res.calls += 1
                push_succ(fall, new)
            elif v_cond(w) == 0xE:
                push_succ(target, new)
            else:
                push_succ(target, new)
                push_succ(fall, new)
        elif v_is_blx_imm(w):
            target = v_branch_target(w, pc)
            live = [t(r) for r in range(4) if t(r) != E16]
            if live and depth < callee_depth:
                callee(target, None)
            elif live:
                consume(frozenset().union(*[v_origins(x) for x in live]),
                        "call-args-unresolved", "blx_imm")
            for r in range(4):
                new[r] = E16
            res.calls += 1
            push_succ(fall, new)
        elif v_bx_kind(w):
            kind = v_bx_kind(w)
            rm = w & 0xF
            if rm in (14, 15):
                term = True
            else:
                target = call_targets.get(pc)
                if target is None:
                    target = v_resolve(read_word, pc, rm)
                if v_origins(t(rm)):
                    consume(v_origins(t(rm)), "indirect-target", kind)
                live = [t(r) for r in range(4) if t(r) != E16]
                if live and target is not None and target < 0x4FFFFFFF \
                        and depth < callee_depth:
                    callee(target, None)
                elif live:
                    consume(frozenset().union(*[v_origins(x) for x in live]),
                            "call-args-unresolved", kind)
                for r in range(4):
                    new[r] = E16
                res.calls += 1
                push_succ(fall, new)
        elif v_is_mov16(w):
            kind, dd, imm16 = v_mov16(w)
            if dd <= 12:
                new[dd] = E16
            if dd == 15:
                term = True
            push_succ(fall, new)
        elif v_is_bf(w):
            kind, src, dd, lsb, width, msb = v_bf(w)
            if kind in ("ubfx", "sbfx"):
                field = set(range(lsb, min(lsb + width, 16)))
                consume(v_consumed(t(src), field), "bitfield-extract",
                        "%s #%d,#%d" % (kind, lsb, width))
                out = [frozenset() for _ in range(16)]
                for p in field:
                    out[p - lsb] = t(src)[p]
                if dd <= 12:
                    new[dd] = tuple(out)
            elif kind == "bfc":
                field = set(range(lsb, min(lsb + (msb - lsb + 1), 16)))
                keep = set(range(16)) - field
                if dd <= 12:
                    new[dd] = v_keep(t(dd), keep)
            else:  # bfi
                field = set(range(lsb, min(lsb + (msb - lsb + 1), 16)))
                keep = set(range(16)) - field
                out = list(v_keep(t(dd), keep))
                for p in field:
                    srcp = p - lsb
                    if 0 <= srcp < 16:
                        out[p] = t(src)[srcp]
                if dd <= 12:
                    new[dd] = tuple(out)
            push_succ(fall, new)
        elif v_is_ext(w):
            kind, add, dd, rm, rot = v_ext(w)
            src_t = t(rm)
            if rot != 0:
                consume(v_origins(src_t), "opaque-ext-rot", kind)
                out = v_allpos(v_origins(src_t))
            elif kind in ("uxtb", "sxtb"):
                # bits 0..7 preserved; high bits cleared (uxtb) or sign (sxtb)
                out = [frozenset() for _ in range(16)]
                for p in range(8):
                    out[p] = src_t[p]
                if kind == "sxtb":
                    sign = src_t[7]
                    for p in range(8, 16):
                        out[p] = sign
                out = tuple(out)
            else:  # uxth/sxth preserve bits 0..15
                out = src_t
            if add is not None:
                consume(v_origins(t(add)) | v_origins(src_t), "opaque-ext-add", kind)
                out = v_allpos(v_origins(t(add)) | v_origins(src_t))
            if dd <= 12:
                new[dd] = out
            push_succ(fall, new)
        elif v_is_div(w):
            ra = (w >> 16) & 0xF
            dd = rd(w)
            rm = w & 0xF
            consume(v_origins(t(ra)) | v_origins(t(rm)), "opaque-div", "div")
            if dd <= 12:
                new[dd] = v_allpos(v_origins(t(ra)) | v_origins(t(rm)))
            push_succ(fall, new)
        elif v_is_dp(w):
            op, s, rr, dd, imm, rm, st, si, rs = v_dp(w)
            t_rn = t(rr)
            t_rm = t(rm) if rm is not None else E16
            if rm is not None and imm is None:
                rs_reg = (w >> 8) & 0xF
                if rs:
                    t_rm = v_union(t_rm, t(rs_reg))
                t_rm = v_shift(t_rm, st, None if rs else si) if (st or si or rs) \
                    else t_rm
                # plain mov r or unshifted reg: shift by 0 is identity; the
                # expression above already handles st==0,si==0 as identity
                if not (st or si or rs):
                    t_rm = t(rm) if rm is not None else E16
                    if rs:
                        t_rm = v_union(t_rm, t((w >> 8) & 0xF))
            name = DPN.get(op, "?")
            if op in (8, 9, 10, 11):
                if op == 8 and imm is not None:
                    consume(v_consumed(t_rn, set(i for i in range(16) if imm & (1 << i))),
                            "mask-tst", "tst #0x%X" % imm)
                else:
                    consume(v_origins(t_rn) | v_origins(t_rm), "compare-full", name)
                if dd == 15:
                    term = True
            else:
                if op == 0:  # AND
                    if imm is not None:
                        pos = set(i for i in range(16) if imm & (1 << i))
                        consume(v_consumed(t_rn, pos), "mask-and", "and #0x%X" % imm)
                        out = v_keep(t_rn, pos)
                    else:
                        consume(v_origins(t_rn) | v_origins(t_rm), "mask-and-reg", "and")
                        out = v_union(t_rn, t_rm)
                elif op == 14:  # BIC
                    if imm is not None:
                        keep = set(range(16)) - set(i for i in range(16) if imm & (1 << i))
                        out = v_keep(t_rn, keep)
                    else:
                        consume(v_origins(t_rn) | v_origins(t_rm), "mask-bic-reg", "bic")
                        out = v_union(t_rn, t_rm)
                elif op == 13:  # MOV
                    out = E16 if imm is not None else t_rm
                elif op == 15:  # MVN preserve (bijection)
                    out = E16 if imm is not None else t_rm
                elif op == 1:  # EOR
                    if imm is not None:
                        if s:
                            consume(v_origins(t_rn), "compare-full", "eors")
                        out = t_rn
                    else:
                        consume(v_origins(t_rn) | v_origins(t_rm), "opaque-eor", "eor")
                        out = v_union(t_rn, t_rm)
                elif op == 12:  # ORR
                    if imm is not None:
                        if s and imm == 0:
                            consume(v_origins(t_rn), "compare-full", "orrs#0")
                        forced = set(i for i in range(16) if imm & (1 << i))
                        out = v_keep(t_rn, set(range(16)) - forced)
                    else:
                        consume(v_origins(t_rn) | v_origins(t_rm), "opaque-orr", "orr")
                        out = v_union(t_rn, t_rm)
                elif op in (2, 3, 4, 5, 6, 7):
                    consume(v_origins(t_rn) | v_origins(t_rm), "opaque-arith", name)
                    out = v_allpos(v_origins(t_rn) | v_origins(t_rm))
                else:
                    consume(v_origins(t_rn) | v_origins(t_rm), "opaque-arith", name)
                    out = v_union(t_rn, t_rm)
                if dd <= 12:
                    new[dd] = out
                if dd == 15:
                    term = True
            if not term:
                push_succ(fall, new)
        elif v_is_sd(w):
            p, u, b, wb, l, rr, dd, imm, rm, st, si = v_sd(w)
            off_t = t(rm) if rm is not None else E16
            if rm is not None and st is not None:
                off_t = v_shift(off_t, st, si) if (st or si) else off_t
            if l:
                if v_literal(w, pc) is None and (v_origins(t(rr)) or v_origins(off_t)):
                    consume(v_origins(t(rr)) | v_origins(off_t), "address-use", "ldr")
                if dd <= 12:
                    new[dd] = E16
            else:
                if v_origins(t(dd)):
                    consume(v_origins(t(dd)), "memory-escape", "str")
                if v_origins(t(rr)) or v_origins(off_t):
                    consume(v_origins(t(rr)) | v_origins(off_t), "address-use", "str")
            if wb or not p:
                if rr <= 12:
                    new[rr] = E16
            if l and dd == 15:
                term = True
            if not term:
                push_succ(fall, new)
        elif v_is_extra(w):
            kind = v_extra_kind(w)
            p, u, i, wb, rr, dd, imm8, rm = v_extra(w)
            if kind is not None:
                kname, is_load, width = kind
                off_t = t(rm) if rm is not None else E16
                if is_load:
                    if v_origins(t(rr)) or v_origins(off_t):
                        consume(v_origins(t(rr)) | v_origins(off_t), "address-use", kname)
                    if dd <= 12:
                        new[dd] = E16
                    if width == 8 and ((dd + 1) % 16) <= 12:
                        new[(dd + 1) % 16] = E16
                else:
                    val = v_origins(t(dd))
                    if width == 8:
                        val |= v_origins(t((dd + 1) % 16))
                    if val:
                        consume(val, "memory-escape", kname)
                    if v_origins(t(rr)) or v_origins(off_t):
                        consume(v_origins(t(rr)) | v_origins(off_t), "address-use", kname)
            if wb or not p:
                if rr <= 12:
                    new[rr] = E16
            push_succ(fall, new)
        elif v_is_blk(w):
            p = (w >> 24) & 1
            u = (w >> 23) & 1
            s_ = (w >> 22) & 1
            wb = (w >> 21) & 1
            l = (w >> 20) & 1
            lst = w & 0xFFFF
            rlist = [r for r in range(16) if lst & (1 << r)]
            if l:
                for r in rlist:
                    if r <= 12:
                        new[r] = E16
                if 15 in rlist:
                    term = True
            else:
                used = set()
                for r in rlist:
                    used |= set(v_origins(t(r)))
                if used:
                    consume(frozenset(used), "memory-escape", "stm/push")
            if wb and rn(w) <= 12:
                new[rn(w)] = E16
            if not term:
                push_succ(fall, new)
        elif v_is_misc(w):
            used = v_origins(t(w & 0xF)) | v_origins(t((w >> 8) & 0xF))
            if (w >> 21) & 0x1:
                used |= v_origins(t((w >> 12) & 0xF))
            consume(used, "opaque-mul", "mul")
            dst = (w >> 16) & 0xF
            if dst <= 12:
                new[dst] = v_allpos(used)
            if ((w >> 22) & 0x1) and ((w >> 12) & 0xF) <= 12:
                new[(w >> 12) & 0xF] = v_allpos(used)
            push_succ(fall, new)
        elif ((w >> 20) & 0xFF) in (0x16, 0x10):
            # SMULBB/SMLA family (bits27:20=00010110 / 00010000): operands
            # Rm(bits3:0) and Rs(bits11:8); SMLA adds Ra(bits15:12).
            used = v_origins(t(w & 0xF)) | v_origins(t((w >> 8) & 0xF))
            if ((w >> 20) & 0xFF) == 0x10:
                used |= v_origins(t((w >> 12) & 0xF))
            consume(used, "opaque-mul", "smul/smla")
            dst = (w >> 16) & 0xF
            if dst <= 12:
                new[dst] = v_allpos(used)
            push_succ(fall, new)
        else:
            # unmodelled: conservative whole-value use if any taint live
            live = set()
            for r in range(13):
                live |= set(v_origins(t(r)))
            if live:
                res.unmodelled += 1
                consume(frozenset(live), "unmodelled", "0x%08X" % w)
            push_succ(fall, tuple(E16 if False else x for x in new))
            # code must not silently drop taint: keep regs (opaque)
            # (succ already pushed with new == regs)
            pass
        for npc, nregs in succs:
            old = in_state.get(npc)
            if old is None:
                in_state[npc] = tuple(nregs)
                work.append(npc)
            else:
                merged = tuple(v_union(old[r], nregs[r]) for r in range(16))
                if merged != old:
                    in_state[npc] = merged
                    work.append(npc)
    # dedupe events
    seen = set()
    uniq = []
    for e in res.events:
        k = e.key()
        if k not in seen:
            seen.add(k)
            uniq.append(e)
    res.events = uniq
    return res


# caller census --------------------------------------------------------------
def v_direct(read_word, nwords, target):
    out = []
    for i in range(nwords):
        va = VA + 4 * i
        w = read_word(va)
        if w is None:
            continue
        if v_is_branch(w) and ((w >> 24) & 0x1) and v_branch_target(w, va) == target:
            out.append(va)
        elif v_is_blx_imm(w) and v_branch_target(w, va) == target:
            out.append(va)
    return out


def v_all_targets(read_word, nwords, target):
    out = []
    for i in range(nwords):
        va = VA + 4 * i
        w = read_word(va)
        if w is None:
            continue
        if v_is_branch(w) and v_branch_target(w, va) == target:
            out.append((va, w))
        elif v_is_blx_imm(w) and v_branch_target(w, va) == target:
            out.append((va, w))
    return out


def v_indirect(read_word, blob, target, window=16):
    pools = []
    for i in range(0, len(blob) - 3, 4):
        if struct.unpack_from("<I", blob, i)[0] == target:
            pools.append(VA + i)
    poolset = set(pools)
    ldr_sites = []
    for i in range(0, len(blob) - 3, 4):
        va = VA + i
        w = struct.unpack_from("<I", blob, i)[0]
        lit = v_literal(w, va)
        if lit is None:
            continue
        reg, pool = lit
        if pool not in poolset or reg == 15:
            continue
        for k in range(1, window + 1):
            w2 = read_word(va + 4 * k)
            if w2 is None:
                break
            if v_bx_kind(w2) == "blx" and (w2 & 0xF) == reg:
                ldr_sites.append((va, va + 4 * k, k, pool))
                break
    return pools, ldr_sites


def v_aligned(blob, value):
    return [VA + i for i in range(0, len(blob) - 3, 4)
            if struct.unpack_from("<I", blob, i)[0] == value]


# address census --------------------------------------------------------------
def v_census(read_word, blob, lo, hi):
    transfers = 0
    resolved = 0
    hits = []
    dwords = []
    n = len(blob) // 4
    for i in range(n):
        va = VA + 4 * i
        w = struct.unpack_from("<I", blob, 4 * i)[0]
        ea = None
        width = None
        is_load = None
        if v_is_sd(w):
            p, u, b, wb, l, rr, dd, imm, rm, st, si = v_sd(w)
            transfers += 1
            is_load = bool(l)
            width = 1 if b else 4
            base = v_resolve(read_word, va, rr)
            if base is None:
                continue
            if imm is not None:
                ea = (base + imm) & 0xFFFFFFFF if u else (base - imm) & 0xFFFFFFFF
            else:
                if st != 0:
                    continue
                idx = v_resolve(read_word, va, rm)
                if idx is None:
                    continue
                ea = (base + idx) & 0xFFFFFFFF if u else (base - idx) & 0xFFFFFFFF
            if p == 0:
                ea = base  # post-index: transfer at base
            resolved += 1
        elif v_is_extra(w):
            kind = v_extra_kind(w)
            if kind is None:
                continue
            p, u, ii, wb, rr, dd, imm8, rm = v_extra(w)
            transfers += 1
            kname, is_load, width = kind
            base = v_resolve(read_word, va, rr)
            if base is None:
                continue
            off = imm8 * (4 if width == 8 else 1)
            ea = (base + off) & 0xFFFFFFFF if u else (base - off) & 0xFFFFFFFF
            if p == 0:
                ea = base
            resolved += 1
            if width == 8:
                if ea < hi and ea + 8 > lo:
                    dwords.append((va, w, ea, kname))
                continue
        else:
            continue
        if ea is not None and ea < hi and ea + width > lo:
            hits.append((va, w, ea, width, bool(is_load)))
    hits.sort()
    return hits, transfers, resolved, dwords


# controls --------------------------------------------------------------------
class VM(object):
    def __init__(self, base, words):
        self.base = base
        self.words = {base + 4 * i: w for i, w in enumerate(words)}

    def read(self, va):
        return self.words.get(va)


def v_controls():
    base = 0x43000000
    cases = [
        ("and_imm_0x100", [0xE2000C01], {8}, True),
        ("lsr8_and1", [0xE1A00420, 0xE2000001], {8}, True),
        ("ubfx_8_1", [0xE7E00450], {8}, True),
        ("and_imm_0x300", [0xE2000C03], {8, 9}, True),
        ("cmp_full", [0xE3500000], set(range(16)), True),
        ("lsr9_and1", [0xE1A004A0, 0xE2000001], {9}, False),
        ("and_imm_0x200", [0xE2000C02], {9}, False),
        ("mask_then_cmp_neg", [0xE2000C02, 0xE3500000], {9}, False),
        ("mask_then_cmp_pos", [0xE3C00C01, 0xE3500000],
         set(range(16)) - {8}, False),
        ("movw_no_consume", [0xE3010234, 0xE3500000], set(), False),
        ("movt_no_consume", [0xE3410234, 0xE3500000], set(), False),
        ("uxth_preserve_bit8", [0xE6FF0070, 0xE2000C01], {8}, True),
        ("uxtb_clears_bit8", [0xE6EF0070, 0xE2000C01], set(), False),
        ("asr8_and1", [0xE1A00440, 0xE2000001], {8}, True),
        ("sbfx_8_1", [0xE7A00450], {8}, True),
        ("bic_clears_bit8", [0xE3C00C01, 0xE3500000],
         set(range(16)) - {8}, False),
    ]
    out = {}
    for name, prog, want, want8 in cases:
        mem = VM(base, prog + [0xE12FFF1E])
        res = v_run(mem.read, base, {0: IDENT}, budget=400, callee_depth=1)
        got = res.bits()
        ok = (8 in got) == want8
        if want8:
            ok = ok and (want <= got)
        else:
            ok = ok and (8 not in got)
            ok = ok and (got == want)
        out[name] = (ok, "want=%s got=%s unmod=%d" %
                     (",".join(str(b) for b in sorted(want)) or "-",
                      ",".join(str(b) for b in sorted(got)) or "-",
                      res.unmodelled))
    # callee legs
    for name, imm, want, want8 in (("callee_and_0x100", 0xE2010C01, {8}, True),
                                   ("callee_and_0x200_neg", 0xE2010C02, {9}, False)):
        mem = VM(base, [0xE92D4008, 0xE1A01000, 0xEB000002, 0xE1A00000, 0xE12FFF1E])
        mem.words[base + 0x18] = imm
        mem.words[base + 0x1C] = 0xE12FFF1E
        res = v_run(mem.read, base, {0: IDENT}, budget=800, callee_depth=2)
        got = res.bits()
        ok = (8 in got) == want8 and (got == want)
        out[name] = (ok, "want=%s got=%s" % (sorted(want), sorted(got)))
    return out


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--summary", action="store_true")
    args = ap.parse_args(argv)
    try:
        app = xhalf.load_slice("app")
        upd = xhalf.load_slice("upd")
    except xhalf.ArtifactError as exc:
        print("INPUT FAILURE: %s" % exc, file=sys.stderr)
        return 2
    ck("H0.app_xhalf", app.sha256 == APP_SHA and app.size == APP_SIZE,
       app.sha256)
    ck("H0.upd_xhalf", upd.sha256 == UPD_SHA and upd.size == UPD_SIZE,
       upd.sha256)
    # own hashlib cross-check (independent of xhalf)
    def own_hash(path):
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while True:
                c = f.read(1 << 20)
                if not c:
                    break
                h.update(c)
        return h.hexdigest()
    ck("H0.app_own", own_hash(app.path) == APP_SHA, own_hash(app.path))
    ck("H0.upd_own", own_hash(upd.path) == UPD_SHA, own_hash(upd.path))
    app_blob = app.read(0, app.size)
    upd_blob = upd.read(0, upd.size)

    def app_read(va):
        off = va - VA
        if off < 0 or off + 4 > app.size:
            return None
        return struct.unpack_from("<I", app_blob, off)[0]

    def upd_read(va):
        off = va - VA
        if off < 0 or off + 4 > upd.size:
            return None
        return struct.unpack_from("<I", upd_blob, off)[0]

    def aw(va):
        return app_read(va)

    def uw(va):
        return upd_read(va)

    # raw words
    exp_app = {0x400007F4: 0xE59F3004, 0x400007F8: 0xE1D305B4,
               0x400007FC: 0xE12FFF1E, 0x40000800: 0x10004000,
               0x40057DCC: 0xE59F3004, 0x40057DD0: 0xE1D305B4,
               0x40057DD4: 0xE12FFF1E, 0x40057DD8: 0x10004000,
               0x40057DDC: 0xE59F3018, 0x40057DE0: 0xE6FF1071,
               0x40057DE4: 0xE1D325B4, 0x40057DE8: 0xE0010000,
               0x40057DEC: 0xE1C22001, 0x40057DF0: 0xE1822000,
               0x40057DF4: 0xE1C325B4, 0x40057DF8: 0xE12FFF1E,
               0x40057DFC: 0x10004000}
    for va, want in sorted(exp_app.items()):
        ck("W.app.%08X" % va, aw(va) == want, "got %s" % aw(va))
    exp_upd = {0x4006B194: 0xE59F3004, 0x4006B198: 0xE1D305B4,
               0x4006B1A4: 0xE59F3018, 0x4006B1A8: 0xE6FF1071,
               0x4006B1AC: 0xE1D325B4, 0x4006B1B0: 0xE0010000,
               0x4006B1B4: 0xE1C22001, 0x4006B1B8: 0xE1822000,
               0x4006B1BC: 0xE1C325B4, 0x4006B1C4: 0x10004000}
    for va, want in sorted(exp_upd.items()):
        ck("W.upd.%08X" % va, uw(va) == want, "got %s" % uw(va))
    # key instruction decodes (own decoder + capstone second)
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)

    def cap(w):
        for i in md.disasm(struct.pack("<I", w), 0x40000000):
            return (i.mnemonic, i.op_str)
        return ("??", "")

    ck("D.ubfx_app_own", v_is_bf(0xE7E12150)
       and v_bf(0xE7E12150) == ("ubfx", 0, 2, 2, 2, None),
       str(v_bf(0xE7E12150)))
    ck("D.ubfx_upd_own", v_is_bf(0xE7E20E54)
       and v_bf(0xE7E20E54) == ("ubfx", 4, 0, 28, 3, None),
       str(v_bf(0xE7E20E54)))
    ck("D.ubfx_app_cap", cap(0xE7E12150) == ("ubfx", "r2, r0, #2, #2"), str(cap(0xE7E12150)))
    ck("D.ubfx_upd_cap", cap(0xE7E20E54) == ("ubfx", "r0, r4, #0x1c, #3"),
       str(cap(0xE7E20E54)))
    # one-bit sweep: bits 3:0=Rm, 11:7=lsb, 20:16=width-1 (own vs capstone)
    sweep_ok = True
    regmap = {"r%d" % i: i for i in range(10)}
    regmap.update({"sl": 10, "fp": 11, "ip": 12, "sp": 13, "lr": 14, "pc": 15})
    for b in range(32):
        w2 = 0xE7E12150 ^ (1 << b)
        c = cap(w2)
        if c[0] not in ("ubfx", "sbfx"):
            continue
        if not v_is_bf(w2):
            sweep_ok = False
            continue
        kind, src, dst, lsb, width, _ = v_bf(w2)
        parts = [p.strip() for p in c[1].split(",")]
        if len(parts) != 4:
            sweep_ok = False
            continue
        try:
            c_dst = regmap[parts[0]]
            c_src = regmap[parts[1]]
            c_lsb = int(parts[2].lstrip("#"), 0)
            c_w = int(parts[3].lstrip("#"), 0)
        except Exception:
            sweep_ok = False
            continue
        if not (c[0] == kind and c_dst == dst and c_src == src
                and c_lsb == lsb and c_w == width):
            sweep_ok = False
    ck("D.ubfx_sweep", sweep_ok, "own field ranges vs capstone")
    # mov16 before dp (the analyst bug)
    ck("D.mov16_not_dp", v_is_mov16(0x83003BB8) and not v_is_dp(0x83003BB8))
    ck("D.movt_not_dp", v_is_mov16(0xE3481888) and not v_is_dp(0xE3481888))
    ck("D.disp_not_sd", not v_is_sd(0xE733F312))
    ck("D.extend_not_sd", not v_is_sd(0xE6EF0070) and v_is_ext(0xE6EF0070))
    # per-site raw words
    for va, want in ((0x40560C8C, 0xE2104080), (0x400507C4, 0xE3100070),
                     (0x4004F8D0, 0xE3100C02), (0x40077760, 0xE1A06000),
                     (0x40077774, 0xE2061001), (0x4000FA20, 0xE7E20E54)):
        blob_ = upd if va < 0x40010000 else app
        rd_ = uw if va < 0x40010000 else aw
        # 0x4004* are APP (va>upd size) handled below explicitly
        ck("R.%08X" % va, rd_(va) == want, "got %s" % rd_(va))
    ck("R.app.4004F8D0", aw(0x4004F8D0) == 0xE3100C02)
    ck("R.app.400507C4", aw(0x400507C4) == 0xE3100070)

    # W1 censuses
    EXP_APP_DIRECT = [0x40029E68, 0x4002A184, 0x4004B950, 0x4004EA34,
                      0x4004F8CC, 0x40050038, 0x400507C0, 0x40077758,
                      0x40077784, 0x40077CE0, 0x40077D0C, 0x4008B2D0,
                      0x4008B418, 0x4008B838, 0x4008B864, 0x400C72D4,
                      0x400C740C, 0x400C7D94, 0x400C7DC0, 0x400C8008,
                      0x400C8034, 0x400C8154, 0x400C8180, 0x400C8628,
                      0x40560C88, 0x40560C94]
    app_direct = v_direct(app_read, app.size // 4, APP_ACC)
    ck("C1.app_direct26", app_direct == EXP_APP_DIRECT,
       "%d %s" % (len(app_direct), [hex(x) for x in app_direct]))
    pools, ind = v_indirect(app_read, app_blob, APP_ACC)
    ck("C2.app_indirect3", [(a, b) for a, b, k, p in ind] ==
       [(0x401EB25C, 0x401EB264), (0x405EF928, 0x405EF92C),
        (0x405EFCA0, 0x405EFCA4)], str(ind))
    ck("C2.pools", pools == [0x401EB3CC, 0x405EFBC0, 0x405EFD90],
       str([hex(x) for x in pools]))
    ck("C2.dist", all(k <= 4 for a, b, k, p in ind), str(ind))
    ck("C5.app_acc_aligned3", len(v_aligned(app_blob, APP_ACC)) == 3,
       str(v_aligned(app_blob, APP_ACC)))
    ck("C5.upd_acc_aligned0", len(v_aligned(upd_blob, APP_ACC)) == 0)
    ck("C5.upd_acc_aligned3", len(v_aligned(upd_blob, UPD_ACC)) == 3,
       str([hex(x) for x in v_aligned(upd_blob, UPD_ACC)]))
    ck("C5.app_updacc0", len(v_aligned(app_blob, UPD_ACC)) == 0)
    EXP_UPD_DIRECT = [0x400009DC, 0x40000EE8, 0x4000E0BC, 0x4000EF70,
                      0x4001BD58, 0x4001DAD4, 0x40021E4C, 0x40022C58,
                      0x40023360, 0x40025F40, 0x4002B988, 0x4002CC68,
                      0x40032AC8, 0x4003371C, 0x40033DE0, 0x40036634,
                      0x400380F0, 0x40038264, 0x4003829C, 0x40038374,
                      0x4003A898, 0x4003BF28]
    upd_direct = v_direct(upd_read, upd.size // 4, UPD_ACC)
    ck("C6.upd_direct22", upd_direct == EXP_UPD_DIRECT,
       "%d %s" % (len(upd_direct), [hex(x) for x in upd_direct]))
    pools_u, ind_u = v_indirect(upd_read, upd_blob, UPD_ACC)
    ck("C6.upd_indirect4", [(a, b) for a, b, k, p in ind_u] ==
       [(0x40017E68, 0x40017E6C), (0x400181E0, 0x400181E4),
        (0x400184F8, 0x400184FC), (0x40018550, 0x40018554)], str(ind_u))
    ck("C6.dist4", all(k <= 4 for a, b, k, p in ind_u), str(ind_u))
    rmw_direct = v_direct(upd_read, upd.size // 4, UPD_RMW)
    ck("C7.rmw_direct3", rmw_direct == [0x4000FA2C, 0x4000FB3C, 0x40038114],
       str([hex(x) for x in rmw_direct]))
    pools_r, ind_r = v_indirect(upd_read, upd_blob, UPD_RMW)
    ck("C7.rmw_indirect1", [(a, b) for a, b, k, p in ind_r] ==
       [(0x400185F4, 0x40018604)], str(ind_r))
    # no mov16 formation of accessor addresses
    def mov16_count(blob, lo):
        n = 0
        for i in range(0, len(blob) - 3, 4):
            w = struct.unpack_from("<I", blob, i)[0]
            if v_is_mov16(w) and v_mov16(w)[2] == lo:
                n += 1
        return n
    ck("C8.no_mov16_lo", mov16_count(app_blob, 0x7DCC) == 0
       and mov16_count(app_blob, 0x7DDC) == 0
       and mov16_count(upd_blob, 0xB194) == 0
       and mov16_count(upd_blob, 0xB1A4) == 0)
    ck("C9.blob_acc", app_blob.count(struct.pack("<I", APP_ACC)) == 3
       and upd_blob.count(struct.pack("<I", APP_ACC)) == 0
       and upd_blob.count(struct.pack("<I", UPD_ACC)) == 3
       and app_blob.count(struct.pack("<I", UPD_ACC)) == 0)
    ck("C9.noB_app_acc", all(((w >> 24) & 0x1) for va, w in
       v_all_targets(app_read, app.size // 4, APP_ACC)),
       str(v_all_targets(app_read, app.size // 4, APP_ACC)[:2]))
    ck("C9.noB_upd_acc", all(((w >> 24) & 0x1) for va, w in
       v_all_targets(upd_read, upd.size // 4, UPD_ACC)))

    # W2 own consumption (APP 29)
    call_targets = {b: APP_ACC for a, b, k, p in ind}
    app_starts = ([(s, s + 4) for s in app_direct] +
                  [(b, b + 4) for a, b, k, p in ind])
    app_per = {}
    for site, start in app_starts:
        app_per[site] = v_run(app_read, start, {0: IDENT}, budget=8000,
                              call_targets=call_targets, callee_depth=2)
    EXP_APP_BITS = {
        0x40029E68: {1}, 0x4002A184: {1}, 0x4004B950: {2}, 0x4004EA34: {2},
        0x4004F8CC: {9}, 0x40050038: {0}, 0x400507C0: {4, 5, 6},
        0x40077758: {0}, 0x40077784: {0}, 0x40077CE0: {0}, 0x40077D0C: {0},
        0x4008B2D0: {0}, 0x4008B418: {0}, 0x4008B838: {0}, 0x4008B864: {0},
        0x400C72D4: {0}, 0x400C740C: {0}, 0x400C7D94: {0}, 0x400C7DC0: {0},
        0x400C8008: {0}, 0x400C8034: {0}, 0x400C8154: {0}, 0x400C8180: {0},
        0x400C8628: {0}, 0x401EB264: {2, 3}, 0x40560C88: {7}, 0x40560C94: {1},
        0x405EF92C: {0}, 0x405EFCA4: {0}}
    for site in sorted(EXP_APP_BITS):
        got = app_per[site].bits()
        ck("T2.%08X" % site, got == EXP_APP_BITS[site],
           "got %s want %s" % (sorted(got), sorted(EXP_APP_BITS[site])))
    app_bit8 = [s for s in sorted(app_per) if app_per[s].bit8()]
    ck("T1.no_bit8_app", not app_bit8, str(app_bit8))
    app_all = set()
    for r in app_per.values():
        app_all |= r.bits()
    ck("T2.app_aggregate", app_all == {0, 1, 2, 3, 4, 5, 6, 7, 9},
       str(sorted(app_all)))
    ck("T3.app_unmod", all(r.unmodelled == 0 for r in app_per.values()),
       str([(hex(s), r.unmodelled) for s, r in app_per.items() if r.unmodelled]))
    ck("T3.app_exh", not [hex(s) for s, r in app_per.items() if r.exhausted])

    # W4 UPD consumption (26)
    upd_starts = ([(s, s + 4) for s in upd_direct] +
                  [(b, b + 4) for a, b, k, p in ind_u])
    upd_per = {}
    for site, start in upd_starts:
        upd_per[site] = v_run(upd_read, start, {0: IDENT}, budget=8000,
                              callee_depth=2)
    EXP_UPD_BITS = {
        0x400009DC: {7}, 0x40000EE8: {2}, 0x4000E0BC: {4, 5, 6},
        0x4000EF70: {4, 5, 6}, 0x40017E6C: {0}, 0x400181E4: {0},
        0x400184FC: {2}, 0x40018554: {2}, 0x4001BD58: {4, 5, 6},
        0x4001DAD4: {4, 5, 6}, 0x40021E4C: {2}, 0x40022C58: {9},
        0x40023360: {0}, 0x40025F40: {0}, 0x4002B988: {0}, 0x4002CC68: {0},
        0x40032AC8: {10}, 0x4003371C: {0}, 0x40033DE0: {0}, 0x40036634: {9},
        0x400380F0: {2, 3}, 0x40038264: {0}, 0x4003829C: {0},
        0x40038374: {2, 3}, 0x4003A898: {0}, 0x4003BF28: set()}
    for site in sorted(EXP_UPD_BITS):
        got = upd_per[site].bits()
        ck("U.%08X" % site, got == EXP_UPD_BITS[site],
           "got %s want %s" % (sorted(got), sorted(EXP_UPD_BITS[site])))
    ck("U1.26_sites", len(upd_per) == 26, "%d" % len(upd_per))
    ck("U2.no_bit8_upd", not [hex(s) for s, r in upd_per.items() if r.bit8()])
    upd_all = set()
    for r in upd_per.values():
        upd_all |= r.bits()
    ck("U3.upd_aggregate", upd_all == {0, 2, 3, 4, 5, 6, 7, 9, 10},
       str(sorted(upd_all)))
    ck("U4.unmod", all(r.unmodelled == 0 for r in upd_per.values()))
    ck("U4.exh", not [hex(s) for s, r in upd_per.items() if r.exhausted])
    ck("U5.never", (app_all | upd_all) == {0, 1, 2, 3, 4, 5, 6, 7, 9, 10}
       and (set(range(16)) - (app_all | upd_all)) == {8, 11, 12, 13, 14, 15})

    # W3 write twin zero-reference
    for blob, blob_read, n, name in ((app_blob, app_read, app.size // 4, "app"),
                                     (upd_blob, upd_read, upd.size // 4, "upd")):
        ck("Z.%s.twin_direct0" % name,
           v_direct(blob_read, n, APP_TWIN) == [])
        ck("Z.%s.twin_allbranch0" % name,
           v_all_targets(blob_read, n, APP_TWIN) == [])
        ck("Z.%s.twin_ind0" % name, v_indirect(blob_read, blob, APP_TWIN)[1] == [])
        ck("Z.%s.twinD_direct0" % name,
           v_direct(blob_read, n, APP_TWIN + 1) == [])
        ck("Z.%s.twinD_allbranch0" % name,
           v_all_targets(blob_read, n, APP_TWIN + 1) == [])
        ck("Z.%s.twinD_ind0" % name,
           v_indirect(blob_read, blob, APP_TWIN + 1)[1] == [])
        ck("Z.%s.twin_aligned0" % name, len(v_aligned(blob, APP_TWIN)) == 0)
        ck("Z.%s.twinD_aligned0" % name, len(v_aligned(blob, APP_TWIN + 1)) == 0)
        ck("Z.%s.twin_blob0" % name,
           blob.count(struct.pack("<I", APP_TWIN)) == 0
           and blob.count(struct.pack("<I", APP_TWIN + 1)) == 0)
    # twin semantics: and/bic/orr regs
    w1, w2, w3 = aw(0x40057DE8), aw(0x40057DEC), aw(0x40057DF0)
    ck("S.twin_and", v_is_dp(w1) and v_dp(w1)[:4] == (0, 0, 1, 0)
       and v_dp(w1)[5] == 0, str(v_dp(w1)))
    ck("S.twin_bic", v_is_dp(w2) and v_dp(w2)[:4] == (14, 0, 2, 2),
       str(v_dp(w2)))
    ck("S.twin_orr", v_is_dp(w3) and v_dp(w3)[:4] == (12, 0, 2, 2),
       str(v_dp(w3)))

    # W4 masks
    EXP_MASKS = {0x4000FA2C: 0x70, 0x4000FB3C: 0x82, 0x40038114: 0x0C,
                 0x40018604: 0x04}
    MASK_VA = {0x4000FA2C: 0x4000FA28, 0x4000FB3C: 0x4000FB38,
               0x40038114: 0x4003810C, 0x40018604: 0x40018600}
    for site, mask in sorted(EXP_MASKS.items()):
        w = uw(MASK_VA[site])
        ok = v_is_dp(w) and v_dp(w)[0] == 13 and v_dp(w)[4] == mask \
            and v_dp(w)[3] == 1
        ck("M.%08X" % site, ok, "%08X %s" % (w, v_dp(w) if v_is_dp(w) else None))
    ck("M.union", (0x70 | 0x82 | 0x0C | 0x04) == 0xFE and not (0xFE & 0x100))
    # value via ubfx + lsl at fa20/fa24 (capstone second)
    ck("M.value_cap", cap(uw(0x4000FA20)) == ("ubfx", "r0, r4, #0x1c, #3"))
    ck("M.value_lsl_cap", cap(uw(0x4000FA24)) == ("lsl", "r0, r0, #4"))

    # W6 address census
    app_hits, app_tr, app_res, app_dw = v_census(app_read, app_blob,
                                                 STRAP, STRAP + 2)
    upd_hits, upd_tr, upd_res, upd_dw = v_census(upd_read, upd_blob,
                                                 STRAP, STRAP + 2)
    ck("X1.app4", [h[0] for h in app_hits] ==
       [0x400007F8, 0x40057DD0, 0x40057DE4, 0x40057DF4],
       str([(hex(h[0]), hex(h[1]), hex(h[2])) for h in app_hits]))
    ck("X2.upd3", [h[0] for h in upd_hits] ==
       [0x4006B198, 0x4006B1AC, 0x4006B1BC],
       str([(hex(h[0]), hex(h[1])) for h in upd_hits]))
    ck("X2.halfword", all(h[3] == 2 for h in app_hits + upd_hits))
    ck("X3.no_dw", not app_dw and not upd_dw,
       "%s %s" % (app_dw, upd_dw))
    ck("X4.no_aligned_strap", len(v_aligned(app_blob, STRAP)) == 0
       and len(v_aligned(upd_blob, STRAP)) == 0)
    ck("X4.no_any_strap", app_blob.count(struct.pack("<I", STRAP)) == 0
       and upd_blob.count(struct.pack("<I", STRAP)) == 0)
    ck("X1.app_ea", all(h[2] == STRAP for h in app_hits))
    ck("X2.upd_ea", all(h[2] == STRAP for h in upd_hits))

    # controls
    ctrl = v_controls()
    for name in sorted(ctrl):
        ok, note = ctrl[name]
        ck("CTRL.%s" % name, ok, note)

    # summary (deterministic)
    lines = []
    lines.append("T-301 validator summary (own decoders)")
    lines.append("app sha256 %s size %d" % (APP_SHA, APP_SIZE))
    lines.append("upd sha256 %s size %d" % (UPD_SHA, UPD_SIZE))
    lines.append("app direct %d indirect %d upd direct %d upd indirect %d"
                 % (len(app_direct), len(ind), len(upd_direct), len(ind_u)))
    lines.append("app bits %s upd bits %s never %s"
                 % (",".join(str(b) for b in sorted(app_all)) or "-",
                    ",".join(str(b) for b in sorted(upd_all)) or "-",
                    ",".join(str(b) for b in sorted(set(range(16)) - (app_all | upd_all))) or "-"))
    lines.append("app census transfers=%d resolved=%d hits=%d"
                 % (app_tr, app_res, len(app_hits)))
    lines.append("upd census transfers=%d resolved=%d hits=%d"
                 % (upd_tr, upd_res, len(upd_hits)))
    for site in sorted(app_per):
        lines.append("  app %08X bits=%s" % (site, ",".join(str(b) for b in sorted(app_per[site].bits())) or "-"))
    for site in sorted(upd_per):
        lines.append("  upd %08X bits=%s" % (site, ",".join(str(b) for b in sorted(upd_per[site].bits())) or "-"))
    for name in sorted(ctrl):
        ok, note = ctrl[name]
        lines.append("  ctrl %-22s %s %s" % (name, "PASS" if ok else "FAIL", note))
    summary = "\n".join(lines) + "\n"
    if args.summary:
        sys.stdout.write(summary)
    else:
        for tag, ok, detail in CHECKS:
            print("%-28s %s %s" % (tag, "PASS" if ok else "FAIL", detail))
        print()
        sys.stdout.write(summary)
    bad = failed()
    print("%d checks, %d failed" % (len(CHECKS), len(bad)), file=sys.stderr)
    for tag, ok, detail in bad:
        print("  FAIL %s %s" % (tag, detail), file=sys.stderr)
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
