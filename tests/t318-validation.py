#!/usr/bin/env python3
"""T-318 (XHF-535) - independent validation of T-316 (commit 2672db9).

Static, offline, read-only.  No device, no execution, no extraction, no writes.
The T-316 report is treated as the CLAIM LIST, never as evidence.  Every
consequential claim is re-derived here from the pinned slice bytes with this
script's own A32 decoders (cross-checked against xhalf.branch_target on every
branch word in both slices).  The analyst script was read only to understand
the claimed derivation; no code is imported from it.

Exit codes: 0 all checks pass; 1 a check failed; 2 a pinned input is missing
or its SHA-256/size differs (fail-closed, before any check).

Conventions: VA = 0x40000000 + slice offset (PROVISIONAL link mapping,
inherited); A32 little-endian; ranges end-exclusive [start, end).
UPD and APP are both linked at 0x40000000 and are NOT co-resident; every VA
is qualified by image in check descriptions.

Run: python3 -I -B tests/t318-validation.py
"""
from __future__ import annotations

import os
import struct
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(SCRIPT_DIR)
ANALYSIS_DIR = os.path.join(REPO_ROOT, "scripts", "analysis")
if ANALYSIS_DIR not in sys.path:
    sys.path.insert(0, ANALYSIS_DIR)

import xhalf  # noqa: E402

BASE = 0x40000000

# watched windows (lo, hi, name), end-exclusive
W_REG54 = (0x10004054, 0x10004056, "reg54")
W_REG1300 = (0x10001300, 0x10001310, "reg1300")
W_STRAP = (0x100040B4, 0x100040C4, "strap")
W_RESET3C = (0x1000003C, 0x10000040, "reset3c")
W_SPLIT = (0x40E4AE5C, 0x40E4AE5E, "split")
W_RTCWORD = (0x40E4AE60, 0x40E4AE68, "rtcword")
W_APPRAM = (0x40E4AE00, 0x40E4B400, "app-ram")
W_COLDDATA = (0x40D6D000, 0x40D6D100, "colddata")

CHECKS: list = []


class Fail(Exception):
    pass


def req(cond, msg: str) -> None:
    if not cond:
        raise Fail(msg)


def check(cid: str, desc: str, ok: bool, reason: str = "") -> None:
    CHECKS.append((cid, desc, bool(ok), reason))


def eq(cid: str, desc: str, got, want) -> None:
    check(cid, desc, got == want,
          "" if got == want else "got %r want %r" % (got, want))


def claim(cid: str, desc: str, fn, *args) -> None:
    try:
        fn(*args)
        check(cid, desc, True)
    except Fail as exc:
        check(cid, desc, False, str(exc))
    except (ValueError, IndexError, struct.error) as exc:
        check(cid, desc, False, "decode error: %r" % (exc,))


# ---------------------------------------------------------------------------
# own decoders (field layouts per ARM A32; cross-checked in X1/X2)
# ---------------------------------------------------------------------------
def u32(d: bytes, va: int) -> int:
    off = va - BASE
    if off < 0 or off + 4 > len(d):
        raise ValueError("word out of slice: %08x" % va)
    return struct.unpack_from("<I", d, off)[0]


def _ror(v: int, r: int) -> int:
    r &= 31
    return ((v >> r) | (v << (32 - r))) & 0xFFFFFFFF if r else v & 0xFFFFFFFF


def is_ldr_lit(w: int) -> bool:
    return (((w >> 28) & 0xF) != 0xF and ((w >> 26) & 3) == 1
            and ((w >> 25) & 1) == 0 and ((w >> 24) & 1) == 1
            and ((w >> 22) & 1) == 0 and ((w >> 21) & 1) == 0
            and ((w >> 20) & 1) == 1 and ((w >> 16) & 0xF) == 0xF)


def ldr_lit_slot(d: bytes, va: int) -> int:
    w = u32(d, va)
    req(is_ldr_lit(w), "not an ldr-literal at %08x (w=%08x)" % (va, w))
    imm = w & 0xFFF
    slot = (va + 8 + (imm if (w >> 23) & 1 else -imm)) & 0xFFFFFFFF
    return slot


def ldr_lit_val(d: bytes, va: int) -> int:
    return u32(d, ldr_lit_slot(d, va))


def branch_target_own(w: int, va: int) -> int:
    req(((w >> 25) & 7) == 5, "not a branch at %08x" % va)
    imm24 = w & 0xFFFFFF
    if (w >> 28) == 0xF:  # BLX(immediate): offset = sign_ext26((imm24<<2)|(H<<1))
        off26 = ((imm24 << 2) | (((w >> 24) & 1) << 1)) & 0x3FFFFFF
        if off26 & 0x2000000:
            off26 -= 0x4000000
        return (va + 8 + off26) & 0xFFFFFFFF
    if imm24 & 0x800000:
        imm24 -= 0x1000000
    return (va + 8 + (imm24 << 2)) & 0xFFFFFFFF


def is_branch(w: int) -> bool:
    return ((w >> 25) & 7) == 5


def dp_imm(w: int):
    """(opcode, Rn, Rd, rotated_imm) for DP-immediate, else None."""
    if ((w >> 25) & 7) != 1:
        return None
    return ((w >> 21) & 0xF, (w >> 16) & 0xF, (w >> 12) & 0xF,
            _ror(w & 0xFF, ((w >> 8) & 0xF) * 2))


def mov16(w: int):
    """('movw'|'movt', Rd, imm16) else None."""
    if ((w >> 28) & 0xF) == 0xF or ((w >> 24) & 0xF) != 3:
        return None
    op = (w >> 20) & 0xF
    if op not in (0x0, 0x4):
        return None
    return ("movw" if op == 0 else "movt", (w >> 12) & 0xF,
            (((w >> 16) & 0xF) << 12) | (w & 0xFFF))


def ubfx(w: int):
    """(Rd, Rn, lsb, width) for UBFX else None. Layout: bits27-21=0111111,
    widthm1 bits20-16, Rd bits15-12, lsb bits11-7, bit6=1, Rn bits3-0."""
    if ((w >> 21) & 0x7F) != 0x3F or ((w >> 6) & 1) != 1:
        return None
    return ((w >> 12) & 0xF, w & 0xF, (w >> 7) & 0x1F, ((w >> 16) & 0x1F) + 1)


def cstr(d: bytes, va: int, n: int = 64) -> str:
    off = va - BASE
    req(0 <= off < len(d), "string VA out of slice %08x" % va)
    return d[off:off + n].split(b"\x00")[0].decode("latin-1")


# ---------------------------------------------------------------------------
# own bounded address census (backward nearest-definition, P/U any)
# ---------------------------------------------------------------------------
def _is_prologue(w: int) -> bool:
    return (w & 0xFFFF0000) == 0xE92D0000 and (w & 0x4000) != 0


def _is_uncond_branch(w: int) -> bool:
    cond = (w >> 28) & 0xF
    if cond == 0xF and is_branch(w):
        return True  # BLX(imm)
    if cond == 0xE and is_branch(w):
        return True  # B/BL AL
    if (w & 0x0FFFFFF0) in (0x012FFF10, 0x012FFF30):  # BX / BLX(reg)
        return True
    return False


def _writes_reg(w: int, rn: int) -> bool:
    cond = (w >> 28) & 0xF
    if cond == 0xF:
        return rn == 14 and is_branch(w)  # BLX(imm) writes LR
    mm = mov16(w)
    if mm is not None:
        return mm[1] == rn
    if ((w >> 26) & 3) == 0:  # DP reg/imm / misc
        if ((w >> 21) & 0xF) in (0x8, 0x9, 0xA, 0xB) and ((w >> 20) & 1):
            return False  # TST/TEQ/CMP/CMN do not write Rd
        return ((w >> 12) & 0xF) == rn
    if ((w >> 26) & 3) == 1:  # single transfer
        if ((w >> 20) & 1) and ((w >> 12) & 0xF) == rn:
            return True
        if ((w >> 21) & 1) and ((w >> 16) & 0xF) == rn:
            return True
        return False
    if ((w >> 25) & 7) == 0 and ((w >> 7) & 1) and ((w >> 4) & 1):  # extra
        return bool(((w >> 20) & 1) and ((w >> 12) & 0xF) == rn)
    if ((w >> 25) & 7) == 4:  # LDM/STM
        rl = w & 0xFFFF
        if ((w >> 20) & 1) and ((rl >> rn) & 1):
            return True
        if ((w >> 21) & 1) and ((w >> 16) & 0xF) == rn:
            return True
        return False
    if ((w >> 22) & 0x3F) == 0 and ((w >> 4) & 0xF) == 9:  # SWP/SWPB
        return ((w >> 16) & 0xF) == rn
    return False


def _is_mov_reg(w: int) -> bool:
    return (w & 0x0FE000F0) == 0x01A00000


def resolve_base(d: bytes, off: int, rn: int, depth: int = 64):
    """Nearest-definition constant for rn at file offset `off`, or None.
    Barriers: prologue; unconditional branch/call; backward conditional;
    any unmodelled definition of rn. Forward conditionals are crossed."""
    for k in range(1, depth):
        o = off - 4 * k
        if o < 0:
            return None
        w = struct.unpack_from("<I", d, o)[0]
        va = BASE + o
        if _is_prologue(w):
            return None
        if is_branch(w):
            cond = (w >> 28) & 0xF
            if cond not in (0xE, 0xF):
                if branch_target_own(w, va) > va:
                    pass  # forward conditional: cross
                else:
                    return None  # backward conditional: barrier
            else:
                return None  # unconditional: barrier
        if _is_uncond_branch(w) and not is_branch(w):
            return None  # BX/BLX(reg)
        dp = dp_imm(w)
        if dp is not None:
            opcode, rn_dp, rd, imm = dp
            if rd == rn:
                if opcode == 0xD:  # MOV imm
                    return imm
                if opcode == 0x4 and rn_dp == 15:  # ADD Rn=PC (ADR)
                    return (va + 8 + imm) & 0xFFFFFFFF
                if opcode == 0x2 and rn_dp == 15:  # SUB Rn=PC
                    return (va + 8 - imm) & 0xFFFFFFFF
                if opcode in (0x4, 0x2) and rn_dp != 15:
                    v = resolve_base(d, o, rn_dp, depth - k)
                    if v is not None:
                        return (v + imm if opcode == 0x4 else v - imm) & 0xFFFFFFFF
                    return None
                if opcode in (0xC, 0xE, 0x0) and rn_dp != rn:
                    v = resolve_base(d, o, rn_dp, depth - k)
                    if v is not None:
                        if opcode == 0xC:
                            return (v | imm) & 0xFFFFFFFF
                        if opcode == 0xE:
                            return (v & ~imm) & 0xFFFFFFFF
                        return (v & imm) & 0xFFFFFFFF
                    return None
                return None
        mm = mov16(w)
        if mm is not None and mm[1] == rn:
            if mm[0] == "movw":
                for j in range(1, 24):
                    o2 = o + 4 * j
                    if o2 >= off:
                        break
                    mt = mov16(struct.unpack_from("<I", d, o2)[0])
                    if mt is not None and mt[0] == "movt" and mt[1] == rn:
                        return (mm[2] | (mt[2] << 16)) & 0xFFFFFFFF
                return mm[2]
            return None
        if is_ldr_lit(w) and ((w >> 12) & 0xF) == rn:
            slot = ldr_lit_slot(d, va)
            so = slot - BASE
            if 0 <= so <= len(d) - 4:
                return struct.unpack_from("<I", d, so)[0]
            return None
        if _is_mov_reg(w) and ((w >> 12) & 0xF) == rn:
            v = resolve_base(d, o, w & 0xF, depth - k)
            if v is not None:
                return v
            return None
        if _writes_reg(w, rn):
            return None
    return None


def transfers(w: int):
    """(is_load, width, signed_disp, Rn, P) for single+extra transfers,
    P/U any. Post-index (P=0) disp is reported as 0 (EA = base)."""
    out = []
    if ((w >> 26) & 3) == 1 and not ((w >> 25) & 1):
        P = (w >> 24) & 1
        U = (w >> 23) & 1
        B = (w >> 22) & 1
        L = (w >> 20) & 1
        Rn = (w >> 16) & 0xF
        disp = (w & 0xFFF) if U else -(w & 0xFFF)
        out.append((L, 1 if B else 4, disp if P else 0, Rn, P))
    if ((w >> 25) & 7) == 0 and ((w >> 7) & 1) and ((w >> 4) & 1):
        P = (w >> 24) & 1
        U = (w >> 23) & 1
        L = (w >> 20) & 1
        Rn = (w >> 16) & 0xF
        op2 = (w >> 5) & 3
        disp = (((w >> 8) & 0xF) << 4) | (w & 0xF)
        disp = disp if U else -disp
        if op2 == 1:
            out.append((L, 2, disp if P else 0, Rn, P))
        elif op2 in (2, 3):
            out.append((L, 1 if L else 8, disp if P else 0, Rn, P))
    return out


def census(d: bytes, windows):
    hits = []
    for off in range(0, len(d) - 3, 4):
        w = struct.unpack_from("<I", d, off)[0]
        va = BASE + off
        for is_load, width, disp, rn, _P in transfers(w):
            if rn == 15:
                continue
            base = resolve_base(d, off, rn)
            if base is None:
                continue
            ea = (base + disp) & 0xFFFFFFFF
            for lo, hi, name in windows:
                if ea + width > lo and ea < hi:
                    hits.append((va, w, ea, width, name,
                                 "L" if is_load else "S"))
        # LDM/STM ranges (correct P/U modes)
        if ((w >> 25) & 7) == 4 and ((w >> 22) & 1) == 0:
            P = (w >> 24) & 1
            U = (w >> 23) & 1
            L = (w >> 20) & 1
            Rn = (w >> 16) & 0xF
            rl = w & 0xFFFF
            n = bin(rl).count("1")
            if Rn == 15 or n == 0:
                continue
            base = resolve_base(d, off, Rn)
            if base is None:
                continue
            if P and U:
                start = base + 4
            elif P and not U:
                start = base - 4 * n
            elif not P and U:
                start = base
            else:
                start = base - 4 * (n - 1)
            for i in range(n):
                ea = (start + 4 * i) & 0xFFFFFFFF
                for lo, hi, name in windows:
                    if ea + 4 > lo and ea < hi:
                        hits.append((va, w, ea, 4, name,
                                     "LDM" if L else "STM"))
    return hits


def site_set(hits, name, width=None):
    out = set()
    for va, w, ea, wi, nm, ld in hits:
        if nm != name:
            continue
        if width is not None and wi != width:
            continue
        out.add((va, ea))
    return out


def branch_sites(d: bytes, target: int):
    out = []
    for off in range(0, len(d) - 3, 4):
        w = struct.unpack_from("<I", d, off)[0]
        if is_branch(w):
            va = BASE + off
            if branch_target_own(w, va) == target:
                kind = ("BLXimm" if (w >> 28) == 0xF
                        else ("BL" if (w >> 24) & 1 else "B"))
                out.append((va, kind, w >> 28))
    return sorted(out)


def literal_value_sites(d: bytes, value: int):
    out = []
    for off in range(0, len(d) - 3, 4):
        w = struct.unpack_from("<I", d, off)[0]
        if is_ldr_lit(w):
            va = BASE + off
            slot = ldr_lit_slot(d, va)
            if 0 <= slot - BASE <= len(d) - 4 and u32(d, slot) == value:
                out.append((va, slot))
    return sorted(out)


def patched(d: bytes, va: int, new_word: int) -> bytes:
    b = bytearray(d)
    struct.pack_into("<I", b, va - BASE, new_word)
    return bytes(b)


# ---------------------------------------------------------------------------
# pinned slices
# ---------------------------------------------------------------------------
class Slices:
    def __init__(self) -> None:
        self.app = xhalf.load_slice("app")
        self.upd = xhalf.load_slice("upd")
        self.app.verify()
        self.upd.verify()
        self._a = None
        self._u = None

    def blob(self, name: str) -> bytes:
        if name == "app":
            if self._a is None:
                self._a = self.app.read(0, self.app.size)
            return self._a
        if self._u is None:
            self._u = self.upd.read(0, self.upd.size)
        return self._u


_SLICES: Slices = None


# ---------------------------------------------------------------------------
# U: update flow
# ---------------------------------------------------------------------------
def check_u1(a: bytes) -> None:
    req(ldr_lit_val(a, 0x4048A4A0) == 0x40BAC19E, "menu update string ptr")
    req(cstr(a, 0x40BAC19E) == "Update to FW Ver.%x.%02x%02x", "menu update text")
    req(ldr_lit_val(a, 0x4048A4B0) == 0x40BAC1BB, "menu PLAY string ptr")
    req(cstr(a, 0x40BAC1BB) == "Press [PLAY] to start", "menu PLAY text")


def check_u2(a: bytes) -> None:
    req(ldr_lit_val(a, 0x40498E6C) == 0x40BAC716, "state D: ptr")
    req(cstr(a, 0x40BAC716) == "D:\\FPUPDATE.DAT", "state D: text")
    req(ldr_lit_val(a, 0x40498E94) == 0x40BAC716, "state copy src")
    req(branch_target_own(u32(a, 0x40498E98), 0x40498E98) == 0x401316B8, "copy call")
    req(u32(a, 0x40498E98) == 0xEBF26206, "copy call word")
    req(ldr_lit_val(a, 0x40498E8C) == 0x40BAC252, "state H: ptr")
    req(cstr(a, 0x40BAC252) == "H:\\FW_TEMP.DAT", "state H: text")
    req(branch_target_own(u32(a, 0x40498EA8), 0x40498EA8) == 0x40583FC0, "verify call")
    req(u32(a, 0x40498EA8) == 0xEB03AC44, "verify call word")


def check_u3(a: bytes) -> None:
    req(u32(a, 0x405AE02C) == 0xE92D41F0, "verifier prologue")
    req(branch_target_own(u32(a, 0x405AE058), 0x405AE058) == 0x401316B8, "verifier copy")
    req(ldr_lit_val(a, 0x405AE12C) == 0x40BE100C, "magic ptr")
    req(cstr(a, 0x40BE100C) == "SUNP BURN FILE", "magic text")
    req(len(cstr(a, 0x40BE100C)) == 14, "magic length 14")
    req(u32(a, 0x405AE130) == 0xE3A0200E, "magic len arg r2=14")
    req(branch_target_own(u32(a, 0x405AE134), 0x405AE134) == 0x40022528, "magic compare")


def check_u4(a: bytes) -> None:
    req(ldr_lit_val(a, 0x404990D8) == 0x40BAC252, "site1 path")
    req(ldr_lit_val(a, 0x404990DC) == 0x4047B670, "site1 callback")
    req(u32(a, 0x404990E0) == 0xEBFFB306, "site1 call word")
    req(branch_target_own(u32(a, 0x404990E0), 0x404990E0) == 0x40485D00, "site1 target")
    req(u32(a, 0x404990E4) == 0xE3500000, "site1 cmp r0,#0")
    req(u32(a, 0x404990E8) == 0x1A000021, "site1 bne word")
    req(branch_target_own(u32(a, 0x404990E8), 0x404990E8) == 0x40499174, "site1 bne tgt")
    # site2: r0=r6, r1=callback literal, BL worker; same callback value
    req(u32(a, 0x40486BD8) == 0xE1A00006, "site2 mov r0,r6")
    req(ldr_lit_val(a, 0x40486BDC) == 0x4047B670, "site2 callback (same value)")
    req(u32(a, 0x40486BE0) == 0xEBFFFC46, "site2 call word")
    req(branch_target_own(u32(a, 0x40486BE0), 0x40486BE0) == 0x40485D00, "site2 target")


def check_u5(a: bytes) -> None:
    req(u32(a, 0x40485D00) == 0xE92D4070, "worker prologue")
    req(ldr_lit_val(a, 0x40485D14) == 0x40BA880B, "worker name ptr")
    req(cstr(a, 0x40BA880B) == "Setup_FwUpgradeProcess", "worker name text")
    req(u32(a, 0x40485E70) == 0xEB049FE8, "worker->cardISP word")
    req(branch_target_own(u32(a, 0x40485E70), 0x40485E70) == 0x405ADE18, "worker->cardISP")


def check_u6(a: bytes) -> None:
    req(u32(a, 0x405ADE18) == 0xE92D4070, "cardISP entry prologue")
    req(u32(a, 0x405ADE28) == 0xE3A0305A, "cardISP marker mov 0x5A")
    req(u32(a, 0x405ADE30) == 0xE4843004, "cardISP marker store")
    req(u32(a, 0x405ADE50) == 0xEA012F2B, "cardISP tail word")
    req(branch_target_own(u32(a, 0x405ADE50), 0x405ADE50) == 0x405F9B04, "cardISP tail tgt")
    # second entry tails to the wrapper (not on the worker path)
    req(u32(a, 0x405ADE54) == 0xE92D40F8, "second entry prologue")
    req(u32(a, 0x405ADE90) == 0xEA012DF8, "second entry tail word")
    req(branch_target_own(u32(a, 0x405ADE90), 0x405ADE90) == 0x405F9678, "second entry tgt")


def check_u7(a: bytes) -> None:
    # 0x405F9B04 guard check (same global/cmp as wrapper, at the tail target)
    req(ldr_lit_val(a, 0x405F9B08) == 0x413E4AC0, "0x405F9B04 guard global")
    req(u32(a, 0x405F9B14) == 0xE353005A, "0x405F9B04 guard cmp 0x5A")
    req(branch_target_own(u32(a, 0x405F9B94), 0x405F9B94) == 0x405F9794, "-> dispatcher")
    req(u32(a, 0x405F9794) == 0xE92D47F0, "dispatcher prologue")
    req(ldr_lit_val(a, 0x405F99F4) == 0x405EFDDC, "dispatcher engine slot value")
    req(ldr_lit_slot(a, 0x405F99F4) == 0x405F9AF8, "dispatcher engine slot addr")
    req(u32(a, 0x405F99F8) == 0xE12FFF33, "dispatcher engine blx r3")


def check_u8(a: bytes) -> None:
    req(ldr_lit_val(a, 0x405F9678) == 0x413E4AC0, "wrapper guard global")
    req(u32(a, 0x405F9688) == 0xE353005A, "wrapper guard cmp")
    req(u32(a, 0x405F972C) == 0xEBFFFF74, "wrapper->parser word")
    req(branch_target_own(u32(a, 0x405F972C), 0x405F972C) == 0x405F9504, "wrapper->parser")
    req(u32(a, 0x405F9504) == 0xE92D4070, "parser prologue")
    req(branch_target_own(u32(a, 0x405F9530), 0x405F9530) == 0x405F8FDC, "parser->container")


def check_u9(a: bytes) -> None:
    req(ldr_lit_val(a, 0x405F95D4) == 0x405EFDDC, "parser engine slot value")
    req(ldr_lit_slot(a, 0x405F95D4) == 0x405F966C, "parser engine slot addr")
    req(u32(a, 0x405F95D8) == 0xE12FFF33, "parser engine blx r3")


def check_u10(a: bytes, u: bytes) -> None:
    req(u32(a, 0x405EFDDC) == 0xE92D4FF0, "APP engine prologue")
    req(u32(a, 0x405EFDF0) == 0xE5917010, "APP engine [r1+0x10] len")
    req(ldr_lit_val(a, 0x405EFDFC) == 0x40057D68, "APP helper literal")
    req(u32(a, 0x405EFEC0) == 0xE3580000, "APP checksum cmp r8,#0")
    req(u32(a, 0x405EFEC4) == 0x0A0006B1, "APP checksum beq word")
    req(branch_target_own(u32(a, 0x405EFEC4), 0x405EFEC4) == 0x405F1990, "APP checksum tgt")
    req(cstr(a, ldr_lit_val(a, 0x405EFEC8)).startswith("BRN file chksum err:%08x"), "APP chksum msg")
    req(u32(a, 0x405EFED8) == 0xE3A05009, "APP error 9")
    req(u32(u, 0x4001831C) == 0xE92D4FF0, "UPD engine prologue")
    req(u32(u, 0x40018330) == 0xE5917010, "UPD engine len load")
    req(ldr_lit_val(u, 0x4001833C) == 0x4006B130, "UPD helper literal")
    req(u32(u, 0x40018400) == 0xE3580000, "UPD checksum cmp")
    req(branch_target_own(u32(u, 0x40018404), 0x40018404) == 0x4001A1AC, "UPD checksum tgt")
    req(cstr(u, ldr_lit_val(u, 0x40018408)).startswith("BRN file chksum err:%08x"), "UPD chksum msg")
    req(u32(u, 0x40018418) == 0xE3A05009, "UPD error 9")


def check_u11(a: bytes, u: bytes) -> None:
    req(u32(a, 0x405EF3A8) == 0xE593C060, "APP [dev+0x60] load into ip")
    req(u32(a, 0x405EF3AC) == 0xE3A00006, "APP op 6")
    req(u32(a, 0x405EF3BC) == 0xE12FFF3C, "APP blx ip")
    req(cstr(a, ldr_lit_val(a, 0x405EF3CC)).startswith("Update firmware failed."), "APP fw err msg")
    req(u32(a, 0x405EF3D8) == 0xE3A0B015, "APP fw err 0x15")
    req(u32(u, 0x400178E8) == 0xE593C060, "UPD [dev+0x60] load")
    req(u32(u, 0x400178EC) == 0xE3A00006, "UPD op 6")
    req(u32(u, 0x400178FC) == 0xE12FFF3C, "UPD blx ip")
    # UPD metadata op3 site (mirror); APP op3 site was not re-traced by analyst
    req(u32(u, 0x40017AE0) == 0xE3A00003, "UPD op 3")
    req(u32(u, 0x40017AE8) == 0xE12FFF3C, "UPD op3 blx ip")


def check_u12(a: bytes) -> None:
    req(ldr_lit_slot(a, 0x405EFFBC) == 0x405F0D90, "storage mismatch pool slot")
    req(ldr_lit_val(a, 0x405EFFBC) == 0x40C0659F, "storage mismatch pointer")
    req(cstr(a, 0x40C0659F).startswith(
        "storageType %d mismatch %s"), "storage mismatch text")
    for ptr, text in ((0x40C06695, "[CardUpdate]update Firmware1."),
                      (0x40C066DA, "[CardUpdate]update Firmware2."),
                      (0x40C0671F, "[CardUpdate]update res files."),
                      (0x40C06A15, "[CardUpdate]update rawC."),
                      (0x40C06AF5, "[CardUpdate]update Dram Parameter."),
                      (0x40C06C89, "***** Card ISP complete!"),
                      (0x40C06CA9, "[CardUpdate]auto power off.")):
        req(cstr(a, ptr).startswith(text), "stage string %r" % text)
    req(ldr_lit_val(a, 0x405F0F90) == 0x40C06A15, "rawC banner load")
    req(ldr_lit_val(a, 0x405F13EC) == 0x40C06AF5, "DRAM banner load")
    req(u32(a, 0x405F10D4) == 0xE3A00001, "rawC getter index 1")
    req(ldr_lit_val(a, 0x405F10D8) == 0x40021AF0, "rawC getter literal")
    req(u32(a, 0x405F10DC) == 0xE12FFF33, "rawC getter blx r3")


def check_u13(a: bytes, u: bytes) -> None:
    req(u32(a, 0x405F1848) == 0xE51F3970, "completion callee load (0x405F1848)")
    req(ldr_lit_val(a, 0x405F1848) == 0x4006B064, "completion log callee")
    req(u32(a, 0x405F184C) == 0xE5946230, "completion +0x230 load (0x405F184C)")
    req(u32(a, 0x405F1894) == 0xE3560000, "completion cmp r6,#0")
    req(u32(a, 0x405F1898) == 0x0A00001D, "completion beq word")
    req(branch_target_own(u32(a, 0x405F1898), 0x405F1898) == 0x405F1914, "completion tgt")
    req(ldr_lit_val(a, 0x405F189C) == 0x40C06CA9, "auto-off string ptr")
    req(ldr_lit_val(a, 0x405F18A8) == 0x40004CFC, "power-off arm callee 1")
    req(ldr_lit_val(a, 0x405F18B4) == 0x400470CC, "power-off arm callee 2")
    req(u32(a, 0x405F18BC) == 0xEAFFFFFE, "power-off hang b .")
    req(cstr(a, ldr_lit_val(a, 0x405F1864)).startswith("***** Card ISP complete!"), "banner")
    req(u32(u, 0x4001A04C) == 0xE3570000, "UPD completion cmp r7,#0")
    req(u32(u, 0x4001A050) == 0x0A000020, "UPD completion beq word")
    req(branch_target_own(u32(u, 0x4001A050), 0x4001A050) == 0x4001A0D8, "UPD completion tgt")
    req(cstr(u, ldr_lit_val(u, 0x4001A054)).startswith("[CardUpdate]auto power off."), "UPD auto-off")
    req(ldr_lit_val(u, 0x4001A060) == 0x40087568, "UPD power-off callee 1")
    req(ldr_lit_val(u, 0x4001A06C) == 0x40066418, "UPD power-off callee 2")


# ---------------------------------------------------------------------------
# R: reset primitives / power-off
# ---------------------------------------------------------------------------
def check_r1(a: bytes) -> None:
    for va in (0x400005C8, 0x4000F28C, 0x4000F358):
        req(u32(a, va) == 0xE583203C, "str r2,[r3,#0x3c] at %08x" % va)
        req(u32(a, va - 4) == 0xE3A03201, "mov r3,#0x10000000 before %08x" % va)
    req(u32(a, 0x4000F290) == 0xEAFFFFFE, "hang after 0x4000F28C")
    req(u32(a, 0x4000F35C) == 0xEAFFFFFE, "hang after 0x4000F358")
    # the third site does NOT hang: fall-through is mov + forward branch
    req(u32(a, 0x400005CC) == 0xE1A01004, "after 0x400005C8: mov r1,r4")
    req(u32(a, 0x400005D0) == 0xEA000002, "after 0x400005C8: b (forward)")
    req(branch_target_own(u32(a, 0x400005D0), 0x400005D0) == 0x400005E0, "forward tgt")


def check_r2(a: bytes) -> None:
    req(u32(a, 0x4000F240) == 0xE59F3128, "hook base load")
    req(ldr_lit_val(a, 0x4000F240) == 0x40000BC0, "hook table base")
    req(u32(a, 0x4000F244) == 0xE593300C, "hook slot +0xC load")
    req(u32(a, 0x4000F250) == 0xE12FFF33, "hook blx r3")
    req(u32(a, 0x4000F270) == 0xE59F310C, "reboot magic load")
    req(ldr_lit_val(a, 0x4000F270) == 0x12345678, "reboot magic value")
    req(ldr_lit_slot(a, 0x4000F270) == 0x4000F384, "reboot magic slot")
    req(u32(a, 0x4000F274) == 0xE1580003, "cmp hook result")
    req(u32(a, 0x4000F278) == 0x1A000004, "bne word")
    req(branch_target_own(u32(a, 0x4000F278), 0x4000F278) == 0x4000F290, "bne tgt")
    req(u32(a, 0x40000BC0) == 0x00000000, "hook table word is zero in file")


def check_r3(u: bytes) -> None:
    req(branch_target_own(u32(u, 0x40001048), 0x40001048) == 0x4000FC70, "card ISP call")
    req(u32(u, 0x4000104C) == 0xE2504000, "cmp r0,#0 after ISP")
    req(branch_target_own(u32(u, 0x40001050), 0x40001050) == 0x40001070, "skip reset on failure")
    req(cstr(u, ldr_lit_val(u, 0x40001054)).startswith("reboot"), "UPD reboot string")
    req(u32(u, 0x4000105C) == 0xE3000BB8, "delay movw 0xBB8")
    req(branch_target_own(u32(u, 0x40001060), 0x40001060) == 0x400824A4, "delay call")
    req(u32(u, 0x40001068) == 0xE3A03201, "UPD mov r3 base")
    req(u32(u, 0x4000106C) == 0xE583203C, "UPD str [0x1000003c]")


def check_r4(a: bytes) -> None:
    req(u32(a, 0x400470CC) == 0xE92D4038, "power-off prologue")
    req(u32(a, 0x400470D0) == 0xE3A04201, "power-off base build")
    req(u32(a, 0x400470D4) == 0xE2505000, "power-off r0 test")
    req(u32(a, 0x400470E0) == 0xE3833005, "power-off orr #5")
    req(u32(a, 0x400470E4) == 0xE5C433A0, "power-off strb 0x3a0")
    req(u32(a, 0x400470EC) == 0xE20330FA, "power-off and #0xFA")
    req(u32(a, 0x400470F0) == 0xE5C433A0, "power-off pulse store")
    req(branch_target_own(u32(a, 0x400470F4), 0x400470F4) == 0x4000C30C, "delay call")
    req(u32(a, 0x400470F8) == 0xE5C45311, "clear [0x10000311]")
    req(u32(a, 0x400470FC) == 0xE5C45321, "clear [0x10000321]")
    req(u32(a, 0x40047100) == 0xE5D43340, "load [0x10000340]")
    req(u32(a, 0x40047104) == 0xE20330FE, "and #0xFE (clear bit0)")
    req(u32(a, 0x40047108) == 0xE5C43340, "store [0x10000340]")


# ---------------------------------------------------------------------------
# S: selectors / markers / accessors
# ---------------------------------------------------------------------------
def check_s1(u: bytes) -> None:
    req(ldr_lit_val(u, 0x400009C8) == 0x10001000, "1300 base pool")
    req(u32(u, 0x400009D0) == 0xE5933300, "1300 load +0x300")
    req(u32(u, 0x400009D4) == 0xE3530000, "1300 cmp #0")
    req(branch_target_own(u32(u, 0x400009D8), 0x400009D8) == 0x400010C0, "zero arm")
    # second ==0 test (analyst did not name it): also cmp #0, bne to join
    req(u32(u, 0x4000129C) == 0xE5933300, "second 1300 load")
    req(u32(u, 0x400012A0) == 0xE3530000, "second 1300 cmp #0")
    req(branch_target_own(u32(u, 0x400012A4), 0x400012A4) == 0x40001388, "second bne tgt")
    req(branch_target_own(u32(u, 0x40001390), 0x40001390) == 0x400009C4, "join calls selector")
    req(u32(u, 0x400010C0) == 0xEB01A0AB, "zero arm calls RTC init")
    req(branch_target_own(u32(u, 0x400010C0), 0x400010C0) == 0x40069374, "zero arm target")


def check_s2(u: bytes) -> None:
    req(branch_target_own(u32(u, 0x400009DC), 0x400009DC) == 0x4006B194, "accessor call")
    req(u32(u, 0x400009E0) == 0xE3100080, "bit7 tst #0x80")
    req(branch_target_own(u32(u, 0x400009E4), 0x400009E4) == 0x40000D0C, "bit7 branch tgt")
    req(ldr_lit_val(u, 0x400009E8) == 0x10004000, "strap base pool")
    req(u32(u, 0x400009EC) == 0xE5D310B4, "key-gate ldrb B4")
    req(branch_target_own(u32(u, 0x40000A04), 0x40000A04) == 0x40000C68, "key-gate tgt")


def check_s3(u: bytes) -> None:
    bls, blximms = [], []
    for va in range(0x400009C4, 0x40000AD0, 4):
        w = u32(u, va)
        if is_branch(w):
            if (w >> 28) == 0xF:
                blximms.append(va)
            elif (w >> 24) & 1:
                bls.append(va)
    eq("S3a", "selection-span BLs", bls, [0x400009DC])
    eq("S3b", "selection-span BLX-imm", blximms, [])


def check_s4(u: bytes) -> None:
    req(u32(u, 0x40000200) == 0xE3A00201, "UPD marker mov base")
    req(u32(u, 0x40000204) == 0xE3802A01, "UPD marker orr base")
    req(u32(u, 0x40000208) == 0xE3A03541, "UPD auth base")
    req(u32(u, 0x40000210) == 0xE5D31D18, "UPD auth byte load")
    req(u32(u, 0x40000214) == 0xE3110040, "UPD auth mask 0x40")
    req(u32(u, 0x4000021C) == 0xE5D21304, "UPD auth [0x10001304]")
    req(branch_target_own(u32(u, 0x40000224), 0x40000224) == 0x40000234, "UPD auth branch")
    req(u32(u, 0x40000228) == 0xE3A01004, "UPD error mov 4")
    req(u32(u, 0x4000022C) == 0xE5C013A0, "UPD error strb [0x100003a0]")
    req(u32(u, 0x40000230) == 0xEAFFFFFC, "UPD error loop word")
    req(branch_target_own(u32(u, 0x40000230), 0x40000230) == 0x40000228,
        "UPD error loops to 0x40000228 (not b .)")
    req(u32(u, 0x40000234) == 0xE3802A01, "UPD marker base rebuild")
    req(u32(u, 0x40000238) == 0xE3081888, "UPD marker movw 0x8888")
    req(u32(u, 0x4000023C) == 0xE3481888, "UPD marker movt 0x8888")
    req(u32(u, 0x40000240) == 0xE5821300, "UPD marker store")


def check_s5(a: bytes) -> None:
    req(u32(a, 0x40000200) == 0xE3A00201, "APP marker mov base")
    req(u32(a, 0x40000204) == 0xE3802A01, "APP marker orr base")
    req(u32(a, 0x40000208) == 0xE3803C51, "APP marker orr 0x5100")
    req(u32(a, 0x4000020C) == 0xE3A01030, "APP marker 0x30")
    req(u32(a, 0x40000210) == 0xE5C31004, "APP marker store [0x10005104]")
    req(u32(a, 0x40000214) == 0xE3A0101F, "APP marker 0x1F")
    req(u32(a, 0x40000218) == 0xE5C01020, "APP store [0x10000020]")
    req(u32(a, 0x4000021C) == 0xE5C01021, "APP store [0x10000021]")
    req(u32(a, 0x40000220) == 0xE3051678, "APP marker movw 0x5678")
    req(u32(a, 0x40000224) == 0xE3411234, "APP marker movt 0x1234")
    req(u32(a, 0x40000228) == 0xE5821300, "APP marker store")
    req(branch_target_own(u32(a, 0x4000022C), 0x4000022C) == 0x40000338, "APP loader tgt")


def check_s6(a: bytes, u: bytes) -> None:
    req(u32(u, 0x400124B0) == 0xE3540101, "UPD stub cmp")
    req(branch_target_own(u32(u, 0x400124B4), 0x400124B4) == 0x400124C0, "UPD stub bne")
    req(ldr_lit_val(u, 0x400124B8) == 0x40000200, "UPD stub literal")
    req(u32(u, 0x400124BC) == 0xE12FFF33, "UPD stub blx r3")
    req(u32(a, 0x401ED144) == 0xE3540101, "APP stub cmp")
    req(branch_target_own(u32(a, 0x401ED148), 0x401ED148) == 0x401ED154, "APP stub bne")
    req(ldr_lit_val(a, 0x401ED14C) == 0x40000200, "APP stub literal")
    eq("S6a", "APP literal refs to 0x40000200",
       [(v, s) for v, s in literal_value_sites(a, 0x40000200)], [(0x401ED14C, 0x401ED170)])
    eq("S6b", "UPD literal refs to 0x40000200",
       [(v, s) for v, s in literal_value_sites(u, 0x40000200)], [(0x400124B8, 0x400124D8)])


def check_s7(a: bytes, u: bytes) -> None:
    req(ldr_lit_val(a, 0x40057DCC) == 0x10004000, "APP reader pool")
    req(u32(a, 0x40057DD0) == 0xE1D305B4, "APP reader ldrh")
    req(ldr_lit_val(a, 0x40057DDC) == 0x10004000, "APP twin pool")
    req(u32(a, 0x40057DE4) == 0xE1D325B4, "APP twin ldrh")
    req(u32(a, 0x40057DF4) == 0xE1C325B4, "APP twin strh")
    req(u32(a, 0x400007F8) == 0xE1D305B4, "APP geometry ldrh")
    req(u32(u, 0x4006B198) == 0xE1D305B4, "UPD reader ldrh")
    req(u32(u, 0x4006B1AC) == 0xE1D325B4, "UPD RMW ldrh")
    req(u32(u, 0x4006B1BC) == 0xE1C325B4, "UPD RMW strh")
    # RMW interior (UXTH/AND/BIC/ORR) as raw words
    req(u32(u, 0x4006B1A8) == 0xE6FF1071, "UPD RMW uxth")
    req(u32(u, 0x4006B1B0) == 0xE0010000, "UPD RMW and")
    req(u32(u, 0x4006B1B4) == 0xE1C22001, "UPD RMW bic")


def check_s8(a: bytes) -> None:
    req(u32(a, 0x4001D0DC) == 0xE92D4073, "gate prologue")
    req(ldr_lit_val(a, 0x4001D0E0) == 0x40E4AE50, "gate record base")
    req(u32(a, 0x4001D140) == 0xE5D1017A, "P byte load")
    req(u32(a, 0x4001D144) == 0xE3100001, "P tst #1")
    req(u32(a, 0x4001D180) == 0xE5D32015, "D byte load +0x15")
    req(u32(a, 0x4001D184) == 0xE3120060, "D tst #0x60")
    req(u32(a, 0x4001D18C) == 0xE3A00001, "split value 1")
    req(u32(a, 0x4001D190) == 0xE5C3000D, "split store +0xD")
    req(u32(a, 0x4001D194) == 0xE5C30018, "gate-valid store +0x18")
    req(ldr_lit_val(a, 0x4001CC84) == 0x40E4AE50, "record writer base")
    req(u32(a, 0x4001CCB0) == 0xE5832014, "record word store +0x14")


def check_s9(a: bytes, u: bytes) -> None:
    req(ubfx(u32(u, 0x4000FA20)) == (0, 4, 28, 3), "writer ubfx r0,r4,#28,#3")
    req(u32(u, 0x4000FA24) == 0xE1A00200, "writer lsl #4")
    req(u32(u, 0x4000FA28) == 0xE3A01070, "writer mask 0x70")
    req(branch_target_own(u32(u, 0x4000FA2C), 0x4000FA2C) == 0x4006B1A4, "writer RMW call")
    req(branch_target_own(u32(u, 0x4001BD58), 0x4001BD58) == 0x4006B194, "registrant accessor")
    req(ubfx(u32(u, 0x4001BD5C)) == (6, 0, 4, 3), "consumer ubfx r6,r0,#4,#3")
    req(branch_target_own(u32(a, 0x40000820), 0x40000820) == 0x400007F4,
        "APP geometry accessor call")
    req(u32(a, 0x40000828) == 0xE3100002, "APP tst #2")


def check_s10(u: bytes) -> None:
    req(u32(u, 0x40000888) == 0xE92D4038, "auto-boot prologue")
    req(branch_target_own(u32(u, 0x4000097C), 0x4000097C) == 0x4000F270, "record attempt")
    req(u32(u, 0x40000984) == 0xE3550006, "record bound 6")
    req(branch_target_own(u32(u, 0x40000988), 0x40000988) == 0x400008AC, "record loop")
    req(ldr_lit_val(u, 0x40000994) == 0x4008F044, ":DEF_FW2 ptr")
    req(cstr(u, 0x4008F044) == ":DEF_FW2", ":DEF_FW2 text")
    req(branch_target_own(u32(u, 0x400009A0), 0x400009A0) == 0x4000F270, ":DEF_FW2 tail")
    req(u32(u, 0x4001C78C) == 0xE3500005, "RawCBootGet bound")
    req(cstr(u, ldr_lit_val(u, 0x4001C84C)).startswith("RawCBoot"), "RawCBootGet magic")
    req(u32(u, 0x4001C8C4) == 0xE3A00E2A, "RawCBootGet stride")
    req(u32(u, 0x4002F834) == 0xE92D40F0, "RSV check prologue")
    req(u32(u, 0x4002F854) == 0xE1D420B8, "RSV sig ldrh")
    req(u32(u, 0x4002F858) == 0xE30B3EEF, "RSV sig 0xBEEF")
    req(u32(u, 0x4002F870) == 0xE5D43040, "RSV byte +0x40")
    req(u32(u, 0x4002F874) == 0xE3530032, "RSV byte 0x32")
    req(branch_target_own(u32(u, 0x4001BD4C), 0x4001BD4C) == 0x4002B7FC, "registrant hdr call")
    req(branch_target_own(u32(u, 0x4001BD54), 0x4001BD54) == 0x4001BE58, "suppression tgt")
    eq("S10a", "RSV check callers (BL only)", branch_sites(u, 0x4002F834),
       [(0x4002B9D8, "BL", 0xE)])
    eq("S10b", "RawCBootGet callers include registrant",
       [v for v, k, c in branch_sites(u, 0x4001C78C) if 0x4001BD84 == v], [0x4001BD84])


# ---------------------------------------------------------------------------
# X: cross-checks / corrections (edges the analyst order omits)
# ---------------------------------------------------------------------------
def check_x1(a: bytes, u: bytes) -> None:
    # own branch decoder agrees with xhalf on every branch word in UPD,
    # and on every branch word in APP (bounded; both scans are linear)
    n = 0
    for off in range(0, len(u) - 3, 4):
        w = struct.unpack_from("<I", u, off)[0]
        if is_branch(w):
            va = BASE + off
            req(branch_target_own(w, va) == xhalf.branch_target(w, va),
                "branch mismatch UPD %08x" % va)
            n += 1
    req(n > 1000, "UPD branch count sane (%d)" % n)
    m = 0
    for off in range(0, len(a) - 3, 4):
        w = struct.unpack_from("<I", a, off)[0]
        if is_branch(w):
            va = BASE + off
            req(branch_target_own(w, va) == xhalf.branch_target(w, va),
                "branch mismatch APP %08x" % va)
            m += 1
    req(m > 1000, "APP branch count sane (%d)" % m)


def check_x2(a: bytes) -> None:
    eq("X2a", "direct branches to engine 0x405EFDDC", branch_sites(a, 0x405EFDDC), [])
    eq("X2b", "direct branches to worker 0x40485D00",
       [(v, k) for v, k, c in branch_sites(a, 0x40485D00)],
       [(0x40486BE0, "BL"), (0x404990E0, "BL")])
    eq("X2c", "direct branches to cardISP 0x405ADE18",
       [(v, k) for v, k, c in branch_sites(a, 0x405ADE18)],
       [(0x40485E70, "BL"), (0x405AEE14, "BL"), (0x405AEE40, "BL")])
    eq("X2d", "direct branches to wrapper 0x405F9678",
       [(v, k) for v, k, c in branch_sites(a, 0x405F9678)], [(0x405ADE90, "B")])
    eq("X2e", "direct branches to parser 0x405F9504",
       [(v, k) for v, k, c in branch_sites(a, 0x405F9504)], [(0x405F972C, "BL")])
    eq("X2f", "direct branches to 0x405F9B04",
       [(v, k) for v, k, c in branch_sites(a, 0x405F9B04)], [(0x405ADE50, "B")])


def check_x3(a: bytes) -> None:
    # persisted index attributes the wrong caller for the worker
    idx = xhalf.FunctionIndex()
    rec = idx.by_addr(0x40485D00)
    req(rec is not None, "index has 0x40485D00")
    eq("X3a", "index callers for worker", [hex(x) for x in rec["callers"]], ["0x404869cc"])
    req(u32(a, 0x404869CC) == 0xE92D40F0, "index 'caller' is a prologue, not a BL")


def check_x4(a: bytes) -> None:
    # APP twin writer is unreferenced; the rawC setter IS referenced (correction)
    eq("X4a", "branches to twin 0x40057DDC", branch_sites(a, 0x40057DDC), [])
    eq("X4b", "literal refs to twin", literal_value_sites(a, 0x40057DDC), [])
    setter = branch_sites(a, 0x40021A98)
    eq("X4c", "branches to rawC setter 0x40021A98 (analyst: none)",
       [(v, k) for v, k, c in setter],
       [(0x40050188, "BL"), (0x40050194, "BL"), (0x400501A0, "BL"),
        (0x400C86D4, "BL"), (0x400C86E0, "BL"), (0x400C86EC, "BL")])
    # MOVW/MOVT adjacent-pair scan for the twin address (bounded, 16 B window)
    found = []
    for off in range(0, len(a) - 19, 4):
        w1 = struct.unpack_from("<I", a, off)[0]
        m1 = mov16(w1)
        if m1 is None or m1[0] != "movw":
            continue
        for j in range(1, 5):
            m2 = mov16(struct.unpack_from("<I", a, off + 4 * j)[0])
            if m2 is not None and m2[0] == "movt" and m2[1] == m1[1]:
                if (m1[2] | (m2[2] << 16)) == 0x40057DDC:
                    found.append(BASE + off)
    eq("X4d", "MOVW/MOVT pairs forming twin address", found, [])


# ---------------------------------------------------------------------------
# F: F107 read-mutants (analyst battery re-derived + validator additions)
# ---------------------------------------------------------------------------
def _ea_of(d: bytes, va: int) -> int:
    w = u32(d, va)
    for is_load, width, disp, rn, _P in transfers(w):
        base = resolve_base(d, va - BASE, rn)
        return -1 if base is None else (base + disp) & 0xFFFFFFFF
    return -1


def _imm12(d: bytes, va: int) -> int:
    return u32(d, va) & 0xFFF


def _cmp_imm(d: bytes, va: int) -> int:
    dp = dp_imm(u32(d, va))
    req(dp is not None, "not DP-imm at %08x" % va)
    return dp[3]


def _disp_of(d: bytes, va: int) -> int:
    for _l, _w, disp, _rn, _P in transfers(u32(d, va)):
        return disp
    return -9999


def _pool_patch(d: bytes, ldr_va: int, new_val: int) -> bytes:
    slot = ldr_lit_slot(d, ldr_va)
    return patched(d, slot, new_val)


def _verdict(cond_str):
    return cond_str


def run_mutants() -> None:
    a = _SLICES.blob("app")
    u = _SLICES.blob("upd")

    def mut(cid, desc, which, extract, want, mutate):
        try:
            blob = _SLICES.blob(which)
            got = extract(blob)
            req(got == want, "pristine %r != %r" % (got, want))
            m = mutate(blob)
            got2 = extract(m)
            req(got2 != want, "mutant unchanged (%r)" % (got2,))
            check(cid, "%s: %r -> %r" % (desc, got, got2), True)
        except Fail as exc:
            check(cid, "%s: did NOT bite" % desc, False, str(exc))
        except Exception as exc:  # noqa: BLE001
            check(cid, "%s: exception %r" % (desc, exc), False)

    def word_patch(va, new_word):
        return lambda d: patched(d, va, new_word)

    # --- analyst battery (IDs AV1..AV20) ---
    mut("AV1", "UPD accessor base pool", "upd",
        lambda d: _ea_of(d, 0x4006B198), 0x10004054,
        lambda d: _pool_patch(d, 0x4006B194, 0x10005000))
    mut("AV2", "UPD accessor disp", "upd",
        lambda d: _disp_of(d, 0x4006B198), 0x54, word_patch(0x4006B198, 0xE1D305B6))
    mut("AV3", "UPD bit7 mask", "upd",
        lambda d: _imm12(d, 0x400009E0), 0x80, word_patch(0x400009E0, 0xE3100040))
    mut("AV4", "UPD 1300 disp", "upd",
        lambda d: _disp_of(d, 0x400009D0), 0x300, word_patch(0x400009D0, 0xE5933304))
    mut("AV5", "UPD 1300 base pool", "upd",
        lambda d: ldr_lit_val(d, 0x400009C8), 0x10001000,
        lambda d: _pool_patch(d, 0x400009C8, 0x10001010))
    mut("AV6", "UPD key-gate disp", "upd",
        lambda d: _disp_of(d, 0x400009EC), 0xB4, word_patch(0x400009EC, 0xE5D310B5))
    mut("AV7", "UPD stub marker literal", "upd",
        lambda d: ldr_lit_val(d, 0x400124B8), 0x40000200,
        lambda d: _pool_patch(d, 0x400124B8, 0x40000204))
    mut("AV8", "UPD stub cmp const", "upd",
        lambda d: _cmp_imm(d, 0x400124B0), 0x40000000,
        word_patch(0x400124B0, 0xE3540105))
    mut("AV9", "UPD stub dest disp", "upd",
        lambda d: _disp_of(d, 0x400123E8), 8, word_patch(0x400123E8, 0xE593400C))
    mut("AV10", "APP marker base orr", "app",
        lambda d: _ea_of(d, 0x40000228), 0x10001300,
        word_patch(0x40000204, 0xE3802A02))
    mut("AV11", "APP marker disp", "app",
        lambda d: _disp_of(d, 0x40000228), 0x300,
        word_patch(0x40000228, 0xE5821302))
    mut("AV12", "APP split disp", "app",
        lambda d: _disp_of(d, 0x4001D190), 0xD,
        word_patch(0x4001D190, 0xE5C3000E))
    mut("AV13", "APP completion callee literal", "app",
        lambda d: ldr_lit_val(d, 0x405F18B4), 0x400470CC,
        lambda d: _pool_patch(d, 0x405F18B4, 0x400470C8))
    mut("AV14", "APP completion disp", "app",
        lambda d: _disp_of(d, 0x405F184C), 0x230,
        word_patch(0x405F184C, 0xE5946234))
    mut("AV15", "APP stub cmp const", "app",
        lambda d: _cmp_imm(d, 0x401ED144), 0x40000000,
        word_patch(0x401ED144, 0xE3540105))
    mut("AV16", "UPD bit7 write disp", "upd",
        lambda d: _disp_of(d, 0x4006B1BC), 0x54,
        word_patch(0x4006B1BC, 0xE1C325B6))
    mut("AV17", "worker path pool", "app",
        lambda d: ldr_lit_val(d, 0x404990D8), 0x40BAC252,
        lambda d: _pool_patch(d, 0x404990D8, 0x40BAC253))
    mut("AV18", "worker callback pool", "app",
        lambda d: ldr_lit_val(d, 0x404990DC), 0x4047B670,
        lambda d: _pool_patch(d, 0x404990DC, 0x4047B674))

    # verdict mutants (modelled decision flips under the read mutant)
    try:
        def gate_verdict(d, dest):
            return "gate-runs" if dest == _cmp_imm(d, 0x400124B0) else "no-gate"
        req(gate_verdict(u, 0x40000000) == "gate-runs", "pristine stub verdict")
        req(gate_verdict(patched(u, 0x400124B0, 0xE3540105), 0x40000000) == "no-gate",
            "stub verdict did not flip")
        check("AV19", "stub gate verdict flips (dest 0x40000000)", True)
    except Fail as exc:
        check("AV19", "stub verdict mutant did NOT bite", False, str(exc))
    try:
        def bit7_verdict(d, status):
            return "card-path" if (status & _imm12(d, 0x400009E0)) else "normal"
        req(bit7_verdict(u, 0x0140) == "normal", "pristine bit7 verdict")
        req(bit7_verdict(patched(u, 0x400009E0, 0xE3100040), 0x0140) == "card-path",
            "bit7 verdict did not flip")
        check("AV20", "bit7 verdict flips (status 0x0140)", True)
    except Fail as exc:
        check("AV20", "bit7 verdict mutant did NOT bite", False, str(exc))

    # --- validator additions (NV) ---
    mut("NV1", "==0 gate cmp const 0->1", "upd",
        lambda d: _cmp_imm(d, 0x400009D4), 0,
        word_patch(0x400009D4, 0xE3530001))
    mut("NV2", "second ==0 cmp const", "upd",
        lambda d: _cmp_imm(d, 0x400012A0), 0,
        word_patch(0x400012A0, 0xE3530001))
    mut("NV3", "completion cmp const", "app",
        lambda d: _cmp_imm(d, 0x405F1894), 0,
        word_patch(0x405F1894, 0xE3560001))
    mut("NV4", "SUNP magic pointer pool", "app",
        lambda d: ldr_lit_val(d, 0x405AE12C), 0x40BE100C,
        lambda d: _pool_patch(d, 0x405AE12C, 0x40BE100D))
    mut("NV5", "SUNP compare length r2", "app",
        lambda d: dp_imm(u32(d, 0x405AE130))[3], 14,
        word_patch(0x405AE130, 0xE3A0200F))
    mut("NV6", "reboot magic literal pool", "app",
        lambda d: ldr_lit_val(d, 0x4000F270), 0x12345678,
        lambda d: _pool_patch(d, 0x4000F270, 0x12345679))
    mut("NV7", "reset store disp 0x3C", "app",
        lambda d: _disp_of(d, 0x4000F28C), 0x3C,
        word_patch(0x4000F28C, 0xE5832040))
    mut("NV8", "strap base pool", "upd",
        lambda d: _ea_of(d, 0x400009EC), 0x100040B4,
        lambda d: _pool_patch(d, 0x400009E8, 0x10005000))
    mut("NV9", "APP twin base pool", "app",
        lambda d: _ea_of(d, 0x40057DF4), 0x10004054,
        lambda d: _pool_patch(d, 0x40057DDC, 0x10005000))
    mut("NV10", "UPD RMW base pool", "upd",
        lambda d: _ea_of(d, 0x4006B1BC), 0x10004054,
        lambda d: _pool_patch(d, 0x4006B1A4, 0x10005000))
    mut("NV11", "wrapper guard cmp 0x5A", "app",
        lambda d: _cmp_imm(d, 0x405F9688), 0x5A,
        word_patch(0x405F9688, 0xE353005B))
    mut("NV12", "dispatcher guard cmp 0x5A", "app",
        lambda d: _cmp_imm(d, 0x405F9B14), 0x5A,
        word_patch(0x405F9B14, 0xE353005B))
    mut("NV13", "engine helper literal", "app",
        lambda d: ldr_lit_val(d, 0x405EFDFC), 0x40057D68,
        lambda d: _pool_patch(d, 0x405EFDFC, 0x40057D6C))
    mut("NV14", "state-machine D: pool", "app",
        lambda d: ldr_lit_val(d, 0x40498E6C), 0x40BAC716,
        lambda d: _pool_patch(d, 0x40498E6C, 0x40BAC717))
    mut("NV15", "dispatcher engine slot value", "app",
        lambda d: ldr_lit_val(d, 0x405F99F4), 0x405EFDDC,
        lambda d: _pool_patch(d, 0x405F99F4, 0x405EFDD8))
    mut("NV16", "worker name pool", "app",
        lambda d: ldr_lit_val(d, 0x40485D14), 0x40BA880B,
        lambda d: _pool_patch(d, 0x40485D14, 0x40BA880C))
    mut("NV17", "RTC gate base pool", "app",
        lambda d: _ea_of(d, 0x4001D190), 0x40E4AE5D,
        lambda d: _pool_patch(d, 0x4001D17C, 0x40E4AE51))
    mut("NV18", "P byte disp 0x17A", "app",
        lambda d: _disp_of(d, 0x4001D140), 0x17A,
        word_patch(0x4001D140, 0xE5D1017B))
    mut("NV19", "descriptor ubfx lsb", "upd",
        lambda d: ubfx(u32(d, 0x4001BD5C))[2], 4,
        lambda d: patched(d, 0x4001BD5C,
                          (u32(d, 0x4001BD5C) & ~(0x1F << 7)) | (5 << 7)))
    # NV20: census-boundary mutant — moving the base by 2 pushes the halfword
    # EA out of [0x10004054,0x10004056); the hit must disappear.
    try:
        blob = a
        req(_ea_of(blob, 0x40057DD0) == 0x10004054, "pristine EA")
        m = _pool_patch(blob, 0x40057DCC, 0x10004002)
        req(_ea_of(m, 0x40057DD0) == 0x10004056, "mutant EA")
        req(0x10004054 <= _ea_of(blob, 0x40057DD0) < 0x10004056, "pristine in window")
        req(not (0x10004054 <= _ea_of(m, 0x40057DD0) < 0x10004056), "mutant out of window")
        check("NV20", "halfword census boundary (EA 0x10004054 -> 0x10004056)", True)
    except Fail as exc:
        check("NV20", "census-boundary mutant did NOT bite", False, str(exc))


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
def main() -> int:
    global _SLICES
    try:
        _SLICES = Slices()
    except xhalf.ArtifactError as exc:
        print("INPUT ERROR: %s" % exc)
        return 2
    a = _SLICES.blob("app")
    u = _SLICES.blob("upd")

    check("P1", "APP slice hash verified", _SLICES.app.is_verified, _SLICES.app.sha256)
    check("P2", "UPD slice hash verified", _SLICES.upd.is_verified, _SLICES.upd.sha256)
    eq("P3", "APP size", len(a), 0xE38400)
    eq("P4", "UPD size", len(u), 0xA2A00)

    claim("U1", "menu screens + strings", check_u1, a)
    claim("U2", "setup state machine D:/H: + copy/verify calls", check_u2, a)
    claim("U3", "verifier + SUNP magic (14 B)", check_u3, a)
    claim("U4", "two worker call sites, same callback", check_u4, a)
    claim("U5", "worker -> card-ISP entry", check_u5, a)
    claim("U6", "card-ISP entries + tail targets", check_u6, a)
    claim("U7", "0x405F9B04 -> dispatcher -> engine slot", check_u7, a)
    claim("U8", "wrapper (guard) -> parser", check_u8, a)
    claim("U9", "parser -> engine slot", check_u9, a)
    claim("U10", "engine identity APP/UPD (checksum gate)", check_u10, a, u)
    claim("U11", "firmware worker op6 via [dev+0x60]; UPD op3 mirror", check_u11, a, u)
    claim("U12", "stage inventory + rawC getter(1)", check_u12, a)
    claim("U13", "completion +0x230 gate -> power-off -> hang", check_u13, a, u)

    claim("R1", "APP reset writes; hang status per site", check_r1, a)
    claim("R2", "stage-hook reboot magic 0x12345678", check_r2, a)
    claim("R3", "UPD reset after successful card ISP", check_r3, u)
    claim("R4", "power-off pulse 0x400470CC details", check_r4, a)

    claim("S1", "first-stage ==0 gate + second test + zero arm", check_s1, u)
    claim("S2", "bit7 gate + strap B4 key gate", check_s2, u)
    claim("S3", "selection span: exactly one BL, zero BLX-imm", check_s3, u)
    claim("S4", "UPD marker + auth + error loop", check_s4, u)
    claim("S5", "APP marker + 0x1F stores", check_s5, a)
    claim("S6", "stub guards + sole marker literals", check_s6, a, u)
    claim("S7", "0x10004054 accessors (APP/UPD) + RMW", check_s7, a, u)
    claim("S8", "APP RTC gate (P/D/split)", check_s8, a)
    claim("S9", "descriptor class + bit1 consumers", check_s9, a, u)
    claim("S10", "auto-boot/RawCBoot/RSV/media chain", check_s10, u)

    claim("X1", "own branch decoder == xhalf on every branch word", check_x1, a, u)
    claim("X2", "direct-branch caller sets (worker/cardISP/engine/wrapper)", check_x2, a)
    claim("X3", "persisted index wrong-caller (prologue, not BL)", check_x3, a)
    claim("X4", "twin unreferenced; rawC setter referenced (6 BLs)", check_x4, a)

    # --- census (own resolver, P/U any) ---
    app_hits = census(a, [W_REG54, W_REG1300, W_STRAP, W_RESET3C, W_SPLIT, W_RTCWORD])
    upd_hits = census(u, [W_REG54, W_REG1300, W_STRAP, W_RESET3C, W_APPRAM, W_COLDDATA])

    eq("C1", "APP reg54 set",
       sorted(site_set(app_hits, "reg54", 2)),
       [(0x400007F8, 0x10004054), (0x40057DD0, 0x10004054),
        (0x40057DE4, 0x10004054), (0x40057DF4, 0x10004054)])
    eq("C2", "APP reg54 stores (dead twin only)",
       sorted(va for va, w, ea, wi, nm, ld in app_hits if nm == "reg54" and ld.startswith("S")),
       [0x40057DF4])
    eq("C3", "UPD reg54 set",
       sorted(site_set(upd_hits, "reg54", 2)),
       [(0x4006B198, 0x10004054), (0x4006B1AC, 0x10004054), (0x4006B1BC, 0x10004054)])
    eq("C4", "APP reg1300 byte loads",
       sorted(site_set(app_hits, "reg1300", 1)),
       [(0x4001D510, 0x10001305), (0x4001D51C, 0x10001305),
        (0x4001D858, 0x10001306), (0x4001D8B0, 0x10001304)])
    eq("C5", "UPD reg1300 set",
       sorted(site_set(upd_hits, "reg1300")),
       [(0x4000021C, 0x10001304), (0x400009D0, 0x10001300),
        (0x4000129C, 0x10001300), (0x40066BD4, 0x10001305),
        (0x40066BE0, 0x10001305)])
    eq("C6", "APP strap accesses (none)", sorted(site_set(app_hits, "strap")), [])
    eq("C7", "UPD strap accesses (8 reads, 0 writes)",
       sorted((va, ea, ld) for va, w, ea, wi, nm, ld in upd_hits if nm == "strap"),
       [(0x400009EC, 0x100040B4, "L"), (0x400009F4, 0x100040B5, "L"),
        (0x40000A00, 0x100040B6, "L"), (0x40000A08, 0x100040B7, "L"),
        (0x40000D20, 0x100040B7, "L"), (0x40000D24, 0x100040B8, "L"),
        (0x40000F14, 0x100040B9, "L"), (0x40000F7C, 0x100040C1, "L")])
    eq("C8", "APP reset stores",
       sorted(site_set(app_hits, "reset3c")),
       [(0x400005C8, 0x1000003C), (0x4000F28C, 0x1000003C), (0x4000F358, 0x1000003C)])
    eq("C9", "UPD reset store", sorted(site_set(upd_hits, "reset3c")),
       [(0x4000106C, 0x1000003C)])
    eq("C10a", "UPD app-ram accesses (none)", sorted(site_set(upd_hits, "app-ram")), [])
    eq("C10b", "UPD colddata accesses (none)", sorted(site_set(upd_hits, "colddata")), [])
    eq("C11", "APP RTC word stores to 0x40E4AE64 (10)",
       sorted(va for va, w, ea, wi, nm, ld in app_hits
              if nm == "rtcword" and ld == "S" and ea == 0x40E4AE64 and wi == 4),
       [0x4001CCB0, 0x40041DE8, 0x40041DEC, 0x400DF1C8, 0x404073D4,
        0x40407670, 0x40407680, 0x4051727C, 0x4051766C, 0x40523F34])
    eq("C12", "APP stores to split byte 0x40E4AE5D (set-only)",
       sorted(va for va, w, ea, wi, nm, ld in app_hits
              if nm == "split" and ld == "S" and ea == 0x40E4AE5D),
       [0x4001D190])
    # APP marker word store resolves in the own census (analyst text says it
    # does not; the bytes say it does — asserted here as a census fact)
    eq("C13", "APP reg1300 word store resolved by census",
       sorted(site_set(app_hits, "reg1300", 4)), [(0x40000228, 0x10001300)])
    # LDM/STM: no hits in any window in either image
    eq("C14", "LDM/STM hits in windows",
       sorted((va, ea) for va, w, ea, wi, nm, ld in app_hits + upd_hits if ld in ("LDM", "STM")),
       [])

    run_mutants()

    failed = [c for c in CHECKS if not c[2]]
    for cid, desc, ok, reason in CHECKS:
        print("%-6s %s %s%s" % (cid, "PASS" if ok else "FAIL", desc,
                                ("  [%s]" % reason) if (reason and not ok) else ""))
    print("")
    print("T-318 checks: %d, failed: %d" % (len(CHECKS), len(failed)))
    print("APP sha256 %s" % _SLICES.app.sha256)
    print("UPD sha256 %s" % _SLICES.upd.sha256)
    print("census hits: APP %d, UPD %d (own resolver, P/U any; blind spots in report)"
          % (len(app_hits), len(upd_hits)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
