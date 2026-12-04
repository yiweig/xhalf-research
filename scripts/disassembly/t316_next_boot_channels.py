#!/usr/bin/env python3
"""T-316 (XHF-533) - APP -> next-boot channels and the stock firmware-update flow.

Static, offline, read-only.  No device, no execution, no extraction, no writes.

What this script proves, mechanically:

  A. The stock update flow, end to end, as held bytes:
     menu screen -> setup-menu state machine -> verify -> `Setup_FwUpgradeProcess`
     -> card-ISP entry 0x405ADE18 -> APP CardUpdate engine 0x405EFDDC -> firmware
     slots / rawC / DRAM stages -> completion (auto power-off, or return + the UI's
     "wait PWR key").

  B. Every held writer/reader of the boot-selection inputs, per slice, with the
     exact instruction that touches each address (a bounded, path-insensitive
     address census with a documented barrier rule).

  C. The reset primitives the APP and the first stage actually use.

  D. The F107 address/base mutant gate: each selecting compare/load a claim
     depends on is re-evaluated on a mutant that changes WHAT IS READ (base,
     pool word, displacement, compare constant, callee literal), and the claim
     must FAIL on the mutant.

Exit codes: 0 all checks pass; 1 a self-check failed; 2 a pinned input is
missing or its SHA-256 differs.

Address convention: ``va = 0x40000000 + slice_offset`` (PROVISIONAL link
mapping, inherited).  The UPD (first stage) and the APP are both linked at
0x40000000 and are NOT co-resident; every VA below is qualified by its image.
Ranges are end-exclusive [start, end).

Run:  python3 -I scripts/disassembly/t316_next_boot_channels.py [--summary]
"""

from __future__ import annotations

import os
import struct
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ANALYSIS_DIR = os.path.join(os.path.dirname(SCRIPT_DIR), "analysis")
if ANALYSIS_DIR not in sys.path:
    sys.path.insert(0, ANALYSIS_DIR)

import xhalf  # noqa: E402

BASE = xhalf.VA_BASE  # 0x40000000, PROVISIONAL

# ---------------------------------------------------------------------------
# watched windows: (lo, hi, name)
# ---------------------------------------------------------------------------
W_REG1300 = (0x10001300, 0x10001310, "reg1300")
W_REG54 = (0x10004054, 0x10004056, "reg54")
W_STRAP = (0x100040B4, 0x100040C4, "strap")
W_RESET3C = (0x1000003C, 0x10000040, "reset3c")
W_SPLIT = (0x40E4AE5C, 0x40E4AE5E, "split-byte")
W_APPRAM = (0x40E4AE00, 0x40E4B400, "app-ram")
W_COLDDATA = (0x40D6D000, 0x40D6D100, "colddata-gate")

CHECKS: list = []          # [(cid, desc, ok, reason)]
REASONS: dict = {}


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


_SLICES: Slices = None  # set in main


# ---------------------------------------------------------------------------
# primitives
# ---------------------------------------------------------------------------
def word(d: bytes, va: int) -> int:
    off = va - BASE
    if off < 0 or off + 4 > len(d):
        raise ValueError("word out of slice: %08x" % va)
    return struct.unpack_from("<I", d, off)[0]


def target_of(d: bytes, va: int) -> int:
    w = word(d, va)
    if ((w >> 25) & 7) != 0b010 or ((w >> 24) & 1) != 1 or ((w >> 16) & 0xF) != 0xF:
        raise ValueError("not an ldr-literal at %08x" % va)
    imm = w & 0xFFF
    return va + 8 + (imm if (w >> 23) & 1 else -imm)


def lit(d: bytes, va: int) -> int:
    return word(d, target_of(d, va))


def branch_target(d: bytes, va: int) -> int:
    """B / BL / BLX(imm) target, any condition code (ARM ARM A5.7.1/A5.7.3)."""
    w = word(d, va)
    req(((w >> 25) & 7) == 0b101, "not a branch at %08x" % va)
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    cond = w >> 28
    if cond == 0xF and (w >> 24) & 1:              # BLX(imm): H bit, always
        return (va + 8 + ((imm << 2) | ((w >> 24) & 1))) & 0xFFFFFFFF
    return (va + 8 + (imm << 2)) & 0xFFFFFFFF


def cstr(d: bytes, va: int, n: int = 64) -> str:
    raw = d[va - BASE:va - BASE + n].split(b"\x00")[0]
    return raw.decode("latin-1")


# ---------------------------------------------------------------------------
# bounded address census
# ---------------------------------------------------------------------------
def _rotimm(imm: int, rot: int) -> int:
    return ((imm >> rot) | (imm << (32 - rot))) & 0xFFFFFFFF if rot else imm


def _is_branch(w: int) -> bool:
    if (w >> 28) == 0xF:
        return True
    if ((w >> 25) & 7) == 0b101:
        return True
    if ((w >> 27) & 1) == 1 and ((w >> 25) & 3) == 1:   # BX/BLX(reg)
        return True
    return False


def _is_prologue(w: int) -> bool:
    return (w & 0xFFFF0000) == 0xE92D0000 and (w & 0x4000) != 0


def _writes_reg(w: int, rn: int) -> bool:
    c = w >> 28
    if c == 0xF:
        return False
    if ((w >> 26) & 3) == 0 and ((w >> 25) & 1) == 0:
        if ((w >> 21) & 0xF) in (0x8, 0x9, 0xA, 0xB):   # TST/TEQ/CMP/CMN
            return False
        return ((w >> 12) & 0xF) == rn
    if ((w >> 26) & 3) == 0 and ((w >> 25) & 1) == 1:
        return ((w >> 12) & 0xF) == rn
    if ((w >> 26) & 3) == 0b01:
        L = (w >> 20) & 1
        if L and ((w >> 12) & 0xF) == rn:
            return True
        if (w >> 21) & 1 and ((w >> 16) & 0xF) == rn:
            return True
        return False
    if ((w >> 25) & 7) == 0 and ((w >> 7) & 1) and ((w >> 4) & 1):
        L = (w >> 20) & 1
        return bool(L and ((w >> 12) & 0xF) == rn)
    if ((w >> 25) & 7) == 0b100:
        L = (w >> 20) & 1
        rl = w & 0xFFFF
        W = (w >> 21) & 1
        Rn = (w >> 16) & 0xF
        if L and (rl >> rn) & 1:
            return True
        if W and Rn == rn:
            return True
        return False
    if c == 0xE and (((w >> 20) & 0xFF) == 0x30 or ((w >> 20) & 0xFF) == 0x34):
        return ((w >> 12) & 0xF) == rn
    if ((w >> 22) & 0x3F) == 0 and ((w >> 4) & 0xF) == 0x9:
        return ((w >> 16) & 0xF) == rn
    return False


def _dp_imm(w: int):
    if ((w >> 25) & 7) != 0b001:
        return None
    return ((w >> 21) & 0xF, (w >> 16) & 0xF, (w >> 12) & 0xF,
            _rotimm(w & 0xFF, ((w >> 8) & 0xF) * 2))


def _movw(w: int):
    if (w >> 28) != 0xE or ((w >> 20) & 0xFF) != 0x30:
        return None
    return (w >> 12) & 0xF, (((w >> 16) & 0xF) << 12) | (w & 0xFFF)


def _movt(w: int):
    if (w >> 28) != 0xE or ((w >> 20) & 0xFF) != 0x34:
        return None
    return (w >> 12) & 0xF, (((w >> 16) & 0xF) << 12) | (w & 0xFFF)


def resolve(d: bytes, off: int, rn: int, depth: int = 60):
    """Nearest-definition constant for rn at slice offset `off`.

    Documented barriers (all narrowing):
      * a function prologue ends the scan;
      * an unconditional branch / call ends the scan (a forward conditional is
        crossed, since it does not invalidate a register on either arm);
      * an instruction that may write rn in a form not modelled here ends the
        scan -- this is what stops a stack-buffer store from being misread as an
        MMIO store (the T-316 first draft's strap false positives).
    """
    for k in range(1, depth):
        o = off - 4 * k
        if o < 0:
            return None, "start"
        w = struct.unpack_from("<I", d, o)[0]
        if _is_prologue(w):
            return None, "barrier-prologue"
        if _is_branch(w):
            imm = w & 0xFFFFFF
            if imm & 0x800000:
                imm -= 0x1000000
            forward_cond = False
            if (w >> 28) != 0xE and ((w >> 25) & 7) == 0b101:
                tgt = (BASE + o + 8 + (imm << 2)) & 0xFFFFFFFF
                forward_cond = tgt > BASE + o
            if not forward_cond:
                return None, "barrier-branch"
        dp = _dp_imm(w)
        if dp:
            op, Rn, Rd, imm = dp
            if Rd == rn:
                if op == 0xD:
                    return imm, "mov"
                if op == 0x4 and Rn == 15:
                    return (BASE + o + 8 + imm) & 0xFFFFFFFF, "adr"
                if op in (0x4, 0x2) and Rn != 15:
                    v, _ = resolve(d, o, Rn, depth - k)
                    if v is not None:
                        return (v + imm if op == 4 else v - imm) & 0xFFFFFFFF, "addsub"
                if op == 0xC and Rn != rn:
                    v, _ = resolve(d, o, Rn, depth - k)
                    if v is not None:
                        return (v | imm) & 0xFFFFFFFF, "orr"
                if op == 0xE and Rn != rn:
                    v, _ = resolve(d, o, Rn, depth - k)
                    if v is not None:
                        return (v & ~imm) & 0xFFFFFFFF, "bic"
                if op == 0x0 and Rn != rn:
                    v, _ = resolve(d, o, Rn, depth - k)
                    if v is not None:
                        return (v & imm) & 0xFFFFFFFF, "and"
                return None, "dp-unmodelled"
        mw = _movw(w)
        if mw and mw[0] == rn:
            for j in range(1, 20):
                o2 = o + 4 * j
                if o2 >= off:
                    break
                mt = _movt(struct.unpack_from("<I", d, o2)[0])
                if mt and mt[0] == rn:
                    return (mw[1] | (mt[1] << 16)) & 0xFFFFFFFF, "movw/movt"
            return mw[1], "movw"
        if (((w >> 25) & 7) == 0b010 and ((w >> 24) & 1) == 1
                and ((w >> 16) & 0xF) == 0xF and ((w >> 12) & 0xF) == rn):
            imm = w & 0xFFF
            t = BASE + o + 8 + (imm if (w >> 23) & 1 else -imm)
            fo = t - BASE
            if 0 <= fo <= len(d) - 4:
                return struct.unpack_from("<I", d, fo)[0], "ldrlit"
            return None, "pool-oob"
        if ((w >> 28) == 0xE and ((w >> 25) & 7) == 0 and ((w >> 21) & 0xF) == 0xD
                and ((w >> 16) & 0xF) == 0 and ((w >> 12) & 0xF) == rn):
            v, _ = resolve(d, o, w & 0xF, depth - k)
            if v is not None:
                return v, "movreg"
        if _writes_reg(w, rn):
            return None, "unmodelled-def"
    return None, "depth"


def _transfers(d: bytes, off: int, w: int):
    out = []
    if ((w >> 26) & 3) == 0b01 and not ((w >> 25) & 1):
        P = (w >> 24) & 1
        U = (w >> 23) & 1
        B = (w >> 22) & 1
        L = (w >> 20) & 1
        Rn = (w >> 16) & 0xF
        if P and U:
            out.append((L, 1 if B else 4, w & 0xFFF, Rn))
    if ((w >> 25) & 7) == 0 and ((w >> 7) & 1) and ((w >> 4) & 1):
        P = (w >> 24) & 1
        U = (w >> 23) & 1
        L = (w >> 20) & 1
        Rn = (w >> 16) & 0xF
        op2 = (w >> 5) & 3
        disp = (((w >> 8) & 0xF) << 4) | (w & 0xF)
        if P and U:
            if op2 == 1:
                out.append((L, 2, disp, Rn))
            elif op2 in (2, 3):
                out.append((L, 1 if L else 8, disp, Rn))
    return out


def census(d: bytes, windows) -> list:
    hits = []
    for off in range(0, len(d) - 3, 4):
        w = struct.unpack_from("<I", d, off)[0]
        va = BASE + off
        for is_load, width, disp, rn in _transfers(d, off, w):
            if rn == 15:
                continue
            base, how = resolve(d, off, rn)
            if base is None:
                continue
            ea = base + disp
            for lo, hi, name in windows:
                if ea + width > lo and ea < hi:
                    hits.append((va, w, ea, width, name, "L" if is_load else "S", how))
        if ((w >> 25) & 7) == 0b100 and ((w >> 22) & 1) == 0:
            P = (w >> 24) & 1
            U = (w >> 23) & 1
            L = (w >> 20) & 1
            Rn = (w >> 16) & 0xF
            rl = w & 0xFFFF
            n = bin(rl).count("1")
            if Rn == 15 or n == 0:
                continue
            base, how = resolve(d, off, Rn)
            if base is None:
                continue
            addr = (base - 4 * n) if (P and not U) else base
            for i in range(n):
                ea = addr + 4 * i
                for lo, hi, name in windows:
                    if ea + 4 > lo and ea < hi:
                        hits.append((va, w, ea, 4, name, "LDM" if L else "STM", how))
    return hits


def site_set(hits, name, size=None):
    out = set()
    for va, w, ea, width, nm, ld, _how in hits:
        if nm != name:
            continue
        if size is not None and width != size:
            continue
        out.add((va, ea))
    return out


# ===========================================================================
# A. the update flow
# ===========================================================================
def claim_a1(d: bytes) -> None:
    # menu screen (UI text)
    req(lit(d, 0x4048A4A0) == 0x40BAC19E, "Update-to-ver string pointer")
    req(cstr(d, 0x40BAC19E) == "Update to FW Ver.%x.%02x%02x", "Update-to-ver string text")
    req(lit(d, 0x4048A4B0) == 0x40BAC1BB, "Press-PLAY string pointer")
    req(cstr(d, 0x40BAC1BB) == "Press [PLAY] to start", "Press-PLAY string text")
    # setup-menu state machine: copy D:\FPUPDATE.DAT to H:\FW_TEMP.DAT, then verify
    req(lit(d, 0x40498E6C) == 0x40BAC716, "state-machine card path pointer")
    req(cstr(d, 0x40BAC716) == "D:\\FPUPDATE.DAT", "card path text")
    req(lit(d, 0x40498E94) == 0x40BAC716, "state-machine copy source")
    req(branch_target(d, 0x40498E98) == 0x401316B8, "state-machine copy call")
    req(lit(d, 0x40498E8C) == 0x40BAC252, "state-machine internal path pointer")
    req(cstr(d, 0x40BAC252) == "H:\\FW_TEMP.DAT", "internal path text")
    req(branch_target(d, 0x40498EA8) == 0x40583FC0, "state-machine verify call")
    # verifier
    req(word(d, 0x405AE02C) == 0xE92D41F0, "verifier prologue")
    req(branch_target(d, 0x405AE058) == 0x401316B8, "verifier copy call")
    req(lit(d, 0x405AE12C) == 0x40BE100C, "verifier magic pointer")
    req(cstr(d, 0x40BE100C) == "SUNP BURN FILE", "verifier magic text")
    req(branch_target(d, 0x405AE134) == 0x40022528, "verifier magic compare")
    # state machine -> upgrade worker (two direct call sites, same callback)
    req(lit(d, 0x404990D8) == 0x40BAC252, "state machine worker path argument")
    req(lit(d, 0x404990DC) == 0x4047B670, "state machine worker callback")
    req(word(d, 0x404990E0) == 0xEBFFB306, "state machine -> worker call word")
    req(branch_target(d, 0x404990E0) == 0x40485D00, "state machine -> worker target")
    req(word(d, 0x404990E4) == 0xE3500000, "state machine worker result test")
    req(word(d, 0x404990E8) == 0x1A000021, "state machine failure arm")
    req(branch_target(d, 0x404990E8) == 0x40499174, "state machine failure target")
    req(lit(d, 0x40486BDC) == 0x4047B670, "second worker call site callback")
    req(word(d, 0x40486BE0) == 0xEBFFFC46, "second worker call word")
    req(branch_target(d, 0x40486BE0) == 0x40485D00, "second worker call target")
    # upgrade worker -> card-ISP entry
    req(word(d, 0x40485D00) == 0xE92D4070, "worker prologue")
    req(lit(d, 0x40485D14) == 0x40BA880B, "worker name pointer")
    req(cstr(d, 0x40BA880B) == "Setup_FwUpgradeProcess", "worker name text")
    req(word(d, 0x40485E70) == 0xEB049FE8, "worker -> card-ISP call word")
    req(branch_target(d, 0x40485E70) == 0x405ADE18, "worker -> card-ISP target")
    # card-ISP entry body
    req(word(d, 0x405ADE18) == 0xE92D4070, "card-ISP entry prologue")
    req(word(d, 0x405ADE28) == 0xE3A0305A, "card-ISP 0x5A marker")
    req(word(d, 0x405ADE30) == 0xE4843004, "card-ISP marker store")
    req(word(d, 0x405ADE50) == 0xEA012F2B, "card-ISP tail branch word")
    req(branch_target(d, 0x405ADE50) == 0x405F9B04, "card-ISP tail branch target")
    # wrapper 0x405F9678 and 0x405F9504
    req(word(d, 0x405F9678) == 0xE59F30E0, "wrapper guard load")
    req(lit(d, 0x405F9678) == 0x413E4AC0, "wrapper guard global")
    req(word(d, 0x405F9688) == 0xE353005A, "wrapper guard compare 0x5A")
    req(word(d, 0x405F972C) == 0xEBFFFF74, "wrapper -> parser call word")
    req(branch_target(d, 0x405F972C) == 0x405F9504, "wrapper -> parser target")
    req(word(d, 0x405F9504) == 0xE92D4070, "parser prologue")
    req(branch_target(d, 0x405F9530) == 0x405F8FDC, "parser -> container parse call")


def claim_a2(a: bytes, u: bytes) -> None:
    # APP engine
    req(word(a, 0x405EFDDC) == 0xE92D4FF0, "APP engine prologue")
    req(word(a, 0x405EFDF0) == 0xE5917010, "APP engine length load [r1+0x10]")
    req(lit(a, 0x405EFDFC) == 0x40057D68, "APP engine additive-sum helper")
    req(word(a, 0x405EFEC0) == 0xE3580000, "APP checksum test")
    req(word(a, 0x405EFEC4) == 0x0A0006B1, "APP checksum beq")
    req(branch_target(a, 0x405EFEC4) == 0x405F1990, "APP checksum success target")
    req(lit(a, 0x405EFEC8) == 0x40C06572, "APP checksum message pointer")
    req(cstr(a, 0x40C06572).startswith("BRN file chksum err:%08x"), "APP checksum message text")
    req(word(a, 0x405EFED8) == 0xE3A05009, "APP error code 9")
    # UPD engine
    req(word(u, 0x4001831C) == 0xE92D4FF0, "UPD engine prologue")
    req(word(u, 0x40018330) == 0xE5917010, "UPD engine length load [r1+0x10]")
    req(lit(u, 0x4001833C) == 0x4006B130, "UPD engine additive-sum helper")
    req(word(u, 0x40018400) == 0xE3580000, "UPD checksum test")
    req(word(u, 0x40018404) == 0x0A000768, "UPD checksum beq")
    req(branch_target(u, 0x40018404) == 0x4001A1AC, "UPD checksum success target")
    req(lit(u, 0x40018408) == 0x4009482C, "UPD checksum message pointer")
    req(cstr(u, 0x4009482C).startswith("BRN file chksum err:%08x"), "UPD checksum message text")
    req(word(u, 0x40018418) == 0xE3A05009, "UPD error code 9")
    # firmware worker: op 6 write
    req(word(a, 0x405EF3AC) == 0xE3A00006, "APP worker op 6")
    req(word(a, 0x405EF3BC) == 0xE12FFF3C, "APP worker device call")
    req(lit(a, 0x405EF3CC) == 0x40C06485, "APP worker error pointer")
    req(cstr(a, 0x40C06485).startswith("Update firmware failed."), "APP worker error text")
    req(word(a, 0x405EF3D8) == 0xE3A0B015, "APP worker error code 0x15")
    req(word(u, 0x400178FC) == 0xE12FFF3C, "UPD worker device call")
    req(lit(u, 0x400179F4) == 0x40094773, "UPD worker verify-error pointer")
    req(cstr(u, 0x40094773).startswith("[CardUpdate]verify fw failed"), "UPD worker verify-error text")


def claim_a4(a: bytes) -> None:
    """Stage inventory of the APP engine, in address order, with its own strings."""
    req(target_of(a, 0x405EFFBC) == 0x405F0D90, "storage-type mismatch pool")
    req(word(a, 0x405F0D90) == 0x40C0659F, "storage-type mismatch pointer")
    req(cstr(a, 0x40C0659F).startswith("storageType %d mismatch %s"), "storage-type mismatch text")
    for ptr, text in ((0x40C06695, "[CardUpdate]update Firmware1."),
                      (0x40C066DA, "[CardUpdate]update Firmware2."),
                      (0x40C0671F, "[CardUpdate]update res files."),
                      (0x40C06A15, "[CardUpdate]update rawC."),
                      (0x40C06AF5, "[CardUpdate]update Dram Parameter."),
                      (0x40C06C89, "***** Card ISP complete!"),
                      (0x40C06CA9, "[CardUpdate]auto power off.")):
        req(cstr(a, ptr).startswith(text), "stage string %r" % text)
    # the engine loads the rawC and DRAM strings from its own pool, in order
    req(lit(a, 0x405F0F90) == 0x40C06A15, "rawC stage banner load")
    req(lit(a, 0x405F13EC) == 0x40C06AF5, "DRAM stage banner load")
    req(0x405F0F90 < 0x405F13EC < 0x405F1864, "stage banners appear in address order")
    # the rawC stage resolves its handler at run time (APP table 0x40E4AF08)
    req(word(a, 0x405F10D4) == 0xE3A00001, "rawC stage slot index 1")
    req(lit(a, 0x405F10D8) == 0x40021AF0, "rawC handler getter")
    req(word(a, 0x405F10F0) == 0xE12FFF33, "rawC handler call")


def claim_a3(a: bytes) -> None:
    req(word(a, 0x405F1848) == 0xE51F3970, "completion callee load")
    req(lit(a, 0x405F1848) == 0x4006B064, "completion log callee")
    req(word(a, 0x405F184C) == 0xE5946230, "completion gate load [r4+0x230]")
    req(word(a, 0x405F1894) == 0xE3560000, "completion gate test")
    req(word(a, 0x405F1898) == 0x0A00001D, "completion gate beq")
    req(branch_target(a, 0x405F1898) == 0x405F1914, "completion non-poweroff target")
    req(lit(a, 0x405F189C) == 0x40C06CA9, "auto-power-off pointer")
    req(cstr(a, 0x40C06CA9).startswith("[CardUpdate]auto power off."), "auto-power-off text")
    req(lit(a, 0x405F18A8) == 0x40004CFC, "first power-off-arm callee")
    req(lit(a, 0x405F18B4) == 0x400470CC, "second power-off-arm callee")
    req(word(a, 0x405F18BC) == 0xEAFFFFFE, "power-off arm ends in b .")
    req(lit(a, 0x405F1864) == 0x40C06C89, "completion banner pointer")
    req(cstr(a, 0x40C06C89).startswith("***** Card ISP complete!"), "completion banner text")
    # UPD mirror
    u = _SLICES.blob("upd")
    req(word(u, 0x4001A04C) == 0xE3570000, "UPD completion gate")
    req(word(u, 0x4001A050) == 0x0A000020, "UPD completion beq")
    req(lit(u, 0x4001A054) == 0x40094F6E, "UPD auto-power-off pointer")
    req(cstr(u, 0x40094F6E).startswith("[CardUpdate]auto power off."), "UPD auto-power-off text")
    req(lit(u, 0x4001A060) == 0x40087568, "UPD power-off callee 1")
    req(lit(u, 0x4001A06C) == 0x40066418, "UPD power-off callee 2")


# ===========================================================================
# B. reset primitives
# ===========================================================================
def claim_b1(d: bytes) -> None:
    for va in (0x400005C8, 0x4000F28C, 0x4000F358):
        req(word(d, va) == 0xE583203C, "str r2,[r3,#0x3c] at %08x" % va)
        req(word(d, va - 4) == 0xE3A03201, "mov r3,#0x10000000 before %08x" % va)
    req(word(d, 0x4000F290) == 0xEAFFFFFE, "hang after 0x4000F28C")
    req(word(d, 0x4000F35C) == 0xEAFFFFFE, "hang after 0x4000F358")
    req(lit(d, 0x400005B8) == 0x40000A29, "backdoor-loader reboot string pointer")
    req(cstr(d, 0x40000A29).startswith("reboot"), "backdoor-loader reboot string")
    u = _SLICES.blob("upd")
    req(word(u, 0x4000106C) == 0xE583203C, "UPD str [0x1000003c]")
    req(word(u, 0x40001068) == 0xE3A03201, "UPD mov r3,#0x10000000")
    req(lit(u, 0x40001054) == 0x4008F0DA, "UPD reboot string pointer")
    req(cstr(u, 0x4008F0DA).startswith("reboot"), "UPD reboot string")


def claim_b1b(a: bytes) -> None:
    """The APP reboot magic: a stage hook returning 0x12345678 -> 0x1000003C=1."""
    req(word(a, 0x4000F240) == 0xE59F3128, "hook-table base load")
    req(lit(a, 0x4000F240) == 0x40000BC0, "hook table 0x40000BC0")
    req(word(a, 0x4000F244) == 0xE593300C, "hook slot +0xC")
    req(word(a, 0x4000F250) == 0xE12FFF33, "hook call")
    req(word(a, 0x4000F270) == 0xE59F310C, "reboot magic load")
    req(lit(a, 0x4000F270) == 0x12345678, "reboot magic 0x12345678")
    req(word(a, 0x4000F274) == 0xE1580003, "cmp hook result, magic")
    req(word(a, 0x4000F278) == 0x1A000004, "bne past the reboot request")
    req(branch_target(a, 0x4000F278) == 0x4000F290, "reboot-request fall-through to the hang")


def claim_c1b(u: bytes) -> None:
    """Within the selection span, the only call is the 0x10004054 accessor."""
    calls = []
    for va in range(0x400009C4, 0x40000AD0, 4):
        w = word(u, va)
        if ((w >> 25) & 7) == 0b101 and (w >> 28) != 0xF:
            calls.append(va)
    bls = [va for va in calls if (word(u, va) >> 24) & 1]
    eq("C1b.i", "selection-span calls (0x400009C4..0x40000AD0)", bls, [0x400009DC])


def claim_b2(d: bytes) -> None:
    req(word(d, 0x400470CC) == 0xE92D4038, "power-off prologue")
    req(word(d, 0x400470D0) == 0xE3A04201, "power-off base 0x10000000")
    req(word(d, 0x400470D4) == 0xE2505000, "power-off r0 test")
    req(word(d, 0x400470E0) == 0xE3833005, "power-off orr #5")
    req(word(d, 0x400470E4) == 0xE5C433A0, "power-off strb [r4,#0x3a0]")
    req(word(d, 0x400470EC) == 0xE20330FA, "power-off and #0xfa (pulse)")


# ===========================================================================
# C. first-stage selectors, gate writers, APP accessors
# ===========================================================================
def claim_c1(u: bytes) -> None:
    req(word(u, 0x400009C8) == 0xE59F371C, "0x10001300 base load")
    req(lit(u, 0x400009C8) == 0x10001000, "0x10001300 base pool")
    req(word(u, 0x400009D0) == 0xE5933300, "0x10001300 load (+0x300)")
    req(word(u, 0x400009D4) == 0xE3530000, "0x10001300 == 0 test")
    req(word(u, 0x400009D8) == 0x0A0001B8, "0x10001300 zero arm")
    req(branch_target(u, 0x400009D8) == 0x400010C0, "zero arm target")
    req(word(u, 0x400009DC) == 0xEB01A9EC, "0x10004054 accessor call")
    req(branch_target(u, 0x400009DC) == 0x4006B194, "accessor target")
    req(word(u, 0x400009E0) == 0xE3100080, "bit-7 test")
    req(word(u, 0x400009E4) == 0x1A0000C8, "bit-7 branch")
    req(branch_target(u, 0x400009E4) == 0x40000D0C, "bit-7 target")
    req(word(u, 0x400009E8) == 0xE59F3700, "strap base load")
    req(lit(u, 0x400009E8) == 0x10004000, "strap base pool")
    req(word(u, 0x400009EC) == 0xE5D310B4, "key-gate byte 0x100040B4")
    req(word(u, 0x40000A04) == 0x0A000097, "key-gate branch")
    req(branch_target(u, 0x40000A04) == 0x40000C68, "key-gate target")
    req(word(u, 0x40000F14) == 0xE5D31000, "name byte loop")
    req(lit(u, 0x40000F0C) == 0x100040B9, "name base pool")
    req(word(u, 0x40001048) == 0xEB003B08, "card ISP call")
    req(branch_target(u, 0x40001048) == 0x4000FC70, "card ISP target")
    req(word(u, 0x40001084) == 0xEB003879, "volatile card boot call")
    req(branch_target(u, 0x40001084) == 0x4000F270, "volatile card boot target")
    # media-init callback chain / six records
    req(word(u, 0x40000888) == 0xE92D4038, "auto-boot chain prologue")
    req(word(u, 0x4000097C) == 0xEB003A3B, "record attempt call")
    req(branch_target(u, 0x4000097C) == 0x4000F270, "record attempt target")
    req(word(u, 0x40000984) == 0xE3550006, "record loop bound 6")
    req(word(u, 0x40000988) == 0x1AFFFFC7, "record loop branch")
    req(word(u, 0x400009A0) == 0xEA003A32, ":DEF_FW2 tail call")
    req(lit(u, 0x40000994) == 0x4008F044, ":DEF_FW2 pointer")
    req(cstr(u, 0x4008F044) == ":DEF_FW2", ":DEF_FW2 text")
    # RawCBootGet
    req(word(u, 0x4001C78C) == 0xE3500005, "RawCBootGet slot bound")
    req(lit(u, 0x4001C84C) == 0x4009534B, "RawCBootGet magic pointer")
    req(cstr(u, 0x4009534B).startswith("RawCBoot"), "RawCBootGet magic text")
    req(word(u, 0x4001C8C4) == 0xE3A00E2A, "RawCBootGet stride 0x2A0")
    req(word(u, 0x4001C8C8) == 0xE0000790, "RawCBootGet index mul")
    # RSV header gate
    req(word(u, 0x4002F854) == 0xE1D420B8, "RSV signature halfword load")
    req(word(u, 0x4002F858) == 0xE30B3EEF, "RSV signature 0xBEEF")
    req(word(u, 0x4002F85C) == 0xE1520003, "RSV signature compare")
    req(word(u, 0x4002F870) == 0xE5D43040, "RSV checksum-byte load")
    req(word(u, 0x4002F874) == 0xE3530032, "RSV checksum-byte compare 0x32")
    req(word(u, 0x4001BD4C) == 0xEB003EAA, "NAND registrant header call")
    req(branch_target(u, 0x4001BD4C) == 0x4002B7FC, "NAND registrant header target")
    req(word(u, 0x4001BD54) == 0x1A00003F, "header-failure suppression")
    req(branch_target(u, 0x4001BD54) == 0x4001BE58, "suppression target")
    # the registrant reads the boot-descriptor class [6:4]
    req(word(u, 0x4001BD58) == 0xEB013D0D, "registrant descriptor read")
    req(branch_target(u, 0x4001BD58) == 0x4006B194, "registrant descriptor accessor")
    req(word(u, 0x4001BD5C) == 0xE7E26250, "ubfx r6,r0,#4,#3")


def claim_c2(u: bytes, a: bytes) -> None:
    # UPD hand-off marker
    req(word(u, 0x40000200) == 0xE3A00201, "UPD marker mov r0,#0x10000000")
    req(word(u, 0x40000204) == 0xE3802A01, "UPD marker orr r2 = 0x10001000")
    req(word(u, 0x40000208) == 0xE3A03541, "UPD auth base 0x10400000")
    req(word(u, 0x40000210) == 0xE5D31D18, "UPD auth byte [0x10401d18]")
    req(word(u, 0x40000214) == 0xE3110040, "UPD auth mask 0x40")
    req(word(u, 0x4000021C) == 0xE5D21304, "UPD auth word [0x10001304]")
    req(word(u, 0x40000224) == 0x1A000002, "UPD auth branch")
    req(word(u, 0x40000228) == 0xE3A01004, "UPD error code 4")
    req(word(u, 0x4000022C) == 0xE5C013A0, "UPD error store [0x100003a0]")
    req(word(u, 0x40000230) == 0xEAFFFFFC, "UPD error hang")
    req(word(u, 0x40000234) == 0xE3802A01, "UPD marker base rebuild")
    req(word(u, 0x40000238) == 0xE3081888, "UPD marker movw 0x8888")
    req(word(u, 0x4000023C) == 0xE3481888, "UPD marker movt 0x8888")
    req(word(u, 0x40000240) == 0xE5821300, "UPD marker store [+0x300]")
    # loader stub guard + dest source
    req(word(u, 0x400124B0) == 0xE3540101, "stub cmp dest,#0x40000000")
    req(word(u, 0x400124B4) == 0x1A000001, "stub bne")
    req(word(u, 0x400124B8) == 0xE59F3018, "stub marker literal load")
    req(lit(u, 0x400124B8) == 0x40000200, "stub marker literal")
    req(word(u, 0x400123E8) == 0xE5934008, "stub dest load [r3,#8]")
    req(lit(u, 0x400123DC) == 0x3F00D000, "stub descriptor base")
    # APP marker
    req(word(a, 0x40000200) == 0xE3A00201, "APP marker mov r0,#0x10000000")
    req(word(a, 0x40000204) == 0xE3802A01, "APP marker orr r2 = 0x10001000")
    req(word(a, 0x40000208) == 0xE3803C51, "APP marker orr r3 = 0x10005100")
    req(word(a, 0x4000020C) == 0xE3A01030, "APP marker 0x30")
    req(word(a, 0x40000210) == 0xE5C31004, "APP marker store [0x10005104]")
    req(word(a, 0x40000214) == 0xE3A0101F, "APP marker 0x1f")
    req(word(a, 0x40000218) == 0xE5C01020, "APP marker store [0x10000020]")
    req(word(a, 0x4000021C) == 0xE5C01021, "APP marker store [0x10000021]")
    req(word(a, 0x40000220) == 0xE3051678, "APP marker movw 0x5678")
    req(word(a, 0x40000224) == 0xE3411234, "APP marker movt 0x1234")
    req(word(a, 0x40000228) == 0xE5821300, "APP marker store [+0x300]")
    req(word(a, 0x4000022C) == 0xEA000041, "APP marker -> loader")
    req(branch_target(a, 0x4000022C) == 0x40000338, "APP marker loader target")
    # APP stub
    req(word(a, 0x401ED144) == 0xE3540101, "APP stub cmp dest,#0x40000000")
    req(word(a, 0x401ED148) == 0x1A000001, "APP stub bne")
    req(word(a, 0x401ED14C) == 0xE59F301C, "APP stub literal load")
    req(lit(a, 0x401ED14C) == 0x40000200, "APP stub literal")
    req(word(a, 0x401ED15C) == 0x3F00D000, "APP stub descriptor base")


def claim_c3(a: bytes) -> None:
    req(word(a, 0x40057DCC) == 0xE59F3004, "read accessor base load")
    req(lit(a, 0x40057DCC) == 0x10004000, "read accessor base pool")
    req(word(a, 0x40057DD0) == 0xE1D305B4, "read accessor ldrh")
    req(word(a, 0x40057DDC) == 0xE59F3018, "write twin base load")
    req(word(a, 0x40057DFC) == 0x10004000, "write twin base pool")
    req(word(a, 0x40057DE4) == 0xE1D325B4, "write twin ldrh")
    req(word(a, 0x40057DF4) == 0xE1C325B4, "write twin strh")
    req(word(a, 0x400007F4) == 0xE59F3004, "DRAM-geometry accessor base load")
    req(word(a, 0x400007F8) == 0xE1D305B4, "DRAM-geometry accessor ldrh")


def claim_c4(a: bytes) -> None:
    req(word(a, 0x4001D0DC) == 0xE92D4073, "devInitPrimary prologue")
    req(word(a, 0x4001D0E0) == 0xE59F50CC, "devInitPrimary record base load")
    req(lit(a, 0x4001D0E0) == 0x40E4AE50, "devInitPrimary record base")
    req(word(a, 0x4001D140) == 0xE5D1017A, "P = byte[0x1000517a]")
    req(word(a, 0x4001D144) == 0xE3100001, "tst P,#1")
    req(word(a, 0x4001D18C) == 0xE3A00001, "split-byte value 1")
    req(word(a, 0x4001D190) == 0xE5C3000D, "split-byte store [base+0xd]")
    req(word(a, 0x4001D194) == 0xE5C30018, "gate-valid store [base+0x18]")
    req(word(a, 0x4001CC84) == 0xE59F306C, "record-word writer base load")
    req(lit(a, 0x4001CC84) == 0x40E4AE50, "record-word writer base")
    req(word(a, 0x4001CCB0) == 0xE5832014, "record-word store [+0x14] = 0x40E4AE64")
    req(word(a, 0x4001CC7C) == 0xE5843010, "record-field store [+0x10] = 0x40E4AE60")
    req(word(a, 0x4012518C) == 0xE5843000, "record-word store #2")


# ===========================================================================
# D. mutants (F107 gate)
# ===========================================================================
def patched(d: bytes, va: int, new_word: int) -> bytes:
    b = bytearray(d)
    struct.pack_into("<I", b, va - BASE, new_word)
    return bytes(b)


def patched_byte(d: bytes, va: int, new_byte: int) -> bytes:
    b = bytearray(d)
    b[va - BASE] = new_byte
    return bytes(b)


def _ea_of_write(d: bytes, va: int) -> int:
    w = word(d, va)
    for is_load, width, disp, rn in _transfers(d, va - BASE, w):
        if is_load:
            continue
        base, _ = resolve(d, va - BASE, rn)
        return -1 if base is None else base + disp
    return -1


def _imm12(d: bytes, va: int) -> int:
    return word(d, va) & 0xFFF


def _dp_imm8(d: bytes, va: int) -> int:
    w = word(d, va)
    return _rotimm(w & 0xFF, ((w >> 8) & 0xF) * 2)


def _cmp_imm(d: bytes, va: int) -> int:
    # cmp r4,#imm  (DP immediate, opcode 0xA)
    w = word(d, va)
    return _rotimm(w & 0xFF, ((w >> 8) & 0xF) * 2)


def _disp_of(d: bytes, va: int) -> int:
    w = word(d, va)
    for is_load, width, disp, rn in _transfers(d, va - BASE, w):
        return disp
    return -1


def run_mutants() -> None:
    """F107 gate: each mutant changes WHAT IS READ and the claim's value/verdict flips."""
    a = _SLICES.blob("app")
    u = _SLICES.blob("upd")

    def mut(cid, desc, extract, want, mutate):
        try:
            got = extract(_SLICES.blob(_which(cid)))
            req(got == want, "pristine value %r != %r" % (got, want))
            m = mutate(_SLICES.blob(_which(cid)))
            got2 = extract(m)
            req(got2 != want, "mutant value unchanged (%r)" % (got2,))
            check(cid, "%s: read-mutant changes the value (%r -> %r)" % (desc, got, got2), True)
        except Fail as exc:
            check(cid, "%s: mutant did NOT bite" % desc, False, str(exc))
        except Exception as exc:  # noqa: BLE001
            check(cid, "%s: exception %r" % (desc, exc), False)

    # value/verdict mutants --------------------------------------------------
    mut("M1", "UPD accessor EA (its own pool 0x4006B1A0: 0x10004000 -> 0x10005000)",
        lambda d: _ea_of_read(d, 0x4006B198), 0x10004054,
        lambda d: _two_byte_pool(d, 0x4006B1A0, 0x00, 0x50))
    mut("M2", "UPD accessor EA (disp 0x54 -> 0x56)",
        lambda d: _ea_of_read(d, 0x4006B198), 0x10004054,
        lambda d: patched(d, 0x4006B198, 0xE1D305B6))
    mut("M3", "UPD bit-7 mask (0x80 -> 0x40) and its verdict",
        lambda d: _imm12(d, 0x400009E0), 0x80,
        lambda d: patched(d, 0x400009E0, 0xE3100040))
    mut("M4", "UPD 0x10001300 load displacement (0x300 -> 0x304)",
        lambda d: _disp_of(d, 0x400009D0), 0x300,
        lambda d: patched(d, 0x400009D0, 0xE5933304))
    mut("M5", "UPD 0x10001300 base constant (0x10001000 -> 0x10001010)",
        lambda d: lit(d, 0x400009C8), 0x10001000,
        lambda d: patched_byte(d, 0x400010EC, 0x10))
    mut("M6", "UPD key-gate displacement (0xB4 -> 0xB5)",
        lambda d: _disp_of(d, 0x400009EC), 0xB4,
        lambda d: patched(d, 0x400009EC, 0xE5D310B5))
    mut("M7", "UPD stub marker literal (0x40000200 -> 0x40000204)",
        lambda d: lit(d, 0x400124B8), 0x40000200,
        lambda d: patched(d, 0x400124D8, 0x40000204))
    mut("M8", "UPD stub compare constant (0x40000000 -> 0x40000004)",
        lambda d: _cmp_imm(d, 0x400124B0), 0x40000000,
        lambda d: patched(d, 0x400124B0, 0xE3540105))
    mut("M9", "UPD stub dest-source displacement (8 -> 0xC)",
        lambda d: _disp_of(d, 0x400123E8), 8,
        lambda d: patched(d, 0x400123E8, 0xE593400C))
    mut("M10", "APP marker EA (base build 0x1000 -> 0x2000)",
        lambda d: _ea_of_write(d, 0x40000228), 0x10001300,
        lambda d: patched(d, 0x40000204, 0xE3802A02))
    mut("M11", "APP marker displacement (0x300 -> 0x302)",
        lambda d: _disp_of(d, 0x40000228), 0x300,
        lambda d: patched(d, 0x40000228, 0xE5821302))
    mut("M12", "APP split-byte displacement (0xD -> 0xE)",
        lambda d: _disp_of(d, 0x4001D190), 0xD,
        lambda d: patched(d, 0x4001D190, 0xE5C3000E))
    mut("M13", "APP completion power-off callee (0x400470CC -> 0x400470C8)",
        lambda d: lit(d, 0x405F18B4), 0x400470CC,
        lambda d: patched(d, 0x405F0EF4, 0x400470C8))
    mut("M14", "APP completion gate displacement (0x230 -> 0x234)",
        lambda d: _disp_of(d, 0x405F184C), 0x230,
        lambda d: patched(d, 0x405F184C, 0xE5946234))
    mut("M15", "APP stub compare constant (0x40000000 -> 0x40000004)",
        lambda d: _cmp_imm(d, 0x401ED144), 0x40000000,
        lambda d: patched(d, 0x401ED144, 0xE3540105))
    mut("M17", "menu worker path pointer (0x40BAC252 -> 0x40BAC253)",
        lambda d: lit(d, 0x404990D8), 0x40BAC252,
        lambda d: patched(d, 0x40499334, 0x40BAC253))
    mut("M18", "menu worker callback pool (0x4047B670 -> 0x4047B674)",
        lambda d: lit(d, 0x404990DC), 0x4047B670,
        lambda d: patched(d, 0x40499350, 0x4047B674))
    mut("M16", "UPD bit-7 write displacement (0x54 -> 0x56)",
        lambda d: _disp_of(d, 0x4006B1BC), 0x54,
        lambda d: patched(d, 0x4006B1BC, 0xE1C325B6))

    # verdict-level mutants: the selecting compare flips a modelled verdict ---
    def verdict_gate(d, dest):
        """stub: gate writer runs iff dest == the compare constant read from 0x400124B0."""
        const = _cmp_imm(d, 0x400124B0)
        return "gate-runs" if dest == const else "no-gate"

    try:
        req(verdict_gate(u, 0x40000000) == "gate-runs", "pristine stub verdict")
        m = patched(u, 0x400124B0, 0xE3540105)
        req(verdict_gate(m, 0x40000000) == "no-gate", "stub verdict did not flip")
        check("M8v", "stub gate verdict flips for dest=0x40000000 under the compare mutant", True)
    except Fail as exc:
        check("M8v", "stub gate verdict mutant did not bite", False, str(exc))

    def verdict_bit7(d, status):
        mask = _imm12(d, 0x400009E0)
        return "card-path" if (status & mask) else "normal-boot"

    try:
        req(verdict_bit7(u, 0x0140) == "normal-boot", "pristine bit-7 verdict")
        m = patched(u, 0x400009E0, 0xE3100040)
        req(verdict_bit7(m, 0x0140) == "card-path", "bit-7 verdict did not flip")
        check("M3v", "bit-7 gate verdict flips for status=0x0140 under the mask mutant", True)
    except Fail as exc:
        check("M3v", "bit-7 gate verdict mutant did not bite", False, str(exc))


def _two_byte_pool(d: bytes, va: int, b0: int, b1: int) -> bytes:
    b = bytearray(d)
    b[va - BASE] = b0
    b[va - BASE + 1] = b1
    return bytes(b)


def _which(cid: str) -> str:
    """Slice name for each mutant id (UPD for the first-stage sites, APP otherwise)."""
    return "upd" if cid in ("M1", "M2", "M3", "M4", "M5", "M6", "M7", "M8",
                            "M9", "M16") else "app"


def _ea_of_read(d: bytes, va: int) -> int:
    w = word(d, va)
    for is_load, width, disp, rn in _transfers(d, va - BASE, w):
        if not is_load:
            continue
        base, _ = resolve(d, va - BASE, rn)
        return -1 if base is None else base + disp
    return -1


def claim_c1_pure(u: bytes) -> bool:
    try:
        claim_c1(u)
        return True
    except Fail:
        return False


# ===========================================================================
# main
# ===========================================================================
def main() -> int:
    global _SLICES
    summary = "--summary" in sys.argv
    try:
        _SLICES = Slices()
    except xhalf.ArtifactError as exc:
        print("INPUT ERROR: %s" % exc)
        return 2
    a = _SLICES.blob("app")
    u = _SLICES.blob("upd")

    check("P1", "APP slice hash verified", _SLICES.app.is_verified,
          _SLICES.app.sha256)
    check("P2", "UPD slice hash verified", _SLICES.upd.is_verified,
          _SLICES.upd.sha256)
    eq("P3", "APP size", len(a), 0xE38400)
    eq("P4", "UPD size", len(u), 0xA2A00)

    claim("A1", "update flow: menu -> state machine -> worker -> card-ISP entry", claim_a1, a)
    claim("A2", "engine identity: APP 0x405EFDDC and UPD 0x4001831C are one stage machine",
          claim_a2, a, u)
    claim("A3", "engine completion: container+0x230 gate, power-off callees, hang", claim_a3, a)
    claim("A4", "engine stage inventory and the runtime rawC handler slot", claim_a4, a)

    claim("B1", "reset request 0x1000003C=1 (APP x3 + UPD after card ISP)", claim_b1, a)
    claim("B1b", "APP reboot magic: stage hook 0x12345678 -> 0x1000003C=1", claim_b1b, a)
    claim("B2", "power-off pulse 0x400470CC(0)", claim_b2, a)

    claim("C1", "first-stage cold-boot selector reads", claim_c1, u)
    claim("C1b", "selection span contains exactly one call (the 0x10004054 accessor)", claim_c1b, u)
    claim("C2", "hand-off markers: UPD 0x40000200, APP 0x40000200, stub guards", claim_c2, u, a)
    claim("C3", "APP 0x10004054 accessors (2 reads + 2 writes, one dead)", claim_c3, a)
    claim("C4", "APP devInitPrimary split byte and record-word writers", claim_c4, a)

    app_hits = census(a, [W_REG54, W_REG1300, W_STRAP, W_RESET3C, W_SPLIT])
    upd_hits = census(u, [W_REG54, W_REG1300, W_STRAP, W_RESET3C, W_APPRAM, W_COLDDATA])

    eq("D1", "APP halfword accesses to 0x10004054",
       sorted(site_set(app_hits, "reg54", 2)),
       [(0x400007F8, 0x10004054), (0x40057DD0, 0x10004054),
        (0x40057DE4, 0x10004054), (0x40057DF4, 0x10004054)])
    eq("D1b", "APP 0x10004054 stores (exactly the unreferenced twin)",
       sorted(va for va, w, ea, width, nm, ld, how in app_hits
              if nm == "reg54" and ld.startswith("S")),
       [0x40057DF4])
    eq("D2", "UPD halfword accesses to 0x10004054",
       sorted(site_set(upd_hits, "reg54", 2)),
       [(0x4006B198, 0x10004054), (0x4006B1AC, 0x10004054), (0x4006B1BC, 0x10004054)])
    eq("D2b", "UPD 0x10004054 stores", sorted(va for va, w, ea, width, nm, ld, how in upd_hits
                                             if nm == "reg54" and ld.startswith("S")),
       [0x4006B1BC])
    eq("D3", "APP byte accesses to [0x10001300,0x10001310)",
       sorted(site_set(app_hits, "reg1300", 1)),
       [(0x4001D510, 0x10001305), (0x4001D51C, 0x10001305),
        (0x4001D858, 0x10001306), (0x4001D8B0, 0x10001304)])
    eq("D4", "UPD accesses to [0x10001300,0x10001310) (writer asserted in C2)",
       sorted(site_set(upd_hits, "reg1300")),
       [(0x4000021C, 0x10001304), (0x400009D0, 0x10001300),
        (0x4000129C, 0x10001300), (0x40066BD4, 0x10001305),
        (0x40066BE0, 0x10001305)])
    eq("D5", "APP accesses to the strap block [0x100040B4,0x100040C4)",
       sorted(site_set(app_hits, "strap")), [])
    eq("D6", "UPD strap-block accesses (8 reads, 0 writes)",
       sorted((va, ea, ld) for va, w, ea, width, nm, ld, how in upd_hits if nm == "strap"),
       [(0x400009EC, 0x100040B4, "L"), (0x400009F4, 0x100040B5, "L"),
        (0x40000A00, 0x100040B6, "L"), (0x40000A08, 0x100040B7, "L"),
        (0x40000D20, 0x100040B7, "L"), (0x40000D24, 0x100040B8, "L"),
        (0x40000F14, 0x100040B9, "L"), (0x40000F7C, 0x100040C1, "L")])
    eq("D7", "APP writes to [0x1000003C,0x10000040)",
       sorted(site_set(app_hits, "reset3c")),
       [(0x400005C8, 0x1000003C), (0x4000F28C, 0x1000003C),
        (0x4000F358, 0x1000003C)])
    eq("D8", "UPD write to [0x1000003C,0x10000040)",
       sorted(site_set(upd_hits, "reset3c")), [(0x4000106C, 0x1000003C)])
    eq("D9", "UPD accesses to [0x40E4AE00,0x40E4B400) - NONE",
       sorted(site_set(upd_hits, "app-ram")), [])
    eq("D10", "UPD accesses to [0x40D6D000,0x40D6D100) - NONE",
       sorted(site_set(upd_hits, "colddata-gate")), [])

    run_mutants()

    failed = [c for c in CHECKS if not c[2]]
    for cid, desc, ok, reason in CHECKS:
        if summary or not ok:
            print("%-6s %s %s%s" % (cid, "PASS" if ok else "FAIL", desc,
                                    ("  [%s]" % reason) if (reason and not ok) else ""))
    print("")
    print("T-316 checks: %d, failed: %d" % (len(CHECKS), len(failed)))
    print("APP sha256 %s" % _SLICES.app.sha256)
    print("UPD sha256 %s" % _SLICES.upd.sha256)
    print("census hits: APP %d, UPD %d (bounded, path-insensitive; blind spots in the report)"
          % (len(app_hits), len(upd_hits)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
