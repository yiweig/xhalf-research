#!/usr/bin/env python3
"""Shared, fail-closed helpers for T-157 (boot-gate source).

All analysis runs against the hash-pinned 2.00 APP slice:
  firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin
  SHA-256 80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923

Nothing here writes to the firmware or the repository.  The module provides:
  * a verified slice loader (xhalf.load_slice already fails closed on size/hash),
  * explicit A32 field decoders for the instruction subset used by the gate,
  * a bounded constant-propagation census used to find loads/stores of one
    absolute data address (literal pool, MOVW/MOVT and same-block arithmetic),
  * a B/BL/BLX target census.

Decoders are intentionally narrow.  They raise DecodeError on any word they do
not fully understand, so a refusal is visible rather than silently wrong.
"""

from __future__ import annotations

import os
import struct
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_ANALYSIS = os.path.join(os.path.dirname(_HERE), "analysis")
if _ANALYSIS not in sys.path:
    sys.path.insert(0, _ANALYSIS)

import xhalf  # noqa: E402  (path set above)

VA_BASE = xhalf.VA_BASE
APP_SHA256 = xhalf.APP_SHA256
APP_SIZE = xhalf.APP_SIZE

# --- T-157 named addresses -------------------------------------------------
GATE_BYTE = 0x40E38074          # boot byte read by sysAppInit
GATE_BYTE_POOL_WRITER = 0x40003B54
GATE_BYTE_POOL_READER = 0x4000374C
BOOT_RECONF = 0x400037E8        # boot reconfiguration / queueing function
SYSAPPINIT = 0x40003498
APPINIT = 0x400F86F4
CMD_TASK_INIT = 0x401EFC90
GATE_EVALUATOR = 0x4001D0DC     # returns 0/1; writer's value source
GATE_MASK_BUILDER = 0x4001D89C
PARAM_BLOCK = 0x40E4AE50        # +0x14 = packed config word, +0x18 flag
MASK_GLOBAL = 0x40E4AEAC
USB_BLOCK = 0x10005000
USB_STATUS_17A = 0x1000517A
SYSCTRL_3A3 = 0x100003A3
BLK10001_1304 = 0x10001304
DDR_1D18 = 0x10401D18


class DecodeError(ValueError):
    pass


def load_slice():
    """Open and verify the APP slice; raises on any size/hash mismatch."""
    s = xhalf.load_slice("app")
    s.verify()
    if s.size != APP_SIZE or s.sha256 != APP_SHA256:
        raise RuntimeError("slice provenance mismatch after verify()")
    return s


def u32(s, va: int) -> int:
    return s.read_u32(s.va_to_off(va))


def u8(s, va: int) -> int:
    return s.read(s.va_to_off(va), 1)[0]


def imm12(word: int) -> int:
    """ARM modified immediate: imm8 rotated right by 2*rot."""
    imm8 = word & 0xFF
    rot = ((word >> 8) & 0xF) * 2
    if rot == 0:
        return imm8
    return ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF


def sign_extend(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def cond_of(word: int) -> int:
    return (word >> 28) & 0xF


def branch(word: int, va: int):
    """Return (kind, cond, target) for A32 B/BL/BLX(imm); else None."""
    if xhalf._is_blx_imm(word):
        return ("blx", 0xF, xhalf.branch_target(word, va))
    if xhalf._is_branch(word):
        kind = "bl" if (word >> 24) & 1 else "b"
        return (kind, cond_of(word), xhalf.branch_target(word, va))
    return None


def ldr_literal(s, word: int, va: int):
    """Return (rt, pool_va, pool_value) for an A32 LDR-literal word; else None."""
    fields = xhalf._ldr_literal_fields(word, va)
    if fields is None:
        return None
    rt, pool_va = fields
    off = pool_va - VA_BASE
    if off < 0 or off + 4 > s.size:
        raise DecodeError("literal pool 0x%X outside slice" % pool_va)
    return rt, pool_va, struct.unpack_from("<I", s.read(off, 4))[0]


def _single_transfer(word: int):
    """A32 single data transfer (immediate offset).

    Returns dict(op, cond, p, u, b, w, l, rn, rt, imm) or None.
    ``op`` is 'ldr'/'str' plus 'b' for byte and 'h' for halfword forms.
    """
    if cond_of(word) == 0xF:
        return None
    if ((word >> 26) & 0x3) != 0x1:
        return None
    if (word >> 25) & 0x1:          # register offset / media encodings
        return None
    p = (word >> 24) & 1
    u = (word >> 23) & 1
    b = (word >> 22) & 1
    w = (word >> 21) & 1
    l = (word >> 20) & 1
    rn = (word >> 16) & 0xF
    rt = (word >> 12) & 0xF
    imm = word & 0xFFF
    # halfword/signed forms also live in this space when bit 6=1, bit 5=0
    if not b and ((word >> 5) & 1) == 0 and ((word >> 6) & 1) == 1:
        op = ("ldrh" if l else "strh")
        size = 2
    else:
        op = ("ldr" if l else "str") + ("b" if b else "")
        size = 1 if b else 4
    return dict(op=op, cond=cond_of(word), p=p, u=u, b=b, w=w, l=l,
                rn=rn, rt=rt, imm=imm, size=size)


def dp_imm(word: int):
    """A32 data-processing immediate (AND/EOR/SUB/ADD/ORR/MOV/MVN/TST/CMP/...).

    Returns dict(op, s, rn, rd, imm) or None.  Only opcodes used by the gate
    function are named; any other opcode raises (visible refusal).
    """
    if cond_of(word) == 0xF:
        return None
    if ((word >> 26) & 0x3) != 0x0 or ((word >> 25) & 1) != 1:
        return None
    opcode = (word >> 21) & 0xF
    names = {0x0: "and", 0x2: "sub", 0x4: "add", 0x8: "tst",
             0xA: "cmp", 0xD: "mov", 0xF: "mvn"}
    if opcode not in names:
        raise DecodeError("unnamed DP-immediate opcode 0x%X at 0x%08X"
                          % (opcode, 0))
    return dict(op=names[opcode], s=(word >> 20) & 1,
                rn=(word >> 16) & 0xF, rd=(word >> 12) & 0xF,
                imm=imm12(word))


def mov_reg(word: int):
    """A32 MOV (register) with no shift: cond 000 1101 0000 Rd 0000 Rm."""
    if cond_of(word) == 0xF:
        return None
    if ((word >> 25) & 0x7) != 0 or ((word >> 21) & 0xF) != 0xD:
        return None
    if (word >> 20) & 1 or ((word >> 16) & 0xF) != 0 or ((word >> 4) & 0xFF) != 0:
        return None
    return dict(rd=(word >> 12) & 0xF, rm=word & 0xF)


def dp_reg(word: int):
    """A32 data-processing register, no shift, for the ops used by the gate.

    BX/BLX register and all unlisted opcodes return None so the caller's
    "unmodelled word" path stays visible.
    """
    if cond_of(word) == 0xF:
        return None
    if ((word >> 26) & 0x3) != 0 or ((word >> 25) & 1) != 0:
        return None
    if (word >> 4) & 0xFF:          # shift/rotate field must be zero here
        return None
    opcode = (word >> 21) & 0xF
    names = {0x0: "and", 0x2: "sub", 0x4: "add", 0x8: "tst",
             0xA: "cmp", 0xC: "orr", 0xD: "mov", 0xF: "mvn"}
    if opcode not in names:
        return None
    op = names[opcode]
    if op == "mov":
        # MOV register is handled by mov_reg (Rn field must be 0).
        return None
    return dict(op=op, s=(word >> 20) & 1,
                rn=(word >> 16) & 0xF, rd=(word >> 12) & 0xF,
                rm=word & 0xF)


def uxtb(word: int):
    """A32 UXTB Rd,Rm (rotate 0): 0110 1111 1111 Rm Rd 0000 0111 Rm."""
    if cond_of(word) == 0xF:
        return None
    if (word & 0x0FFF0FF0) != 0x06EF0070:
        return None
    return dict(rd=(word >> 12) & 0xF, rm=word & 0xF)


def ubfx(word: int):
    """A32 UBFX fields.

    The field layout below is *calibrated*, not quoted from the ARM ARM: it is
    checked against the committed vector 0xE7E20E54 = ``ubfx r0,r4,#0x1c,#3``
    (tests/t042-bytes.py) and against Capstone 5.0.7 for 0xE7E02052.
    It is used only to model the side-effect copy of 0x100003A3 bit 0; it does
    not feed the gate's return value.
    """
    if cond_of(word) == 0xF:
        return None
    if ((word >> 20) & 0xFF) != 0x7E:
        return None
    lsb = (word >> 7) & 0x1F
    widthm1 = (word >> 16) & 0xF
    rd = (word >> 12) & 0xF
    rn = word & 0xF
    if (word >> 4) & 1 != 1:
        return None
    return dict(rd=rd, rn=rn, lsb=lsb, width=widthm1 + 1)


def ubfx_selftest() -> None:
    """Calibrate the UBFX decoder against the committed test vector."""
    f = ubfx(0xE7E20E54)
    got = (f["rd"], f["rn"], f["lsb"], f["width"])
    if got != (0, 4, 0x1C, 3):
        raise DecodeError("UBFX decoder calibration failed: %r" % (got,))
    f = ubfx(0xE7E02052)
    got = (f["rd"], f["rn"], f["lsb"], f["width"])
    if got != (2, 2, 0, 1):
        raise DecodeError("UBFX decoder calibration failed: %r" % (got,))
    if ubfx(0xE1A01006) is not None:
        raise DecodeError("UBFX decoder accepted a MOV word")


def eval_cond(cond: int, flags: dict) -> bool:
    """Evaluate the condition codes used by the gate function."""
    z = flags["z"]
    c = flags["c"]
    if cond == 0xE:
        return True
    if cond == 0x0:
        return z
    if cond == 0x1:
        return not z
    if cond == 0x9:  # LS: C==0 or Z==1
        return (not c) or z
    if cond == 0x8:  # HI: C==1 and Z==0
        return c and not z
    if cond == 0x2:
        return c
    if cond == 0x3:
        return not c
    raise DecodeError("condition 0x%X not modelled" % cond)


# ---------------------------------------------------------------------------
# Bounded access census
# ---------------------------------------------------------------------------

def access_census(s, target: int, size: int = 1):
    """Find same-block constant-offset accesses covering ``[target,target+size)``.

    Method (deliberately bounded):
      * linearly walk aligned words; maintain a per-register constant map;
      * constants come from LDR-literal, MOV immediate, MOV register,
        ADD/SUB immediate and ADD/SUB register with a known constant;
      * a single data-transfer immediate-offset word is resolved when its base
        register has a known constant; the byte range is checked against the
        target (so a word store at target-2 is reported);
      * constants are invalidated at branches/PC writes and when a data-
        processing instruction writes the destination register.

    Not covered (documented blind spots): register-offset memory operands,
    computed bases not expressible as the above, DMA/device writes, and code
    outside this slice.  The linear walk does not follow the CFG, so stale
    constants can only add hits, never hide an otherwise-visible one.
    """
    blob = s.read(0, s.size)
    const: dict[int, int | None] = {}
    hits = []

    for i in range(0, len(blob) & ~3, 4):
        word = struct.unpack_from("<I", blob, i)[0]
        va = VA_BASE + i

        lit = xhalf._ldr_literal_fields(word, va)
        if lit is not None:
            rt, pool_va = lit
            off = pool_va - VA_BASE
            if 0 <= off + 4 <= len(blob):
                const[rt] = struct.unpack_from("<I", blob, off)[0]
            else:
                const.pop(rt, None)
            continue

        dp = None
        try:
            dp = dp_imm(word)
        except DecodeError:
            dp = None
        if dp is not None:
            if dp["op"] == "mov":
                const[dp["rd"]] = dp["imm"]
            elif dp["op"] in ("add", "sub") and dp["rn"] in const:
                base = const[dp["rn"]]
                if base is not None:
                    const[dp["rd"]] = ((base + dp["imm"]) if dp["op"] == "add"
                                       else (base - dp["imm"])) & 0xFFFFFFFF
                else:
                    const.pop(dp["rd"], None)
            elif dp["rd"] != 15:
                const.pop(dp["rd"], None)
            continue

        mr = mov_reg(word)
        if mr is not None:
            if mr["rm"] in const:
                const[mr["rd"]] = const[mr["rm"]]
            else:
                const.pop(mr["rd"], None)
            continue

        tr = _single_transfer(word)
        if tr is not None:
            base = const.get(tr["rn"])
            if base is not None:
                offv = tr["imm"] if tr["u"] else -tr["imm"]
                addr = (base + offv) & 0xFFFFFFFF
                if tr["w"]:
                    const[tr["rn"]] = addr
                if addr <= target < addr + tr["size"]:
                    hits.append(dict(va=va, word=word, op=tr["op"],
                                     is_load=bool(tr["l"]), size=tr["size"],
                                     addr=addr, base=base))
            if tr["l"]:
                const.pop(tr["rt"], None)
            continue

        br = branch(word, va)
        if br is not None:
            kind, cond, _target = br
            if kind in ("bl", "blx"):
                # A call may clobber the AAPCS caller-saved registers.
                for r in (0, 1, 2, 3, 12, 14):
                    const.pop(r, None)
            # B/conditional B: keep constants.  The linear walk does not follow
            # the CFG, so this deliberately over-approximates; false hits are
            # inspected manually and the store assertions are "no store found",
            # for which over-approximation is the safe direction.
            continue

        if (word & 0x0FFFFFFF) == 0x012FFF1E:      # bx lr
            const.clear()
            continue
        if ((word >> 16) & 0xFFFF) == 0xE8BD and (word & 0x8000):
            const.clear()                           # pop {..., pc}
            continue

        # Any remaining data-processing register op may write Rd.
        if ((word >> 26) & 0x3) == 0 and ((word >> 25) & 0x7) != 0:
            rd = (word >> 12) & 0xF
            if rd != 15:
                const.pop(rd, None)

    return hits


def branch_census(s, targets):
    """All aligned A32 B/BL/BLX(imm) words whose target is in ``targets``."""
    blob = s.read(0, s.size)
    wanted = set(targets)
    out = []
    for i in range(0, len(blob) & ~3, 4):
        word = struct.unpack_from("<I", blob, i)[0]
        va = VA_BASE + i
        if not (xhalf._is_branch(word) or xhalf._is_blx_imm(word)):
            continue
        target = xhalf.branch_target(word, va)
        if target in wanted:
            kind = ("blx" if xhalf._is_blx_imm(word)
                    else ("bl" if (word >> 24) & 1 else "b"))
            out.append(dict(va=va, word=word, kind=kind, target=target))
    return out


def movw_movt_refs(s, values):
    """All MOVW/MOVT adjacent pairs producing one of ``values`` (lexical)."""
    blob = s.read(0, s.size)
    wanted = set(values)
    out = []
    for i in range(0, len(blob) & ~3, 4):
        va = VA_BASE + i
        try:
            dw = s.decode_word(va)
        except Exception:
            continue
        if dw.kind == "movw" and dw.pair_va is not None and dw.pair_value in wanted:
            out.append(dict(va=va, rd=dw.rd, value=dw.pair_value))
    return out


def check(name: str, ok: bool, detail: str = ""):
    """Record one check; returns ok so callers can accumulate failures."""
    print(("PASS  " if ok else "FAIL  ") + name + (("  [" + detail + "]") if detail else ""))
    return ok
