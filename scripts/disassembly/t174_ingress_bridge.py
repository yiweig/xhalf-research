#!/usr/bin/env python3
"""T-174: close the mount arm's USB-ingress question with a writer census and an
inter-core IPI destination map (2.00 APP slice).

Bounded, read-only, offline assertions over the hash-pinned APP slice.

Exit codes
----------
* **2** — artifact/hash failure (slice missing or SHA-256 mismatch, pinned index
  missing/mismatched).  Never degrades to a quiet "no result".
* **1** — at least one assertion failed, or a bounded analysis gave up (step cap).
* **0** — every assertion passed; nothing was written.

What this script asks
---------------------
(a) Does *any* code install a USB-status bridge at ``[0x40E48D5C+4]`` other than
    the vendor-request path, and is any such installer boot-reachable or
    mode-set-reachable?  Answered by an exhaustive **store census** over the
    table pointer ``0x40E48D5C``: four constant-materialisation censuses
    (raw data words, LDR-literal pool words, MOVW/MOVT pairs, PC-relative
    ADR), a per-function CFG dataflow over every function that materialises the
    pointer, and an independent whole-image store scan as a cross-check.
(b) What is the destination of the ``0x40003EBC`` inter-core IPI that writes
    ``[0x10401F00]``, and is that a USB producer the ingress chain needs?

What this script does *not* prove
---------------------------------
It does not prove execution, interrupt delivery, hardware line assignment, or
that a register named by surrounding code means what the name suggests.  Every
negative is scoped: computed store bases, runtime-patched tables, external
(not-in-slice) modules, the second core's image, and other instruction modes
remain blind spots (report §8).  The GIC register-layout reading is
**PROVISIONAL** external knowledge; no verdict depends on it.

Methodology notes
-----------------
* The whole-image store scan first applies loose **superset** prefilter masks
  (single data transfer / extra load-store / block transfer / exclusive / VSTR)
  and then confirms each candidate with Capstone 5.0.7, because the ARM
  data-processing register-shift encoding overlaps the extra-load-store field
  space.  A raw-mask-only classifier would be unsound there.
* The per-function pass walks the CFG from each function entry, propagating
  only **definitely constant** register values (conditional writes drop the
  register; calls clobber r0-r3/r12/lr).  Values are exact integers or the
  marker ``DYN`` meaning "this pointer plus an unknown register-derived offset".
* A pointer that escapes into ``r0`` at a ``BL`` is flagged, because such a
  callee could store through it and would fall outside the per-function extent.
"""
from __future__ import annotations

import hashlib
import os
import struct
import sys
from typing import Any

_THIS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(_THIS, "..", "analysis"))

import xhalf  # noqa: E402

try:
    import capstone

    _CAPSTONE_VERSION: str | None = capstone.__version__
except ImportError:  # pragma: no cover
    capstone = None
    _CAPSTONE_VERSION = None

U32 = struct.Struct("<I")
RESULTS: list[tuple[str, str, bool, str]] = []

# ---------------------------------------------------------------------------
# Constants under test
# ---------------------------------------------------------------------------
TABLE = 0x40E48D5C          # USB endpoint table (T-171)
TABLE_4 = TABLE + 4         # second IRQ callback (the "USB-status bridge")
BRIDGE = 0x4000B764         # installed second callback
IPI = 0x40003EBC            # inter-core doorbell primitive
IPI_REGS = 0x10401000       # PROVISIONAL distributor base (T-171 C2b)
IPI_SLOT = 0x10401F00       # = IPI_REGS + 0xF00, the written slot
SHARED = 0x3F004000         # shared/inter-core region the bridge ORs status into

# Functions that materialise TABLE (10 LDR-literal sites, 6 pool words).
SITE_FUNCS = [
    ("ISR", 0x40008DB0, 0x40008DE4),
    ("EP dispatcher", 0x40008DE4, 0x40008F28),
    ("EP register", 0x40008F28, 0x400090CC),
    ("EP unregister", 0x400090CC, 0x40009240),
    ("2nd-callback register", 0x400092E8, 0x40009324),
    ("2nd-callback unregister", 0x40009324, 0x4000935C),
]
# Functions inspected for the IPI / bridge argument flow.
EXTRA_FUNCS = [
    ("bridge 0x4000B764", 0x4000B764, 0x4000B7DC),
    ("IPI 0x40003EBC", 0x40003EBC, 0x40003ED0),
    ("vendor cfg 0x40002C98", 0x40002C98, 0x40002E4C),
    ("vendor cfg undo 0x40002E58", 0x40002E58, 0x40002FE4),
]
# The boot-byte==1 arm's own stack (T-168/T-171).  Used by C10 to prove that
# neither the init nor the mode-set path writes [TABLE+4] even under arithmetic
# address derivation.
INIT_FUNCS = [
    ("usb_platform_init", 0x401E024C, 0x401E0718),
    ("usbModeSet", 0x4038D764, 0x4038D98C),
    ("sysAppInit", 0x40003498, 0x4000374C),
]
# Evidence-based analysis extents (documented in the report, §2.1).
ALL_FUNCS = SITE_FUNCS + EXTRA_FUNCS

DYN = "DYN"


def check(cid: str, desc: str, cond: bool, detail: str = "") -> None:
    RESULTS.append((cid, desc, bool(cond), detail))
    print("%s %-10s %s%s" % ("PASS" if cond else "FAIL", cid, desc,
                             ("  [%s]" % detail) if detail else ""))


def note(fmt: str, *args: Any) -> None:
    print("# " + (fmt % args if args else fmt))


# ---------------------------------------------------------------------------
# Raw A32 field decoders (independent of Capstone; used for the censuses)
# ---------------------------------------------------------------------------
def cond_of(w: int) -> int:
    return (w >> 28) & 0xF


def is_branch_word(w: int) -> bool:
    """B/BL: cond != 0xF and bits[27:25] == 0b101."""
    return cond_of(w) != 0xF and ((w >> 25) & 0x7) == 0x5


def is_blx_imm_word(w: int) -> bool:
    return cond_of(w) == 0xF and ((w >> 25) & 0x7) == 0x5 and ((w >> 24) & 1) == 1


def branch_target_raw(w: int, va: int) -> int:
    off = (w & 0x00FFFFFF) << 2
    if off & 0x02000000:
        off -= 0x04000000
    if is_blx_imm_word(w):
        off |= ((w >> 24) & 1) << 1
    return (va + 8 + off) & 0xFFFFFFFF


def mov16_fields(w: int) -> tuple[str, int, int] | None:
    """MOVW/MOVT: cond 0011 0x00 imm4 Rd imm12 (imm16 = imm4:imm12)."""
    if cond_of(w) == 0xF:
        return None
    if ((w >> 20) & 0xFF) not in (0x30, 0x34):
        return None
    kind = "movw" if ((w >> 22) & 1) == 0 else "movt"
    rd = (w >> 12) & 0xF
    imm16 = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
    return kind, rd, imm16


def ldr_lit_fields(w: int, va: int) -> tuple[int, int] | None:
    """LDR word, literal: P=1,W=0,L=1,Rn=PC,I=0,B=0.  Returns (Rt, value_va)."""
    if cond_of(w) == 0xF:
        return None
    if ((w >> 26) & 0x3) != 0x1:
        return None
    if (w >> 25) & 1:            # register offset
        return None
    if not (w >> 24) & 1:        # P
        return None
    if (w >> 22) & 1:            # B
        return None
    if (w >> 21) & 1:            # W
        return None
    if not (w >> 20) & 1:        # L
        return None
    if ((w >> 16) & 0xF) != 0xF:  # Rn != PC
        return None
    rt = (w >> 12) & 0xF
    imm = w & 0xFFF
    target = (va + 8 + (imm if (w >> 23) & 1 else -imm)) & 0xFFFFFFFF
    return rt, target


def adr_value(w: int, va: int) -> int | None:
    """ADD/SUB rd,pc,#imm (ADR).  Returns the computed value."""
    if cond_of(w) == 0xF:
        return None
    if ((w >> 25) & 0x7) != 0x4:      # data-processing immediate
        return None
    if ((w >> 16) & 0xF) != 0xF:      # Rn == PC
        return None
    op = (w >> 21) & 0xF
    if op not in (0x4, 0x2):          # ADD / SUB
        return None
    imm = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    if rot:
        imm = ((imm >> rot) | (imm << (32 - rot))) & 0xFFFFFFFF
    return (va + 8 + imm) & 0xFFFFFFFF if op == 0x4 else (va + 8 - imm) & 0xFFFFFFFF


def is_load_prefilter(w: int) -> bool:
    """Deliberate superset of ARM load encodings (Capstone confirms each hit)."""
    c = cond_of(w)
    if c == 0xF:
        return False
    if ((w >> 26) & 0x3) == 0x1 and ((w >> 20) & 1) == 1:
        return True
    if ((w >> 25) & 0x7) == 0 and ((w >> 4) & 1) and ((w >> 7) & 1) \
            and ((w >> 5) & 0x3) != 0 and ((w >> 20) & 1) == 1:
        return True
    if ((w >> 25) & 0x7) == 0x4 and ((w >> 20) & 1) == 1:
        return True
    if ((w >> 20) & 0xFF) == 0x19:              # LDREX family
        return True
    if c == 0xD and ((w >> 25) & 0x7) == 0x6 and ((w >> 20) & 1) == 1:  # VLDR
        return True
    return False


def is_store_prefilter(w: int) -> bool:
    """Deliberate superset of ARM store encodings (Capstone confirms each hit).

    * single data transfer with L=0                      (word/byte)
    * extra load/store space with L=0, bits[4]=1,[7]=1   (H/D/exclusive-ish)
    * block transfer with L=0                            (STM)
    * STREX family, SWP, VSTR
    """
    c = cond_of(w)
    if c == 0xF:
        return False
    if ((w >> 26) & 0x3) == 0x1 and ((w >> 20) & 1) == 0:
        return True
    if ((w >> 25) & 0x7) == 0 and ((w >> 4) & 1) and ((w >> 7) & 1) \
            and ((w >> 5) & 0x3) != 0 and ((w >> 20) & 1) == 0:
        return True
    if ((w >> 25) & 0x7) == 0x4 and ((w >> 20) & 1) == 0:
        return True
    if ((w >> 20) & 0xFF) == 0x18:            # STREX/STREXD/STREXB/H
        return True
    if ((w >> 23) & 0x1F) == 0x02 and ((w >> 20) & 0x3) == 0:  # SWP
        return True
    if c == 0xD and ((w >> 25) & 0x7) == 0x6 and ((w >> 20) & 1) == 0:  # VSTR
        return True
    return False


# ---------------------------------------------------------------------------
# Capstone helpers
# ---------------------------------------------------------------------------
def make_md():
    if capstone is None:
        return None
    md = capstone.Cs(capstone.CS_ARCH_ARM,
                     capstone.CS_MODE_ARM | capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    return md


CS_REG_TO_NUM: dict[int, int] = {}
if capstone is not None:
    _names = ["R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9",
              "R10", "R11", "R12", "SP", "LR", "PC"]
    for _i, _n in enumerate(_names):
        _v = getattr(capstone.arm, "ARM_REG_" + _n, None)
        if _v is not None:
            CS_REG_TO_NUM[_v] = _i
    for _alias, _i in (("FP", 11), ("IP", 12), ("SB", 9), ("SL", 10)):
        _v = getattr(capstone.arm, "ARM_REG_" + _alias, None)
        if _v is not None:
            CS_REG_TO_NUM[_v] = _i

_CS_CC_AL = getattr(capstone.arm, "ARM_CC_AL", 14) if capstone else 14
_CS_CC_INVALID = getattr(capstone.arm, "ARM_CC_INVALID", 0) if capstone else 0

def _ids(*names: str) -> frozenset:
    """Capstone instruction ids for the names that exist in this version."""
    out = set()
    for n in names:
        v = getattr(capstone.arm, "ARM_INS_" + n, None)
        if v is not None:
            out.add(v)
    return frozenset(out)


STORE_IDS = _ids("STR", "STRB", "STRH", "STRD", "STRT", "STRBT", "STRHT",
                 "STM", "STMDA", "STMDB", "STMIB", "STREX", "STREXD",
                 "STREXB", "STREXH", "SWP", "SWPB", "VSTR")
LOAD_IDS = _ids("LDR", "LDRB", "LDRH", "LDRSB", "LDRSH", "LDRD", "LDRT",
                "LDRBT", "LDRHT", "LDREX", "LDREXD", "LDREXB", "LDREXH",
                "VLDR")
LDM_IDS = _ids("LDM", "LDMDA", "LDMDB", "LDMIB")
NO_WRITE_IDS = _ids("CMP", "CMN", "TST", "TEQ", "NOP", "PUSH", "DMB", "DSB",
                    "ISB", "MCR", "MCRR", "MRC", "MRRC", "CPS", "CPSID",
                    "CPSIE", "SETEND", "SVC", "BKPT", "VMRS", "VMSR", "VPUSH",
                    "VPOP", "CLREX", "SEV", "WFI", "WFE", "YIELD", "DBG",
                    "PLD", "PLI", "SMC", "ERET", "RFE")


def reg_num(op) -> int | None:
    """Register number of a Capstone *operand*, or None."""
    if op.type != capstone.arm.ARM_OP_REG:
        return None
    return CS_REG_TO_NUM.get(op.reg)


def reg_of(rid: int) -> int | None:
    """Register number of a raw Capstone register id (mem.base / mem.index)."""
    return CS_REG_TO_NUM.get(rid)


class Image:
    """Verified slice + word cache + single-instruction Capstone cache."""

    def __init__(self, sl: xhalf.Slice) -> None:
        self.sl = sl
        self.size = sl.size
        self.blob = sl.read(0, self.size)
        self.words = struct.unpack("<%dI" % (self.size // 4), self.blob)
        self.md = make_md()
        self.icache: dict[int, Any] = {}
        self._branch_index: dict[int, list[tuple[int, str]]] | None = None
        self._data_index: dict[int, list[int]] | None = None

    # -- whole-image indices (built once) ---------------------------------
    def branch_index(self) -> dict[int, list[tuple[int, str]]]:
        """target -> [(site, kind)] for every aligned direct B/BL/BLX(imm)."""
        if self._branch_index is not None:
            return self._branch_index
        idx: dict[int, list[tuple[int, str]]] = {}
        base = self.sl.va_base
        for i, w in enumerate(self.words):
            if is_branch_word(w):
                kind = "bl" if (w >> 24) & 1 else "b"
            elif is_blx_imm_word(w):
                kind = "blx"
            else:
                continue
            va = base + i * 4
            idx.setdefault(branch_target_raw(w, va), []).append((va, kind))
        self._branch_index = idx
        return idx

    def data_index(self) -> dict[int, list[int]]:
        """value -> [site VA] for every aligned word equal to that value."""
        if self._data_index is not None:
            return self._data_index
        idx: dict[int, list[int]] = {}
        base = self.sl.va_base
        for i, w in enumerate(self.words):
            idx.setdefault(w, []).append(base + i * 4)
        self._data_index = idx
        return idx

    def off(self, va: int) -> int:
        return va - self.sl.va_base

    def u32(self, va: int) -> int:
        return self.words[self.off(va) // 4]

    def ins(self, va: int):
        if va in self.icache:
            return self.icache[va]
        off = self.off(va)
        if off < 0 or off + 4 > self.size:
            self.icache[va] = None
            return None
        w = self.words[off // 4]
        got = next(self.md.disasm(U32.pack(w), va), None) if self.md else None
        self.icache[va] = got
        return got


# ---------------------------------------------------------------------------
# C1: decoder controls
# ---------------------------------------------------------------------------
def decoder_controls(img: Image) -> None:
    # (va, word, expected B/BL target)
    controls = [
        (0x40008F7C, 0xEBFFEB7E, 0x40003D7C),   # BL register IRQ 0x83
        (0x4000B79C, 0xEBFFE1C6, IPI),          # BL the doorbell (event 0xA)
        (0x4000B7D8, 0xEAFFE1B7, IPI),          # tail B the doorbell (0xB)
    ]
    ok = True
    details = []
    for va, w, tgt in controls:
        real = img.u32(va)
        if real != w:
            ok = False
            details.append("word@0x%X=0x%08X != 0x%08X" % (va, real, w))
            continue
        if not is_branch_word(real):
            ok = False
            details.append("0x%X not B/BL" % va)
            continue
        got = branch_target_raw(real, va)
        if got != tgt:
            ok = False
            details.append("0x%X -> 0x%X != 0x%X" % (va, got, tgt))
        else:
            details.append("0x%X->0x%X" % (va, got))
    check("T174-C1a", "raw branch decoder reproduces 3 known BL/B targets",
          ok, ", ".join(details))

    # BLX(imm) H-bit term: same imm24, H toggled -> targets differ by 2.
    probe_va = 0x40001000
    t0 = branch_target_raw(0xFA000002, probe_va)   # off = 8, H = 0
    t1 = branch_target_raw(0xFB000002, probe_va)   # off = 8 | 2, H = 1
    x0 = xhalf.branch_target(0xFA000002, probe_va)
    x1 = xhalf.branch_target(0xFB000002, probe_va)
    check("T174-C1b", "BLX(imm) H<<1 term exercised (+0 vs +2) and agrees with xhalf",
          t0 == probe_va + 8 + 8 and t1 == probe_va + 8 + 10
          and t1 - t0 == 2 and (t0, t1) == (x0, x1),
          "0x%08X->0x%X, 0x%08X->0x%X" % (0xFA000002, t0, 0xFB000002, t1))

    # LDR-literal values recomputed from raw fields on all 10 TABLE sites.
    sites = []
    for i, w in enumerate(img.words):
        va = img.sl.va_base + i * 4
        f = ldr_lit_fields(w, va)
        if f and img.u32(f[1]) == TABLE:
            sites.append((va, f[0], f[1]))
    check("T174-C1c", "raw LDR-literal decoder finds the 10 TABLE loader sites",
          len(sites) == 10,
          " ".join("0x%X" % s[0] for s in sites))

    # Cross-check every loader site against Capstone's operands.
    ok = True
    for va, rt, pool in sites:
        ins = img.ins(va)
        if ins is None or ins.id != capstone.arm.ARM_INS_LDR:
            ok = False
            continue
        if ins.operands[0].type != capstone.arm.ARM_OP_REG \
                or reg_num(ins.operands[0]) != rt:
            ok = False
        mem = ins.operands[1]
        if mem.type != capstone.arm.ARM_OP_MEM \
                or reg_of(ins.operands[1].mem.base) != 15:
            ok = False
        elif (va + 8 + mem.mem.disp) & 0xFFFFFFFF != pool:
            ok = False
    check("T174-C1d", "Capstone agrees with the raw decoder on all 10 sites", ok)


# ---------------------------------------------------------------------------
# C2: constant-materialisation census for TABLE
# ---------------------------------------------------------------------------
def materialisation_census(img: Image) -> dict[str, Any]:
    table_lo = TABLE & 0xFFFF
    table_hi = TABLE >> 16
    alias_vals = {TABLE + 4, TABLE + 8, TABLE + 0xC0, TABLE + 0xBC}
    raw_words: list[int] = []
    lit_sites: list[tuple[int, int, int]] = []
    adr_sites: list[int] = []
    alias_words: dict[int, list[int]] = {}
    half_sites: list[tuple[int, str, int, int]] = []
    base = img.sl.va_base
    for i, w in enumerate(img.words):
        va = base + i * 4
        if w == TABLE:
            raw_words.append(va)
        if w in alias_vals:
            alias_words.setdefault(w, []).append(va)
        f = ldr_lit_fields(w, va)
        if f and img.u32(f[1]) == TABLE:
            lit_sites.append((va, f[0], f[1]))
        if adr_value(w, va) == TABLE:
            adr_sites.append(va)
        m = mov16_fields(w)
        if m and ((m[0] == "movw" and m[2] == table_lo)
                  or (m[0] == "movt" and m[2] == table_hi)):
            half_sites.append((va, m[0], m[1], m[2]))

    mov_pairs: list[int] = []
    for i in range(len(img.words) - 1):
        a = mov16_fields(img.words[i])
        b = mov16_fields(img.words[i + 1])
        if not a or not b or a[1] != b[1]:
            continue
        if a[0] == "movw" and b[0] == "movt":
            val = a[2] | (b[2] << 16)
        elif a[0] == "movt" and b[0] == "movw":
            val = b[2] | (a[2] << 16)
        else:
            continue
        if val == TABLE:
            mov_pairs.append(base + i * 4)

    pool_words = sorted({p for _, _, p in lit_sites})
    check("T174-C2a", "TABLE appears as a raw data word exactly 6 times (all pools)",
          len(raw_words) == 6 and set(raw_words) == set(pool_words),
          ", ".join("0x%X" % p for p in raw_words))
    check("T174-C2b", "10 LDR-literal loader sites, 0 MOVW/MOVT pairs, 0 ADR",
          len(lit_sites) == 10 and not mov_pairs and not adr_sites,
          "lit=%d mov=%d adr=%d" % (len(lit_sites), len(mov_pairs), len(adr_sites)))
    check("T174-C2c", "no pre-biased alias word (TABLE+4/+8/+0xBC/+0xC0) exists",
          not alias_words, repr(alias_words))
    check("T174-C2d",
          "no MOVW 0x8D5C anywhere; MOVT 0x40E4 only in the two 0x40E48EB0 sites",
          len(half_sites) == 2
          and all(h[1] == "movt" and h[3] == 0x40E4 for h in half_sites),
          ", ".join("0x%X:%s" % (h[0], h[1]) for h in half_sites))
    return {"raw_words": raw_words, "lit_sites": lit_sites,
            "mov_pairs": mov_pairs, "adr_sites": adr_sites,
            "half_sites": half_sites}


# ---------------------------------------------------------------------------
# C3: per-function CFG dataflow -> writer census
# ---------------------------------------------------------------------------
def _merge(old: dict[int, Any], new: dict[int, Any]) -> dict[int, Any]:
    out = {}
    for r, v in old.items():
        if r in new and new[r] == v:
            out[r] = v
    return out


def dataflow(img: Image, lo: int, hi: int, max_steps: int = 200_000):
    """Walk the CFG of [lo,hi) tracking definitely-constant GPR values.

    Returns (stores, escapes, reached, steps) where stores maps
    va -> (mnemonic, base_value, disp) and escapes lists BL sites where a
    constant TABLE pointer was live in r0 (an escaped pointer would need an
    inter-procedural pass).
    """
    assert img.md is not None
    A = capstone.arm
    states: dict[int, dict[int, Any]] = {lo: {}}
    work = [lo]
    stores: dict[int, tuple[str, Any, int | None]] = {}
    escapes: list[tuple[int, int, Any]] = []
    calls: set[int] = set()
    reached: set[int] = set()
    steps = 0
    while work:
        va = work.pop()
        reached.add(va)
        state = states[va]
        steps += 1
        if steps > max_steps:
            raise RuntimeError("step cap reached at 0x%X" % va)
        ins = img.ins(va)
        if ins is None:
            continue
        ops = ins.operands
        nxt = va + ins.size
        uncond = ins.cc in (_CS_CC_AL, _CS_CC_INVALID)
        new_state = dict(state)

        # ---- record stores through TABLE --------------------------------
        if ins.id in STORE_IDS:
            base = None
            disp: int | None = None
            mem = None
            for op in ops:
                if op.type == A.ARM_OP_MEM:
                    mem = op.mem
                    break
            if mem is not None:
                base = reg_of(mem.base)
                disp = mem.disp if mem.index == 0 else None
            if base is not None and base in state:
                val = state[base]
                if isinstance(val, int) or val == DYN:
                    stores[va] = (ins.mnemonic, val, disp)

        # ---- control flow ----------------------------------------------
        succ: list[tuple[int, dict[int, Any]]] = [(nxt, new_state)]

        def btarget() -> int | None:
            for op in ops:
                if op.type == A.ARM_OP_IMM:
                    return op.imm & 0xFFFFFFFF
            return None

        if ins.id == A.ARM_INS_B:
            t = btarget()
            if uncond:
                succ = [(t, new_state)] if (t is not None and lo <= t < hi) else []
            else:
                succ = [(nxt, dict(new_state))]
                if t is not None and lo <= t < hi:
                    succ.append((t, dict(new_state)))
        elif ins.id == A.ARM_INS_BL:
            t = btarget()
            if t is not None:
                calls.add(t)
            for r in (0, 1, 2, 3):
                if state.get(r) in (TABLE, DYN):
                    escapes.append((va, r, state.get(r)))
            for r in (0, 1, 2, 3, 12, 14):
                new_state.pop(r, None)
            succ = [(nxt, new_state)]
        elif ins.id == A.ARM_INS_BLX:
            direct = ops and ops[0].type == A.ARM_OP_IMM
            rs = None if direct else (reg_num(ops[0]) if ops else None)
            tgt = None
            if direct:
                tgt = ops[0].imm & 0xFFFFFFFF
            elif rs is not None and isinstance(state.get(rs), int):
                cand = state[rs]
                if img.sl.va_base <= cand < img.sl.va_base + img.size:
                    tgt = cand
            if tgt is None:
                succ = []                 # unresolvable indirect call
            else:
                calls.add(tgt)
                for r in (0, 1, 2, 3):
                    if state.get(r) in (TABLE, DYN):
                        escapes.append((va, r, state.get(r)))
                for r in (0, 1, 2, 3, 12, 14):
                    new_state.pop(r, None)
                succ = [(nxt, new_state)]
        elif ins.id == A.ARM_INS_BX:
            succ = [] if uncond else [(nxt, new_state)]
        elif ins.id in (A.ARM_INS_CBZ, A.ARM_INS_CBNZ):
            t = btarget()
            succ = [(nxt, dict(new_state))]
            if t is not None and lo <= t < hi:
                succ.append((t, dict(new_state)))
        elif ins.id == A.ARM_INS_POP or (ins.id in LDM_IDS):
            writes_pc = any(reg_num(op) == 15 for op in ops)
            for op in ops:
                r = reg_num(op)
                if r is not None:
                    new_state.pop(r, None)
            if writes_pc:
                succ = [] if uncond else [(nxt, dict(new_state))]
            else:
                succ = [(nxt, new_state)]
        elif ins.id in (A.ARM_INS_MOV, A.ARM_INS_MVN):
            rd = reg_num(ops[0]) if ops else None
            val: Any = None
            if rd is not None and len(ops) == 2:
                if ops[1].type == A.ARM_OP_IMM:
                    val = ops[1].imm & 0xFFFFFFFF
                    if ins.id == A.ARM_INS_MVN:
                        val = (~val) & 0xFFFFFFFF
                elif ops[1].type == A.ARM_OP_REG and ins.id == A.ARM_INS_MOV:
                    rs = reg_num(ops[1])
                    if rs is not None:
                        val = state.get(rs)
            if rd is None:
                pass
            elif uncond and val is not None:
                new_state[rd] = val
            else:
                new_state.pop(rd, None)
            succ = [] if rd == 15 else [(nxt, new_state)]
        elif ins.id in (A.ARM_INS_MOVW, A.ARM_INS_MOVT):
            rd = reg_num(ops[0]) if ops else None
            imm = ops[1].imm & 0xFFFF if len(ops) > 1 else 0
            if rd is not None:
                prev = state.get(rd)
                if not uncond:
                    new_state.pop(rd, None)
                elif ins.id == A.ARM_INS_MOVW:
                    new_state[rd] = ("half", imm)
                elif isinstance(prev, tuple) and prev and prev[0] == "half":
                    new_state[rd] = prev[1] | (imm << 16)
                else:
                    new_state.pop(rd, None)
            succ = [] if rd == 15 else [(nxt, new_state)]
        elif ins.id in (A.ARM_INS_ADD, A.ARM_INS_SUB, A.ARM_INS_ORR, A.ARM_INS_AND):
            rd = reg_num(ops[0]) if ops else None
            val: Any = None
            if rd is not None and len(ops) == 3:
                op2 = ops[2]
                rn = reg_num(ops[1])
                if op2.type == A.ARM_OP_IMM:
                    sign = 1 if ins.id == A.ARM_INS_ADD else -1
                    if rn == 15:
                        val = (va + 8 + sign * (op2.imm & 0xFFFFFFFF)) & 0xFFFFFFFF
                    elif rn is not None and rn in state:
                        basev = state[rn]
                        if basev == DYN:
                            val = DYN
                        elif isinstance(basev, int) and ins.id in (A.ARM_INS_ADD,
                                                                  A.ARM_INS_SUB):
                            val = (basev + sign * (op2.imm & 0xFFFFFFFF)) & 0xFFFFFFFF
                        elif isinstance(basev, int) and ins.id == A.ARM_INS_ORR \
                                and op2.imm == 0:
                            val = basev
                elif op2.type == A.ARM_OP_REG:
                    if rn is not None and rn in state:
                        if state[rn] == DYN:
                            val = DYN
                        elif state[rn] == TABLE:
                            val = DYN       # TABLE + register-derived offset
            if rd is None:
                pass
            elif uncond and val is not None:
                new_state[rd] = val
            else:
                new_state.pop(rd, None)
            succ = [] if rd == 15 else [(nxt, new_state)]
        elif ins.id in LOAD_IDS:
            rd = reg_num(ops[0]) if ops else None
            val2: Any = None
            if ins.id == A.ARM_INS_LDR and len(ops) >= 2 \
                    and ops[1].type == A.ARM_OP_MEM \
                    and reg_of(ops[1].mem.base) == 15 and ops[1].mem.index == 0:
                pool = (va + 8 + ops[1].mem.disp) & 0xFFFFFFFF
                val2 = img.u32(pool)
            if rd is not None:
                if uncond and val2 is not None:
                    new_state[rd] = val2
                else:
                    new_state.pop(rd, None)
            succ = [] if rd == 15 else [(nxt, new_state)]
        elif ins.id in NO_WRITE_IDS:
            succ = [(nxt, new_state)]
        else:
            # Conservative: an unmodelled instruction that names a destination
            # register invalidates it (never invents a constant).
            rd = reg_num(ops[0]) if ops else None
            if rd is not None:
                new_state.pop(rd, None)
            succ = [(nxt, new_state)]

        for s_va, s_state in succ:
            if not (lo <= s_va < hi):
                continue
            old = states.get(s_va)
            merged = dict(s_state) if old is None else _merge(old, s_state)
            if old is None or merged != old:
                states[s_va] = merged
                work.append(s_va)
    return stores, escapes, reached, steps, calls


def writer_census(img: Image) -> dict[str, Any]:
    all_stores: dict[int, tuple[str, int | None, str]] = {}
    escaped: list[tuple[int, str, Any]] = []
    totals = []
    for name, lo, hi in SITE_FUNCS:
        stores, esc, reached, steps, _calls = dataflow(img, lo, hi)
        totals.append("%s:%d" % (name.split()[0], steps))
        for va, (mn, val, disp) in stores.items():
            if val == TABLE or val == DYN:
                all_stores[va] = (mn, disp, name)
        for va, r, v in esc:
            escaped.append((va, name, r, v))
        note("dataflow %-24s [0x%X,0x%X): reached %d words, %d steps, %d C-store(s)",
             name, lo, hi, len(reached), steps, len(stores))

    rows = []
    for va in sorted(all_stores):
        mn, disp, fn = all_stores[va]
        rows.append((va, mn, disp, fn))

    off0 = [r for r in rows if r[2] == 0]
    off4 = [r for r in rows if r[2] == 4 and r[3].startswith("2nd-callback")]
    handler = [r for r in rows if r[2] == 8 and r[3].startswith("EP ")]
    count = [r for r in rows if r[2] == 0xBC]
    refcnt = [r for r in rows if r[2] == 0xC0]

    note("C-store census (%d sites):", len(rows))
    for va, mn, disp, fn in rows:
        note("  0x%08X  %-4s  [TABLE%s]  in %s", va, mn,
             ("+0x%X" % disp) if disp not in (None, 0) else ("+0" if disp == 0 else "+<dyn>"),
             fn)
    check("T174-C3a", "CFG dataflow: 10 stores through TABLE, 0 unrelated",
          len(rows) == 10, "%d" % len(rows))
    check("T174-C3b", "writers of [TABLE+0] are exactly 0x40008F64 and 0x40009218",
          [r[0] for r in off0] == [0x40008F64, 0x40009218],
          ", ".join("0x%X" % r[0] for r in off0))
    check("T174-C3c",
          "writers of [TABLE+4] are exactly 0x40009300 and 0x40009344 (set/clear)",
          [r[0] for r in off4] == [0x40009300, 0x40009344],
          ", ".join("0x%X" % r[0] for r in off4))
    check("T174-C3d", "the only TABLE-relative store families are +8+4*ep, +0xBC, +0xC0",
          len(handler) == 2 and len(count) == 2 and len(refcnt) == 2,
          "handler=%d count=%d refcnt=%d" % (len(handler), len(count), len(refcnt)))
    # A pointer passed in r0 is a real argument (AAPCS) and could be stored by
    # the callee; r1-r3 carriers are checked against the callee's body.
    r0_esc = [e for e in escaped if e[2] == 0]
    other_esc = [e for e in escaped if e[2] != 0]
    helper_clean = True
    for va, _name, _r, _v in other_esc:
        ins = img.ins(va)
        tgt = ins.operands[0].imm & 0xFFFFFFFF if ins and ins.operands else None
        if tgt != 0x4000C30C:
            helper_clean = False
            continue
        for w_va in range(0x4000C30C, 0x4000C328, 4):
            h = img.ins(w_va)
            if h is None or h.id in STORE_IDS or h.id in LOAD_IDS:
                helper_clean = False
    # Call-site provenance for the two non-vendor writers' functions.
    reg_callers, _ = branch_and_data_refs(img, 0x40008F28)
    unreg_callers, _ = branch_and_data_refs(img, 0x400090CC)
    check("T174-C3f",
          "EP register has 2 direct callers (plus the init's indirect BLX r4 sites); "
          "EP unregister has one (0x401C003C)",
          [a for a, _ in reg_callers] == [0x401BF9E0, 0x401BFA0C]
          and [a for a, _ in unreg_callers] == [0x401C003C],
          "reg=%s unreg=%s" % ([hex(a) for a, _ in reg_callers],
                               [hex(a) for a, _ in unreg_callers]))

    check("T174-C3e",
          "no TABLE pointer escapes in r0; r1-r3 carriers only reach the memory-free "
          "critical-section helper 0x4000C30C",
          not r0_esc and helper_clean,
          "r0=%d r1-r3=%d sites %s" % (len(r0_esc), len(other_esc),
                                       sorted({hex(e[0]) for e in other_esc})))
    return {"rows": rows, "steps": totals,
            "off0": [r[0] for r in off0], "off4": [r[0] for r in off4]}


# ---------------------------------------------------------------------------
# C4: independent whole-image store scan (cross-check)
# ---------------------------------------------------------------------------
def global_store_scan(img: Image, lit_sites: list[tuple[int, int, int]]) -> None:
    """Store prefilter -> Capstone confirm -> local base-definition resolution.

    A deliberately different mechanism from the CFG walk: scan every aligned
    word, keep likely stores, confirm each with Capstone, then resolve the base
    register by looking back (<=16 instructions) for the nearest constant
    definition of that register, stopping at any other write to it.  Stores
    whose base is "TABLE + register-derived offset" are *outside* this method's
    reach by construction and are reported separately (the CFG walk covers
    them); that limitation is the point of running two methods.
    """
    assert img.md is not None
    const_defs: dict[int, int] = {}
    for va, rt, _pool in lit_sites:
        const_defs[va] = rt
    candidates = 0
    confirmed = 0
    found: list[tuple[int, str, int | None]] = []
    unresolvable: list[tuple[int, str]] = []
    for i, w in enumerate(img.words):
        va = img.sl.va_base + i * 4
        if not is_store_prefilter(w):
            continue
        candidates += 1
        ins = img.ins(va)
        if ins is None or ins.id not in STORE_IDS:
            continue
        confirmed += 1
        mem = None
        for op in ins.operands:
            if op.type == capstone.arm.ARM_OP_MEM:
                mem = op.mem
                break
        if mem is None:
            continue
        base = reg_of(mem.base)
        disp = mem.disp if mem.index == 0 else None
        if base is None:
            continue
        resolved = False
        for k in range(1, 17):
            back = va - 4 * k
            if back < img.sl.va_base:
                break
            if back in const_defs and const_defs[back] == base:
                resolved = True
                break
            prev = img.ins(back)
            if prev is None:
                continue
            if prev.id in STORE_IDS or prev.id in NO_WRITE_IDS:
                continue
            if any(reg_num(op) == base for op in prev.operands[:1]):
                break                 # nearest definition is not TABLE
        if resolved:
            found.append((va, ins.mnemonic, disp))
        elif disp is not None:
            unresolvable.append((va, ins.mnemonic))
    expected = [0x40008F64, 0x40008F90, 0x40009210, 0x40009218,
                0x400092F8, 0x40009300, 0x4000933C, 0x40009344]
    got_sites = [f[0] for f in found]
    check("T174-C4a",
          "whole-image store scan resolves exactly the 8 exact-base TABLE writers",
          sorted(got_sites) == sorted(expected),
          "candidates=%d confirmed=%d matched=%d" % (candidates, confirmed, len(found)))
    missing = [e for e in expected if e not in got_sites]
    extra = [g for g in got_sites if g not in expected]
    check("T174-C4b", "no extra exact-base TABLE writer found by the independent scan",
          not extra and not missing,
          "extra=%s missing=%s" % ([hex(x) for x in extra], [hex(x) for x in missing]))
    note("store scan: %d prefilter candidates, %d Capstone-confirmed stores; "
         "2 register-derived TABLE stores (0x40008F98, 0x40009200) are covered by the "
         "CFG walk only", candidates, confirmed)


# ---------------------------------------------------------------------------
# C5: provenance of the value installed at [TABLE+4]
# ---------------------------------------------------------------------------
def bridge_value_provenance(img: Image) -> None:
    # The register is 0x400092E8; its only branch caller is 0x40002CD8.
    callers, data_refs = branch_and_data_refs(img, 0x400092E8)
    check("T174-C5a", "0x400092E8 has exactly one branch caller (0x40002CD8) and no data word",
          callers == [(0x40002CD8, "bl")] and not data_refs,
          "%s / %s" % ([(hex(a), k) for a, k in callers],
                       [hex(x) for x in data_refs]))

    # At 0x40002CD8 the argument comes from the literal pool at 0x40002E50.
    w = img.u32(0x40002CD4)
    f = ldr_lit_fields(w, 0x40002CD4)
    ok = f is not None and f[0] == 0 and img.u32(f[1]) == BRIDGE
    check("T174-C5b",
          "0x40002CD4 loads the callback from pool 0x40002E50 = 0x4000B764 into r0",
          ok, "pool=%s value=0x%X" % (("0x%X" % f[1]) if f else "?", 
                                      img.u32(f[1]) if f else 0))

    # The store value r0 is live: 0x400092FC `bxne lr` guards on refcount==1.
    words = {va: img.u32(va) for va in (0x400092F8, 0x40009300, 0x40009344,
                                        0x4000933C, 0x40009338, 0x40009340)}
    check("T174-C5c",
          "install store 0x40009300 (STR r0,[r3,#4]) and clear 0x40009344 (STR r2,[r3,#4])",
          words[0x40009300] == 0xE5830004 and words[0x40009344] == 0xE5832004,
          "0x%08X / 0x%08X" % (words[0x40009300], words[0x40009344]))

    # The uninstall path stores r2 after cmp r2,#0 / bxne => r2 == 0 there.
    check("T174-C5d",
          "uninstall store is guarded to value 0 (cmp r2,#0; bxne lr; str r2,[r3,#4])",
          words[0x40009338] == 0xE3520000 and words[0x40009340] == 0x112FFF1E,
          "0x%08X 0x%08X" % (words[0x40009338], words[0x40009340]))

    # Same for the [TABLE+0] clear.
    check("T174-C5e",
          "[TABLE+0] clear at 0x40009218 is guarded to value 0 (cmp/bne)",
          img.u32(0x4000920C) == 0xE3520000 and img.u32(0x40009214) == 0x1A000005,
          "0x%08X 0x%08X" % (img.u32(0x4000920C), img.u32(0x40009214)))


# ---------------------------------------------------------------------------
# C6: installer-path classification
# ---------------------------------------------------------------------------
def branch_and_data_refs(img: Image, target: int):
    branches = list(img.branch_index().get(target, []))
    data = list(img.data_index().get(target, []))
    return branches, data


def branch_into_range(img: Image, lo: int, hi: int, exclude_lo=0, exclude_hi=0):
    out = []
    for target, sites in img.branch_index().items():
        if not (lo <= target < hi):
            continue
        for site, _kind in sites:
            if exclude_lo <= site < exclude_hi:
                continue
            out.append((site, target))
    out.sort()
    return out


def installer_path(img: Image) -> None:
    c_cfg, d_cfg = branch_and_data_refs(img, 0x40002C98)
    c_undo, d_undo = branch_and_data_refs(img, 0x40002E58)
    check("T174-C6a", "0x40002C98 has exactly the 4 documented callers, no data word",
          [a for a, _ in c_cfg] == [0x4000808C, 0x40008408, 0x40008424, 0x400084AC]
          and not d_cfg,
          "%s / %s" % ([hex(a) for a, _ in c_cfg], [hex(x) for x in d_cfg]))
    check("T174-C6b", "0x40002E58 has exactly 3 callers, no data word",
          [a for a, _ in c_undo] == [0x400081CC, 0x40008714, 0x4000883C]
          and not d_undo,
          "%s" % [hex(a) for a, _ in c_undo])

    # All seven call sites lie inside the single function that starts at
    # 0x40008070 (the vendor request handler); prove by containment.
    sites = [a for a, _ in c_cfg] + [a for a, _ in c_undo]
    inside = all(0x40008070 <= a < 0x40008A00 for a in sites)
    check("T174-C6c", "all 7 vendor-cfg call sites lie inside [0x40008070,0x40008A00)",
          inside, ", ".join("0x%X" % s for s in sites))

    # The dispatch entry 0x402F38FC: no branch referrer, no data word, and no
    # branch from outside its extent into it.
    c_entry, d_entry = branch_and_data_refs(img, 0x402F38FC)
    into = branch_into_range(img, 0x402F38FC, 0x402F3A64,
                             exclude_lo=0x402F38FC, exclude_hi=0x402F3A64)
    check("T174-C6d",
          "0x402F38FC has no branch caller, no data word, no outside branch into it",
          not c_entry and not d_entry and not into,
          "branch=%s data=%s into=%s" % (c_entry, [hex(x) for x in d_entry], into))

    # 0x400083B4's only caller is case 1 of that jump table.
    c_083, d_083 = branch_and_data_refs(img, 0x400083B4)
    check("T174-C6e", "0x400083B4 is called only from 0x402F398C (jump-table case 1)",
          c_083 == [(0x402F398C, "bl")] and not d_083,
          "%s" % ([(hex(a), k) for a, k in c_083],))

    # The dispatch shape: selector-1..0x19 jump table whose case 1 is 0x402F398C.
    check("T174-C6g",
          "0x402F38FC is a selector jump table; its case 1 is 0x402F398C -> 0x400083B4",
          img.u32(0x402F391C) == 0xE3530018 and img.u32(0x402F3920) == 0x979FF103
          and img.u32(0x402F3928) == 0x402F398C,
          "cmp r3,#0x18; ldrls pc,[pc,r3,lsl#2]; table[0]=0x402F398C")

    # The bridge function itself is only ever reached through that pointer.
    c_br, d_br = branch_and_data_refs(img, BRIDGE)
    check("T174-C6f", "0x4000B764 has no branch caller; its only data word is 0x40002E50",
          not c_br and d_br == [0x40002E50],
          "branch=%s data=%s" % (c_br, [hex(x) for x in d_br]))


# ---------------------------------------------------------------------------
# C7: the IPI primitive
# ---------------------------------------------------------------------------
def ipi_primitive(img: Image) -> None:
    w = [img.u32(0x40003EBC + 4 * i) for i in range(5)]
    check("T174-C7a",
          "0x40003EBC body = DSB; LDR r3,=0x10401000; ORR r0,r1,r0,LSL#16; STR r0,[r3,#0xF00]; BX lr",
          w == [0xF57FF04F, 0xE59F3008, 0xE1810800, 0xE5830F00, 0xE12FFF1E],
          " ".join("0x%08X" % x for x in w))
    f = ldr_lit_fields(w[1], 0x40003EC0)
    ok = f is not None and f[0] == 3 and img.u32(f[1]) == IPI_REGS
    check("T174-C7b", "the literal at 0x40003ED0 is 0x10401000 (so the store hits 0x10401F00)",
          ok, "0x%X + 0xF00 = 0x%08X" % (img.u32(f[1]) if f else 0,
                                         (img.u32(f[1]) + 0xF00) if f else 0))

    callers, data = branch_and_data_refs(img, IPI)
    check("T174-C7c", "exactly 4 direct callers of 0x40003EBC, no data word",
          [(a, k) for a, k in callers] ==
          [(0x4000B79C, "bl"), (0x4000B7D8, "b"), (0x40052AD8, "bl"), (0x40052B7C, "bl")]
          and not data,
          "%s" % ([(hex(a), k) for a, k in callers],))

    # Argument pairs at every call site, resolved backwards (immediates only).
    args = {}
    for site, _kind in callers:
        args[site] = (resolve_r0(img, site), resolve_r1(img, site))
    expected = {0x4000B79C: (2, 0xA), 0x4000B7D8: (2, 0xB),
                0x40052AD8: (2, 0xC), 0x40052B7C: (2, 0xD)}
    check("T174-C7d",
          "all 4 call sites pass (target=2, event in {0xA,0xB,0xC,0xD})",
          args == expected,
          ", ".join("0x%X:(%s,%s)" % (k, v[0], v[1]) for k, v in sorted(args.items())))

    # Write-only slot: no in-slice reader, no other writer.
    raw = [img.sl.va_base + i * 4 for i, x in enumerate(img.words) if x == IPI_SLOT]
    refs = img.sl.literal_refs(IPI_SLOT)
    check("T174-C7e", "0x10401F00 never appears as a data word and has no LDR-literal",
          not raw and not refs, "raw=%s refs=%d" % (raw, len(refs)))

    # Only store with disp 0xF00 whose base resolves to 0x10401000 is 0x40003EC8.
    hits = []
    for i, x in enumerate(img.words):
        if not is_store_prefilter(x):
            continue
        va = img.sl.va_base + i * 4
        ins = img.ins(va)
        if ins is None or len(ins.operands) < 2 \
                or ins.operands[1].type != capstone.arm.ARM_OP_MEM:
            continue
        if ins.operands[1].mem.disp != 0xF00 or ins.operands[1].mem.index != 0:
            continue
        base = reg_of(ins.operands[1].mem.base)
        for k in range(1, 12):
            back = va - 4 * k
            fb = ldr_lit_fields(img.u32(back), back)
            if fb and fb[0] == base and img.u32(fb[1]) == IPI_REGS:
                hits.append(va)
                break
            prev = img.ins(back)
            if prev and any(op.type == capstone.arm.ARM_OP_REG and reg_num(op) == base
                            for op in prev.operands[:1]):
                break
    check("T174-C7f", "the only 0x10401F00 writer is 0x40003EC8",
          hits == [0x40003EC8], "%s" % [hex(x) for x in hits])

    # No reader either: LDR with disp 0xF00 from a 0x10401000-resolved base.
    loads = []
    for i, x in enumerate(img.words):
        va = img.sl.va_base + i * 4
        if not is_load_prefilter(x):
            continue
        ins = img.ins(va)
        if ins is None or ins.id not in LOAD_IDS or len(ins.operands) < 2 \
                or ins.operands[1].type != capstone.arm.ARM_OP_MEM:
            continue
        if ins.operands[1].mem.disp != 0xF00 or ins.operands[1].mem.index != 0:
            continue
        base = reg_of(ins.operands[1].mem.base)
        for k in range(1, 12):
            back = va - 4 * k
            fb = ldr_lit_fields(img.u32(back), back)
            if fb and fb[0] == base and img.u32(fb[1]) == IPI_REGS:
                loads.append(va)
                break
    check("T174-C7g", "no in-slice LDR of 0x10401F00 (the slot is write-only)",
          not loads, "%s" % [hex(x) for x in loads])


def _resolve_arg(img: Image, site: int, reg: int, lookback: int = 24):
    for k in range(1, lookback + 1):
        va = site - 4 * k
        if va < img.sl.va_base:
            return None
        ins = img.ins(va)
        if ins is None:
            continue
        if ins.mnemonic in ("b", "bl", "bx", "blx"):
            return None
        ops = ins.operands
        if ops and op_is_reg(ops[0], reg):
            if len(ops) >= 2 and ops[1].type == capstone.arm.ARM_OP_IMM:
                v = ops[1].imm & 0xFFFFFFFF
                if ins.id == capstone.arm.ARM_INS_MVN:
                    v = (~v) & 0xFFFFFFFF
                return v
            return None
    return None


def op_is_reg(op, reg: int) -> bool:
    return op.type == capstone.arm.ARM_OP_REG and reg_num(op) == reg


def resolve_r0(img: Image, site: int):
    return _resolve_arg(img, site, 0)


def resolve_r1(img: Image, site: int):
    return _resolve_arg(img, site, 1)


# ---------------------------------------------------------------------------
# C8: destination classification (what does 0x10401F00 address?)
# ---------------------------------------------------------------------------
def irq_id_census(img: Image) -> dict[str, Any]:
    """Resolve r0 at every registration call and classify ids this image owns."""
    known: dict[int, list[int]] = {}
    unknown: list[int] = []
    for target in (0x40003D7C, 0x40003DD4):
        callers, _ = branch_and_data_refs(img, target)
        for site, _k in callers:
            v = resolve_r0(img, site)
            if v is None:
                unknown.append(site)
            elif v <= 0xFF:
                known.setdefault(v, []).append(site)
    return {"known": known, "unknown": unknown}


def destination_map(img: Image) -> None:
    check("T174-C8a", "IPI slot = 0x10401000 + 0xF00 (PROVISIONAL distributor base + ICDSGIR offset)",
          IPI_SLOT == IPI_REGS + 0xF00, "0x%08X" % IPI_SLOT)

    census = irq_id_census(img)
    ids = sorted(census["known"])
    note("IRQ/SGI ids registered in-slice (immediate r0 only): %s",
         ", ".join("0x%X" % i for i in ids))
    note("registration sites with computed r0 (unresolved): %s",
         ", ".join("0x%X" % u for u in census["unknown"]))
    check("T174-C8b",
          "no immediate-operand registration of events 0xA-0xD; 0xE/0xF and 0x83 are registered",
          all(i not in census["known"] for i in (0xA, 0xB, 0xC, 0xD))
          and 0xE in census["known"] and 0xF in census["known"] and 0x83 in census["known"],
          "ids=%s; %d computed-r0 sites unresolved" % ([hex(i) for i in ids],
                                                      len(census["unknown"])))

    # The two parameter-driven registrations at 0x4000D0C8 / 0x4000D0F0 take
    # r8 = byte[0x40ADC2F4 + id + 0xF] with id <= 0x4F (driver-slot registrar
    # 0x4000CFCC).  Read that byte table and bound the possible ids.
    id_base = img.u32(0x4000D294)
    table_bytes = img.sl.read(img.off(id_base), 0x4F + 0x10)
    mapped = {table_bytes[0xF + i] for i in range(0x50)}
    check("T174-C8f",
          "driver-slot registrations map to ids >0x2F (0xB8/0xFF or 0x8x-0xAx), never 0xA-0xD",
          id_base == 0x40ADC2F4
          and not (mapped & {0xA, 0xB, 0xC, 0xD})
          and min(mapped) > 0x2F,
          "base=0x%08X mapped=%s" % (id_base,
                                     ", ".join("0x%02X" % v for v in sorted(mapped))))

    # Shared region: who references 0x3F004000 / 0x3F004004?
    raw0 = [img.sl.va_base + i * 4 for i, x in enumerate(img.words) if x == SHARED]
    raw4 = [img.sl.va_base + i * 4 for i, x in enumerate(img.words) if x == SHARED + 4]
    check("T174-C8c", "0x3F004004 appears only in the bridge's own literal pool",
          raw4 == [] and img.u32(0x4000B7DC) == SHARED,
          "raw4=%s pool 0x4000B7DC=0x%08X" % (raw4, img.u32(0x4000B7DC)))
    note("0x3F004000 data-word sites: %s", ", ".join("0x%X" % x for x in raw0))
    check("T174-C8d",
          "0x3F004000 is written with a flag OR only by 0x4000B798/0x4000B7D0",
          img.u32(0x4000B798) == 0xE5834000 and img.u32(0x4000B7D0) == 0xE5834004,
          "0x%08X 0x%08X" % (img.u32(0x4000B798), img.u32(0x4000B7D0)))

    # The sibling doorbell users in the same image make it a generic mechanism:
    # 0x40052A48/0x40052AEC build message structs in 0x3F001000/0x3F001010 and
    # ring events 0xC/0xD; the slice also carries an IPC string family.
    raw_ipc_a = img.data_index().get(0x3F001000, [])
    raw_ipc_b = img.data_index().get(0x3F001010, [])
    ipc_strings = [t for _o, t in img.sl.strings(4) if "IPC" in t]
    note("0x3F001000 pool sites: %s; 0x3F001010: %s; IPC strings: %d",
         [hex(x) for x in raw_ipc_a], [hex(x) for x in raw_ipc_b],
         len(ipc_strings))
    check("T174-C8e",
          "the same doorbell also carries IPC traffic (0x3F001000/0x3F001010 message "
          "structs + IPC string family)",
          any(0x40052B00 <= x < 0x40052C00 for x in raw_ipc_a)
          and any(0x40052B00 <= x < 0x40052C00 for x in raw_ipc_b)
          and len(ipc_strings) >= 5,
          "events 0xC/0xD share the primitive")


# ---------------------------------------------------------------------------
# C10: the init / mode-set path writes no TABLE slot (variable-base dataflow)
# ---------------------------------------------------------------------------
def init_path_census(img: Image) -> None:
    results = {}
    for name, lo, hi in INIT_FUNCS:
        stores, esc, reached, steps, calls = dataflow(img, lo, hi)
        tbl = {k: v for k, v in stores.items() if v[1] in (TABLE, DYN)}
        results[name] = (tbl, esc, reached, steps, calls)
        note("C10 dataflow %-18s [0x%X,0x%X): %d words, %d steps, %d constant-base "
             "store(s) of which %d through TABLE, %d call target(s)",
             name, lo, hi, len(reached), steps, len(stores), len(tbl), len(calls))
    init = results["usb_platform_init"]
    mode = results["usbModeSet"]
    app = results["sysAppInit"]
    check("T174-C10a",
          "usb_platform_init writes no TABLE slot but does call the EP registrar 0x40008F28",
          not init[0] and 0x40008F28 in init[4],
          "stores=%d registrar_called=%s" % (len(init[0]), 0x40008F28 in init[4]))
    check("T174-C10b", "usbModeSet writes no TABLE slot",
          not mode[0], "stores=%d" % len(mode[0]))
    check("T174-C10c", "sysAppInit writes no TABLE slot",
          not app[0], "stores=%d" % len(app[0]))
    # Positive controls for the same machinery on non-TABLE constants.
    ipi_stores = dataflow(img, 0x40003EBC, 0x40003ED0)[0]
    br_stores = dataflow(img, 0x4000B764, 0x4000B7DC)[0]
    check("T174-C10e",
          "control: the same dataflow resolves the IPI store to 0x10401000+0xF00",
          [(v, d) for (mn, v, d) in ipi_stores.values()] == [(IPI_REGS, 0xF00)],
          "%s" % [(hex(k), v, d) for k, (mn, v, d) in ipi_stores.items()])
    check("T174-C10f",
          "control: the same dataflow resolves the bridge's 0x3F004000 / +4 stores",
          sorted((v, d) for (mn, v, d) in br_stores.values()) ==
          [(SHARED, 0), (SHARED, 4)],
          "%s" % [(hex(k), hex(v), d) for k, (mn, v, d) in br_stores.items()])
    check("T174-C10d", "none of the three paths passes a TABLE pointer in r0-r3",
          not init[1] and not mode[1] and not app[1],
          "escapes=%d" % (len(init[1]) + len(mode[1]) + len(app[1])))


# ---------------------------------------------------------------------------
# C9: the [TABLE+4] callback is additive, not on the ingress path
# ---------------------------------------------------------------------------
def bridge_additivity(img: Image) -> None:
    w = {va: img.u32(va) for va in (0x40008DB8, 0x40008DC0, 0x40008DC4, 0x40008DC8,
                                    0x40008DCC, 0x40008DD0, 0x40008DD4, 0x40008DD8)}
    check("T174-C9a",
          "ISR calls [TABLE+0] first, then null-guards and calls [TABLE+4]",
          w[0x40008DB8] == 0xE5923000 and w[0x40008DC0] == 0xE3530000
          and w[0x40008DC4] == 0x0A000000 and w[0x40008DCC] == 0xE5943004
          and w[0x40008DD0] == 0xE3530000 and w[0x40008DD4] == 0x08BD8010,
          "order [+0] then [+4], both optional")

    # The dispatcher acknowledges its own status word; it never touches the
    # registers the bridge reads.
    check("T174-C9b",
          "dispatcher acks its own status (STR r4,[0x10005000]; STRH r8,[+4])",
          img.u32(0x40008E24) == 0xE5834000 and img.u32(0x40008EC0) == 0xE1C380B4,
          "0x%08X 0x%08X" % (img.u32(0x40008E24), img.u32(0x40008EC0)))

    # The bridge body: callees and touched MMIO.
    callees = set()
    stores = []
    for va in range(0x4000B764, 0x4000B7DC, 4):
        ins = img.ins(va)
        if ins is None:
            continue
        if ins.mnemonic in ("bl", "b") and ins.operands \
                and ins.operands[0].type == capstone.arm.ARM_OP_IMM:
            t = ins.operands[0].imm & 0xFFFFFFFF
            if t != 0x4000B7A0:      # internal branch
                callees.add(t)
        if ins.mnemonic.startswith("str") and len(ins.operands) >= 2 \
                and ins.operands[1].type == capstone.arm.ARM_OP_MEM:
            base = reg_of(ins.operands[1].mem.base)
            stores.append((va, base, ins.operands[1].mem.disp))
    check("T174-C9c",
          "bridge calls only its status accessors and the doorbell",
          callees == {0x400255A8, 0x400255C8, 0x400255B8, 0x40025E7C,
                      0x40025E8C, 0x40025EBC, IPI},
          ", ".join("0x%X" % c for c in sorted(callees)))

    # The bridge never branches back into the EP machinery.
    offs = {t for _, t in
            [(va, branch_target_raw(img.u32(va), va)) for va in range(0x4000B764, 0x4000B7DC, 4)
             if is_branch_word(img.u32(va))]}
    taboo = {0x40008DB0, 0x40008DE4, 0x40008F28, 0x401E0090, 0x40008E24}
    check("T174-C9d", "bridge has no branch into the ISR/dispatcher/queue-post",
          not (offs & taboo), "targets=%s" % sorted(hex(x) for x in offs))

    # Accessor provenance: 0x10005A24 / 0x1000598C are separate registers.
    f1 = ldr_lit_fields(img.u32(0x400255A8), 0x400255A8)
    f2 = ldr_lit_fields(img.u32(0x40025E7C), 0x40025E7C)
    ok = (f1 is not None and img.u32(f1[1]) == 0x10005000
          and img.u32(0x400255AC) == 0xE5930A24
          and f2 is not None and img.u32(f2[1]) == 0x10005000
          and img.u32(0x40025E80) == 0xE593098C)
    check("T174-C9e",
          "bridge reads 0x10005A24/0x1000598C (not the dispatcher's 0x10005000/+4/+8/+0xC)",
          ok, "offsets 0xA24 and 0x98C vs dispatcher 0x0/0x4/0x8/0xC")

    # [TABLE+0xC0] guards registration, in both directions.
    # Store-class completeness inside the extents: no VFP/coprocessor memory
    # instruction exists there, so the STR/STM/STREX/SWP masks cover every
    # possible table store in these functions.
    weird = []
    for name, lo, hi in ALL_FUNCS:
        for va in range(lo, hi, 4):
            ins = img.ins(va)
            if ins is None:
                continue
            if ins.mnemonic.startswith(("vstm", "vldm", "stc", "ldc")):
                weird.append((va, ins.mnemonic))
    check("T174-C9g",
          "no VFP/coprocessor memory instruction in the 10 analysed extents",
          not weird, "%s" % weird[:4])

    check("T174-C9f",
          "registration is doubly guarded ([TABLE+0xC0] refcount, [TABLE+0xBC] EP count)",
          img.u32(0x40008F68) == 0xE59330C0 and img.u32(0x40008F70) == 0x1A000002
          and img.u32(0x40009304) == 0xE59330BC and img.u32(0x4000930C) == 0x112FFF1E
          and img.u32(0x40009348) == 0xE59330BC and img.u32(0x4000934C) == 0xE3530000,
          "0x40008F68/70, 0x40009304/0C, 0x40009348/4C")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main() -> int:
    try:
        sl = xhalf.load_slice("app")
    except xhalf.ArtifactError as exc:
        print("ARTIFACT FAILURE: %s" % exc, file=sys.stderr)
        return 2
    if sl.sha256 != xhalf.APP_SHA256 or sl.size != xhalf.APP_SIZE:
        print("ARTIFACT FAILURE: unexpected slice identity", file=sys.stderr)
        return 2
    if capstone is None:
        print("TOOL FAILURE: capstone is required for this script", file=sys.stderr)
        return 2

    digest = hashlib.sha256(sl.read(0, sl.size)).hexdigest()
    note("slice %s", sl.path)
    note("slice size %d B (0x%X) sha256 %s", sl.size, sl.size, digest)
    note("tools: python %s, capstone %s, xhalf %s",
         sys.version.split()[0], _CAPSTONE_VERSION, xhalf.__file__)

    idx_path = os.path.join(xhalf.find_repo_root(), xhalf.INDEX_RELPATH)
    idx_ok = False
    idx_sha = ""
    if os.path.exists(idx_path):
        h = hashlib.sha256()
        with open(idx_path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        idx_sha = h.hexdigest()
        idx_ok = (idx_sha ==
                  "323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5")
        note("index sha256 %s (matches INDEX.md: %s)", idx_sha, idx_ok)
    check("T174-C0", "provenance: slice + index hashes verified, tools recorded",
          digest == xhalf.APP_SHA256 and idx_ok,
          "slice ok=%s index ok=%s" % (digest == xhalf.APP_SHA256, idx_ok))

    img = Image(sl)
    mat = materialisation_census(img)
    decoder_controls(img)
    wc = writer_census(img)
    global_store_scan(img, mat["lit_sites"])
    bridge_value_provenance(img)
    installer_path(img)
    ipi_primitive(img)
    destination_map(img)
    bridge_additivity(img)
    init_path_census(img)

    # Final verdict, computed from the assertions rather than asserted blindly.
    failed = [cid for cid, _, ok, _ in RESULTS if not ok]
    print()
    if failed:
        print("RESULT: FAIL (%d failed assertions: %s)" % (len(failed), ", ".join(failed)))
        return 1
    print("RESULT: PASS-SELF-SUFFICIENT")
    print("  (a) only installer of a nonzero [0x40E48D5C+4] is 0x40009300 in the")
    print("      vendor-command path; that path's entry 0x402F38FC has no in-slice")
    print("      referrer, so no boot/mode-set installer exists in this image.")
    print("  (b) 0x40003EBC writes (target<<16 | event) to 0x10401F00; events")
    print("      0xA-0xD have no in-slice handler registration, so the addressee")
    print("      is a peer core (out of slice). It is a USB-status *producer* for")
    print("      that peer, not a producer for the ingress chain.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
