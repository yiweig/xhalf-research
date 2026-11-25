#!/usr/bin/env python3
"""T-216 — consumer census of the F79 host->RAM write window.

Question
--------
Finding F79 (Linear XHF-381) established that USB-SIDC vendor op ``0x1027``
with ``hi16(param1) == 1`` copies 16 host-supplied bytes to
``0x40E4DF02 + uxth(param1)`` with **no bound check**.  The reachable window is
``[0x40E4DF02, 0x40E5DF12)`` (64 KiB of offsets plus the last write's 16-byte
tail).  This script maps which code reads and writes addresses in that window,
which slots hold function pointers / control blocks, and which of them a
16-byte write could reach through an indirect branch.

What this script does (read-only, deterministic, bounded)
---------------------------------------------------------
1. Verifies the APP slice via :mod:`xhalf` (fails closed on hash/size).
2. Sweeps the slice for A32 ``LDR`` literal-pool words and keeps the pool
   *values* that can address the window: values inside the window plus values
   up to ``NEAR`` bytes below its base (a base below the window plus a positive
   constant offset can still land inside).
3. Treats every such literal site as an *anchor*: the destination register is
   seeded with the pool value, then a small A32 constant/provenance dataflow
   is run over the enclosing function (index boundary when available,
   prologue heuristic otherwise).
4. Records every constant-offset or computed memory access whose range
   intersects the window, every call that receives a window address in
   r0..r3, and every indirect branch / PC write whose target register carries
   window provenance.
5. Emits a census, a slot classification, the composition grades and an
   explicit coverage-gap list.

Limits that the report repeats: only instructions whose destination register
can be resolved to a constant (or to "content of window slot S") are followed;
``blx``/``bx`` through a value produced elsewhere, and bases > ``NEAR`` below
the window, are not covered.  Absence of an access is therefore *scoped*.

Usage::

    python3 -I scripts/disassembly/t216_window_map.py            # census text
    python3 -I scripts/disassembly/t216_window_map.py --slots    # slot table
    python3 -I scripts/disassembly/t216_window_map.py --gaps     # coverage gaps
    python3 -I scripts/disassembly/t216_window_map.py --check    # assertions

Exit 0 = all self-checks passed.  Exit 2 = slice hash/size mismatch.  Exit 1 =
a self-check failed (a decoder or control regression in this script).
"""

from __future__ import annotations

import argparse
import os
import struct
import sys
from collections import defaultdict

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ANALYSIS_DIR = os.path.normpath(os.path.join(SCRIPT_DIR, "..", "analysis"))
if ANALYSIS_DIR not in sys.path:
    sys.path.insert(0, ANALYSIS_DIR)

import xhalf  # noqa: E402

try:  # independent second decoder, used only as a class cross-check
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
except Exception:  # pragma: no cover - documented fallback
    Cs = None

# --- window definition (from T-214 / F79) ----------------------------------

REC = 0x40E4DF02              # COLDDATA RAM record base (T-211, T-214)
REC_LEN = 0x400               # persisted record length
WIN_LO = REC                  # first byte a 0x1027 write can touch
WIN_HI = REC + 0x10000 + 0x10  # last write: offset 0xFFFF + 16 bytes, exclusive
COLDDATA_HI = REC + REC_LEN   # end of the persisted record

#: How far below the window a literal base may sit and still be followed.  A
#: base further below is only reachable with an offset larger than one window;
#: that is reported as a blind spot instead of being chased.
NEAR = 0x10000

#: Hard bounds so a malformed slice cannot make this script run away.
MAX_REGION = 0x4000
MAX_STEPS = 200_000
PATHS = 8

SLICE_END_VA = 0x40000000 + xhalf.APP_SIZE  # 0x40E38400

# --- A32 subset decoder ----------------------------------------------------
# Only the classes needed for address tracking are decoded; everything else is
# reported as 'other' and conservatively kills its destination register.

COND_AL = 0xE
COND_NV = 0xF

DP_OPCODES = {
    0x0: "and", 0x1: "eor", 0x2: "sub", 0x3: "rsb", 0x4: "add", 0x5: "adc",
    0x6: "sbc", 0x7: "rsc", 0x8: "tst", 0x9: "teq", 0xA: "cmp", 0xB: "cmn",
    0xC: "orr", 0xD: "mov", 0xE: "bic", 0xF: "mvn",
}


class Insn:
    __slots__ = ("va", "word", "cond", "kind", "rd", "rn", "rm", "imm",
                 "size", "load", "pre", "writeback", "rm_shift", "reglist",
                 "target", "text", "op")

    def __init__(self, va: int, word: int) -> None:
        self.va = va
        self.word = word
        self.cond = (word >> 28) & 0xF
        self.kind = "other"
        self.rd = self.rn = self.rm = None
        self.op = None
        self.imm = None
        self.size = 4
        self.load = None
        self.pre = True
        self.writeback = False
        self.rm_shift = None
        self.reglist = ()
        self.target = None
        self.text = ""

    def __repr__(self) -> str:  # pragma: no cover - diagnostics
        return "<%s @0x%08X %s>" % (self.kind, self.va, self.text)


def _sign(v: int, bits: int) -> int:
    return (v & ((1 << (bits - 1)) - 1)) - (v & (1 << (bits - 1)))


def decode(va: int, word: int) -> Insn:
    """Decode one A32 word into the subset this script reasons about.

    Class order follows the ARM ARM top-level encoding tree: coprocessor /
    unconditional first, then bits 27:25 (block transfer, branch, SDR), then
    bits 27:26 == 00 (MOVW/MOVT, extra load/store, multiply, data processing).
    """
    ins = Insn(va, word)
    cond = ins.cond

    if cond == COND_NV:
        if (word & 0x0FFFFFF0) == 0x012FFF10:
            ins.kind = "bx"
            ins.rm = word & 0xF
            ins.text = "bx r%d" % ins.rm
            return ins
        if (word & 0x0FFFFFF0) == 0x012FFF30:
            ins.kind = "blx_reg"
            ins.rm = word & 0xF
            ins.text = "blx r%d" % ins.rm
            return ins
        if ((word >> 25) & 0x7) == 0x5:
            ins.kind = "blx_imm"
            ins.target = xhalf.branch_target(word, va)
            ins.text = "blx 0x%08X" % ins.target
            return ins
        ins.text = "nv/neon 0x%08X" % word
        return ins

    if (word & 0x0FFFFFF0) == 0x012FFF30:
        ins.kind = "blx_reg"
        ins.rm = word & 0xF
        ins.text = "blx r%d" % ins.rm
        return ins
    if (word & 0x0FFFFFF0) == 0x012FFF10:
        ins.kind = "bx"
        ins.rm = word & 0xF
        ins.text = "bx r%d" % ins.rm
        return ins

    top = (word >> 25) & 0x7

    # ARMv7-A UDIV/SDIV: 0111 xxxx 1111 xxxx 0001 xxxx.  Dimension-less
    # alias of the bits-27:26==01 group; must be tested before SDR.
    if (word & 0x0FF0F0F0) in (0x0710F010, 0x0730F010):
        ins.kind = "div"
        ins.rd = (word >> 16) & 0xF
        ins.rn = (word >> 8) & 0xF
        ins.rm = word & 0xF
        ins.text = "%s r%d, r%d, r%d" % (
            "sdiv" if (word >> 21) & 1 else "udiv", ins.rd, ins.rn, ins.rm)
        return ins

    if top == 0x4:                                       # block transfer
        p = (word >> 24) & 1
        u = (word >> 23) & 1
        ins.load = bool((word >> 20) & 1)
        ins.rn = (word >> 16) & 0xF
        ins.writeback = bool((word >> 21) & 1)
        reglist = tuple(i for i in range(16) if (word >> i) & 1)
        ins.reglist = reglist
        ins.size = 4 * len(reglist)
        ins.kind = "ldm" if ins.load else "stm"
        if ins.rn == 0xD and ins.writeback:
            if ins.load and not p and u:
                ins.kind = "pop"
            elif (not ins.load) and p and not u:
                ins.kind = "push"
        ins.text = "%s r%d%s, {%s}" % (
            "ldm" if ins.load else "stm", ins.rn, "!" if ins.writeback else "",
            ",".join("r%d" % r for r in reglist))
        return ins

    if top == 0x5:                                       # B / BL
        ins.kind = "bl" if (word >> 24) & 1 else "b"
        ins.target = xhalf.branch_target(word, va)
        ins.text = "%s 0x%08X" % (ins.kind, ins.target)
        return ins

    if ((word >> 26) & 0x3) == 0x1:                      # single data transfer
        i = (word >> 25) & 1
        p = (word >> 24) & 1
        u = (word >> 23) & 1
        b = (word >> 22) & 1
        w = (word >> 21) & 1
        ins.load = bool((word >> 20) & 1)
        ins.rn = (word >> 16) & 0xF
        ins.rd = (word >> 12) & 0xF
        ins.pre = bool(p)
        ins.writeback = bool(w)
        ins.size = 1 if b else 4
        if i:
            ins.rm = word & 0xF
            ins.rm_shift = (word >> 7) & 0x1F
            ins.imm = None
        else:
            ins.imm = word & 0xFFF
            if not u:
                ins.imm = -ins.imm
        ins.kind = ("ldr_lit" if (not i and p and ins.rn == 0xF and ins.load)
                    else ("ldr" if ins.load else "str"))
        mnem = "ldrb" if b else ("ldr" if ins.load else "str")
        if i:
            off = "r%d%s" % (ins.rm, ", lsl #%d" % ins.rm_shift if ins.rm_shift else "")
        else:
            off = "#%d" % ins.imm
        if p:
            ins.text = "%s r%d, [r%d, %s]%s" % (
                mnem, ins.rd, ins.rn, off, "!" if w else "")
        else:
            ins.text = "%s r%d, [r%d], %s" % (mnem, ins.rd, ins.rn, off)
        return ins

    if ((word >> 26) & 0x3) == 0x0:
        if ((word >> 24) & 0xF) == 0x3:                  # MOVW / MOVT
            op = (word >> 20) & 0xF
            if op in (0x0, 0x4):
                ins.kind = "movw" if op == 0 else "movt"
                ins.rd = (word >> 12) & 0xF
                ins.imm = (((word >> 16) & 0xF) << 12) | (word & 0xFFF)
                ins.text = "%s r%d, #0x%X" % (ins.kind, ins.rd, ins.imm)
                return ins

        if ((word >> 25) & 1) == 0:
            # extra load/store family: bits 7:4 = 1SH1 (halfword, signed,
            # doubleword) and multiply (bits 7:4 = 1001)
            nib = (word >> 4) & 0xF
            p = (word >> 24) & 1
            u = (word >> 23) & 1
            # NOTE: in the extra-load/store family bit 22 is I with I=1
            # meaning *immediate* (opposite polarity to the single data
            # transfer encoding).  Getting this backwards mis-decodes
            # ``ldrh r3,[r3,#0x74]`` as a register-offset load.
            imm_form = (word >> 22) & 1
            w = (word >> 21) & 1
            lbit = (word >> 20) & 1
            rn = (word >> 16) & 0xF
            rd = (word >> 12) & 0xF
            if nib == 0x9 and ((word >> 8) & 0xF) == 0x0:
                ins.kind = "mul"
                ins.rd = (word >> 16) & 0xF
                ins.text = "mul r%d" % ins.rd
                return ins
            if nib in (0xB, 0xD, 0xF):
                ins.rn = rn
                ins.rd = rd
                ins.pre = bool(p)
                ins.writeback = bool(w)
                if nib == 0xB:
                    ins.size = 2
                    ins.load = bool(lbit)
                elif lbit:
                    ins.size = 2                       # LDRSB / LDRSH
                    ins.load = True
                else:
                    ins.size = 8                       # LDRD (0xD) / STRD (0xF)
                    ins.load = nib == 0xD
                if not imm_form:
                    ins.rm = word & 0xF
                    ins.text = "%s r%d, [r%d, r%d]" % (
                        "ldr" if ins.load else "str", rd, rn, ins.rm)
                else:
                    imm = (((word >> 8) & 0xF) << 4) | (word & 0xF)
                    ins.imm = imm if u else -imm
                    ins.text = "%s r%d, [r%d, #%d]" % (
                        "ldr" if ins.load else "str", rd, rn, ins.imm)
                ins.kind = "ldrx" if ins.load else "strx"
                return ins

            # data processing register
            op = (word >> 21) & 0xF
            ins.rd = (word >> 12) & 0xF
            ins.rn = (word >> 16) & 0xF
            ins.rm = word & 0xF
            ins.rm_shift = (word >> 7) & 0x1F
            ins.kind = "dp_reg"
            ins.op = op
            ins.text = "%s r%d, r%d, r%d" % (
                DP_OPCODES.get(op, "dp"), ins.rd, ins.rn, ins.rm)
            if op == 0xD:
                ins.rn = None
            if op in (0x8, 0x9, 0xA, 0xB):
                ins.rd = None
            return ins

        # data processing immediate
        op = (word >> 21) & 0xF
        ins.rd = (word >> 12) & 0xF
        ins.rn = (word >> 16) & 0xF
        rot = ((word >> 8) & 0xF) * 2
        imm8 = word & 0xFF
        imm = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8
        ins.imm = imm
        ins.kind = "dp_imm"
        ins.op = op
        ins.text = "%s r%d, r%d, #0x%X" % (
            DP_OPCODES.get(op, "dp"), ins.rd, ins.rn, imm)
        if op == 0xD:
            ins.rn = None
        if op in (0x8, 0x9, 0xA, 0xB):
            ins.rd = None
        return ins

    ins.text = "other 0x%08X" % word
    return ins


# --- register value lattice ------------------------------------------------

class Val:
    """A tracked register value.

    ``const``   exact 32-bit constant (many of these are window addresses).
    ``slot``    the register holds the *content* read from memory address
                ``slot``; ``dyn`` means the concrete address was not resolved
                (base + runtime index).
    ``derived`` the register holds ``derived + <unknown>`` (base + runtime
                index).  Used for REC+offset pointers such as the 0x1027 arm's
                ``add r1, REC, uxth(P1)``.
    """

    __slots__ = ("const", "slot", "dyn", "derived", "src")

    def __init__(self, const=None, slot=None, dyn=False, derived=None, src=None) -> None:
        self.const = const
        self.slot = slot
        self.dyn = dyn
        self.derived = derived
        self.src = src             # load/copy site that produced the value (hint)

    def key(self):
        # ``src`` is deliberately excluded: two paths that carry the same
        # provenance but through different load sites must still merge.
        return (self.const, self.slot, self.dyn, self.derived)

    def __eq__(self, other):
        return isinstance(other, Val) and self.key() == other.key()

    def __hash__(self):
        return hash(self.key())

    def __repr__(self) -> str:
        if self.const is not None:
            return "C(0x%X)" % (self.const & 0xFFFFFFFF)
        if self.derived is not None:
            return "D(0x%X+?)" % self.derived
        return "M(%s%s)" % ("dyn" if self.dyn else "0x%X" % self.slot,
                            "" if not self.dyn else "")


def _merge(a: dict, b: dict) -> dict:
    out = {}
    for reg, val in a.items():
        other = b.get(reg)
        if other is not None and other == val:
            out[reg] = val
    return out


def _in_window(addr: int, size: int = 1) -> bool:
    return addr < WIN_HI and addr + size > WIN_LO


# --- analysis --------------------------------------------------------------

#: Accepted capstone mnemonics per decoded class.  ``None`` means "any".
CLASS_MNEMONICS = {
    "ldr": ("ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldrd", "ldrt"),
    "str": ("str", "strb", "strh", "strd", "strt"),
    "ldrx": ("ldrh", "ldrsb", "ldrsh", "ldrd", "ldrht", "ldrsbt", "ldrsht"),
    "strx": ("strh", "strd", "strht"),
    "ldr_lit": ("ldr",),
    "ldm": ("ldm", "ldmia", "ldmib", "ldmda", "ldmdb", "pop"),
    "stm": ("stm", "stmia", "stmib", "stmda", "stmdb", "push"),
    "pop": ("pop",),
    "push": ("push",),
    "movw": ("movw", "movwge", "movwne"),
    "movt": ("movt",),
    "b": ("b",),
    "bl": ("bl",),
    "blx_imm": ("blx",),
    "blx_reg": ("blx",),
    "bx": ("bx", "bxj"),
    "dp_imm": ("add", "sub", "mov", "orr", "and", "bic", "eor", "mvn", "rsb",
               "adc", "sbc", "rsc", "cmp", "cmn", "tst", "teq"),
    "dp_reg": ("add", "sub", "mov", "orr", "and", "bic", "eor", "mvn", "rsb",
               "adc", "sbc", "rsc", "cmp", "cmn", "tst", "teq", "lsl", "lsr",
               "asr", "ror", "rrx"),
    "mul": ("mul", "mla", "mls", "umull", "smull", "umlal", "smlal"),
    "div": ("udiv", "sdiv"),
}


_ALL_MNEMONICS = {m for group in CLASS_MNEMONICS.values() for m in group}
_COND_SUFFIXES = ("eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc",
                  "hi", "ls", "ge", "lt", "gt", "le", "al")


def _base_mnemonic(mnemonic: str) -> str:
    """Strip an ARM condition suffix (capstone keeps it in ``mnemonic``)."""
    if mnemonic in _ALL_MNEMONICS:
        return mnemonic
    for suffix in _COND_SUFFIXES:
        if mnemonic.endswith(suffix) and mnemonic[:-len(suffix)] in _ALL_MNEMONICS:
            return mnemonic[:-len(suffix)]
    if mnemonic.endswith("s") and mnemonic[:-1] in _ALL_MNEMONICS:
        return mnemonic[:-1]            # flag-setting form: adds -> add
    return mnemonic


def _class_agrees(kind: str, mnemonic: str) -> bool:
    allowed = CLASS_MNEMONICS.get(kind)
    if allowed is None:
        return True                     # 'other' accepts anything
    return _base_mnemonic(mnemonic) in allowed


class WindowMap:
    def __init__(self) -> None:
        self.sl = xhalf.load_slice("app")
        self.blob = self.sl.read(0, self.sl.size)
        self.index = xhalf.FunctionIndex()
        self.capstone = (Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
                         if Cs is not None else None)
        self.mismatches: list[tuple[int, str, str]] = []
        self.anchors = self._find_anchors()
        self.regions = self._regions()
        self.accesses: list[dict] = []
        self.computed: list[dict] = []
        self.chases: list[dict] = []
        self.calls: list[dict] = []
        self.indirects: list[dict] = []
        self.region_notes: dict[int, str] = {}

    # -- anchor discovery ---------------------------------------------------
    def _find_anchors(self) -> dict[int, list[tuple[int, int]]]:
        """{pool_value: [(site_va, Rt), ...]} for window-addressable values."""
        out: dict[int, list[tuple[int, int]]] = defaultdict(list)
        off = 0
        n = len(self.blob) & ~3
        unpack = struct.Struct("<I").unpack_from
        while off < n:
            word = unpack(self.blob, off)[0]
            fields = xhalf._ldr_literal_fields(word, 0x40000000 + off)
            if fields is not None:
                rt, pool_va = fields
                pool_off = pool_va - 0x40000000
                if 0 <= pool_off and pool_off + 4 <= len(self.blob):
                    value = unpack(self.blob, pool_off)[0]
                    if WIN_LO - NEAR <= value < WIN_HI:
                        out[value].append((0x40000000 + off, rt))
            off += 4
        return out

    # -- region construction ------------------------------------------------
    def _region_extent(self, site: int) -> tuple[int, int, str]:
        rec = self.index.by_addr(site)
        if rec is not None:
            return rec["va"], min(rec["end_va"], rec["va"] + MAX_REGION), "index"
        pro = xhalf.find_prologue(self.sl, site)
        start = pro if pro is not None else max(0x40000000, site - 0x200)
        return start, min(site + 0x800, start + MAX_REGION), "prologue"

    def _regions(self) -> dict[int, dict]:
        regions: dict[int, dict] = {}
        for value, sites in sorted(self.anchors.items()):
            for site, rt in sites:
                start, end, how = self._region_extent(site)
                if start & 3:
                    start &= ~3
                if end > SLICE_END_VA:
                    end = SLICE_END_VA
                rec = regions.get(start)
                if rec is None:
                    insns, addrs = self._disassemble(start, end)
                    rec = {
                        "start": start,
                        "end": end,
                        "how": how,
                        "insns": insns,
                        "addr_index": addrs,
                        "seeds": defaultdict(dict),   # idx -> {reg: Val}
                    }
                    regions[start] = rec
                idx = rec["addr_index"].get(site)
                if idx is None:
                    continue
                rec["seeds"][idx + 1][rt] = Val(const=value)
        return regions

    def _disassemble(self, start: int, end: int):
        insns: list[Insn] = []
        addrs: dict[int, int] = {}
        code = self.blob[start - 0x40000000:end - 0x40000000]
        cap = {}
        if self.capstone is not None:
            for item in self.capstone.disasm(code, start):
                cap[item.address] = item.mnemonic
        va = start
        while va < end:
            word = struct.unpack_from("<I", self.blob, va - 0x40000000)[0]
            ins = decode(va, word)
            mnem = cap.get(va)
            if mnem is not None and not _class_agrees(ins.kind, mnem):
                ins.kind = "other"
                ins.text = "unsupported(%s)" % mnem
                self.mismatches.append((va, ins.kind, mnem, word))
            addrs[va] = len(insns)
            insns.append(ins)
            va += 4
        return insns, addrs

    # -- dataflow -----------------------------------------------------------
    def analyse(self) -> None:
        for start in sorted(self.regions):
            self._run_region(self.regions[start])
        self.accesses.sort(key=lambda a: (a["addr"], a["site"]))
        self.computed.sort(key=lambda a: (a["base"], a["site"]))
        self.chases.sort(key=lambda c: (c["slot"], c["site"]))
        self.calls.sort(key=lambda c: c["site"])
        self.indirects.sort(key=lambda i: i["site"])

    def _run_region(self, region: dict) -> None:
        """Path-sensitive constant/provenance dataflow.

        Up to ``PATHS`` distinct states are kept per instruction so that a
        conditional load of a window address is not lost when another path
        reaches the same join with a different value.  Beyond the cap the
        states are intersected (precision loss is recorded).
        """
        insns: list[Insn] = region["insns"]
        in_states: list[list[dict]] = [[] for _ in insns]
        work: list[tuple[int, dict]] = []
        for idx, state in region["seeds"].items():
            if 0 <= idx < len(insns):
                if dict(state) not in in_states[idx]:
                    in_states[idx].append(dict(state))
                    work.append((idx, dict(state)))
        steps = 0
        while work:
            idx, state = work.pop()
            steps += 1
            if steps > MAX_STEPS:
                self.region_notes[region["start"]] = "step cap"
                return
            ins = insns[idx]
            out = self._step(region, ins, state)
            for succ in self._succ(region, idx, ins):
                if succ is None or not (0 <= succ < len(insns)):
                    continue
                bucket = in_states[succ]
                if out in bucket:
                    continue
                if len(bucket) >= PATHS:
                    merged = bucket[0]
                    for other in bucket[1:]:
                        merged = _merge(merged, other)
                    merged = _merge(merged, out)
                    bucket.clear()
                    bucket.append(merged)
                    self.region_notes.setdefault(region["start"], "state cap")
                    work.append((succ, merged))
                else:
                    bucket.append(dict(out))
                    work.append((succ, dict(out)))

    def _succ(self, region: dict, idx: int, ins: Insn):
        end = len(region["insns"])
        fall = [idx + 1] if idx + 1 < end else []
        unconditional = ins.cond == COND_AL

        def both(target):
            tgt = region["addr_index"].get(target)
            if tgt is None:
                return fall
            return [tgt] if unconditional else [tgt, *fall]

        if ins.kind == "b":
            return both(ins.target)
        if ins.rd == 15 and ins.kind in ("ldr", "ldrx", "dp_reg", "dp_imm"):
            return [] if unconditional else fall
        if ins.kind in ("bx", "blx_reg"):
            return [] if unconditional else fall
        if ins.kind == "pop":
            if 15 in ins.reglist:
                return [] if unconditional else fall
            return fall
        if ins.kind == "ldm":
            if ins.load and 15 in ins.reglist:
                return [] if unconditional else fall
            return fall
        return fall

    # -- event recorders -----------------------------------------------------
    def _func_of(self, region, site):
        rec = self.index.by_addr(site)
        return (rec["va"] if rec else region["start"],
                (rec or {}).get("name") or "")

    def _record_access(self, region, ins, addr, size, rw, indexed, span=None):
        lo = addr
        hi = addr + (span if span is not None else size)
        if hi <= WIN_LO or lo >= WIN_HI:
            return
        fva, fname = self._func_of(region, ins.va)
        self.accesses.append({
            "site": ins.va,
            "addr": addr & 0xFFFFFFFF,
            "size": size,
            "span": span,
            "rw": rw,
            "indexed": indexed,
            "cond": ins.cond,
            "text": ins.text,
            "func": fva,
            "func_name": fname,
        })

    def _record_computed(self, region, ins, base, size, rw):
        if not (WIN_LO - 0x10000 <= base < WIN_HI):
            return
        fva, fname = self._func_of(region, ins.va)
        self.computed.append({
            "site": ins.va, "base": base, "size": size, "rw": rw,
            "cond": ins.cond, "func": fva, "func_name": fname, "text": ins.text,
        })

    def _record_chase(self, region, ins, slot, offset, rw, dyn):
        if not (WIN_LO <= slot < WIN_HI):
            return
        fva, fname = self._func_of(region, ins.va)
        self.chases.append({
            "site": ins.va, "slot": slot, "offset": offset, "rw": rw,
            "dyn": dyn, "func": fva, "func_name": fname, "text": ins.text,
        })

    # -- memory helpers ------------------------------------------------------
    def _pc_load(self, region, ins, state):
        """``ldr pc, [base, #off]`` / ``ldr pc, [base, idx]``."""
        base = state.get(ins.rn)
        addr = None
        dyn = False
        if base is not None and base.const is not None:
            if ins.rm is not None:
                idx = state.get(ins.rm)
                if idx is not None and idx.const is not None:
                    addr = (base.const + (idx.const << (ins.rm_shift or 0))) & 0xFFFFFFFF
                else:
                    addr, dyn = base.const, True
            else:
                addr = (base.const + (ins.imm or 0)) & 0xFFFFFFFF
        elif base is not None and base.derived is not None:
            addr, dyn = base.derived, True
        elif base is not None and base.slot is not None:
            self._record_chase(region, ins, base.slot, ins.imm or 0, "X", base.dyn)
            addr, dyn = base.slot, True
        fva, _ = self._func_of(region, ins.va)
        if addr is not None:
            self.indirects.append({
                "site": ins.va, "kind": "ldr_pc", "reg": 15,
                "slot": addr, "derived": None, "const": None, "dyn": dyn,
                "src": ins.va, "in_window": _in_window(addr, 4),
                "func": fva, "text": ins.text,
            })

    def _mem(self, region, ins, state, cond_ok):
        size = ins.size
        rw = "R" if ins.load else "W"
        if ins.load and ins.rd == 15:
            self._pc_load(region, ins, state)
            return state
        base = state.get(ins.rn)
        written = set()

        if ins.rm is not None:
            idxv = state.get(ins.rm)
            shift = ins.rm_shift or 0
            if base is not None and base.const is not None:
                if idxv is not None and idxv.const is not None:
                    addr = (base.const + (idxv.const << shift)) & 0xFFFFFFFF
                    self._record_access(region, ins, addr, size, rw, False)
                    if ins.load and cond_ok:
                        state[ins.rd] = Val(slot=addr, src=ins.va)
                else:
                    # known base, runtime index: any offset from the base
                    self._record_computed(region, ins, base.const, size, rw)
                    if ins.load and cond_ok:
                        state[ins.rd] = Val(slot=base.const, dyn=True, src=ins.va)
                written.add(ins.rn)
            elif base is not None and base.derived is not None:
                self._record_computed(region, ins, base.derived, size, rw)
                if ins.load and cond_ok:
                    state[ins.rd] = Val(slot=base.derived, dyn=True, src=ins.va)
            elif base is not None and base.slot is not None:
                self._record_chase(region, ins, base.slot, 0, rw, base.dyn)
                if ins.load and cond_ok:
                    state[ins.rd] = Val()
            elif ins.load and cond_ok:
                state[ins.rd] = Val()
            if ins.writeback and ins.rn is not None:
                state[ins.rn] = Val()
            return state

        off = ins.imm or 0
        eff = off if ins.pre else 0
        if base is not None and base.const is not None:
            addr = (base.const + eff) & 0xFFFFFFFF
            self._record_access(region, ins, addr, size, rw, False)
            if not ins.load and cond_ok:
                val = state.get(ins.rd)
                if val is not None and val.const is not None and size == 4:
                    self._note_stored(region, ins, addr, val.const)
            if ins.load and cond_ok:
                state[ins.rd] = Val(slot=addr, src=ins.va)
            if ins.writeback:
                state[ins.rn] = Val(const=(base.const + eff) & 0xFFFFFFFF)
        elif base is not None and base.derived is not None:
            self._record_computed(region, ins, (base.derived + eff) & 0xFFFFFFFF, size, rw)
            if ins.load and cond_ok:
                state[ins.rd] = Val(slot=(base.derived + eff) & 0xFFFFFFFF, dyn=True)
        elif base is not None and base.slot is not None:
            self._record_chase(region, ins, base.slot, off, rw, base.dyn)
            if ins.load and cond_ok:
                state[ins.rd] = Val()
        elif ins.load and cond_ok:
            state[ins.rd] = Val()
        if ins.writeback and ins.rn is not None:
            state[ins.rn] = Val()
        return state

    def _step(self, region: dict, ins: Insn, state: dict) -> dict:
        state = dict(state)
        cond_ok = ins.cond == COND_AL

        # --- literal loads --------------------------------------------------
        if ins.kind == "ldr_lit":
            imm = ins.word & 0xFFF
            pool_va = ins.va + 8 + (imm if (ins.word >> 23) & 1 else -imm)
            poff = pool_va - 0x40000000
            if 0 <= poff + 4 <= len(self.blob) and cond_ok:
                state[ins.rd] = Val(const=struct.unpack_from("<I", self.blob, poff)[0])
            elif cond_ok:
                state[ins.rd] = Val()
            return state

        # --- memory accesses ------------------------------------------------
        if ins.kind in ("ldr", "str", "ldrx", "strx"):
            return self._mem(region, ins, state, cond_ok)

        if ins.kind in ("ldm", "pop"):
            base = state.get(ins.rn)
            if ins.load:
                if base is not None and base.const is not None:
                    for pos, reg in enumerate(ins.reglist):
                        addr = (base.const + 4 * pos) & 0xFFFFFFFF
                        self._record_access(region, ins, addr, 4, "R", False)
                        if cond_ok:
                            state[reg] = Val(slot=addr, src=ins.va)
                elif base is not None and base.derived is not None:
                    self._record_computed(region, ins, base.derived, 4 * len(ins.reglist), "R")
                    if cond_ok:
                        for reg in ins.reglist:
                            state[reg] = Val()
                else:
                    if cond_ok:
                        for reg in ins.reglist:
                            state[reg] = Val()
                if ins.writeback and ins.rn is not None:
                    state[ins.rn] = Val()
                return state
            if base is not None and base.const is not None:
                for pos, reg in enumerate(ins.reglist):
                    addr = (base.const + 4 * pos) & 0xFFFFFFFF
                    self._record_access(region, ins, addr, 4, "W", False)
                    val = state.get(reg)
                    if val is not None and val.const is not None:
                        self._note_stored(region, ins, addr, val.const)
            elif base is not None and base.derived is not None:
                self._record_computed(region, ins, base.derived, 4 * len(ins.reglist), "W")
            if ins.writeback and ins.rn is not None:
                state[ins.rn] = Val()
            return state

        # --- register transfers ---------------------------------------------
        if ins.kind in ("movw", "movt"):
            if cond_ok:
                prev = state.get(ins.rd)
                if ins.kind == "movw":
                    state[ins.rd] = Val(const=ins.imm)
                else:
                    hi = (ins.imm << 16) & 0xFFFFFFFF
                    if prev is not None and prev.const is not None:
                        state[ins.rd] = Val(const=hi | (prev.const & 0xFFFF))
                    else:
                        state[ins.rd] = Val(const=hi)
            return state

        if ins.kind == "dp_imm":
            op = ins.op
            if cond_ok and ins.rd is not None:
                rn = state.get(ins.rn) if ins.rn is not None else None
                if op == 0xD:
                    state[ins.rd] = Val(const=ins.imm)
                elif op in (0x4, 0x2) and rn is not None and rn.const is not None:
                    val = rn.const + ins.imm if op == 0x4 else rn.const - ins.imm
                    state[ins.rd] = Val(const=val & 0xFFFFFFFF)
                elif op in (0x4, 0x2) and rn is not None and rn.derived is not None:
                    val = rn.derived + ins.imm if op == 0x4 else rn.derived - ins.imm
                    state[ins.rd] = Val(derived=val & 0xFFFFFFFF)
                elif op == 0xC and rn is not None and rn.const is not None:
                    state[ins.rd] = Val(const=rn.const | ins.imm)
                elif op == 0x0 and rn is not None and rn.const is not None:
                    state[ins.rd] = Val(const=rn.const & ins.imm)
                elif op == 0xE and rn is not None and rn.const is not None:
                    state[ins.rd] = Val(const=rn.const & (~ins.imm & 0xFFFFFFFF))
                else:
                    state[ins.rd] = Val()
            return state

        if ins.kind == "dp_reg":
            op = ins.op
            if ins.rd == 15:
                rn = state.get(ins.rn) if ins.rn is not None else None
                rm = state.get(ins.rm) if ins.rm is not None else None
                val = rm if op == 0xD else (rn if rn is not None else rm)
                if val is not None and (val.const is not None or val.slot is not None
                                        or val.derived is not None):
                    fva, _ = self._func_of(region, ins.va)
                    self.indirects.append({
                        "site": ins.va, "kind": "mov_pc" if op == 0xD else "add_pc",
                        "reg": ins.rm, "slot": val.slot, "derived": val.derived,
                        "const": val.const, "dyn": val.dyn,
                        "in_window": ((val.const is not None and _in_window(val.const, 4))
                                      or (val.slot is not None and _in_window(val.slot, 4))
                                      or (val.derived is not None and _in_window(val.derived, 4))),
                        "func": fva, "text": ins.text,
                    })
                return state
            if cond_ok and ins.rd is not None:
                rn = state.get(ins.rn) if ins.rn is not None else None
                rm = state.get(ins.rm) if ins.rm is not None else None
                if op == 0xD and not ins.rm_shift:
                    if rm is not None:
                        state[ins.rd] = Val(const=rm.const, slot=rm.slot,
                                            dyn=rm.dyn, derived=rm.derived,
                                            src=rm.src)
                    else:
                        state[ins.rd] = Val()
                elif op in (0x4, 0x2):
                    a = rn.const if rn is not None else None
                    b = rm.const if rm is not None else None
                    if ins.rm_shift and b is not None:
                        b = (b << ins.rm_shift) & 0xFFFFFFFF
                    if a is not None and b is not None:
                        val = a + b if op == 0x4 else a - b
                        state[ins.rd] = Val(const=val & 0xFFFFFFFF)
                    else:
                        # window-derived pointer with an unknown index
                        base = None
                        for cand in (rn, rm):
                            if cand is None:
                                continue
                            if cand.const is not None and cand.const >= WIN_LO - 0x10000:
                                base = cand.const
                            elif cand.derived is not None:
                                base = cand.derived
                        state[ins.rd] = Val(derived=base) if base is not None else Val()
                elif op == 0xC:
                    a = rn.const if rn is not None else None
                    b = rm.const if rm is not None else None
                    if a is not None and b is not None:
                        state[ins.rd] = Val(const=a | b)
                    else:
                        state[ins.rd] = Val()
                else:
                    state[ins.rd] = Val()
            return state

        if ins.kind == "mul":
            if cond_ok:
                state[ins.rd] = Val()
            return state

        # --- control ---------------------------------------------------------
        if ins.kind in ("bl", "blx_imm"):
            self._record_call(region, ins, state)
            if cond_ok:
                for reg in (0, 1, 2, 3, 12, 14):
                    state[reg] = Val()
            return state

        if ins.kind == "blx_reg":
            self._record_indirect(region, ins, state, "blx_reg")
            if cond_ok:
                for reg in (0, 1, 2, 3, 12, 14):
                    state[reg] = Val()
            return state

        if ins.kind == "bx":
            self._record_indirect(region, ins, state, "bx")
            return state

        if ins.kind == "b":
            return state

        if cond_ok and ins.rd is not None:
            state[ins.rd] = Val()
        return state

    def _is_code(self, value: int) -> bool:
        """True when ``value`` lies inside an indexed function body.

        Scoped: the Ghidra index covers 38.5% of the slice, so a False result
        means "not proven code", not "data".
        """
        return self.index.by_addr(value) is not None

    # -- event helpers ------------------------------------------------------
    def _record_call(self, region, ins: Insn, state: dict) -> None:
        args = []
        for reg in (0, 1, 2, 3):
            val = state.get(reg)
            if val is None:
                continue
            if val.const is not None and WIN_LO - 0x10000 <= val.const < WIN_HI:
                args.append({"reg": reg, "kind": "addr", "value": val.const})
            elif val.derived is not None and WIN_LO - 0x10000 <= val.derived < WIN_HI:
                args.append({"reg": reg, "kind": "addr+index", "value": val.derived})
            elif val.slot is not None and WIN_LO <= val.slot < WIN_HI:
                args.append({"reg": reg, "kind": "loaded", "value": val.slot})
        if not args:
            return
        fva, _ = self._func_of(region, ins.va)
        self.calls.append({
            "site": ins.va, "callee": ins.target, "args": args,
            "func": fva, "text": ins.text,
        })

    def _record_indirect(self, region, ins: Insn, state: dict, kind: str) -> None:
        reg = ins.rm
        val = state.get(reg)
        if val is None:
            return
        slot = val.slot
        derived = val.derived
        if slot is None and derived is None and val.const is None:
            return
        fva, _ = self._func_of(region, ins.va)
        self.indirects.append({
            "site": ins.va, "kind": kind, "reg": reg,
            "slot": slot, "derived": derived, "const": val.const,
            "dyn": val.dyn, "src": val.src,
            "in_window": (slot is not None and _in_window(slot, 4))
                         or (derived is not None and _in_window(derived, 4))
                         or (val.const is not None and _in_window(val.const, 4)),
            "func": fva, "text": ins.text,
        })

    def _note_stored(self, region, ins: Insn, addr: int, value: int) -> None:
        if not _in_window(addr, 4):
            return
        if WIN_LO <= value < WIN_HI:
            rw = "W-windowptr"
        elif self._is_code(value):
            rw = "W-codeptr"
        elif 0x40000000 <= value < SLICE_END_VA:
            rw = "W-imageptr"
        else:
            return
        fva, fname = self._func_of(region, ins.va)
        self.accesses.append({
            "site": ins.va, "addr": addr, "size": 4, "span": None, "rw": rw,
            "indexed": False, "cond": ins.cond, "text": ins.text,
            "func": fva, "func_name": fname, "value": value,
        })

    # -- reporting ----------------------------------------------------------
    def coverage(self) -> list[tuple[int, int]]:
        hits = []
        for acc in self.accesses:
            lo = max(acc["addr"], WIN_LO)
            hi = min(acc["addr"] + acc["size"], WIN_HI)
            if hi > lo:
                hits.append((lo, hi))
        hits.sort()
        merged = []
        for lo, hi in hits:
            if merged and lo <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
            else:
                merged.append((lo, hi))
        return merged

    def gaps(self, min_len: int = 0x40) -> list[tuple[int, int]]:
        merged = self.coverage()
        out = []
        cur = WIN_LO
        for lo, hi in merged:
            if lo - cur >= min_len:
                out.append((cur, lo))
            cur = max(cur, hi)
        if WIN_HI - cur >= min_len:
            out.append((cur, WIN_HI))
        return out


# --- classification --------------------------------------------------------

#: Known fields of the persisted COLDDATA record (T-211/T-213/T-214/T-173).
RECORD_FIELDS = [
    (0x04, 2, "record: +4 forced to 2 by the Clbt save wrapper (T-211)"),
    (0x06, 2, "record: +6 forced to 0 by the Clbt save wrapper"),
    (0x08, 2, "record: +8 forced to 6 by the Clbt save wrapper"),
    (0x0C, 0x14, "record: serial/barcode block (0x1024; also read by 0x1023)"),
    (0x24, 4, "record+0x24 (separate base constant 0x40E4DF26; T-216 census)"),
    (0x3E, 8, "record: user-ID block (0x1022)"),
    (0x68, 2, "record: FgBootType (T-173)"),
    (0x6A, 2, "record: FgUsbMode (T-173/T-175)"),
    (0x74, 2, "record: settings/RawSaveMode byte (T-113)"),
    (0xC4, 2, "record: language setting (0x1021)"),
    (0x3FE, 2, "record: COLDDATA checksum (recomputed on save)"),
]


def classify(addr: int, size: int) -> str:
    off = addr - REC
    for foff, flen, label in RECORD_FIELDS:
        if off < foff + flen and off + max(size, 1) > foff:
            return label
    if addr < COLDDATA_HI:
        return "COLDDATA record (other field)"
    return "BSS above the COLDDATA record"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--slots", action="store_true", help="print the slot table")
    ap.add_argument("--gaps", action="store_true", help="print un-referenced ranges")
    ap.add_argument("--check", action="store_true", help="self-checks only")
    ap.add_argument("--full", action="store_true", help="print every access")
    args = ap.parse_args()

    try:
        wm = WindowMap()
    except xhalf.ArtifactError as exc:
        print("SLICE ERROR: %s" % exc, file=sys.stderr)
        return 2

    wm.analyse()

    if args.check:
        return self_checks(wm)

    print("T-216 window map — %s" % wm.sl.path)
    print("slice SHA-256 %s, size %d (0x%X)" % (wm.sl.sha256, wm.sl.size, wm.sl.size))
    print("window [0x%08X, 0x%08X)  record [0x%08X, 0x%08X)"
          % (WIN_LO, WIN_HI, REC, COLDDATA_HI))
    print("anchors: %d distinct pool values, %d sites; regions: %d"
          % (len(wm.anchors), sum(len(v) for v in wm.anchors.values()),
             len(wm.regions)))

    if args.full:
        print("\n-- accesses ---------------------------------------------------")
        seen_acc = set()
        for acc in wm.accesses:
            key = (acc["site"], acc["addr"], acc["rw"], acc["size"])
            if key in seen_acc:
                continue
            seen_acc.add(key)
            print("0x%08X %s size=%-2d addr=0x%08X func=0x%08X %-28s %s"
                  % (acc["site"], acc["rw"], acc["size"], acc["addr"],
                     acc["func"], acc["func_name"] or "-", acc["text"]))

    print("\n-- 4 KiB page summary -----------------------------------------")
    pages: dict[int, list] = {}
    for acc in wm.accesses:
        pages.setdefault(acc["addr"] & ~0xFFF, []).append(acc)
    for page in sorted(pages):
        items = pages[page]
        funcs = {a["func"] for a in items}
        print("0x%08X  refs=%3d  r=%3d w=%3d  funcs=%2d  bytes=%d/%d"
              % (page, len(items),
                 sum(1 for a in items if a["rw"].startswith("R")),
                 sum(1 for a in items if a["rw"].startswith("W")),
                 len(funcs), len({a["addr"] for a in items}), 0x1000))

    print("\n-- slot table -------------------------------------------------")
    print(slot_table(wm, verbose=args.slots))

    print("\n-- call sites receiving window addresses ----------------------")
    seen_calls = set()
    for call in wm.calls:
        key = (call["site"], call["callee"],
               tuple((a["reg"], a["kind"], a["value"]) for a in call["args"]))
        if key in seen_calls:
            continue
        seen_calls.add(key)
        print("0x%08X bl 0x%08X args=%s  %s" % (
            call["site"], call["callee"],
            ";".join("r%d:%s:0x%X" % (a["reg"], a["kind"], a["value"]) for a in call["args"]),
            call["text"]))

    print("\n-- indirect branches: exact window slot -----------------------")
    seen = set()
    for ind in wm.indirects:
        if not ind["in_window"] or ind["dyn"]:
            continue
        if ind["site"] in seen:
            continue
        seen.add(ind["site"])
        print("0x%08X %-8s r%d <- [0x%08X] load@%s func=0x%08X %s" % (
            ind["site"], ind["kind"], ind["reg"], ind["slot"],
            ("0x%08X" % ind["src"]) if ind["src"] else "?", ind["func"], ind["text"]))
    print("\n-- indirect branches: window base + unresolved index ----------")
    seen = set()
    for ind in wm.indirects:
        if not ind["in_window"] or not ind["dyn"]:
            continue
        if ind["site"] in seen:
            continue
        seen.add(ind["site"])
        print("0x%08X %-8s r%d <- base 0x%08X + index  load@%s func=0x%08X" % (
            ind["site"], ind["kind"], ind["reg"], ind["slot"],
            ("0x%08X" % ind["src"]) if ind["src"] else "?", ind["func"]))

    print("\n-- decoder/classifier disagreements (skipped) ---------------")
    seen = set()
    for va, kind, mnem, word in wm.mismatches:
        if va in seen:
            continue
        seen.add(va)
        print("0x%08X my=%-8s capstone=%-8s word=0x%08X" % (va, kind, mnem, word))
    print("distinct disagreement sites: %d" % len(seen))

    print("\n-- coverage gaps (>= 0x40 un-referenced bytes) ----------------")
    gaps = wm.gaps(0x40)
    covered = sum(hi - lo for lo, hi in wm.coverage())
    print("covered bytes: %d of %d (%.1f%%)"
          % (covered, WIN_HI - WIN_LO, 100.0 * covered / (WIN_HI - WIN_LO)))
    for lo, hi in gaps:
        print("  [0x%08X, 0x%08X)  %d B" % (lo, hi, hi - lo))

    return self_checks(wm)


def slot_table(wm: "WindowMap", verbose: bool = False) -> str:
    """One line per 4-byte slot (or narrower hit) with its access summary."""
    slots: dict[int, dict] = {}
    for acc in wm.accesses:
        base = acc["addr"]
        rec = slots.setdefault(base, {"reads": [], "writes": [], "sizes": set(),
                                      "funcs": set(), "raw": []})
        (rec["writes"] if acc["rw"].startswith("W") else rec["reads"]).append(acc)
        rec["sizes"].add(acc["size"])
        rec["funcs"].add(acc["func"])
        rec["raw"].append(acc)
    lines = []
    for addr in sorted(slots):
        rec = slots[addr]
        kind = classify(addr, max(rec["sizes"]))
        lines.append(
            "0x%08X off=0x%+6X r=%2d w=%2d sizes=%-8s funcs=%2d  %s"
            % (addr, addr - REC, len(rec["reads"]), len(rec["writes"]),
               ",".join(str(s) for s in sorted(rec["sizes"])),
               len(rec["funcs"]), kind))
        if verbose:
            shown = set()
            for acc in rec["raw"]:
                key = (acc["site"], acc["rw"], acc["size"])
                if key in shown:
                    continue
                shown.add(key)
                lines.append("       %s 0x%08X func=0x%08X %s"
                             % (acc["rw"], acc["site"], acc["func"], acc["text"]))
    return "\n".join(lines)


def self_checks(wm: "WindowMap") -> int:
    """Controls on the decoders, the arithmetic and the census shape."""
    results = []

    def check(name, cond, detail=""):
        results.append((name, bool(cond), detail))

    # CTL-1: a known unconditional branch word decodes to its known target.
    # 0x405CA434 is not a branch; 0x405CA44C = 0A000024 -> 0x405CA4E4 (T-215).
    w = struct.unpack_from("<I", wm.blob, 0x405CA44C - 0x40000000)[0]
    ins = decode(0x405CA44C, w)
    check("CTL-1 branch target", ins.kind == "b" and ins.target == 0x405CA4E4,
          "%s -> 0x%X" % (ins.kind, ins.target or 0))

    # CTL-2: LDR-literal in the 0x1027 write arm loads REC (T-215 0x405CAD44).
    w = struct.unpack_from("<I", wm.blob, 0x405CAD44 - 0x40000000)[0]
    ins = decode(0x405CAD44, w)
    pool = 0x405CAD44 + 8 + (w & 0xFFF if (w >> 23) & 1 else -(w & 0xFFF))
    pv = struct.unpack_from("<I", wm.blob, pool - 0x40000000)[0]
    check("CTL-2 literal REC", ins.kind == "ldr_lit" and pv == REC,
          "%s pool=0x%X val=0x%X" % (ins.kind, pool, pv))

    # CTL-3: ADD-immediate decode (0x405CACB8 = add r1,r1,r5 is reg; use
    # 0x405CACB4 E3A02010 mov r2,#0x10 instead as an immediate control).
    w = struct.unpack_from("<I", wm.blob, 0x405CACB4 - 0x40000000)[0]
    ins = decode(0x405CACB4, w)
    check("CTL-3 dp immediate", ins.kind == "dp_imm" and ins.rd == 2 and ins.imm == 0x10,
          "%s rd=%s imm=%s" % (ins.kind, ins.rd, ins.imm))

    # CTL-4: the memcpy target of the write arm: add r0,r5-ish is register form;
    # use 0x405CAD48 ldr r1,[pc] -> staging+8 = 0x413E3310 (T-215).
    w = struct.unpack_from("<I", wm.blob, 0x405CAD48 - 0x40000000)[0]
    ins = decode(0x405CAD48, w)
    imm = w & 0xFFF
    pool = 0x405CAD48 + 8 + (imm if (w >> 23) & 1 else -imm)
    pv = struct.unpack_from("<I", wm.blob, pool - 0x40000000)[0]
    check("CTL-4 staging literal", ins.kind == "ldr_lit" and pv == 0x413E3310,
          "0x%X" % pv)

    # CTL-5: window arithmetic is exact and end-exclusive.
    check("CTL-5 window extent", WIN_HI == 0x40E5DF12 and WIN_HI - WIN_LO == 0x10010,
          "0x%X..0x%X" % (WIN_LO, WIN_HI))
    check("CTL-6 record inside window", COLDDATA_HI == 0x40E4E302
          and WIN_LO < COLDDATA_HI < WIN_HI)

    # CTL-7: the census must have found the 0x1027 handler's own REC reference.
    sites = {s for v in wm.anchors.values() for s, _ in v}
    check("CTL-7 handler references REC", 0x405CAD44 in sites)

    # CTL-8: a negative control — no anchor site may be inside the window.
    check("CTL-8 anchors are code", all(not _in_window(s, 4) for s in sites))

    # CTL-10: the UDIV alias that produced the first false "ldr pc" in this
    # script.  Both decoders must agree that 0xE731F211 is a divide.
    w = struct.unpack_from("<I", wm.blob, 0x4004BC50 - 0x40000000)[0]
    ins = decode(0x4004BC50, w)
    cap = None
    if wm.capstone is not None:
        for item in wm.capstone.disasm(wm.blob[0x4004BC50 - 0x40000000:
                                              0x4004BC50 - 0x40000000 + 4],
                                       0x4004BC50):
            cap = item.mnemonic
    check("CTL-10 udiv not ldr", ins.kind == "div" and cap in ("udiv", "sdiv"),
          "my=%s capstone=%s" % (ins.kind, cap))

    # CTL-11: the T-211 REC literal sites must all be anchors of this census.
    t211 = [0x4012526C, 0x40125284, 0x4051D918, 0x405219A4, 0x40125D9C,
            0x405DAA48, 0x405DAB00, 0x405DD874, 0x405DD8A0, 0x40518C10]
    missing = [hex(s) for s in t211 if s not in sites]
    check("CTL-11 T-211 anchors", not missing, ",".join(missing) or "all present")

    # CTL-12: a known field read: 0x4051F76C ldrh r3,[REC,#0x74] (T-113).
    acc = [a for a in wm.accesses if a["site"] == 0x4051F770
           and a["addr"] == 0x40E4DF76 and a["rw"] == "R"]
    check("CTL-12 REC+0x74 read", bool(acc), "%d record(s)" % len(acc))

    # CTL-13: the control-transfer trio through the SD object slot.
    trio = {(i["site"], i["slot"]) for i in wm.indirects
            if i["slot"] == 0x40E4E3F4 and not i["dyn"]}
    check("CTL-13 callback trio",
          {(0x4004EFC0, 0x40E4E3F4), (0x4004F948, 0x40E4E3F4),
           (0x4004FE54, 0x40E4E3F4)} <= trio,
          "%d exact consumers" % len(trio))

    # CTL-14: negative control — an address no census site reaches.
    check("CTL-14 empty tail", not [a for a in wm.accesses
                                    if a["addr"] <= 0x40E55000 < a["addr"] + a["size"]])

    # CTL-15: no recorded access may claim a code pointer into the window
    # unless the value is inside an indexed function (the string-pointer trap).
    bad = [a for a in wm.accesses if a["rw"] == "W-codeptr"
           and not wm._is_code(a.get("value", -1))]
    check("CTL-15 codeptr class", not bad, "%d suspicious" % len(bad))

    # CTL-9: every recorded access intersects the window (end-exclusive).
    bad = [a for a in wm.accesses if not _in_window(a["addr"], a["size"])]
    check("CTL-9 access bounds", not bad, "%d out-of-window" % len(bad))

    print("\n-- self-checks ------------------------------------------------")
    fails = 0
    for name, ok, detail in results:
        print("%-28s %s %s" % (name, "PASS" if ok else "FAIL", detail))
        fails += 0 if ok else 1
    print("%d PASS, %d FAIL" % (len(results) - fails, fails))
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
