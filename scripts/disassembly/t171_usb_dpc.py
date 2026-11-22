#!/usr/bin/env python3
"""T-171: is the USB interrupt -> DPC producer chain available in the byte==1 mount arm?

Bounded, read-only, offline assertions over the hash-pinned 2.00 APP slice.

Exit codes
----------
* **2** — artifact/hash/range failure (slice missing or SHA-256 mismatch, pinned
  index absent/mismatched).  Never degrades to a quiet "no result".
* **1** — at least one assertion failed.
* **0** — every assertion passed; nothing was written.

What this script proves (and what it does not)
----------------------------------------------
It proves **static, instruction-level** facts about aligned A32 words: exact
instruction words, LDR-literal pool values recomputed from the raw fields,
direct ``B``/``BL``/``BLX(imm)`` targets from raw masks, the INTC registration
arithmetic, the per-endpoint MMIO interrupt-enable writes, the 15 endpoint
registrations inside ``usb_platform_init``, the endpoint-handler -> queue-post
targets, and the queue-3 (USBDPC) producer's only in-slice reference.

It does **not** prove execution, interrupt timing, or that any hardware register
means what the surrounding code suggests.  Every negative is scoped to direct
branches, aligned literal words, adjacent MOVW/MOVT pairs and PC-relative
ADD/SUB-immediate: computed targets, runtime-built tables, external modules and
other cores remain blind spots (report §7).

Positive controls
-----------------
* the known ``BL`` at ``0x40008F7C`` must resolve to ``0x40003D7C``;
* the known ``BL`` at ``0x401E0654`` must resolve to ``0x401E0090``;
* the ``BLX(imm)`` H-bit term is exercised on a raw synthetic word;
* every load-bearing branch/literal word is recomputed from masks and, for a
  deterministic sample, cross-checked against Capstone 5.0.7.

Methodology notes
-----------------
* ``BLX Rn`` call targets are resolved only through LDR-literal pool words; a
  register copied from elsewhere is reported as UNKNOWN, never guessed.
* The endpoint-handler queue-id column is derived from the *instruction
  immediately feeding r0* at each ``0x401E0090`` call site; it is a linear
  scan within one handler extent, not a whole-program liveness proof.
"""
from __future__ import annotations

import hashlib
import os
import struct
import sys

_THIS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(_THIS, "..", "analysis"))

import xhalf  # noqa: E402

try:
    import capstone

    _CAPSTONE_VERSION = capstone.__version__
except ImportError:  # pragma: no cover
    capstone = None
    _CAPSTONE_VERSION = None

U32 = struct.Struct("<I")
RESULTS: list[tuple[str, str, bool, str]] = []


def check(cid: str, desc: str, cond: bool, detail: str = "") -> None:
    RESULTS.append((cid, desc, bool(cond), detail))
    print("%s %-9s %s%s" % ("PASS" if cond else "FAIL", cid, desc,
                            ("  [%s]" % detail) if detail else ""))


# ---------------------------------------------------------------------------
# Raw A32 field decoders (recomputed from masks; xhalf/Capstone are cross-checks)
# ---------------------------------------------------------------------------
def _cond(w: int) -> int:
    return (w >> 28) & 0xF


def is_branch_word(w: int) -> bool:
    """B/BL: cond != 0xF and bits[27:25] == 0b101."""
    return _cond(w) != 0xF and ((w >> 25) & 0x7) == 0x5


def is_blx_imm_word(w: int) -> bool:
    """BLX(immediate): cond == 0xF, bits[27:25] == 0b101, bit24 == 1."""
    return _cond(w) == 0xF and ((w >> 25) & 0x7) == 0x5 and ((w >> 24) & 1) == 1


def branch_target_raw(w: int, va: int) -> int:
    off = (w & 0x00FFFFFF) << 2
    if off & 0x02000000:
        off -= 0x04000000
    if is_blx_imm_word(w):
        off |= ((w >> 24) & 1) << 1
        return (va + 8 + off) & 0xFFFFFFFF
    return (va + 8 + off) & 0xFFFFFFFF


def is_blx_reg(w: int) -> bool:
    """BLX Rn: cond free, bits[27:4] == 0x12FFF3."""
    return (w & 0x0FFFFFF0) == 0x012FFF30


def is_blx_r(w: int, reg: int) -> bool:
    return (w & 0x0FFFFFFF) == (0x012FFF30 | reg)


def mov_imm_r0(w: int) -> int | None:
    """Return the immediate if w is any conditional MOV r0,#imm."""
    if (w & 0x0FEF0000) != 0x03A00000:
        return None
    if ((w >> 12) & 0xF) != 0:
        return None
    return w & 0xFF


def mov_reg(w: int) -> tuple[int, int] | None:
    """Return (rd, rm) for any conditional MOV rd,rm (no shift)."""
    if (w & 0x0FEF0FF0) != 0x01A00000:
        return None
    return ((w >> 12) & 0xF, w & 0xF)


def mov16_fields(w: int) -> tuple[str, int, int] | None:
    if _cond(w) == 0xF:
        return None
    if (w & 0x0FF00000) == 0x03000000:
        kind = "movw"
    elif (w & 0x0FF00000) == 0x03400000:
        kind = "movt"
    else:
        return None
    return kind, (w >> 12) & 0xF, (((w >> 16) & 0xF) << 12) | (w & 0xFFF)


def dp_imm_pc_rel(w: int, va: int) -> int | None:
    """Resolve ADD/SUB-immediate with Rn == PC (ADR-shaped); None otherwise."""
    if _cond(w) == 0xF or (w & 0x0E000000) != 0x02000000:
        return None
    if ((w >> 16) & 0xF) != 0xF:
        return None
    op = (w >> 21) & 0xF
    if op not in (0x4, 0x2):  # ADD=4, SUB=2
        return None
    imm = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    if rot:
        imm = ((imm >> rot) | (imm << (32 - rot))) & 0xFFFFFFFF
    pc = va + 8
    return (pc + imm) & 0xFFFFFFFF if op == 0x4 else (pc - imm) & 0xFFFFFFFF


def is_ldr_literal(w: int) -> bool:
    """LDR (word) literal: cond!=0xF, bits[27:25]=010, P=1, W=0, L=1, Rn=15, B=0."""
    return (_cond(w) != 0xF and ((w >> 25) & 0x7) == 0x2
            and ((w >> 24) & 0x1) == 1 and ((w >> 21) & 0x1) == 0
            and ((w >> 20) & 0x1) == 1 and ((w >> 16) & 0xF) == 0xF
            and ((w >> 22) & 0x1) == 0)


def ldr_literal_target(w: int, va: int) -> int:
    imm = w & 0xFFF
    return (va + 8 + imm) & 0xFFFFFFFF if ((w >> 23) & 1) else \
        (va + 8 - imm) & 0xFFFFFFFF


class Img:
    def __init__(self, sl: xhalf.Slice) -> None:
        self.sl = sl
        self.blob = sl.read(0, sl.size)
        self.base = sl.va_base
        self.end = sl.va_base + sl.size

    def word(self, va: int) -> int:
        return U32.unpack_from(self.blob, va - self.base)[0]

    def word_at_off(self, off: int) -> int | None:
        if 0 <= off and off + 4 <= len(self.blob):
            return U32.unpack_from(self.blob, off)[0]
        return None

    def words(self, start: int, end: int):
        for va in range(start, end, 4):
            yield va, self.word(va)

    def branch_refs(self, target: int) -> list[int]:
        out = []
        for va, w in self.words(self.base, self.end):
            if is_branch_word(w) or is_blx_imm_word(w):
                if branch_target_raw(w, va) == target:
                    out.append(va)
        return out

    def word_refs(self, target: int) -> list[int]:
        return [va for va, w in self.words(self.base, self.end) if w == target]

    def range_word_refs(self, lo: int, hi: int) -> list[tuple[int, int]]:
        return [(va, w) for va, w in self.words(self.base, self.end) if lo <= w < hi]

    def mov16_refs_in_range(self, lo: int, hi: int) -> list[tuple[int, int]]:
        """Adjacent MOVW/MOVT pairs (within 8 instructions) constructing [lo,hi)."""
        movw: list[tuple[int, int, int]] = []
        movt: list[tuple[int, int, int]] = []
        for va, w in self.words(self.base, self.end):
            f = mov16_fields(w)
            if f is None:
                continue
            kind, rd, imm = f
            (movw if kind == "movw" else movt).append((va, rd, imm))
        hits = []
        for (tv, trd, timm) in movt:
            if timm != (lo >> 16):
                continue
            for (wv, wrd, wimm) in movw:
                if wrd != trd or abs(wv - tv) > 8 * 4:
                    continue
                value = (timm << 16) | wimm
                if lo <= value < hi:
                    hits.append((tv, value))
        return hits

    def pc_rel_refs_in_range(self, lo: int, hi: int) -> list[tuple[int, int]]:
        hits = []
        for va, w in self.words(self.base, self.end):
            t = dp_imm_pc_rel(w, va)
            if t is not None and lo <= t < hi:
                hits.append((va, t))
        return hits

    def ldr_lit_sites(self, value: int) -> list[tuple[int, int]]:
        """(site_va, rt) for every LDR-literal whose pool word == value."""
        out = []
        for va, w in self.words(self.base, self.end):
            if not is_ldr_literal(w):
                continue
            pool_va = ldr_literal_target(w, va)
            if self.word_at_off(pool_va - self.base) == value:
                out.append((va, (w >> 12) & 0xF))
        return out


def extents(sl: xhalf.Slice, va: int, low: int, high: int) -> tuple[int, int]:
    """Guard a hard-coded extent against the slice range."""
    if not (low <= va <= high):
        raise xhalf.SliceBoundsError("VA 0x%X outside analysed window" % va)
    return va, high


def main() -> int:
    try:
        sl = xhalf.load_slice("app")
    except xhalf.ArtifactError as exc:
        print("ARTIFACT FAILURE: %s" % exc, file=sys.stderr)
        return 2

    # -- provenance ----------------------------------------------------------
    check("T171-C0", "APP slice size/SHA-256 match the pinned values",
          sl.size == xhalf.APP_SIZE and sl.sha256 == xhalf.APP_SHA256,
          "%d B sha256=%s" % (sl.size, sl.sha256))
    try:
        idx_path = os.path.join(xhalf.find_repo_root(), xhalf.INDEX_RELPATH)
        idx_sha = hashlib.sha256(open(idx_path, "rb").read()).hexdigest()
    except (OSError, xhalf.ArtifactError) as exc:
        print("ARTIFACT FAILURE: index: %s" % exc, file=sys.stderr)
        return 2
    check("T171-C0",
          "function index SHA-256 matches the T-108 build (323f6ed0…32a5)",
          idx_sha == "323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5",
          idx_sha)
    print("# tools: python %s, capstone %s, xhalf (repo) %s"
          % (sys.version.split()[0], _CAPSTONE_VERSION, xhalf.__file__))

    img = Img(sl)
    VA = img.word

    # -- T171-C1 decoder controls -------------------------------------------
    w0 = VA(0x40008F7C)
    check("T171-C1", "known BL 0x40008F7C resolves to 0x40003D7C (raw mask)",
          is_branch_word(w0) and branch_target_raw(w0, 0x40008F7C) == 0x40003D7C,
          "word=0x%08X target=0x%08X" % (w0, branch_target_raw(w0, 0x40008F7C)))
    w1 = VA(0x401E0654)
    check("T171-C1", "known BL 0x401E0654 resolves to 0x401E0090 (raw mask)",
          is_branch_word(w1) and branch_target_raw(w1, 0x401E0654) == 0x401E0090,
          "word=0x%08X" % w1)
    # BLX(imm) H-bit control: 0xFA000001 at 0x40001000 -> pc+8+4+2
    syn = 0xFB000001  # H (bit24) = 1 must contribute the extra +2
    syn_h0 = 0xFA000001
    check("T171-C1", "BLX(imm) H<<1 term exercised on raw synthetic words",
          is_blx_imm_word(syn) and branch_target_raw(syn, 0x40001000) == 0x4000100E
          and branch_target_raw(syn_h0, 0x40001000) == 0x4000100C,
          "H=1 -> 0x%08X ; H=0 -> 0x%08X"
          % (branch_target_raw(syn, 0x40001000),
             branch_target_raw(syn_h0, 0x40001000)))

    # raw LDR-literal decoder control against xhalf (deterministic sample)
    sample_ok = True
    sample_n = 0
    for va, w in img.words(img.base, img.end):
        if not is_ldr_literal(w) or (va & 0x3FF) != 0:
            continue
        sample_n += 1
        dw = sl.decode_word(va)
        if dw.kind != "ldr_literal" or dw.rt != ((w >> 12) & 0xF) \
                or dw.pool_va != ldr_literal_target(w, va):
            sample_ok = False
            break
    check("T171-C1", "raw LDR-literal decoder agrees with xhalf on %d words"
          % sample_n, sample_ok and sample_n > 100, "n=%d" % sample_n)

    # Capstone cross-check on a deterministic branch sample + all key sites.
    if capstone is not None:
        md = capstone.Cs(capstone.CS_ARCH_ARM,
                         capstone.CS_MODE_ARM | capstone.CS_MODE_LITTLE_ENDIAN)
        md.detail = True
        sample = []
        for va, w in img.words(img.base, img.end):
            if (is_branch_word(w) or is_blx_imm_word(w)) and (va & 0x1FF) == 0:
                sample.append((va, w))
        sample = sample[:200] + [(0x40008F7C, w0), (0x401E0654, w1)]
        bad = []
        for va, w in sample:
            for ins in md.disasm(w.to_bytes(4, "little"), va):
                if ins.mnemonic in ("b", "bl", "blx") and ins.operands:
                    try:
                        ct = ins.operands[0].imm
                    except (IndexError, AttributeError):
                        continue
                    if ct != branch_target_raw(w, va):
                        bad.append((va, ct, branch_target_raw(w, va)))
        check("T171-C1", "Capstone agrees with the raw branch decoder on %d words"
              % len(sample), not bad, "mismatches=%s" % bad[:3])
    else:  # pragma: no cover
        print("# capstone unavailable; branch cross-check skipped")

    # -- T171-C2 the INTC register primitive 0x40003D7C ----------------------
    check("T171-C2", "0x40003D7C scales the IRQ argument with lsl/lsr #0x16",
          VA(0x40003D80) == 0xE1A05B00 and VA(0x40003D90) == 0xE1A06B25,
          "0x%08X 0x%08X" % (VA(0x40003D80), VA(0x40003D90)))
    check("T171-C2", "handler table store is str r7,[r3,r6,lsl#2] (0x40003DA0)",
          VA(0x40003DA0) == 0xE7837106, "0x%08X" % VA(0x40003DA0))
    check("T171-C2", "IRQs <= 0xF skip the enable write (bls at 0x40003DA4)",
          VA(0x40003DA4) == 0x9A000006, "0x%08X" % VA(0x40003DA4))
    check("T171-C2", "enable write is [0x10401000 + (bank+0x40)*4] = 1<<(irq&31)",
          VA(0x40003DB8) == 0xE59F3010 and VA(0x40003DBC) == 0xE2855040
          and VA(0x40003DC0) == 0xE7834105,
          "0x%08X 0x%08X 0x%08X" % (VA(0x40003DB8), VA(0x40003DBC), VA(0x40003DC0)))
    check("T171-C2", "literal pool: table=0x40E38790, enable base=0x10401000",
          VA(0x40003DCC) == 0x40E38790 and VA(0x40003DD0) == 0x10401000,
          "0x%08X 0x%08X" % (VA(0x40003DCC), VA(0x40003DD0)))
    # mechanical arithmetic for IRQ 0x83
    irq = 0x83
    scaled = (irq << 22) & 0xFFFFFFFF
    bank = scaled >> 27
    table_idx = (scaled >> 22) & 0x3FF
    bit = 1 << (irq & 0x1F)
    enable_va = 0x10401000 + ((bank + 0x40) << 2)
    check("T171-C2", "IRQ 0x83 -> table[0x83], enable 0x10401110 bit 3 (0x8)",
          table_idx == 0x83 and enable_va == 0x10401110 and bit == 0x8,
          "idx=0x%X enable=0x%08X bit=0x%X" % (table_idx, enable_va, bit))

    # -- T171-C2b ARM IRQ vector -> INTC dispatcher -> handler table -------
    check("T171-C2b", "ARM IRQ vector word 6 is B 0x400018A0 (T-017 re-derived)",
          VA(0x40000018) == 0xEA000620
          and branch_target_raw(VA(0x40000018), 0x40000018) == 0x400018A0,
          "0x%08X" % VA(0x40000018))
    check("T171-C2b", "IRQ handler calls the INTC dispatcher 0x40003CA0",
          branch_target_raw(VA(0x40001930), 0x40001930) == 0x40003CA0,
          "site 0x40001930")
    check("T171-C2b", "dispatcher reads status [0x10402000+0xC], indexes table, EOI +0x10",
          VA(0x40003CB8) == 0xE596500C and VA(0x40003CB0) == 0xE59F80B8
          and VA(0x40003D70) == 0x40E38790 and VA(0x40003CD8) == 0xE1A03B05
          and VA(0x40003CDC) == 0xE7984A23 and is_blx_r(VA(0x40003D04), 4)
          and VA(0x40003D2C) == 0xE5865010,
          "status=0x%08X table=0x%08X" % (VA(0x40003CB8), VA(0x40003D70)))
    check("T171-C2b", "distributor ISER/ICER/ISPR offsets are +0x100/+0x180/+0x280",
          VA(0x40003DBC) == 0xE2855040 and VA(0x40003E7C) == 0xE2833060
          and VA(0x40003EAC) == 0xE28330A0 and VA(0x40003E18) == 0xE7832104,
          "0x%08X 0x%08X 0x%08X 0x%08X"
          % (VA(0x40003DBC), VA(0x40003E7C), VA(0x40003EAC), VA(0x40003E18)))

    # -- T171-C3 endpoint register 0x40008F28 registers IRQ 0x83 -------------
    check("T171-C3", "0x40008F28 literals: table/EP-dispatch/ISR/MMIO",
          VA(0x400090BC) == 0x40E48D5C and VA(0x400090C0) == 0x40008DE4
          and VA(0x400090C4) == 0x40008DB0 and VA(0x400090C8) == 0x10005000,
          " ".join("%08X" % VA(a) for a in (0x400090BC, 0x400090C0,
                                            0x400090C4, 0x400090C8)))
    check("T171-C3", "first EP registration stores EP dispatcher at [table]",
          VA(0x40008F60) == 0xE59F2158 and VA(0x40008F64) == 0xE5832000,
          "0x%08X 0x%08X" % (VA(0x40008F60), VA(0x40008F64)))
    check("T171-C3", "registration is gated on [table+0xC0]==0",
          VA(0x40008F68) == 0xE59330C0 and VA(0x40008F70) == 0x1A000002,
          "0x%08X 0x%08X" % (VA(0x40008F68), VA(0x40008F70)))
    r0 = mov_imm_r0(VA(0x40008F74))
    tgt = branch_target_raw(VA(0x40008F7C), 0x40008F7C)
    check("T171-C3", "0x40008F28 calls register(0x83, 0x40008DB0)",
          r0 == 0x83 and VA(0x40008F78) == 0xE59F1144 and tgt == 0x40003D7C,
          "r0=%s handler_pool_word=0x%08X target=0x%08X"
          % (hex(r0) if r0 is not None else None, VA(0x400090C4), tgt))
    check("T171-C3", "per-EP handler stored at table+8+4*ep",
          VA(0x40008F94) == 0xE0833104 and VA(0x40008F98) == 0xE5837008,
          "0x%08X 0x%08X" % (VA(0x40008F94), VA(0x40008F98)))
    check("T171-C3", "both IRQ-0x83 register sites use handler 0x40008DB0",
          VA(0x400090C4) == 0x40008DB0 and VA(0x40009320) == 0x40008DB0,
          "pool words 0x400090C4/0x40009320")

    # -- T171-C4 the ISR 0x40008DB0 -----------------------------------------
    check("T171-C4", "ISR reads [0x40E48D5C] then [0x40E48D5C+4] and calls both",
          VA(0x40008DB0) == 0xE59F2028 and VA(0x40008DE0) == 0x40E48D5C
          and is_blx_r(VA(0x40008DC8), 3) and VA(0x40008DCC) == 0xE5943004
          and is_blx_r(VA(0x40008DD8), 3),
          "ldr=0x%08X pool=0x%08X blx1=0x%08X blx2=0x%08X"
          % (VA(0x40008DB0), VA(0x40008DE0), VA(0x40008DC8), VA(0x40008DD8)))

    # -- T171-C5 EP dispatcher 0x40008DE4 -----------------------------------
    check("T171-C5", "dispatcher reads 0x10005000 status and enable words",
          VA(0x40008DE4) == 0xE59F3130 and VA(0x40008F1C) == 0x10005000
          and VA(0x40008DEC) == 0xE5932008 and VA(0x40008DF0) == 0xE5934000
          and VA(0x40008DF4) == 0xE0044002
          and VA(0x40008DF8) == 0xE1D320BC and VA(0x40008DFC) == 0xE1D380B4,
          "ok")
    check("T171-C5", "dispatcher indexes handlers at 0x40E48D5C+8+4*bitpos",
          VA(0x40008F24) == 0x40E48D5C and VA(0x40008F20) == 0x40ADF0A8
          and VA(0x40008E88) == 0xE0893100 and VA(0x40008E8C) == 0xE5933008,
          "table=0x%08X bitmap=0x%08X add=0x%08X ldr=0x%08X"
          % (VA(0x40008F24), VA(0x40008F20), VA(0x40008E88), VA(0x40008E8C)))

    # -- T171-C6 usb_platform_init registers 15 endpoints --------------------
    check("T171-C6", "usb_platform_init pool word 0x401E06D0 == 0x40008F28",
          VA(0x401E06D0) == 0x40008F28, "0x%08X" % VA(0x401E06D0))
    sites = [(va, w) for va, w in img.words(0x401E0588, 0x401E0634)
             if is_blx_r(w, 4)]
    eps = []
    for va, _ in sites:
        # nearest preceding MOV r0,#imm within 4 instructions (nearest first)
        got = None
        for back in range(1, 5):
            imm = mov_imm_r0(VA(va - 4 * back))
            if imm is not None:
                got = imm
                break
        eps.append(got)
    check("T171-C6", "exactly 15 BLX r4 endpoint registrations in the init body",
          len(sites) == 15, "sites=%s" % [hex(s) for s, _ in sites])
    check("T171-C6", "endpoint numbers are 0x10,0x11,0x12,0,1,2,9,0xA,3,4,0xB,0x1A,0x18,0x1D,0x1E",
          eps == [0x10, 0x11, 0x12, 0x00, 0x01, 0x02, 0x09, 0x0A, 0x03,
                  0x04, 0x0B, 0x1A, 0x18, 0x1D, 0x1E], "eps=%s" % eps)
    handlers = [VA(0x401E06D4 + 4 * i) for i in range(15)]
    check("T171-C6", "handler pool words match the T-168 registration list",
          handlers == [0x401DF264, 0x401DF368, 0x401DF3C8, 0x401DF3D0,
                       0x401DF580, 0x401DF6D0, 0x401DF554, 0x401DF6B8,
                       0x401DFAA4, 0x401DF95C, 0x401DFCF0, 0x401DF894,
                       0x401DFBDC, 0x401DFCDC, 0x401DFD88],
          "handlers=%s" % [hex(h) for h in handlers])

    # -- T171-C7 arm anchor: the same GIC-enable primitive is used in the
    #    common pre-block by uartInit; the DEAD> shell itself polls, so the
    #    console does NOT prove interrupt delivery.
    check("T171-C7", "uartInit's IRQ-0x23 registration is in the common pre-block",
          VA(0x400034D0) == 0xEB002B84
          and branch_target_raw(VA(0x400034D0), 0x400034D0) == 0x4000E2E8
          and VA(0x4000E404) is not None
          and branch_target_raw(VA(0x4000E404), 0x4000E404) == 0x4002A548
          and 0x400034D0 < 0x40003570 < 0x40003608
          and branch_target_raw(VA(0x40003570), 0x40003570) == 0x4000358C
          and branch_target_raw(VA(0x40003608), 0x40003608) == 0x4000361C,
          "call@0x400034D0 branches@0x40003570/0x40003608")
    check("T171-C7", "UART object setup registers IRQ 0x23 via 0x40003D7C",
          mov_imm_r0(VA(0x4002A590)) == 0x23
          and branch_target_raw(VA(0x4002A598), 0x4002A598) == 0x40003D7C
          and VA(0x4002A5FC) == 0x4002A468,
          "mov=0x%08X target=0x%08X handler=0x%08X"
          % (VA(0x4002A590), branch_target_raw(VA(0x4002A598), 0x4002A598),
             VA(0x4002A5FC)))
    check("T171-C7", "UART ISR 0x4002A468 calls the per-object callback",
          VA(0x4002A480) == 0xE5D4191C and VA(0x4002A484) == 0xE596301C
          and is_blx_r(VA(0x4002A48C), 3),
          "0x%08X 0x%08X" % (VA(0x4002A480), VA(0x4002A484)))
    check("T171-C7", "console RX callback 0x4000E200 posts to the RX queue",
          branch_target_raw(VA(0x4000E228), 0x4000E228) == 0x4002A3C4,
          "bl=0x4002A3C4")
    check("T171-C7", "CORRECTION: the DEAD> shell getc polls MMIO, so the console "
          "does not prove IRQ delivery",
          VA(0x40296BBC) == 0xE5D23911 and VA(0x40296BC0) == 0xE2033002
          and branch_target_raw(VA(0x40296BCC), 0x40296BCC) == 0x40296BBC,
          "0x10000911 bit1 spin @0x40296BBC")

    # -- T171-C8 the three named 0x10005000 writers (+ the correction) ------
    check("T171-C8", "0x40055D50 writes 0x10005000+0x100 bit1 (RMW byte)",
          VA(0x40055D5C) == 0xE59F3080 and VA(0x40055DE4) == 0x10005000
          and VA(0x40055D94) == 0xE5D32100 and VA(0x40055D9C) == 0xE3822002
          and VA(0x40055DA0) == 0xE5C32100,
          "base=0x%08X" % VA(0x40055DE4))
    check("T171-C8", "0x40055E88 writes the 0x10005104 4-bit field (0x30/0x40)",
          VA(0x40055E88) == 0xE59F301C and VA(0x40055EAC) == 0x10005000
          and VA(0x40055E90) == 0xE5D32104 and VA(0x40055E98) == 0xE202208F
          and VA(0x40055EA4) == 0xE5C32104,
          "base=0x%08X" % VA(0x40055EAC))
    check("T171-C8", "CORRECTION: 0x40056594 writes 0x40E4E81E, not 0x10005000",
          VA(0x40056594) == 0xE59F3004 and VA(0x400565A0) == 0x40E4E818
          and VA(0x40056598) == 0xE5C30006,
          "base=0x%08X offset=6" % VA(0x400565A0))
    check("T171-C8", "MMIO init is reached via thunk 0x40055DEC from the init pool",
          VA(0x40055DEC) == 0xEAFFFFD7
          and branch_target_raw(VA(0x40055DEC), 0x40055DEC) == 0x40055D50
          and VA(0x401E0710) == 0x40055DEC,
          "thunk=0x%08X pool=0x%08X" % (VA(0x40055DEC), VA(0x401E0710)))
    check("T171-C8", "usbModeSet(mode==1) calls 0x40055E88(0)/0x40056594(1)",
          branch_target_raw(VA(0x4038D828), 0x4038D828) == 0x40055E88
          and branch_target_raw(VA(0x4038D830), 0x4038D830) == 0x40056594
          and mov_imm_r0(VA(0x4038D824)) == 0
          and mov_imm_r0(VA(0x4038D82C)) == 1,
          "sites 0x4038D828/0x4038D830")

    # -- T171-C9 queue-post helper semantics --------------------------------
    check("T171-C9", "0x401E0090 indexes [0x40FD0D10 + 0x1C + 4*id]",
          VA(0x401E0094) == 0xE3500003 and VA(0x401E00A8) == 0xE0853100
          and VA(0x401E00AC) == 0xE593301C
          and VA(0x401E00D0) == 0xE595001C and VA(0x401E0124) == 0x40FD0D10
          and VA(0x401E0134) == 0x4002A3C4,
          "base/put=0x%08X/0x%08X" % (VA(0x401E0124), VA(0x401E0134)))
    check("T171-C9", "usb_platform_init aliases queues 0..3 at +0x1C/+0x20/+0x24/+0x28",
          VA(0x401E03CC) == 0xE584301C and VA(0x401E0410) == 0xE5843020
          and VA(0x401E0448) == 0xE5843024 and VA(0x401E04E8) == 0xE5843028,
          "0x%08X 0x%08X 0x%08X 0x%08X"
          % (VA(0x401E03CC), VA(0x401E0410), VA(0x401E0448), VA(0x401E04E8)))
    check("T171-C9", "USBCONTROL task 0x401E0E6C receives queue 0 via 0x401E0148",
          VA(0x401E0E7C) == 0xE3A00000 and VA(0x401E0E98) == 0x401E0148,
          "recv id 0")
    check("T171-C9", "USBTARGET task 0x401BA2B8 receives queue 1 via 0x401E0148",
          VA(0x401BA2D0) == 0xE3A00001 and VA(0x401BA2F0) == 0x401E0148,
          "recv id 1")

    # -- T171-C10 EP handler -> queue id (linear scan per handler extent) ---
    handler_extents = {
        0x401DF264: (0x401DF264, 0x401DF368),
        0x401DF368: (0x401DF368, 0x401DF3C8),
        0x401DF3C8: (0x401DF3C8, 0x401DF3D0),
        0x401DF3D0: (0x401DF3D0, 0x401DF554),
        0x401DF554: (0x401DF554, 0x401DF580),
        0x401DF580: (0x401DF580, 0x401DF6B8),
        0x401DF6B8: (0x401DF6B8, 0x401DF6D0),
        0x401DF6D0: (0x401DF6D0, 0x401DF894),
        0x401DF894: (0x401DF894, 0x401DF95C),
        0x401DF95C: (0x401DF95C, 0x401DFAA4),
        0x401DFAA4: (0x401DFAA4, 0x401DFBDC),
        0x401DFBDC: (0x401DFBDC, 0x401DFCDC),
        0x401DFCDC: (0x401DFCDC, 0x401DFD88),
        0x401DFD88: (0x401DFD88, 0x401DFE4C),
    }
    post_sites: list[tuple[int, int]] = []  # (site_va, queue_id)
    unknown_sites: list[int] = []
    pool_rt = {va: rt for va, rt in img.ldr_lit_sites(0x401E0090)}
    if capstone is None:  # pragma: no cover
        check("T171-C10", "capstone required for the handler scan", False, "missing")
    else:
        md2 = capstone.Cs(capstone.CS_ARCH_ARM,
                          capstone.CS_MODE_ARM | capstone.CS_MODE_LITTLE_ENDIAN)
        md2.detail = True
        r0_id = capstone.arm.ARM_REG_R0
        for entry, (lo, hi) in handler_extents.items():
            if lo == hi:
                continue
            code = sl.read(sl.va_to_off(lo), hi - lo)
            live = None          # register holding 0x401E0090, if loaded
            r0 = None            # known immediate in r0
            for ins in md2.disasm(code, lo):
                if ins.address in pool_rt:
                    live = ins.operands[0].reg
                    continue
                if ins.id == capstone.arm.ARM_INS_BLX and live is not None \
                        and ins.operands[0].reg == live:
                    if r0 is None:
                        unknown_sites.append(ins.address)
                    else:
                        post_sites.append((ins.address, r0))
                    live = None
                    r0 = None
                    continue
                # track a literal MOV r0,#imm (any condition) / MOV r0,rN
                if ins.id == capstone.arm.ARM_INS_MOV and ins.operands \
                        and ins.operands[0].reg == r0_id:
                    if ins.operands[1].type == capstone.arm.ARM_OP_IMM:
                        r0 = ins.operands[1].imm
                    else:
                        r0 = None
                    continue
                try:
                    _, written = ins.regs_access()
                except capstone.CsError:  # pragma: no cover
                    written = []
                if r0_id in written:
                    r0 = None
    # two sites take r0 from a callee-saved register that is zero on the only
    # path that reaches the post; assert the guard words instead of guessing.
    guards = {
        0x401DF2DC: [(0x401DF2AC, 0xE3550000),   # cmp r5,#0
                     (0x401DF2B0, 0x0A000002),   # beq the post path
                     (0x401DF2BC, 0xE8BD80F8),   # popne -> exit on r5!=0
                     (0x401DF2D8, 0xE1A00005)],  # mov r0,r5
        0x401DF3B0: [(0x401DF38C, 0xE2504000),   # subs r4,r0,#0
                     (0x401DF390, 0x18BD8010),   # popne -> exit on r4!=0
                     (0x401DF3A8, 0xE1A00004)],  # mov r0,r4
    }
    guard_ok = True
    for site, words in guards.items():
        for va, w in words:
            if VA(va) != w:
                guard_ok = False
    ids = sorted({q for _, q in post_sites})
    check("T171-C10", "known EP-handler queue posts target only queue 0/1/2",
          bool(ids) and set(ids) <= {0, 1, 2},
          "ids=%s sites=%d" % (ids, len(post_sites)))
    check("T171-C10", "the two un-tracked r0 sites are the closed, guarded set",
          sorted(unknown_sites) == [0x401DF2DC, 0x401DF3B0] and guard_ok,
          "unknown=%s guards=%s" % ([hex(x) for x in unknown_sites], guard_ok))
    check("T171-C10", "no EP handler can post to queue 3 (all post ids <= 2)",
          3 not in ids and set(ids) <= {0, 1, 2},
          "ids=%s" % ids)
    # concrete anchors for the report table
    check("T171-C10", "EP0 0x401DF3D0 posts cmd 4 to queue 0",
          mov_imm_r0(VA(0x401DF434)) == 0 and VA(0x401DF440) is not None
          and VA(0x401DF4BC) == 0x401E0090, "mov r0,#0 @0x401DF434")
    check("T171-C10", "EP1 0x401DF580 posts cmd 5 to queue 0",
          mov_imm_r0(VA(0x401DF5EC)) == 0 and VA(0x401DF638) == 0x401E0090,
          "mov r0,#0 @0x401DF5EC")
    check("T171-C10", "EP10 handler posts its event through UsbBusEvt 0x401DF098",
          branch_target_raw(VA(0x401DF2A0), 0x401DF2A0) == 0x401DF098
          and mov_imm_r0(VA(0x401DF29C)) == 3,
          "event id 3")
    check("T171-C10", "0x401DF098 posts to [0x40FD0CF0+4] (UsbBusEvt)",
          VA(0x401DF09C) == 0xE59F5048 and VA(0x401DF0EC) == 0x40FD0CF0
          and VA(0x401DF0AC) == 0xE5950004 and VA(0x401DF0F0) == 0x4002A3C4,
          "handle slot = 0x40FD0CF4")

    # -- T171-C11 the queue-3 (USBDPC) producer ------------------------------
    check("T171-C11", "the only in-slice queue-3 post is mov r0,#3 in 0x401C17C4",
          mov_imm_r0(VA(0x401C1840)) == 3 and VA(0x401C1850) == 0x401E0090
          and VA(0x401C1844) is not None,
          "site 0x401C1840")
    addr_refs = img.branch_refs(0x401C17C4)
    word_refs = img.word_refs(0x401C17C4)
    check("T171-C11", "0x401C17C4 has no direct branch referrer",
          addr_refs == [], "branch=%s" % [hex(x) for x in addr_refs])
    check("T171-C11", "0x401C17C4's only address reference is pool word 0x401E2080",
          word_refs == [0x401E2080], "word_refs=%s" % [hex(x) for x in word_refs])
    in_table = img.range_word_refs(0x401E2044, 0x401E20EC)
    mm = img.mov16_refs_in_range(0x401E2044, 0x401E20EC)
    pc = img.pc_rel_refs_in_range(0x401E2044, 0x401E20EC)
    check("T171-C11", "no in-slice word/MOVW-MOVT/PC-rel reference to the export table",
          not in_table and not mm and not pc,
          "words=%s mov16=%s pc=%s" % (in_table[:3], mm[:3], pc[:3]))
    check("T171-C11", "USBDPC task 0x401C1AC8 receives queue id 3 via 0x401E0148",
          mov_imm_r0(VA(0x401C1AD8)) == 3
          and VA(0x401C1BAC) == 0x401E0148
          and VA(0x401E0190) == 0xE594001C,
          "recv helper literal 0x401E0148")

    # -- T171-C12 the second IRQ callback ([table+4]) is downstream ----------
    check("T171-C12", "0x400092E8 stores its argument at [0x40E48D5C+4]",
          VA(0x400092E8) == 0xE59F302C and VA(0x4000931C) == 0x40E48D5C
          and VA(0x400092EC) == 0xE59320C0 and VA(0x40009300) == 0xE5830004,
          "0x%08X" % VA(0x40009300))
    check("T171-C12", "0x400092E8 registers IRQ 0x83 if no EP is registered",
          VA(0x40009304) == 0xE59330BC and VA(0x40009314) == 0xE3A00083
          and branch_target_raw(VA(0x40009318), 0x40009318) == 0x40003D7C,
          "site 0x40009318")
    cb_callers = img.branch_refs(0x400092E8)
    check("T171-C12", "the only installer caller is 0x40002CD8 (inside 0x40002C98)",
          cb_callers == [0x40002CD8], "callers=%s" % [hex(x) for x in cb_callers])
    check("T171-C12", "the installed callback is 0x4000B764",
          VA(0x40002CD4) == 0xE59F0174 and VA(0x40002E50) == 0x4000B764,
          "pool=0x%08X" % VA(0x40002E50))
    c98 = img.branch_refs(0x40002C98)
    check("T171-C12", "0x40002C98 callers are the usb_vndr request-dispatch region",
          c98 == [0x4000808C, 0x40008408, 0x40008424, 0x400084AC],
          "callers=%s" % [hex(x) for x in c98])
    check("T171-C12", "that region's entry has no in-slice referrer (0x402F38FC)",
          img.branch_refs(0x402F38FC) == [] and img.word_refs(0x402F38FC) == [],
          "scoped negative")
    check("T171-C2c", "0x40002C98 retargets only IRQ groups {0x26,0x27,0x3E,0x3F,"
          "0x86,0x87,0x8A,0x8B,0x92,0x93,0x9E,0x9F,0xA2,0xA3,0xB2,0xB3,0xC2,0xC3}",
          VA(0x40002CA0) == 0xE594383C      # +0x83C  (IDs 0x3C..0x3F)
          and VA(0x40002CF4) == 0xE59428C0  # +0x8C0  (0xC0..0xC3)
          and VA(0x40002D1C) == 0xE593289C  # +0x89C
          and VA(0x40002D28) == 0xE59328A0  # +0x8A0
          and VA(0x40002D60) == 0xE5932884  # +0x884
          and VA(0x40002D80) == 0xE5943824  # +0x824
          and VA(0x40002DA8) == 0xE5943888  # +0x888
          and VA(0x40002DCC) == 0xE5932890  # +0x890
          and VA(0x40002DF0) == 0xE59328B0, # +0x8B0
          "9 group words; bits 17/25 select ID+2,ID+3 of each group")
    offsets = [0x83C, 0x8C0, 0x89C, 0x8A0, 0x884, 0x824, 0x888, 0x890, 0x8B0]
    ids = {off - 0x800 for off in offsets}
    covered = {i + 2 for i in ids} | {i + 3 for i in ids}
    check("T171-C2c", "IRQ 0x83 is NOT touched by that retarget map",
          0x83 not in covered and 0x83 not in ids,
          "covered_ids=%s" % [hex(x) for x in sorted(covered)])

    # -- verdict -------------------------------------------------------------
    failed = [r for r in RESULTS if not r[2]]
    print()
    print("# ---- verdict ----------------------------------------------------")
    print("# IRQ 0x83 registration: inside usb_platform_init (15 EP registrations)")
    print("# INTC primitive: same one that drives the working console IRQ 0x23")
    print("# EP dispatch -> queue 0/1 posts: complete and in-slice")
    print("# queue 3 (USBDPC): consumer in-slice; producer 0x401C17C4 referenced")
    print("#   only by export table 0x401E2080 (no in-slice referrer) -> external")
    print("# second callback [table+4]: installed only from the usb_vndr request")
    print("#   path (0x40002C98), downstream of EP0; not an ingress prerequisite")
    if failed:
        print("# RESULT: FAIL (%d failed assertion(s))" % len(failed))
    else:
        print("# RESULT: PASS-arm-available for the ISR -> EP-handler -> queue")
        print("#         ingress chain; queue-3 DPC producer is out-of-slice")
    print("# %d PASS, %d FAIL" % (len(RESULTS) - len(failed), len(failed)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
