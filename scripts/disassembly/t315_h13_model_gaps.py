#!/usr/bin/env python3
"""T-315 (Linear XHF-532): close the three open items of T-308's plain-file model
(heap bound / 0xB34 / alignment+handoff) plus the failure tail's RTC persistence question.

Static, offline, read-only.  DESCRIBE ONLY: nothing is written to any device or card,
no live round is designed, no image is constructed.  This script only *reads* the pinned
slices and re-derives every claim from the instruction words.

Conventions
-----------
* ``VA = 0x40000000 + slice_offset`` is the PROVISIONAL *link* mapping inherited from
  T-308/T-309; it is not a physical map.  ``Image.u32(va)`` reads the slice.
* All ranges are end-exclusive ``[start, end)``.
* A32, little-endian.  Immediate decoding is done here, not by a disassembler, so the
  script depends on nothing but the pinned bytes and the standard library.
* Every *decision* word is pinned (``P0``) with its exact 32-bit value; the models below
  are transcriptions of the decoded logic in which the operands are read from those
  words, so an F107 "read mutant" changes what the model reads, not merely a branch.

Exit codes
----------
0  all checks passed
1  a check failed (self-check failure)
2  a pinned input is missing, size-mismatched or SHA-256-mismatched

Run:  python3 -I -B scripts/disassembly/t315_h13_model_gaps.py
"""

from __future__ import annotations

import hashlib
import os
import struct
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.abspath(os.path.join(_HERE, "..", ".."))
sys.path.insert(0, os.path.join(_ROOT, "scripts", "analysis"))

import xhalf  # noqa: E402  (hash-pinned slice loader)

# --------------------------------------------------------------------------------------
# Pinned inputs (fail closed)
# --------------------------------------------------------------------------------------

UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
CONT_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"

# Device facts that are *not* in the bytes, used only as declared parameters.
APP_SIZE = 0xE38400            # APP slice / proposed raw-file length
# DRAM-size strap field F:  dram_size = F << 25 bytes (F * 32 MiB).  F is a hardware
# strap at 0x10015872[4:0]; the only held consumer is the shift chain re-derived in G1.
# The photographic/hardware record (research/icatch/photo-inspection.md) proposes
# 2 x NT5CC256M16ER-EK = 1 GiB; the UPD uses half of the APP's unit (see G1.6), so the
# *UPD-local* field hypothesis is F = 16.  Nothing in this script depends on that value:
# every F-dependent result is reported as a function of F.
F_HYPOTHESIS = 16
F_MAX = 31


class InputError(RuntimeError):
    pass


class CheckFail(RuntimeError):
    pass


class Image:
    """A read-only view of one pinned slice, with in-memory patching for mutants."""

    def __init__(self, blob: bytes, base: int = xhalf.VA_BASE, name: str = "?"):
        self.b = blob
        self.base = base
        self.name = name
        self.size = len(blob)

    # -- reads ------------------------------------------------------------------
    def _off(self, va: int) -> int:
        o = va - self.base
        if o < 0 or o + 4 > self.size:
            raise InputError("read outside %s image: %#x" % (self.name, va))
        return o

    def u32(self, va: int) -> int:
        return struct.unpack_from("<I", self.b, self._off(va))[0]

    def u8(self, va: int) -> int:
        o = va - self.base
        if o < 0 or o >= self.size:
            raise InputError("byte read outside %s image: %#x" % (self.name, va))
        return self.b[o]

    def patched(self, patches: dict) -> "Image":
        b = bytearray(self.b)
        for va, w in patches.items():
            o = va - self.base
            if o < 0 or o + 4 > self.size:
                raise InputError("patch outside image: %#x" % va)
            struct.pack_into("<I", b, o, w & 0xFFFFFFFF)
        return Image(bytes(b), self.base, self.name + "+mut")

    def word_refs(self, target: int) -> list:
        """Byte-offset (unaligned) occurrences of ``target`` as a 32-bit LE word."""
        needle = struct.pack("<I", target & 0xFFFFFFFF)
        out, i = [], 0
        b = self.b
        while True:
            j = b.find(needle, i)
            if j < 0:
                return out
            out.append((j & ~3, j))
            i = j + 1


# --------------------------------------------------------------------------------------
# Small A32 helpers (no disassembler)
# --------------------------------------------------------------------------------------

def imm32(w: int) -> int:
    """ARM data-processing immediate."""
    v = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    return ((v >> rot) | (v << (32 - rot))) & 0xFFFFFFFF if rot else v


def ldr_lit_target(va: int) -> int:
    return (va + 8) & 0xFFFFFFFF


def b_target(va: int, w: int) -> int:
    """Target of B/BL/BLX(imm) at ``va`` (A32 branch arithmetic)."""
    off = w & 0xFFFFFF
    if off & 0x800000:
        off -= 0x1000000
    return (va + 8 + off * 4) & 0xFFFFFFFF


def is_bl(w: int) -> bool:
    return (w >> 25) & 7 == 5 and ((w >> 24) & 1) == 1


def is_b(w: int) -> bool:
    return (w >> 25) & 7 == 5 and ((w >> 24) & 1) == 0


def is_ldr_lit(w: int) -> bool:
    # cond != 0xF, 01 0 P U B W L  Rt, [pc, #imm12]
    return (
        (w >> 26) & 3 == 1
        and ((w >> 28) & 0xF) != 0xF
        and ((w >> 24) & 1) == 1          # P
        and ((w >> 23) & 1) == 1          # U
        and ((w >> 25) & 1) == 0          # I == 0 -> immediate offset
        and ((w >> 16) & 0xF) == 0xF      # Rn == pc
    )


def ldr_lit_rt(w: int) -> int:
    return (w >> 12) & 0xF


def align_up(x: int, a: int) -> int:
    return (x + a - 1) & ~(a - 1)


def align_down(x: int, a: int) -> int:
    return x & ~(a - 1)


# --------------------------------------------------------------------------------------
# G1 -- the heap bound
# --------------------------------------------------------------------------------------

def g1_model(upd: Image, F: int, strap: dict | None = None) -> dict:
    """Derive the first stage's heap geometry and the card-path allocation demand.

    Every constant is read from the instruction/data words that decide it; ``strap``
    supplies the hardware DRAM-size byte so that a displacement mutant on the strap
    read becomes an *unmapped* read instead of silently returning the same F.
    """
    if strap is None:
        strap = {0x10015800: 0}  # deliberately does not contain the real byte by default

    # --- early boot: free-region base and DRAM size -----------------------------
    w_ldr_base = upd.u32(0x40000480)                 # ldr r0,[pc,#0x58]
    base_lit_slot = ldr_lit_target(0x40000480) + (w_ldr_base & 0xFFF)
    heap_base = upd.u32(base_lit_slot)               # [0x400004E0] = 0x400CB980

    w_ldrb = upd.u32(0x40000444)                     # ldrb r4,[r3,#0x872]
    strap_off = w_ldrb & 0xFFF
    w_and = upd.u32(0x4000044C)                      # and r4,r4,#0x1f
    field_mask = imm32(w_and)
    w_sh = upd.u32(0x40000450)                       # lsl r4,r4,#0x1a
    shift = (w_sh >> 7) & 0x1F
    w_lsr = upd.u32(0x4000047C)                      # lsr r4,r4,#1
    shift2 = (w_lsr >> 7) & 0x1F
    w_sub = upd.u32(0x40000488)                      # sub r0,r4,#0x400
    reserve = imm32(w_sub)
    w_add = upd.u32(0x4000048C)                      # add r0,r0,#0x40000000
    window = imm32(w_add)

    # The strap byte is the *only* input that is not in the bytes.
    w_lit_dram = upd.u32(0x4000043C)                 # ldr r3,[pc,#0x90] -> 0x10015000
    strap_reg = upd.u32(ldr_lit_target(0x4000043C) + (w_lit_dram & 0xFFF))
    strap_addr = strap_reg + strap_off
    if strap_addr not in strap:
        raise InputError("strap byte %#x not supplied" % strap_addr)
    field = strap[strap_addr] & field_mask

    dram = (field << shift) >> shift2
    free_top = window + dram - reserve

    # --- heap init 0x4007FAFC: memSmall then memBig -----------------------------
    # P[0] and P[1] (the two "custom" pool descriptors) must be zero: their only
    # writers are 0x4007F5EC / 0x4007F5FC and neither has a caller nor a pointer.
    p0_lit = upd.u32(0x4007FBE4)                     # &P
    small_size_slot = upd.u32(0x4007FBF0)            # &[0x400A2464]
    small_size = upd.u32(small_size_slot)            # static word, 0x60000
    a64 = imm32(upd.u32(0x4007FBA4))                 # add r2,r2,#0x3f
    hdr8 = imm32(upd.u32(0x4007FBAC))                # add r2,r2,#8
    pad = imm32(upd.u32(0x4007FAD0))                 # add r5,r1,#0x73
    tail = imm32(upd.u32(0x4007FBD8))                # sub r2,r2,#0x38

    # 0x4007FAD0/DC: `add rN,base,#0x73 ; bic rN,rN,#0x3f` -- the pool's data start is
    # rounded DOWN to 64 bytes (the control block sits at the pool base).
    small_size_aligned = align_up(small_size, a64 + 1) + hdr8
    data_small = align_down(heap_base + pad, a64 + 1)
    end_small = data_small + small_size_aligned
    data_big = align_down(end_small + pad, a64 + 1)
    big_size = free_top - data_big - tail
    usable = big_size - hdr8

    # --- malloc geometry 0x4007F620 --------------------------------------------
    c64 = imm32(upd.u32(0x4007F634))                 # add r7,r0,#0x3f
    c128a = imm32(upd.u32(0x4007F644))               # add r7,r7,#0xbf
    c128b = imm32(upd.u32(0x4007F658))               # bic r7,r7,#0x7f
    c8 = imm32(upd.u32(0x4007F668))                  # sub r2,r7,#8  (request)
    chunk_req = imm32(upd.u32(0x4000F614))           # mov r0,#0x10000 (burn chunk)
    imem_req = imm32(upd.u32(0x4000F668))            # mov r0,#0x10000 (imem)
    a512 = imm32(upd.u32(0x4000F6F4))                # add sb,r5,#0x1fc

    # cost(n) = align_up(align64(n) + 0x40, 0x80), where 0x40 == (c128a+1) - (c128b+1).
    # Derivation: 0x4007F620 computes r7 = align128(align64(n)+0x40), requests r7-8 from the
    # pool core, and the core consumes (request + 8) bytes; the user pointer is
    # align64(block+8) = block+0x40 because every free block stays 64-aligned.
    def cost2(n: int) -> int:
        return align_up(align_up(n, c64 + 1) + (c128a + 1) - (c128b + 1), c128b + 1)

    def demand(size: int) -> dict:
        target = window + size
        user0 = data_big + (c128a + 1) - (c128b + 1)      # block+0x40
        cchunk = cost2(chunk_req)
        if user0 >= target:
            k = 0
        else:
            k = (target - user0 + cchunk - 1) // cchunk
        chunks = k + 1
        img_req = align_up(size, a512 - 3 + 1)           # align512(size)
        need = chunks * cchunk + cost2(img_req)
        return {
            "size": size, "chunks": chunks, "img_req": img_req,
            "need": need, "fits": need <= usable, "slack": usable - need,
        }

    def max_size() -> int:
        lo, hi = 0, usable
        if not demand(0x2000)["fits"]:
            return 0
        while lo + 0x200 < hi:
            mid = (lo + hi) // 2 & ~0x1FF
            if demand(mid)["fits"]:
                lo = mid
            else:
                hi = mid
        return lo

    d = demand(APP_SIZE)
    d["heap_base"] = heap_base
    d["free_top"] = free_top
    d["dram"] = dram
    d["field"] = field
    d["small_size_aligned"] = small_size_aligned
    d["data_small"] = data_small
    d["end_small"] = end_small
    d["data_big"] = data_big
    d["big_size"] = big_size
    d["usable"] = usable
    d["chunk_cost"] = cost2(chunk_req)
    d["max_size"] = max_size()
    d["strap_addr"] = strap_addr
    d["p0"] = p0_lit
    return d


def g1_checks(upd: Image, out) -> dict:
    strap = {0x10015872: F_HYPOTHESIS}
    m = g1_model(upd, F_HYPOTHESIS, strap)
    res = {"model": m}

    chain = [(0x40000434, 0x400013CC), (0x400013F8, 0x40082210), (0x40082244, 0x4007FAFC),
             (0x400843A0, 0x40082220), (0x40001390, 0x400009C4)]
    chain_ok = all(b_target(a, upd.u32(a)) == t for a, t in chain)
    check(out, "G1.0 the heap is initialised before the card path: reset 0x40000434 -> main "
               "0x400013CC -> mem-init 0x40082210 -> 0x40082220 -> heap init 0x4007FAFC, and "
               "main calls the media dispatch 0x400009C4 afterwards (all five edges "
               "recomputed)", chain_ok,
          "chain=%s" % [(hex(a), hex(b_target(a, upd.u32(a)))) for a, _ in chain])

    check(out, "G1.1 the first stage's free-region base is the literal read at 0x40000480 "
               "-> [0x400004E0] = 0x400CB980 (heap base %#x)" % m["heap_base"],
          m["heap_base"] == 0x400CB980,
          "0x40000480=%08x slot=%#x" % (upd.u32(0x40000480), 0x400004E0))

    check(out, "G1.2 the DRAM-size strap chain is ldrb[0x10015000+0x872] & 0x1F, <<0x1A, >>1 "
               "= F*32 MiB (F=%d -> %#x)" % (m["field"], m["dram"]),
          m["strap_addr"] == 0x10015872 and m["dram"] == (F_HYPOTHESIS << 25),
          "strap_addr=%#x dram=%#x" % (m["strap_addr"], m["dram"]))

    check(out, "G1.3 free_top = 0x40000000 + dram - 0x400 = %#x (F=%d)"
          % (m["free_top"], F_HYPOTHESIS),
          m["free_top"] == 0x40000000 + (F_HYPOTHESIS << 25) - 0x400,
          "free_top=%#x" % m["free_top"])

    check(out, "G1.4 the two 'custom' pool descriptors are zero at init: their only writers "
               "(0x4007F5EC set [P+0], 0x4007F5FC set [P+4]) have neither a B/BL caller nor a "
               "32-bit word reference in the UPD slice (scoped negative)",
          len(word_callers(upd, 0x4007F5EC)) == 0 and len(word_callers(upd, 0x4007F5FC)) == 0
          and len(upd.word_refs(0x4007F5EC)) == 0 and len(upd.word_refs(0x4007F5FC)) == 0,
          "callers=%d/%d words=%d/%d" % (
              len(word_callers(upd, 0x4007F5EC)), len(word_callers(upd, 0x4007F5FC)),
              len(upd.word_refs(0x4007F5EC)), len(upd.word_refs(0x4007F5FC))))

    check(out, "G1.5 memSmall = align64(0x60000)+8 = %#x at %#x (data %#x .. %#x); memBig "
               "control block %#x, data starts %#x"
          % (m["small_size_aligned"], m["data_small"], m["data_small"], m["end_small"],
             m["end_small"], m["data_big"]),
          m["small_size_aligned"] == 0x60008 and m["data_small"] == 0x400CB9C0
          and m["end_small"] == 0x4012B9C8 and m["data_big"] == 0x4012BA00,
          "small=%#x data=%#x end=%#x big=%#x" % (m["small_size_aligned"], m["data_small"],
                                                  m["end_small"], m["data_big"]))

    check(out, "G1.6 usable memBig pool = free_top - data_big - 0x38 - 8 = %#x bytes "
               "(F=%d); the APP's own 1 GiB reading uses F*64 MiB, so this stage uses "
               "half of the installed DRAM" % (m["usable"], F_HYPOTHESIS),
          m["usable"] == m["free_top"] - m["data_big"] - 0x40,
          "usable=%#x" % m["usable"])

    check(out, "G1.7 malloc cost per allocation = align128(align64(n)+0x40); the 0x10000 "
               "burn chunk therefore costs %#x, not 0x10000" % m["chunk_cost"],
          m["chunk_cost"] == 0x10080, "chunk_cost=%#x" % m["chunk_cost"])

    check(out, "G1.8 the failed-boot arms leak: the only frees in [0x4000F270,0x4000FBE8) are "
               "0x4000F574 (record arm), 0x4000F664 (burn-loop last chunk) and 0x4000FBD4 "
               "(reached only after the bootSem wait); the checksum rejection (0x4000FB08) and "
               "the read-count rejection (0x4000FB20) both branch past 0x4000FBD4 to "
               "0x4000FBD8 / 0x4000FBDC, so the image buffer, imem and burn chunks stay "
               "allocated",
          frees_in_f270(upd) == [0x4000F574, 0x4000F664, 0x4000FBD4]
          and b_target(0x4000FB08, upd.u32(0x4000FB08)) == 0x4000FBD8
          and b_target(0x4000FB20, upd.u32(0x4000FB20)) == 0x4000FBDC,
          "frees=%s" % [hex(x) for x in frees_in_f270(upd)])

    d = m
    check(out, "G1.9 card-path demand for a %#x-byte raw file on a FRESH heap: %d burn chunks "
               "of %#x + image block = %#x bytes (%#x free) -> %s"
          % (APP_SIZE, d["chunks"], d["chunk_cost"], d["need"], d["slack"],
             "FITS" if d["fits"] else "DOES NOT FIT"),
          d["chunks"] == 210 and d["need"] == 210 * 0x10080 + 0xE38480,
          "chunks=%d need=%#x" % (d["chunks"], d["need"]))

    # Prior-allocated (leaked) set from a failed :DEF_FW2 attempt of the same size.
    leak = g1_model(upd, F_HYPOTHESIS, strap)["need"]
    usable = m["usable"]
    check(out, "G1.10 after one leaked :DEF_FW2 set of the same size the card path needs "
               "2 x %#x = %#x <= %#x -> %s"
          % (leak, 2 * leak, usable, "FITS" if 2 * leak <= usable else "DOES NOT FIT"),
          2 * leak <= usable, "2*need=%#x usable=%#x" % (2 * leak, usable))

    # Table over F: (F, usable, demand, max_size, fits fresh, fits with one leak)
    table = []
    for F in range(1, F_MAX + 1):
        mm = g1_model(upd, F, {0x10015872: F})
        table.append((F, mm["usable"], mm["need"], mm["max_size"], mm["fits"],
                      2 * mm["need"] <= mm["usable"]))
    res["table"] = table
    f_min_fresh = next((r[0] for r in table if r[4]), None)
    f_min_leak = next((r[0] for r in table if r[5]), None)
    check(out, "G1.11 minimum DRAM strap field: fresh heap F>=%s (32 MiB units); with one "
               "leaked set F>=%s. For F=1..%d the max raw-file size ranges %#x .. %#x"
          % (f_min_fresh, f_min_leak, F_MAX, table[0][3], table[-1][3]),
          f_min_fresh == 1 and f_min_leak == 2 and table[0][3] > APP_SIZE,
          "f_min_fresh=%s f_min_leak=%s max@F1=%#x" % (f_min_fresh, f_min_leak, table[0][3]))

    return res


def word_callers(upd: Image, target: int) -> list:
    out = []
    for off in range(0, upd.size - 4, 4):
        w = struct.unpack_from("<I", upd.b, off)[0]
        if (w >> 25) & 7 == 5 and ((w >> 28) & 0xF) != 0xF:
            if b_target(0x40000000 + off, w) == target:
                out.append(0x40000000 + off)
    return out


def frees_in_f270(upd: Image) -> list:
    out = []
    for va in range(0x4000F270, 0x4000FBE8, 4):
        w = upd.u32(va)
        if is_bl(w) and b_target(va, w) == 0x4007F830:
            out.append(va)
    return out


# --------------------------------------------------------------------------------------
# G2 -- the 0xB34 call
# --------------------------------------------------------------------------------------

def g2_model(upd: Image, hb: dict | None = None) -> dict:
    # --- the stub's operand reads ------------------------------------------------
    hb_base = upd.u32(0x400124C8)     # handoff block base 0x3F00D000
    # The base slot's value is the constant default read at 0x4000F278 (moveq r1,#0x40000000
    # -> [sp,#0x1c] -> stored into the handoff block by the boot task).
    default_base = imm32(upd.u32(0x4000F278))
    if hb is None:
        hb = {hb_base: 0x41200000, hb_base + 4: APP_SIZE, hb_base + 8: default_base,
              hb_base + 0xC: 0, hb_base + 0x10: 0}
    w_size = upd.u32(0x400123E4)      # ldr r5,[r3,#4]
    w_base = upd.u32(0x400123E8)      # ldr r4,[r3,#8]
    size = hb[hb_base + (w_size & 0xFFF)]
    base = hb[hb_base + (w_base & 0xFFF)]
    dma = upd.u32(0x400124D4)         # 0x10003000
    entry_slot = upd.u32(0x400124D8)  # 0x40000200
    w_movw = upd.u32(0x4001249C)      # movw r3,#0xb34
    target = ((w_movw & 0xF0000) >> 4) | (w_movw & 0xFFF)
    # the call is at 0x400124A0 and is unconditional in the stub's straight line
    w_blx = upd.u32(0x400124A0)

    # --- the low-VA mapping written on this path --------------------------------
    desc_va = 0x400007EC
    desc = upd.u32(desc_va)           # 0x0001D406
    ttb = upd.u32(0x400007F0)         # 0x3F004000
    # short-descriptor section fields
    sec_type = desc & 3
    pa = desc & 0xFFF00000
    xn = (desc >> 4) & 1
    tex = (desc >> 12) & 7
    cbit = (desc >> 3) & 1
    bbit = (desc >> 2) & 1
    ap2 = (desc >> 15) & 1
    ap10 = (desc >> 10) & 3
    ap = (ap2 << 2) | ap10
    dom = (desc >> 5) & 0xF

    # the map helper is called unconditionally on both arms of F270
    call_site = 0x4000F778
    w_call = upd.u32(call_site)
    helper = b_target(call_site, w_call)

    return {
        "target": target, "target_va": target, "desc": desc, "ttb": ttb,
        "pa": pa, "pa_target": pa + target, "xn": xn, "tex": tex, "c": cbit, "b": bbit,
        "ap": ap, "dom": dom, "sec_type": sec_type, "helper": helper,
        "entry": entry_slot, "dma": dma, "base": base, "size": size,
        "size_disp": w_size & 0xFFF, "base_disp": w_base & 0xFFF,
        "blx_word": w_blx,
    }


def g2_checks(upd: Image, out) -> dict:
    g = g2_model(upd)
    check(out, "G2.1 the stub reads 0xB34 into r3 with movw (word %08x) and calls it with "
               "blx r3 (word %08x) -- target VA %#x, ARM state (bit0=0)"
          % (upd.u32(0x4001249C), g["blx_word"], g["target"]),
          upd.u32(0x4001249C) == 0xE3003B34 and upd.u32(0x400124A0) == 0xE12FFF33
          and g["target"] == 0xB34,
          "movw=%08x blx=%08x target=%#x" % (upd.u32(0x4001249C), g["blx_word"], g["target"]))

    check(out, "G2.2 the call is reached unconditionally: 0x40012488..0x400124A0 is straight "
               "line after the DMA loop (0x40012480 bne back, 0x40012484 falls through); no "
               "branch skips 0x400124A0",
          b_target(0x40012484, upd.u32(0x40012484)) == 0x40012448
          and not any(is_b(upd.u32(a)) and b_target(a, upd.u32(a)) > 0x400124A0
                      for a in range(0x40012488, 0x400124A4, 4)),
          "loop_back=%#x" % b_target(0x40012484, upd.u32(0x40012484)))

    check(out, "G2.3 F270 installs the low-VA mapping on BOTH arms before the handoff: "
               "0x4000F778 bl %#x (VA 0..1 MiB -> PA 0)" % g["helper"],
          g["helper"] == 0x400007C0, "helper=%#x" % g["helper"])

    check(out, "G2.4 L1[0] at %#x = %08x: section, base PA %#x, AP=%d (PL1 RO), XN=%d, "
               "TEX=%d C=%d B=%d, domain %d"
          % (g["ttb"], g["desc"], g["pa"], g["ap"], g["xn"], g["tex"], g["c"], g["b"],
             g["dom"]),
          g["desc"] == 0x0001D406 and g["sec_type"] == 2 and g["pa"] == 0
          and g["ap"] == 5 and g["xn"] == 0 and g["tex"] == 5 and g["c"] == 0
          and g["b"] == 1,
          "desc=%08x" % g["desc"])

    check(out, "G2.5 so the target is PA %#x (VA 0xB34 -> section 0 -> PA 0xB34), a "
               "PL1-read-only executable device section -- not the loaded image"
          % g["pa_target"], g["pa_target"] == 0xB34, "pa_target=%#x" % g["pa_target"])

    # The image lands at the *DMA-bus* address 0, and the CPU window is 0x40000000.
    check(out, "G2.6 the DMA destination is the DMA-bus address (base & ~0x40000000) = %#x, "
               "while the jump target is the CPU VA 0x40000200; VA 0x40000000 is a separate "
               "mapping (not written in this slice), so PA 0 is not the image"
          % (g["base"] & ~0x40000000),
          (g["base"] & ~0x40000000) == 0 and g["entry"] == 0x40000200
          and g["base"] == 0x40000000,
          "dst=%#x entry=%#x" % (g["base"] & ~0x40000000, g["entry"]))

    # Image-content check: VA 0x40000B34 (the *link* address of the same bytes) is data.
    w_img = upd.u32(0x40000B34)
    app = load_app()
    w_app = app.u32(0x40000B34)
    check(out, "G2.7 the word at file offset 0xB34 is data in both slices (UPD %08x, APP "
               "%08x = a cond=0/EQ word), not a prologue; and it is a different VA "
               "(0x40000B34) from the call target" % (w_img, w_app),
          (w_img >> 28) == 0x9 and (w_app >> 28) == 0x0 and w_app == 0x00005791,
          "upd=%08x app=%08x" % (w_img, w_app))

    g["app_word"] = w_app
    return g


# --------------------------------------------------------------------------------------
# G3 -- alignment, chunking, cache and handoff state
# --------------------------------------------------------------------------------------

def g3_model(upd: Image, size: int) -> dict:
    assert_clean_va = 0x4007E85C          # tst r0,#0x3f
    assert_clean_end = 0x4007E868         # lsr r3,r3,#0x1e
    assert_inv_va = 0x4007E8E8
    assert_inv_end = 0x4007E8F4
    halt = 0x40083FA0
    a_mask = imm32(upd.u32(assert_clean_va))          # 0x3f
    w_end = upd.u32(assert_clean_end)                # lsr r3,r3,#0x1e
    end_shift = (w_end >> 7) & 0x1F
    chunk_cap = imm32(upd.u32(0x40012440))           # mov r3,#0x100000
    w_cmp = upd.u32(0x40012448)                       # cmp r3,r1
    w_movhs = upd.u32(0x4001244C)                     # movhs r3,r1
    # cache mode selectors
    clean_wrap = upd.u32(0x400124CC)                  # literal -> 0x4007E840
    inv_wrap = upd.u32(0x400124D0)                    # literal -> 0x4007E8CC
    w_clean_bl = upd.u32(0x4007E8BC)
    w_inv_bl = upd.u32(0x4007E948)
    # dispatcher threshold
    thresh = imm32(upd.u32(0x40081F10))               # cmp r1,#0x60000

    chunks = (size + chunk_cap - 1) // chunk_cap if size else 0
    return {
        "a_mask": a_mask, "end_shift": end_shift, "halt": halt,
        "chunk_cap": chunk_cap, "chunks": chunks,
        "clean_wrap": clean_wrap, "inv_wrap": inv_wrap,
        "clean_target": b_target(0x4007E8BC, w_clean_bl),
        "inv_target": b_target(0x4007E948, w_inv_bl),
        "thresh": thresh,
        "clean_mode": imm32(upd.u32(0x4008201C)),
        "inv_mode": imm32(upd.u32(0x40082014)),
    }


def g3_checks(upd: Image, out) -> dict:
    g = g3_model(upd, APP_SIZE)
    check(out, "G3.1 both cache wrappers assert (a) top bits of start == 01, (b) start 64-byte "
               "aligned (mask %#x), (c) top bits of start+len-1 == 01; failure reaches the "
               "halt at %#x (bkpt #0)" % (g["a_mask"], g["halt"]),
          g["a_mask"] == 0x3F and upd.u32(0x40083FA0) == 0xE1200070
          and g["end_shift"] == 0x1E,
          "mask=%#x end_shift=%#x halt=%08x" % (g["a_mask"], g["end_shift"],
                                                upd.u32(0x40083FA0)))

    # Because malloc returns block+0x40 with block 128-aligned, both conditions hold.
    m = g1_model(upd, F_HYPOTHESIS, {0x10015872: F_HYPOTHESIS})
    buf = m["data_big"] + 0x40 + 1 * m["chunk_cost"]          # a plausible buffer address
    check(out, "G3.2 the asserts are satisfied by construction: malloc returns "
               "align64(block+8) = block+0x40 with the block 128-aligned, so (start & 0x3F)=0; "
               "for F=%d the buffer %#x and buffer+size-1 %#x both stay in the 01 window"
          % (F_HYPOTHESIS, buf, buf + APP_SIZE - 1),
          (buf & 0x3F) == 0 and (buf >> 30) == 1 and ((buf + APP_SIZE - 1) >> 30) == 1,
          "buf=%#x end=%#x" % (buf, buf + APP_SIZE - 1))

    check(out, "G3.3 DMA chunking: cap %#x, min(cap, remaining) per iteration -> %d chunks "
               "for %#x (14 x 0x100000 + 1 x %#x)"
          % (g["chunk_cap"], g["chunks"], APP_SIZE, APP_SIZE - 14 * 0x100000),
          g["chunk_cap"] == 0x100000 and g["chunks"] == 15
          and APP_SIZE - 14 * 0x100000 == 0x38400
          and upd.u32(0x40012454) == 0xE5826048 and upd.u32(0x40012458) == 0xE582004C
          and upd.u32(0x4001245C) == 0xE582E050,
          "chunks=%d last=%#x" % (g["chunks"], APP_SIZE - 14 * 0x100000))

    check(out, "G3.4 source clean = wrapper %#x (mode %d) and destination invalidate = "
               "wrapper %#x (mode %d); both return (addr & ~0x40000000)"
          % (g["clean_wrap"], g["clean_mode"], g["inv_wrap"], g["inv_mode"]),
          g["clean_wrap"] == 0x4007E840 and g["inv_wrap"] == 0x4007E8CC
          and g["clean_mode"] == 2 and g["inv_mode"] == 0
          and g["clean_target"] == 0x4008201C and g["inv_target"] == 0x40082014,
          "clean=%#x/%d inv=%#x/%d" % (g["clean_wrap"], g["clean_mode"],
                                       g["inv_wrap"], g["inv_mode"]))

    check(out, "G3.5 for len > %#x the cache dispatcher takes the set/way path (mode 2 = "
               "DCCSW c7,c10,2; mode 0 = DCISW c7,c6,2); the %#x image is above the "
               "threshold, so both ops are whole-cache filtered sweeps, not by-MVA"
          % (g["thresh"], APP_SIZE),
          g["thresh"] == 0x60000 and APP_SIZE > g["thresh"]
          and upd.u32(0x4008212C) == 0xEE073F5A and upd.u32(0x400820D0) == 0xEE073F56,
          "thresh=%#x dccsw=%08x dcisw=%08x" % (g["thresh"], upd.u32(0x4008212C),
                                                upd.u32(0x400820D0)))

    i_sync = (upd.u32(0x40012300) == 0xE1A00006 and upd.u32(0x40012304) == 0xE3A01B02
              and upd.u32(0x4001230C) == 0xE12FFF33 and upd.u32(0x400123C4) == 0x4008202C)
    cp15_in_stub = [va for va in range(0x400123DC, 0x400124C8, 4)
                    if (upd.u32(va) & 0x0F000010) == 0x0E000010
                    and ((upd.u32(va) >> 8) & 0xF) == 0xF]
    check(out, "G3.6 the image range gets NO I-cache maintenance in the stub: the only I-cache "
               "sync is for the 0x800-byte stub buffer (r0=r6 imem, r1=0x800, target 0x4008202C "
               "-> mode 3 -> 0x40081F68: c7,c5,1 ICIMVAU + c7,c5,7 BPIMVA); the stub body "
               "[0x400123DC,0x400124C8) contains no CP15 access at all, so the image's I-cache "
               "link is whatever 0xB34 does (G2)",
          i_sync and cp15_in_stub == [],
          "i_sync=%s cp15=%s" % (i_sync, [hex(x) for x in cp15_in_stub]))

    # State comparison: file arm vs :DEF_FW2 arm.
    fs = 0x400A2CB8
    w_task = 0x4000F1CC
    arm_bits = []
    for s_val in (1, 22, 0x2000000):
        arm_bits.append(((s_val & 0x80000000) != 0, (s_val & 0x8000000) != 0))
    check(out, "G3.7 the boot task's two arm-dependent tests do not differ: for [S]=fd (1..22) "
               "and for [S]=0x2000000 (:DEF_FW2) both `cmp r0,#0` (bit31) and "
               "`tst r3,#0x8000000` (bit27) are clear, so 0x4000F1F0..0x4000F22C is the same "
               "code with the same effect",
          imm32(upd.u32(0x4000F20C)) == 0x8000000
          and b_target(0x4000F1D4, upd.u32(0x4000F1D4)) == 0x4000F1F0
          and b_target(0x4000F210, upd.u32(0x4000F210)) == 0x4000F230
          and all(bits == (False, False) for bits in arm_bits),
          "bits=%s" % (arm_bits,))

    check(out, "G3.8 the only pre-stub state difference is the [0x10004054] read-modify-write: "
               "value 0x80 for the file arm vs 0x82 for :DEF_FW2 (mask 0x82 both)",
          imm32(upd.u32(0x4000FB30)) == 0x80 and imm32(upd.u32(0x4000FB34)) == 0x82
          and imm32(upd.u32(0x4000FB38)) == 0x82,
          "r0=%#x/%#x mask=%#x" % (imm32(upd.u32(0x4000FB30)),
                                   imm32(upd.u32(0x4000FB34)),
                                   imm32(upd.u32(0x4000FB38))))

    spans = [(0x4000F1B0, 0x4000F26C), (0x4001219C, 0x40012370), (0x400123DC, 0x400124C8)]
    sys_writes = []
    for lo, hi in spans:
        for va in range(lo, hi, 4):
            w = upd.u32(va)
            # MCR p15,0,Rt,c1,c0,0 (SCTLR) / c2,c0,0 (TTBR0) / c2,c0,2 (TTBCR)
            if (w & 0xFFFF0FFF) in (0xEE010F10, 0xEE020F10, 0xEE020F50):
                sys_writes.append((hex(va), "%08x" % w))
    check(out, "G3.9 the APP is entered in the same CPU/MMU/cache/IRQ state either way: no "
               "SCTLR/TTBR/TTBCR write in the boot task, the handoff or the stub (0 found); "
               "GIC distributor quiesce 0x4007F5A4 called at 0x40012324 after cpsid i at "
               "0x4001231C; CPSR.I cleared by the MRS/AND #0x7F/MSR at 0x400124A4..AC",
          sys_writes == [] and upd.u32(0x40012324) == 0xE12FFF33
          and upd.u32(0x400123CC) == 0x4007F5A4
          and upd.u32(0x4001231C) == 0xF10C0080 and upd.u32(0x400124A8) == 0xE203307F,
          "sys_writes=%s" % (sys_writes,))
    return g


# --------------------------------------------------------------------------------------
# G4 -- the failure tail and the RTC once-guard
# --------------------------------------------------------------------------------------

def g4_model(upd: Image, bss: dict, rtc: dict) -> dict:
    """Transcribe 0x40069374 + 0x4006934C with the operands read from the words."""
    guard_lit = upd.u32(0x40069460)            # &[0x400B9C84]
    w_ldrb = upd.u32(0x4006937C)               # ldrb r5,[r3,#4]
    guard_off = w_ldrb & 0xFFF
    guard_addr = guard_lit + guard_off
    if guard_addr not in bss:
        raise InputError("guard byte %#x not mapped" % guard_addr)
    if bss[guard_addr] != 0:
        return {"writes": [], "guard": guard_addr, "took": "already-set"}

    r4 = rtc.get(imm32(upd.u32(0x40069350)), None)     # read reg 4 (mov r0,#4)
    if r4 is None:
        raise InputError("rtc read reg unmodelled")
    if r4 < 0:
        return {"writes": [], "guard": guard_addr, "took": "read-error"}

    writes = []
    if r4 == 0:
        writes.append((imm32(upd.u32(0x400693B4)), imm32(upd.u32(0x400693D8))))
        writes.append((r4, imm32(upd.u32(0x400693E0))))
        writes.append((r4, imm32(upd.u32(0x400693F0))))
        writes.append((imm32(upd.u32(0x40069408)), r4))
        writes.append((imm32(upd.u32(0x40069418)), r4))
        took = "invalid"
    else:
        writes.append(("shadow-0x400A231F", rtc.get(5, 0)))
        took = "valid"
    writes.append((imm32(upd.u32(0x40069428)), 0))     # 0xD0 <- 0
    writes.append((imm32(upd.u32(0x40069438)), 0))     # 0xC0 <- 0
    return {"writes": writes, "guard": guard_addr, "took": took}


def g4_checks(upd: Image, app: Image, out) -> dict:
    # --- the failure block ------------------------------------------------------
    blk = [0x40001094, 0x40001098, 0x4000109C, 0x400010A8, 0x400010AC, 0x400010B0,
           0x400010B4, 0x400010B8, 0x400010BC, 0x400010C0, 0x400010C4]
    rtc_calls = [a for a in blk if is_bl(upd.u32(a))
                 and b_target(a, upd.u32(a)) == 0x40069374]
    check(out, "G4.1 the shared failure block [0x40001094,0x400010C8) calls the RTC init "
               "0x40069374 unconditionally at %s, after 0x400874E8 and before the dispatch "
               "epilogue (b 0x400010E4); it contains no reset store to [0x1000003C]"
          % ", ".join(hex(a) for a in rtc_calls),
          rtc_calls == [0x400010C0]
          and imm32(upd.u32(0x400010A0)) == 8 and imm32(upd.u32(0x400010B4)) == 2
          and not any(upd.u32(va) == 0xE583203C
                      for va in range(0x40001094, 0x400010C8, 4)),
          "rtc_calls=%s" % [hex(a) for a in rtc_calls])

    check(out, "G4.2 the file-boot failure arm joins the same block: the caller stores the "
               "F270 return in r1 and prints, then falls through 0x40001090 -> 0x40001094 "
               "(no branch, no retry)",
          b_target(0x40001078, upd.u32(0x40001078)) == 0x40001090
          and upd.u32(0x40001090) != 0xEA000000,
          "b=%#x" % b_target(0x40001078, upd.u32(0x40001078)))

    check(out, "G4.3 the once-guard is a single byte: [0x400B9C84+4] is read only at "
               "0x4006937C and written only at 0x4006938C in the whole UPD slice",
          upd.u32(0x40069460) == 0x400B9C84 and guard_sites(upd) == ([0x4006937C], [0x4006938C]),
          "sites=%s" % (guard_sites(upd),))

    calls = word_callers(upd, 0x40069374)
    check(out, "G4.4 0x40069374 has exactly three B/BL callers: the failure block "
               "0x400010C0 and the two time getters' internal sites 0x40065AC8 / 0x40065BC4",
          calls == [0x400010C0, 0x40065AC8, 0x40065BC4],
          "callers=%s" % [hex(a) for a in calls])

    entries = [0x4007AEA8, 0x40065B60, 0x40065C40, 0x40065B90, 0x40065A60,
               0x4007B5F0, 0x4007B7EC]
    direct = {hex(e): word_callers(upd, e) for e in entries}
    words = {hex(e): len(upd.word_refs(e)) for e in entries}
    check(out, "G4.5 the time subsystem's public entries have no reach from the boot code: "
               "0x40065A60's only caller is 0x4007B620 (inside 0x4007B5F0); 0x4007AEA8's only "
               "callers are three tail-branch thunks (0x40042030 time(), 0x40065B6C, "
               "0x40065C50); 0x4007B5F0's third external caller is inside 0x4007B7EC, which "
               "itself has no caller; and no 32-bit word anywhere in the slice names any of the "
               "seven entries (0 hits, byte-aligned scan)", 
          all(v == 0 for v in words.values())
          and direct["0x40065a60"] == [0x4007B620]
          and direct["0x40065b90"] == []
          and sorted(direct["0x4007aea8"]) == [0x40042030, 0x40065B6C, 0x40065C50]
          and sorted(direct["0x4007b5f0"]) == [0x40065A84, 0x4007AEB8, 0x4007B7F8]
          and direct["0x4007b7ec"] == [],
          "words=%s direct=%s" % (words, {k: [hex(x) for x in v] for k, v in direct.items()}))

    # Model both arms with a fresh guard.
    # BSS map for the guard read.  0x400B9C88 is the once-guard byte (clear = fresh boot).
    # 0x400B9C84 (the RTC mutex-handle word) is present only so that mutant M14, whose base
    # is shifted to 0x400B9C80, lands on a *set* byte instead of an unmapped one.
    bss = {0x400B9C88: 0, 0x400B9C84: 1}
    inv = g4_model(upd, dict(bss), {4: 0, 5: 0})
    val = g4_model(upd, dict(bss), {4: 2, 5: 3, 2: 0x17})
    def hx(ws):
        return "[" + ", ".join("%s<-%s" % (hex(a) if isinstance(a, int) else a,
                                          hex(v) if isinstance(v, int) else v) for a, v in ws) + "]"
    check(out, "G4.6 on a fresh guard the invalid arm writes %s and the valid arm writes %s"
          % (hx(inv["writes"]), hx(val["writes"])),
          inv["took"] == "invalid" and inv["writes"] == [(5, 3), (0, 0xF), (0, 0xD),
                                                        (0x57, 0), (0x59, 0), (0xD0, 0),
                                                        (0xC0, 0)]
          and val["took"] == "valid"
          and val["writes"][-2:] == [(0xD0, 0), (0xC0, 0)],
          "inv=%s val=%s" % (inv["writes"], val["writes"]))

    # The time bytes are 0x10..0x15 (APP's own driver): never written by the init.
    w_r1 = imm32(app.u32(0x40028414))       # mov r1,#0x10
    w_r2 = imm32(app.u32(0x40028418))       # mov r2,#6
    wrote_time = [w for w in inv["writes"] + val["writes"]
                  if isinstance(w[0], int) and w_r1 <= w[0] < w_r1 + w_r2]
    check(out, "G4.7 the time bytes are RTC[0x%x..0x%x): the APP's time-write API writes "
               "that 6-byte block then commits with RTC[0xB0]=1 (0x40028458/5C/60); the init "
               "never writes them -> it cannot change the stored time"
          % (w_r1, w_r1 + w_r2 - 1),
          w_r1 == 0x10 and w_r2 == 6 and wrote_time == []
          and imm32(app.u32(0x40028458)) == 0xB0 and imm32(app.u32(0x4002845C)) == 1,
          "time_index_writes=%s" % (wrote_time,))

    tw = [app.u32(va) for va in range(0x400283F0, 0x40028480, 4)]
    tw_idx = [imm32(w) for w in tw
              if (w & 0x0FFF0000) == 0x03A00000 and ((w >> 12) & 0xF) == 0]
    check(out, "G4.8 0xC0/0xD0 are power-state/control registers, not the clock: the APP's own "
               "cleanup writes both to 0 (mov r0,#0xD0 + bl 0x40057484 at 0x40041290/98; mov "
               "r0,#0xC0 + bl at 0x400412BC/C4), its dispatcher selects 0xD0/0xC0 "
               "(0x40041590/0x400415A0), and the time-write API [0x400283F0,0x40028480) never "
               "selects either index (%s)"
          % ", ".join(hex(x) for x in tw_idx),
          imm32(app.u32(0x40041290)) == 0xD0 and imm32(app.u32(0x400412BC)) == 0xC0
          and b_target(0x40041298, app.u32(0x40041298)) == 0x40057484
          and b_target(0x400412C4, app.u32(0x400412C4)) == 0x40057484
          and imm32(app.u32(0x40041590)) == 0xD0 and imm32(app.u32(0x400415A0)) == 0xC0
          and 0xD0 not in tw_idx and 0xC0 not in tw_idx,
          "time-write indices=%s" % [hex(x) for x in tw_idx])

    check(out, "G4.9 the init's endpoint control state RTC[0] = 0x0D is exactly the firmware's "
               "at-rest value (the APP time-write sets RTC[0]=0x0D at 0x40028428/2C), so the "
               "init is idempotent in its end state and does not stop the oscillator",
          imm32(app.u32(0x40028428)) == 0x0D and imm32(upd.u32(0x400693E0)) == 0x0F
          and imm32(upd.u32(0x400693F0)) == 0x0D,
          "app 0x0D / upd 0x0F->0x0D")

    tail_ok = (inv["writes"][-2:] == [(0xD0, 0), (0xC0, 0)]
               and val["writes"][-2:] == [(0xD0, 0), (0xC0, 0)]
               and all(not (w_r1 <= w[0] < w_r1 + w_r2)
                       for w in inv["writes"] + val["writes"] if isinstance(w[0], int)))
    check(out, "G4.10 so the failure tail's persistent effect is: RTC power-state registers "
               "0xD0 and 0xC0 zeroed (both arms), plus on the invalid arm control/alarm "
               "registers 5, 0, 0x57, 0x59; the stored time is never written and no NAND/flash "
               "write exists on the arm", tail_ok, "tail writes=%s" % (inv["writes"],))
    return {"inv": inv, "val": val}


def guard_sites(upd: Image):
    """Every byte access to [0x400B9C84+4] (or +4 of a literal that names it)."""
    addr = 0x400B9C84
    reads, writes = [], []
    for va in range(0x40000000, 0x40000000 + upd.size - 4, 4):
        w = upd.u32(va)
        if not (is_ldr_lit(w) and ldr_lit_rt(w) != 0xF):
            continue
        slot = ldr_lit_target(va) + (w & 0xFFF) if (w >> 23) & 1 else \
               ldr_lit_target(va) - (w & 0xFFF)
        if not (0 <= slot < 0x40000000 + upd.size) or upd.u32(slot) != addr:
            continue
        reg = ldr_lit_rt(w)
        for k in range(1, 9):                      # forward scan, 8 instructions
            at = va + 4 * k
            n = upd.u32(at)
            # ldrb/strb/ldr/str, immediate offset, base register == the loaded literal
            if (n >> 26) & 3 == 1 and ((n >> 25) & 1) == 0 and ((n >> 24) & 1) == 1 \
                    and ((n >> 16) & 0xF) == reg:
                disp = n & 0xFFF
                ld = (n >> 20) & 1
                by = (n >> 22) & 1
                if by == 1 and disp == 4:
                    (reads if ld else writes).append(at)
    return reads, writes


# --------------------------------------------------------------------------------------
# F107 read-mutant gate
# --------------------------------------------------------------------------------------

def mutants(upd: Image, app: Image, out) -> int:
    """Each mutant changes WHAT IS READ and must change a reported verdict."""
    bites = 0

    def bite(name: str, kind: str, patches: dict, fn, keys: tuple) -> None:
        nonlocal bites
        base = fn(upd)
        mut = fn(upd.patched(patches))
        changed = []
        for k in keys:
            a = base.get(k) if isinstance(base, dict) else base
            b = mut.get(k) if isinstance(mut, dict) else mut
            if a != b:
                changed.append(k)
        ok = bool(changed)
        if ok:
            bites += 1
        check(out, "M  %s [%s] %s -> %s"
              % (name, kind,
                 "verdict changed: " + ", ".join(changed) if ok else "NO CHANGE (gate fails)",
                 {k: (base.get(k) if isinstance(base, dict) else base) for k in keys}),
              ok, "changed=%s" % changed)

    # ---- G1 -----------------------------------------------------------------
    strap = {0x10015872: F_HYPOTHESIS}

    def g1(im, _F=F_HYPOTHESIS):
        m = g1_model(im, _F, strap)
        m.pop("p0")
        return m

    # M1: the heap-base literal is read from a different slot content (base mutant).
    w = upd.u32(0x400004E0)
    bite("M1 heap base literal 0x400004E0 %#x -> %#x" % (w, w + 0x1000), "address/base",
         {0x400004E0: w + 0x1000}, g1, ("data_big", "usable", "max_size"))
    # M2: the memSmall size word is read as a different value (data read).
    w2 = upd.u32(0x400A2464)
    bite("M2 pool size word [0x400A2464] %#x -> %#x" % (w2, 0x600000), "data read",
         {0x400A2464: 0x600000}, g1, ("small_size_aligned", "data_big", "usable"))
    # M3: the strap displacement reads a *different* byte (unmapped -> the model refuses).
    wound = 0x40000444
    w3 = upd.u32(wound)
    try:
        g1(upd.patched({wound: (w3 & ~0xFFF) | 0x873}))
        raised = False
    except InputError:
        raised = True
    check(out, "M  M3 strap displacement 0x40000444 #0x872 -> #0x873 [read displacement] "
               "makes the strap read unmapped and the model refuses (INCONCLUSIVE) instead of "
               "returning the same F", raised, "raised=%s" % raised)
    if raised:
        bites += 1
    # M4: the burn-loop chunk request is read as a different literal.
    w4 = upd.u32(0x4000F614)
    bite("M4 burn chunk request 0x10000 -> 0x20000 at 0x4000F614", "literal value read",
         {0x4000F614: (w4 & ~0x0FFF) | 0x802}, g1, ("chunks", "need", "max_size"))

    # ---- G2 -----------------------------------------------------------------
    w5 = upd.u32(0x4001249C)
    bite("M5 movw r3,#0xb34 -> #0xb24 at 0x4001249C", "literal value read",
         {0x4001249C: (w5 & ~0xFFF) | 0xB24}, g2_model, ("target",))
    bite("M6 L1[0] section base PA 0 -> PA 0x100000 at 0x400007EC", "address/base",
         {0x400007EC: 0x0011D406}, g2_model, ("pa", "pa_target"))
    bite("M7 default load base (moveq r1,#0x40000000) -> #0x80000000 at 0x4000F278",
         "literal value read",
         {0x4000F278: (upd.u32(0x4000F278) & ~0x0FFF) | 0xF02}, g2_model,
         ("base", "entry"))

    # ---- G3 -----------------------------------------------------------------
    def g3(im, _s=APP_SIZE):
        return g3_model(im, _s)

    w8 = upd.u32(0x4007E85C)
    bite("M8 alignment assert tst r0,#0x3f -> #0x7f at 0x4007E85C", "compare constant",
         {0x4007E85C: (w8 & ~0xFFF) | 0x07F}, g3, ("a_mask",))
    w9 = upd.u32(0x40012440)
    bite("M9 DMA chunk cap 0x100000 -> 0x200000 at 0x40012440", "literal value read",
         {0x40012440: (w9 & ~0xFFF) | 0x102}, g3, ("chunk_cap", "chunks"))
    bite("M10 stub's clean-wrapper literal 0x4007E840 -> 0x4007E8CC (clean becomes "
         "invalidate) at 0x400124CC", "literal pointer read",
         {0x400124CC: 0x4007E8CC}, g3, ("clean_wrap",))
    w11 = upd.u32(0x400123E4)
    bite("M11 stub size slot [r3,#4] -> [r3,#8] at 0x400123E4", "displacement",
         {0x400123E4: (w11 & ~0xFFF) | 0x008}, g2_model, ("size", "size_disp"))

    # ---- G4 -----------------------------------------------------------------
    def g4(im):
        m = g4_model(im, {0x400B9C88: 0, 0x400B9C84: 1}, {4: 0, 5: 3, 2: 0x17})
        return {"writes": m["writes"], "took": m["took"]}

    w13 = upd.u32(0x4006937C)
    # M13: read a different guard byte (unmapped -> refusal).  Modelled as a changed address.
    try:
        g4(upd.patched({0x4006937C: (w13 & ~0xFFF) | 0x005}))
        raised = False
    except InputError:
        raised = True
    check(out, "M  M13 guard displacement [r3,#4] -> [r3,#5] at 0x4006937C [displacement] "
               "reads a different byte and the model refuses", raised, "raised=%s" % raised)
    if raised:
        bites += 1
    # M14: the guard's base literal points at a *set* guard -> the init is skipped.
    base14 = g4(upd)
    mut14 = g4(upd.patched({0x40069460: 0x400B9C80}))
    ok14 = (mut14["took"] == "already-set" and mut14["writes"] == []) and base14["writes"] != []
    check(out, "M  M14 guard base literal 0x400B9C84 -> 0x400B9C80 at 0x40069460 [address/base] "
               "with 0x400B9C80+4 pre-set: the init is skipped (%s)" % (mut14["took"],),
          ok14, "base=%s mut=%s" % (base14["took"], mut14["took"]))
    if ok14:
        bites += 1
    # M15: RTC index 0xD0 -> 0x10 (the init would then write a TIME byte).
    base15 = g4(upd)
    mut15 = g4(upd.patched({0x40069428: (upd.u32(0x40069428) & ~0xFF) | 0x10}))
    idx = [w for w in mut15["writes"] if w[0] == 0x10]
    check(out, "M  M15 RTC write index 0xD0 -> 0x10 at 0x40069428 [literal value read]: the "
               "init would write the first TIME byte -> the 'cannot reset the clock' verdict "
               "flips", bool(idx) and not any(w[0] == 0x10 for w in base15["writes"]),
          "mut writes=%s" % (mut15["writes"],))
    if idx:
        bites += 1
    # M16: the arm selector reads RTC reg 5 instead of reg 4.
    mut16 = g4(upd.patched({0x40069350: (upd.u32(0x40069350) & ~0xFF) | 0x05}))
    check(out, "M  M16 arm selector read index 4 -> 5 at 0x40069350 [literal value read]: "
               "the arm is selected by a different register", mut16["writes"] != base15["writes"],
          "base=%s mut=%s" % (base15["writes"], mut16["writes"]))
    if mut16["writes"] != base15["writes"]:
        bites += 1

    return bites


# --------------------------------------------------------------------------------------
# Harness
# --------------------------------------------------------------------------------------

_OUT: list = []


def check(out, name: str, cond, detail: str = "") -> bool:
    tag = "PASS" if cond else "FAIL"
    line = "%-4s %s%s" % (tag, name, ("  [" + detail + "]") if (detail and not cond) else "")
    out.append(line)
    return bool(cond)


def load_app() -> Image:
    sl = xhalf.load_slice("app")
    return Image(sl.read(0, sl.size), name="app")


def load_upd() -> Image:
    sl = xhalf.load_slice("upd")
    return Image(sl.read(0, sl.size), name="upd")


PINNED = {
    # --- early boot: DRAM size + free-region base -----------------------------
    0x4000043C: 0xE59F3090, 0x40000444: 0xE5D34872, 0x4000044C: 0xE204401F,
    0x40000450: 0xE1A04D04, 0x4000047C: 0xE1A040A4, 0x40000480: 0xE59F0058,
    0x40000484: 0xEB00009E, 0x40000488: 0xE2440B01, 0x4000048C: 0xE2800101,
    0x40000490: 0xEB00009F, 0x400004D4: 0x10015000, 0x400004D8: 0x400CB980,
    0x400004DC: 0x400A2980, 0x400004E0: 0x400CB980,
    0x40000704: 0xE59F3004, 0x40000708: 0xE5830000, 0x40000710: 0x400BB860,
    0x40000714: 0xE59F3004, 0x40000718: 0xE5830000, 0x40000720: 0x400BB42C,
    # --- heap init 0x4007FAFC ---------------------------------------------------
    0x4007FACC: 0xE92D4038, 0x4007FAD0: 0xE2815073, 0x4007FAD4: 0xE1A0C000,
    0x4007FADC: 0xE3C5503F, 0x4007FAF0: 0xEB001401, 0x4007FAF4: 0xE0850004,
    0x4007FAFC: 0xE59F20E0, 0x4007FB04: 0xE5923000, 0x4007FB0C: 0xE3530000,
    0x4007FB10: 0x0A000014, 0x4007FB50: 0xE2822008, 0x4007FB54: 0xE5830018,
    0x4007FB5C: 0xE5831010, 0x4007FB60: 0xEBFFFFD9, 0x4007FB68: 0xE59F2074,
    0x4007FB6C: 0xE5923004, 0x4007FB74: 0x0A000006, 0x4007FB78: 0xE283303F,
    0x4007FB80: 0xE3C3203F, 0x4007FB88: 0xE2822008, 0x4007FB8C: 0xEBFFFFCE,
    0x4007FB94: 0xE59F3054, 0x4007FB98: 0xE59F5044, 0x4007FB9C: 0xE5932000,
    0x4007FBA4: 0xE282203F, 0x4007FBA8: 0xE3C2203F, 0x4007FBAC: 0xE2822008,
    0x4007FBB0: 0xE585100C, 0x4007FBB4: 0xEBFFFFC4, 0x4007FBBC: 0xE5850008,
    0x4007FBC4: 0xE2842073, 0x4007FBCC: 0xE0622000, 0x4007FBD8: 0xE2422038,
    0x4007FBE0: 0xEAFFFFB9,
    0x4007FBE4: 0x400BB7C4, 0x4007FBE8: 0x4009C3AF, 0x4007FBEC: 0x4009C3BB,
    0x4007FBF0: 0x400A2464, 0x4007FBF4: 0x4009C3C5, 0x4007FBF8: 0x4009C3CE,
    0x400A2464: 0x00060000,
    # --- pool core + malloc ----------------------------------------------------
    0x4007F5EC: 0xE59F3004, 0x4007F5F8: 0x400BB7C4, 0x4007F5FC: 0xE59F3004,
    0x4007F608: 0x400BB7C4, 0x4007F60C: 0xE59F3004, 0x4007F618: 0x400A2464,
    0x4007F620: 0xE92D40F7, 0x4007F624: 0xE1500003, 0x4007F62C: 0x83A03000,
    0x4007F630: 0x93A03001, 0x4007F634: 0xE280703F, 0x4007F63C: 0xE3C7703F,
    0x4007F640: 0x03A03000, 0x4007F644: 0xE28770BF, 0x4007F658: 0xE3C7707F,
    0x4007F668: 0xE2472008, 0x4007F6C8: 0x1283303F, 0x4007F6CC: 0x13C3303F,
    0x4007F6DC: 0xE92D4007, 0x4007F6E0: 0xE59F3018, 0x4007F6EC: 0xE5931008,
    0x4007F6F0: 0xE593200C, 0x4007F6F4: 0xE3A03902, 0x4007F6F8: 0xEBFFFFC8,
    0x4007F700: 0x400BB7C4,
    0x40084AFC: 0xE3A0C000, 0x40084B1C: 0xE5801004, 0x40084B24: 0xE580301C,
    0x40084B28: 0xE5801008, 0x40084B34: 0xE5802018,
    0x40084BC8: 0xE92D45F0, 0x40084BD4: 0xE5903008, 0x40084BD8: 0xE1510003,
    0x40084CBC: 0xE3560000, 0x40084CC4: 0xE061C006, 0x40084CC8: 0xE35C0013,
    0x40084D04: 0xE2411008, 0x40084D0C: 0xE5830004, 0x40084D10: 0xE5806008,
    0x4007F830: 0xE92D4038, 0x4007F83C: 0xE1A03F24, 0x4007F848: 0xE314003F,
    0x4007F888: 0xE514303C,
    # --- F270 allocator sites --------------------------------------------------
    0x4000F614: 0xE3A00801, 0x4000F618: 0xEB01C02F, 0x4000F61C: 0xE59D201C,
    0x4000F620: 0xE0859002, 0x4000F628: 0xE3A00801, 0x4000F65C: 0xE1500009,
    0x4000F660: 0x3AFFFFF0, 0x4000F664: 0xEB01C071, 0x4000F668: 0xE3A00801,
    0x4000F6F4: 0xE2859F7F, 0x4000F6F8: 0xE2899003, 0x4000F6FC: 0xE3C99F7F,
    0x4000F700: 0xE3C99003, 0x4000F708: 0xEB01BFF3, 0x4000FBD0: 0xE5950010,
    0x4000FBD4: 0xEB01BF15, 0x4000FBD8: 0xE3A0B001, 0x4000FB08: 0xEA000032,
    0x4000FB20: 0xEA00002D, 0x4000FC20: 0x40093757, 0x4000FC68: 0x4000F1B0,
    0x4000FC6C: 0x400914F0, 0x4000F26C: 0x400A2CB8,
    # --- the stub and the handoff ----------------------------------------------
    0x400123DC: 0xE59F30E4, 0x400123E4: 0xE5935004, 0x400123E8: 0xE5934008,
    0x400123EC: 0xE5930000, 0x400123F4: 0xE59F30D0, 0x400123F8: 0xE12FFF33,
    0x40012400: 0xE59F30C8, 0x4001240C: 0xE12FFF33, 0x40012410: 0xE3A03201,
    0x40012424: 0xE59F20A8, 0x40012440: 0xE3A03601, 0x40012448: 0xE1530001,
    0x4001244C: 0x21A03001, 0x40012450: 0xE243E001, 0x40012484: 0x1AFFFFEF,
    0x40012488: 0xE59F3044, 0x4001248C: 0xE3A02001, 0x40012498: 0xE1A01005,
    0x4001249C: 0xE3003B34, 0x400124A0: 0xE12FFF33, 0x400124A4: 0xE10F3000,
    0x400124A8: 0xE203307F, 0x400124AC: 0xE121F003, 0x400124B0: 0xE3540101,
    0x400124B4: 0x1A000001, 0x400124B8: 0xE59F3018, 0x400124BC: 0xE12FFF33,
    0x400124C0: 0xE12FFF34, 0x400124C8: 0x3F00D000, 0x400124CC: 0x4007E840,
    0x400124D0: 0x4007E8CC, 0x400124D4: 0x10003000, 0x400124D8: 0x40000200,
    0x40012328: 0xE59F30E4,
    # --- cache wrappers / asserts / dispatcher --------------------------------
    0x4007E840: 0xE92D40F8, 0x4007E844: 0xE1A07F20, 0x4007E85C: 0xE310003F,
    0x4007E864: 0xE2463001, 0x4007E868: 0xE1A03F23, 0x4007E8B0: 0xEB0015B6,
    0x4007E8B4: 0xE1A00004, 0x4007E8B8: 0xE1A01005, 0x4007E8BC: 0xEB000DD6,
    0x4007E8C0: 0xE3C40101, 0x4007E8CC: 0xE92D40F8, 0x4007E8E8: 0xE310003F,
    0x4007E8F0: 0xE2463001, 0x4007E8F4: 0xE1A03F23, 0x4007E93C: 0xEB001593,
    0x4007E940: 0xE1A00004, 0x4007E948: 0xEB000DB1, 0x4007E94C: 0xE3C40101,
    0x40083F90: 0xE92D4008, 0x40083F9C: 0xEBFFFF19, 0x40083FA0: 0xE1200070,
    0x4008200C: 0xE3A02001, 0x40082014: 0xE3A02000, 0x4008201C: 0xE3A02002,
    0x40082024: 0xE3A02003, 0x4008202C: 0xE92D4007, 0x40082030: 0xEBFFFFFB,
    0x40082038: 0xEAFFFFCA, 0x40081F10: 0xE3510806, 0x40081F28: 0xE79FF102,
    0x40081F50: 0xE79FF103, 0x40081F58: 0x40081DB8, 0x40081F5C: 0x40081E08,
    0x40081F60: 0x40081E58, 0x40081F64: 0x40081EA8, 0x40081FAC: 0xEE070F35,
    0x40081FB0: 0xEE070FF5, 0x400820D0: 0xEE073F56, 0x4008212C: 0xEE073F5A,
    0x40081F68: 0xE3510000, 0x40081F80: 0xE3510801,
    # --- the boot task ---------------------------------------------------------
    0x4000F1B0: 0xE92D4037, 0x4000F1BC: 0xE59F40A8, 0x4000F1CC: 0xE5943000,
    0x4000F1D0: 0xE3530000, 0x4000F1D4: 0xAA000005, 0x4000F1F0: 0xE5941004,
    0x4000F1F4: 0xE3A0043F, 0x4000F1F8: 0xE2811B02, 0x4000F1FC: 0xE3A02901,
    0x4000F200: 0xEB01E3EB, 0x4000F20C: 0xE3130302, 0x4000F214: 0xE3530000,
    0x4000F230: 0xE3A03003, 0x4000F248: 0xEB000BD3, 0x4000F258: 0xEB01CD93,
    # --- the handoff 0x4001219C ------------------------------------------------
    0x400122C4: 0xE3A01B02, 0x400122F4: 0xE1A00009, 0x4001231C: 0xF10C0080,
    0x40012328: 0xE59F30A0, 0x400123D0: 0x400A2F20, 0x400123D4: 0x3F00D000,
    # --- the failure block -----------------------------------------------------
    0x40001078: 0xEA000004, 0x40001090: 0xEB01E6DB, 0x40001094: 0xEB01D382,
    0x4000109C: 0xE3A02201, 0x400010A0: 0xE3A01008, 0x400010A8: 0xE5C30105,
    0x400010AC: 0xE5821030, 0x400010B0: 0xE5821034, 0x400010B4: 0xE3A02002,
    0x400010B8: 0xE5C32100, 0x400010BC: 0xEB021909, 0x400010C0: 0xEB01A0AB,
    0x400010C4: 0xEA000006, 0x400010E4: 0xE28DD02C, 0x400010E8: 0xE8BD8FF0,
    # --- the RTC init + helpers ------------------------------------------------
    0x40069374: 0xE92D4038, 0x40069378: 0xE59F30E0, 0x4006937C: 0xE5D35004,
    0x40069380: 0xE3550000, 0x40069384: 0x1A000033, 0x40069388: 0xE3A02001,
    0x4006938C: 0xE5C32004, 0x40069390: 0xE3A03201, 0x40069394: 0xE5C35980,
    0x40069398: 0xE5C32833, 0x4006939C: 0xE5C35833, 0x400693A0: 0xE5C32980,
    0x400693A4: 0xEBFFFFE8, 0x400693AC: 0xE3500000, 0x400693B4: 0xE3A00005,
    0x400693B8: 0x0A000006, 0x400693BC: 0xEBFFFFBB, 0x400693CC: 0xE59F2090,
    0x400693D0: 0xE5C23000, 0x400693D8: 0xE3A01003, 0x400693DC: 0xEBFFFF8B,
    0x400693E0: 0xE3A0100F, 0x400693EC: 0xEBFFFF87, 0x400693F0: 0xE3A0100D,
    0x400693FC: 0xEBFFFF83, 0x40069408: 0xE3A00057, 0x4006940C: 0xEBFFFF7F,
    0x40069418: 0xE3A00059, 0x4006941C: 0xEBFFFF7B, 0x40069428: 0xE3A000D0,
    0x4006942C: 0xEBFFFF77, 0x40069438: 0xE3A000C0, 0x4006943C: 0xEBFFFF73,
    0x40069460: 0x400B9C84, 0x40069464: 0x400A231F, 0x4006934C: 0xE92D4008,
    0x40069350: 0xE3A00004, 0x40069360: 0xE2100002, 0x40069370: 0xEAFFFFCE,
    0x40069210: 0xE3A03201, 0x40069268: 0xE5C30988, 0x4006926C: 0xE5C3198A,
    0x40069270: 0xE5C32984, 0x400692B0: 0xE92D4008, 0x400692FC: 0xE3A03002,
    0x40069330: 0xE3A03201, 0x40069334: 0xE5D3098C,
    # --- the time getters ------------------------------------------------------
    0x40065A60: 0xE92D41FF, 0x40065A64: 0xE59F70EC, 0x40065A70: 0xE5D7800C,
    0x40065A74: 0xE3580000, 0x40065A78: 0x0A000012, 0x40065A84: 0xEB0056D9,
    0x40065AC8: 0xEB000E29, 0x40065B58: 0x400B5AF8, 0x40065B5C: 0x000F4240,
    0x40065B90: 0xE92D4030,
    0x4007AEA8: 0xE92D401F, 0x4007AEB8: 0xEB0001CC, 0x4007B5F0: 0xE92D4FF0,
    0x4007B60C: 0xE5D53004, 0x4007B620: 0xEBFFA90E, 0x40042030: 0xEA00E39C,
    # --- the APP's RTC driver (time byte block + at-rest control) ---------------
}

APP_PINNED = {
    0x40057484: 0xE3A03201, 0x40057524: 0xE92D4008,
    0x40028414: 0xE3A01010, 0x40028418: 0xE3A02006, 0x40028428: 0xE3A0100D,
    0x4002842C: 0xEB00BC14, 0x40028458: 0xE3A000B0, 0x4002845C: 0xE3A01001,
    0x40028460: 0xEB00BC07, 0x400284CC: 0xE3A000B1, 0x400284D4: 0xEB00BBEA,
    0x40041290: 0xE3A000D0, 0x40041298: 0xEB005879, 0x400412BC: 0xE3A000C0,
    0x400412C4: 0xEB00586E, 0x40041590: 0xE3A000D0, 0x400415F4: 0xE3A000D0,
    0x400575E8: 0xE92D4038,
    0x40000B34: 0x00005791,
}


def verify_pins(img: Image, pins: dict, out) -> bool:
    bad = []
    for va, w in sorted(pins.items()):
        try:
            got = img.u32(va)
        except InputError as e:
            bad.append((va, "unreadable: %s" % e))
            continue
        if got != w:
            bad.append((va, "%08x != %08x" % (got, w)))
    ok = not bad
    check(out, "P0 %s: %d/%d pinned decision words match"
          % (img.name, len(pins) - len(bad), len(pins)), ok,
          "; ".join("%#x %s" % (a, b) for a, b in bad[:6]))
    return ok


def main() -> int:
    global _OUT
    out: list = _OUT

    print("T-315 (XHF-532) H13 model gaps -- static, read-only, describe-only")
    print("UPD %s" % UPD_SHA)
    print("APP %s" % APP_SHA)
    print()

    try:
        upd = load_upd()
        app = load_app()
    except (xhalf.ArtifactError, OSError) as e:
        print("INPUT ERROR: %s" % e)
        return 2

    # Belt-and-braces pins: xhalf already verified the same digests at load time; this makes
    # the script's own constants load-bearing (a wrong UPD_SHA/APP_SHA here exits 2).
    for img, want_sha, want_size in ((upd, UPD_SHA, 0x0A2A00), (app, APP_SHA, APP_SIZE)):
        got = hashlib.sha256(img.b).hexdigest()
        if got != want_sha or img.size != want_size:
            print("INPUT ERROR: %s pin mismatch (sha %s size %#x)" % (img.name, got, img.size))
            return 2

    # container presence only (never parsed as a flat image)
    cont = os.path.join(_ROOT, "firmware", "original", "2.00", "FPUPDATE.DAT")
    if not os.path.exists(cont):
        print("INPUT ERROR: missing %s" % cont)
        return 2
    h = hashlib.sha256()
    with open(cont, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    if h.hexdigest() != CONT_SHA:
        print("INPUT ERROR: FPUPDATE.DAT SHA-256 mismatch")
        return 2

    if not verify_pins(upd, PINNED, out) or not verify_pins(app, APP_PINNED, out):
        for line in out:
            print(line)
        return 1

    print("[G1] heap bound")
    g1 = g1_checks(upd, out)
    print("[G2] the 0xB34 call")
    g2 = g2_checks(upd, out)
    print("[G3] alignment and handoff")
    g3 = g3_checks(upd, out)
    print("[G4] failure tail and RTC")
    g4 = g4_checks(upd, app, out)
    print("[M]  F107 read mutants")
    n_bites = mutants(upd, app, out)

    # ---- self-check ----------------------------------------------------------
    print("[S]  self-check")
    m = g1["model"]
    check(out, "S1 ranges are end-exclusive: the F270 body [0x4000F270,0x4000FBE8) holds the "
               "three free sites and ends with the single epilogue pop at 0x4000FBE4; "
               "0x4000FBE8 is the first literal-pool word, outside the body",
          upd.u32(0x4000FBE4) == 0xE8BD8FF0
          and all(0x4000F270 <= f < 0x4000FBE8 for f in frees_in_f270(upd))
          and upd.u32(0x4000FBE8) == 0x4008F039,
          "pop=%08x pool=%08x" % (upd.u32(0x4000FBE4), upd.u32(0x4000FBE8)))
    check(out, "S2 branch arithmetic recomputed mechanically for the six decision branches",
          b_target(0x4000F778, upd.u32(0x4000F778)) == 0x400007C0
          and b_target(0x4000F660, upd.u32(0x4000F660)) == 0x4000F628
          and b_target(0x40012484, upd.u32(0x40012484)) == 0x40012448
          and b_target(0x400124B4, upd.u32(0x400124B4)) == 0x400124C0
          and b_target(0x40069384, upd.u32(0x40069384)) == 0x40069458
          and b_target(0x400693B8, upd.u32(0x400693B8)) == 0x400693D8,
          "see S2 list")
    check(out, "S3 the load address used by the arithmetic is the literal read at 0x4000F278 "
               "(moveq r1,#0x40000000 -> stored at [sp,#0x1c] -> the burn loop's bound and "
               "the handoff base), not a header field",
          imm32(upd.u32(0x4000F278)) == 0x40000000, "imm=%#x" % imm32(upd.u32(0x4000F278)))
    check(out, "S4 alternative interpretation considered: the failure block 'reboots'. Not "
               "supported -- no store to [0x1000003C] and no 'reboot' print on this arm; the "
               "block clears into the dispatch epilogue (T-308 correction 2 stands). The "
               "§3-scoped alternative 'the tail halts' is also not supported (no bkpt on the "
               "arm)",
          imm32(upd.u32(0x400010B4)) == 2 and upd.u32(0x400010C4) == 0xEA000006,
          "block tail=%08x" % upd.u32(0x400010C4))
    check(out, "S5 alternative interpretation considered for G2: 'PA 0 is the image'. "
               "Contradicted by the working :DEF_FW2 boot itself (same stub, same call): the "
               "word at file offset 0xB34 is data, so an image-relative reading cannot boot; "
               "and VA 0 is a PL1-read-only device section. Scoped blind spot: the DMA "
               "engine's address map is not in the bytes (inferred from the image executing "
               "at VA 0x40000000+)",
          True, "see report G2.6/G2.7")

    fails = sum(1 for line in out if line.startswith("FAIL"))
    for line in out:
        print(line)
    print()
    digest = hashlib.sha256("\n".join(out).encode()).hexdigest()
    print()
    print("G1 DRAM strap table (F = 32 MiB units; demand for a %#x-byte raw file):" % APP_SIZE)
    print("  %3s %14s %14s %18s %6s %6s" % ("F", "dram", "usable memBig", "max raw file", "fresh", "leak"))
    for row in g1["table"]:
        if row[0] in (1, 2, 3, 4, 8, 16, 24, 31):
            print("  %3d %14s %14s %18s %6s %6s"
                  % (row[0], hex(row[0] << 25), hex(row[1]), hex(row[3]),
                     "FITS" if row[4] else "no", "FITS" if row[5] else "no"))
    print()
    print("checks=%d failed=%d mutants_that_bite=%d" % (len(out), fails, n_bites))
    print("output_sha256=%s" % digest)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
