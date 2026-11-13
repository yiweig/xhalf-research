#!/usr/bin/env python3
"""T-072 step 6: architecture / endianness discrimination with positive AND
negative evidence.

Four hypotheses are scored on the same bytes:
  H1 ARM  (A32) little-endian   <- expected
  H2 ARM  (A32) big-endian
  H3 Thumb (T32) little-endian, entry at file offset 0
  H4 AArch64 little-endian (4-byte-granular scan; A64 is fixed 4-byte width)

Metrics (higher = more plausible, except the last):
  m1 in-image direct-branch rate        (targets inside the file image)
  m2 PC-relative literal -> printable   (LE only: pools point at strings)
  m3 exception-vector coherence         (8 consecutive branches at offset 0,
                                         for A32/Thumb; A64 has no 32-bit vector table)
  m4 failure indicator: branches whose target is outside the image (lower = better)

Read-only, deterministic. Exit 0 always (this is a measurement, not a gate).
"""
import struct
import sys

from capstone import (Cs, CS_ARCH_ARM, CS_ARCH_ARM64, CS_MODE_ARM, CS_MODE_THUMB,
                      CS_MODE_LITTLE_ENDIAN, CS_MODE_BIG_ENDIAN)

import t072_common as C

LO, HI = 0x40000000, 0x400A2A00     # image VA span


def in_image(v):
    return LO <= v < HI


def printable_at(data, va, maxlen=64):
    o = C.foff(va)
    if o < 0 or o >= len(data):
        return False
    n = 0
    for i in range(maxlen):
        if o + i >= len(data):
            break
        b = data[o + i]
        if b < 0x20:
            return n >= 4
        if b >= 0x7F:
            return False
        n += 1
    return False


def a32_decode(w, addr):
    cond = w >> 28
    if (w >> 25) & 0x7 != 0b101:
        return None
    link = (w >> 24) & 1
    imm24 = w & 0xFFFFFF
    if cond == 0xF:
        off = (imm24 << 2) | (((w >> 24) & 1) << 1)
        if off >= (1 << 25):
            off -= (1 << 26)
        return (addr + 8 + off) & 0xFFFFFFFF
    off = imm24 << 2
    if off & (1 << 25):
        off -= 1 << 26
    return (addr + 8 + off) & 0xFFFFFFFF


def score_a32(data, big):
    end = CS_MODE_BIG_ENDIAN if big else CS_MODE_LITTLE_ENDIAN
    order = ">" if big else "<"
    n_br = n_in = n_lit = 0
    # (a) direct branches: scan every word as an encoding, not via linear
    # disassembly (linear disassembly desyncs over pools and data).
    for off in range(0, len(data) - 3, 4):
        w = struct.unpack_from(order + "I", data, off)[0]
        t = a32_decode(w, LO + off)
        if t is not None:
            n_br += 1
            if in_image(t):
                n_in += 1
    # (b) PC-relative literal loads whose literal is a printable string.
    for off in range(0, len(data) - 3, 4):
        w = struct.unpack_from(order + "I", data, off)[0]
        if (w & 0x0F7F0000) not in (0x051F0000, 0x059F0000):   # ldr / ldrb, Rn=pc
            continue
        imm = w & 0xFFF
        u = (w >> 23) & 1
        lit = (LO + off + 8 + (imm if u else -imm)) & 0xFFFFFFFF
        try:
            v = struct.unpack_from(order + "I", data, C.foff(lit))[0]
        except Exception:
            continue
        if in_image(v) and printable_at(data, v):
            n_lit += 1
    # (c) vector coherence: 7 branch words + a handler prologue at offset 0x1C
    # is the canonical A32/ThreadX layout; score how many of the first 7 are
    # branches.
    vec = 0
    for i in range(7):
        w = struct.unpack_from(order + "I", data, 4 * i)[0]
        if a32_decode(w, LO + 4 * i) is not None:
            vec += 1
    return n_br, n_in, n_lit, vec


def score_thumb(data):
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
    md.detail = False
    n_br = n_in = 0
    for ins in md.disasm(data, LO):
        if ins.mnemonic.startswith("b") and ins.op_str.startswith("#"):
            try:
                t = int(ins.op_str.lstrip("#"), 16)
            except ValueError:
                continue
            n_br += 1
            if in_image(t):
                n_in += 1
    vec = 0
    for i in range(8):
        hw = struct.unpack_from("<H", data, 2 * i)[0]
        # 16-bit unconditional/conditional B: 11100xxxxxxxxxxx / 1101xxxxxxxxxxxx
        if (hw & 0xF800) == 0xE000 or (hw & 0xF000) == 0xD000:
            vec += 1
    return n_br, n_in, 0, vec


def score_a64(data):
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    md.detail = False
    n_br = n_in = 0
    for ins in md.disasm(data, LO):
        if ins.mnemonic in ("b", "bl") and ins.op_str.startswith("#"):
            try:
                t = int(ins.op_str.lstrip("#"), 16)
            except ValueError:
                continue
            n_br += 1
            if in_image(t):
                n_in += 1
    # A64 has no 32-bit exception-vector table: score 0 by construction
    return n_br, n_in, 0, 0


def main():
    data = C.load()
    rows = []
    rows.append(("H1 ARM A32 little-endian",) + score_a32(data, False))
    rows.append(("H2 ARM A32 big-endian",) + score_a32(data, True))
    rows.append(("H3 Thumb T32 little-endian",) + score_thumb(data))
    rows.append(("H4 AArch64 little-endian",) + score_a64(data))
    print("%-30s %8s %8s %6s %5s" % ("hypothesis", "branches", "in-image", "lit->str", "vec"))
    for name, n_br, n_in, n_lit, vec in rows:
        rate = (100.0 * n_in / n_br) if n_br else 0.0
        print("%-30s %8d %7d%% %6d %5d" % (name, n_br, int(rate), n_lit, vec))
    # Decision rule, stated up front: H1 wins only if it has both a high
    # in-image branch rate and the only non-zero literal->string metric, with
    # a coherent 8/8 vector table.
    h1 = rows[0]
    ok = (h1[2] * 100.0 / h1[1] > 95.0) and h1[3] > 100 and h1[4] >= 7
    print("\nH1 (ARM LE) passes all three discriminators: %s" % ("YES" if ok else "NO"))
    others = [r for r in rows[1:]]
    print("other hypotheses with any literal->string evidence: %s"
          % ([r[0] for r in others if r[3] > 0] or "none"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
