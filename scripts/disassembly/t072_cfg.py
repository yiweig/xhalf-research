#!/usr/bin/env python3
"""T-072 step 5: ARM B/BL/BLX-imm target scanner + literal-pointer xref.

Handles the ARMv7 BLX-immediate encoding correctly (H bit is imm[1], and the
decoder must not treat BLX as BL). Also reports 32-bit literal-pool words that
point at a target (data xref) so indirect/table references are visible.

Usage:
  t072_cfg.py --callers 0x4001219C 0x4000F1B0
  t072_cfg.py --scan            # histogram of branch targets in code range
Read-only.
"""
import struct
import sys

import t072_common as C

CODE = (0x40000200, 0x400A2C00)   # conservative code span for target filtering


def decode_branch(w, addr):
    """Return (kind, target) for ARM-state B/BL/BLX-imm, else None.

    ARM A8.8.24 / A8.8.25:
      cond(31:28) 101_0 imm24          -> B
      cond(31:28) 101_1 imm24          -> BL
      cond(31:28) 1111 101_0 imm24 H   -> BLX (imm24:H:0)
    """
    cond = w >> 28
    if (w >> 25) & 0x7 != 0b101:
        return None
    link = (w >> 24) & 1
    imm24 = w & 0xFFFFFF
    if cond == 0xF:
        # ARMv7 BLX-immediate: 1111 101H imm24 -- bit24 is H, NOT an L bit.
        off = (imm24 << 2) | (((w >> 24) & 1) << 1)
        if off >= (1 << 25):
            off -= (1 << 26)
        return ("BLX", (addr + 8 + off) & 0xFFFFFFFF)
    off = imm24 << 2
    if off & (1 << 25):
        off -= 1 << 26
    return ("BL" if link else "B", (addr + 8 + off) & 0xFFFFFFFF)


def main():
    data = C.load()
    mode_callers = "--callers" in sys.argv
    targets = [int(a, 16) for a in sys.argv[2:] if a.startswith("0x")]
    hits = {t: [] for t in targets}
    lits = {t: [] for t in targets}
    n_branch = 0
    in_code = lambda a: CODE[0] <= a < CODE[1]
    for off in range(0, len(data) - 3, 4):
        a = C.va(off)
        if not in_code(a):
            continue
        w = struct.unpack_from("<I", data, off)[0]
        r = decode_branch(w, a)
        if r:
            n_branch += 1
            kind, tgt = r
            if tgt in hits:
                hits[tgt].append((kind, a))
    # literal pointers (even if not in code span)
    for off in range(0, len(data) - 3, 4):
        w = struct.unpack_from("<I", data, off)[0]
        if w in lits:
            lits[w].append(C.va(off))
    print("branches decoded in code span: %d" % n_branch)
    for t in targets:
        print("\ntarget 0x%08X: direct-branch hits=%d, literal-ptr hits=%d"
              % (t, len(hits[t]), len(lits[t])))
        for kind, a in hits[t]:
            print("   %-3s @0x%08X" % (kind, a))
        for a in lits[t]:
            print("   LIT @0x%08X" % a)
    return 0


if __name__ == "__main__":
    sys.exit(main())
