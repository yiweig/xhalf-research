#!/usr/bin/env python3
"""T-041 BL call graph over the updater slice (read-only, A32 LE).

Linear sweep decoding every 4-aligned word; records direct BL/B targets.
Data words can decode as branches, so every edge is reported with its raw word
and callers are listed with the instruction bytes.  Use as a locator, not an
absence proof (no indirect/computed targets, other modes or other images).

Usage:
  t041_calls.py callees <hexaddr> ...     # who calls each address
  t041_calls.py callers <hexaddr> ...
  t041_calls.py top                       # most-called in-image targets
"""
import struct
import sys
from collections import Counter, defaultdict
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
from capstone.arm import ARM_OP_IMM

ROOT = Path(__file__).resolve().parents[2]
UPD = ROOT / "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
BASE = 0x40000000
md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
md.detail = True


def scan():
    d = UPD.read_bytes()
    edges = defaultdict(list)   # target -> [(src_off, mnemonic, word)]
    for off in range(0, len(d) - 3, 4):
        va = BASE + off
        w = struct.unpack_from("<I", d, off)[0]
        # cheap prefilter: cond field != 0xF for B/BL; bits 27:25 == 101
        cond = w >> 28
        if cond == 0xF:
            continue
        if (w >> 25) & 7 != 5:
            continue
        ins = list(md.disasm(d[off:off + 4], va))
        if not ins:
            continue
        i = ins[0]
        if i.mnemonic not in ("b", "bl") or not i.operands:
            continue
        op = i.operands[0]
        if op.type != ARM_OP_IMM:
            continue
        edges[op.imm].append((off, i.mnemonic, w, i.op_str))
    return d, edges


def main():
    d, edges = scan()
    mode = sys.argv[1]
    if mode == "top":
        c = Counter({t: len(v) for t, v in edges.items()})
        print(f"# distinct in-image branch targets: {len(c)}; edges: {sum(c.values())}")
        for t, n in c.most_common(25):
            print(f"  target 0x{t:08X} f=0x{t-BASE:06X} callers={n}")
        return
    for a in sys.argv[2:]:
        t = int(a, 0)
        hits = [e for e in edges.get(t, []) if 0 <= e[0] < len(d)]
        bl = [e for e in hits if e[1] == "bl"]
        print(f"# 0x{t:08X} f=0x{t-BASE:06X}: {len(hits)} branch edges ({len(bl)} BL)")
        for off, mn, w, ops in hits:
            ctx = d[max(0, off - 8):off + 12]
            print(f"   from f=0x{off:06X} VA=0x{BASE+off:08X} {mn:2s} word=0x{w:08X} {ops}")
            print(f"        bytes {ctx.hex()}")


if __name__ == "__main__":
    main()
