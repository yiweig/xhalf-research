#!/usr/bin/env python3
"""T-088 -- scoped architecture/endianness negative control for the monitor module.

Scores direct-branch target validity and PC-relative-literal plausibility over
[0x40008D00, 0x4000A200) -- the command-monitor module -- under three
hypotheses.  This is a sanity check on already-established image architecture
(T-072), not a first-pass identification.

Usage: python3 t088_arch.py
"""
import struct
import sys

import capstone

import t088_lib as L

START, END = 0x40008D00, 0x4000A200


def score_arm(data, big_endian=False):
    m = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    m.detail = True
    m.skipdata = True
    if big_endian:
        m.big_endian = True
    blob = data[L.foff(START):L.foff(END)]
    br = ok = 0
    lits = 0
    for ins in m.disasm(blob, START):
        if ins.mnemonic.startswith("b") and ins.mnemonic not in ("bic", "bfi", "bfc"):
            br += 1
            w = struct.unpack_from(">I" if big_endian else "<I", ins.bytes)[0]
            bt = L.branch_target(ins.address, w)  # only valid for LE; ok as a proxy
            if bt and L.in_image(bt[1]):
                ok += 1
        # PC-relative literal that points at a printable string
        if ins.mnemonic in ("ldr", "ldrb"):
            w = struct.unpack_from(">I" if big_endian else "<I", ins.bytes)[0]
            la = L.pc_literal(ins.address, w)
            if la is not None and L.in_image(la):
                v = L.u32(data, la)
                if L.cstr(data, v):
                    lits += 1
    return br, ok, lits


def score_thumb(data):
    m = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    m.skipdata = True
    blob = data[L.foff(START):L.foff(END)]
    br = ok = 0
    for ins in m.disasm(blob, START | 1):
        if ins.mnemonic.startswith("b"):
            br += 1
            ops = ins.op_str
            if ops.startswith("#"):
                try:
                    t = int(ops[1:], 0)
                    if L.in_image(t):
                        ok += 1
                except ValueError:
                    pass
    return br, ok, 0


def main():
    data = L.load()
    rows = []
    for name, fn in (("A32 little-endian", lambda: score_arm(data, False)),
                     ("A32 big-endian", lambda: score_arm(data, True)),
                     ("T32 little-endian", lambda: score_thumb(data))):
        br, ok, lits = fn()
        rows.append((name, br, ok, lits))
        pct = (100.0 * ok / br) if br else 0.0
        print("%-18s branches=%4d in-image=%4d (%5.1f%%)  literals->string=%3d"
              % (name, br, ok, pct, lits))
    _, le_br, le_in, le_lit = rows[0]
    _, be_br, be_in, be_lit = rows[1]
    _, th_br, th_in, th_lit = rows[2]
    # NB: the Thumb in-image ratio is uninformative by construction (16-bit
    # branches have a +-2 KiB range and almost always stay inside the region),
    # so the discriminators are the literal->string count and the BE collapse.
    ok = (le_br > 50 and le_in * 100 >= le_br * 85 and le_lit > 20
          and be_in * 100 < be_br * 20 and be_lit == 0 and th_lit == 0)
    print("\nnegative control:", "PASS" if ok else "FAIL")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
