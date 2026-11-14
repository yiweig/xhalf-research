#!/usr/bin/env python3
"""T-092 mode-4 (`sp5kUsbModeSet(4)`) site inventory.

For each supplied site: verify the instruction is `mov r0,#4` (or a tail `b`),
find the enclosing prologue by backward scan, and print the surrounding call/string
context so the entry path can be classified.  Printing only; asserts live in
t092_verify.py.
"""
import sys
import t092_lib as L

SITES = [
    0x4031D50C, 0x4031D57C, 0x404D4FEC, 0x404D6200, 0x404D68B4, 0x404D7550,
    0x404D8804, 0x404D9C7C, 0x404DAAB4, 0x405181D8, 0x40523654, 0x405C88F0,
    0x405DD6CC, 0x406737A4,
]


def cstr(d, va, maxlen=64):
    out = bytearray()
    for i in range(maxlen):
        c = d[L.va2f(va) + i]
        if c == 0:
            break
        out.append(c)
    return out.decode("latin-1")


def find_prologue(d, va, budget=0x600):
    for back in range(0, budget, 4):
        a = va - back
        w = L.word(d, a)
        # push {..,lr}: 0xE92Dxxxx with bit14 (lr) set
        if (w >> 16) == 0xE92D and (w & 0x4000):
            return a
    return None


def calls_in(d, start, end):
    out = []
    for va in range(start, end, 4):
        w = L.word(d, va)
        if L.is_bl(w):
            t = L.bl_target(w, va)
            s = cstr(d, t, 40)
            tag = '"%s"' % s if s and all(32 <= ord(c) < 127 for c in s) else ""
            out.append((va, t, tag))
        elif L.is_blx_reg(w):
            rd = w & 0xF
            out.append((va, None, "blx r%d" % rd))
    return out


def main():
    d = L.load()
    for site in SITES:
        w = L.word(d, site)
        note = ""
        if L.is_mov_imm(w):
            rd, v = L.mov_imm_val(w)
            note = "mov r%d,#0x%X" % (rd, v)
        elif L.is_b(w):
            note = "b -> %08X" % L.b_target(w, site)
        nxt = L.word(d, site + 4)
        tgt = L.bl_target(nxt, site + 4) if L.is_bl(nxt) else None
        pro = find_prologue(d, site)
        print("\n### site %08X : %s ; next %08X %s" % (site, note, site + 4, ("bl -> %08X" % tgt) if tgt else ""))
        print("    prologue candidate %s (f=%X orig=%X)" % (("%08X" % pro) if pro else "?", L.va2f(pro) if pro else -1, L.orig(pro) if pro else -1))
        lo = pro if pro else site - 0x40
        for va, t, tag in calls_in(d, lo, site + 0x80):
            print("      call %08X -> %s %s" % (va, ("%08X" % t) if t else "-", tag))


if __name__ == "__main__":
    main()
