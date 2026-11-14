#!/usr/bin/env python3
"""T-092 mode-4 site context: enclosing function, strings it references, and
direct callers of that entry.  Printing only.

Sites are the `bl 0x4038D6D0` addresses listed by T-081 (the `mov r0,#4`
precedes each by 4 bytes unless it is a tail `b`).
"""
import t092_lib as L

SITES = [
    0x4031D50C, 0x4031D57C, 0x404D4FEC, 0x404D6200, 0x404D68B4, 0x404D7550,
    0x404D8804, 0x404D9C7C, 0x404DAAB4, 0x405181D8, 0x40523654, 0x405C88F0,
    0x405DD6CC, 0x406737A4,
]


def cstr(d, va, maxlen=72):
    out = bytearray()
    for i in range(maxlen):
        c = d[L.va2f(va) + i]
        if c == 0:
            break
        out.append(c)
    return out.decode("latin-1")


def printable(s):
    return s and all(32 <= ord(c) < 127 for c in s)


def find_prologue(d, va, budget=0x1000):
    for back in range(0, budget, 4):
        a = va - back
        w = L.word(d, a)
        if (w >> 16) == 0xE92D and (w & 0x4000):
            return a
    return None


def strings_in(d, lo, hi):
    out = []
    for va in range(lo, hi, 4):
        w = L.word(d, va)
        if L.is_ldr_lit(w):
            try:
                v = L.word(d, L.ldr_lit_target(w, va))
            except IndexError:
                continue
            if 0x40B00000 <= v < 0x40E38400:
                s = cstr(d, v)
                if printable(s) and len(s) > 2:
                    out.append((va, v, s))
    return out


def callers_of(d, entry):
    out = []
    for f in range(0, len(d) - 3, 4):
        va = L.f2va(f)
        w = L.word(d, va)
        if L.is_bl(w) and L.bl_target(w, va) == entry:
            out.append(va)
        elif L.is_b(w) and L.b_target(w, va) == entry:
            out.append(va)
    return out


def main():
    d = L.load()
    for site in SITES:
        pro = find_prologue(d, site)
        print("\n### bl@%08X  enclosing prologue %s" % (site, ("%08X" % pro) if pro else "?"))
        if not pro:
            continue
        print("    callers: %s" % (",".join("%08X" % c for c in callers_of(d, pro)) or "-"))
        for va, v, s in strings_in(d, pro, pro + 0x600):
            print("    str  %08X -> %08X %r" % (va, v, s))


if __name__ == "__main__":
    main()
