#!/usr/bin/env python3
"""T-092 exploratory probe: disassemble bounded ranges of the 2.00 APP slice,
annotating resolved literal-pool loads and direct branch targets.  Printing only.

usage: t092_probe.py 0x401E12C0 0x401E19C4 [more start end pairs]
"""
import sys
import capstone
import t092_lib as L

md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM | capstone.CS_MODE_LITTLE_ENDIAN)
md.detail = False

STRINGS = {}


def cstr(d, va, maxlen=64):
    out = bytearray()
    for i in range(maxlen):
        c = d[L.va2f(va) + i]
        if c == 0:
            break
        out.append(c)
    return out.decode("latin-1")


def annotate(d, va, w):
    notes = []
    if L.is_ldr_lit(w):
        a = L.ldr_lit_target(w, va)
        try:
            v = L.word(d, a)
        except IndexError:
            return ""
        notes.append("lit[%08X]=%08X" % (a, v))
        if 0x40000000 <= v < 0x40E38400:
            s = cstr(d, v, 48)
            if s and all(32 <= ord(c) < 127 for c in s):
                notes.append('"%s"' % s)
    if L.is_bl(w):
        t = L.bl_target(w, va)
        s = cstr(d, t, 40)
        notes.append("-> %08X" % t)
        if s and all(32 <= ord(c) < 127 for c in s):
            notes.append('"%s"' % s)
    if L.is_b(w):
        notes.append("-> %08X" % L.b_target(w, va))
    if L.is_mov_imm(w):
        rd, v = L.mov_imm_val(w)
        notes.append("r%d=#0x%X" % (rd, v))
    return "   ; " + " ".join(notes) if notes else ""


def dump(d, start, end):
    print("=== [%08X,%08X)  f=[%X,%X)  orig=[%X,%X)" % (start, end, L.va2f(start), L.va2f(end), L.orig(start), L.orig(end)))
    code = d[L.va2f(start):L.va2f(end)]
    for ins in md.disasm(code, start):
        w = L.word(d, ins.address)
        print("%08X  %08X  %-8s %-28s%s" % (ins.address, w, ins.mnemonic, ins.op_str, annotate(d, ins.address, w)))


def main():
    d = L.load()
    a = sys.argv[1:]
    for i in range(0, len(a), 2):
        dump(d, int(a[i], 16), int(a[i + 1], 16))


if __name__ == "__main__":
    main()
