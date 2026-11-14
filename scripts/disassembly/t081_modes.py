"""T-081 (1): mechanical extraction of mode arguments at every caller of
0x4038D6D0 (sp5k_usb mode setter -> writes the active target index).

Chain under test:
    0x4038D6D0(mode) : copies a 7-byte map from 0x40B74837 to the stack,
                       r0 = map[mode], then
    0x401B9FCC(idx,flag) : bound-checks idx<=4 and stores
                       strb r4,[0x40FC7B78+0x14]   (SOLE writer)

Prints the map bytes, then for each call site the recovered r0 and whether it
is an immediate, a register tail-call, or unresolved.
"""
import struct
import sys

import t081_lib as L

MAP_SRC = 0x40B74837
MAP_LEN = 7
SET_IDX = 0x401B9FCC
SETMODE = 0x4038D6D0


def callers(data, target):
    return L.find_bl_calls(data, target)


def r0_backward(data, site, max_insn=24):
    """Walk backwards from a BL site for the last definition of r0.

    Handles: mov r0,#imm; mov r0,rN; ldr r0,=lit; add/sub r0,...;
    returns (kind, value, def_va) or ('unknown', None, None).
    Also follows `mov r0,rX` one level (X's immediate), and tail `b` wrappers
    are reported as ('arg',) since the caller's r0 is not visible here.
    """
    defs = {}
    va_ = site - 4
    n = 0
    regs = ["r0"]
    while n < max_insn and va_ >= 0x40000000:
        ww = L.w(data, va_)
        n += 1
        # mov rD,#imm
        if L.is_mov_imm(ww):
            rd = (ww >> 12) & 0xF
            if rd < 15 and ("r0" if rd == 0 else None):
                val = L.mov_imm_value(ww)
                return ("imm", val, va_)
            if rd < 15 and rd not in defs:
                defs["r%d" % rd] = ("imm", L.mov_imm_value(ww), va_)
        # mov rD,rM
        elif L.is_mov_reg(ww):
            rd = (ww >> 12) & 0xF
            rm = ww & 0xF
            if rd == 0:
                if rm < 15 and ("r%d" % rm) in defs:
                    return defs["r%d" % rm]
                return ("reg", rm, va_)
            if rd < 15 and ("r%d" % rm, ) and rd not in defs:
                if ("r%d" % rm) in defs:
                    defs["r%d" % rd] = defs["r%d" % rm]
        # ldr rD,=lit
        elif L.is_ldr_lit(ww):
            rd = (ww >> 12) & 0xF
            if rd == 0:
                _, tgt = L.ldr_lit_target(ww, va_)
                return ("lit", L.w(data, tgt), va_)
        # add/sub rD,rN,#imm
        elif L.is_add_imm_reg(ww) or L.is_sub_imm(ww):
            f = L.add_imm_fields(ww) if L.is_add_imm_reg(ww) else L.sub_imm_fields(ww)
            if f["rd"] == 0:
                return ("alu", f, va_)
        # any other write to r0 stops the walk
        elif L.is_ldr_str(ww):
            f = L.ldr_str_fields(ww)
            if f["load"] and f["rt"] == 0:
                return ("load", f, va_)
        elif L.is_bl(ww) or L.is_blx_imm(ww) or L.is_branch(ww):
            # crossed a call boundary without seeing a def of r0
            return ("unknown", "no-def-before-call", va_)
        va_ -= 4
    return ("unknown", "budget", None)


def main():
    data = L.load()
    cells = L.dwords(data, MAP_SRC, 4)
    raw = L.bytes_at(data, MAP_SRC, 8)
    print("map src 0x%08X (orig 0x%X) len=%d: %s"
          % (MAP_SRC, L.orig(MAP_SRC), MAP_LEN, " ".join("%02X" % b for b in raw)))
    print("mode -> idx: " + ", ".join("%d->0x%02X" % (i, raw[i]) for i in range(7)))
    print()

    sites = callers(data, SETMODE)
    print("call sites of 0x%08X: %d" % (SETMODE, len(sites)))
    rows = []
    for s in sites:
        kind, val, defva = r0_backward(data, s)
        rows.append((s, kind, val, defva))
        print("  0x%08X  r0=%-28s (%s)  def@%s"
              % (s, repr(val) if kind != "imm" else "%d (0x%X)" % (val, val),
                 kind, ("0x%X" % defva) if defva else "-"))
    print()
    modes = sorted({v for _, k, v, _ in rows if k == "imm"})
    print("immediate modes seen: %s" % modes)
    print("non-immediate sites: %s"
          % ["0x%X/%s" % (s, k) for s, k, _, _ in rows if k != "imm"])
    print()
    # which modes map to idx 0?
    print("modes whose map entry is 0x00: %s"
          % [i for i in range(MAP_LEN) if raw[i] == 0])
    print("modes whose map entry is <=4: %s"
          % [i for i in range(MAP_LEN) if raw[i] <= 4])
    return 0


if __name__ == "__main__":
    sys.exit(main())
