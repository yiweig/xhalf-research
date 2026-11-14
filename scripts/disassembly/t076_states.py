"""T-076: classify every reference to the loader state byte 0x40D79B21 and every
literal in the surrounding struct window; report the *consuming* byte access
(read/write) and the stored immediate where resolvable.

Deterministic, read-only.
"""
import sys
import t076_lib as L
import t076_scan as S

STATE = 0x40D79B21
STRUCT_LO, STRUCT_HI = 0x40D79B00, 0x40D79B90
GLOB_40FD0D50 = 0x40FD0D50


def lit_dest(data, ins_va):
    """Rt of the LDR-literal at ins_va."""
    wd = L.w(data, ins_va)
    return (wd >> 12) & 0xF


def consume(data, ins_va, max_look=6):
    """Find the first memory access in (ins_va, ins_va+4*max_look] that uses
    the literal-load destination as its Rn.  Returns (at_va, kind, Rt, off, wd)."""
    rn_target = lit_dest(data, ins_va)
    for k in range(1, max_look + 1):
        va_ = ins_va + 4 * k
        wd = L.w(data, va_)
        if L.is_ldr_lit(wd) or L.is_bl(wd):
            break
        if L.is_ldr_imm(wd) or L.is_ldrb_imm(wd):
            rt, rn, off, u, b = L.ldr_imm_fields(wd)
            if rn == rn_target:
                return (va_, "LOAD" if b else "LOADW", rt, off, wd)
        if L.is_strb_imm(wd) or L.is_str_imm(wd):
            rt, rn, off, u, b = L.ldr_imm_fields(wd)
            if rn == rn_target:
                return (va_, "STORE" if b else "STOREW", rt, off, wd)
        if L.is_ldrh_imm(wd) or L.is_strh_imm(wd):
            rt, rn, off, u = L.strh_fields(wd)
            if rn == rn_target:
                kind = "LOADH" if L.is_ldrh_imm(wd) else "STOREH"
                return (va_, kind, rt, off, wd)
    return None


def _is_pc_dest(data, ins_va):
    """True if the instruction is 'add rX, base, rY, lsl #2' style PC-relative
    table setup (we simply skip literal loads that overwrite the base)."""
    return False


def imm_of(data, ins_va, reg, back=8):
    """Look back from ins_va for the definition of `reg`."""
    for k in range(1, back + 1):
        va_ = ins_va - 4 * k
        if L.f(va_) < 0:
            return None
        wd = L.w(data, va_)
        if L.is_bl(wd) or L.is_blx(wd):
            return None
        mv = L.mov_imm(wd)
        if mv is not None and ((wd >> 12) & 0xF) == reg:
            return ("mov", mv, va_)
        if (wd & 0x0FF00000) == 0x03000000 and ((wd >> 12) & 0xF) == reg:
            imm = ((wd >> 4) & 0xF000) | (wd & 0xFFF)
            return ("movw", imm, va_)
        if L.is_ldr_lit(wd) and ((wd >> 12) & 0xF) == reg:
            return ("ldr_lit", L.w(data, L.ldr_lit_target(wd, va_)), va_)
    return None


def report(data, value, label):
    print("## %s = 0x%08X" % (label, value))
    sites = sorted([(i, s, v) for (i, s, v) in S.iter_literals(data) if v == value])
    for ins_va, slot, _ in sites:
        c = consume(data, ins_va)
        if not c:
            print("  0x%08X slot=0x%08X  (no byte access found)" % (ins_va, slot))
            continue
        at, kind, rt, off, wd = c
        ex = ""
        if kind.startswith("STORE"):
            iv = imm_of(data, at, rt)
            if iv:
                ex = "  <- %s 0x%X @0x%X" % iv
        print("  0x%08X slot=0x%08X  %-6s @0x%08X Rt=%d off=0x%X word=0x%08X%s"
              % (ins_va, slot, kind, at, rt, off, wd, ex))
    print()


def main():
    data = L.load()
    report(data, STATE, "state byte")
    report(data, GLOB_40FD0D50, "loader struct 0x40FD0D50")
    print("## all literal constants landing in [0x%08X,0x%08X]" % (STRUCT_LO, STRUCT_HI))
    for ins_va, slot, val in sorted([(i, s, v) for (i, s, v) in S.iter_literals(data)
                                    if STRUCT_LO <= v <= STRUCT_HI]):
        c = consume(data, ins_va)
        s2 = ""
        if c:
            at, kind, rt, off, wd = c
            s2 = "  %-6s @0x%08X off=0x%X" % (kind, at, off)
            if kind.startswith("STORE"):
                iv = imm_of(data, at, rt)
                if iv:
                    s2 += "  <- %s 0x%X @0x%X" % iv
        print("  0x%08X -> 0x%08X%s" % (ins_va, val, s2))


if __name__ == "__main__":
    main()
