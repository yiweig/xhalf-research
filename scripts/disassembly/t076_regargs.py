"""T-076: resolve the registrar call arguments mechanically for each of the six
0x401BA258 call sites. No hand arithmetic."""
import sys
import t076_lib as L


def resolve_args(data, call_va, lookback=16):
    """Walk backwards from the BLX that targets 0x401BA258 and resolve r0-r3 from
    the immediately preceding instructions, honouring literals and movs."""
    regs = {}
    stack = {}
    for k in range(1, lookback + 1):
        va_ = call_va - 4 * k
        w = L.w(data, va_)
        if L.is_ldr_lit(w):
            rt = (w >> 12) & 0xF
            slot = L.ldr_lit_target(w, va_)
            if rt not in regs and rt <= 3:
                regs[rt] = ("lit", L.w(data, slot), va_)
        elif (w & 0x0FF00000) == 0x03000000:
            rt = (w >> 12) & 0xF
            imm = ((w >> 4) & 0xF000) | (w & 0xFFF)
            if rt not in regs and rt <= 3:
                regs[rt] = ("movw", imm, va_)
        else:
            mv = L.mov_imm(w)
            if mv is not None:
                rt = (w >> 12) & 0xF
                if rt not in regs and rt <= 3:
                    regs[rt] = ("mov", mv, va_)
            elif (w & 0x0FFF0FF0) == 0x01A00000:      # MOV register
                rd, rm = (w >> 12) & 0xF, w & 0xF
                if rd not in regs and rd <= 3:
                    regs[rd] = ("movreg_ref", rm, va_)
            elif L.is_str_imm(w) or L.is_strb_imm(w):
                rt, rn, off, u, b = L.ldr_imm_fields(w)
                if rn == 13 and rt <= 3 and off not in stack:
                    src = regs.get(rt)
                    stack[off] = src[1] if src else None
        if len(regs) == 4 and len(stack) >= 3:
            break
    # resolve deferred MOV-register copies (up to a few hops)
    for _ in range(4):
        for r, v in list(regs.items()):
            if v[0] == "movreg_ref" and v[1] in regs:
                src = regs[v[1]]
                if src[0] != "movreg_ref":
                    regs[r] = ("movreg", src[1], v[2])
    return regs, stack


def main():
    data = L.load()
    sites = [0x401BD034, 0x401E212C, 0x402E0E64, 0x402E6344, 0x402E64DC, 0x402E0F50]
    for s in sites:
        w = L.w(data, s)
        tgt = L.blx_target_imm(w, s) if not L.is_blx(w) else None
        regs, stack = resolve_args(data, s)
        print("call 0x%08X  (word 0x%08X)" % (s, w))
        for r in range(4):
            v = regs.get(r)
            print("    r%d = %s" % (r, ("0x%08X (%s@0x%08X)" % (v[1], v[0], v[2])) if v else "?"))
        for off in sorted(stack):
            print("    [sp+0x%X] = %s" % (off, ("0x%08X" % stack[off]) if stack[off] is not None else "?"))
        print()


if __name__ == "__main__":
    main()
