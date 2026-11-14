"""T-079: reconstruct stack-built 64-byte device descriptor templates.

Usage: python3 t079_desc.py START_HEX END_HEX [upd|app]

Prints a linear ARM decode with pc-relative pool words resolved, and records
`str rX,[sp,#off]` values for registers whose value came from a pool word or an
immediate, plus the `add r0,sp,#k` descriptor base. At the first `bl` it prints
the reconstructed descriptor (desc[off-k]). No execution; branches are not
followed, so the operator must confirm the prologue is straight-line.
"""
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
from t079_lib import BASE, UPD, UPD_SHA, APP, APP_SHA, load, u32

SLICES = {"upd": (UPD, UPD_SHA), "app": (APP, APP_SHA)}


def main():
    if len(sys.argv) < 3:
        sys.exit("usage: t079_desc.py START END [upd|app]")
    start, end = int(sys.argv[1], 16), int(sys.argv[2], 16)
    which = sys.argv[3] if len(sys.argv) > 3 else "upd"
    path, sha = SLICES[which]
    data = load(path, sha)
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md.detail = True
    regs, stack, base_k, done = {}, {}, None, False
    for ins in md.disasm(data[start - BASE:end - BASE], start):
        m, ops = ins.mnemonic, ins.operands
        ann = ""
        if m == "ldr" and len(ops) == 2 and ops[1].type == 3:
            mem = ops[1].mem
            if md.reg_name(mem.base) == "pc" and mem.index == 0:
                lit = ins.address + 8 + mem.disp
                val = u32(data, lit)
                regs[ins.reg_name(ops[0].reg)] = ("pool", val, lit)
                ann = "   ; [0x%x]=0x%08x" % (lit, val)
            elif md.reg_name(mem.base) == "sp" and mem.index == 0:
                stack[mem.disp] = regs.get(ins.reg_name(ops[0].reg))
                ann = "   ; sp+0x%x := %s" % (mem.disp, regs.get(ins.reg_name(ops[0].reg)))
        elif m in ("mov", "movw") and len(ops) == 2 and ops[1].type == 2:
            regs[ins.reg_name(ops[0].reg)] = ("imm", ops[1].imm, None)
        elif m == "movt" and len(ops) == 2 and ops[1].type == 2:
            name = ins.reg_name(ops[0].reg)
            prev = regs.get(name)
            lo = (prev[1] & 0xFFFF) if prev else 0
            regs[name] = ("imm", ((ops[1].imm << 16) | lo) & 0xFFFFFFFF, None)
        elif m == "str" and len(ops) == 2 and ops[1].type == 3:
            mem = ops[1].mem
            if md.reg_name(mem.base) == "sp" and mem.index == 0:
                stack[mem.disp] = regs.get(ins.reg_name(ops[0].reg))
                ann = "   ; sp+0x%x := %s" % (mem.disp, regs.get(ins.reg_name(ops[0].reg)))
        elif m == "add" and len(ops) == 3 and ins.reg_name(ops[0].reg) == "r0" \
                and md.reg_name(ops[1].reg) == "sp" and ops[2].type == 2:
            base_k = ops[2].imm
            ann = "   ; descriptor base = sp+0x%x" % base_k
        print("  0x%08x  %-8s %-24s%s" % (ins.address, m, ins.op_str, ann))
        if m in ("bl", "b") and ops and ops[0].type == 2:
            print("      -> target 0x%08x" % ops[0].imm)
        if m == "bl" and base_k is not None and stack and not done:
            print("      === reconstructed descriptor (base sp+0x%x) ===" % base_k)
            for off in sorted(stack):
                v = stack[off]
                if v is None:
                    continue
                print("      desc[+0x%02x] = 0x%08x  (%s)" % (off - base_k, v[1], v[0]))
            done = True
        if m in ("pop", "bx") and "pc" in ins.op_str:
            break


if __name__ == "__main__":
    main()
