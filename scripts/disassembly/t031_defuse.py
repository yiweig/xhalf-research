#!/usr/bin/env python3
"""T-031: backward def-use annotation for indirect transfers in a byte range.

For each bx/blx/mov-pc on a register, walk back up to N instructions and report
the last instruction that defined the register, plus any memory load seen for it.
This distinguishes "fixed function pointer" from "entry address taken from a
header/buffer/register".

Read-only. Pure static decode.

Usage: t031_defuse.py <slice.bin> <lo> <hi> [base] [maxback]
"""
import sys, struct, re
import capstone

WRITE_RE = None  # built after md init

def regname(md, regid):
    try:
        return md.reg_name(regid)
    except Exception:
        return "r?"

def defs_of(ins, md):
    """Return set of register names written by this instruction (best effort)."""
    out = set()
    if not ins.operands:
        return out
    m = ins.mnemonic
    if m in ("str", "strb", "strh", "strd", "stm", "stmia", "stmdb", "push", "cmp",
             "cmn", "tst", "teq", "b", "bl", "bx", "blx", "cbz", "cbnz", "nop",
             "dsb", "dmb", "isb", "clrex", "sev", "wfe", "wfi", "bkpt", "svc"):
        return out
    if m.startswith("st"):
        return out
    if m in ("mcr",):
        return out
    # first operand is destination for most data-processing / load instructions
    ops = ins.operands
    if m in ("ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldrd", "ldm", "ldmia", "ldmdb",
             "pop"):
        for o in ops:
            if o.type == capstone.arm.ARM_OP_REG:
                out.add(regname(md, o.reg))
        return out
    if ops[0].type == capstone.arm.ARM_OP_REG:
        out.add(regname(md, ops[0].reg))
    # multi-dest: e.g. umull r0,r1,...
    if m in ("umull", "smull", "umlal", "smlal", "ldrd"):
        if len(ops) > 1 and ops[1].type == capstone.arm.ARM_OP_REG:
            out.add(regname(md, ops[1].reg))
    return out

def main():
    path = sys.argv[1]; lo = int(sys.argv[2], 0); hi = int(sys.argv[3], 0)
    base = int(sys.argv[4], 0) if len(sys.argv) > 4 else 0x40000000
    maxback = int(sys.argv[5], 0) if len(sys.argv) > 5 else 0x40
    mode = sys.argv[6] if len(sys.argv) > 6 else "arm"
    data = open(path, "rb").read()
    cm = (capstone.CS_MODE_THUMB if mode == "thumb" else capstone.CS_MODE_ARM) | capstone.CS_MODE_LITTLE_ENDIAN
    md = capstone.Cs(capstone.CS_ARCH_ARM, cm)
    md.detail = True
    # resilient linear decode
    insns = []
    i = lo
    stride_min = 2 if mode == "thumb" else 4
    while i + 2 <= min(hi, len(data)):
        got = None
        for x in md.disasm(data[i:i+4], base + i):
            got = x; break
        if got is None or got.size not in (2, 4) or got.address != base + i:
            i += stride_min; continue
        insns.append(got); i += got.size
    print("# range f=[0x%X,0x%X) decoded=%d" % (lo, hi, len(insns)))
    n = 0
    for idx, ins in enumerate(insns):
        m = ins.mnemonic
        tgt = None
        if m in ("bx", "blx") and ins.op_str.startswith("r"):
            tgt = ins.op_str.split(",")[0].strip()
        elif m == "mov" and ins.op_str.startswith("pc, r"):
            tgt = ins.op_str.split(",")[1].strip()
        elif m == "ldr" and ins.op_str.startswith("pc,"):
            tgt = "PC-MEM"
        if not tgt:
            continue
        f = ins.address - base
        print("\n## %s %s   at f=0x%X (VA=0x%X)" % (m, ins.op_str, f, ins.address))
        if tgt == "PC-MEM":
            print("   target read from memory operand: %s" % ins.op_str)
            n += 1
            if n >= 30: break
            continue
        # walk back
        found = 0
        for j in range(idx - 1, max(0, idx - maxback) - 1, -1):
            prev = insns[j]
            if tgt in defs_of(prev, md):
                pf = prev.address - base
                lit = ""
                mm = re.search(r"\[pc, #(0x[0-9a-f]+|-?0x[0-9a-f]+|-?\d+)\]", prev.op_str)
                if mm and prev.mnemonic.startswith("ldr"):
                    try:
                        imm = int(mm.group(1), 0)
                    except Exception:
                        imm = 0
                    addr = (prev.address + 8 + imm) - base
                    if 0 <= addr <= len(data) - 4:
                        v = struct.unpack_from("<I", data, addr)[0]
                        lit = "   ; [pc]->0x%08X" % v
                        if base <= v < base + len(data):
                            lit += " (f=0x%X)" % (v - base)
                print("   <- f=0x%X  %-7s %-26s%s" % (pf, prev.mnemonic, prev.op_str, lit))
                found += 1
                if found >= 3:
                    break
        n += 1
        if n >= 30:
            break
    print("\n# indirect transfers reported: %d" % n)

if __name__ == "__main__":
    main()
