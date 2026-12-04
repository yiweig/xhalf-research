"""T-304: intraprocedural A32 CFG walker over the UPD slice (base 0x40000000). Read-only.
walk(entry, start=None, avoid=set()) explores instructions reachable from `start` (default entry) by:
  fall-through, B/Bcc targets, BL/BLX(imm) (recorded as call, fall-through continues),
  `ldrls pc,[pc,rX,lsl#2]` jump tables (entries read until a word is not a code address >= table),
and stops at terminals: POP/LDM with PC, BX LR, BX/BLX/MOV PC <reg> (indirect: recorded), B to an
address outside [lo,hi) (tail call: recorded). Conditional terminals also fall through.
Nodes in `avoid` are not entered (used to ask "can X reach an exit without passing Y?").
CLI: python3 t304_cfg.py <entry> <lo> <hi> [start] [avoid,...]"""
import sys
sys.path.insert(0, "/Users/yiweigao/Code/scratch/xhalf-research/research/audits")
from t304_xref import get, BASE
from t304_common import w32
from capstone import arm as A
def walk(b, ins, lo, hi, start, avoid=()):
    seen, stack = set(), [start]
    calls, exits = [], []
    while stack:
        a = stack.pop()
        if a in seen or a in avoid: continue
        if not (lo <= a < hi):
            exits.append(("leave-range", a)); continue
        seen.add(a)
        i = ins.get(a)
        if i is None:
            exits.append(("undecodable", a)); continue
        m = i.mnemonic; ops = i.operands
        cond = i.cc not in (A.ARM_CC_AL, A.ARM_CC_INVALID)
        nxt = a + 4
        regs_w = [op.reg for op in ops if op.type == A.ARM_OP_REG]
        if m.startswith("bl") and not m.startswith("blx") and ops and ops[0].type == A.ARM_OP_IMM:
            calls.append((a, ops[0].imm & 0xffffffff)); stack.append(nxt); continue
        if m.startswith("blx"):
            if ops[0].type == A.ARM_OP_IMM: calls.append((a, ops[0].imm & 0xffffffff))
            else: calls.append((a, "indirect:" + i.op_str))
            stack.append(nxt); continue
        if m.startswith("b") and not m.startswith(("bic", "bfi", "bfc", "bkpt", "bx")) and ops and ops[0].type == A.ARM_OP_IMM:
            t = ops[0].imm & 0xffffffff
            if lo <= t < hi: stack.append(t)
            else: exits.append(("tailcall", a, t))
            if cond: stack.append(nxt)
            continue
        if m.startswith("bx"):
            if ops[0].reg == A.ARM_REG_LR: exits.append(("return", a))
            else: exits.append(("indirect-bx", a, i.op_str))
            if cond: stack.append(nxt)
            continue
        if (m.startswith("pop") or m.startswith("ldm")) and A.ARM_REG_PC in regs_w:
            exits.append(("return", a))
            if cond: stack.append(nxt)
            continue
        if m.startswith("ldr") and ops[0].type == A.ARM_OP_REG and ops[0].reg == A.ARM_REG_PC:
            mem = ops[1].mem
            if mem.base == A.ARM_REG_PC and mem.index != 0:  # jump table at a+8
                t = a + 8; n = 0
                while True:
                    v = w32(b, t - BASE)
                    if not (lo <= v < hi) or v < a: break
                    stack.append(v); t += 4; n += 1
                exits.append(("jumptable", a, n))
            else:
                exits.append(("indirect-ldrpc", a, i.op_str))
            if cond: stack.append(nxt)
            continue
        if ops and ops[0].type == A.ARM_OP_REG and ops[0].reg == A.ARM_REG_PC:
            exits.append(("pc-write", a, m + " " + i.op_str))
            if cond: stack.append(nxt)
            continue
        if m in ("udf",) or m.startswith("svc"):
            exits.append(("trap", a, m))
        stack.append(nxt)
    return seen, calls, exits
if __name__ == "__main__":
    b, ins, R = get()
    entry, lo, hi = (int(x, 16) for x in sys.argv[1:4])
    start = int(sys.argv[4], 16) if len(sys.argv) > 4 else entry
    avoid = {int(x, 16) for x in sys.argv[5].split(",")} if len(sys.argv) > 5 else set()
    seen, calls, exits = walk(b, ins, lo, hi, start, avoid)
    print("reached %d instrs; range [%08x,%08x)" % (len(seen), min(seen), max(seen) + 4))
    for c in sorted(set(calls), key=str): print("  call  %08x -> %s" % (c[0], c[1] if isinstance(c[1], str) else "%08x" % c[1]))
    for e in exits: print("  exit ", e[0], " ".join(("%08x" % x) if isinstance(x, int) else str(x) for x in e[1:]))
