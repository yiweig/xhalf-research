"""T-304: ARM (A32) per-word decoder + reference index over the UPD slice at base 0x40000000.
Read-only. Decodes every 4-aligned word independently with Capstone (no flow assumptions), and records:
 - LDR Rt,[PC,#+/-imm] literal loads  -> value
 - ADR (ADD/SUB Rd,PC,#imm)           -> value
 - MOVW/MOVT pairs on same Rd within 8 instrs -> value
 - B/BL/BLX(imm) targets
Usage: python3 t304_xref.py <hexaddr> [<hexaddr>...]   prints refs to each address.
       python3 t304_xref.py --dis <start> <end>          disassembles [start,end)."""
import sys, struct, pickle, os
sys.path.insert(0, "/Users/yiweigao/Code/scratch/xhalf-research/research/audits")
from t304_common import *
import capstone
from capstone import arm as A
BASE = 0x40000000
def build(b):
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM); md.detail = True
    ins = {}
    for off in range(0, len(b) - 3, 4):
        r = list(md.disasm(b[off:off+4], BASE + off))
        if r: ins[BASE + off] = r[0]
    return ins
def refs(b, ins):
    out = []  # (site, kind, value)
    movw = {}
    for a in sorted(ins):
        i = ins[a]; m = i.mnemonic
        ops = i.operands
        if m.startswith("ldr") and len(ops) == 2 and ops[1].type == A.ARM_OP_MEM and ops[1].mem.base == A.ARM_REG_PC and ops[1].mem.index == 0:
            la = a + 8 + ops[1].mem.disp
            if BASE <= la < BASE + len(b) - 3 and m in ("ldr",) or (m.startswith("ldr") and len(m) == 5 and m[3:] in COND):
                if BASE <= la < BASE + len(b) - 3:
                    out.append((a, "lit@%x" % la, w32(b, la - BASE)))
        elif m.split(".")[0] in ("adr",) :
            out.append((a, "adr", ops[1].imm & 0xffffffff))
        elif m[:3] in ("add", "sub") and len(ops) == 3 and ops[1].type == A.ARM_OP_REG and ops[1].reg == A.ARM_REG_PC and ops[2].type == A.ARM_OP_IMM:
            v = a + 8 + (ops[2].imm if m.startswith("add") else -ops[2].imm)
            out.append((a, "adr", v & 0xffffffff))
        elif m.startswith("movw"):
            movw[ops[0].reg] = (a, ops[1].imm & 0xffff)
        elif m.startswith("movt"):
            p = movw.get(ops[0].reg)
            if p and a - p[0] <= 32:
                out.append((a, "movw/t", ((ops[1].imm & 0xffff) << 16) | p[1]))
        if m.startswith(("b", "bl", "blx")) and len(ops) == 1 and ops[0].type == A.ARM_OP_IMM and m.rstrip("s") not in ("bic","bkpt") and not m.startswith(("bic","bfi","bfc","bkpt","bx")):
            out.append((a, m, ops[0].imm & 0xffffffff))
    return out
COND = {"eq","ne","cs","hs","cc","lo","mi","pl","vs","vc","hi","ls","ge","lt","gt","le","al"}
def get():
    b = load(UPD, UPD_SHA, 666112)
    ins = build(b)
    return b, ins, refs(b, ins)
if __name__ == "__main__":
    b, ins, R = get()
    RI = {}
    for r in R: RI.setdefault(r[0], []).append(r)
    if sys.argv[1] == "--dis":
        s, e = int(sys.argv[2], 16), int(sys.argv[3], 16)
        for a in range(s, e, 4):
            i = ins.get(a)
            ann = ""
            for (sa, k, v) in RI.get(a, ()):
                ann += "  ; %s=%08x" % (k, v)
                if BASE <= v < BASE + len(b) and k[0] in "lam":
                    o = v - BASE; e = b.find(b"\0", o, o + 80)
                    t = b[o:e] if e > o else b""
                    if t and all(32 <= c < 127 or c in (9, 10, 13) for c in t): ann += " %r" % t.decode()
            print("%08x %08x  %s%s" % (a, w32(b, a - BASE), (i.mnemonic + " " + i.op_str) if i else "(undef)", ann))
    else:
        tg = {int(x, 16) for x in sys.argv[1:]}
        for a, k, v in R:
            if v in tg: print("%08x %-10s -> %08x" % (a, k, v))
