"""T-304: compare Ghidra 12.1.4 linear listing (t304_GhidraDis.java output) with Capstone 5.0.7 per address.
Normalisation (syntax only): lowercase; Ghidra 'cpy'->'mov'; condition aliases cc->lo, cs->hs; strip spaces;
R1 'stmdb sp!,{..}'=='push {..}', 'ldmia sp!,{..}'=='pop {..}'/'ldm sp!,{..}'; R2 'mov[s][cc] rd,rm, <sh> X'=='<sh>[s][cc] rd,rm,X';
R3 register aliases r9=sb r10=sl r11=fp r12=ip (register lists compared as sets);
Capstone pc-relative 'ldr rX,[pc,#imm]' rewritten to Ghidra form 'ldr rX,[<abs literal addr>]'.
Compared fields: (1) mnemonic (after alias), (2) for B/BL: absolute target, (3) for PC-relative LDR: literal address.
Other operand text is compared loosely (all hex/decimal immediates extracted and compared as integer multisets).
Control: a planted mismatch (one Ghidra line altered in memory) must be reported."""
import sys, re
sys.path.insert(0, "/Users/yiweigao/Code/scratch/xhalf-research/research/audits")
from t304_xref import get
ALIAS = {"cpy": "mov", "bcc": "blo", "bcs": "bhs", "movcc": "movlo", "movcs": "movhs", "ldrcc": "ldrlo"}
def ints(s):
    return sorted(int(x, 16) if x.startswith("0x") else int(x) for x in re.findall(r"0x[0-9a-f]+|(?<![a-z0-9])\d+", s))
def capnorm(i, a):
    m = i.mnemonic.lower(); ops = i.op_str.lower()
    mm = re.match(r"\[pc, #(-?0x[0-9a-f]+|-?\d+)\]", ops.split(", ", 1)[1]) if m.startswith("ldr") and ", [pc" in ops else None
    if mm:
        ops = ops.split(", ", 1)[0] + ", [0x%x]" % (a + 8 + int(mm.group(1), 0))
    return m, ops
REGA = {"sb": "r9", "sl": "r10", "fp": "r11", "ip": "r12"}
def canon(m, ops):
    ops = ops.replace(" ", "")
    for k, v in REGA.items(): ops = re.sub(r"\b%s\b" % k, v, ops)
    m = re.sub(r"^cpy", "mov", m); m = re.sub(r"cs$", "hs", m) if m not in ("cps",) else m; m = re.sub(r"cc$", "lo", m)
    if m == "stmdb" and ops.startswith("sp!,"): m, ops = "push", ops[4:]
    if m in ("ldmia", "ldm") and ops.startswith("sp!,"): m, ops = "pop", ops[4:]
    mm = re.fullmatch(r"mov(s?)(\w{0,2}) (r\d+),(r\d+),(lsl|lsr|asr|ror)(#0x[0-9a-f]+|r\d+)", m + " " + ops)
    if mm:
        sh = mm.group(6); sh = "#%d" % int(sh[1:], 16) if sh.startswith("#") else sh
        m, ops = mm.group(5) + mm.group(1) + mm.group(2), "%s,%s,%s" % (mm.group(3), mm.group(4), sh)
    ops = re.sub(r"#0x([0-9a-f]+)", lambda x: "#%d" % int(x.group(1), 16), ops)
    return m, ops
def compare(glines, ins):
    n = bad = 0; out = []
    for ln in glines:
        a = int(ln[:8], 16); g = ln[9:].strip().lower()
        if g == "(undefined)": continue
        c = ins.get(a)
        if c is None: out.append("%08x capstone-undef ghidra=%s" % (a, g)); bad += 1; continue
        gm, _, gops = g.partition(" "); gm = ALIAS.get(gm, gm)
        cm, cops = capnorm(c, a); cm = ALIAS.get(cm, cm)
        gm, gops = canon(gm, gops); cm, cops = canon(cm, cops)
        n += 1
        if gm in ("push", "pop") and cm == gm:
            if set(gops.strip("{}").split(",")) != set(cops.strip("{}").split(",")):
                bad += 1; out.append("%08x MISMATCH reglist ghidra=%s capstone=%s" % (a, gops, cops))
            continue
        ok = gm == cm or gm.rstrip("s") == cm.rstrip("s") or (gm in ("adr",) and cm in ("add", "sub"))
        if ok and cm in ("b", "bl") or re.fullmatch(r"b(l)?(eq|ne|hs|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)?", cm or ""):
            ok = ok and ints(gops)[-1:] == ints(cops)[-1:]
        elif ok and "[0x" in cops:
            ok = ints(gops) == ints(cops)
        elif ok and gm != "adr" and not gm.startswith(("mrc", "mcr", "dmb", "dsb", "isb", "msr", "cps", "push", "pop", "stm", "ldm")):
            ok = set(ints(gops)) <= set(ints(cops) + [0]) or set(ints(cops)) <= set(ints(gops) + [0])
        if not ok: bad += 1; out.append("%08x MISMATCH ghidra=%-36s capstone=%s %s" % (a, g, cm, cops))
    return n, bad, out
if __name__ == "__main__":
    b, ins, R = get()
    gl = [l.rstrip("\n") for l in open(sys.argv[1]) if re.match(r"[0-9a-f]{8} ", l)]
    n, bad, out = compare(gl, ins)
    print("compared %d decoded words (of %d listed); mismatches %d" % (n, len(gl), bad))
    for o in out: print("  ", o)
    planted = list(gl); k = next(i for i, l in enumerate(planted) if " bl 0x" in l)
    planted[k] = planted[k][:9] + "bl 0x40000004"
    n2, bad2, out2 = compare(planted, ins)
    print("planted-mutation control: mismatches %d (expected %d) -> %s" % (bad2, bad + 1, "BITES" if bad2 == bad + 1 else "FAILED"))
