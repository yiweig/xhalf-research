"""T-303 shared parsing/normalisation (syntax-only rules). Imported by t303_02_compare.py and t303_03_controls.py."""
import re
ALIAS = {"sb": "r9", "sl": "r10", "fp": "r11", "ip": "r12", "sp": "r13", "lr": "r14", "pc": "r15"}
CONDS = {"eq": 0, "ne": 1, "hs": 2, "cs": 2, "lo": 3, "cc": 3, "mi": 4, "pl": 5, "vs": 6, "vc": 7,
         "hi": 8, "ls": 9, "ge": 10, "lt": 11, "gt": 12, "le": 13, "": 14, "al": 14}
NUM = re.compile(r"(?<![\w])(-?)(0x[0-9a-f]+|\d+)(?![\w])")
_CA = "(?:eq|ne|hs|cs|lo|cc|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al)?"

def _pnum(t):
    return int(t, 16) if t.startswith("0x") else int(t, 10)

def _num(m):  # R4: numeric literals compared by value; sign kept textually so "-0" != "0"
    return m.group(1) + str(_pnum(m.group(2)))

ALL_RULES = ("R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15", "R16", "R17", "R18", "R19")
_BASES = ("and|eor|sub|rsb|add|adc|sbc|rsc|orr|bic|mov|mvn|mul|mla|umull|umlal|smull|smlal|ldr|ldrb|str|strb|"
          "ldm|stm|tst|teq|cmp|cmn|lsl|lsr|asr|ror|rrx|neg|sxt[bh]|uxt[bh]|rev|rev16|revsh|clz|usat|ssat")
_CONDRE = "eq|ne|hs|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le"

def _expand_imm(m):   # R14: capstone 'imm8, rot' two-operand form -> by-value (DDI0406C A5.2.4 ARMExpandImm)
    v, r = int(m.group(1), 0), int(m.group(2), 0)
    v = ((v >> r) | (v << (32 - r))) & 0xFFFFFFFF if r else v
    return ",0x%x" % v

def norm(text, va=None, rules=ALL_RULES):
    """Syntax-only normalisation, every rule documented in the report (R1-R5 from the 12-04 smokes).
    R1 cpy->mov; R2 Capstone [pc,#i]/[pc] -> resolved [addr]; R3 [rN,#0]==[rN]; R4 numeric literals by value;
    R5 whole-token register aliases; R6 cond aliases cs/cc==hs/lo (mnemonic token); R7 UAL shift aliases
    (lsl/lsr/asr/ror rd,rm,x == mov rd,rm,<shift> x); R8 pop/push == ldmia/stmdb sp!; R9 svc==swi;
    R10 S-flag/cond order (base+S+cond == base+cond+S); R11 coprocessor reg c<n>==cr<n>; R12 'mrs rd,apsr'==cpsr;
    R13 stm/ldm == stmia/ldmia; R14 capstone 'imm8,rot' == value; R15 vldr/vstr .32/.64 suffix; R16 vmrs apsr_nzcv==apsr; R17 pop/push {rt} == ldr post/str pre on sp; R18 add/sub rd,pc,#i == adr (address mod 2^32); R19 msr/mrs psr field-mask letters compared as a set; R7 also rrx."""
    s = text.lower().replace("(ghidrascript)", "").strip()
    if "R5" in rules:
        s = re.sub(r"(?<![\w])(sb|sl|fp|ip|sp|lr|pc)(?![\w])", lambda m: ALIAS[m.group(1)], s)
    if "R14" in rules:
        s = re.sub(r",\s*#?(0x[0-9a-f]+|\d+),\s*#?(\d+)\s*$", lambda m: ",#" + _expand_imm(m)[1:], s) if re.search(r"(?<=,)\s*#\w+,\s*#\d+\s*$", s) and s.split()[0][:3] in ("and","eor","sub","rsb","add","adc","sbc","rsc","orr","bic","mov","mvn","tst","teq","cmp","cmn") else s
    if "R2" in rules and va is not None:
        def lit(m):
            imm = m.group(1)
            if imm is None: return "[%d]" % (va + 8)
            neg = imm.startswith("-"); v = _pnum(imm.lstrip("-"))
            return "[%d]" % ((va + 8 - v) if neg else (va + 8 + v))
        s = re.sub(r"\[r15(?:\s*,\s*#?(-?(?:0x[0-9a-f]+|\d+)))?\s*\](?!!)", lit, s)
    if "R4" in rules:
        s = NUM.sub(_num, s)
    s = re.sub(r"\s+", "|", s, count=1)           # keep a mnemonic/operand delimiter
    s = s.replace(" ", "").replace("\t", "").replace("#", "")
    if "R1" in rules and re.match(r"cpy(?=%s(\||$))" % _CA, s):
        s = "mov" + s[3:]
    if "R9" in rules:
        s = re.sub(r"^svc(?=%s(?:\||$))" % _CA, "swi", s)
    if "R7" in rules:
        m = re.match(r"^(lsl|lsr|asr|ror)(s?)(%s)\|(r\d+),(r\d+),(.+)$" % _CA, s)
        if m:
            sh, sf, c, rd, rm, x = m.groups()
            s = "mov%s%s|%s,%s,%s%s" % (c, sf, rd, rm, sh, x)
    if "R7" in rules:
        m = re.match(r"^rrx(s?)(%s)\|(r\d+),(r\d+)$" % _CA, s)
        if m:
            sf, c, rd, rm = m.groups(); s = "mov%s%s|%s,%s,rrx" % (c, sf, rd, rm)
    if "R13" in rules:
        s = re.sub(r"^(ldm|stm)(?=(?:%s)?\|r\d+!?,\{)" % _CONDRE, r"\1ia", s)
    if "R8" in rules:
        s = re.sub(r"^ldmia(%s)\|r13!,\{" % _CA, r"pop\1|{", s)
        s = re.sub(r"^stmdb(%s)\|r13!,\{" % _CA, r"push\1|{", s)
    if "R3" in rules:
        s = re.sub(r"(\[r\d+),0\]", r"\1]", s)
    if "R11" in rules:
        s = re.sub(r"(?<![\w])cr(\d+)(?![\w])", r"c\1", s)
    if "R12" in rules:
        s = re.sub(r"^(mrs[a-z]*\|r\d+),apsr$", r"\1,cpsr", s)
    if "R10" in rules:   # first token: base + S + cond  ->  base + cond + S
        m = re.match(r"^(%s)(s)(%s|cs|cc)(?=\||$)" % (_BASES, _CONDRE), s)
        if m: s = m.group(1) + m.group(3) + "s" + s[m.end():]
    if "R6" in rules:   # canonical direction hs->cs, lo->cc on the mnemonic token (base-agnostic; avoids 'stc'+'cs' parse ambiguity)
        m = re.match(r"[a-z0-9]+(?=[.|]|$)", s)
        if m:
            t = m.group(0)
            t2 = re.sub(r"(?<=[a-z0-9])hs(s?)$", r"cs\1", t)
            t2 = re.sub(r"(?<=[a-z0-9])lo(s?)$", r"cc\1", t2)
            s = t2 + s[len(t):]
    if "R15" in rules:   # ghidra adds a VFP data-type suffix on vldr/vstr (.32/.64)
        s = re.sub(r"^(vldr|vstr)((?:%s)?)\.(?:32|64)\|" % _CA, r"\1\2|", s)
    if "R16" in rules:
        s = re.sub(r"^(vmrs[a-z]*)\|apsr_nzcv,", r"\1|apsr,", s)
        s = re.sub(r"^(mrc2?[a-z]*\|p\d+,[^,]+),apsr_nzcv,", r"\1,r15,", s)   # MRC Rt=1111 is APSR_nzcv (A8.8.108)
    if "R17" in rules:   # single-register pop/push aliases of LDR post-index / STR pre-index on sp
        s = re.sub(r"^ldr(%s)\|(r\d+),\[r13\],4$" % _CA, r"pop\1|{\2}", s)
        s = re.sub(r"^str(%s)\|(r\d+),\[r13,-4\]!$" % _CA, r"push\1|{\2}", s)
    if "R18" in rules and va is not None:   # ADR: add/sub rd,pc,#imm == adr rd,<addr> (A8.8.12)
        m = re.match(r"^(add|sub)(%s)\|(r\d+),r15,(\d+)$" % _CA, s)
        if m:
            op, c, rd, imm = m.groups(); a_ = va + 8 + (int(imm) if op == "add" else -int(imm))
            s = "adr%s|%s,%d" % (c, rd, a_ & 0xFFFFFFFF)
        m = re.match(r"^adr(%s)\|(r\d+),(-?\d+)$" % _CA, s)
        if m:
            c, rd, v = m.groups(); s = "adr%s|%s,%d" % (c, rd, int(v) & 0xFFFFFFFF)
    if "R19" in rules:
        s = re.sub(r"(spsr|cpsr|apsr)_([a-z]+)", lambda m: m.group(1) + "_" + "".join(sorted(m.group(2))), s)
    return s

def shape(text):
    """Cluster key for residual diffs: numbers -> N, registers -> R."""
    s = text.lower().replace("(ghidrascript)", "")
    s = re.sub(r"0x[0-9a-f]+|(?<![\w])\d+", "N", s)
    s = re.sub(r"(?<![\w])(r\d+|sb|sl|fp|ip|sp|lr|pc)(?![\w])", "R", s)
    return re.sub(r"\s+", " ", s).strip()

# ---- class extraction (xhalf's four classes) from decoder text -------------------------
REG = r"(r\d+|sb|sl|fp|ip|sp|lr|pc)"
def regno(t):
    t = ALIAS.get(t, t); return int(t[1:])
_C = "|".join(sorted((c for c in CONDS if c), key=len, reverse=True))
RE_BR = re.compile(r"^(blx|bl|b)(%s)?#?(0x[0-9a-f]+)$" % _C)
RE_LDR_C = re.compile(r"^ldr(%s)?%s,\[(?:pc(?:,#(-?(?:0x[0-9a-f]+|\d+)))?|(0x[0-9a-f]+))\]$" % (_C, REG))
RE_MOV16 = re.compile(r"^(movw|movt)(%s)?%s,#?(0x[0-9a-f]+|\d+)$" % (_C, REG))

def dec_class(text, va):
    """Class tuple matching xhalf field output, or None if the decoder text is not one of xhalf's classes.
    b/bl: ('b'|'bl', cond, target); blx imm: ('blx_imm', 15, target); ldr: ('ldr_literal', cond, rt, pool); movw/movt: (kind, cond, rd, imm16)."""
    s = text.lower().replace("(ghidrascript)", "").replace(" ", "").replace("\t", "")
    m = RE_BR.match(s)
    if m:
        mn, c, tg = m.groups()
        t = int(tg, 0)
        if mn == "blx":     # blx imm form is unconditional (cond field 1111)
            return ("blx_imm", 15, t) if not c else None
        return (mn, CONDS[c or ""], t)
    m = RE_LDR_C.match(s)
    if m:
        c, rt, imm, absaddr = m.groups()
        if absaddr is not None: pool = int(absaddr, 0)
        elif imm is None: pool = va + 8
        else:
            neg = imm.startswith("-"); v = int(imm.lstrip("-"), 0); pool = va + 8 - v if neg else va + 8 + v
        return ("ldr_literal", CONDS[c or ""], regno(rt), pool & 0xFFFFFFFF)
    m = RE_MOV16.match(s)
    if m:
        k, c, rd, imm = m.groups()
        return (k, CONDS[c or ""], regno(rd), int(imm, 0))
    return None

def xh_class(fields):
    """Parse a t303_01 xhalf output field string into the same tuple form."""
    p = fields.split("|")
    if p[0] == "unknown": return None
    kv = dict(x.split("=") for x in p[1:])
    k = p[0]
    if k in ("b", "bl"): return (k, int(kv["cond"], 16), int(kv["target"], 16))
    if k == "blx_imm": return (k, int(kv["cond"], 16), int(kv["target"], 16))
    if k == "ldr_literal": return (k, int(kv["cond"], 16), int(kv["rt"]), int(kv["pool"], 16))
    return (k, int(kv["cond"], 16), int(kv["rd"]), int(kv["imm16"], 16))
