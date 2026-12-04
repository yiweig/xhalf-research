#!/usr/bin/env python3
"""T-303 step 4: Capstone vs Ghidra full-text comparison under the declared syntax-only rules.
usage: python3 -I t303_04_fulltext.py <dumpdir> <outjson> [ablation_stride]
Categories per word (mutually exclusive):
  both-undef | C-only (Capstone decodes, Ghidra undefined) | G-only | agree-plain (equal after whitespace/#/case only)
  agree-rules (equal only under >=1 of R1-R19) | resid:<name> (named residual, recogniser below) | resid-other
Rule necessity (ablation) is computed on every `ablation_stride`-th word that is agree-rules (default 1 = all)."""
import collections, json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from t303_norm import norm as _norm, shape, ALL_RULES
import functools

@functools.lru_cache(maxsize=4_000_000)
def _cn(text, va, rules):
    return _norm(text, va, rules)

def norm(text, va=None, rules=ALL_RULES):
    # the norm result depends on va only through R2/R18 (pc-relative), so key on va only when the text mentions pc/adr
    needs = ("pc" in text) or ("adr" in text) or ("r15" in text)
    return _cn(text, va if needs else None, tuple(rules))

def rows(path):
    with open(path) as f:
        for ln in f:
            va, w, t = ln.rstrip("\n").split("|", 2)
            yield int(va, 16), int(w, 16), t

def cond_root(t):
    m = t.split()[0].split(".")[0]
    for suf in ("cs", "cc", "hs", "lo", "eq", "ne", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le"):
        if m.endswith(suf) and len(m) > len(suf) + 1:
            return m[:-len(suf)]
    return m

SBZ15 = set("cmn cmp teq tst mul muls smulbb smulbt smultb smultt smulwb smulwt".split())
SBZ11 = set("ldrh ldrht ldrsb ldrsbt ldrsh ldrsht strh strd ldrd qadd qdadd qdsub qsub".split())
SBO11 = set("qadd16 qadd8 qasx qsax qsub16 qsub8 sadd16 sadd8 sasx sel shadd16 shadd8 shasx shsax shsub16 shsub8 ssax ssub16 ssub8 uadd16 uadd8 uasx uhadd16 uhadd8 uhasx uhsax uhsub16 uhsub8 uqadd16 uqadd8 uqasx uqsax uqsub16 uqsub8 usax usub16 usub8".split())
SBZ19 = set("mov movs mvn mvns".split())
def family(side, tc, tg, w):
    """Attribution family for a one-sided decode (see report). Mechanical where the counterfactual test (t303_06) fixed a single nibble."""
    t = tc if side == "C-only" else tg
    r = cond_root(t)
    if side == "C-only":
        if r in ("mrs", "msr") and "_" in t and ((w & 0x0FB0FEF0) == 0x0120F200 or (w & 0x0FB00EFF) == 0x01000200): return "C1 banked MRS/MSR (Ghidra gap, DDI0406C B9.3.9/B9.3.10)"
        if r == "mrs": return "C2 MRS SBO/SBZ violation"
        if r in SBZ15: return "C3 SBZ [15:12] nonzero (cmn/cmp/teq/tst/mul/smul*)"
        if r in SBZ11: return "C4 SBZ [11:8] nonzero (halfword/dual/sat-arith)"
        if r in SBO11: return "C5 SBO [11:8]!=1111 (parallel add/sub, SEL)"
        if r in SBZ19: return "C6 SBZ Rn [19:16] nonzero (mov/mvn)"
        if r in ("strexd", "stlexd"): return "C7 Rt odd (UNPREDICTABLE)"
        if r in ("stmda", "stmdb", "stmib", "stmia"): return "C8 STM user-regs form with writeback"
        if r in ("rfeda", "rfedb", "rfeia", "rfeib"): return "C9 RFE (no single-field repair)"
        if r in ("swp", "swpb"): return "C10 SWP/SWPB (SBZ/Rt=PC; no single-field repair)"
        if r == "hvc": return "C11 HVC cond != AL (Ghidra decodes cond=AL form; spot control)"
        if r == "eret": return "C12 ERET (Ghidra gap; spot control AL form rejected)"
        if r in ("fldmdbx", "fldmiax", "fstmdbx", "fstmiax"): return "C13 FLDMX/FSTMX register-count (UNPREDICTABLE)"
        if r.endswith("2") or r.endswith("2l") or r in ("cps", "msr"): return "C14 cond=1111 coprocessor space / CPS / PSR (no single-field repair)"
        if ".f16" in t or r.startswith("v"): return "C15 FP16/extension (not DDI0406C)"
        return "C99 unresolved root " + r
    if r in ("ldmda","ldmdb","ldmia","ldmib","stmda","stmdb","stmia","stmib"): return "G1 empty register list (UNPREDICTABLE)"
    if r in ("mcr","mrc","cdp","ldc","ldcl","stc","stcl","mcrr","mrrc","mcr2","mrc2","cdp2","mcrr2","mrrc2"): return "G2 generic coprocessor insn on CP10/11 or v8 space"
    if r in ("strd","ldrd"): return "G3 STRD/LDRD P=0,W=1 (UNPREDICTABLE)"
    if r in ("smc",): return "G4 SMC"
    if r in ("rev16","revsh"): return "G5 REV16/REVSH SBO violation"
    if r in ("hlt","sevl","vminnm","vmaxnm","vcvtm","sha1c","sha1p","vdot"): return "G6 ARMv8-only (not DDI0406C)"
    if r.startswith("v") : return "G7 NEON encoding Ghidra decodes where Capstone rejects"
    if r in ("fldmiax","fstmiax","fldmdbx"): return "G8 FLDMX/FSTMX"
    return "G99 unresolved root " + r

def residual(tc, tg, va):
    """Named residual recognisers; each applies ONE stated transformation to Capstone's text and requires full equality afterwards."""
    n = lambda x: norm(x, va)
    if re.search(r"#-0(?![\w.])", tc) and n(re.sub(r"#-0(?![\w.])", "#0", tc)) == n(tg):
        return "neg-zero-imm"            # U=0, imm=0: Ghidra prints +0
    if "!" in tc and tc.rstrip().endswith("^") and n(tc.replace("!", "", 1)) == n(tg):
        return "stm-user-regs-wb-dropped"
    if re.match(r"(vldr|vstr)[a-z]*\.16 ", tc):
        return "fp16-vldr/vstr-vs-coproc"
    if re.match(r"(tst|teq|cmp|cmn)[a-z]*p ", tg):
        return "legacy-p-suffix"
    if re.match(r"pli ", tc) and re.match(r"pli ", tg) and n(re.sub(r"\],", "]", tg.replace("],", "],", 1)).replace("[", "[", 1)) != n(tc) and \
            n(re.sub(r"^(pli )(\[[^\],]+)\],(.*)$", r"\1\2,\3]", tg)) == n(tc):
        return "pli-postindex-syntax"
    if re.match(r"usad(a)?8[a-z]{0,2} ", tc) and re.match(r"usad(a)?8[a-z]{0,2} ", tg):
        o = [x.strip() for x in tg.split(" ", 1)[1].split(",")]
        if len(o) == 4 and n(tc.split(" ", 1)[0] + " " + ",".join([o[3], o[1], o[2], o[0]])) == n(tc):
            return "usada8-ghidra-rd-ra-swapped"
    if re.match(r"swpb?[a-z]{0,2} ", tc) and n(re.sub(r"\[(\w+)\]$", r"\1", tc)) == n(tg):
        return "swp-bracket-syntax"
    if re.search(r"\.f16 ", tc) and re.match(r"cdp[a-z]* p9,", tg):
        return "fp16-dp-vs-cdp-p9"
    if re.match(r"bfi", tc) and re.match(r"bfi", tg) and "#-" in tg:
        return "bfi-negative-width"
    if re.match(r"(vldm|vstm|vpush|vpop)", tc) and re.match(r"(vldm|vstm|vpush|vpop)", tg) and \
            n(re.sub(r"\{.*\}", "{}", tc)) == n(re.sub(r"\{.*\}", "{}", tg)):
        return "vfp-reglist-count"
    if re.match(r"vmov\.f(32|64) [ds]\d+, #", tc) and re.match(r"vmov\.f(32|64) [ds]\d+,0x", tg):
        return "vmov-fp-imm-print-format"
    if re.match(r"v(ld|st)[1-4]\.", tc) and re.match(r"v(ld|st)[1-4]\.", tg):
        return "neon-vldst-list-syntax"
    if re.match(r"f(ld|st)m", tc) and re.match(r"f(ld|st)m", tg):
        return "fldm/fstm-x-syntax"
    return None

def main():
    out, outjson = sys.argv[1], sys.argv[2]
    stride = int(sys.argv[3]) if len(sys.argv) > 3 else 100
    res = {}
    for S in ("UPD", "APP"):
        fam = collections.Counter(); famex = collections.defaultdict(list); cat = collections.Counter(); ex = collections.defaultdict(list); roots = collections.Counter()
        rexamples = collections.defaultdict(list); shapes = collections.Counter(); sex = {}
        necess = collections.Counter(); nabl = 0; k = 0; n = 0
        cache = {}
        for (va, w, tc), (va2, w2, tg) in zip(rows(f"{out}/{S}-capstone.txt"), rows(f"{out}/{S}-ghidra.txt")):
            assert va == va2 and w == w2
            n += 1
            uc, ug = tc == "<undefined>", tg == "<undefined>"
            if uc and ug: c = "both-undef"
            elif uc: c = "G-only"; roots[("G-only", cond_root(tg))] += 1; fm = family(c, tc, tg, w); fam[fm] += 1; famex[fm].append(("%08x" % va, "%08x" % w, tc, tg)) if len(famex[fm]) < 3 else None
            elif ug: c = "C-only"; roots[("C-only", cond_root(tc))] += 1; fm = family(c, tc, tg, w); fam[fm] += 1; famex[fm].append(("%08x" % va, "%08x" % w, tc, tg)) if len(famex[fm]) < 3 else None
            elif norm(tc, va, ()) == norm(tg, va, ()): c = "agree-plain"
            elif norm(tc, va) == norm(tg, va):
                c = "agree-rules"
                k += 1
                if k % stride == 0:
                    nabl += 1
                    full = norm(tc, va)
                    for r in ALL_RULES:
                        rs = tuple(x for x in ALL_RULES if x != r)
                        if norm(tc, va, rs) != norm(tg, va, rs): necess[r] += 1
            else:
                r = residual(tc, tg, va)
                c = "resid:" + r if r else "resid-other"
                if not r:
                    key = (shape(tc), shape(tg)); shapes[key] += 1; sex.setdefault(key, (("%08x" % va), ("%08x" % w), tc, tg))
            cat[c] += 1
            if len(ex[c]) < 5: ex[c].append(("%08x" % va, "%08x" % w, tc, tg))
            if c in ("C-only", "G-only") or c.startswith("resid"):
                rk = (c, cond_root(tc if not uc else tg)) if c in ("C-only", "G-only") else (c,)
                if len(rexamples[rk]) < 4: rexamples[rk].append(("%08x" % va, "%08x" % w, tc, tg))
        res[S] = {"families": dict(fam), "family_examples": dict(famex), "words": n, "categories": dict(cat), "ablation_sample": nabl, "rule_necessity": dict(necess),
                  "roots": [[list(kk), v, rexamples[kk]] for kk, v in roots.most_common()],
                  "resid_other_shapes": [[list(kk), v, sex[kk]] for kk, v in shapes.most_common(60)], "resid_other_distinct_shapes": len(shapes),
                  "resid_examples": {" ".join(kk): v for kk, v in rexamples.items() if kk[0].startswith("resid")},
                  "examples": ex}
        print(S, n, dict(cat), "ablation", nabl, dict(necess))
    json.dump(res, open(outjson, "w"), indent=1)
if __name__ == "__main__":
    main()
