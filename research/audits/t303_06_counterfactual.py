#!/usr/bin/env python3
"""T-303 step 6: counterfactual field test for the one-sided decodes (attribution aid, not an oracle).
For sampled words where exactly one of Capstone/Ghidra decodes, build variants (each single non-cond bit flipped;
each non-cond nibble forced to 0x0 or 0xF) and decode them with BOTH decoders. A 'fix' is a variant on which the
rejecting decoder now decodes to the same normalised text as the accepting decoder gave on the ORIGINAL word, while the
accepting decoder's text is unchanged (so the changed bits are not operands). The minimal fixing bit-sets show which
field the rejecting decoder insists on (e.g. a should-be-zero nibble).
usage: t303_06_counterfactual.py <dumpdir> <fulltext.json> <ghidra_install> <outjson>"""
import collections, json, os, struct, subprocess, sys, hashlib, shutil
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
from t303_norm import norm
def main():
    d, ft, G, outj = sys.argv[1:5]
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    def cs(w):
        r = list(md.disasm_lite(struct.pack("<I", w), 0x40000000)); return ("%s %s" % (r[0][2], r[0][3])).strip() if r else "<undefined>"
    J = json.load(open(ft)); samples = []
    for S in ("UPD", "APP"):
        for key, n, ex in J[S]["roots"]:
            for (va, w, tc, tg) in ex[:3]:
                samples.append((key[0], key[1], int(w, 16)))
    samples = sorted(set(samples))
    cand = {}
    for side, root, w in samples:
        for b in range(28):
            cand[w ^ (1 << b)] = None
        for nib in range(7):
            for v in (0, 0xF):
                cand[(w & ~(0xF << (4 * nib))) | (v << (4 * nib))] = None
        cand[w] = None
    words = sorted(cand)
    work = os.path.join(os.environ.get("TMPDIR", "/tmp"), "xhf-t303-cf"); shutil.rmtree(work, ignore_errors=True); os.makedirs(work + "/proj")
    open(work + "/cf.bin", "wb").write(b"".join(struct.pack("<I", w) for w in words))
    subprocess.run([G + "/support/analyzeHeadless", work + "/proj", "b", "-import", work + "/cf.bin", "-loader", "BinaryLoader", "-loader-baseAddr", "0x40000000",
                    "-processor", "ARM:LE:32:v8", "-noanalysis", "-scriptPath", HERE, "-postScript", "t303_Sweep.java", work + "/cf-ghidra.txt", "pseudo", "-deleteProject"],
                   check=True, capture_output=True)
    gh = {}
    for ln in open(work + "/cf-ghidra.txt"):
        va, w, t = ln.rstrip("\n").split("|", 2); gh[int(w, 16)] = t
    assert len(gh) == len(words)
    res = collections.defaultdict(lambda: collections.Counter()); tested = collections.Counter(); ex = {}
    for side, root, w in samples:
        va = 0x40000000
        c0, g0 = cs(w), gh[w]
        ref = c0 if side == "C-only" else g0                     # the accepting decoder's text on the original word
        fixes = []
        def acc(x): return cs(x) if side == "C-only" else gh[x]       # accepting decoder on variant
        def rej(x): return gh[x] if side == "C-only" else cs(x)       # rejecting decoder on variant
        tested[(side, root)] += 1
        for b in range(28):
            x = w ^ (1 << b)
            if rej(x) != "<undefined>" and norm(rej(x), va) == norm(ref, va) and acc(x) == ref: fixes.append(("bit%d" % b,))
        for nib in range(7):
            for v in (0, 0xF):
                x = (w & ~(0xF << (4 * nib))) | (v << (4 * nib))
                if x != w and rej(x) != "<undefined>" and norm(rej(x), va) == norm(ref, va) and acc(x) == ref: fixes.append(("nib[%d:%d]=%X" % (4 * nib + 3, 4 * nib, v),))
        # prefer nibble explanations, else bits
        key = tuple(sorted(f[0] for f in fixes if f[0].startswith("nib"))) or tuple(sorted(f[0] for f in fixes))
        res[(side, root)][key or ("no-single-field-fix",)] += 1
        ex.setdefault((side, root), (("%08x" % w), c0, g0))
    out = {"|".join(k): {"samples": tested[k], "fixes": {";".join(kk): v for kk, v in c.most_common(4)}, "example": ex[k]} for k, c in res.items()}
    json.dump(out, open(outj, "w"), indent=1)
    shutil.rmtree(work, ignore_errors=True)
    print("roots", len(out), "samples", len(samples), "variants", len(words))
main()
