#!/usr/bin/env python3
"""T-303 step 5: third-decoder vote (Apple LLVM, xcrun clang + llvm-objdump) on every word where exactly one of
Capstone / Ghidra decodes. Informational tiebreak, NOT an oracle (LLVM is not DDI0406C either).
usage: t303_05_llvm_vote.py <dumpdir> <outjson>"""
import collections, json, os, re, subprocess, sys, tempfile
def rows(p):
    for ln in open(p):
        va, w, t = ln.rstrip("\n").split("|", 2); yield int(va, 16), int(w, 16), t
def cond_root(t):
    m = t.split()[0].split(".")[0]
    for suf in ("cs","cc","hs","lo","eq","ne","mi","pl","vs","vc","hi","ls","ge","lt","gt","le"):
        if m.endswith(suf) and len(m) > len(suf) + 1: return m[:-len(suf)]
    return m
def llvm(words, triple, work):
    s = os.path.join(work, "v-%s.s" % triple); o = s[:-2] + ".o"
    open(s, "w").write(".text\n.arm\n" + "".join(".inst 0x%08x\n" % w for w in words))
    subprocess.run(["xcrun", "clang", "--target=" + triple, "-c", s, "-o", o], check=True)
    txt = subprocess.run(["xcrun", "llvm-objdump", "-d", "--triple=" + triple, o], check=True, capture_output=True, text=True).stdout
    res = {}
    for ln in txt.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\s+[0-9a-f]{8}\s+(.*)$", ln)
        if m:
            t = m.group(2).split("@")[0].strip(); res[int(m.group(1), 16) // 4] = "<undefined>" if t.startswith("<unknown>") else t
    return [res.get(i, "<missing>") for i in range(len(words))]
def main():
    d, outj = sys.argv[1], sys.argv[2]
    out = {}
    with tempfile.TemporaryDirectory(prefix="xhf-t303-llvm-") as work:
        for S in ("UPD", "APP"):
            items = []
            for (va, w, tc), (_, _, tg) in zip(rows("%s/%s-capstone.txt" % (d, S)), rows("%s/%s-ghidra.txt" % (d, S))):
                if (tc == "<undefined>") != (tg == "<undefined>"):
                    items.append((va, w, tc, tg))
            words = [i[1] for i in items]
            l7 = llvm(words, "armv7ve-none-eabi", work); l8 = llvm(words, "armv8a-none-eabi", work)
            assert "<missing>" not in l7 and "<missing>" not in l8, "llvm output misaligned"
            tally = collections.defaultdict(collections.Counter)
            for (va, w, tc, tg), a, b in zip(items, l7, l8):
                side = "C-only" if tg == "<undefined>" else "G-only"
                root = cond_root(tc if side == "C-only" else tg)
                v7 = "llvm-v7ve-decodes" if a != "<undefined>" else "llvm-v7ve-rejects"
                v8 = "llvm-v8a-decodes" if b != "<undefined>" else "llvm-v8a-rejects"
                tally[(side, root)][(v7, v8)] += 1
            out[S] = {"n": len(items), "tally": {"|".join(k): {"|".join(kk): vv for kk, vv in v.items()} for k, v in tally.items()}}
            agg = collections.Counter()
            for (side, root), v in tally.items():
                for (v7, v8), n in v.items(): agg[(side, v7, v8)] += n
            print(S, len(items), dict(agg))
    json.dump(out, open(outj, "w"), indent=1)
main()
