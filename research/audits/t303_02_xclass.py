#!/usr/bin/env python3
"""T-303 step 2: xhalf.py vs Capstone and vs Ghidra on xhalf's own classes, both directions.
usage: python3 -I t303_02_xclass.py <dumpdir> <outjson>
Per word and per decoder D in {capstone, ghidra}: xh = xhalf class tuple (or None), d = D class tuple (or None).
agree iff xh == d (both None counts as 'neither claims'). Buckets: (slice, decoder, xh kind|None, d kind|undef|other, 'fields'|'class')."""
import collections, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from t303_norm import dec_class, xh_class
def rows(path):
    with open(path) as f:
        for ln in f:
            va, w, t = ln.rstrip("\n").split("|", 2)
            yield int(va, 16), int(w, 16), t
def xclass_compare(it):
    """it yields (va, word, xhalf_fields, capstone_text, ghidra_text). Returns (n, xh_counts, cnt, ex)."""
    cnt = collections.Counter(); ex = collections.defaultdict(list); n = 0
    xh_counts = collections.Counter()
    if True:
        for (va, w, xt, ct, gt) in it:
            n += 1
            xc = xh_class(xt)
            xh_counts[xc[0] if xc else "none"] += 1
            for D, t in (("capstone", ct), ("ghidra", gt)):
                dc = None if t == "<undefined>" else dec_class(t, va)
                if xc == dc:
                    cnt[(D, "agree", xc[0] if xc else "neither-claims")] += 1
                    continue
                xk = xc[0] if xc else "none"
                dk = dc[0] if dc else ("undef" if t == "<undefined>" else "other")
                typ = "fields" if xk == dk else "class"
                key = (D, typ, xk, dk)
                cnt[key] += 1
                if len(ex[key]) < 6: ex[key].append({"va": "%08x" % va, "word": "%08x" % w, "xhalf": xt, "decoder": t, "xc": xc, "dc": dc})
    return n, xh_counts, cnt, ex

def main():
    out, outjson = sys.argv[1], sys.argv[2]
    res = {}
    for S in ("UPD", "APP"):
        def gen():
            for (va, w, xt), (va2, w2, ct), (va3, w3, gt) in zip(rows(f"{out}/{S}-xhalf.txt"), rows(f"{out}/{S}-capstone.txt"), rows(f"{out}/{S}-ghidra.txt")):
                assert va == va2 == va3 and w == w2 == w3
                yield va, w, xt, ct, gt
        n, xh_counts, cnt, ex = xclass_compare(gen())
        res[S] = {"words": n, "xh_class_counts": dict(xh_counts),
                  "buckets": [{"key": list(k), "n": v, "examples": ex.get(k, [])} for k, v in sorted(cnt.items(), key=lambda kv: -kv[1])]}
        print(S, n, dict(xh_counts))
        for k, v in sorted(cnt.items(), key=lambda kv: -kv[1]): print("  ", v, k)
    json.dump(res, open(outjson, "w"), indent=1, default=str)
if __name__ == '__main__':
    main()
