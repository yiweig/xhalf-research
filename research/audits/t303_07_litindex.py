#!/usr/bin/env python3
"""T-303 step 7: internal-consistency check of xhalf.Slice.literal_refs()'s inline LDR-literal test against decode_word().
usage: python3 -I t303_07_litindex.py <dumpdir>   (reads <dir>/{APP,UPD}-xhalf.txt written by t303_01_dump.py)"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts", "analysis")); sys.path.insert(0, HERE)
import xhalf
for S, key in (("UPD", "upd"), ("APP", "app")):
    sl = xhalf.load_slice(key)
    idx = sl._literal_index_build()
    a = {(site, rt, pool) for lst in idx.values() for (site, rt, pool) in lst}
    b = set(); n = 0
    for ln in open(os.path.join(sys.argv[1], S + "-xhalf.txt")):
        va, w, f = ln.rstrip("\n").split("|", 2)
        if f.startswith("ldr_literal"):
            kv = dict(x.split("=") for x in f.split("|")[1:])
            pool = int(kv["pool"], 16); off = pool - 0x40000000
            n += 1
            if 0 <= off and off + 4 <= sl.size:
                b.add((int(va, 16), int(kv["rt"]), pool))
    print(S, "decode_word ldr_literal:", n, "in-range:", len(b), "literal_index sites:", len(a), "sets equal:", a == b, "only-index:", len(a - b), "only-decode:", len(b - a))
