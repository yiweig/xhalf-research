#!/usr/bin/env python3
"""T-305 N13 controls: the live L1/L2 dumps (F99 / F101).

Negative: "the live L1 map has no PA-0 mapping and nothing below L1[0x10];
L2 at 0x3F006400 has zero entries mapping a PA outside 0x3F000000..0x3F010000".

Inputs (committed captures, SHA-256 pinned, read-only):
  research/captures/l1-map-complete.json   sparse {index: word}, 1030 entries
  research/captures/b2p-window-tables-2026-12-02.txt  committed hex rendering of
    the gitignored .bin (2048 B from VA 0x3F006000; cross-checked when present)
    ([0x000,0x400) = the boot-ROM window table at 0x3F006000,
     [0x400,0x800) = the L2 table at 0x3F006400)

Parsers
  L1: scripts/disassembly/t285_annotate.py build() -- the ORIGINAL committed
      parser, re-invoked with its load_map() replaced by an in-memory planted
      copy of the JSON (its own checks C1..C8 run unchanged).
  L2: no committed parser judged the L2 capture (t287_live_session.py only
      saved the bytes; the "zero out-of-window entries" statement in the
      runbook §42 has no script).  An own short-descriptor L2 decoder is
      written here (ARMv7-A ARM B3.5.1: bits[1:0] 00 fault, 01 large page
      PA[31:16], 1x small page PA[31:12]) with planted controls.
  Own L1 decoder: independent of t285 -- maps every L1 word to the PA ranges
      it exposes (section/supersection/page-table) and flags PA-0 exposure.
"""
import copy
import hashlib
import importlib.util
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True  # never leave caches beside imported originals
spec = importlib.util.spec_from_file_location("t305c", os.path.join(HERE, "t305-common.py"))
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)

L1_PATH = ("research/captures/l1-map-complete.json",
           "a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae")
L2_PATH = ("research/captures/b2p-window-tables-2026-12-02.bin",       # gitignored (local only)
           "64e29f26b95592d3a5cdfbb9de38007e1e0671e28ddb8f6830f34c6c78843170")
L2_TXT = ("research/captures/b2p-window-tables-2026-12-02.txt",       # committed rendering
          "f444c16ed8423dfa6be75c7b5b699e12442499a1e3609bf3f4284c7be2a45bdb")


def l2_from_txt():
    """Rebuild the 2048 bytes from the committed hex rendering (word columns)."""
    words = {}
    text = pinned(*L2_TXT).decode("utf-8")
    for line in text.splitlines():
        if not line.startswith("0x3f006"):
            continue
        parts = line.split()
        va = int(parts[0], 16)
        for k in range(4):
            words[va + 4 * k] = int(parts[1 + k], 16)
    if sorted(words) != list(range(0x3F006000, 0x3F006800, 4)):
        sys.exit("FATAL: txt rendering does not cover [0x3F006000,0x3F006800)")
    return b"".join(struct.pack("<I", words[va]) for va in sorted(words))


WIN_LO, WIN_HI = 0x3F000000, 0x3F010000


def pinned(rel, sha):
    with open(os.path.join(C.ROOT, rel), "rb") as f:
        b = f.read()
    if hashlib.sha256(b).hexdigest() != sha:
        print("HASH GATE FAIL " + rel, file=sys.stderr)
        sys.exit(2)
    return b


def l1_exposures(table):
    """[(index, kind, pa_lo, pa_hi)] for every non-fault L1 word."""
    out = []
    for i, w in sorted(table.items()):
        t = w & 3
        if t == 0:
            continue
        if t == 1:
            out.append((i, "page-table", w & 0xFFFFFC00, (w & 0xFFFFFC00) + 0x400))
        elif (w >> 18) & 1:                                  # supersection
            out.append((i, "supersection", w & 0xFF000000, (w & 0xFF000000) + 0x1000000))
        else:
            out.append((i, "section", w & 0xFFF00000, (w & 0xFFF00000) + 0x100000))
    return out


def l2_entries(blob):
    """[(index, kind, pa_lo, pa_hi)] for every non-fault L2 word."""
    out = []
    for k in range(len(blob) // 4):
        w = struct.unpack_from("<I", blob, 4 * k)[0]
        t = w & 3
        if t == 0:
            continue
        if t == 1:
            out.append((k, "large", w & 0xFFFF0000, (w & 0xFFFF0000) + 0x10000))
        else:
            out.append((k, "small", w & 0xFFFFF000, (w & 0xFFFFF000) + 0x1000))
    return out


def l2_violations(blob):
    return [e for e in l2_entries(blob) if e[2] < WIN_LO or e[3] > WIN_HI]


def own_l1_violations(table):
    bad = []
    for i, kind, lo, hi in l1_exposures(table):
        if i < 0x10 or lo == 0 or (kind != "page-table" and lo <= 0 < hi):
            bad.append((hex(i), kind, hex(lo)))
    return bad


def t285_failures(table):
    mod = C.import_test("../scripts/disassembly/t285_annotate.py", "t285_%d" % id(table))
    mod.load_map = lambda: dict(table)
    chk = mod.Checks()
    doc = mod.build(chk, slice_check=False)
    return [r["id"] for r in doc["checks"] if not r["ok"]]


def main():
    R = C.Report()
    raw = json.loads(pinned(*L1_PATH))
    table = {int(k, 16): v for k, v in raw.items()}
    R.check("L1 json: 1030 entries, max index < 0x800 (TTBCR.N=1 -> 2048-entry TTBR0 table)",
            len(table) == 1030 and max(table) < 0x800)
    f0 = t285_failures(table)
    R.check("t285 build() on original: all checks pass", f0 == [], str(f0))
    plants = {
        "P1 L1[0]=PA-0 section": {0x000: 0x00000C02},
        "P2 L1[0xF] page table": {0x00F: 0x3F006001},
        "P3 L1[0x400] rebased to PA 0": {0x400: (table[0x400] & 0x000FFFFF)},
        "P4 L1[0x3F0] -> the PA-0 window table 0x3F006000": {0x3F0: 0x3F006001},
        "P5 L1[0x101] MMIO word -> PA 0 supersection": {0x101: 0x00040C02},
    }
    for name, delta in plants.items():
        t = dict(table)
        t.update(delta)
        f = t285_failures(t)
        R.check(name + " -> t285 bites", f != [], "failed checks=%s" % f)
        own = own_l1_violations(t)
        if name.startswith("P4"):
            # PA-0 exposure via the page table is only visible by following it to L2
            R.check(name + " -> own L1 decoder needs the L2 walk (page-table base 0x3F006000)",
                    own == [] and dict((i, lo) for i, k, lo, hi in l1_exposures(t) if k == "page-table")[0x3F0] == 0x3F006000)
        else:
            R.check(name + " -> own L1 decoder bites", own != [], str(own))
    R.check("own L1 decoder on original: no PA-0 exposure, nothing below L1[0x10]",
            own_l1_violations(table) == [], str(own_l1_violations(table)))
    pts = [(i, lo) for i, k, lo, hi in l1_exposures(table) if k == "page-table"]
    R.check("exactly one page-table entry: L1[0x3F0] -> 0x3F006400", pts == [(0x3F0, 0x3F006400)], str(pts))

    blob = l2_from_txt()
    if os.path.exists(os.path.join(C.ROOT, L2_PATH[0])):
        R.check("committed .txt rendering == local .bin capture (SHA-pinned)", blob == pinned(*L2_PATH))
    else:
        print("INFO local .bin absent (gitignored); using the committed .txt rendering only")
    win, l2 = blob[:0x400], blob[0x400:]
    R.check("L2 own decoder on original: 16 large pages in-window, 240 faults, 0 violations",
            [e[1] for e in l2_entries(l2)] == ["large"] * 16 and l2_violations(l2) == []
            and all(e[2] == 0x3F000000 for e in l2_entries(l2)),
            "%d entries, %d violations" % (len(l2_entries(l2)), len(l2_violations(l2))))
    for name, k, w in (("small page PA 0", 100, 0x00000032), ("large page PA 0x40000000", 20, 0x40005415),
                       ("small page at window edge 0x3F010000", 255, 0x3F010032)):
        p = bytearray(l2)
        struct.pack_into("<I", p, 4 * k, w)
        v = l2_violations(bytes(p))
        R.check("L2 control: planted %s -> flagged" % name, v and v[0][0] == k, str(v))
    R.check("the 0x3F006000 window table maps PA 0 (16 large pages) but no L1 entry points at it",
            [e[2] for e in l2_entries(win)] == [0] * 16 and 0x3F006000 not in [lo for _, lo in pts])
    return R.finish()


if __name__ == "__main__":
    sys.exit(main())
