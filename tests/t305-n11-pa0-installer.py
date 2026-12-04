#!/usr/bin/env python3
"""T-305 N11 controls: "the 44-byte PA-0 vector sequence (and so its installer)
is absent from every held input".

Scanner under audit: tests/t296-early-pa0.py find_all()/shape_hits() -- exact
byte search of the 44-byte sequence (any alignment), the 7-branch window, the
7-branch+FIQ shape, and the 8-target table, over APP, UPD, zImage, the
in-memory decompressed kernel Image, squashfs (RAW bytes) and the container.
Its own controls (planted hit / one-byte mutation miss / broken prologue /
planted target table) are re-run here by executing the original script.

Blind spots tested here
 B1 squashfs is gzip-compressed (superblock compression id 1, flags 0x2C0):
    the raw-byte search cannot see file contents.  Own scan: every zlib
    stream in the squashfs is inflated IN MEMORY and searched.  Control: a
    zlib-compressed planted SEQ inside a copy must be found.
 B2 an installer that stores the words one at a time from a literal pool
    (ldr/str) contains no contiguous 44-byte sequence.  Control: planted
    scattered-literal installer in an APP copy -> t296 find_all misses, own
    literal-cluster scan finds.  Then the cluster scan is run on the originals.
 B3 an installer that COMPUTES branch words (0xEA000000 | offset) is
    invisible to every constant/byte scan -- irreducible, stated only.
"""
import importlib.util
import os
import struct
import subprocess
import sys
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True  # never leave caches beside imported originals
spec = importlib.util.spec_from_file_location("t305c", os.path.join(HERE, "t305-common.py"))
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)
T = C.import_test("t296-early-pa0.py", "t296")

SQ = ("firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin",
      "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113")
BR8 = [0xEA00007E, 0xEA0000CD, 0xEA0000D0, 0xEA0000D7, 0xEA0000DA, 0xEA0000DD, 0xEA0000E1]


def inflate_all(buf):
    """Inflate every zlib stream (header %31==0) in memory; return list of (off, data)."""
    out, i = [], 0
    while True:
        i = buf.find(b"\x78", i)
        if i < 0 or i + 1 >= len(buf):
            return out
        if ((buf[i] << 8) | buf[i + 1]) % 31 == 0:
            d = zlib.decompressobj()
            try:
                data = d.decompress(buf[i:i + 0x40000], 0x40000)
                if d.eof or len(data) >= 0x1000:
                    out.append((i, data))
            except zlib.error:
                pass
        i += 1


def cluster(b, need=5, win_words=256):
    """Aligned windows holding >= `need` distinct branch words of the table as literals."""
    pos = {}
    for o in range(0, len(b) - 3, 4):
        w = struct.unpack_from("<I", b, o)[0]
        if w in BR8:
            pos.setdefault(o // 4, set()).add(w)
    idx = sorted(pos)
    hits, j = [], 0
    for k, s in enumerate(idx):
        while idx[j] < s - win_words:
            j += 1
        distinct = set().union(*(pos[x] for x in idx[j:k + 1]))
        if len(distinct) >= need:
            hits.append(4 * s)
    return hits


def main():
    R = C.Report()
    r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "t296-early-pa0.py")],
                       cwd=C.ROOT, capture_output=True, text=True)
    R.check("t296 original (incl. its 4 controls) rc 0", r.returncode == 0 and "failed=0" in r.stdout,
            r.stdout.strip().splitlines()[-1])

    with open(os.path.join(C.ROOT, SQ[0]), "rb") as f:
        sq = f.read()
    import hashlib
    if hashlib.sha256(sq).hexdigest() != SQ[1]:
        print("HASH GATE FAIL squashfs", file=sys.stderr)
        return 2
    R.check("B1 squashfs compressed (gzip id 1)", sq[:4] == b"hsqs" and struct.unpack_from("<H", sq, 20)[0] == 1)
    R.check("B1 t296 raw search finds nothing in a compressed plant (blind)",
            T.find_all(zlib.compress(b"\0" * 100 + T.SEQ + b"\0" * 100), T.SEQ) == [])
    planted = sq[:0x100000] + zlib.compress(b"\x11" * 300 + T.SEQ + b"\x22" * 300) + sq[0x100000:]
    found = [o for o, d in inflate_all(planted) if T.SEQ in d]
    R.check("B1 control: own inflate-scan finds planted compressed SEQ", found == [0x100000], str(found))
    streams = inflate_all(sq)
    tot = sum(len(d) for _, d in streams)
    seqh = [hex(o) for o, d in streams if T.SEQ in d]
    winh = [hex(o) for o, d in streams if T.BRANCH_WINDOW in d]
    shp = [hex(o) for o, d in streams if T.shape_hits(d)]
    R.check("B1 squashfs inflated: no SEQ / 7-branch window / shape", not seqh and not winh and not shp,
            "%d streams, %d bytes inflated; seq=%s win=%s shape=%s" % (len(streams), tot, seqh, winh, shp))

    app = C.load("app")
    upd = C.load("upd")
    # B2 control: scattered-literal installer planted into an APP copy region
    p = bytearray(app)
    base = 0x00700000
    for k, w in enumerate(T.PA0_WORDS):
        struct.pack_into("<I", p, base + 0x40 + 8 * k, w)        # literals interleaved with other words
    p = bytes(p)
    R.check("B2 t296 find_all misses scattered literals (blind)", T.find_all(p, T.SEQ) == [])
    R.check("B2 control: own cluster scan finds planted installer", any(base <= h < base + 0x200 for h in cluster(p)),
            str([hex(h) for h in cluster(p)][:6]))
    zi = open(os.path.join(C.ROOT, T.ZIMAGE), "rb").read()
    image = zlib.decompressobj(31).decompress(zi[T.ZIMAGE_GZIP_OFF:])
    for name, b in (("app", app), ("upd", upd), ("Image", image)):
        h = cluster(b)
        R.check("B2 %s: no >=5-of-7 branch-literal cluster" % name, h == [], str([hex(x) for x in h][:6]))
    return R.finish()


if __name__ == "__main__":
    sys.exit(main())
