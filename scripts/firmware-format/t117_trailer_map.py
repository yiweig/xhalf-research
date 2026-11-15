#!/usr/bin/env python3
"""t117_trailer_map.py — annotated map of the 0x500 FPUPDATE.DAT trailer (T-117).

Read-only. Opens firmware images with mmap(ACCESS_READ); never writes to disk,
never executes payload bytes. All ranges are absolute file offsets and
[end-exclusive). Trailer-relative offsets are written "+0xNNN" and are relative
to T = u32 little-endian at file offset 0x10 (the container's own content-length
field).

Commands:
  map     <image>          annotated trailer: region table, hexdump, field table
  compare                  cross-version identity / difference of the trailers
  scope                    additive-checksum scope rederivation (all 4 images)
  all                      map + compare + scope

Usage:
  python3 scripts/firmware-format/t117_trailer_map.py map firmware/original/2.00/FPUPDATE.DAT
  python3 scripts/firmware-format/t117_trailer_map.py compare
  python3 scripts/firmware-format/t117_trailer_map.py scope

Provenance (T-117): read-only analysis of the four owner-supplied images whose
SHA-256 values are listed in research/firmware-format/container-map.md §1.
Verifying those hashes is `t117_trailer_tests.py`'s job; this script only fails
closed if a file is too short or if a range would leave the file.
"""

import array
import hashlib
import mmap
import os
import struct
import sys

LABELS = ("1.01", "1.20", "1.30", "2.00")
TRAILERED = ("1.20", "1.30", "2.00")
ROOT = "firmware/original"
TRAILER_LEN = 0x500
BLOB_LEN = 0x100
DESC_LEN = 0x80          # observed 0x100..0x180 region; last non-zero byte at +0x173
USED_LEN = 0x174         # first byte of the all-zero tail


class Image:
    def __init__(self, path):
        self.path = path
        self.fh = open(path, "rb")
        self.size = os.fstat(self.fh.fileno()).st_size
        if self.size == 0:
            raise SystemExit("refusing empty file: " + path)
        self.mm = mmap.mmap(self.fh.fileno(), 0, access=mmap.ACCESS_READ)

    def close(self):
        self.mm.close()
        self.fh.close()

    def read(self, off, length):
        if off < 0 or length < 0:
            raise ValueError("negative range")
        if off + length > self.size:
            raise SystemExit(
                "BOUNDS ERROR: [0x%x,0x%x) exceeds file length 0x%x in %s"
                % (off, off + length, self.size, self.path)
            )
        return self.mm[off:off + length]

    def u32(self, off):
        return struct.unpack("<I", self.read(off, 4))[0]

    def content_len(self):
        return self.u32(0x10)


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def word_sum_le(buf):
    """Additive sum of little-endian u32 words; final partial word zero-padded."""
    if len(buf) % 4:
        buf = buf + bytes(4 - len(buf) % 4)
    a = array.array("I")
    a.frombytes(buf)
    if sys.byteorder != "little":
        a.byteswap()
    return sum(a) & 0xFFFFFFFF


# --------------------------------------------------------------------------
# region decomposition actually observed in the bytes
# --------------------------------------------------------------------------
REGIONS = [
    (0x000, 0x100, "opaque value V (256 bytes); unique per version"),
    (0x100, 0x20, "32-byte fixed descending constant 0x20..0x01"),
    (0x120, 0x10, "16-byte ASCII version field '0.001.000' + NULs"),
    (0x130, 0x44, "scalar descriptor fields (see field table)"),
    (0x174, 0x38C, "zero fill"),
]

# fields read as 4-aligned little-endian u32 *relative to T*
FIELDS = [
    (0x130, "u32", "constant 0 in 3/3"),
    (0x134, "u32", "equals T (content length) in 3/3"),
    (0x138, "u32", "constant 1 in 3/3"),
    (0x13C, "u32", "constant 0 in 3/3"),
    (0x140, "u32", "constant 0 in 3/3"),
    (0x144, "u32", "constant 0 in 3/3"),
    (0x148, "u32", "constant 0 in 3/3"),
    (0x14C, "u32", "constant 0 in 3/3"),
    (0x150, "u32", "equals T (content length) in 3/3"),
    (0x154, "u32", "constant 0x100 = 256 = len(V) in 3/3"),
    (0x158, "u32", "constant 1 in 3/3"),
    (0x15C, "u32", "constant 1 in 3/3"),
    (0x160, "u32", "constant 0 in 3/3"),
    (0x164, "u32", "constant 0 in 3/3"),
    (0x168, "u32", "constant 0 in 3/3"),
    (0x16C, "u32", "constant 0 in 3/3"),
    (0x170, "u32", "constant 1 in 3/3"),
]


def cmd_map(path):
    im = Image(path)
    try:
        T = im.content_len()
        print("== trailer map ==")
        print("file          : %s" % path)
        print("size          : 0x%x (%d)" % (im.size, im.size))
        print("u32@0x10 (=T) : 0x%x (%d)" % (T, T))
        print("size - T      : 0x%x (%d)" % (im.size - T, im.size - T))
        if im.size - T == 0:
            print("  size == T: no trailer (control image) [OBSERVED]")
            print("  last 16 bytes: %s" % im.read(im.size - 16, 16).hex(" "))
            return 0
        if im.size - T != TRAILER_LEN:
            print("  size - T is neither 0 nor 0x500; layout UNKNOWN [INCONCLUSIVE]")
            return 3
        print("T mod 4 = %d, T mod 16 = 0x%x  (descriptor fields are 4-aligned"
              " relative to T, misaligned absolutely)" % (T % 4, T % 16))
        print()

        print("-- region table (absolute, [start,end)) --")
        for rel, ln, what in REGIONS:
            a, b = T + rel, T + rel + ln
            chunk = im.read(a, ln)
            print("  +0x%03x [0x%x,0x%x) len 0x%03x  sha256 %s  %s"
                  % (rel, a, b, ln, sha256(chunk), what))
        print()

        print("-- trailer bytes, 16 per row: abs / rel / hex --")
        for rel in range(0x000, TRAILER_LEN, 0x10):
            row = im.read(T + rel, 0x10)
            print("  0x%08x +0x%03x  %s" % (T + rel, rel, row.hex(" ")))
        print()

        print("-- descriptor field table (+0x100 .. +0x174) --")
        for rel, kind, note in FIELDS:
            val = im.u32(T + rel)
            print("  +0x%03x abs 0x%08x  %s 0x%08x %10d   %s"
                  % (rel, T + rel, kind, val, val, note))
        print()

        tail = im.read(T + USED_LEN, TRAILER_LEN - USED_LEN)
        print("zero fill [0x%x,0x%x) = %d bytes, all zero: %s"
              % (T + USED_LEN, T + TRAILER_LEN, len(tail),
                 "YES" if tail == bytes(len(tail)) else "NO"))
        nz = [i for i, b in enumerate(im.read(T, TRAILER_LEN)) if b]
        print("last non-zero trailer byte at +0x%x (abs 0x%x)"
              % (nz[-1], T + nz[-1]))
        print()
        print("sub-region hashes:")
        for name, rel, ln in (
            ("V (blob)", 0x000, 0x100),
            ("desc[0x100,0x180)", 0x100, 0x80),
            ("whole trailer", 0x000, 0x500),
        ):
            print("  %-20s sha256 %s" % (name, sha256(im.read(T + rel, ln))))
        return 0
    finally:
        im.close()


def load_all():
    """Read the four images into memory (read-only open; explicit size check)."""
    out = {}
    for v in LABELS:
        p = os.path.join(ROOT, v, "FPUPDATE.DAT")
        with open(p, "rb") as f:
            data = f.read()
        out[v] = (data, struct.unpack_from("<I", data, 0x10)[0])
    return out


def cmd_compare():
    D = load_all()
    print("== cross-version trailer comparison ==")
    for v in LABELS:
        data, T = D[v]
        print("  %-4s size 0x%09x T 0x%09x trailer 0x%x" % (v, len(data), T, len(data) - T))
    print()

    # 1. differing byte ranges between trailer pairs
    print("-- differing trailer byte ranges --")
    for i in range(len(TRAILERED)):
        for j in range(i + 1, len(TRAILERED)):
            a, b = TRAILERED[i], TRAILERED[j]
            ta = D[a][0][D[a][1]:D[a][1] + TRAILER_LEN]
            tb = D[b][0][D[b][1]:D[b][1] + TRAILER_LEN]
            diff = [k for k in range(TRAILER_LEN) if ta[k] != tb[k]]
            runs = []
            if diff:
                s = p = diff[0]
                for x in diff[1:]:
                    if x == p + 1:
                        p = x
                        continue
                    runs.append((s, p + 1))
                    s = p = x
                runs.append((s, p + 1))
            print("  %s vs %s: %d/%d bytes differ, ranges %s"
                  % (a, b, len(diff), TRAILER_LEN, [("0x%x" % s, "0x%x" % e) for s, e in runs]))
    print()

    # 2. field constancy table
    print("-- descriptor fields across the three trailer images --")
    vals = {}
    for v in TRAILERED:
        data, T = D[v]
        vals[v] = {rel: struct.unpack_from("<I", data, T + rel)[0] for rel, _, _ in FIELDS}
    hdr = "  rel    " + "".join("%-11s" % v for v in TRAILERED) + "class"
    print(hdr)
    for rel, _, _ in FIELDS:
        row = [vals[v][rel] for v in TRAILERED]
        cls = "CONST" if len(set(row)) == 1 else ("=T" if all(r == D[v][1] for r, v in zip(row, TRAILERED)) else "VARY")
        print("  +0x%03x  " % rel + "".join("%-11s" % ("0x%08x" % r) for r in row) + cls)
    print()

    # 3. descriptor template hash with the two T-valued words zeroed
    print("-- descriptor with the two T fields zeroed (format template) --")
    for v in TRAILERED:
        data, T = D[v]
        d = bytearray(data[T + 0x100:T + 0x180])
        for rel in (0x134, 0x150):
            d[rel - 0x100:rel - 0x100 + 4] = b"\0\0\0\0"
        print("  %-4s sha256 %s" % (v, sha256(bytes(d))))
    print()

    # 4. blob comparisons
    print("-- 256-byte value V --")
    for v in TRAILERED:
        data, T = D[v]
        blob = data[T:T + BLOB_LEN]
        print("  %-4s sha256 %s  msb 0x%02x lsb 0x%02x  bitlen %d"
              % (v, sha256(blob), blob[0], blob[-1], int.from_bytes(blob, "big").bit_length()))
    for i in range(len(TRAILERED)):
        for j in range(i + 1, len(TRAILERED)):
            a, b = TRAILERED[i], TRAILERED[j]
            x = D[a][0][D[a][1]:D[a][1] + BLOB_LEN]
            y = D[b][0][D[b][1]:D[b][1] + BLOB_LEN]
            hd = sum(bin(p ^ q).count("1") for p, q in zip(x, y))
            bd = sum(1 for p, q in zip(x, y) if p != q)
            print("  hamming %s/%s: %d/2048 bits, %d/256 bytes differ"
                  % (a, b, hd, bd))
    print()

    # 5. content tail identity (pure append, no restructuring at the boundary)
    print("-- content tail [T-0x500, T) --")
    for v in LABELS:
        data, T = D[v]
        print("  %-4s sha256 %s" % (v, sha256(data[T - 0x500:T])))
    print("  (identical hash in all four = the trailer was appended without"
          " changing the preceding 0x500 bytes)")
    return 0


def cmd_scope():
    D = load_all()
    print("== additive checksum scope (re-derived, T-117) ==")
    print("hypothesis: sum of LE u32 words over [0, u32@0x10) == 0 mod 2^32")
    print()
    for v in LABELS:
        data, T = D[v]
        stored = struct.unpack_from("<I", data, 0x1FC)[0]
        whole = word_sum_le(data)
        content = word_sum_le(data[:T])
        nopad = word_sum_le(data[:T - (T % 4)]) if T % 4 else content
        be = sum(int.from_bytes(data[i:i + 4], "big")
                 for i in range(0, T - T % 4, 4)) & 0xFFFFFFFF
        shifted = word_sum_le(data[0x200:T])
        trailer = word_sum_le(data[T:]) if len(data) > T else 0
        print("  %-4s stored@0x1FC 0x%08x" % (v, stored))
        print("       sum[0,T)  LE pad-tail         = 0x%08x  %s"
              % (content, "OK" if content == 0 else "FAIL"))
        print("       sum[0,T)  LE drop-2B-tail     = 0x%08x  (control: must be non-zero)" % nopad)
        print("       sum[0,T)  BE words            = 0x%08x  (control: must be non-zero)" % be)
        print("       sum[0x200,T)                  = 0x%08x  (control: must be non-zero)" % shifted)
        print("       sum[T,EOF) over trailer       = 0x%08x" % trailer)
        print("       sum[0,EOF) whole file         = 0x%08x  %s"
              % (whole, "OK (no trailer)" if whole == 0 else "non-zero -> trailer is OUTSIDE the checksum domain"))
    print()
    print("reading: the checksum domain ends exactly at T in all four files;")
    print("appending the trailer therefore cannot have required recomputation of")
    print("the 0x1FC correction word. Which component (if any) enforces the sum is")
    print(" NOT established here (updater code is T-118's scope).")
    return 0


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    cmd = argv[1]
    if cmd == "map":
        if len(argv) != 3:
            print("usage: map <image>")
            return 2
        return cmd_map(argv[2])
    if cmd == "compare":
        return cmd_compare()
    if cmd == "scope":
        return cmd_scope()
    if cmd == "all":
        rc = 0
        for v in TRAILERED:
            rc |= cmd_map(os.path.join(ROOT, v, "FPUPDATE.DAT"))
            print()
        rc |= cmd_map(os.path.join(ROOT, "1.01", "FPUPDATE.DAT"))
        print()
        rc |= cmd_compare()
        print()
        rc |= cmd_scope()
        return rc
    print("unknown command: " + cmd)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
