#!/usr/bin/env python3
"""
fpdiff.py -- deterministic, READ-ONLY cross-version differ for Fujifilm
X half (X-HF1) FPUPDATE.DAT container images.

Task: T-004 (research/version-diff/).  Companion to (not a replacement for)
scripts/firmware-format/fpupdate_inspect.py.

Hard constraints honoured here:
  * opens each image read-only with mmap(ACCESS_READ); never writes to, renames
    or deletes an input;
  * never executes, disassembles, decompresses or decrypts any byte;
  * every read is bounds-checked; out-of-range reads raise an error that names
    the file, offset and length instead of silently truncating;
  * no network, no third-party dependencies;
  * the only file this program can write is an optional --out report, and its
    parent directory must be research/version-diff/ or scripts/version-diff/
    of this repository (checked in check_out_path()).

Interpretation is kept separate from observation. Values printed are raw
observations or exact arithmetic identities; no semantic claim is made about
what any region "does".

Terminology
  same-offset comparison : byte i of A is compared with byte i of B. This is
                           the only comparison that is well defined when the
                           two files have different lengths.
  common_prefix          : longest L with A[0:L] == B[0:L].
  common_suffix_eof      : longest L with A[lenA-L:lenA] == B[lenB-L:lenB]
                           (right-aligned at end-of-file). For 1.01 this
                           compares payload against a trailer, so it is
                           reported but not used alone.
  common_suffix_content  : same but right-aligned at the header-field-0x10
                           content end (trailer excluded). This is the
                           meaningful payload-tail alignment.
  block                  : fixed-size cell of the same-offset grid, default
                           4096 B, chosen because it divides every validated
                           structure boundary (0x200, 0xA2C00, 0xA3D20,
                           0x7800000, 0xA00000) and is small enough to
                           localise a change inside a 120 MiB volume.
  fill block             : block whose bytes are all identical (0x00 or 0xFF
                           in practice). Counted separately everywhere,
                           because two erase-filled regions are trivially
                           "identical" and must not be read as shared content.

Commands (all take image paths; offsets/deltas may be hex with 0x or decimal)

  fpdiff.py manifest  <img> [<img> ...]
        size, SHA-256, header slots 0x10/0x14/0x18/0x1C/0x20/0x24/0x28/0x1FC,
        pointer-target check, HDR3 count, firstburn text, trailer presence.

  fpdiff.py regions   <img> [<img> ...]
        per-file validated structure map and the SHA-256 of each region.

  fpdiff.py diff      <A> <B> [--block N] [--top N] [--out PATH]
        common prefix/suffix, same-offset block classes, per-region aggregate,
        maximal changed runs, exact differing byte count.

  fpdiff.py anchors   <A> <B> [--min-run N] [--top N]
        long printable-ASCII runs present in both files; per-anchor
        (offsetA, offsetB, delta=offsetB-offsetA) and a delta histogram.
        Delta is computed from the offset of the shared 64-byte key, so it is
        independent of how far the printable run extends on either side.

  fpdiff.py mapblocks <A> <B> [--block N] [--top N]
        hash map of full blocks: shared unique blocks (fills excluded),
        delta histogram, piecewise-constant-shift runs, duplicate blocks per
        file. This is the primary H7 (re-layout vs regeneration) measurement.

  fpdiff.py shift     <A> <B> --delta D[,D...] [--block N] [--domain S:E]
        measure identical-block fraction when B is shifted by D relative to A.

Exit codes: 0 ok; 1 usage/IO; 2 a structural check failed (mismatched magic,
out-of-range pointer); 3 inconclusive (e.g. firstburn text not found).

Tested with CPython 3.14.6 on macOS (darwin 25.x). No third-party deps.
"""

from __future__ import annotations

import argparse
import hashlib
import mmap
import os
import re
import struct
import sys

# ---------------------------------------------------------------------------
# validated container constants (findings/confirmed.md items 1-4)
# ---------------------------------------------------------------------------
HEADER_LEN = 0x200
HDR1_OFF = 0xA2C00
HDR2_OFF = 0xA3C00
VOL_A_START = 0xA3D20
VOL_A_END = 0x78A3D20
VOL_B_START = 0x78A3D20
VOL_B_END = 0x82A3D20
FIRSTBURN_OFF = 0x82A3D20
TRAILER_LEN = 0x500
HDR3_REC_OFF = 0x20
HDR3_REC_LEN = 0x70

MAGIC_FILE = b"SUNP BURN FILE"
MAGIC_HDR1 = b"SUNP BURN HDR 1"
MAGIC_HDR2 = b"SUNP BURN HDR 2"
MAGIC_HDR3 = b"SUNP BURN HDR 3"
MAGIC_DRAM = b"DRAMPAR3V"

# (header slot, label, expected magic or None)
POINTERS = [
    (0x14, "HDR1", MAGIC_HDR1),
    (0x18, "HDR2", MAGIC_HDR2),
    (0x1C, "PTR_0x1C", None),
    (0x20, "firstburn", b"firstburn"),
    (0x24, "HDR3", MAGIC_HDR3),
    (0x28, "DRAMPAR3V", MAGIC_DRAM),
]

VERSION = "1.0.0"

DEFAULT_BLOCK = 4096
DEFAULT_COARSE = 1 << 20


# ---------------------------------------------------------------------------
# errors
# ---------------------------------------------------------------------------
class BoundsError(Exception):
    """A read was requested outside the mapped file."""


class StructuralError(Exception):
    """A validated-structure identity did not hold for this file."""


# ---------------------------------------------------------------------------
# image access
# ---------------------------------------------------------------------------
class Image:
    def __init__(self, path: str):
        self.path = path
        if not os.path.isfile(path):
            raise FileNotFoundError(path)
        self.size = os.path.getsize(path)
        self._fh = open(path, "rb")
        self.mm = mmap.mmap(self._fh.fileno(), 0, access=mmap.ACCESS_READ)
        self._sha = None

    def close(self) -> None:
        try:
            self.mm.close()
        finally:
            self._fh.close()

    def sha256(self) -> str:
        if self._sha is None:
            h = hashlib.sha256()
            step = 1 << 20
            for off in range(0, self.size, step):
                h.update(self.mm[off:min(off + step, self.size)])
            self._sha = h.hexdigest()
        return self._sha

    def u32(self, off: int) -> int:
        if off < 0 or off + 4 > self.size:
            raise BoundsError(
                f"{self.path}: u32 read at 0x{off:x} (+4) exceeds file size 0x{self.size:x}"
            )
        return struct.unpack_from("<I", self.mm, off)[0]

    def read(self, off: int, n: int, what: str = "read") -> bytes:
        if off < 0 or n < 0 or off + n > self.size:
            raise BoundsError(
                f"{self.path}: {what} at [0x{off:x},0x{off + n:x}) exceeds file size 0x{self.size:x}"
            )
        return self.mm[off:off + n]

    def region_sha256(self, start: int, end: int) -> str:
        h = hashlib.sha256()
        step = 1 << 20
        for off in range(start, end, step):
            h.update(self.mm[off:min(off + step, end)])
        return h.hexdigest()


# ---------------------------------------------------------------------------
# structure parsing (observation only, per validated map)
# ---------------------------------------------------------------------------
def first_nul(img: Image, off: int, cap: int = 0x1000) -> int:
    """Index of the first 0x00 at or after `off`, searching at most `cap` bytes."""
    end = min(off + cap, img.size)
    blk = img.mm[off:end]
    i = blk.find(b"\x00")
    if i < 0:
        raise StructuralError(f"{img.path}: no NUL terminator within 0x{cap:x} of 0x{off:x}")
    return off + i


def parse(img: Image) -> dict:
    """Read the container header and the validated structure offsets.

    Raises StructuralError if a pointer does not land on its expected magic.
    """
    d: dict = {"path": img.path, "size": img.size, "sha256": img.sha256()}
    magic = bytes(img.read(0, 16, "container magic"))
    d["magic"] = magic
    d["magic_ok"] = magic[:len(MAGIC_FILE)] == MAGIC_FILE
    if not d["magic_ok"]:
        raise StructuralError(f"{img.path}: container magic mismatch: {magic!r}")

    for slot, label, _ in POINTERS:
        d[label] = img.u32(slot)
    d["u1fc"] = img.u32(0x1FC)
    d["content_len"] = img.u32(0x10)

    # pointer targets
    for slot, label, want in POINTERS:
        off = d[label]
        if off >= img.size:
            raise StructuralError(
                f"{img.path}: header 0x{slot:x} -> 0x{off:x} outside file (size 0x{img.size:x})"
            )
        if want is not None:
            got = img.read(off, len(want), f"{label} magic")
            if got != want:
                raise StructuralError(
                    f"{img.path}: header 0x{slot:x} -> 0x{off:x} does not start {want!r}: {got!r}"
                )

    # HDR3
    hdr3 = d["HDR3"]
    d["hdr3_count"] = img.u32(hdr3 + 0x10)
    rec_start = hdr3 + HDR3_REC_OFF
    rec_end = rec_start + d["hdr3_count"] * HDR3_REC_LEN
    d["hdr3_rec_start"] = rec_start
    d["hdr3_rec_end"] = rec_end
    d["hdr3_stride_ok"] = rec_end == d["DRAMPAR3V"]
    d["hdr3_names"] = []
    for i in range(d["hdr3_count"]):
        raw = img.read(rec_start + i * HDR3_REC_LEN, 0x50, f"HDR3 record {i} name")
        name = raw.split(b"\x00", 1)[0].decode("ascii", "replace")
        d["hdr3_names"].append(name)

    # firstburn text block
    fb_end = first_nul(img, FIRSTBURN_OFF)
    d["firstburn_end"] = fb_end + 1
    d["firstburn_text"] = img.read(FIRSTBURN_OFF, fb_end - FIRSTBURN_OFF).decode(
        "ascii", "replace"
    )

    # content end / trailer
    cl = d["content_len"]
    d["trailer_present"] = cl + TRAILER_LEN == img.size
    d["trailer_start"] = cl if d["trailer_present"] else None
    d["content_end"] = cl
    if not d["trailer_present"] and cl != img.size:
        d["content_len_anomaly"] = f"0x{cl:x} != file size 0x{img.size:x} and no 0x500 trailer"

    if not d["hdr3_stride_ok"]:
        raise StructuralError(
            f"{img.path}: HDR3 stride identity fails: 0x{rec_end:x} != DRAMPAR3V 0x{d['DRAMPAR3V']:x}"
        )
    if d["firstburn_end"] > hdr3:
        raise StructuralError(f"{img.path}: firstburn block overlaps HDR3")
    if d["content_end"] > img.size:
        raise StructuralError(f"{img.path}: content length beyond EOF")
    return d


def regions(img: Image, d: dict | None = None) -> list[tuple[int, int, str]]:
    """Validated structure map as [(start, end, label)] in ascending order."""
    if d is None:
        d = parse(img)
    r: list[tuple[int, int, str]] = [
        (0x0, HEADER_LEN, "header"),
        (HEADER_LEN, HDR1_OFF, "loader"),
        (HDR1_OFF, HDR2_OFF, "HDR1"),
        (HDR2_OFF, VOL_A_START, "HDR2"),
        (VOL_A_START, VOL_A_END, "volumeA"),
        (VOL_B_START, VOL_B_END, "volumeB"),
        (FIRSTBURN_OFF, d["firstburn_end"], "firstburn"),
        (d["firstburn_end"], d["HDR3"], "payload(post-firstburn)"),
        (d["HDR3"], d["DRAMPAR3V"], "HDR3"),
        (d["DRAMPAR3V"], d["content_end"], "DRAMPAR3V"),
    ]
    if d["trailer_present"]:
        r.append((d["content_end"], img.size, "trailer"))
    # ascending, contiguous, end-exclusive, covers [0, size)
    assert r[0][0] == 0 and r[-1][1] == img.size, r
    for (s1, e1, _), (s2, _, _) in zip(r, r[1:]):
        assert e1 == s2, (hex(e1), hex(s2))
    return r


def region_of(regs: list[tuple[int, int, str]], off: int) -> str:
    for s, e, name in regs:
        if s <= off < e:
            return name
    return "OUTSIDE"


# ---------------------------------------------------------------------------
# same-offset block comparison
# ---------------------------------------------------------------------------
def classify_block(a_bytes: bytes, b_bytes: bytes) -> str:
    if a_bytes == b_bytes:
        return "same"
    return "diff"


def differing_bytes(sa: bytes, sb: bytes) -> int:
    """Exact count of byte positions where sa != sb (C-speed, no Python loop)."""
    if len(sa) != len(sb):
        raise ValueError("length mismatch")
    x = int.from_bytes(sa, "big") ^ int.from_bytes(sb, "big")
    return len(sa) - x.to_bytes(len(sa), "big").count(0)


def common_prefix(a: mmap.mmap, b: mmap.mmap, step: int = 1 << 20) -> int:
    n = min(len(a), len(b))
    off = 0
    while off < n:
        ln = min(step, n - off)
        sa = a[off:off + ln]
        sb = b[off:off + ln]
        if sa == sb:
            off += ln
            continue
        lo, hi = 0, ln
        while lo < hi:  # largest k with sa[:k] == sb[:k]
            mid = (lo + hi + 1) // 2
            if sa[:mid] == sb[:mid]:
                lo = mid
            else:
                hi = mid - 1
        return off + lo
    return n


def common_suffix(a, b, la: int | None = None, lb: int | None = None,
                  step: int = 1 << 20) -> int:
    """Longest L with a[la-L:la] == b[lb-L:lb]; la/lb default to the buffers'
    full lengths. Takes arbitrary buffers (bytes, mmap); no memoryview is
    created, so the mmap can be closed afterwards."""
    la = len(a) if la is None else la
    lb = len(b) if lb is None else lb
    n = min(la, lb)
    off = 0
    while off < n:
        ln = min(step, n - off)
        sa = a[la - off - ln:la - off]
        sb = b[lb - off - ln:lb - off]
        if sa == sb:
            off += ln
            continue
        lo, hi = 0, ln
        while lo < hi:  # largest k with sa[ln-k:] == sb[ln-k:]
            mid = (lo + hi + 1) // 2
            if sa[ln - mid:] == sb[ln - mid:]:
                lo = mid
            else:
                hi = mid - 1
        return off + lo
    return n


def block_scan(a: Image, b: Image, blk: int, lo: int, hi: int):
    """Yield (offset, length, class, differing_bytes) over [lo, hi)."""
    off = lo
    while off < hi:
        ln = min(blk, hi - off)
        sa = a.mm[off:off + ln]
        sb = b.mm[off:off + ln]
        if sa == sb:
            yield off, ln, "same", 0
        else:
            yield off, ln, "diff", differing_bytes(sa, sb)
        off += ln


def is_fill(blk: bytes) -> bool:
    return len(blk) > 0 and blk == blk[0:1] * len(blk)


# ---------------------------------------------------------------------------
# output helpers
# ---------------------------------------------------------------------------
def hx(x: int) -> str:
    return f"0x{x:X}"


def print_table(rows: list[list[str]], header: list[str], out=sys.stdout) -> None:
    widths = [len(h) for h in header]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))
    line = "  ".join(h.ljust(widths[i]) for i, h in enumerate(header))
    print(line, file=out)
    print("  ".join("-" * w for w in widths), file=out)
    for row in rows:
        print("  ".join(c.ljust(widths[i]) for i, c in enumerate(row)), file=out)


def check_out_path(path: str) -> str:
    """Allow writes only inside this repository's T-004 output roots."""
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(os.path.dirname(here))  # repo root
    allowed = [
        os.path.join(root, "research", "version-diff"),
        os.path.join(root, "scripts", "version-diff"),
    ]
    ap = os.path.abspath(path)
    if not any(os.path.commonpath([ap, d]) == d for d in allowed):
        raise SystemExit(
            f"refusing to write {path!r}: --out must be under one of {allowed}"
        )
    return ap


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------
def cmd_manifest(args) -> int:
    rows = []
    for p in args.images:
        img = Image(p)
        try:
            d = parse(img)
        finally:
            img.close()
        rows.append([
            p,
            f"{d['size']:,}",
            d["sha256"][:16] + "...",
            hx(d["content_len"]),
            hx(d["PTR_0x1C"]),
            hx(d["HDR3"]),
            hx(d["DRAMPAR3V"]),
            str(d["hdr3_count"]),
            "yes" if d["trailer_present"] else "no",
        ])
    print_table(
        rows,
        ["path", "bytes", "sha256", "0x10", "0x1C", "0x24 HDR3", "0x28 DRAM", "HDR3 n", "trailer"],
    )
    print()
    for p in args.images:
        img = Image(p)
        try:
            d = parse(img)
            print(f"{p}")
            print(f"  sha256            {d['sha256']}")
            print(f"  size              {d['size']:,} ({hx(d['size'])})")
            for slot, label, _ in POINTERS:
                print(f"  header 0x{slot:02X}      -> {hx(d[label])}  ({label})")
            print(f"  header 0x10       {hx(d['content_len'])}  (content end)")
            print(f"  header 0x1FC      {hx(d['u1fc'])}")
            print(f"  HDR3 count        {d['hdr3_count']}  stride identity "
                  f"{'PASS' if d['hdr3_stride_ok'] else 'FAIL'}")
            print(f"  HDR3 rec range    [{hx(d['hdr3_rec_start'])},{hx(d['hdr3_rec_end'])})")
            print(f"  firstburn text    {d['firstburn_text']!r}")
            print(f"  trailer           "
                  f"{'yes at ' + hx(d['trailer_start']) + f' len 0x{TRAILER_LEN:X}' if d['trailer_present'] else 'absent'}")
            if "content_len_anomaly" in d:
                print(f"  !! anomaly        {d['content_len_anomaly']}")
        finally:
            img.close()
        print()
    return 0


def cmd_regions(args) -> int:
    for p in args.images:
        img = Image(p)
        try:
            d = parse(img)
            regs = regions(img, d)
            print(f"{p}  ({d['sha256']})")
            rows = []
            for s, e, name in regs:
                rows.append([
                    name,
                    hx(s),
                    hx(e),
                    f"0x{e - s:X}",
                    f"{e - s:,}",
                    img.region_sha256(s, e),
                ])
            print_table(rows, ["region", "start", "end", "len hex", "len dec", "sha256"])
        finally:
            img.close()
        print()
    return 0


def cmd_diff(args) -> int:
    a = Image(args.a)
    b = Image(args.b)
    out = open(args.out, "w") if args.out else sys.stdout
    try:
        da, db = parse(a), parse(b)
        blk = args.block
        minlen = min(a.size, b.size)
        # content-end alignment ignores the trailer on purpose
        ca, cb = da["content_end"], db["content_end"]

        prefix = common_prefix(a.mm, b.mm)
        suff_eof = common_suffix(a.mm, b.mm)
        # *content* suffix: compare tails of the trailer-free regions
        suff_content = common_suffix(a.mm, b.mm, ca, cb)

        print(f"# fpdiff {VERSION}  (read-only)", file=out)
        print(f"pair {da['path']}  ->  {db['path']}", file=out)
        print(f"  sizes A/B                 {a.size:,} / {b.size:,}  "
              f"({hx(a.size)} / {hx(b.size)})  delta {b.size - a.size:+,}", file=out)
        print(f"  min length                {minlen:,} ({hx(minlen)})", file=out)
        print(f"  common_prefix             {prefix:,} ({hx(prefix)})", file=out)
        print(f"  common_suffix_eof         {suff_eof:,} ({hx(suff_eof)})  [right-aligned at EOF]", file=out)
        print(f"  common_suffix_content     {suff_content:,} ({hx(suff_content)})  "
              f"[right-aligned at field-0x10 content end {hx(ca)} / {hx(cb)}]", file=out)

        # same-offset block classes over [0, minlen)
        classes = {"same": 0, "diff": 0}
        diff_bytes = 0
        fill_same = 0
        fill_same_bytes = 0
        runs: list[tuple[int, int]] = []
        cur = None
        for off_, ln, cls, nd in block_scan(a, b, blk, 0, minlen):
            classes[cls] += 1
            if cls == "diff":
                diff_bytes += nd
                if cur and cur[1] == off_:
                    cur = (cur[0], off_ + ln)
                else:
                    if cur:
                        runs.append(cur)
                    cur = (off_, off_ + ln)
            else:
                blkbytes = a.mm[off_:off_ + ln]
                if is_fill(blkbytes):
                    fill_same += 1
                    fill_same_bytes += ln
        if cur:
            runs.append(cur)

        analysed = classes["same"] + classes["diff"]
        print(f"  blocks of {blk} B           {analysed}  "
              f"(same {classes['same']}, diff {classes['diff']}; "
              f"{fill_same} of the same-blocks are constant fill)", file=out)
        print(f"  differing bytes [0,min)   {diff_bytes:,} "
              f"({100.0 * diff_bytes / minlen:.2f}% of min length)", file=out)
        print(f"  identical bytes [0,min)   {minlen - diff_bytes:,} "
              f"({100.0 * (minlen - diff_bytes) / minlen:.2f}%), of which "
              f"{fill_same_bytes:,} are constant-fill blocks; "
              f"non-fill identical {minlen - diff_bytes - fill_same_bytes:,} "
              f"({100.0 * (minlen - diff_bytes - fill_same_bytes) / minlen:.2f}%)", file=out)
        tail_a = max(0, a.size - minlen)
        tail_b = max(0, b.size - minlen)
        print(f"  length-only tail          A {tail_a:,} B {tail_b:,} "
              f"(byte offsets [{hx(minlen)},{hx(a.size)}) / [{hx(minlen)},{hx(b.size)}))", file=out)

        # per-file region aggregate
        for tag, img, dd in (("A", a, da), ("B", b, db)):
            print(f"\n  region aggregate for {tag} (blocks attributed by {tag}'s own map;"
                  f" compared at the same absolute offsets)", file=out)
            regs = regions(img, dd)
            rows = []
            for s, e, name in regs:
                hi = min(e, minlen)
                if hi <= s:
                    rows.append([name, hx(s), hx(e), "0", "-", "-", "-"])
                    continue
                n_same = n_diff = 0
                for off_, ln, cls, nd in block_scan(a, b, blk, s, hi):
                    if cls == "same":
                        n_same += 1
                    else:
                        n_diff += 1
                tot = n_same + n_diff
                rows.append([
                    name, hx(s), hx(e), str(tot),
                    str(n_same), str(n_diff),
                    f"{100.0 * n_diff / tot:.1f}%" if tot else "-",
                ])
            print_table(rows, ["region", "start", "end", "blocks", "same", "diff", "%diff"], out)

        # changed runs
        print(f"\n  changed runs at {blk} B granularity: {len(runs)}", file=out)
        regs_a = regions(a, da)
        regs_b = regions(b, db)
        def label(run_start: int, run_end: int, regs) -> str:
            # dominant region over the run
            tally: dict[str, int] = {}
            o = run_start
            while o < run_end:
                nxt = min(run_end, o + blk)
                nm = region_of(regs, o)
                tally[nm] = tally.get(nm, 0) + (nxt - o)
                o = nxt
            return max(tally.items(), key=lambda kv: kv[1])[0]
        runs_sorted = sorted(runs, key=lambda r: (-(r[1] - r[0]), r[0]))
        nshow = args.top if args.top else len(runs_sorted)
        rows = []
        for s, e in runs_sorted[:nshow]:
            rows.append([
                hx(s), hx(e), f"0x{e - s:X}", f"{e - s:,}",
                label(s, e, regs_a), label(s, e, regs_b),
            ])
        print_table(rows, ["start", "end", "len", "len dec", "region in A",
                           "region in B"], out)
        if nshow < len(runs_sorted):
            print(f"  ... {len(runs_sorted) - nshow} further runs not shown "
                  f"(use --top 0 for all)", file=out)
        # coarse 1 MiB identity count (supersedes T-001 section 7.3 numbers)
        blocks_1m = minlen // DEFAULT_COARSE
        if blocks_1m:
            ident = 0
            ident_nonfill = 0
            for i in range(blocks_1m):
                o = i * DEFAULT_COARSE
                sa = a.mm[o:o + DEFAULT_COARSE]
                if sa == b.mm[o:o + DEFAULT_COARSE]:
                    ident += 1
                    if not is_fill(sa):
                        ident_nonfill += 1
            print(f"\n  coarse: {ident}/{blocks_1m} full 1 MiB blocks identical at same offset "
                  f"({ident_nonfill} of them non-fill) ", file=out)
    finally:
        if out is not sys.stdout:
            out.close()
        a.close()
        b.close()
    return 0


ASCII_RUN = re.compile(rb"[\x20-\x7e]{32,}")


def cmd_anchors(args) -> int:
    a = Image(args.a)
    b = Image(args.b)
    try:
        def runs(img: Image) -> dict[bytes, int]:
            table: dict[bytes, int] = {}
            amb = 0
            for m in ASCII_RUN.finditer(img.mm):
                ln = m.end() - m.start()
                if ln < args.min_run:
                    continue
                key = hashlib.sha256(bytes(img.mm[m.start():m.start() + 64])).digest()
                if key in table:
                    amb += 1
                    table[key] = -1  # ambiguous inside this file
                else:
                    table[key] = m.start()
            amb_keys = sum(1 for v in table.values() if v < 0)
            return {k: v for k, v in table.items() if v >= 0}, amb_keys

        ta, amba = runs(a)
        tb, ambb = runs(b)
        print(f"# fpdiff {VERSION}  (read-only)")
        print(f"printable runs >= {args.min_run} B used as anchors: "
              f"A {len(ta)} unique keys ({amba} ambiguous), "
              f"B {len(tb)} unique keys ({ambb} ambiguous)")
        shared = sorted(set(ta) & set(tb))
        deltas: dict[int, list[tuple[int, int, bytes]]] = {}
        for k in shared:
            oa, ob = ta[k], tb[k]
            deltas.setdefault(ob - oa, []).append((oa, ob, k))
        total = sum(len(v) for v in deltas.values())
        print(f"shared anchors: {total}")
        print("\ndelta histogram (offsetB - offsetA), most frequent first:")
        rows = []
        for dlt, items in sorted(deltas.items(), key=lambda kv: (-len(kv[1]), kv[0])):
            rows.append([f"{dlt:+#x}", f"{dlt:+d}", str(len(items)),
                         hx(items[0][0]), hx(items[0][1])])
        print_table(rows, ["delta", "delta dec", "anchors", "first offA", "first offB"])
        print("\nexample anchors per delta (first 4 each, 48-byte preview):")
        for dlt, items in sorted(deltas.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:args.top]:
            print(f"  delta {dlt:+#x}: {len(items)} anchors")
            for oa, ob, k in sorted(items)[:4]:
                prev = bytes(a.mm[oa:oa + 48]).decode("ascii", "replace")
                print(f"    A {hx(oa)}  B {hx(ob)}  {prev!r}")
    finally:
        a.close()
        b.close()
    return 0


def block_digest_table(img: Image, blk: int, lo: int = 0, hi: int | None = None):
    """{sha256(block): offset} for full blocks in [lo,hi); first occurrence wins,
    duplicates recorded as -1.  Fill blocks are tagged separately."""
    hi = img.size if hi is None else hi
    table: dict[bytes, int] = {}
    dups = 0
    fills = 0
    n = 0
    off = lo
    while off + blk <= hi:
        s = img.mm[off:off + blk]
        n += 1
        if is_fill(s):
            fills += 1
            off += blk
            continue
        k = hashlib.sha256(s).digest()
        if k in table:
            dups += 1
            table[k] = -1
        else:
            table[k] = off
        off += blk
    return table, n, dups, fills


def cmd_mapblocks(args) -> int:
    a = Image(args.a)
    b = Image(args.b)
    try:
        blk = args.block
        ta, na, dupa, filla = block_digest_table(a, blk)
        tb, nb, dupb, fillb = block_digest_table(b, blk)
        print(f"# fpdiff {VERSION}  (read-only)")
        print(f"block size {blk} B")
        print(f"A: {na} full blocks, {filla} fill, {dupa} duplicate-of-earlier")
        print(f"B: {nb} full blocks, {fillb} fill, {dupb} duplicate-of-earlier")
        ua = {k: v for k, v in ta.items() if v >= 0}
        ub = {k: v for k, v in tb.items() if v >= 0}
        shared = sorted(set(ua) & set(ub))
        print(f"unique non-fill blocks: A {len(ua)}, B {len(ub)}, shared {len(shared)}")
        print(f"shared content bytes ~ {len(shared) * blk:,} "
              f"({100.0 * len(shared) * blk / min(a.size, b.size):.2f}% of smaller file)")
        pairs = sorted((ua[k], ub[k]) for k in shared)
        deltas: dict[int, list[tuple[int, int]]] = {}
        for oa, ob in pairs:
            deltas.setdefault(ob - oa, []).append((oa, ob))
        rows = []
        for dlt, items in sorted(deltas.items(), key=lambda kv: (-len(kv[1]), kv[0])):
            rows.append([f"{dlt:+#x}", f"{dlt:+d}", str(len(items)),
                         f"{len(items) * blk:,}"])
        print("\ndelta histogram over shared unique blocks (offsetB - offsetA):")
        print_table(rows, ["delta", "delta dec", "blocks", "bytes"])
        # extent of each delta group in both files
        print(f"\ndelta group extents (top {args.top}):")
        rows = []
        for dlt, items in sorted(deltas.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:args.top]:
            oas = [i[0] for i in items]
            obs = [i[1] for i in items]
            rows.append([f"{dlt:+#x}", str(len(items)),
                         hx(min(oas)), hx(max(oas) + blk),
                         hx(min(obs)), hx(max(obs) + blk)])
        print_table(rows, ["delta", "blocks", "A min", "A max", "B min", "B max"])
        # movement-invariant content accounting
        identical_in_place = len(deltas.get(0, []))
        moved = len(shared) - identical_in_place
        a_only = len(ua) - len(shared)
        b_only = len(ub) - len(shared)
        total_a = len(ua)
        print("\ncontent accounting (movement-invariant: 4 KiB block identity, "
              "unique non-fill blocks):")
        rows = [
            ["identical at same offset", str(identical_in_place),
             f"{identical_in_place * blk:,}"],
            ["identical, moved by a constant delta", str(moved), f"{moved * blk:,}"],
            ["present in A only (changed or removed)", str(a_only), f"{a_only * blk:,}"],
            ["present in B only (new or changed)", str(b_only), f"{b_only * blk:,}"],
        ]
        print_table(rows, ["class", "blocks", "bytes"])
        print(f"  {len(shared)}/{total_a} unique non-fill blocks of A "
              f"({100.0 * len(shared) / total_a:.1f}%) occur somewhere in B; "
              f"{100.0 * moved / len(shared):.1f}% of those are moved, not in place")
        # per-region breakdown of A (uses the validated map of A)
        da = parse(a)
        regs = regions(a, da)
        match: dict[int, int | None] = {}
        for k in ua:
            match[ua[k]] = (ub[k] - ua[k]) if k in ub else None
        print("\nA's unique non-fill blocks by validated region "
              "(movement-invariant block identity):")
        rows = []
        for s0, e0, name in regs:
            tot = inplace = mv = only = 0
            for off_, dlt in match.items():
                if s0 <= off_ < e0:
                    tot += 1
                    if dlt is None:
                        only += 1
                    elif dlt == 0:
                        inplace += 1
                    else:
                        mv += 1
            if tot == 0:
                rows.append([name, hx(s0), "0", "-", "-", "-", "-"])
                continue
            rows.append([name, hx(s0), str(tot), str(inplace), str(mv), str(only),
                         f"{100.0 * (inplace + mv) / tot:.1f}%"])
        print_table(rows, ["region", "start", "blocks", "in place", "moved",
                           "A only", "%content found in B"])
        # piecewise-constant runs: consecutive A offsets with same delta
        print(f"\ncontiguous runs of shared blocks with a constant delta "
              f"(top {args.top} by byte length):")
        all_runs = []
        cur = None
        for oa, ob in pairs:
            dlt = ob - oa
            if cur and cur["delta"] == dlt and cur["a_end"] == oa:
                cur["a_end"] = oa + blk
                cur["n"] += 1
            else:
                if cur:
                    all_runs.append(cur)
                cur = {"delta": dlt, "a_start": oa, "a_end": oa + blk,
                       "b_start": ob, "n": 1}
        if cur:
            all_runs.append(cur)
        all_runs.sort(key=lambda r: (-r["n"], r["a_start"]))
        rows = []
        for r in all_runs[:args.top]:
            rows.append([f"{r['delta']:+#x}", hx(r["a_start"]), hx(r["a_end"]),
                         hx(r["b_start"]), str(r["n"]), f"{r['n'] * blk:,}"])
        print_table(rows, ["delta", "A start", "A end", "B start", "blocks", "bytes"])
    finally:
        a.close()
        b.close()
    return 0


def cmd_shift(args) -> int:
    a = Image(args.a)
    b = Image(args.b)
    try:
        blk = args.block
        if args.domain:
            s, e = args.domain.split(":")
            lo, hi = int(s, 0), int(e, 0)
        else:
            lo, hi = 0x200, min(a.size, b.size)
        if hi > min(a.size, b.size):
            raise SystemExit(f"domain end 0x{hi:x} beyond min file size 0x{min(a.size, b.size):x}")
        print(f"# fpdiff {VERSION}  (read-only)")
        print(f"A {a.path}  B {b.path}")
        print(f"domain [0x{lo:x},0x{hi:x}) = {hi - lo:,} B, block {blk} B")
        rows = []
        for dlt in args.delta:
            n_same = n_diff = n_oor = 0
            same_bytes = 0
            fill_bytes = 0
            off = lo
            while off < hi:
                ln = min(blk, hi - off)
                bo = off + dlt
                if bo < 0 or bo + ln > b.size:
                    n_oor += 1
                else:
                    sa = a.mm[off:off + ln]
                    sb = b.mm[bo:bo + ln]
                    if sa == sb:
                        n_same += 1
                        same_bytes += ln
                        if is_fill(sa):
                            fill_bytes += ln
                    else:
                        n_diff += 1
                off += ln
            tot = n_same + n_diff
            rows.append([f"{dlt:+#x}", str(n_same), str(n_diff), str(n_oor),
                         f"{100.0 * same_bytes / (hi - lo):.2f}%",
                         f"{100.0 * (same_bytes - fill_bytes) / (hi - lo):.2f}%"])
        print_table(rows, ["delta", "same blk", "diff blk", "out-of-range",
                           "identical bytes", "of which non-fill"])
    finally:
        a.close()
        b.close()
    return 0


def cmd_regiondiff(args) -> int:
    """Compare the same *named* structure in two files at relative offsets.

    Unlike `diff`, this aligns by structure, not by absolute offset, so it
    isolates metadata changes (header slots, trailer fields, HDR3 records)
    from the bulk offsets that move between versions.
    """
    a = Image(args.a)
    b = Image(args.b)
    try:
        da, db = parse(a), parse(b)
        ra = {name: (s, e) for s, e, name in regions(a, da)}
        rb = {name: (s, e) for s, e, name in regions(b, db)}
        for name in args.regions:
            if name not in ra or name not in rb:
                print(f"{name}: absent in at least one file "
                      f"(A {'yes' if name in ra else 'no'}, B {'yes' if name in rb else 'no'})")
                continue
            sa, ea = ra[name]
            sb, eb = rb[name]
            la, lb = ea - sa, eb - sb
            n = min(la, lb)
            print(f"# fpdiff {VERSION}  (read-only)")
            print(f"region {name}: A [0x{sa:x},0x{ea:x}) len 0x{la:x}; "
                  f"B [0x{sb:x},0x{eb:x}) len 0x{lb:x}")
            if la != lb:
                print(f"  LENGTH DIFFERS by {lb - la:+d} bytes; comparing first 0x{n:x}")
            # differing byte runs at 1-byte resolution, coalesced
            runs = []
            cur = None
            off = 0
            while off < n:
                ln = min(1 << 20, n - off)
                x = int.from_bytes(a.mm[sa + off:sa + off + ln], "big") ^ \
                    int.from_bytes(b.mm[sb + off:sb + off + ln], "big")
                xb = x.to_bytes(ln, "big")
                i = 0
                while i < ln:
                    if xb[i]:
                        j = i
                        while j < ln and xb[j]:
                            j += 1
                        if cur and cur[1] == off + i:
                            cur = (cur[0], off + j)
                        else:
                            if cur:
                                runs.append(cur)
                            cur = (off + i, off + j)
                        i = j
                    else:
                        i += 1
                off += ln
            if cur:
                runs.append(cur)
            ndiff = sum(e - s for s, e in runs)
            print(f"  differing bytes: {ndiff:,} of {n:,} ({100.0 * ndiff / n:.2f}%), "
                  f"{len(runs)} contiguous run(s)")
            if args.top:
                for s_, e_ in sorted(runs, key=lambda r: (-(r[1] - r[0]), r[0]))[:args.top]:
                    print(f"    rel [0x{s_:x},0x{e_:x}) len 0x{e_ - s_:x}  "
                          f"A abs 0x{sa + s_:x}  B abs 0x{sb + s_:x}")
                    if args.hexdump:
                        print(f"      A {a.mm[sa + s_:sa + e_][:24].hex()}")
                        print(f"      B {b.mm[sb + s_:sb + e_][:24].hex()}")
    finally:
        a.close()
        b.close()
    return 0


# ---------------------------------------------------------------------------
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("manifest")
    p.add_argument("images", nargs="+")
    p.set_defaults(func=cmd_manifest)

    p = sub.add_parser("regions")
    p.add_argument("images", nargs="+")
    p.set_defaults(func=cmd_regions)

    p = sub.add_parser("diff")
    p.add_argument("a")
    p.add_argument("b")
    p.add_argument("--block", type=lambda s: int(s, 0), default=DEFAULT_BLOCK)
    p.add_argument("--top", type=int, default=25,
                   help="number of changed runs shown (0 = all)")
    p.add_argument("--out", type=str, default=None)
    p.set_defaults(func=cmd_diff)

    p = sub.add_parser("regiondiff")
    p.add_argument("a")
    p.add_argument("b")
    p.add_argument("--regions", nargs="+", default=["header", "firstburn", "HDR3",
                                                     "DRAMPAR3V", "trailer"])
    p.add_argument("--top", type=int, default=12)
    p.add_argument("--hexdump", action="store_true")
    p.set_defaults(func=cmd_regiondiff)

    p = sub.add_parser("anchors")
    p.add_argument("a")
    p.add_argument("b")
    p.add_argument("--min-run", type=int, default=64)
    p.add_argument("--top", type=int, default=8)
    p.set_defaults(func=cmd_anchors)

    p = sub.add_parser("mapblocks")
    p.add_argument("a")
    p.add_argument("b")
    p.add_argument("--block", type=lambda s: int(s, 0), default=DEFAULT_BLOCK)
    p.add_argument("--top", type=int, default=15)
    p.set_defaults(func=cmd_mapblocks)

    p = sub.add_parser("shift")
    p.add_argument("a")
    p.add_argument("b")
    p.add_argument("--delta", type=lambda s: [int(x, 0) for x in s.split(",")],
                   required=True)
    p.add_argument("--block", type=lambda s: int(s, 0), default=DEFAULT_BLOCK)
    p.add_argument("--domain", type=str, default=None)
    p.set_defaults(func=cmd_shift)

    ap.add_argument("--version", action="version", version=f"fpdiff {VERSION}")
    args = ap.parse_args(argv)
    if getattr(args, "out", None):
        args.out = check_out_path(args.out)
    try:
        return args.func(args)
    except BoundsError as e:
        print(f"BOUNDS ERROR: {e}", file=sys.stderr)
        return 2
    except StructuralError as e:
        print(f"STRUCTURAL FAIL: {e}", file=sys.stderr)
        return 2
    except (FileNotFoundError, IsADirectoryError) as e:
        print(f"IO ERROR: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
