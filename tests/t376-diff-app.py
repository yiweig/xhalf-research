#!/usr/bin/env python3
"""T-376 - deterministic, read-only cross-version differ for the X half APP image.

Purpose
-------
The T-004 `scripts/version-diff/fpdiff.py` compares container regions byte-for-byte
at the same absolute file offset.  The APP image, however, is re-linked between
releases: a function that is byte-identical apart from a relocated literal word
sits at a *different* APP-relative offset.  This tool adds the missing layer:

  * container-part split (the 11-part T-339 tiling) for a set of images;
  * an APP-relative alignment that finds, per 64 KiB block of image B, the
    constant layout delta `B_off - A_off` that maximises byte equality, then
    scores 4 KiB blocks at that delta;
  * a meaningful-string diff (new / removed strings, with their APP offsets);
  * a string locator that also reports the APP code address referencing a
    string by absolute address (used by the T-376 cross-check).

Every observation is printed with an exact end-exclusive range.  VAs use the
repository's PROVISIONAL image-local mapping VA = 0x40000000 + APP_offset; no
physical-address claim is made here.

Hard constraints
----------------
  * opens inputs read-only, never writes to firmware/original/ or anywhere else;
  * never extracts a component: APP bytes are read from the container in place;
  * never executes or disassembles bytes (the string locator only reads bytes);
  * stdlib only;
  * deterministic (fixed constants; fixed-seed gear table for content-defined
    chunking).

Limitations stated up front
---------------------------
  * The delta field assumes a piecewise-constant layout shift.  A block that was
    permuted rather than shifted, or that contains an insertion inside it, is
    scored low by design and is reported as "changed/unmapped" -- it is a
    candidate region, not a proof of semantic change.
  * Equality is measured at the chosen delta; relocated immediate constants
    (BL targets, literal-pool addresses) are counted as changed bytes even when
    the surrounding source is unchanged.  Plausible source-identical code
    therefore scores ~0.85-0.95, not 1.0.
  * No claim is made that a changed range implements a release-note item.

Usage
-----
  python3 tests/t376-diff-app.py parts 1.20 1.30 2.00
  python3 tests/t376-diff-app.py appmap 1.20 1.30 [--regions N]
  python3 tests/t376-diff-app.py strdiff 1.20 1.30
  python3 tests/t376-diff-app.py findstr 1.30 "FilmFilterSubLcdDrawer"
  python3 tests/t376-diff-app.py mapva 1.30 2.00 0x4041C884 0x405621D4
"""
from __future__ import annotations

import argparse
import bisect
import hashlib
import os
import random
import struct
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VA_BASE = 0x40000000
MAX_FILE = 512 * 1024 * 1024  # refuse implausible inputs, fail closed
BLOCK = 0x10000


def image_path(version: str) -> str:
    return os.path.join(REPO, "firmware", "original", version, "FPUPDATE.DAT")


def read_at(path: str, offset: int, length: int) -> bytes:
    if offset < 0 or length < 0:
        raise ValueError(f"negative range [{offset},{offset+length})")
    with open(path, "rb") as f:
        size = os.fstat(f.fileno()).st_size
        if offset + length > size:
            raise ValueError(
                f"{path}: range [{offset:#x},{offset+length:#x}) exceeds size {size:#x}"
            )
        f.seek(offset)
        data = f.read(length)
    if len(data) != length:
        raise ValueError(f"{path}: short read at {offset:#x}")
    return data


class Image:
    """A read-only FPUPDATE.DAT container with validated header pointers."""

    def __init__(self, version: str):
        self.version = version
        self.path = image_path(version)
        if not os.path.isfile(self.path):
            raise FileNotFoundError(self.path)
        self.size = os.path.getsize(self.path)
        if self.size > MAX_FILE:
            raise ValueError(f"{self.path}: implausible size {self.size}")
        h = read_at(self.path, 0, 0x200)
        if h[:15] != b"SUNP BURN FILE\0":
            raise ValueError(f"{self.path}: missing SUNP BURN FILE magic")
        (self.content_len, self.hdr1, self.hdr2, self.app, self.firstburn,
         self.hdr3, self.drampar) = struct.unpack("<7I", h[0x10:0x2C])
        for name, off in (
            ("HDR1", self.hdr1), ("HDR2", self.hdr2), ("APP", self.app),
            ("firstburn", self.firstburn), ("HDR3", self.hdr3),
            ("DRAMPAR3V", self.drampar),
        ):
            if off >= self.size:
                raise ValueError(f"{self.path}: {name} pointer {off:#x} beyond EOF")
        hdr3 = read_at(self.path, self.hdr3, 0x20)
        if hdr3[:15] != b"SUNP BURN HDR 3":
            raise ValueError(f"{self.path}: HDR3 magic mismatch")
        self.hdr3_count = struct.unpack_from("<I", hdr3, 0x10)[0]
        if self.hdr3 + 0x20 + self.hdr3_count * 0x70 != self.drampar:
            raise ValueError(f"{self.path}: HDR3 count/DRAMPAR3V identity broken")
        self.app_len = self.hdr3 - self.app
        if self.app_len <= 0:
            raise ValueError(f"{self.path}: non-positive APP length")

    def sha256(self) -> str:
        h = hashlib.sha256()
        with open(self.path, "rb") as f:
            while True:
                chunk = f.read(1 << 20)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()

    def app_bytes(self) -> bytes:
        return read_at(self.path, self.app, self.app_len)


# ---------------------------------------------------------------------------
# Container-part split (T-339 11-part tiling, generalised)
# ---------------------------------------------------------------------------
def parts(img: Image):
    return [
        ("P0_header", 0, 0x200),
        ("P1_updater", 0x200, img.hdr1),
        ("P2_hdr1", img.hdr1, img.hdr2),
        ("P3_hdr2", img.hdr2, 0xA3D20),
        ("P4_volumeA", 0xA3D20, 0x78A3D20),
        ("P5_volumeB", 0x78A3D20, 0x82A3D20),
        ("P6_linux_raw", 0x82A3D20, img.app),
        ("P7_app", img.app, img.hdr3),
        ("P8_hdr3", img.hdr3, img.drampar),
        ("P9_drampar", img.drampar, img.content_len),
        ("P10_trailer", img.content_len, img.size),
    ]


def sha256_range(path: str, start: int, end: int) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        f.seek(start)
        left = end - start
        while left:
            chunk = f.read(min(1 << 20, left))
            if not chunk:
                raise ValueError(f"short read in [{start:#x},{end:#x})")
            h.update(chunk)
            left -= len(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Content-defined chunking (fixed-seed gear table) + delta field
# ---------------------------------------------------------------------------
_GEAR_RNG = random.Random(1234)
GEAR = [_GEAR_RNG.getrandbits(32) for _ in range(256)]


def cdc_chunks(data: bytes, min_len: int = 64, avg_bits: int = 8, max_len: int = 4096):
    mask = (1 << avg_bits) - 1
    out = []
    i, n = 0, len(data)
    while i < n:
        h = 0
        j = i
        end = min(n, i + max_len)
        while j < end:
            h = ((h << 1) + GEAR[data[j]]) & 0xFFFFFFFF
            j += 1
            if j - i >= min_len and (h & mask) == 0:
                break
        out.append((i, j))
        i = j
    return out


def cdc_runs(a: bytes, b: bytes):
    """Long identical-content runs, possibly relocated (CDC boundaries)."""
    ca = cdc_chunks(a)
    cb = cdc_chunks(b)
    ha = [hashlib.sha256(a[s:e]).digest() for s, e in ca]
    hb = [hashlib.sha256(b[s:e]).digest() for s, e in cb]
    index = {}
    for k, (s, e) in enumerate(ca):
        index.setdefault((ha[k], e - s), []).append(k)
    used = set()
    pairs = []
    for k, (s, e) in enumerate(cb):
        for cand in index.get((hb[k], e - s), []):
            if cand not in used:
                used.add(cand)
                pairs.append((cand, k))
                break
    seq = [p[0] for p in pairs]
    tails, tails_idx = [], []
    prev = [-1] * len(seq)
    for ii, v in enumerate(seq):
        pos = bisect.bisect_left(tails, v)
        if pos == len(tails):
            tails.append(v)
            tails_idx.append(ii)
        else:
            tails[pos] = v
            tails_idx[pos] = ii
        prev[ii] = tails_idx[pos - 1] if pos > 0 else -1
    chain = []
    k = tails_idx[-1] if tails_idx else -1
    while k >= 0:
        chain.append(pairs[k])
        k = prev[k]
    chain.reverse()
    runs = []
    for ai, bi in chain:
        as_, ae = ca[ai]
        bs = cb[bi][0]
        if runs and runs[-1][1] == as_ and runs[-1][2] + (runs[-1][1] - runs[-1][0]) == bs:
            s0, _, b0 = runs[-1]
            runs[-1] = (s0, ae, b0)
        else:
            runs.append((as_, ae, bs))
    return runs


def score_delta(a: bytes, b: bytes, delta: int, bs: int, be: int,
                sub: int = 0x200, nsub: int = 12) -> float:
    """Fraction of equal bytes at `delta` = b_off - a_off, sampled."""
    total = eq = 0
    span = be - bs
    for i in range(nsub):
        o = bs + span * i // nsub
        n = min(sub, be - o)
        ao = o - delta
        if ao < 0 or ao + n > len(a):
            continue
        x = a[ao:ao + n]
        y = b[o:o + n]
        total += n
        eq += sum(1 for p, q in zip(x, y) if p == q)
    return eq / total if total else 0.0


def delta_field(a: bytes, b: bytes, block: int = BLOCK):
    """Return [(b_start, delta, equality, nsub)] for every 64 KiB block of b."""
    runs = cdc_runs(a, b)
    by_b = sorted(runs, key=lambda r: r[2])
    starts = [r[2] for r in by_b]
    out = []
    for bs in range(0, len(b), block):
        be = min(len(b), bs + block)
        p = bisect.bisect_left(starts, bs)
        cands = set()
        for k in range(max(0, p - 8), min(len(by_b), p + 8)):
            d = by_b[k][2] - by_b[k][0]
            cands.update((d, d - 0x100, d + 0x100, d - 0x10, d + 0x10))
        best_eq, best_d = 0.0, None
        for d in cands:
            e = score_delta(a, b, d, bs, be)
            if e > best_eq:
                best_eq, best_d = e, d
        out.append((bs, best_d, best_eq, 16))
    return out


def equality_mask(a: bytes, b: bytes, bs: int, be: int, delta: int) -> bytearray:
    """1 = byte differs (or out of range) at the chosen delta, 0 = equal."""
    n = be - bs
    mask = bytearray(b"\x01") * n
    ao = bs - delta
    lim = min(n, len(a) - ao if ao >= 0 else 0)
    for i in range(max(0, lim)):
        if a[ao + i] == b[bs + i]:
            mask[i] = 0
    return mask


# ---------------------------------------------------------------------------
# Meaningful-string extraction / diff
# ---------------------------------------------------------------------------
def meaningful_strings(data: bytes):
    """Printable ASCII runs >=8 with >=6 letters and few binary-ish glyphs."""
    out = {}
    n = len(data)
    i = 0
    while i < n:
        c = data[i]
        if 0x20 <= c <= 0x7E:
            j = i + 1
            while j < n and 0x20 <= data[j] <= 0x7E:
                j += 1
            if j - i >= 8:
                s = data[i:j]
                letters = sum(1 for x in s if 65 <= x <= 90 or 97 <= x <= 122)
                bad = sum(1 for x in s if x in b"@|^`~{}<>#$\\*+=")
                if letters >= 6 and bad <= len(s) * 0.08:
                    out.setdefault(s, []).append(i)
            i = j
        else:
            i += 1
    return out


def fmt_ranges(offsets, limit=5):
    return ", ".join(f"0x{o:x}" for o in offsets[:limit]) + (" ..." if len(offsets) > limit else "")


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------
def cmd_parts(args):
    imgs = [Image(v) for v in args.versions]
    print("# T-376 container-part split (read-only; ranges [start,end) absolute file offsets)")
    for img in imgs:
        print(f"# {img.version}: size 0x{img.size:x} sha256 {img.sha256()}")
    rows = {}
    for img in imgs:
        for name, a, b in parts(img):
            rows.setdefault(name, {})[img.version] = (a, b, sha256_range(img.path, a, b))
    for name in [p[0] for p in parts(imgs[0])]:
        r = rows[name]
        first = r[imgs[0].version]
        same = all(r[v][2] == first[2] for v in r)
        print(f"\n{name}  [{first[0]:#x},{first[1]:#x})  len {first[1]-first[0]:#x}")
        for img in imgs:
            a, b, h = r[img.version]
            mark = "same-as-first" if h == first[2] else "DIFF"
            print(f"  {img.version:>5}  [{a:#x},{b:#x})  {h}  {mark}")
        if not same and len(r) == 2:
            a0, b0, _ = r[imgs[0].version]
            a1, b1, _ = r[imgs[1].version]
            if b0 - a0 == b1 - a1:
                x = read_at(imgs[0].path, a0, b0 - a0)
                y = read_at(imgs[1].path, a1, b1 - a1)
                eq = sum(1 for p, q in zip(x, y) if p == q)
                print(f"        same-offset equal bytes: {eq}/{len(x)} ({100*eq/len(x):.2f}%)")


def cmd_appmap(args):
    A, B = Image(args.a), Image(args.b)
    a, b = A.app_bytes(), B.app_bytes()
    print(f"# APP pair {args.a} -> {args.b}")
    print(f"# A {A.version} app [{A.app:#x},{A.hdr3:#x}) len {len(a):#x} sha256 {hashlib.sha256(a).hexdigest()}")
    print(f"# B {B.version} app [{B.app:#x},{B.hdr3:#x}) len {len(b):#x} sha256 {hashlib.sha256(b).hexdigest()}")
    print(f"# size delta {len(b)-len(a):+#x}; VA = 0x40000000 + app_offset (PROVISIONAL)")
    df = delta_field(a, b)
    mapped = [x for x in df if x[2] >= 0.5]
    print(f"# 64KiB blocks: {len(df)} total, {len(mapped)} mapped (equality >= 0.50), "
          f"{len(df)-len(mapped)} changed/unmapped")
    est = sum(round(x[2] * (min(BLOCK, len(b) - x[0]))) for x in df)
    print(f"# estimated identical bytes (lower bound, sampled): {est}/{len(b)} ({100*est/len(b):.2f}%)")
    print("# delta field (B app offset -> same-content A offset, equality):")
    for bs, d, e, _ in df:
        if d is None:
            print(f"  B[{bs:#08x},{bs+BLOCK:#08x})  delta UNSET  eq 0.00")
        else:
            print(f"  B[{bs:#08x},{bs+BLOCK:#08x})  A off {bs-d:#08x}  delta {d:+#x}  eq {e:.2f}")

    changed = []
    for bs, d, e, _ in df:
        be = min(len(b), bs + BLOCK)
        if d is None:
            for o in range(bs, be, 0x1000):
                changed.append((o, min(o + 0x1000, be)))
            continue
        for o in range(bs, be, 0x1000):
            oe = min(o + 0x1000, be)
            m = equality_mask(a, b, o, oe, d)
            if sum(m) / len(m) > 0.5:
                changed.append((o, oe))
    groups = []
    for s, e in changed:
        if groups and groups[-1][1] == s:
            groups[-1] = (groups[-1][0], e)
        else:
            groups.append((s, e))
    groups = [g for g in groups if g[1] - g[0] >= 0x4000]
    groups.sort(key=lambda g: -(g[1] - g[0]))
    print("\n# changed regions (>=0x4000 contiguous 4KiB blocks with >50% differing bytes)")
    print(f"# {len(groups)} region(s), total {sum(g[1]-g[0] for g in groups):#x} bytes")
    for s, e in groups[: args.regions]:
        print(f"  B[{s:#08x},{e:#08x})  len {e-s:#x}  VA[{VA_BASE+s:#010x},{VA_BASE+e:#010x})")


def cmd_strdiff(args):
    A, B = Image(args.a), Image(args.b)
    sa = meaningful_strings(A.app_bytes())
    sb = meaningful_strings(B.app_bytes())
    new = sorted(set(sb) - set(sa))
    gone = sorted(set(sa) - set(sb))
    print(f"# meaningful strings {A.version}: {len(sa)} unique; {B.version}: {len(sb)} unique")
    print(f"# new in {B.version}: {len(new)}; removed: {len(gone)}; common: {len(set(sa) & set(sb))}")
    print(f"\n# NEW in {B.version} (app offset / VA):")
    for s in new:
        print(f"  {sb[s][0]:#09x} VA {VA_BASE+sb[s][0]:#010x}  {s.decode('latin-1')}")
    print(f"\n# REMOVED in {B.version}:")
    for s in gone:
        print(f"  {sa[s][0]:#09x} VA {VA_BASE+sa[s][0]:#010x}  {s.decode('latin-1')}")


def cmd_findstr(args):
    img = Image(args.version)
    data = img.app_bytes()
    needle = args.text.encode("latin-1")
    offs = []
    i = data.find(needle)
    while i >= 0:
        offs.append(i)
        i = data.find(needle, i + 1)
    print(f"# {img.version}: '{args.text}' occurrences in APP: {len(offs)}")
    for off in offs:
        va = VA_BASE + off
        pat = struct.pack("<I", va)
        refs = []
        j = data.find(pat)
        while j >= 0:
            refs.append(j)
            j = data.find(pat, j + 1)
        print(f"  str off {off:#09x} VA {va:#010x}  absolute-address refs in APP: {fmt_ranges(refs)}")
        for r in refs:
            print(f"     ref @ app {r:#09x} VA {VA_BASE+r:#010x}")


def cmd_mapva(args):
    A, B = Image(args.a), Image(args.b)
    a, b = A.app_bytes(), B.app_bytes()
    df = delta_field(a, b)
    print(f"# map VAs from {B.version} to {A.version} (B->A); B app base {B.app:#x}, A app base {A.app:#x}")
    for text in args.vas:
        va = int(text, 0)
        off = va - VA_BASE
        if not (0 <= off < len(b)):
            print(f"  {va:#010x}: outside {B.version} APP")
            continue
        block = (off // BLOCK) * BLOCK
        row = next((x for x in df if x[0] == block), None)
        if not row or row[1] is None:
            print(f"  {va:#010x}: B block {block:#x} unmapped")
            continue
        d = row[1]
        aoff = off - d
        eq = row[2]
        print(f"  {va:#010x}: B off {off:#08x} -> A off {aoff:#08x} "
              f"(delta {d:+#x}, block eq {eq:.2f}, A VA {VA_BASE+aoff:#010x})")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("parts"); p.add_argument("versions", nargs="+"); p.set_defaults(func=cmd_parts)
    p = sub.add_parser("appmap"); p.add_argument("a"); p.add_argument("b")
    p.add_argument("--regions", type=int, default=20); p.set_defaults(func=cmd_appmap)
    p = sub.add_parser("strdiff"); p.add_argument("a"); p.add_argument("b"); p.set_defaults(func=cmd_strdiff)
    p = sub.add_parser("findstr"); p.add_argument("version"); p.add_argument("text"); p.set_defaults(func=cmd_findstr)
    p = sub.add_parser("mapva"); p.add_argument("a"); p.add_argument("b")
    p.add_argument("vas", nargs="+"); p.set_defaults(func=cmd_mapva)
    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    sys.exit(main())
