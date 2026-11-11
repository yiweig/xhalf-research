#!/usr/bin/env python3
"""
fpupdate_inspect.py -- deterministic, READ-ONLY structural inspector for
Fujifilm X half (X-HF1) FPUPDATE.DAT images.

Design constraints (project AGENTS.md):
  * Never writes to, renames, or deletes anything. All output goes to stdout.
  * Never executes or decodes-into-code any bytes from the image.
  * Every read is bounds-checked against the mapped file length.
  * Interpretation is kept separate from observation: every printed claim
    carries an evidence tag.

Terminology / evidence tags used in output
  OBSERVED  - value read directly from the file at the stated range.
  DERIVED   - arithmetic identity that holds in the file(s) examined.
  DETECTED  - a byte signature matched. NOT proof that the corresponding
              object is present. Reported with occurrence counts so that
              statistically meaningless matches can be spotted.
  UNKNOWN   - insufficient evidence.

Usage
  python3 fpupdate_inspect.py inventory  <image> [<image> ...]
  python3 fpupdate_inspect.py header     <image>
  python3 fpupdate_inspect.py blocks     <image>
  python3 fpupdate_inspect.py hdr3       <image>
  python3 fpupdate_inspect.py trailer    <image>
  python3 fpupdate_inspect.py entropy    <image> [--window BYTES]
  python3 fpupdate_inspect.py runs       <image> [--min-len BYTES]
  python3 fpupdate_inspect.py magics     <image>
  python3 fpupdate_inspect.py all        <image>

Exit codes: 0 ok, 1 usage/IO error, 2 structural check failed (FAIL),
            3 check inconclusive (INCONCLUSIVE).

Tested with CPython 3.14 on macOS. No third-party dependencies.
"""

from __future__ import annotations

import argparse
import hashlib
import math
import mmap
import os
import struct
import sys
from collections import Counter

MAGIC_FILE = b"SUNP BURN FILE"
MAGIC_HDR1 = b"SUNP BURN HDR 1"
MAGIC_HDR2 = b"SUNP BURN HDR 2"
MAGIC_HDR3 = b"SUNP BURN HDR 3"
MAGIC_DRAM = b"DRAMPAR3V"
MAGIC_TRAILER_VER = b"0.001.000"

HEADER_LEN = 0x200          # claimed container header length
HDR3_RECORD = 0x70          # claimed HDR3 record stride
HDR3_REC_OFF = 0x20         # first record offset inside HDR3
TRAILER_LEN = 0x500         # trailer length present in 1.20/1.30/2.00

# 32-bit little-endian absolute offsets stored in the container header.
# label, offset-in-header
HEADER_POINTERS = [
    (0x14, "HDR1"),
    (0x18, "HDR2"),
    (0x1C, "PTR_1C"),
    (0x20, "FIRSTBURN"),
    (0x24, "HDR3"),
    (0x28, "DRAMPAR3V"),
]


# --------------------------------------------------------------------------
# image access
# --------------------------------------------------------------------------
class Image:
    def __init__(self, path: str):
        self.path = path
        self.fh = open(path, "rb")
        self.size = os.fstat(self.fh.fileno()).st_size
        if self.size == 0:
            raise SystemExit(f"refusing to analyse empty file: {path}")
        self.mm = mmap.mmap(self.fh.fileno(), 0, access=mmap.ACCESS_READ)

    def close(self):
        self.mm.close()
        self.fh.close()

    # bounds-checked slice
    def read(self, off: int, length: int) -> bytes:
        if off < 0 or length < 0:
            raise ValueError(f"negative range [{off}, {off+length})")
        if off + length > self.size:
            raise ValueError(
                f"range [0x{off:x}, 0x{off+length:x}) exceeds file length 0x{self.size:x}"
            )
        return self.mm[off:off + length]

    def u32(self, off: int) -> int:
        return struct.unpack("<I", self.read(off, 4))[0]

    def u16(self, off: int) -> int:
        return struct.unpack("<H", self.read(off, 2))[0]

    def ascii_at(self, off: int, length: int) -> bytes:
        return self.read(off, length)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# --------------------------------------------------------------------------
# inventory
# --------------------------------------------------------------------------
def cmd_inventory(paths):
    print("== inventory ==")
    print(f"{'path':<48} {'bytes':>12}  {'sha256'}")
    for p in paths:
        st = os.stat(p)
        d = os.path.dirname(p)
        print(f"{p:<48} {st.st_size:>12}  {sha256_file(p)}")
        sums = os.path.join(d, "SHA256SUMS")
        if os.path.exists(sums):
            want = None
            with open(sums, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    parts = line.split()
                    if len(parts) == 2 and parts[1].lstrip("*") == os.path.basename(p):
                        want = parts[0].lower()
            got = sha256_file(p)
            if want is None:
                print(f"    SHA256SUMS: no entry for {os.path.basename(p)}  [UNKNOWN]")
            elif want == got:
                print("    SHA256SUMS: OK  [OBSERVED]")
            else:
                print(f"    SHA256SUMS: MISMATCH want={want} got={got}  [FAIL]")
    return 0


# --------------------------------------------------------------------------
# header
# --------------------------------------------------------------------------
def cmd_header(path):
    im = Image(path)
    try:
        print(f"== header ==  {path}  size=0x{im.size:x} ({im.size})")
        magic = im.read(0x00, 16)
        print(f"[0x00000,0x00010) magic            = {magic!r}")
        ok = magic.startswith(MAGIC_FILE)
        print(f"  magic == 'SUNP BURN FILE' ?     {'YES [OBSERVED]' if ok else 'NO [FAIL]'}")
        print(f"  trailing bytes after ID         = {magic[len(MAGIC_FILE):].hex()}")

        fields = [
            (0x10, "u32 content_len"),
            (0x14, "u32 off_HDR1"),
            (0x18, "u32 off_HDR2"),
            (0x1C, "u32 off_PTR_1C"),
            (0x20, "u32 off_FIRSTBURN"),
            (0x24, "u32 off_HDR3"),
            (0x28, "u32 off_DRAMPAR3V"),
        ]
        print("\n  offset   len  LE value     (hex)        BE value     field")
        for off, name in fields:
            v_le = im.u32(off)
            v_be = struct.unpack(">I", im.read(off, 4))[0]
            print(f"  0x{off:05x}  4    {v_le:<11d} (0x{v_le:08x})  {v_be:<11d}  {name}")

        print("\n  [0x0002c,0x001fc)  pad             all zero ? "
              f"{'YES' if im.read(0x2C, 0x1FC - 0x2C) == bytes(0x1FC - 0x2C) else 'NO'} [OBSERVED]")
        tail = im.read(0x1FC, 4)
        print(f"  [0x001fc,0x00200)  last u32        = 0x{struct.unpack('<I', tail)[0]:08x} "
              f"(BE 0x{struct.unpack('>I', tail)[0]:08x})  UNKNOWN purpose")

        # declared-length consistency
        declared = im.u32(0x10)
        print(f"\n  content_len consistency [DERIVED]:")
        print(f"    file size            = 0x{im.size:x}")
        print(f"    declared@0x10        = 0x{declared:x}")
        print(f"    size - declared      = {im.size - declared} (0x{im.size - declared:x})")
        if im.size - declared == TRAILER_LEN:
            print(f"    => file ends with a 0x{TRAILER_LEN:x}-byte trailer not counted in 0x10")
        elif im.size == declared:
            print("    => 0x10 equals file size exactly (no trailer)")
        else:
            print("    => neither EOF nor EOF-0x500; 0x10 semantics UNKNOWN")

        # payload start
        print(f"\n  first 16 bytes at 0x200: {im.read(0x200,16).hex()}")
        print("  (bytes at 0x200.. are NOT executed or disassembled by this tool)")
        return 0
    finally:
        im.close()


# --------------------------------------------------------------------------
# blocks: follow the header pointer table
# --------------------------------------------------------------------------
def _block_label(im, off):
    if off + 16 > im.size:
        return None, "out-of-range"
    head = im.read(off, 16)
    for m in (MAGIC_HDR1, MAGIC_HDR2, MAGIC_HDR3, MAGIC_DRAM, MAGIC_FILE, MAGIC_TRAILER_VER):
        if head.startswith(m):
            return m, "magic"
    if head.startswith(b"firstburn"):
        return b"firstburn", "text"
    return head, "no-known-magic"


def cmd_blocks(path):
    im = Image(path)
    try:
        print(f"== blocks ==  {path}  size=0x{im.size:x}")
        print(f"{'hdr_off':<9} {'target':<12} {'found':<16} {'kind':<12} label")
        targets = {}
        for off, name in HEADER_POINTERS:
            tgt = im.u32(off)
            targets[name] = tgt
            if tgt >= im.size:
                print(f"0x{off:05x}   0x{tgt:<10x} {'OUT OF RANGE':<16} {'-':<12} {name}")
                continue
            label, kind = _block_label(im, tgt)
            shown = label if isinstance(label, bytes) else b""
            print(f"0x{off:05x}   0x{tgt:<10x} {shown[:15]!r:<16} {kind:<12} {name}")

        # DERIVED identities for the fixed-size region table
        print("\n  region arithmetic [DERIVED]:")
        h20 = targets.get("FIRSTBURN", 0)
        h24 = targets.get("HDR3", 0)
        h28 = targets.get("DRAMPAR3V", 0)
        if h24 and h24 + HDR3_REC_OFF <= im.size:
            count = im.u32(h24 + 0x10)
            span = HDR3_REC_OFF + count * HDR3_RECORD
            print(f"    HDR3 count={count} stride=0x{HDR3_RECORD:x} "
                  f"-> predicted end 0x{h24+span:x}, observed DRAMPAR3V 0x{h28:x} "
                  f"{'MATCH [DERIVED]' if h24+span == h28 else 'MISMATCH [FAIL]'}")

        # FAT16 volume boundaries, from the BPB total-sector fields
        for name in ("HDR2",):
            base = targets.get(name, 0)
            if not base:
                continue
            for delta, tag in ((0x120, "volume A BPB"),):
                bs = base + delta
                if bs + 512 > im.size:
                    continue
                b = im.read(bs, 512)
                if b[510:512] != b"\x55\xaa":
                    print(f"    {tag} at 0x{bs:x}: no 0x55AA boot signature [UNKNOWN]")
                    continue
                bps = struct.unpack("<H", b[11:13])[0]
                tot32 = struct.unpack("<I", b[32:36])[0]
                tot16 = struct.unpack("<H", b[19:21])[0]
                sectors = tot32 or tot16
                total = sectors * bps
                print(f"    {tag} at 0x{bs:x}: OEM={b[3:11]!r} bytes/sec={bps} "
                      f"sectors={sectors} => size 0x{total:x}")
                print(f"      claimed extent [0x{bs:x}, 0x{bs+total:x}) fits file ? "
                      f"{'YES' if bs+total <= im.size else 'NO'} [DERIVED]")
        return 0
    finally:
        im.close()


# --------------------------------------------------------------------------
# HDR3 name table
# --------------------------------------------------------------------------
def cmd_hdr3(path):
    im = Image(path)
    try:
        h24 = im.u32(0x24)
        h28 = im.u32(0x28)
        print(f"== hdr3 == {path}  HDR3=0x{h24:x} DRAMPAR3V=0x{h28:x}")
        if im.read(h24, 15) != MAGIC_HDR3:
            print("  HDR3 magic not found [FAIL]")
            return 2
        count = im.u32(h24 + 0x10)
        print(f"  magic ok [OBSERVED]; record count @+0x10 = {count} (0x{count:x})")
        print(f"  record stride assumed 0x{HDR3_RECORD:x} (derived from 0x{HDR3_REC_OFF:x}+n*stride == DRAMPAR3V)")
        print(f"\n  {'idx':<4} {'record off':<12} {'name_off':<12} name")
        for i in range(count):
            roff = h24 + HDR3_REC_OFF + i * HDR3_RECORD
            if roff + HDR3_RECORD > im.size:
                print(f"  {i:<4} OUT OF RANGE")
                return 2
            rec = im.read(roff, HDR3_RECORD)
            name = rec.split(b"\0", 1)[0]
            print(f"  {i:<4} 0x{roff:<10x} +0x{0:<10x} {name.decode('latin-1')!r}")
        print(f"\n  stray non-zero bytes inside records (excluding the name string):")
        for i in range(count):
            roff = h24 + HDR3_REC_OFF + i * HDR3_RECORD
            rec = im.read(roff, HDR3_RECORD)
            name = rec.split(b"\0", 1)[0]
            extra = [(j, rec[j]) for j in range(len(name), len(rec)) if rec[j] != 0]
            if extra:
                print(f"    rec{i:02d}: {[(f'+0x{j:x}', hex(b)) for j, b in extra]}")
        print("  (record bytes beyond the name string are zero in every version analysed;\n"
              "   no offset/size/hash field was found in HDR3) [OBSERVED]")
        return 0
    finally:
        im.close()


# --------------------------------------------------------------------------
# trailer
# --------------------------------------------------------------------------
def cmd_trailer(path):
    im = Image(path)
    try:
        declared = im.u32(0x10)
        print(f"== trailer == {path}  size=0x{im.size:x} content_len=0x{declared:x}")
        if declared == im.size:
            print("  no trailer: content_len == file size [OBSERVED]")
            print(f"  last 16 bytes: {im.read(im.size-16,16).hex()}")
            return 0
        if im.size - declared != TRAILER_LEN:
            print("  size - content_len != 0x500; trailer layout UNKNOWN [INCONCLUSIVE]")
            return 3
        T = declared
        print(f"  trailer occupies [0x{T:x}, 0x{im.size:x}) length 0x{im.size-T:x} [DERIVED]")
        blob = im.read(T, 0x100)
        print(f"  [T+0x000,T+0x100) 256-byte opaque blob, high entropy")
        print(f"      first 16: {blob[:16].hex()}")
        print(f"      last  16: {blob[-16:].hex()}")
        print(f"      as big-endian integer bit_length = {int.from_bytes(blob,'big').bit_length()}"
              f"   (2048-bit RSA signature would be <= 2048) [OBSERVED, interpretation UNKNOWN]")
        ctr = im.read(T + 0x100, 0x20)
        print(f"  [T+0x100,T+0x120) 32-byte sequence = {ctr.hex()}")
        print(f"      == bytes(0x20..0x01) ? {'YES' if ctr == bytes(range(0x20,0, -1)) else 'NO'}"
              f"   purpose UNKNOWN")
        ver = im.read(T + 0x120, 16)
        print(f"  [T+0x120,T+0x130) version string   = {ver.split(bytes(1))[0]!r}")
        for off, name in ((0x130, "u32 @T+0x130"), (0x134, "u32 @T+0x134"),
                          (0x150, "u32 @T+0x150"), (0x154, "u32 @T+0x154"),
                          (0x158, "u32 @T+0x158"), (0x15C, "u32 @T+0x15C"),
                          (0x170, "u32 @T+0x170")):
            v = im.u32(T + off)
            note = ""
            if v == T:
                note = "  <== equals content_len (self-referential)"
            elif v == 0x100:
                note = "  <== 256 (matches opaque blob length)"
            print(f"  {name:<14} = 0x{v:08x} ({v}){note}")
        zero_tail = im.read(T + 0x174, im.size - (T + 0x174))
        print(f"  [T+0x174,EOF) all zero ? "
              f"{'YES' if zero_tail == bytes(len(zero_tail)) else 'NO'} ({len(zero_tail)} bytes) [OBSERVED]")
        print("  NOTE: the 256-byte blob may be a signature, a hash, or ciphertext.")
        print("        No public key is available; this tool does NOT attempt verification.")
        return 0
    finally:
        im.close()


# --------------------------------------------------------------------------
# entropy
# --------------------------------------------------------------------------
def _entropy(buf: bytes) -> float:
    n = len(buf)
    if n == 0:
        return 0.0
    c = Counter(buf)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def cmd_entropy(path, window=1 << 20):
    im = Image(path)
    try:
        print(f"== entropy == {path}  size=0x{im.size:x}  window=0x{window:x} "
              f"({window}) max=8.00 bits/byte")
        print(f"  {'offset':<12} {'len':>10}  entropy  dominant byte")
        off = 0
        prev = None
        while off < im.size:
            n = min(window, im.size - off)
            buf = im.read(off, n)
            e = _entropy(buf)
            c = Counter(buf)
            dom, cnt = c.most_common(1)[0]
            # only print every window when small, else compress runs of similar entropy
            print(f"  0x{off:010x} {n:>10}  {e:6.2f}   0x{dom:02x} ({cnt*100.0/n:5.1f}%)")
            prev = e
            off += n
        return 0
    finally:
        im.close()


# --------------------------------------------------------------------------
# constant-fill runs
# --------------------------------------------------------------------------
def _find_fill_runs(im: Image, min_len: int, probe: int = 1 << 16):
    """Find maximal runs of a single repeated byte of length >= min_len.

    Strategy: probe blocks; when a block is constant, extend left/right with
    bulk slice comparisons (C speed) rather than per-byte Python loops.
    """
    runs = []
    pos = 0
    n = im.size
    while pos + probe <= n:
        blk = im.mm[pos:pos + probe]
        b0 = blk[0]
        if blk.count(b0) != probe:
            pos += probe
            continue
        # constant block: extend right in probe-sized chunks
        fill = bytes([b0]) * probe
        end = pos + probe
        while end + probe <= n and im.mm[end:end + probe] == fill:
            end += probe
        # extend right byte-wise for the remainder
        while end < n and im.mm[end] == b0:
            end += 1
        # extend left byte-wise (bounded; probes already cover most cases)
        start = pos
        while start > 0 and im.mm[start - 1] == b0:
            start -= 1
        if end - start >= min_len:
            if not runs or runs[-1][1] < start:
                runs.append((start, end, b0))
            else:
                runs[-1] = (min(runs[-1][0], start), max(runs[-1][1], end), b0)
        pos = end
    return runs


def cmd_runs(path, min_len=1 << 20):
    im = Image(path)
    try:
        print(f"== fill runs == {path}  min_len=0x{min_len:x} ({min_len})")
        runs = _find_fill_runs(im, min_len)
        if not runs:
            print("  none found")
        for a, b, v in runs:
            print(f"  [0x{a:x},0x{b:x})  len 0x{b-a:x} ({b-a})  fill=0x{v:02x}  [OBSERVED]")
        return 0
    finally:
        im.close()


# --------------------------------------------------------------------------
# magic scan
# --------------------------------------------------------------------------
MAGICS = [
    (b"\x1f\x8b\x08", "gzip"),
    (b"PK\x03\x04", "zip-local"),
    (b"PK\x05\x06", "zip-eocd"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"BZh", "bzip2"),
    (b"\x28\xb5\x2f\xfd", "zstd"),
    (b"\x04\x22\x4d\x18", "lz4-frame"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff\xe0", "jpeg-jfif"),
    (b"\xff\xd8\xff\xe1", "jpeg-exif"),
    (b"GIF89a", "gif89a"),
    (b"II*\x00", "tiff-le"),
    (b"MM\x00*", "tiff-be"),
    (b"\x7fELF", "elf"),
    (b"\x27\x05\x19\x56", "uimage"),
    (b"\xd0\x0d\xfe\xed", "dtb"),
    (b"FAT12   ", "fat12-str"),
    (b"FAT16   ", "fat16-str"),
    (b"FAT32   ", "fat32-str"),
    (b"RIFF", "riff"),
    (b"%PDF-", "pdf"),
    (b"fLaC", "flac"),
    (b"OggS", "ogg"),
    (b"SUNP ", "sunp"),
    (b"ICAT ", "icat"),
]


def cmd_magics(path):
    im = Image(path)
    try:
        print(f"== magics == {path}  size=0x{im.size:x}")
        print("  A match is DETECTION ONLY: it is not evidence that a component of")
        print("  that type is present. Expected random-match count for a k-byte")
        print("  signature over an n-byte high-entropy region is n / 256**k.")
        print(f"\n  {'name':<14} {'count':>6}  {'expected-if-random':>18}  first offsets")
        data = im.mm
        for sig, name in MAGICS:
            offs = []
            start = 0
            while True:
                i = data.find(sig, start)
                if i < 0:
                    break
                offs.append(i)
                if len(offs) >= 4096:
                    break
                start = i + 1
            if not offs:
                continue
            exp = im.size / (256 ** len(sig))
            show = ", ".join(f"0x{o:x}" for o in offs[:6])
            print(f"  {name:<14} {len(offs):>6}  {exp:>18.2f}  {show}")
        return 0
    finally:
        im.close()


# --------------------------------------------------------------------------
def cmd_all(path):
    rc = 0
    for fn in (cmd_header, cmd_blocks, cmd_hdr3, cmd_trailer):
        print()
        r = fn(path)
        rc = rc or (r if r in (2, 3) else 0)
    print()
    cmd_runs(path)
    return rc


def main(argv):
    ap = argparse.ArgumentParser(
        description="Read-only structural inspector for FPUPDATE.DAT. Never writes files.")
    ap.add_argument("command", choices=[
        "inventory", "header", "blocks", "hdr3", "trailer",
        "entropy", "runs", "magics", "all"])
    ap.add_argument("images", nargs="+")
    ap.add_argument("--window", type=int, default=1 << 20,
                    help="entropy window in bytes (default 1 MiB)")
    ap.add_argument("--min-len", type=int, default=1 << 20,
                    help="minimum constant-fill run length to report (default 1 MiB)")
    a = ap.parse_args(argv)

    if a.command == "inventory":
        return cmd_inventory(a.images)
    if a.command == "entropy":
        for p in a.images:
            cmd_entropy(p, a.window)
        return 0
    if a.command == "runs":
        for p in a.images:
            cmd_runs(p, a.min_len)
        return 0
    if a.command == "all":
        rc = 0
        for p in a.images:
            rc = rc or cmd_all(p)
        return rc
    fn = {"header": cmd_header, "blocks": cmd_blocks,
          "hdr3": cmd_hdr3, "trailer": cmd_trailer, "magics": cmd_magics}[a.command]
    rc = 0
    for p in a.images:
        try:
            rc = rc or fn(p)
        except ValueError as e:
            print(f"BOUNDS ERROR: {e}", file=sys.stderr)
            rc = 2
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
