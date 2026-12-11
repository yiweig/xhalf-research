#!/usr/bin/env python3
"""T-387 — bounded, streamed, in-memory scan of the F117 part P6 for 0xF0000015.

Owner-approved scope (2026-12-11):

* Input is P6 = container `[0x082A3D20, 0x08FE3D20)` of the hash-verified stock
  2.00 update `firmware/original/2.00/FPUPDATE.DAT`.  The container size and
  SHA-256 are re-verified here; any mismatch exits 2 before parsing.
* Scope is a streamed search for the little-endian 4-byte word
  ``15 00 00 f0`` (0xF0000015) at **every** byte alignment: first the SquashFS
  (gzip, compression id 1), block by block, in memory; then the zImage gzip
  stream at P6 slice +0x3193, decompressed in chunks.
* Output is findings and offsets only.  **Nothing decompressed is written to
  any file anywhere.**  A persist guard (below) refuses write-mode ``open`` /
  ``os.open`` and the usual mutating ``os`` calls, self-tests itself, and the
  run asserts afterwards that the only path opened for reading was the
  container.

Nothing is executed; the input is never modified.  This script is read-only.

SquashFS v4.0 layout (gzip, 128 KiB blocks), derived from the superblock and
validated by contiguous-block arithmetic::

    [0x000000, 0x000060)  superblock
    [0x000060, 0x909CD0)  data blocks and fragment data blocks
    [0x909CD0, 0x90BEF1)  inode table           (metadata blocks)
    [0x90BEF1, 0x90E1E0)  directory table       (metadata blocks)
    [0x90E1E0, 0x90E2D8)  fragment entries      (pointer from the fragment index)
    [0x90E2D8, 0x90E2E0)  fragment index        (raw u64 block pointer)
    [0x90E2E0, 0x90EAEA)  lookup/export entries (metadata blocks)
    [0x90EAEA, 0x90EAF2)  lookup index          (raw u64)
    [0x90EAF2, 0x90EAF8)  id entries            (metadata block)
    [0x90EAF8, 0x90EB00)  id index              (raw u64)
    bytes_used = 0x90EB00 (equals the P6 SquashFS slice length)

Inode references ``(block << 16) | offset`` store ``block`` relative to
``inode_table_start`` and ``offset`` relative to the decompressed metadata
block.  File inodes' ``start_block`` and fragment-entry ``start_block`` are
absolute offsets inside the SquashFS image.

Usage::

    python3 scripts/disassembly/t387_p6_decompression_scan.py
    python3 scripts/disassembly/t387_p6_decompression_scan.py --check

Exit codes: 0 success; 1 a `--check` assertion failed; 2 input gate failed.
"""

from __future__ import annotations

import argparse
import builtins
import hashlib
import io
import os
import struct
import sys
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

CONTAINER = os.path.join(ROOT, "firmware", "original", "2.00", "FPUPDATE.DAT")
CONTAINER_SIZE = 165_795_434
CONTAINER_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"

# F117 part P6 (T-339/XHF-571): firstburn geometry + zImage + SquashFS.
P6_START = 0x082A3D20
P6_END = 0x08FE3D20

# Established sub-layout inside P6 (T-130 / T-321 / T-074).
SQ_IN_P6 = 0x420000            # SquashFS superblock at P6 + 0x420000
ZIMAGE_IN_P6 = 0x0020000       # zImage slice at P6 + 0x20000
ZIMAGE_LEN = 0x1FD070
ZIMAGE_GZIP_OFF = 0x3193       # gzip member inside the zImage slice
IMAGE_SIZE = 3_486_368
IMAGE_SHA = "d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87"

SQ_MAGIC = 0x73717368           # "hsqs"
SQ_COMP_GZIP = 1
SQ_BLOCK_SIZE = 0x20000
SQ_METADATA_MAX = 8192

PATTERN_LE = struct.pack("<I", 0xF0000015)   # 15 00 00 f0
PATTERN_BE = struct.pack(">I", 0xF0000015)   # f0 00 00 15 (coincidence only)

# Pinned from the first full run (2026-12-11); --check asserts these.
EXPECTED_HITS_TOTAL = 30
EXPECTED_ALIGNED_HITS = 4
EXPECTED_SQ_DATA_OUT = 19_115_993
EXPECTED_SQ_FRAG_OUT = 2_949_478
EXPECTED_SQ_METADATA_BLOCKS = 10
EXPECTED_IMAGE_HITS = 3

SCAN_CHUNK = 1 << 20            # container hashing / plaintext chunk
ZIMAGE_CHUNK = 1 << 18          # streaming decompression chunk


# ---------------------------------------------------------------------------
# Persist guard: refuse every write path this process could take.
# ---------------------------------------------------------------------------

class PersistGuard:
    def __init__(self):
        self.reads = []
        self.blocked = 0
        self._builtin_open = builtins.open
        self._os_open = os.open
        self._installed = False

    def install(self):
        if self._installed:
            return self
        g = self

        def guarded_open(file, mode="r", *args, **kwargs):
            if any(c in mode for c in "wax+"):
                g.blocked += 1
                raise PermissionError(
                    "T-387 persist guard: refused write-mode open(%r)" % (mode,))
            g.reads.append(os.path.abspath(os.fspath(file)))
            return g._builtin_open(file, mode, *args, **kwargs)

        def guarded_os_open(path, flags, *args, **kwargs):
            if flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC
                        | os.O_APPEND):
                g.blocked += 1
                raise PermissionError(
                    "T-387 persist guard: refused os.open write flags 0x%x" % flags)
            g.reads.append(os.path.abspath(os.fspath(path)))
            return g._os_open(path, flags, *args, **kwargs)

        builtins.open = guarded_open
        io.open = guarded_open
        os.open = guarded_os_open

        def blocker(name):
            def refuse(*_a, **_k):
                g.blocked += 1
                raise PermissionError("T-387 persist guard: refused os.%s" % name)
            return refuse

        for name in ("remove", "unlink", "rename", "replace", "mkdir", "rmdir",
                     "truncate", "symlink", "link"):
            if hasattr(os, name):
                setattr(os, name, blocker(name))
        self._installed = True
        return self

    def self_test(self):
        probe = os.path.join(ROOT, "build", "t387-must-not-exist.bin")
        try:
            open(probe, "wb")
        except PermissionError:
            return True
        raise SystemExit("T-387 persist guard FAILED: write-mode open was allowed")
        return False


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

class ScanError(RuntimeError):
    pass


def inflate(raw: bytes) -> tuple[bytes, int]:
    """Inflate a SquashFS block: gzip/zlib header first, then raw deflate."""
    last = None
    for wbits in (15 + 32, 15, -15):
        try:
            return zlib.decompress(raw, wbits), wbits
        except zlib.error as exc:
            last = exc
    raise ScanError("block does not inflate (gzip/zlib/raw): %s" % last)


def u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def u64(b, o):
    return struct.unpack_from("<Q", b, o)[0]


def ascii_of(b: bytes) -> str:
    return "".join(chr(c) if 32 <= c < 127 else "." for c in b)


def hexs(b: bytes) -> str:
    return " ".join("%02x" % c for c in b)


# ---------------------------------------------------------------------------
# Container access (read-only, bounds-checked)
# ---------------------------------------------------------------------------

class Container:
    def __init__(self, path):
        self.path = path
        self.f = open(path, "rb")
        st = os.fstat(self.f.fileno())
        self.size = st.st_size

    def read(self, off: int, n: int) -> bytes:
        if off < 0 or n < 0 or off + n > self.size:
            raise ScanError("read outside container: [0x%x,+0x%x) size 0x%x"
                            % (off, n, self.size))
        self.f.seek(off)
        data = self.f.read(n)
        if len(data) != n:
            raise ScanError("short read at 0x%x: %d != %d" % (off, len(data), n))
        return data

    def sha256(self) -> str:
        h = hashlib.sha256()
        off = 0
        while off < self.size:
            chunk = self.read(off, min(SCAN_CHUNK, self.size - off))
            h.update(chunk)
            off += len(chunk)
        return h.hexdigest()


# ---------------------------------------------------------------------------
# Hit collection
# ---------------------------------------------------------------------------

class Scanner:
    def __init__(self):
        self.hits = []           # every LE hit
        self.be_hits = 0         # BE-variant count (coincidence indicator only)
        self.bytes_searched = 0
        self.bytes_covered = 0
        self.aligned = 0

    def search(self, buf: bytes, where: str, unit_off: int = 0,
               owners=None, unique=None):
        """Search buf for 0xF0000015 at every alignment; keep bounded context.

        owners: optional list of (path, block_start, block_end, file_base) so a
        hit at block offset n maps to file offset file_base + n - block_start
        only for the file(s) that actually own those bytes.
        """
        n = buf.find(PATTERN_LE)
        while n >= 0:
            ctx0 = max(0, n - 32)
            ctx1 = min(len(buf), n + 4 + 32)
            rec_owners = []
            if owners:
                for path, b0, b1, base in owners:
                    if b0 <= n < b1:
                        rec_owners.append((path, base + n - b0))
            if rec_owners:
                aligned = any(fo % 4 == 0 for _p, fo in rec_owners)
            else:
                aligned = (unit_off + n) % 4 == 0
            if aligned:
                self.aligned += 1
            self.hits.append({
                "where": where,
                "unit_off": unit_off + n,
                "context_hex": hexs(buf[ctx0:ctx1]),
                "context_ascii": ascii_of(buf[ctx0:ctx1]),
                "context_pre": n - ctx0,
                "owners": rec_owners,
                "aligned4": aligned,
            })
            n = buf.find(PATTERN_LE, n + 1)
        self.be_hits += buf.count(PATTERN_BE)
        self.bytes_searched += len(buf)
        self.bytes_covered += len(buf) if unique is None else unique

    def scan_stream(self, c: Container, start: int, length: int, where: str):
        """Chunked raw scan with a 3-byte carry so no alignment is missed."""
        done = 0
        carry = b""
        while done < length:
            take = min(SCAN_CHUNK, length - done)
            buf = c.read(start + done, take)
            done += take
            self.search(carry + buf, where, unit_off=done - take - len(carry),
                        unique=take)
            carry = (carry + buf)[-3:]
            buf = b""


# ---------------------------------------------------------------------------
# SquashFS v4 parser (read-only, in memory)
# ---------------------------------------------------------------------------

class SquashFS:
    def __init__(self, c: Container, base: int, scanner: Scanner):
        self.c = c
        self.base = base              # absolute container offset of the superblock
        self.s = scanner
        self.meta_in = 0
        self.meta_out = 0
        self.meta_blocks = 0
        self.meta_methods = {}
        self.uncompressed_meta = 0
        self.data_in = 0
        self.data_out = 0
        self.data_blocks = 0
        self.uncompressed_data = 0
        self.frag_in = 0
        self.frag_out = 0
        self.frag_blocks = 0
        self.uncompressed_frag = 0
        self.failures = []
        self.first_bytes = {}

        sb = c.read(base, 96)
        if u32(sb, 0) != SQ_MAGIC:
            raise ScanError("SquashFS magic missing at container 0x%x: %s"
                            % (base, hexs(sb[:4])))
        (self.inode_count, self.mtime, self.block_size, self.frag_count,
         self.comp_id, self.block_log, self.flags, self.id_count,
         self.ver_major, self.ver_minor) = struct.unpack_from("<IIIIHHHHHH", sb, 4)
        (self.root_ref, self.bytes_used, self.id_table_start,
         self.xattr_table_start, self.inode_table_start,
         self.dir_table_start, self.frag_table_start,
         self.lookup_table_start) = struct.unpack_from("<QQQQQQQQ", sb, 0x20)
        if self.comp_id != SQ_COMP_GZIP:
            raise ScanError("compression id %d != gzip(1)" % self.comp_id)
        if (self.ver_major, self.ver_minor) != (4, 0):
            raise ScanError("SquashFS version %d.%d"
                            % (self.ver_major, self.ver_minor))
        if self.block_size != SQ_BLOCK_SIZE or self.block_log != 17:
            raise ScanError("unexpected block size %d / log %d"
                            % (self.block_size, self.block_log))
        if self.bytes_used < 96 or self.bytes_used > 0x1000000:
            raise ScanError("bytes_used 0x%x implausible" % self.bytes_used)

        # Index arrays are raw u64 pointers stored at each table start.
        if self.id_table_start + 8 > self.bytes_used:
            raise ScanError("id table index outside bytes_used")
        self.id_index = u64(c.read(base + self.id_table_start, 8), 0)
        if self.lookup_table_start + 8 > self.bytes_used:
            raise ScanError("lookup index outside bytes_used")
        self.lookup_index = u64(c.read(base + self.lookup_table_start, 8), 0)
        if self.frag_table_start + 8 > self.lookup_table_start:
            raise ScanError("fragment index overlaps the lookup table")
        self.frag_index = u64(c.read(base + self.frag_table_start, 8), 0)

        # Entries blocks precede their index arrays in this image.
        self.frag_entries = self.frag_index
        self.lookup_entries = self.lookup_index
        self.id_entries = self.id_index
        self.dir_end = self.frag_entries

        self._frame_regions()

    # -- metadata ----------------------------------------------------------
    def meta(self, rel: int, count: bool = False) -> tuple[bytes, int]:
        """Read and decompress the metadata block at image offset rel."""
        off = self.base + rel
        hdr = u16(self.c.read(off, 2), 0)
        size = hdr & 0x7FFF
        if size == 0 or size > SQ_METADATA_MAX:
            raise ScanError("implausible metadata block at +0x%x (hdr 0x%04x)"
                            % (rel, hdr))
        raw = self.c.read(off + 2, size)
        if hdr & 0x8000:
            data, method = raw, "store"
        else:
            data, wbits = inflate(raw)
            method = "wbits%d" % wbits
            if len(data) > SQ_METADATA_MAX:
                raise ScanError("metadata block +0x%x inflates to %d"
                                % (rel, len(data)))
        if count:
            self.meta_blocks += 1
            self.meta_in += 2 + size
            self.meta_out += len(data)
            self.meta_methods[method] = self.meta_methods.get(method, 0) + 1
            if method == "store":
                self.uncompressed_meta += 1
        return data, 2 + size

    def read_meta(self, rel: int, off: int, n: int) -> bytes:
        """Read n bytes starting at (block rel, offset off), crossing blocks."""
        return self.read_meta_pos(rel, off, n)[0]

    def read_meta_pos(self, rel: int, off: int, n: int):
        """Read n bytes and return (data, next_rel, next_off)."""
        out = b""
        for _ in range(64):
            data, dsz = self.meta(rel)
            if off > len(data):
                raise ScanError("offset 0x%x beyond block +0x%x" % (off, rel))
            take = min(n, len(data) - off)
            out += data[off:off + take]
            n -= take
            off += take
            if n == 0:
                if off == len(data):
                    rel += dsz
                    off = 0
                return out, rel, off
            rel += dsz
            off = 0
        raise ScanError("metadata read crossed 64 blocks")

    def region_blocks(self, name: str, start: int, end: int):
        """Enumerate and scan every metadata block of a contiguous region."""
        rel = start
        n = 0
        while rel < end:
            data, dsz = self.meta(rel, count=True)
            self.s.search(data, "squashfs/%s metadata block +0x%x" % (name, rel))
            n += 1
            rel += dsz
        if rel != end:
            raise ScanError("%s region 0x%x..0x%x ended at 0x%x"
                            % (name, start, end, rel))
        return n

    def _frame_regions(self):
        # Validate the contiguous block chain of every region (no scanning).
        for name, start, end in self.regions_to_check():
            rel = start
            while rel < end:
                _data, dsz = self.meta(rel)
                rel += dsz
            if rel != end:
                raise ScanError("%s region 0x%x..0x%x ends at 0x%x"
                                % (name, start, end, rel))

    def regions_to_check(self):
        return [
            ("inode", self.inode_table_start, self.dir_table_start),
            ("dir", self.dir_table_start, self.dir_end),
            ("frag-entries", self.frag_entries, self.frag_table_start),
            ("lookup-entries", self.lookup_entries, self.lookup_table_start),
            ("id-entries", self.id_entries, self.id_table_start),
        ]

    def scan_metadata(self):
        for name, start, end in self.regions_to_check():
            self.region_blocks(name, start, end)
        # Raw index arrays (u64 pointers) are structure bytes too.
        for name, start, count in (("fragment index", self.frag_table_start, 1),
                                   ("lookup index", self.lookup_table_start, 1),
                                   ("id index", self.id_table_start, 1)):
            raw = self.c.read(self.base + start, 8 * count)
            self.s.search(raw, "squashfs/%s" % name)

    # -- inode / directory walk -------------------------------------------
    def inode(self, ref: int):
        brel, boff = ref >> 16, ref & 0xFFFF
        hdr, nrel, noff = self.read_meta_pos(self.inode_table_start + brel,
                                             boff, 16)
        return u16(hdr, 0), hdr, nrel, noff

    def walk(self):
        self.dirs = []
        self.files = []
        self.symlinks = []
        self.others = []
        self.paths = {}
        seen = set()
        stack = [(self.root_ref, "")]
        while stack:
            ref, path = stack.pop()
            if ref in seen:
                continue
            seen.add(ref)
            typ, hdr, rel, boff = self.inode(ref)
            self.paths[ref] = path or "/"
            if typ in (1, 8):
                if typ == 1:
                    body, rel, boff = self.read_meta_pos(rel, boff, 16)
                    start, nlink, fsize, off, parent = struct.unpack("<IIHHI", body)
                else:
                    body, rel, boff = self.read_meta_pos(rel, boff, 24)
                    nlink, fsize, start, parent = struct.unpack("<IIII", body)
                    off = u16(body, 18)
                self.dirs.append({"ref": ref, "path": path or "/", "start": start,
                                  "size": fsize, "offset": off, "nlink": nlink})
                listing = self.read_meta(self.dir_table_start + start, off, fsize)
                pos = 0
                while pos + 12 <= len(listing):
                    count = u32(listing, pos)
                    blk = u32(listing, pos + 4)
                    pos += 12
                    for _ in range(count + 1):
                        if pos + 8 > len(listing):
                            raise ScanError("truncated dir entry in %s"
                                            % (path or "/"))
                        eoff, _delta, _etype, nsize = struct.unpack_from(
                            "<HhHH", listing, pos)
                        pos += 8
                        if pos + nsize + 1 > len(listing):
                            raise ScanError("truncated dir name in %s"
                                            % (path or "/"))
                        name = listing[pos:pos + nsize + 1].decode("utf-8", "replace")
                        pos += nsize + 1
                        child = (blk << 16) | eoff
                        stack.append((child, (path + "/" + name) if path else name))
            elif typ in (2, 9):
                if typ == 2:
                    body, rel, boff = self.read_meta_pos(rel, boff, 16)
                    start, frag, foff, fsize = struct.unpack("<IIII", body)
                else:
                    body, rel, boff = self.read_meta_pos(rel, boff, 40)
                    start, fsize, _sparse, _nlink, frag, foff = struct.unpack(
                        "<QQQIII", body)
                if frag == 0xFFFFFFFF:
                    nblk = (fsize + self.block_size - 1) // self.block_size
                else:
                    nblk = fsize // self.block_size
                sizes_raw = self.read_meta(rel, boff, nblk * 4)
                blocks = []
                for i in range(nblk):
                    word = u32(sizes_raw, i * 4)
                    csize = word & 0x00FFFFFF
                    blocks.append({"logical": i * self.block_size,
                                   "csize": csize,
                                   "uncompressed": bool(word & 0x01000000),
                                   "sparse": csize == 0})
                self.files.append({"ref": ref, "path": path or "/", "size": fsize,
                                   "start": start, "fragment": frag,
                                   "frag_off": foff, "nblk": nblk,
                                   "blocks": blocks})
            elif typ in (3, 10):
                self.symlinks.append({"ref": ref, "path": path or "/", "type": typ})
            else:
                self.others.append({"ref": ref, "path": path or "/", "type": typ})
        if len(seen) != self.inode_count:
            raise ScanError("walk reached %d inodes, superblock says %d"
                            % (len(seen), self.inode_count))
        self.files_with_fragments = sum(1 for f in self.files
                                        if f["fragment"] != 0xFFFFFFFF)
        # Inner-compression indicator: a known compressed-file magic at the
        # very start of a member file.  Names are also checked for suffixes.
        magics = {
            b"\x1f\x8b": "gzip",
            b"\xfd7zXZ\x00": "xz",
            b"BZh": "bzip2",
            b"\x28\xb5\x2f\xfd": "zstd",
            b"\x04\x22\x4d\x18": "lz4",
            b"\x5d\x00\x00": "lzma",
        }
        inner = []
        for f in self.files:
            head = self.first_bytes.get(f["path"], b"")
            for magic, name in magics.items():
                if head.startswith(magic):
                    inner.append((f["path"], name))
                    break
        ext = [f["path"] for f in self.files
               if os.path.splitext(f["path"])[1].lower() in
               (".gz", ".xz", ".bz2", ".zst", ".lz4", ".lzma", ".zip", ".7z")]
        self.inner_compressed = inner
        self.inner_ext = ext

    # -- data / fragment coverage -----------------------------------------
    def coverage(self):
        spans = {}
        sparse_blocks = 0
        for f in self.files:
            pos = f["start"]
            for b in f["blocks"]:
                if b["sparse"]:
                    sparse_blocks += 1
                    continue
                key = (pos, b["csize"], b["uncompressed"])
                spans.setdefault(key, []).append((f["path"], b["logical"]))
                pos += b["csize"]

        data_start, data_end = 96, self.inode_table_start
        for (pos, csize, _u) in spans:
            if not (data_start <= pos and pos + csize <= data_end):
                raise ScanError("data block at 0x%x+0x%x outside data region"
                                % (pos, csize))

        for (pos, csize, uncompressed) in sorted(spans):
            raw = self.c.read(self.base + pos, csize)
            try:
                data = raw if uncompressed else inflate(raw)[0]
            except ScanError as exc:
                self.failures.append("data block 0x%x: %s" % (pos, exc))
                continue
            self.data_blocks += 1
            self.data_in += csize
            self.data_out += len(data)
            if uncompressed:
                self.uncompressed_data += 1
            owners = [(path, 0, len(data), logical)
                      for path, logical in spans[(pos, csize, uncompressed)]]
            for path, logical in spans[(pos, csize, uncompressed)]:
                if logical == 0:
                    self.first_bytes[path] = data[:6]
            self.s.search(data, "squashfs/data block +0x%x" % pos, owners=owners)

        # Fragment blocks referenced by a file tail.
        used = {}
        for f in self.files:
            if f["fragment"] != 0xFFFFFFFF:
                used.setdefault(f["fragment"] & 0x0FFFFFFF, []).append(f)
        frag_raw = (self.read_meta(self.frag_entries, 0, self.frag_count * 16)
                    if self.frag_count else b"")
        frag_span = {}
        for idx in used:
            start, size, _unused = struct.unpack_from("<QII", frag_raw, idx * 16)
            frag_span[idx] = (start, size & 0x00FFFFFF,
                              bool(size & 0x01000000))
        for idx in sorted(frag_span):
            start, csize, uncompressed = frag_span[idx]
            if not (data_start <= start and start + csize <= data_end):
                raise ScanError("fragment block %d at 0x%x+0x%x outside data"
                                % (idx, start, csize))
            raw = self.c.read(self.base + start, csize)
            try:
                data = raw if uncompressed else inflate(raw)[0]
            except ScanError as exc:
                self.failures.append("fragment %d: %s" % (idx, exc))
                continue
            self.frag_blocks += 1
            self.frag_in += csize
            self.frag_out += len(data)
            if uncompressed:
                self.uncompressed_frag += 1
            owners = []
            for f in used[idx]:
                tail = f["size"] - f["nblk"] * self.block_size
                owners.append((f["path"], f["frag_off"],
                               f["frag_off"] + tail,
                               f["nblk"] * self.block_size))
                if f["nblk"] == 0:
                    self.first_bytes[f["path"]] = data[
                        f["frag_off"]:f["frag_off"] + 6]
            self.s.search(data, "squashfs/fragment block %d +0x%x" % (idx, start),
                          owners=owners)

        iv = sorted((pos, pos + csize) for (pos, csize, _u) in spans)
        iv += sorted((start, start + csize)
                     for (start, csize, _u) in frag_span.values())
        iv.sort()
        merged = []
        for a, b in iv:
            if merged and a <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], b)
            else:
                merged.append([a, b])
        covered = sum(b - a for a, b in merged)
        gaps = []
        cur = data_start
        for a, b in merged:
            if a > cur:
                gaps.append((cur, a))
            cur = max(cur, b)
        if cur < data_end:
            gaps.append((cur, data_end))
        self.data_region = (data_start, data_end)
        self.data_covered = covered
        self.data_gaps = gaps
        self.sparse_blocks = sparse_blocks
        self.data_unique_spans = len(spans)
        self.frag_unique = len(frag_span)
        self.files_with_fragments = sum(1 for f in self.files
                                        if f["fragment"] != 0xFFFFFFFF)
        # Inner-compression indicator: a known compressed-file magic at the
        # very start of a member file.  Names are also checked for suffixes.
        magics = {
            b"\x1f\x8b": "gzip",
            b"\xfd7zXZ\x00": "xz",
            b"BZh": "bzip2",
            b"\x28\xb5\x2f\xfd": "zstd",
            b"\x04\x22\x4d\x18": "lz4",
            b"\x5d\x00\x00": "lzma",
        }
        inner = []
        for f in self.files:
            head = self.first_bytes.get(f["path"], b"")
            for magic, name in magics.items():
                if head.startswith(magic):
                    inner.append((f["path"], name))
                    break
        ext = [f["path"] for f in self.files
               if os.path.splitext(f["path"])[1].lower() in
               (".gz", ".xz", ".bz2", ".zst", ".lz4", ".lzma", ".zip", ".7z")]
        self.inner_compressed = inner
        self.inner_ext = ext


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true",
                    help="assert the pinned structural facts and the hit count")
    args = ap.parse_args(argv)

    guard = PersistGuard().install()
    guard.self_test()

    print("T-387 P6 decompression scan (in-memory only)")
    print("persist guard: installed; self-test write refused; blocked=%d"
          % guard.blocked)

    c = Container(CONTAINER)
    sha = c.sha256()
    print("input: %s size=%d (0x%x)" % (CONTAINER, c.size, c.size))
    print("input sha256: %s" % sha)
    if c.size != CONTAINER_SIZE or sha != CONTAINER_SHA:
        print("FAIL input gate: size/sha mismatch (expected %d / %s)"
              % (CONTAINER_SIZE, CONTAINER_SHA))
        return 2
    print("P6: [0x%08X, 0x%08X) %d bytes"
          % (P6_START, P6_END, P6_END - P6_START))

    scanner = Scanner()

    # 0) Plaintext baseline over the whole part, chunked.
    before = len(scanner.hits)
    scanner.scan_stream(c, P6_START, P6_END - P6_START, "P6 plaintext")
    print("P6 plaintext scan: %d bytes, all alignments, LE hits=%d"
          % (P6_END - P6_START, len(scanner.hits) - before))

    # 1) SquashFS.
    sq_base = P6_START + SQ_IN_P6
    if u32(c.read(sq_base, 4), 0) != SQ_MAGIC:
        print("FAIL no SquashFS superblock at expected 0x%08X" % sq_base)
        return 2
    sq = SquashFS(c, sq_base, scanner)
    print("SQUASHFS at container 0x%08X (P6+0x%X): v%d.%d comp=%d block=%d "
          "inodes=%d fragments=%d ids=%d flags=0x%x"
          % (sq_base, SQ_IN_P6, sq.ver_major, sq.ver_minor, sq.comp_id,
             sq.block_size, sq.inode_count, sq.frag_count, sq.id_count, sq.flags))
    print("SQUASHFS tables: inode=0x%x dir=0x%x..0x%x frag-entries=0x%x "
          "frag-index=0x%x lookup-entries=0x%x lookup-index=0x%x id-entries=0x%x "
          "id-index=0x%x bytes_used=0x%x"
          % (sq.inode_table_start, sq.dir_table_start, sq.dir_end,
             sq.frag_entries, sq.frag_table_start, sq.lookup_entries,
             sq.lookup_table_start, sq.id_entries, sq.id_table_start,
             sq.bytes_used))

    sq.walk()
    print("SQUASHFS walk: dirs=%d files=%d symlinks=%d other=%d (inodes=%d)"
          % (len(sq.dirs), len(sq.files), len(sq.symlinks), len(sq.others),
             len(sq.dirs) + len(sq.files) + len(sq.symlinks) + len(sq.others)))
    print("SQUASHFS files using a fragment tail: %d" % sq.files_with_fragments)
    print("SQUASHFS inner-compressed members (magic at offset 0): %d %s"
          % (len(sq.inner_compressed), sq.inner_compressed[:10]))
    print("SQUASHFS inner-compressed suffixes: %d %s"
          % (len(sq.inner_ext), sq.inner_ext[:10]))
    if not sq.files_with_fragments and sq.frag_count:
        print("NOTE: fragment table present but no file uses a fragment tail")

    before = len(scanner.hits)
    sq.scan_metadata()
    print("SQUASHFS metadata: blocks=%d in=%d out=%d methods=%s uncompressed=%d "
          "LE hits=%d"
          % (sq.meta_blocks, sq.meta_in, sq.meta_out, sq.meta_methods,
             sq.uncompressed_meta, len(scanner.hits) - before))
    before = len(scanner.hits)
    sq.coverage()
    print("SQUASHFS data: unique_spans=%d blocks=%d in=%d out=%d uncompressed=%d "
          "sparse_blocks=%d fragments=%d frag_in=%d frag_out=%d "
          "uncompressed_frag=%d LE hits=%d"
          % (sq.data_unique_spans, sq.data_blocks, sq.data_in, sq.data_out,
             sq.uncompressed_data, sq.sparse_blocks, sq.frag_blocks,
             sq.frag_in, sq.frag_out, sq.uncompressed_frag,
             len(scanner.hits) - before))
    print("SQUASHFS data region [0x%x,0x%x): covered=%d of %d; gaps=%s"
          % (sq.data_region[0], sq.data_region[1], sq.data_covered,
             sq.data_region[1] - sq.data_region[0],
             ["[0x%x,0x%x)" % g for g in sq.data_gaps]))
    if sq.failures:
        print("SQUASHFS decompression failures: %d %s"
              % (len(sq.failures), sq.failures[:5]))

    # 2) zImage.
    zimg_base = P6_START + ZIMAGE_IN_P6
    zimg = c.read(zimg_base, ZIMAGE_LEN)
    if u32(zimg, 0x24) != 0x016F2818:
        print("FAIL zImage header magic at +0x24")
        return 2
    if u32(zimg, 0x2C) != ZIMAGE_LEN:
        print("FAIL zImage end field +0x2C = 0x%x" % u32(zimg, 0x2C))
        return 2
    gz = zimg.find(b"\x1f\x8b\x08", 0x100)
    if gz != ZIMAGE_GZIP_OFF:
        print("FAIL gzip magic at +0x%x, expected +0x%x" % (gz, ZIMAGE_GZIP_OFF))
        return 2
    dec = zlib.decompressobj(15 + 32)
    h = hashlib.sha256()
    pos = gz
    carry = b""
    out_total = 0
    before = len(scanner.hits)
    while pos < len(zimg) and not dec.eof:
        take = min(ZIMAGE_CHUNK, len(zimg) - pos)
        out = dec.decompress(zimg[pos:pos + take])
        pos += take
        prev = out_total
        out_total += len(out)
        h.update(out)
        scanner.search(carry + out, "zImage/decompressed Image",
                       unit_off=prev - len(carry), unique=len(out))
        carry = (carry + out)[-3:]
        out = b""
    stream_end = pos - len(dec.unused_data)
    image_sha = h.hexdigest()
    print("ZIMAGE: slice [0x%08X,+0x%X) gzip at +0x%x ends at +0x%x "
          "(container 0x%08X); trailing=%d; Image=%d bytes sha256=%s eof=%s "
          "LE hits=%d"
          % (zimg_base, ZIMAGE_LEN, gz, stream_end,
             zimg_base + stream_end, len(zimg) - stream_end, out_total,
             image_sha, dec.eof, len(scanner.hits) - before))
    if out_total != IMAGE_SIZE or image_sha != IMAGE_SHA:
        print("FAIL zImage decompression does not match the pinned Image")
        return 2
    del zimg

    # 3) Result.
    print("TOTAL: unique bytes covered=%d (P6 plaintext + squashfs "
          "decompressed + Image); search calls saw %d bytes; LE hits=%d "
          "(4-byte aligned=%d) BE-coincidences=%d"
          % (scanner.bytes_covered, scanner.bytes_searched, len(scanner.hits),
             scanner.aligned, scanner.be_hits))
    if scanner.hits:
        for i, hit in enumerate(scanner.hits):
            print("HIT %d: %s at unit offset 0x%x aligned4=%s"
                  % (i, hit["where"], hit["unit_off"], hit["aligned4"]))
            for path, foff in hit["owners"]:
                print("   owner: %s file offset 0x%x" % (path, foff))
            print("   context: %s" % hit["context_hex"])
            print("   ascii  : %s" % hit["context_ascii"])
    else:
        print("RESULT: no 0xF0000015 in any decompressed P6 unit "
              "(scoped negative)")

    # 4) Nothing-persisted discipline.
    only = {os.path.abspath(CONTAINER)}
    unexpected = sorted(set(guard.reads) - only)
    if unexpected:
        print("FAIL persist discipline: unexpected reads %s" % unexpected)
        return 2
    if guard.blocked != 1:
        print("FAIL persist discipline: %d blocked writes (expected 1 "
              "self-test)" % guard.blocked)
        return 2
    print("persist discipline: only opened path is the container; "
          "write attempts refused=%d" % guard.blocked)
    if "tempfile" in sys.modules:
        print("FAIL persist discipline: tempfile imported")
        return 2
    print("persist discipline: tempfile not imported")

    if args.check:
        ok = True
        checks = [
            (sha == CONTAINER_SHA, "container sha256"),
            (sq.bytes_used == 0x90EB00, "squashfs bytes_used"),
            (len(sq.dirs) + len(sq.files) + len(sq.symlinks) + len(sq.others)
             == sq.inode_count, "inode count reachable"),
            (not sq.failures, "no squashfs decompression failures"),
            (len(scanner.hits) == EXPECTED_HITS_TOTAL,
             "hit count == %d" % EXPECTED_HITS_TOTAL),
            (scanner.aligned == EXPECTED_ALIGNED_HITS,
             "aligned hit count == %d" % EXPECTED_ALIGNED_HITS),
            (sq.data_out == EXPECTED_SQ_DATA_OUT,
             "squashfs data decompressed == %d" % EXPECTED_SQ_DATA_OUT),
            (sq.frag_out == EXPECTED_SQ_FRAG_OUT,
             "squashfs fragments decompressed == %d" % EXPECTED_SQ_FRAG_OUT),
            (sq.meta_blocks == EXPECTED_SQ_METADATA_BLOCKS,
             "squashfs metadata blocks == %d" % EXPECTED_SQ_METADATA_BLOCKS),
            (not sq.data_gaps, "squashfs data region fully covered"),
        ]
        for good, label in checks:
            print("%s %s" % ("PASS" if good else "FAIL", label))
            ok = ok and good
        print("CHECK: %s" % ("PASS" if ok else "FAIL"))
        return 0 if ok else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
