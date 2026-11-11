#!/usr/bin/env python3
"""fat_parse.py -- read-only FAT16 geometry / FAT / directory parser for FPUPDATE.DAT.

Purpose
    Task T-007. Starting ONLY from a FAT boot sector (BPB) at a caller-supplied
    absolute offset, derive the volume geometry, audit the FAT(s), and print the
    root directory plus a depth-limited directory tree as *metadata only*
    (raw 8.3 name, long file name, attributes, size, first cluster, computed
    absolute byte offset of that cluster). Never writes, never copies file
    content out, never executes anything.

Safety model
    * Opens the image with mode "rb" only. No temp files, no writes anywhere.
    * Every computed offset and length is bounds-checked against the image size
      and against the end of the volume the BPB describes. A failed check is
      reported as FAIL with the exact attempted [start,end) range; it is never
      clamped, patched, or silently skipped.
    * Nothing read from the image is interpreted as code.

What it prints vs. what it does NOT print
    Printed: BPB fields, geometry arithmetic, FAT entry statistics, directory
    entry header fields, and SHA-256 digests of metadata regions (BPB sector,
    FAT copies, root-directory region). Hashes of in-memory ranges are
    reporting, not extraction.
    Not printed: any file content bytes, any carved output.

Usage
    python3 scripts/firmware-format/fat_parse.py IMAGE
    python3 scripts/firmware-format/fat_parse.py IMAGE --volumes 0xA3D20,0x78A3D20
    python3 scripts/firmware-format/fat_parse.py IMAGE --depth 2 --label 1.01

    IMAGE            path to FPUPDATE.DAT (read-only)
    --volumes LIST   comma-separated absolute hex/dec offsets of FAT boot sectors
                     (default: 0xA3D20,0x78A3D20 -- the two BPBs validated by T-003)
    --depth N        directory levels to list below the root (default 1 = root +
                     its subdirectories). 0 = root only.
    --label S        free-text label echoed in the header (e.g. firmware version)
    --max-entries N  per-directory safety cap on parsed entries (default 8192)
    --no-chain-check skip per-file FAT chain length verification (faster)

Exit status
    0  no check FAILed (DEVIATION/INFO notes may still be present)
    1  at least one check FAILed
    2  usage / I/O error

Severity model
    PASS       check ran and held.
    FAIL       a bounds, range, chain, or structural check failed. The exact
               attempted [start,end) and observed bytes are printed; nothing is
               clamped or patched.
    DEVIATION  a departure from a FAT-spec expectation that is fully
               characterised and does not prevent parsing -- currently only
               "FAT1 and FAT2 are not byte-identical". Reported with hashes,
               byte/range counts and the first differing absolute offset.
    INFO       arithmetic note or digest, not a pass/fail judgement.

Requirements: Python 3.9+ stdlib only. Tested with CPython 3.14.6 on macOS.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import struct
import sys

# ---------------------------------------------------------------------------
# Result bookkeeping
# ---------------------------------------------------------------------------

PASS = "PASS"
FAIL = "FAIL"
INFO = "INFO"
DEVIATION = "DEVIATION"
UNKNOWN = "UNKNOWN"


class Report:
    def __init__(self) -> None:
        self.checks: list[tuple[str, str, str]] = []
        self.failures = 0

    def add(self, status: str, name: str, detail: str = "") -> None:
        self.checks.append((status, name, detail))
        if status == FAIL:
            self.failures += 1

    def ok(self, name: str, detail: str = "") -> None:
        self.add(PASS, name, detail)

    def fail(self, name: str, detail: str = "") -> None:
        self.add(FAIL, name, detail)

    def info(self, name: str, detail: str = "") -> None:
        self.add(INFO, name, detail)

    def deviation(self, name: str, detail: str = "") -> None:
        """A departure from a FAT-spec expectation that is fully characterised
        and does not prevent parsing (e.g. an unwritten FAT mirror). Never used
        for bounds/range/chain errors, which are FAIL."""
        self.add(DEVIATION, name, detail)


class BoundsError(Exception):
    """Raised when a computed range falls outside the image or the volume."""


# ---------------------------------------------------------------------------
# Read-only image access
# ---------------------------------------------------------------------------


class Image:
    def __init__(self, path: str) -> None:
        self.path = path
        self.fh = open(path, "rb")
        st = os.fstat(self.fh.fileno())
        self.size = st.st_size

    def close(self) -> None:
        self.fh.close()

    def read(self, off: int, length: int, what: str = "range") -> bytes:
        """Read exactly `length` bytes at absolute `off`, or raise BoundsError."""
        if off < 0 or length < 0:
            raise BoundsError(f"{what}: negative offset/length off={off} len={length}")
        end = off + length
        if end < off:  # integer overflow guard (not reachable with int, kept explicit)
            raise BoundsError(f"{what}: offset arithmetic overflow off={off} len={length}")
        if end > self.size:
            raise BoundsError(
                f"{what}: [{hex(off)},{hex(end)}) exceeds image size "
                f"{hex(self.size)} ({self.size})"
            )
        self.fh.seek(off)
        data = self.fh.read(length)
        if len(data) != length:
            raise BoundsError(
                f"{what}: short read at {hex(off)}: wanted {length}, got {len(data)}"
            )
        return data

    def sha256(self, off: int, length: int, what: str = "range") -> str:
        return hashlib.sha256(self.read(off, length, what)).hexdigest()


def hx(n: int) -> str:
    return f"0x{n:X}"


def hxd(n: int) -> str:
    return f"{hx(n)} ({n})"


# ---------------------------------------------------------------------------
# BPB / geometry
# ---------------------------------------------------------------------------

ATTR_READ_ONLY = 0x01
ATTR_HIDDEN = 0x02
ATTR_SYSTEM = 0x04
ATTR_VOLUME_ID = 0x08
ATTR_DIRECTORY = 0x10
ATTR_ARCHIVE = 0x20
ATTR_LFN = 0x0F

EOC_MIN = 0xFFF8
BAD_CLUSTER = 0xFFF7
RESERVED_MIN = 0xFFF0
RESERVED_MAX = 0xFFF6


class Geometry:
    def __init__(self, base: int, bs: bytes, report: Report, img: "Image", tag: str):
        self.base = base
        self.tag = tag
        self.report = report
        self.img = img
        self.img_size = img.size

        if len(bs) != 512:
            raise BoundsError(f"{tag}: boot sector read gave {len(bs)} bytes")

        self.jump = bs[0:3]
        self.oem = bs[3:11]
        self.bytes_per_sector = struct.unpack_from("<H", bs, 11)[0]
        self.sectors_per_cluster = bs[13]
        self.reserved_sectors = struct.unpack_from("<H", bs, 14)[0]
        self.num_fats = bs[16]
        self.root_entries = struct.unpack_from("<H", bs, 17)[0]
        self.total_sectors_16 = struct.unpack_from("<H", bs, 19)[0]
        self.media = bs[21]
        self.fat_size_sectors = struct.unpack_from("<H", bs, 22)[0]
        self.sectors_per_track = struct.unpack_from("<H", bs, 24)[0]
        self.num_heads = struct.unpack_from("<H", bs, 26)[0]
        self.hidden_sectors = struct.unpack_from("<I", bs, 28)[0]
        self.total_sectors_32 = struct.unpack_from("<I", bs, 32)[0]
        self.fs_type = bs[54:62]
        self.boot_sig = bs[510:512]

        self.total_sectors = (
            self.total_sectors_16 if self.total_sectors_16 else self.total_sectors_32
        )
        # Derived in validate(); kept here for the arithmetic display.
        self.fat_start = 0
        self.fat_bytes = 0
        self.fat1_start = 0
        self.fat1_end = 0
        self.fat2_start = 0
        self.fat2_end = 0
        self.root_start = 0
        self.root_bytes = 0
        self.root_sectors = 0
        self.root_end = 0
        self.data_start = 0
        self.volume_end = 0
        self.cluster_bytes = 0
        self.total_clusters = 0
        self.remainder_sectors = 0
        self.valid = False
        self.fat_type = UNKNOWN

    # -- geometry -----------------------------------------------------------
    def derive(self) -> None:
        bps = self.bytes_per_sector
        spc = self.sectors_per_cluster
        rsv = self.reserved_sectors
        nfat = self.num_fats
        fsz = self.fat_size_sectors
        rde = self.root_entries
        tot = self.total_sectors

        self.fat_start = self.base + rsv * bps
        self.fat_bytes = fsz * bps
        self.fat1_start = self.fat_start
        self.fat1_end = self.fat1_start + self.fat_bytes
        self.fat2_start = self.fat1_end
        self.fat2_end = self.fat2_start + self.fat_bytes
        self.root_start = self.fat_start + nfat * fsz * bps
        self.root_bytes = rde * 32
        self.root_sectors = -(-self.root_bytes // bps)  # ceil
        self.root_end = self.root_start + self.root_sectors * bps
        self.data_start = self.root_end
        self.volume_end = self.base + tot * bps
        self.cluster_bytes = spc * bps
        data_sectors = tot - rsv - nfat * fsz - self.root_sectors
        self.data_sectors = data_sectors
        if spc > 0:
            self.total_clusters = data_sectors // spc  # floor; remainder reported
            self.remainder_sectors = data_sectors % spc
        else:
            self.total_clusters = 0
            self.remainder_sectors = 0

    def max_cluster(self) -> int:
        """Highest addressable cluster number (first data cluster is 2)."""
        return self.total_clusters + 1

    def cluster_offset(self, cluster: int) -> int:
        """Absolute byte offset of the first byte of `cluster`."""
        if cluster < 2:
            raise BoundsError(f"{self.tag}: cluster {cluster} < 2 is not a data cluster")
        if cluster > self.max_cluster():
            raise BoundsError(
                f"{self.tag}: cluster {cluster} > max {self.max_cluster()} "
                f"(total_clusters={self.total_clusters})"
            )
        off = self.data_start + (cluster - 2) * self.cluster_bytes
        if off + self.cluster_bytes > self.volume_end:
            raise BoundsError(
                f"{self.tag}: cluster {cluster} maps to [{hex(off)},"
                f"{hex(off + self.cluster_bytes)}) past volume end {hex(self.volume_end)}"
            )
        return off

    # -- validation ---------------------------------------------------------
    def validate(self) -> None:
        r = self.report
        t = self.tag
        ok = True

        if self.jump[0] not in (0xE9, 0xEB):
            r.fail(f"{t}: boot jump opcode", f"{self.jump.hex()!r} not 0xE9/0xEB")
            ok = False
        else:
            r.ok(f"{t}: boot jump opcode", self.jump.hex())

        if self.bytes_per_sector not in (512, 1024, 2048, 4096):
            r.fail(
                f"{t}: bytes/sector",
                f"{self.bytes_per_sector} not one of 512/1024/2048/4096",
            )
            ok = False
        else:
            r.ok(f"{t}: bytes/sector", str(self.bytes_per_sector))

        spc = self.sectors_per_cluster
        if spc == 0 or (spc & (spc - 1)) != 0 or spc > 128:
            r.fail(f"{t}: sectors/cluster", f"{spc} is not a power of two in 1..128")
            ok = False
        else:
            r.ok(f"{t}: sectors/cluster", str(spc))

        if self.reserved_sectors < 1:
            r.fail(f"{t}: reserved sectors", f"{self.reserved_sectors} < 1")
            ok = False
        else:
            r.ok(f"{t}: reserved sectors", str(self.reserved_sectors))

        if self.num_fats not in (1, 2):
            r.fail(f"{t}: number of FATs", f"{self.num_fats} not 1 or 2")
            ok = False
        else:
            r.ok(f"{t}: number of FATs", str(self.num_fats))

        if self.root_entries == 0 or self.root_entries % 16 != 0:
            r.fail(
                f"{t}: root entry count",
                f"{self.root_entries} is 0 or not a multiple of 16",
            )
            ok = False
        else:
            r.ok(f"{t}: root entry count", str(self.root_entries))

        if self.fat_size_sectors == 0:
            r.fail(f"{t}: sectors/FAT", "0")
            ok = False
        else:
            r.ok(f"{t}: sectors/FAT", str(self.fat_size_sectors))

        if self.media != 0xF0 and self.media < 0xF8:
            r.fail(f"{t}: media descriptor", hx(self.media) + " outside 0xF0/0xF8..0xFF")
            ok = False
        else:
            r.ok(f"{t}: media descriptor", hx(self.media))

        if self.total_sectors_16 and self.total_sectors_32:
            r.fail(
                f"{t}: total sectors",
                "both tot16 and tot32 are non-zero "
                f"({self.total_sectors_16}/{self.total_sectors_32})",
            )
            ok = False
        elif self.total_sectors == 0:
            r.fail(f"{t}: total sectors", "both tot16 and tot32 are zero")
            ok = False
        else:
            r.ok(
                f"{t}: total sectors",
                f"tot16={self.total_sectors_16} tot32={self.total_sectors_32} "
                f"-> {self.total_sectors}",
            )

        if self.boot_sig != b"\x55\xaa":
            r.fail(f"{t}: boot signature at base+0x1FE", self.boot_sig.hex())
            ok = False
        else:
            r.ok(f"{t}: boot signature at base+0x1FE", "55aa")

        if not ok:
            r.info(f"{t}: geometry", "not derived further because a BPB field FAILed")
            self.valid = False
            return

        self.derive()

        # Volume must fit inside the image.
        if self.volume_end > self.img_size:
            r.fail(
                f"{t}: volume extent",
                f"[{hx(self.base)},{hx(self.volume_end)}) exceeds image size "
                f"{hxd(self.img_size)}",
            )
            self.valid = False
            return
        r.ok(
            f"{t}: volume extent within image",
            f"[{hxd(self.base)},{hxd(self.volume_end)}) length {hxd(self.volume_end - self.base)}",
        )

        if self.data_start > self.volume_end:
            r.fail(
                f"{t}: data area start",
                f"{hxd(self.data_start)} past volume end {hxd(self.volume_end)}",
            )
            self.valid = False
            return

        if self.root_end > self.volume_end:
            r.fail(
                f"{t}: root directory extent",
                f"[{hxd(self.root_start)},{hxd(self.root_end)}) past volume end",
            )
            self.valid = False
            return
        r.ok(
            f"{t}: root directory extent within volume",
            f"[{hxd(self.root_start)},{hxd(self.root_end)})",
        )

        if self.fat2_end > self.volume_end:
            r.fail(
                f"{t}: FAT copies extent",
                f"[{hxd(self.fat1_start)},{hxd(self.fat2_end)}) past volume end",
            )
            self.valid = False
            return
        r.ok(
            f"{t}: FAT copies extent within volume",
            f"[{hxd(self.fat1_start)},{hxd(self.fat2_end)})",
        )

        # FAT type by cluster count (Microsoft FAT specification thresholds).
        n = self.total_clusters
        if n < 4085:
            self.fat_type = "FAT12"
        elif n <= 65524:
            self.fat_type = "FAT16"
        else:
            self.fat_type = "FAT32-or-larger"
        if self.fat_type != "FAT16":
            r.fail(
                f"{t}: FAT type by cluster count",
                f"{n} clusters -> {self.fat_type} (expected FAT16, 4085..65524)",
            )
        else:
            r.ok(f"{t}: FAT type by cluster count", f"{n} clusters -> FAT16")

        # FAT capacity must cover every cluster plus the two reserved entries.
        entries = self.fat_bytes // 2
        need = n + 2
        if entries < need:
            r.fail(
                f"{t}: FAT capacity",
                f"{entries} entries < {need} needed (clusters {n} + 2)",
            )
        else:
            r.ok(
                f"{t}: FAT capacity",
                f"{entries} entries >= {need} needed (clusters {n} + 2), "
                f"{entries - need} slack entries",
            )

        if self.remainder_sectors:
            r.info(
                f"{t}: data-area remainder",
                f"{self.data_sectors} data sectors / {self.sectors_per_cluster} "
                f"sectors-per-cluster = {n} clusters with {self.remainder_sectors} "
                f"sector(s) left over (not addressable as a whole cluster; "
                f"geometry note, not a parse failure)",
            )

        self.valid = True

    # -- FAT ----------------------------------------------------------------
    def fat_read(self, copy: int) -> bytes:
        start = self.fat1_start if copy == 1 else self.fat2_start
        return self.img.read(start, self.fat_bytes, f"{self.tag}: FAT{copy}")

    def fat_entry(self, fat: bytes, cluster: int) -> int:
        if cluster < 0 or (cluster + 1) * 2 > len(fat):
            raise BoundsError(f"{self.tag}: FAT entry {cluster} outside FAT")
        return struct.unpack_from("<H", fat, cluster * 2)[0]


# ---------------------------------------------------------------------------
# Directory entries
# ---------------------------------------------------------------------------


class DirEntry:
    __slots__ = (
        "index",
        "abs_offset",
        "name83",
        "lfn",
        "lfn_status",
        "attr",
        "size",
        "cluster",
        "cluster_offset",
        "chain",
        "issues",
    )

    def __init__(self) -> None:
        self.index = -1
        self.abs_offset = 0
        self.name83 = ""
        self.lfn = None
        self.lfn_status = ""
        self.attr = 0
        self.size = 0
        self.cluster = 0
        self.cluster_offset = None
        self.chain: list[int] = []
        self.issues: list[str] = []


def decode_83(raw: bytes) -> str:
    name = bytearray(raw[0:8])
    ext = bytearray(raw[8:11])
    if name and name[0] == 0x05:  # 0xE5 escaped as 0x05
        name[0] = 0xE5
    base = bytes(name).decode("cp437", "replace").rstrip(" ")
    ex = bytes(ext).decode("cp437", "replace").rstrip(" ")
    return f"{base}.{ex}" if ex else base


def lfn_checksum(short11: bytes) -> int:
    s = 0
    for b in short11:
        s = (((s & 1) << 7) + (s >> 1) + b) & 0xFF
    return s


def attr_text(attr: int) -> str:
    if attr & ATTR_LFN == ATTR_LFN:
        return "LFN"
    out = []
    for bit, name in (
        (ATTR_DIRECTORY, "DIR"),
        (ATTR_VOLUME_ID, "VOL"),
        (ATTR_READ_ONLY, "RO"),
        (ATTR_HIDDEN, "HID"),
        (ATTR_SYSTEM, "SYS"),
        (ATTR_ARCHIVE, "ARC"),
    ):
        if attr & bit:
            out.append(name)
    return "+".join(out) if out else "plain"


def parse_dir_region(
    raw: bytes,
    region_abs: int,
    geo: Geometry,
    report: Report,
    max_entries: int,
    tag: str,
) -> list[DirEntry]:
    """Parse consecutive 32-byte entries from one in-memory directory region."""
    entries: list[DirEntry] = []
    lfn_parts: list[tuple[int, bytes]] = []
    count = len(raw) // 32
    for i in range(min(count, max_entries)):
        off = i * 32
        rec = raw[off : off + 32]
        abs_off = region_abs + off
        first = rec[0]
        if first == 0x00:
            break  # end of directory
        if first == 0xE5:
            lfn_parts.clear()
            continue  # deleted
        attr = rec[11]
        if (attr & 0x3F) == ATTR_LFN:
            seq = first & 0x1F
            lfn_parts.append((seq, rec))
            continue
        e = DirEntry()
        e.index = i
        e.abs_offset = abs_off
        e.attr = attr
        e.name83 = decode_83(rec)
        e.size = struct.unpack_from("<I", rec, 28)[0]
        e.cluster = struct.unpack_from("<H", rec, 26)[0]
        if lfn_parts:
            e.lfn, e.lfn_status = reassemble_lfn(lfn_parts, rec[0:11])
            lfn_parts = []
        else:
            e.lfn_status = "none"
        entries.append(e)
        if len(entries) > max_entries:
            report.fail(f"{tag}: entry cap", f"more than {max_entries} entries")
            break
    return entries


def reassemble_lfn(parts: list[tuple[int, bytes]], short11: bytes) -> tuple[str | None, str]:
    """parts: (sequence number, 32-byte record) in physical order."""
    if not parts:
        return None, "none"
    seqs = [p[0] for p in parts]
    expect = list(range(len(parts), 0, -1))
    chk = lfn_checksum(short11)
    for _, rec in parts:
        if rec[13] != chk:
            return None, f"checksum MISMATCH (expected {chk:02X})"
    if seqs != expect:
        return None, f"sequence {seqs} != expected {expect}"
    chars = bytearray()
    for seq, rec in sorted(parts, key=lambda p: p[0]):
        for a, b in ((1, 11), (14, 26), (28, 32)):
            chars += rec[a:b]
    try:
        text = bytes(chars).decode("utf-16-le", "replace")
    except Exception:  # pragma: no cover - defensive
        return None, "utf-16 decode error"
    # Terminate at first NUL, drop 0xFFFF padding.
    out = []
    for ch in text:
        if ch == "\x00":
            break
        if ch == "\uffff":
            continue
        out.append(ch)
    return "".join(out), "ok"


def follow_chain(fat: bytes, geo: Geometry, start: int, tag: str, report: Report) -> list[int]:
    """Return the cluster chain starting at `start`, or as far as safely possible."""
    chain: list[int] = []
    seen: set[int] = set()
    c = start
    limit = geo.total_clusters + 2
    while True:
        if c in seen:
            report.fail(f"{tag}: FAT loop", f"cluster {c} revisited")
            break
        if len(chain) > geo.total_clusters:
            report.fail(f"{tag}: FAT chain length", "exceeds total cluster count")
            break
        seen.add(c)
        if c < 2 or c > geo.max_cluster():
            report.fail(
                f"{tag}: FAT chain out of range",
                f"cluster {c} outside 2..{geo.max_cluster()}",
            )
            break
        chain.append(c)
        nxt = geo.fat_entry(fat, c)
        if nxt >= EOC_MIN:
            break
        if nxt == BAD_CLUSTER:
            report.fail(f"{tag}: FAT chain hits bad-cluster mark", f"cluster {c}")
            break
        if nxt == 0:
            report.fail(f"{tag}: FAT chain hits free entry", f"cluster {c} -> 0")
            break
        if 0xFFF0 <= nxt <= 0xFFF6:
            report.fail(f"{tag}: FAT chain hits reserved value", f"cluster {c} -> {hx(nxt)}")
            break
        if nxt == 1:
            report.fail(f"{tag}: FAT chain hits reserved value 1", f"cluster {c}")
            break
        c = nxt
        limit -= 1
        if limit <= 0:
            report.fail(f"{tag}: FAT chain iteration limit", "aborted")
            break
    return chain


def read_chain(
    geo: Geometry,
    chain: list[int],
    report: Report | None = None,
    tag: str = "",
    max_clusters: int = 2048,
) -> tuple[bytes, int]:
    """Concatenate cluster payloads for a directory chain (metadata only).

    A directory chain longer than `max_clusters` is implausible for this
    container (512 root entries, 2048-byte clusters); it is reported and
    truncated rather than read without bound.
    """
    if len(chain) > max_clusters:
        if report is not None:
            report.fail(
                f"{tag}: directory chain length",
                f"{len(chain)} clusters exceeds cap {max_clusters}; truncated",
            )
        chain = chain[:max_clusters]
    buf = bytearray()
    total = 0
    for c in chain:
        off = geo.cluster_offset(c)
        data = geo.img.read(off, geo.cluster_bytes, f"{geo.tag}: cluster {c}")
        total += len(data)
        buf += data
    return bytes(buf), total


# ---------------------------------------------------------------------------
# Per-volume analysis
# ---------------------------------------------------------------------------


def analyse_volume(
    img: Image,
    base: int,
    tag: str,
    depth: int,
    max_entries: int,
    chain_check: bool,
    out: list[str],
) -> Report:
    report = Report()
    out.append("")
    out.append("=" * 78)
    out.append(f"VOLUME {tag} -- BPB at {hxd(base)}")
    out.append("=" * 78)

    try:
        bs = img.read(base, 512, f"{tag}: boot sector")
    except BoundsError as exc:
        report.fail(f"{tag}: boot sector read", str(exc))
        out.append(f"  FAIL: {exc}")
        return report

    report.ok(f"{tag}: boot sector read", f"512 bytes at {hxd(base)}")
    report.info(f"{tag}: boot sector sha256", hashlib.sha256(bs).hexdigest())

    try:
        geo = Geometry(base, bs, report, img, tag)
        geo.validate()
    except BoundsError as exc:
        report.fail(f"{tag}: geometry", str(exc))
        out.append(f"  FAIL: {exc}")
        return report

    # --- BPB table ------------------------------------------------------
    out.append("BPB fields (decoded little-endian):")
    fields = [
        ("jump", "+0x00", geo.jump.hex()),
        ("OEM name", "+0x03", repr(geo.oem)),
        ("bytes/sector", "+0x0B", str(geo.bytes_per_sector)),
        ("sectors/cluster", "+0x0D", str(geo.sectors_per_cluster)),
        ("reserved sectors", "+0x0E", str(geo.reserved_sectors)),
        ("number of FATs", "+0x10", str(geo.num_fats)),
        ("root entries", "+0x11", str(geo.root_entries)),
        ("total sectors 16", "+0x13", str(geo.total_sectors_16)),
        ("media descriptor", "+0x15", hx(geo.media)),
        ("sectors/FAT", "+0x16", str(geo.fat_size_sectors)),
        ("sectors/track", "+0x18", str(geo.sectors_per_track)),
        ("heads", "+0x1A", str(geo.num_heads)),
        ("hidden sectors", "+0x1C", str(geo.hidden_sectors)),
        ("total sectors 32", "+0x20", str(geo.total_sectors_32)),
        ("FS type string", "+0x36", repr(geo.fs_type)),
        ("boot signature", "+0x1FE", geo.boot_sig.hex()),
    ]
    for name, rel, val in fields:
        out.append(f"  {name:<18} {rel:<7} {val}")

    if not geo.valid:
        out.append("  geometry INVALID -- parser stops here for this volume")
        return report

    # --- geometry arithmetic --------------------------------------------
    bps, spc, rsv = geo.bytes_per_sector, geo.sectors_per_cluster, geo.reserved_sectors
    nfat, fsz, rde = geo.num_fats, geo.fat_size_sectors, geo.root_entries
    tot = geo.total_sectors
    out.append("")
    out.append("Derived geometry (from the BPB fields above only):")
    out.append(f"  volume            [{hxd(base)},{hxd(geo.volume_end)})")
    out.append(f"  volume length     {tot} sectors x {bps} B = {hxd(tot * bps)}")
    out.append(f"  cluster size      {spc} sectors x {bps} B = {geo.cluster_bytes} B")
    out.append(f"  FAT start         base + reserved x bps = {hxd(base)} + {rsv}x{bps}")
    out.append(f"                    = {hxd(geo.fat_start)}")
    out.append(f"  FAT bytes         sectors/FAT x bps = {fsz} x {bps} = {hxd(geo.fat_bytes)}")
    out.append(f"  FAT1              [{hxd(geo.fat1_start)},{hxd(geo.fat1_end)})")
    out.append(f"  FAT2              [{hxd(geo.fat2_start)},{hxd(geo.fat2_end)})")
    out.append(
        f"  root dir start    FAT start + FATs x FAS = {hxd(geo.fat_start)} + "
        f"{nfat}x{fsz}x{bps} = {hxd(geo.root_start)}"
    )
    out.append(
        f"  root dir bytes    root_entries x 32 = {rde} x 32 = {geo.root_bytes} "
        f"-> {geo.root_sectors} sectors (ceil), padding {geo.root_sectors * bps - geo.root_bytes} B"
    )
    out.append(f"  root dir          [{hxd(geo.root_start)},{hxd(geo.root_end)})")
    out.append(f"  data area start   {hxd(geo.data_start)}")
    out.append(
        f"  data sectors      tot - reserved - FATs x FAS - root sectors = {tot} - {rsv} - "
        f"{nfat}x{fsz} - {geo.root_sectors} = {geo.data_sectors}"
    )
    out.append(
        f"  total clusters    {geo.data_sectors} // {spc} = {geo.total_clusters} "
        f"(remainder {geo.remainder_sectors} sector(s))"
    )
    out.append(f"  valid clusters    2..{geo.max_cluster()}")
    out.append(
        f"  cluster->offset   abs(c) = {hxd(geo.data_start)} + (c - 2) x {geo.cluster_bytes}"
    )
    out.append(
        f"  FAT entry offset  abs(c) = {hxd(geo.fat1_start)} + 2 x c"
    )
    out.append(f"  FAT type          {geo.fat_type}")

    # --- FAT audit -------------------------------------------------------
    try:
        fat1 = geo.fat_read(1)
        report.ok(f"{tag}: FAT1 read", f"{hxd(geo.fat_bytes)} B at {hxd(geo.fat1_start)}")
    except BoundsError as exc:
        report.fail(f"{tag}: FAT1 read", str(exc))
        return report
    fat2 = None
    if nfat >= 2:
        try:
            fat2 = geo.fat_read(2)
            report.ok(f"{tag}: FAT2 read", f"{hxd(geo.fat_bytes)} B at {hxd(geo.fat2_start)}")
        except BoundsError as exc:
            report.fail(f"{tag}: FAT2 read", str(exc))
            fat2 = None

    out.append("")
    out.append("FAT audit:")
    out.append(f"  FAT1 sha256       {hashlib.sha256(fat1).hexdigest()}")
    if fat2 is not None:
        out.append(f"  FAT2 sha256       {hashlib.sha256(fat2).hexdigest()}")
        if fat1 == fat2:
            report.ok(f"{tag}: FAT1 == FAT2", "byte-identical copies")
            out.append("  copies            byte-identical")
        else:
            diffs = [i for i in range(len(fat1)) if fat1[i] != fat2[i]]
            ranges: list[tuple[int, int]] = []
            s = prev = diffs[0]
            for d in diffs[1:]:
                if d != prev + 1:
                    ranges.append((s, prev))
                    s = d
                prev = d
            ranges.append((s, prev))
            report.deviation(
                f"{tag}: FAT1 == FAT2 (mirrored-FAT expectation)",
                f"copies DIFFER in {len(diffs)} byte(s) over {len(ranges)} range(s); "
                f"first at FAT-relative {hxd(diffs[0])} = absolute "
                f"{hxd(geo.fat1_start + diffs[0])}",
            )
            out.append(
                f"  copies            DIFFER: {len(diffs)} of {len(fat1)} bytes, "
                f"{len(ranges)} contiguous range(s)"
            )
            out.append(
                f"  first difference  FAT-relative {hxd(diffs[0])} (absolute "
                f"{hxd(geo.fat1_start + diffs[0])}); FAT1={fat1[diffs[0]]:02x} "
                f"FAT2={fat2[diffs[0]]:02x}"
            )
            for a, b in ranges[:10]:
                out.append(
                    f"    range {hxd(a)}..{hxd(b)} ({b - a + 1} B): "
                    f"FAT1[{a}:{b + 1}]={fat1[a:b+1].hex()} "
                    f"FAT2[{a}:{b + 1}]={fat2[a:b+1].hex()}"
                )
            if len(ranges) > 10:
                out.append(f"    ... {len(ranges) - 10} further range(s) omitted")

    # first entries vs media descriptor
    e0 = geo.fat_entry(fat1, 0)
    e1 = geo.fat_entry(fat1, 1)
    if (e0 & 0xFF) == geo.media and (e0 & 0xFF00) == 0xFF00:
        report.ok(
            f"{tag}: FAT[0] vs media descriptor",
            f"FAT[0]={hx(e0)} low byte matches media {hx(geo.media)}, high byte 0xFF",
        )
    else:
        report.fail(
            f"{tag}: FAT[0] vs media descriptor",
            f"FAT[0]={hx(e0)} vs media {hx(geo.media)}",
        )
    if e1 == 0xFFFF:
        report.ok(f"{tag}: FAT[1]", f"{hx(e1)} == 0xFFFF")
    else:
        report.fail(f"{tag}: FAT[1]", f"{hx(e1)} != 0xFFFF")
    out.append(f"  FAT[0], FAT[1]    {hx(e0)}, {hx(e1)}")

    def count_entries(fat: bytes, hi: int) -> dict[str, int]:
        free = used = eoc = bad = res = 0
        hi = min(hi, len(fat) // 2 - 2)
        for c in range(2, hi + 2):
            v = struct.unpack_from("<H", fat, c * 2)[0]
            if v == 0:
                free += 1
            elif v >= EOC_MIN:
                eoc += 1
            elif v == BAD_CLUSTER:
                bad += 1
            elif 0xFFF0 <= v <= 0xFFF6 or v == 1:
                res += 1
            else:
                used += 1
        return {"free": free, "used": used, "eoc": eoc, "bad": bad, "reserved": res}

    for label, fat in (("FAT1", fat1), ("FAT2", fat2)):
        if fat is None:
            continue
        c_in = count_entries(fat, geo.total_clusters)
        total_entries = len(fat) // 2
        c_all = count_entries(fat, total_entries - 2)
        out.append(
            f"  {label} in-range    free={c_in['free']} used={c_in['used']} "
            f"eoc={c_in['eoc']} bad={c_in['bad']} reserved={c_in['reserved']} "
            f"(clusters 2..{geo.max_cluster()})"
        )
        out.append(
            f"  {label} full table  free={c_all['free']} used={c_all['used']} "
            f"eoc={c_all['eoc']} bad={c_all['bad']} reserved={c_all['reserved']} "
            f"(entries 2..{total_entries - 1})"
        )
        if c_in["bad"]:
            report.fail(f"{tag}: {label} bad clusters", str(c_in["bad"]))

    # --- root directory --------------------------------------------------
    try:
        root_raw = img.read(geo.root_start, geo.root_bytes, f"{tag}: root directory")
    except BoundsError as exc:
        report.fail(f"{tag}: root directory read", str(exc))
        return report
    report.ok(f"{tag}: root directory read", f"{geo.root_bytes} B at {hxd(geo.root_start)}")
    out.append(f"  root dir sha256   {hashlib.sha256(root_raw).hexdigest()}")

    root_entries = parse_dir_region(
        root_raw, geo.root_start, geo, report, max_entries, f"{tag}: root"
    )
    out.append("")
    out.append(f"Root directory ({geo.root_entries} slots, {len(root_entries)} live entries):")
    out.extend(
        format_entry_lines(root_entries, geo, report, f"{tag}: root", chain_check, fat1)
    )

    # in-range check for every root entry cluster
    for e in root_entries:
        if e.attr & ATTR_VOLUME_ID and not (e.attr & ATTR_DIRECTORY):
            continue
        if e.cluster == 0:
            report.info(
                f"{tag}: root entry {e.name83!r} cluster",
                "0 (empty file/dir; not an error for size 0)",
            )
            continue
        if 2 <= e.cluster <= geo.max_cluster():
            report.ok(
                f"{tag}: root entry {e.name83!r} cluster in range",
                f"{e.cluster} in 2..{geo.max_cluster()}",
            )
        else:
            report.fail(
                f"{tag}: root entry {e.name83!r} cluster in range",
                f"{e.cluster} outside 2..{geo.max_cluster()}",
            )

    # --- one-level (or deeper) tree --------------------------------------
    if depth > 0:
        out.append("")
        out.append(f"Directory tree below root, depth {depth} (metadata only):")
        walk_dirs(
            geo, fat1, root_entries, depth, max_entries, chain_check, report, out, 1,
            f"{tag}:/",
        )

    return report


def format_entry_lines(
    entries: list[DirEntry],
    geo: Geometry,
    report: Report,
    tag: str,
    chain_check: bool,
    fat: bytes,
    prefix: str = "  ",
) -> list[str]:
    lines = []
    for e in entries:
        lfn = e.lfn if e.lfn is not None else ""
        lfn_note = ""
        if e.lfn is None and e.lfn_status not in ("none", ""):
            lfn_note = f"  [LFN {e.lfn_status}]"
        off_txt = "none"
        if e.cluster and e.cluster >= 2:
            try:
                off_txt = hxd(geo.cluster_offset(e.cluster))
            except BoundsError as exc:
                off_txt = "OUT-OF-RANGE"
                e.issues.append(str(exc))
        elif e.cluster == 0:
            off_txt = "none (cluster 0)"
        size_txt = f"{e.size}" if not (e.attr & ATTR_DIRECTORY) else "-"
        lines.append(
            f"{prefix}[{e.index:>3}] off={hxd(e.abs_offset)} "
            f"name={e.name83!r:<16} attr=0x{e.attr:02X} ({attr_text(e.attr)}) "
            f"size={size_txt:<10} cluster={e.cluster:<6} @{off_txt}"
            + (f" lfn={lfn!r}" if lfn else "")
            + lfn_note
        )
        for issue in e.issues:
            lines.append(f"{prefix}     ISSUE: {issue}")
        if chain_check and not (e.attr & ATTR_DIRECTORY) and e.cluster >= 2 and e.size > 0:
            try:
                chain = follow_chain(fat, geo, e.cluster, f"{tag}: {e.name83}", report)
            except BoundsError as exc:
                lines.append(f"{prefix}     chain: FAIL {exc}")
                continue
            need = -(-e.size // geo.cluster_bytes)
            status = "OK" if len(chain) >= need else "SHORT"
            extra = len(chain) - need
            report.add(
                PASS if status == "OK" else FAIL,
                f"{tag}: {e.name83} chain covers size",
                f"{len(chain)} cluster(s) for {e.size} B needing {need} "
                f"({geo.cluster_bytes} B/cluster), slack {extra}",
            )
            lines.append(
                f"{prefix}     chain: {len(chain)} cluster(s) "
                f"[{chain[0]}..{chain[-1]}] need {need} -> {status}"
            )
    return lines


def walk_dirs(
    geo: Geometry,
    fat: bytes,
    entries: list[DirEntry],
    depth: int,
    max_entries: int,
    chain_check: bool,
    report: Report,
    out: list[str],
    level: int,
    path: str,
) -> None:
    for e in entries:
        if not (e.attr & ATTR_DIRECTORY) or e.attr & ATTR_VOLUME_ID:
            continue
        if e.name83 in (".", ".."):
            continue
        full = f"{path}{e.name83}"
        out.append("")
        out.append(f"  DIR {full}  first-cluster={e.cluster}")
        if e.cluster < 2 or e.cluster > geo.max_cluster():
            report.fail(f"{geo.tag}: dir {full}", f"start cluster {e.cluster} out of range")
            out.append(f"    FAIL: start cluster {e.cluster} outside 2..{geo.max_cluster()}")
            continue
        try:
            chain = follow_chain(fat, geo, e.cluster, f"{geo.tag}: dir {full}", report)
        except BoundsError as exc:
            report.fail(f"{geo.tag}: dir {full}", str(exc))
            out.append(f"    FAIL: {exc}")
            continue
        report.ok(
            f"{geo.tag}: dir {full} chain",
            f"{len(chain)} cluster(s) {chain[:8]}"
            + ("..." if len(chain) > 8 else ""),
        )
        out.append(f"    chain: {len(chain)} cluster(s) {chain}")
        try:
            raw, total = read_chain(geo, chain, report, f"{geo.tag}: dir {full}")
        except BoundsError as exc:
            report.fail(f"{geo.tag}: dir {full} read", str(exc))
            out.append(f"    FAIL: {exc}")
            continue
        sub = parse_dir_region(raw, geo.cluster_offset(chain[0]), geo, report, max_entries, full)
        out.append(f"    entries ({len(sub)} live):")
        out.extend(format_entry_lines(sub, geo, report, full, chain_check, fat, prefix="      "))
        if level < depth:
            walk_dirs(
                geo, fat, [s for s in sub if s.name83 not in (".", "..")],
                depth, max_entries, chain_check, report, out, level + 1, full + "/",
            )


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------


def parse_volume_args(text: str) -> list[int]:
    vals = []
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        vals.append(int(part, 0))  # base 0 -> 0x.. accepted
    if not vals:
        raise argparse.ArgumentTypeError("no volume offsets given")
    return vals


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(
        description="Read-only FAT16 geometry/FAT/directory parser (no extraction)."
    )
    ap.add_argument("image", help="path to FPUPDATE.DAT (opened read-only)")
    ap.add_argument(
        "--volumes",
        default="0xA3D20,0x78A3D20",
        help="comma-separated absolute boot-sector offsets (default 0xA3D20,0x78A3D20)",
    )
    ap.add_argument("--depth", type=int, default=1, help="directory levels below root")
    ap.add_argument("--label", default="", help="free-text label for the report header")
    ap.add_argument("--max-entries", type=int, default=8192)
    ap.add_argument("--no-chain-check", action="store_true")
    ap.add_argument("--tags", default="A,B", help="volume names, e.g. A,B")
    ap.add_argument(
        "--verbose", action="store_true", help="list every PASS check in the summary"
    )
    args = ap.parse_args(argv)

    try:
        offsets = parse_volume_args(args.volumes)
    except (ValueError, argparse.ArgumentTypeError) as exc:
        print(f"error: bad --volumes: {exc}", file=sys.stderr)
        return 2
    tags = [t.strip() for t in args.tags.split(",") if t.strip()]
    if len(tags) < len(offsets):
        tags = [f"vol{i}" for i in range(len(offsets))]

    try:
        img = Image(args.image)
    except OSError as exc:
        print(f"error: cannot open {args.image}: {exc}", file=sys.stderr)
        return 2

    out: list[str] = []
    out.append("fat_parse.py -- read-only FAT16 parse (no extraction, no execution)")
    out.append(f"image        {args.image}")
    out.append(f"image size   {hxd(img.size)}")
    out.append(f"image sha256 {img.sha256(0, img.size, 'whole image')}")
    if args.label:
        out.append(f"label        {args.label}")
    out.append(f"python       {sys.version.split()[0]}")
    out.append(f"volumes      {', '.join(hxd(o) for o in offsets)}")
    out.append(f"depth        {args.depth}")

    all_reports = []
    for tag, off in zip(tags, offsets):
        all_reports.append(
            analyse_volume(
                img,
                off,
                tag,
                args.depth,
                args.max_entries,
                not args.no_chain_check,
                out,
            )
        )
    img.close()

    print("\n".join(out))
    print("")
    print("=" * 78)
    print(
        "CHECK SUMMARY (FAIL/DEVIATION/INFO always; PASS lines only with --verbose)"
    )
    print("=" * 78)
    total_fail = 0
    total_pass = 0
    for tag, rep in zip(tags, all_reports):
        passes = [c for c in rep.checks if c[0] == PASS]
        fails = [c for c in rep.checks if c[0] == FAIL]
        infos = [c for c in rep.checks if c[0] == INFO]
        devs = [c for c in rep.checks if c[0] == DEVIATION]
        total_fail += len(fails)
        total_pass += len(passes)
        print(
            f"volume {tag}: {len(passes)} PASS, {len(fails)} FAIL, "
            f"{len(devs)} DEVIATION, {len(infos)} INFO"
        )
        if args.verbose:
            for _, name, detail in passes:
                print(f"  [PASS] {name}" + (f" -- {detail}" if detail else ""))
        for _, name, detail in infos:
            print(f"  [INFO] {name}" + (f" -- {detail}" if detail else ""))
        for _, name, detail in devs:
            print(f"  [DEVIATION] {name}" + (f" -- {detail}" if detail else ""))
        for _, name, detail in fails:
            print(f"  [FAIL] {name}" + (f" -- {detail}" if detail else ""))
    print("")
    print(f"TOTALS: {total_pass} PASS, {total_fail} FAIL")
    print("RESULT:", "PASS (no FAIL; see DEVIATION lines)" if total_fail == 0 else "FAIL")
    return 0 if total_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
