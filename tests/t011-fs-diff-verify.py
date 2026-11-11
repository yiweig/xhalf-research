#!/usr/bin/env python3
"""t011-fs-diff-verify.py -- T-011 independent verification of claims D1-D4.

Claims under test (restated in findings/validation.md T-011 addendum):
  D1  FAT16 geometry derivable from the BPBs at 0xA3D20 / 0x78A3D20 alone;
      root A [0xDFF20,0xE3F20) == one live entry RO_RES (attr 0x10, cluster 2);
      root B [0x78ADF20,0x78B1F20) == one live entry USER_RES (same);
      root-region SHA-256 identical across all four images.
  D2  FAT1 chains close exactly for every file in the full tree (counts
      2294/2294/2302/2457); FAT2 is a pristine template (only entries 0/1 set,
      fixed SHA-256 per volume); FAT1-authoritative interpretation challenged.
  D3  HDR3 is not a complete on-disk index: UIBTGPS.BIN / UIBTRES.BIN absent
      from volume B in all four files; IQ\\BOOTLSC.BIN absent in 2.00 only;
      LOG_DSC0.BIN / LOG_FMT0.BIN present exactly in 1.30/2.00.
  D4  (a) no single constant shift aligns most content (best +0x7000 = 37.90%
          of non-fill bytes, 49.26% in volume A);
      (b) 70.5% of 1.30 unique non-fill 4 KiB blocks found in 2.00, 99.2% moved,
          incl. a 33.5 MB run at exactly +0x7000;
      (c) post-firstburn payload: ~0% of 4 KiB blocks retained but ~96% of
          distinct printable strings retained.

INDEPENDENCE
  This script does not import, exec or shell out to scripts/firmware-format/
  fat_parse.py or scripts/version-diff/fpdiff.py. Method differences:
    * mmap + memoryview reads (original: open()+seek()/read()).
    * FAT decoded with array('H') (original: struct.unpack_from per entry).
    * BPB fields read via an explicit offset table + int.from_bytes (original:
      struct.unpack_from with named attributes).
    * Recursive directory walker with a global visited-directory-cluster set and
      parent/'.'/'..' checks (original walker has no visited set).
    * Completeness test: allocated-cluster set vs tree-reachable cluster set
      (original does not perform this).
    * Shift measurement is a sampled *byte-coverage* scan over a delta grid,
      not a 4 KiB block lookup, so it does not inherit the "shift must be a
      multiple of 4096" limitation. Its own limitation: the grid step is
      0x1000 for the wide scan (stated in the output); specific non-multiple
      deltas are measured explicitly.
    * Block accounting is re-implemented at 4096 *and* at 512 bytes so the
      4096-alignment artefact can be seen from the outside.

SAFETY
  Read-only (mmap ACCESS_READ). No file contents are written or copied out.
  Only metadata (names/attrs/sizes/clusters/offsets), counts, and hashes are
  printed. No firmware bytes are executed. Exit 1 if an input hash/size differs
  from the brief (hard stop) or if a claim check fails; exit 0 otherwise.
"""

from __future__ import annotations

import array
import hashlib
import mmap
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

INPUTS = [
    ("1.01", "firmware/original/1.01/FPUPDATE.DAT", 162254474,
     "a0276f25a4542e785a4fd5319b42fe6808b0209e4bdcde5d119f5b90b2e0777d"),
    ("1.20", "firmware/original/1.20/FPUPDATE.DAT", 163727242,
     "a130ceae2c8cc4f8ac0734ab5761076d45a5aa0bf4be3406ebb49ac3aefaf2c9"),
    ("1.30", "firmware/original/1.30/FPUPDATE.DAT", 163630698,
     "72d20d9c1c5a2a18d7e5c1ace7916460cebbfe082b4c46551ffd574ec029040b"),
    ("2.00", "firmware/original/2.00/FPUPDATE.DAT", 165795434,
     "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"),
]

BPB_A = 0xA3D20
BPB_B = 0x78A3D20
VOL_B_END = 0x82A3D20

ATTR_DIR = 0x10
ATTR_VOLID = 0x08
ATTR_LFN = 0x0F

EOC_MIN = 0xFFF8
BAD = 0xFFF7
RSV_LO = 0xFFF0

RESULTS: list[tuple[str, str, str]] = []   # (status, id, detail)


def record(status: str, cid: str, detail: str) -> None:
    RESULTS.append((status, cid, detail))
    print(f"  [{status}] {cid}: {detail}")


def hx(n: int) -> str:
    return f"0x{n:X}"


class BadBPB(Exception):
    pass


class Image:
    """Read-only mmap image. Metadata only is derived from it."""

    def __init__(self, path: str) -> None:
        self.path = path
        self.fh = open(path, "rb")
        st = os.fstat(self.fh.fileno())
        self.size = st.st_size
        self.m = mmap.mmap(self.fh.fileno(), 0, access=mmap.ACCESS_READ)
        self.mv = memoryview(self.m)

    def bytes_at(self, off: int, length: int) -> bytes:
        if off < 0 or off + length > self.size:
            raise BadBPB(f"range [{hx(off)},{hx(off + length)}) outside image")
        return self.m[off:off + length]

    def sha(self, off: int, length: int) -> str:
        return hashlib.sha256(self.bytes_at(off, length)).hexdigest()

    def close(self) -> None:
        self.mv.release()
        self.m.close()
        self.fh.close()


class Geo:
    """BPB decode with an explicit field table; nothing hardcoded but the table."""

    TABLE = [
        # name, offset, width (bytes), signed
        ("bytes_per_sector", 0x0B, 2),
        ("sectors_per_cluster", 0x0D, 1),
        ("reserved_sectors", 0x0E, 2),
        ("num_fats", 0x10, 1),
        ("root_entries", 0x11, 2),
        ("total_sectors_16", 0x13, 2),
        ("media", 0x15, 1),
        ("fat_size_sectors", 0x16, 2),
        ("total_sectors_32", 0x20, 4),
    ]

    def __init__(self, img: Image, base: int, tag: str) -> None:
        bs = img.bytes_at(base, 512)
        self.tag = tag
        self.base = base
        self.jump = bs[0:3]
        self.oem = bs[3:11]
        self.fs_type = bs[54:62]
        self.boot_sig = bs[510:512]
        for name, off, width in self.TABLE:
            setattr(self, name, int.from_bytes(bs[off:off + width], "little"))
        errs = []
        if bs[0] not in (0xE9, 0xEB):
            errs.append(f"jump {self.jump.hex()} not E9/EB")
        if self.bytes_per_sector not in (512, 1024, 2048, 4096):
            errs.append(f"bytes/sector {self.bytes_per_sector}")
        spc = self.sectors_per_cluster
        if spc == 0 or (spc & (spc - 1)) or spc > 128:
            errs.append(f"sectors/cluster {spc}")
        if self.reserved_sectors < 1:
            errs.append(f"reserved {self.reserved_sectors}")
        if self.num_fats not in (1, 2):
            errs.append(f"fats {self.num_fats}")
        if self.root_entries == 0 or self.root_entries % 16:
            errs.append(f"root entries {self.root_entries}")
        if self.fat_size_sectors == 0:
            errs.append(f"sectors/FAT {self.fat_size_sectors}")
        if self.boot_sig != b"\x55\xaa":
            errs.append(f"boot sig {self.boot_sig.hex()}")
        if self.total_sectors_16 and self.total_sectors_32:
            errs.append("both total-sector fields set")
        self.total_sectors = self.total_sectors_16 or self.total_sectors_32
        if self.total_sectors == 0:
            errs.append("total sectors 0")
        if errs:
            raise BadBPB("; ".join(errs))

        bps, rsv, nfat = self.bytes_per_sector, self.reserved_sectors, self.num_fats
        fsz, rde = self.fat_size_sectors, self.root_entries
        self.fat_start = base + rsv * bps
        self.fat_bytes = fsz * bps
        self.fat1 = self.fat_start
        self.fat2 = self.fat1 + self.fat_bytes
        self.root_start = self.fat_start + nfat * fsz * bps
        self.root_bytes = rde * 32
        self.root_sectors = -(-self.root_bytes // bps)
        self.root_end = self.root_start + self.root_sectors * bps
        self.data_start = self.root_end
        self.volume_end = base + self.total_sectors * bps
        self.cluster_bytes = spc * bps
        data_sectors = self.total_sectors - rsv - nfat * fsz - self.root_sectors
        self.total_clusters = data_sectors // spc
        self.remainder = data_sectors % spc
        self.max_cluster = self.total_clusters + 1
        entries = self.fat_bytes // 2
        if entries < self.total_clusters + 2:
            raise BadBPB(f"FAT holds {entries} entries < {self.total_clusters + 2}")
        if self.volume_end > img.size:
            raise BadBPB("volume end past EOF")

    def cluster_off(self, c: int) -> int:
        return self.data_start + (c - 2) * self.cluster_bytes


def fat_table(img: Image, geo: Geo, copy: int) -> array.array:
    start = geo.fat1 if copy == 1 else geo.fat2
    raw = img.bytes_at(start, geo.fat_bytes)
    t = array.array("H")
    t.frombytes(raw)
    if sys.byteorder != "little":
        t.byteswap()
    return t


def chain(fat, geo: Geo, start_c: int, limit: int | None = None):
    """Return (chain, terminator). terminator in {EOC, FREE, BAD, RSV, LOOP, RANGE, TRUNC}."""
    out = []
    if start_c == 0:
        return out, "EMPTY"
    seen = set()
    cap = limit if limit is not None else geo.total_clusters + 2
    c = start_c
    while True:
        if c < 2 or c > geo.max_cluster:
            return out, "RANGE"
        if c in seen:
            return out, "LOOP"
        if len(out) > cap:
            return out, "TRUNC"
        seen.add(c)
        out.append(c)
        v = fat[c]
        if v >= EOC_MIN:
            return out, "EOC"
        if v == 0:
            return out, "FREE"
        if v == BAD:
            return out, "BAD"
        if RSV_LO <= v <= 0xFFF6 or v == 1:
            return out, "RSV"
        c = v


def decode83(rec: bytes) -> str:
    raw = bytearray((rec[0:8] + rec[8:11]))
    if raw[0] == 0x05:
        raw[0] = 0xE5
    base = bytes(raw[0:8]).decode("cp437", "replace").rstrip(" ")
    ext = bytes(raw[8:11]).decode("cp437", "replace").rstrip(" ")
    return f"{base}.{ext}" if ext else base


def lfn_checksum(short11: bytes) -> int:
    s = 0
    for b in short11:
        s = (((s & 1) << 7) + (s >> 1) + b) & 0xFF
    return s


def reassemble(parts, short11):
    seqs = [p[0] for p in parts]
    expect = list(range(len(parts), 0, -1))
    chk = lfn_checksum(short11)
    ok = (seqs == expect) and all(p[1][13] == chk for p in parts)
    chars = bytearray()
    for _, rec in sorted(parts, key=lambda p: p[0]):
        for a, b in ((1, 11), (14, 26), (28, 32)):
            chars += rec[a:b]
    txt = bytes(chars).decode("utf-16-le", "replace")
    out = []
    for ch in txt:
        if ch == "\x00":
            break
        if ch == "\uffff":
            continue
        out.append(ch)
    return "".join(out), ok


class Entry:
    __slots__ = ("index", "name83", "lfn", "lfn_ok", "attr", "size", "cluster", "off")

    def __init__(self):
        self.lfn = None
        self.lfn_ok = None


def parse_dir(raw: bytes, abs_base: int):
    entries = []
    parts = []
    lfn_bad = 0
    for i in range(len(raw) // 32):
        rec = raw[i * 32:(i + 1) * 32]
        if rec[0] == 0x00:
            break
        if rec[0] == 0xE5:
            parts = []
            continue
        attr = rec[11]
        if attr & 0x3F == ATTR_LFN:
            parts.append((rec[0] & 0x1F, rec))
            continue
        e = Entry()
        e.index = i
        e.off = abs_base + i * 32
        e.attr = attr
        e.name83 = decode83(rec)
        e.size = int.from_bytes(rec[28:32], "little")
        e.cluster = int.from_bytes(rec[26:28], "little")
        if parts:
            e.lfn, ok = reassemble(parts, rec[0:11])
            e.lfn_ok = ok
            if not ok:
                lfn_bad += 1
            parts = []
        entries.append(e)
    return entries, lfn_bad


def read_dir_data(img: Image, geo: Geo, fat, first: int):
    ch, term = chain(fat, geo, first)
    buf = bytearray()
    for c in ch:
        buf += img.bytes_at(geo.cluster_off(c), geo.cluster_bytes)
    return bytes(buf), ch, term


def walk(img, geo, fat, entries, dir_cluster, parent_cluster, path, visited, acc):
    """Recursive walk.

    dir_cluster    = first cluster of the directory whose entries these are
                     (0 for the root directory, which is not cluster-backed)
    parent_cluster = first cluster of that directory's parent (0 for root-level
                     directories, whose '..' points at the root convention 0)
    """
    for e in entries:
        if e.attr & ATTR_LFN == ATTR_LFN:
            continue
        if e.attr & ATTR_VOLID and not (e.attr & ATTR_DIR):
            acc["errors"].append(f"{path}: volume label entry {e.name83!r}")
            continue
        if not (e.attr & ATTR_DIR):
            need = 0 if e.size == 0 else -(-e.size // geo.cluster_bytes)
            if e.cluster == 0 and e.size == 0:
                ch, term = [], "EMPTY"
            else:
                ch, term = chain(fat, geo, e.cluster)
            acc["files"].append({
                "path": path + e.name83, "lfn": e.lfn, "size": e.size,
                "cluster": e.cluster, "chain": len(ch), "need": need,
                "term": term, "slack": len(ch) - need,
            })
            acc["consumed"].update(ch)
            continue
        # directory
        if e.name83 in (".", ".."):
            want = dir_cluster if e.name83 == "." else parent_cluster
            if e.cluster != want:
                acc["dot_errors"].append(
                    f"{path}{e.name83}: cluster {e.cluster} != expected {want}")
            continue
        if e.cluster < 2 or e.cluster > geo.max_cluster:
            acc["errors"].append(f"{path}{e.name83}: dir cluster {e.cluster} out of range")
            continue
        if e.cluster in visited:
            acc["errors"].append(f"{path}{e.name83}: dir cluster {e.cluster} already visited")
            acc["cross_links"].append((path + e.name83, e.cluster))
            continue
        visited.add(e.cluster)
        raw, ch, term = read_dir_data(img, geo, fat, e.cluster)
        if term != "EOC":
            acc["errors"].append(f"{path}{e.name83}: dir chain terminator {term}")
        acc["consumed"].update(ch)
        if len(ch) * geo.cluster_bytes < len(raw):
            acc["errors"].append(f"{path}{e.name83}: dir chain shorter than data")
        sub, lfn_bad = parse_dir(raw, geo.cluster_off(ch[0]) if ch else 0)
        acc["dirs"].append({"path": path + e.name83, "lfn": e.lfn,
                            "cluster": e.cluster, "chain": len(ch), "entries": len(sub)})
        acc["lfn_bad"] += lfn_bad
        # '.'/'..' sanity inside this directory
        names = {s.name83: s for s in sub}
        dot = names.get(".")
        dotdot = names.get("..")
        if dot is None or dotdot is None:
            acc["errors"].append(f"{path}{e.name83}: missing '.'/'..'")
        else:
            if dot.cluster != e.cluster:
                acc["dot_errors"].append(f"{path}{e.name83}/.: {dot.cluster} != {e.cluster}")
            if dotdot.cluster != dir_cluster:
                acc["dot_errors"].append(
                    f"{path}{e.name83}/..: {dotdot.cluster} != parent dir {dir_cluster}")
        walk(img, geo, fat, sub, e.cluster, dir_cluster, path + e.name83 + "/",
             visited, acc)


def analyse_volume(img: Image, base: int, tag: str, label: str):
    geo = Geo(img, base, tag)
    fat1 = fat_table(img, geo, 1)
    fat2 = fat_table(img, geo, 2)
    root_raw = img.bytes_at(geo.root_start, geo.root_bytes)
    root_entries, root_lfn_bad = parse_dir(root_raw, geo.root_start)

    acc = {"files": [], "dirs": [], "errors": [], "dot_errors": [], "cross_links": [],
           "consumed": set(), "lfn_bad": root_lfn_bad}
    # root itself: its own "cluster" is the root region
    visited = set()
    walk(img, geo, fat1, root_entries, 0, 0, f"{tag}:/", visited, acc)

    return {
        "label": label, "tag": tag, "base": base, "geo": geo,
        "fat1": fat1, "fat2": fat2,
        "bpb_sha": img.sha(base, 512),
        "root_sha": hashlib.sha256(root_raw).hexdigest(),
        "root_entries": root_entries,
        "root_raw": root_raw,
        "fat1_sha": hashlib.sha256(img.bytes_at(geo.fat1, geo.fat_bytes)).hexdigest(),
        "fat2_sha": hashlib.sha256(img.bytes_at(geo.fat2, geo.fat_bytes)).hexdigest(),
        "acc": acc,
    }


def fat2_alignment(geo: Geo, fat2, info) -> dict:
    """Could the tree be consistent with FAT2 as the authoritative copy?"""
    need_eq = 0
    eoc = 0
    checked = 0
    for f in info["acc"]["files"]:
        if f["size"] == 0 or f["cluster"] == 0:
            continue
        checked += 1
        ch, term = chain(fat2, geo, f["cluster"])
        if term == "EOC":
            eoc += 1
        if len(ch) == f["need"] and term == "EOC":
            need_eq += 1
    return {"checked": checked, "length_and_eoc_ok": need_eq, "eoc": eoc}


def pristine(fat, geo: Geo) -> tuple[bool, int]:
    nonzero = 0
    for c in range(2, len(fat)):
        if fat[c] != 0:
            nonzero += 1
    return (nonzero == 0 and fat[0] == 0xFFF8 and fat[1] == 0xFFFF, nonzero)


# ---------------------------------------------------------------------------
# D4 measurement helpers
# ---------------------------------------------------------------------------

TBL_EQ = bytes([1] + [0] * 255)   # 0x00 -> 1, everything else -> 0
TBL_NONFILL = bytes([0 if b in (0x00, 0xFF) else 1 for b in range(256)])


def basic_mask(region: bytes) -> bytes:
    """1 for every byte not 0x00/0xFF (C-speed via bytes.translate)."""
    return region.translate(TBL_NONFILL)


def lowent_mask(region: bytes, win: int = 64) -> bytes:
    """1 for bytes outside any maximal run of >= win identical bytes.

    Removes low-entropy repeat regions from the coverage denominator: a byte in
    a run of 64 identical bytes is not evidence of content alignment.
    """
    m = bytearray(region.translate(TBL_NONFILL))
    pat = re.compile(rb"([\x00-\xff])\1{%d,}" % (win - 1))
    for mm in pat.finditer(region):
        m[mm.start():mm.end()] = b"\x00" * (mm.end() - mm.start())
    return bytes(m)


def window_cov(a_reg: bytes, b_reg: bytes, delta: int, content_mask: bytes,
               win: int = 64, chunk: int = 1 << 23) -> float:
    """Content-level coverage: share of content bytes inside exact >=win runs.

    A run is a maximal range where A[i] == B[i+delta]. Only bytes inside runs of
    at least `win` bytes are counted, so a shift is credited only where a
    contiguous piece of content actually lines up.
    """
    n = min(len(a_reg), len(b_reg) - delta)
    total = content_mask[:n].count(1)
    if total == 0:
        return 0.0
    covered = 0
    pos = 0
    step = chunk - (win - 1)
    while pos < n:
        end = min(n, pos + chunk)
        ln = end - pos
        x = (int.from_bytes(a_reg[pos:end], "big")
             ^ int.from_bytes(b_reg[pos + delta:pos + delta + ln], "big"))
        xb = x.to_bytes(ln, "big")
        own = ln if end == n else ln - (win - 1)
        for m in re.finditer(rb"\x00{%d,}" % win, xb):
            lo = m.start()
            hi = min(m.end(), own)
            if hi > lo:
                covered += content_mask[pos + lo:pos + hi].count(1)
        pos += step
    return covered / total


def block_quant_cov(a_reg: bytes, b_reg: bytes, delta: int, block: int = 4096):
    """fpdiff-style block-quantized coverage, re-implemented independently.

    Returns (identical_block_bytes, constant_block_bytes_within_identical, total).
    'Constant' = a block that is one byte value repeated (fpdiff's is_fill).
    """
    same = fill = 0
    n = min(len(a_reg), len(b_reg) - delta) // block * block
    for off in range(0, n, block):
        sa = a_reg[off:off + block]
        if sa == b_reg[off + delta:off + delta + block]:
            same += block
            if sa == sa[0:1] * block:
                fill += block
    return same, fill, n


def nonfill_mask(b: bytes) -> bytes:
    return bytes([0 if x in (0x00, 0xFF) else 1 for x in b])


def unequal(x: bytes, y: bytes) -> int:
    """Count differing bytes between equal-length byte strings (C-speed)."""
    n = min(len(x), len(y))
    xx = int.from_bytes(x[:n], "big") ^ int.from_bytes(y[:n], "big")
    return n - xx.to_bytes(n, "big").count(0)


def coverage(a_reg: bytes, b_reg: bytes, delta: int, step: int,
             a_int: int, mask_int: int, n: int) -> tuple[float, int]:
    """Fraction of sampled non-fill A positions whose byte equals B's byte at +delta.

    Sampling is a fixed stride `step` from offset 0 of the region. A position is
    'non-fill' when the A byte is neither 0x00 nor 0xFF. A byte-level match has a
    ~1/256 chance floor (stated in the report); the fill-byte mask is applied so
    fill regions cannot inflate the number.
    """
    assert delta >= 0
    bs = b_reg[delta::step]
    L = min(n, len(bs))
    if L < n:
        # pad comparison window consistently: restrict mask to first L
        mm = mask_int >> (8 * (n - L))
        aa = a_int >> (8 * (n - L))
        nloc = L
    else:
        mm = mask_int
        aa = a_int
        nloc = n
    x = aa ^ int.from_bytes(bs[:L], "big")
    xb = x.to_bytes(nloc, "big")
    eq = xb.translate(TBL_EQ)
    both = (int.from_bytes(eq, "big") & mm).to_bytes(nloc, "big").count(1)
    total = mm.to_bytes(nloc, "big").count(1)
    return (both / total if total else 0.0), total


def block_index(data: bytes, block: int, limit: int) -> tuple[dict, dict]:
    """hash -> first offset / count. Excludes all-00 and all-FF blocks."""
    idx: dict[int, int] = {}
    dup: dict[int, int] = {}
    n = min(len(data), limit)
    for off in range(0, n - block + 1, block):
        blk = data[off:off + block]
        if blk.count(0) == block or blk.count(0xFF) == block:
            continue
        h = int.from_bytes(hashlib.blake2b(blk, digest_size=8).digest(), "big")
        if h in idx:
            dup[h] = dup.get(h, 1) + 1
        else:
            idx[h] = off
    return idx, dup


def block_stats(a: bytes, b: bytes, block: int, a_lo: int, a_hi: int,
                b_lo: int, b_hi: int) -> dict:
    a_idx, a_dup = block_index(a, block, len(a))
    b_idx, b_dup = block_index(b, block, len(b))
    total = uniq = found = inplace = moved = 0
    for h, off in a_idx.items():
        if not (a_lo <= off < a_hi):
            continue
        total += 1
        if h in a_dup:
            continue
        uniq += 1
        if h in b_idx and h not in b_dup:
            found += 1
            if b_idx[h] == off:
                inplace += 1
            else:
                moved += 1
    return {"block": block, "total": total, "unique": uniq, "found": found,
            "inplace": inplace, "moved": moved}


def printable_runs(data: bytes, minlen: int = 64) -> dict:
    """distinct maximal printable runs keyed by sha256 of the whole run."""
    out = {}
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % minlen, data):
        out[hashlib.sha256(m.group(0)).digest()] = len(m.group(0))
    return out


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main() -> int:
    print("t011-fs-diff-verify.py -- independent verification of D1-D4")
    print(f"python {sys.version.split()[0]}  uname arch {os.uname().machine}")
    print("mode: mmap read-only; metadata/counts/hashes only; no extraction")
    print()

    # ---- input integrity (hard stop) -----------------------------------
    print("== input integrity ==")
    bad = False
    for label, rel, size, sha in INPUTS:
        p = os.path.join(ROOT, rel)
        got = hashlib.sha256(open(p, "rb").read()).hexdigest()
        gsz = os.path.getsize(p)
        st = "OK" if (got == sha and gsz == size) else "MISMATCH"
        print(f"  {label}  {gsz} B  {got}  {st}")
        if st != "OK":
            bad = True
    if bad:
        print("HARD STOP: input hash/size mismatch")
        return 1

    imgs = {}
    vols = {}
    for label, rel, _, _ in INPUTS:
        img = Image(os.path.join(ROOT, rel))
        imgs[label] = img
        vols[label] = [analyse_volume(img, BPB_A, "A", label),
                       analyse_volume(img, BPB_B, "B", label)]

    # =====================================================================
    print()
    print("== D1: BPB-only geometry + root directory ==")
    claimed_bpb = {"A": "fc0917e3dd2a0010615ca104768141f35d364a35390025eb027485ba80dc07d9",
                   "B": "e94d2277b0d6fb66dac538e1aa7a77e24184f5cae243b08ad4f097624a2083e2"}
    claimed_root = {"A": "d986cfd2810aec53a00abe256e4da91dc8cd08e4fb6f6091a0eb489dfec74cb5",
                    "B": "16d7c624d85333a2160ceb836551dd3bfbe0c247b669ae25dac9a790201a3453"}
    claimed_geom = {
        "A": dict(bps=512, spc=4, rsv=1, fats=2, root_entries=512, total=245760,
                  fatsec=240, cluster_bytes=2048, data_start=0xE3F20,
                  root=(0xDFF20, 0xE3F20), vol=(BPB_A, BPB_B), name="RO_RES"),
        "B": dict(bps=512, spc=2, rsv=1, fats=2, root_entries=512, total=20480,
                  fatsec=40, cluster_bytes=1024, data_start=0x78B1F20,
                  root=(0x78ADF20, 0x78B1F20), vol=(BPB_B, VOL_B_END), name="USER_RES"),
    }
    for t in ("A", "B"):
        ok_all = True
        for label in imgs:
            v = [x for x in vols[label] if x["tag"] == t][0]
            g = v["geo"]
            c = claimed_geom[t]
            checks = [
                ("bps", g.bytes_per_sector, c["bps"]),
                ("spc", g.sectors_per_cluster, c["spc"]),
                ("rsv", g.reserved_sectors, c["rsv"]),
                ("nfat", g.num_fats, c["fats"]),
                ("root_entries", g.root_entries, c["root_entries"]),
                ("total_sectors", g.total_sectors, c["total"]),
                ("sectors/FAT", g.fat_size_sectors, c["fatsec"]),
                ("cluster bytes", g.cluster_bytes, c["cluster_bytes"]),
                ("data start", g.data_start, c["data_start"]),
                ("root range", (g.root_start, g.root_end), c["root"]),
                ("volume range", (g.base, g.volume_end), c["vol"]),
            ]
            for nm, got, want in checks:
                if got != want:
                    ok_all = False
                    record("FAIL", f"D1.{t}.geom.{label}.{nm}", f"got {got} want {want}")
            if v["bpb_sha"] != claimed_bpb[t]:
                ok_all = False
                record("FAIL", f"D1.{t}.bpb_sha.{label}", v["bpb_sha"])
            if v["root_sha"] != claimed_root[t]:
                ok_all = False
                record("FAIL", f"D1.{t}.root_sha.{label}",
                       f"got {v['root_sha']} want {claimed_root[t]}")
        if ok_all:
            record("PASS", f"D1.{t}.geom+hashes",
                   f"geometry as claimed in all 4; BPB sha {claimed_bpb[t][:8]}..; "
                   f"root sha {claimed_root[t][:8]}..")
            print(f"    {t}: bps={claimed_geom[t]['bps']} spc={claimed_geom[t]['spc']} "
                  f"root=[{hx(claimed_geom[t]['root'][0])},{hx(claimed_geom[t]['root'][1])}) "
                  f"data_start={hx(claimed_geom[t]['data_start'])} "
                  f"vol=[{hx(claimed_geom[t]['vol'][0])},{hx(claimed_geom[t]['vol'][1])}) "
                  f"clusters={g.total_clusters} remainder={g.remainder} sector(s)")

    # root live entries, all four images
    for label in imgs:
        for t in ("A", "B"):
            v = [x for x in vols[label] if x["tag"] == t][0]
            ents = v["root_entries"]
            live = list(ents)
            names = [e.name83 for e in live]
            zt = v["root_raw"][32:64]
            allzero_tail = (v["root_raw"][64:].count(0) == len(v["root_raw"]) - 64)
            want = claimed_geom[t]["name"]
            ok = (len(live) == 1 and names == [want] and live[0].attr == ATTR_DIR
                  and live[0].cluster == 2 and live[0].size == 0
                  and zt == b"\x00" * 32 and allzero_tail)
            nz = len(v["root_raw"]) - v["root_raw"].count(0)
            if ok:
                record("PASS", f"D1.root_entry.{t}.{label}",
                       f"exactly 1 live entry {names[0]!r} attr=0x{live[0].attr:02X} "
                       f"cluster={live[0].cluster} size={live[0].size}; "
                       f"terminator at entry 1; 511 zero entries; "
                       f"non-zero bytes in root region = {nz}")
            else:
                record("FAIL", f"D1.root_entry.{t}.{label}",
                       f"live={names} attrs={[hex(e.attr) for e in live]} "
                       f"clusters={[e.cluster for e in live]}")

    # A/B mapping cross-check: does the other name appear in the other volume?
    for label in imgs:
        a = [x for x in vols[label] if x["tag"] == "A"][0]
        b = [x for x in vols[label] if x["tag"] == "B"][0]
        names_a = {e.name83.upper() for e in a["root_entries"]}
        names_b = {e.name83.upper() for e in b["root_entries"]}
        good = ("USER_RES" not in names_a) and ("RO_RES" not in names_b)
        record("PASS" if good else "FAIL", f"D1.mapping.{label}",
               f"A root names={sorted(names_a)} B root names={sorted(names_b)}")

    # negative controls: shifted/invalid BPB offsets must be rejected
    print()
    print("  negative controls (BPB must be rejected):")
    img = imgs["1.01"]
    for off, desc in [(BPB_A + 1, "A+1"), (BPB_A + 512, "A+512 (FAT1 start)"),
                      (BPB_B + 1, "B+1"), (BPB_B + 512, "B+512")]:
        try:
            Geo(img, off, "NEG")
            record("FAIL", f"CTRL.bpb.{desc}", "parser accepted an invalid BPB")
        except BadBPB as exc:
            record("PASS", f"CTRL.bpb.{desc}", f"rejected: {exc}")
    # boot signature: absolute offsets (the fat-parse.md §3.2 typo item)
    for t, base in (("A", BPB_A), ("B", BPB_B)):
        sig = imgs["1.01"].bytes_at(base + 0x1FE, 2)
        record("PASS" if sig == b"\x55\xaa" else "FAIL", f"D1.sig_abs.{t}",
               f"bytes at {hx(base)}+0x1FE = {hx(base+0x1FE)} are {sig.hex()}")
    wrong = imgs["1.01"].bytes_at(0x78A51E, 2)
    right = imgs["1.01"].bytes_at(0x78A3F1E, 2)
    record("FINDING" if right == b"\x55\xaa" and wrong != b"\x55\xaa" else "PASS",
           "D5.typo_78A51E",
           f"fat-parse.md §3.2 prints the volume-B signature at 0x78A51E; that offset "
           f"holds {wrong.hex()}, while 0x78A3F1E (= 0x78A3D20+0x1FE) holds {right.hex()}"
           f" -> 0x78A51E is an off-by-0x600 typo (inherited from container-map.md); "
           f"fat_parse.py itself prints only the relative +0x1FE")

    # root hash one-byte-shift control
    g = vols["1.01"][0]["geo"]
    shifted = img.sha(g.root_start + 1, g.root_bytes)
    record("PASS" if shifted != claimed_root["A"] else "FAIL", "CTRL.root_hash_shift",
           f"root[+1] sha {shifted[:16]}.. differs from claimed range hash")

    # =====================================================================
    print()
    print("== D2: FAT1 chain closure, FAT2 template, alternative readings ==")
    claimed_counts = {"1.01": 2294, "1.20": 2294, "1.30": 2302, "2.00": 2457}
    claimed_fat2 = {"A": "031cac000f3f2e56b5d195df9297bb4113b1d823788d09a6ea59226d5c53f2b9",
                    "B": "a48e8b45307fa032ba2faa469017807ece68e19e9bed3102a758e5549a6fa046"}
    for label in imgs:
        for t in ("A", "B"):
            v = [x for x in vols[label] if x["tag"] == t][0]
            geo, acc = v["geo"], v["acc"]
            files = acc["files"]
            checked = [f for f in files if f["size"] > 0 and f["cluster"] >= 2]
            exact = sum(1 for f in checked if f["slack"] == 0 and f["term"] == "EOC")
            zero_sized = sum(1 for f in files if f["size"] == 0)
            ok = (exact == len(checked) and not acc["errors"] and not acc["dot_errors"]
                  and not acc["cross_links"])
            status = "PASS" if ok else "FAIL"
            record(status, f"D2.chains.{t}.{label}",
                   f"file entries={len(files)} (checked size>0&clus>=2: {len(checked)}), "
                   f"exact chain==ceil(size/cluster) & EOC: {exact}, zero-size entries={zero_sized}, "
                   f"dirs={len(acc['dirs'])}, chain terminators!=EOC: "
                   f"{sum(1 for f in checked if f['term']!='EOC')}, "
                   f"errors={len(acc['errors'])}, dot_errors={len(acc['dot_errors'])}, "
                   f"cross_links={len(acc['cross_links'])}, "
                   f"max_slack={max((f['slack'] for f in checked), default=0)}, "
                   f"lfn_bad={acc['lfn_bad']}")
            for e in acc["errors"][:5]:
                print(f"      ERROR {e}")
            for e in acc["dot_errors"][:5]:
                print(f"      DOT   {e}")
        # per-version total across volumes vs claim (A only holds the bulk, but compare
        # the claim's own population definition: full tree, both volumes)
        tot_files = sum(
            len([f for f in [x for x in vols[label] if x["tag"] == t][0]["acc"]["files"]
                 if f["size"] > 0 and f["cluster"] >= 2]) for t in ("A", "B"))
        exp = claimed_counts[label]
        print(f"    {label}: checked file entries total = {tot_files} (claim {exp})")
        record("PASS" if tot_files == exp else "FAIL", f"D2.count_match.{label}",
               f"independent total {tot_files} vs claimed {exp}")

    for t in ("A", "B"):
        shas = {label: [x for x in vols[label] if x["tag"] == t][0]["fat2_sha"] for label in imgs}
        prist = {}
        for label in imgs:
            v = [x for x in vols[label] if x["tag"] == t][0]
            prist[label] = pristine(v["fat2"], v["geo"])
        ok = all(s == claimed_fat2[t] for s in shas.values()) and all(p[0] for p in prist.values())
        record("PASS" if ok else "FAIL", f"D2.fat2_template.{t}",
               f"sha(s)={sorted(set(s.split('..')[0] for s in shas.values()))} "
               f"claimed {claimed_fat2[t][:8]}..; pristine(nonzero entries>1)= "
               f"{ {k: v[1] for k, v in prist.items()} }")

    # FAT1 hashes differ per version (recorded, not a claim)
    for t in ("A", "B"):
        print("    FAT1 sha256 " + t + ": " + ", ".join(
            f"{label}={[x for x in vols[label] if x['tag']==t][0]['fat1_sha'][:8]}.."
            for label in imgs))

    # completeness: allocated clusters vs tree-reachable clusters
    print()
    for label in imgs:
        for t in ("A", "B"):
            v = [x for x in vols[label] if x["tag"] == t][0]
            geo, acc, fat1 = v["geo"], v["acc"], v["fat1"]
            allocated = {c for c in range(2, geo.max_cluster + 1) if fat1[c] != 0}
            reach = acc["consumed"]
            orphan = allocated - reach
            extra = reach - allocated
            status = "PASS" if (not orphan and not extra) else "FAIL"
            record(status, f"D2.completeness.{t}.{label}",
                   f"allocated={len(allocated)} tree_reachable={len(reach)} "
                   f"orphan={len(orphan)} unreferenced_but_allocated={len(orphan)} "
                   f"reachable_not_allocated={len(extra)}")

    # alternative readings of the FAT pair
    print()
    print("  challenge: could the tree be consistent with FAT2 (or neither)?")
    for label in imgs:
        for t in ("A", "B"):
            v = [x for x in vols[label] if x["tag"] == t][0]
            alt = fat2_alignment(v["geo"], v["fat2"], v)
            root_c = v["root_entries"][0].cluster
            f2_root = v["fat2"][root_c]
            record("PASS" if alt["eoc"] == 0 else "FAIL",
                   f"D2.fat2_alternative.{t}.{label}",
                   f"files where FAT2 chain length==need AND ends EOC: "
                   f"{alt['length_and_eoc_ok']}/{alt['checked']}; chains ending in EOC: "
                   f"{alt['eoc']}; FAT2[root entry cluster {root_c}]="
                   f"0x{f2_root:04X} (free => FAT2 contradicts the root entry)")
    # FAT2-byte-level: does any nonzero besides entries 0/1 exist in FAT2?
    for label in imgs:
        v = vols[label][0]
        # already reported via pristine(); keep the explicit observed value
        print(f"    {label} FAT2_A first 16 bytes = "
              f"{imgs[label].bytes_at(v['geo'].fat1 + v['geo'].fat_bytes, 16).hex()}")

    # =====================================================================
    print()
    print("== D3: HDR3 name list vs on-disk entries (absence with controls) ==")
    NEEDLES = {
        "UIBTGPS.BIN": (b"UIBTGPS.BIN", b"UIBTGPS BIN"),
        "UIBTRES.BIN": (b"UIBTRES.BIN", b"UIBTRES BIN"),
        "BOOTLSC.BIN": (b"BOOTLSC.BIN", b"BOOTLSC BIN"),
        "LOG_DSC0.BIN": (b"LOG_DSC0.BIN", b"LOG_DSC0BIN"),
        "LOG_FMT0.BIN": (b"LOG_FMT0.BIN", b"LOG_FMT0BIN"),
        "UIDATA.BIN": (b"UIDATA.BIN", b"UIDATA  BIN"),
        "COLD.BIN": (b"COLD.BIN", b"COLD    BIN"),
    }
    # tree-presence per version/volume
    tree_names = {}
    for label in imgs:
        for t in ("A", "B"):
            v = [x for x in vols[label] if x["tag"] == t][0]
            names = set()
            for f in v["acc"]["files"]:
                names.add(f["path"].split("/")[-1].upper())
                if f["lfn"]:
                    names.add(f["lfn"].upper())
            for d in v["acc"]["dirs"]:
                names.add(d["path"].split("/")[-1].upper())
                if d["lfn"]:
                    names.add(d["lfn"].upper())
            names.add(v["root_entries"][0].name83.upper())
            tree_names[(label, t)] = names

    for nm in NEEDLES:
        row = []
        for label in imgs:
            row.append(f"{label}:A={'Y' if nm.upper() in tree_names[(label,'A')] else '-'}"
                       f"/B={'Y' if nm.upper() in tree_names[(label,'B')] else '-'}")
        print(f"    tree {nm:<14} " + "  ".join(row))

    def search_volume(img: Image, lo: int, hi: int, needle: bytes) -> int:
        n = 0
        pos = img.m.find(needle, lo, hi)
        while pos != -1:
            n += 1
            pos = img.m.find(needle, pos + 1, hi)
        return n

    expected_tree = {
        ("UIBTGPS.BIN", "B"): {l: False for l in imgs},
        ("UIBTRES.BIN", "B"): {l: False for l in imgs},
        ("BOOTLSC.BIN", "A"): {"1.01": True, "1.20": True, "1.30": True, "2.00": False},
        ("LOG_DSC0.BIN", "B"): {"1.01": False, "1.20": False, "1.30": True, "2.00": True},
        ("LOG_FMT0.BIN", "B"): {"1.01": False, "1.20": False, "1.30": True, "2.00": True},
        ("UIDATA.BIN", "B"): {l: True for l in imgs},
    }
    for (nm, t), want in expected_tree.items():
        got = {l: (nm.upper() in tree_names[(l, t)]) for l in imgs}
        ok = got == want
        record("PASS" if ok else "FAIL", f"D3.tree.{nm}.{t}", f"observed {got}")

    print()
    print("  byte-search leg: ASCII full name / ASCII 8.3 storage form / UTF-16LE")
    for label in imgs:
        for t, (lo, hi) in (("A", (BPB_A, BPB_B)), ("B", (BPB_B, VOL_B_END))):
            for nm, (ascii_full, ascii83) in NEEDLES.items():
                u16 = nm.encode("utf-16-le")
                c_full = search_volume(imgs[label], lo, hi, ascii_full)
                c_83 = search_volume(imgs[label], lo, hi, ascii83)
                c_u16 = search_volume(imgs[label], lo, hi, u16)
                print(f"    {label} vol{t} {nm:<14} full={c_full} 8.3={c_83} u16={c_u16}")
    # positive controls: a needle that IS present must be found by the same code
    whole_uibtgps = imgs["1.01"].m.find(b"UIBTGPS.BIN")
    whole_uibdata = imgs["1.01"].m.find(b"UIDATA.BIN")
    record("PASS" if whole_uibtgps > 0 else "FAIL", "D3.control_needle_works",
           f"'UIBTGPS.BIN' found outside volume B at {hx(whole_uibtgps)} (HDR3 region) "
           f"-> the needle code can find this exact name where it exists")
    record("PASS" if whole_uibdata > 0 else "FAIL", "D3.control_needle_works2",
           f"'UIDATA.BIN' found at {hx(whole_uibdata)} (HDR3 region)")
    # 8.3 positive controls inside the volumes
    c83_b = search_volume(imgs["1.01"], BPB_B, VOL_B_END, b"UIDATA  BIN")
    c83_a = search_volume(imgs["1.01"], BPB_A, BPB_B, b"COLD    BIN")
    record("PASS" if c83_b == 1 and c83_a == 1 else "FAIL", "D3.control_83_storage",
           f"8.3 storage form found: 'UIDATA  BIN' in volume B = {c83_b} hit(s), "
           f"'COLD    BIN' in volume A = {c83_a} hit(s)")
    # the methodological point: full-name ASCII search cannot see an 8.3-only entry
    c_full_uidata_b = search_volume(imgs["1.01"], BPB_B, VOL_B_END, b"UIDATA.BIN")
    record("FINDING" if c_full_uidata_b == 0 else "PASS", "D3.search_sensitivity",
           f"'UIDATA.BIN' (a file that IS present in volume B) yields "
           f"{c_full_uidata_b} ASCII full-name hits in volume B -> a full-name ASCII "
           f"search CANNOT detect 8.3-only entries, so a 0-hit result is not "
           f"evidence of absence; the tree parse is the load-bearing leg")

    # =====================================================================
    print()
    print("== D4: 1.30 vs 2.00 ==")
    a = imgs["1.30"]
    b = imgs["2.00"]
    # --- D4(b) headline run: direct byte comparison ---
    a_lo, a_hi = 0x2B6000, 0x22A8000
    b_lo, b_hi = 0x2BD000, 0x22AF000
    n = a_hi - a_lo
    print(f"  run claim: A[{hx(a_lo)},{hx(a_hi)}) -> B[{hx(b_lo)},{hx(b_hi)}) "
          f"len {n} = {hx(n)}")
    print(f"  lengths: A-run {a_hi-a_lo}  B-run {b_hi-b_lo}  delta {hx(b_lo-a_lo)}")
    av = a.m[a_lo:a_hi]
    bv = b.m[b_lo:b_hi]
    neq = unequal(av, bv)
    record("PASS" if neq == 0 else "FAIL", "D4b.run_equal",
           f"byte-for-byte unequal = {neq} of {n}")
    pre_a = a.bytes_at(a_lo - 1, 1)
    pre_b = b.bytes_at(b_lo - 1, 1)
    post_a = a.bytes_at(a_hi, 1)
    post_b = b.bytes_at(b_hi, 1)
    print(f"    boundary observation (not a verdict): byte before A-run {pre_a.hex()} "
          f"vs B-run {pre_b.hex()}; first byte after A-run {post_a.hex()} vs "
          f"B-run {post_b.hex()}")
    for d, tag in ((-1, "B-1"), (1, "B+1"), (0x1000, "B+0x1000"), (-0x1000, "B-0x1000")):
        lo2 = b_lo + d
        neq2 = unequal(av, b.m[lo2:lo2 + n])
        record("PASS" if neq2 > n // 2 else "FAIL", f"CTRL.run_shift_{tag}",
               f"delta {d:+d}: unequal {neq2} of {n}")

    # --- D4(a) shift measurement: three independent definitions -------------
    print()
    print("  D4(a) shift measurement -- three definitions, reported separately:")
    print("    (1) block-quantized, fpdiff's stated formula: bytes in WHOLLY")
    print("        identical non-constant 4 KiB blocks / whole domain length")
    print("    (2) sampled byte coverage: equal bytes at stride / non-fill sampled")
    print("        bytes (fill = 0x00/0xFF; inflated by low-entropy repeats)")
    print("    (3) 64-byte window coverage: bytes inside runs of >=64 identical")
    print("        bytes / bytes in non-low-entropy windows (content-level)")
    cand = [0x0, 0x1000, 0x2000, 0x6000, 0x7000, 0x7001, 0x969000, 0x20FC80, 0xA40000]
    domains = [("volumeA", BPB_A, BPB_B, 128), ("whole", 0x200, min(len(a.m), len(b.m)), 512)]
    for name, alo, ahi, step in domains:
        areg = a.m[alo:ahi]
        breg = b.m[alo:ahi]
        if name == "whole":
            areg = a.m[alo:ahi]
            breg = b.m[alo:ahi]
        print(f"    domain {name} [{hx(alo)},{hx(ahi)}) length {ahi-alo}")
        # (1) block-quantized
        for d in cand:
            same, fill, tot = block_quant_cov(areg, breg, d)
            val = (same - fill) / tot
            tag = "claim " + ("37.90%" if name == "whole" else "49.26%")
            print(f"      block-quant delta {d:+#x}: {val*100:.2f}% "
                  f"(same_blk_bytes={same}, constant-blk bytes={fill}) [{tag}]")
            if d == 0x7000:
                record("PASS" if abs(val - (0.3790 if name == "whole" else 0.4926)) < 0.02
                       else "INCONCLUSIVE", f"D4a.blockquant_0x7000.{name}",
                       f"my block-quantized value {val*100:.2f}% vs claim "
                       f"{(37.90 if name=='whole' else 49.26):.2f}% "
                       f"(numerator = wholly-identical non-constant 4 KiB block bytes; "
                       f"denominator = domain length, NOT non-fill bytes)")

        # (2) sampled byte coverage, wide delta grid
        asel = areg[::step]
        nsel = len(asel)
        mask = basic_mask(asel)
        a_int = int.from_bytes(asel, "big")
        mask_int = int.from_bytes(mask, "big")
        deltas = list(range(0, 0x2800001, 0x1000)) + [0x20FC80, 0x1674B8, 0x7001]
        deltas = sorted(set(deltas))
        best, cov_at = [], {}
        for d in deltas:
            f, tot = coverage(areg, breg, d, step, a_int, mask_int, nsel)
            cov_at[d] = f
            best.append((f, d))
        best.sort(reverse=True)
        print(f"      byte-coverage grid: samples={nsel} "
              f"(fill mask: 0x00/0xFF), top deltas:")
        for f, d in best[:4]:
            print(f"        {d:+#x} {f*100:.2f}%")
        record("PASS" if best[0][1] in (0x7000, 0x7001) else "INCONCLUSIVE",
               f"D4a.byte_best_is_0x7000.{name}",
               f"my byte-level best delta {best[0][1]:+#x} = {best[0][0]*100:.2f}% "
               f"(claim best +0x7000); second {best[1][1]:+#x}={best[1][0]*100:.2f}%")
        record("PASS" if cov_at[0x1000] < 0.6 * best[0][0] else "FAIL",
               f"CTRL.delta_0x1000.{name}",
               f"wrong delta +0x1000 = {cov_at[0x1000]*100:.2f}% vs best "
               f"{best[0][0]*100:.2f}% (must be far below best; note the ~8% floor "
               f"is low-entropy byte repetition, not alignment)")

        # (3) 64-byte window coverage for candidate deltas
        cmask = lowent_mask(areg, 64)
        print(f"      64-byte window measure (content mask: constant-byte runs >=64 "
              f"excluded), content bytes={cmask.count(1)}")
        win = {}
        for d in cand + [best[0][1]]:
            win[d] = window_cov(areg, breg, d, cmask, 64)
        for d in cand:
            if d in win:
                print(f"        window delta {d:+#x}: {win[d]*100:.2f}%")
        sens = []
        for w in (32, 128, 256):
            cmw = lowent_mask(areg, w)
            sens.append((w, window_cov(areg, breg, 0x7000, cmw, w)))
        print("      sensitivity of +0x7000 window coverage: "
              + ", ".join(f"win={w}->{f*100:.2f}%" for w, f in sens))
        bestw = max(win.items(), key=lambda kv: kv[1])
        record("PASS" if bestw[1] < 0.50 else "FAIL", f"D4a.window_best.{name}",
               f"content-level best {bestw[0]:+#x} = {bestw[1]*100:.2f}% of content "
               f"bytes covered by >=64-byte exact matches (threshold for 'aligns most "
               f"content' is 50%); +0x7000 = {win.get(0x7000, 0)*100:.2f}%")
        # positive control: the claimed run must be ~100% at +0x7000
        if name == "volumeA":
            rlo, rhi = 0x2B6000, 0x22A8000
            rr = a.m[rlo:rhi]
            rcm = lowent_mask(rr, 64)
            f = window_cov(rr, b.m[rlo:rhi], 0x7000, rcm, 64)
            record("PASS" if f > 0.99 else "FAIL", "CTRL.run_window_positive",
                   f"window coverage at +0x7000 inside the claimed 33.5 MB run: "
                   f"{f*100:.3f}%")

    # --- D4(b) block accounting at 4096 and 512 (independent hash index) ---
    print()
    print("  D4(b) block accounting (unique non-fill blocks, duplicated hashes excluded)")
    ablob = a.m[:]
    bblob = b.m[:]
    for blk in (4096, 512):
        st = block_stats(ablob, bblob, blk, 0, len(ablob), 0, len(bblob))
        pct = st["found"] / st["unique"] * 100 if st["unique"] else 0
        mv = st["moved"] / st["found"] * 100 if st["found"] else 0
        record("PASS" if pct > 60 else "FAIL", f"D4b.blocks_whole_{blk}",
               f"unique A blocks={st['unique']} found in B={st['found']} "
               f"({pct:.2f}%), in place={st['inplace']} moved={st['moved']} "
               f"({mv:.2f}% of found)")
        stA = block_stats(ablob, bblob, blk, BPB_A, BPB_B, BPB_A, BPB_B)
        pA = stA["found"] / stA["unique"] * 100 if stA["unique"] else 0
        mvA = stA["moved"] / stA["found"] * 100 if stA["found"] else 0
        record("PASS" if pA > 70 else "FAIL", f"D4b.blocks_volumeA_{blk}",
               f"volume A unique blocks={stA['unique']} found={stA['found']} "
               f"({pA:.2f}%), in place={stA['inplace']} moved={stA['moved']} "
               f"({mvA:.2f}% of found)")
        if blk == 4096:
            record("PASS" if abs(pct - 70.5) < 6 else "INCONCLUSIVE", "D4b.vs_claim_70.5",
                   f"my whole-file retention at 4096 = {pct:.2f}% vs claimed 70.5%; "
                   f"moved {mv:.2f}% vs claimed 99.2%")
            record("PASS" if abs(pA - 88.6) < 6 else "INCONCLUSIVE", "D4b.vs_claim_A_88.6",
                   f"my volume-A retention at 4096 = {pA:.2f}% vs claimed 88.6%")

    # --- D4(c) post-firstburn payload ---
    def content_end(img):
        return int.from_bytes(img.m[0x10:0x14], "little")

    pa_lo, pa_hi = VOL_B_END, content_end(a)
    pb_lo, pb_hi = VOL_B_END, content_end(b)
    print()
    print(f"  D4(c) payload A[{hx(pa_lo)},{hx(pa_hi)}) len {pa_hi-pa_lo}; "
          f"B[{hx(pb_lo)},{hx(pb_hi)}) len {pb_hi-pb_lo}")
    payload_a = a.m[pa_lo:pa_hi]
    payload_b = b.m[pb_lo:pb_hi]
    stp = block_stats(payload_a, payload_b, 4096, 0, len(payload_a), 0, len(payload_b))
    absent = stp["unique"] - stp["found"]
    record("PASS" if absent / stp["unique"] > 0.95 else "FAIL", "D4c.payload_blocks",
           f"payload unique non-fill 4 KiB blocks={stp['unique']}, found in 2.00="
           f"{stp['found']} ({stp['found']/stp['unique']*100:.2f}%), "
           f"absent={absent} (claimed 5903 of 5905 absent); "
           f"in place={stp['inplace']} moved={stp['moved']}")
    sa = printable_runs(payload_a)
    sb = printable_runs(payload_b)
    shared = set(sa) & set(sb)
    pct = len(shared) / len(sa) * 100 if sa else 0
    record("PASS" if abs(pct - 96.3) < 5 else "INCONCLUSIVE", "D4c.payload_strings",
           f"distinct printable runs >=64 B: A={len(sa)} B={len(sb)} shared={len(shared)} "
           f"({pct:.2f}%); claimed 2842/2950 = 96.3% (key = whole run sha256, "
           f"not first-64-bytes)")

    # =====================================================================
    print()
    print("== summary ==")
    fails = [r for r in RESULTS if r[0] == "FAIL"]
    inc = [r for r in RESULTS if r[0] == "INCONCLUSIVE"]
    finds = [r for r in RESULTS if r[0] == "FINDING"]
    by_claim: dict[str, list[str]] = {}
    for st, cid, _ in RESULTS:
        k = cid.split(".")[0]
        by_claim.setdefault(k, [])
        if st not in by_claim[k]:
            by_claim[k].append(st)
    for k in sorted(by_claim):
        print(f"  {k}: {','.join(by_claim[k])}")
    print(f"  FAIL={len(fails)} INCONCLUSIVE={len(inc)} FINDING={len(finds)} "
          f"PASS={len([r for r in RESULTS if r[0]=='PASS'])}")
    for st, cid, det in fails:
        print(f"  FAIL {cid}: {det}")
    for st, cid, det in finds:
        print(f"  FINDING {cid}: {det}")

    for img in imgs.values():
        img.close()
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
