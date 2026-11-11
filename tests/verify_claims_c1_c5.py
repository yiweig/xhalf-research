#!/usr/bin/env python3
"""
verify_claims_c1_c5.py -- INDEPENDENT re-implementation of the C1-C5 byte checks
for the Fujifilm X half (X-HF1) FPUPDATE.DAT container claims.

Provenance
----------
Task      : T-003 (independent-validator)
Date      : 2026-11-11
Inputs    : firmware/original/{1.01,1.20,1.30,2.00}/FPUPDATE.DAT  (read-only)
Output    : stdout only. This script WRITES NOTHING and executes no firmware bytes.

Independence statement
----------------------
This file does NOT import, exec, or shell out to
scripts/firmware-format/fpupdate_inspect.py (T-001's inspector). It is written
from the byte-level claim statements, with deliberately different mechanics:

  T-001 inspector                     this script
  ----------------------------------  ------------------------------------------
  mmap.mmap + slice reads             open() + seek()/read() only
  single-shot whole-buffer scans      <4 MiB streaming windows with overlap
  struct.unpack("<I", ...)            int.from_bytes(..., "little")
  "find_fill_runs" forward probe      backward rstrip(b"\\xff") from each boundary
  grep-style counts                   bytes.find() offset lists (overlap-aware)

Negative controls are included so that a check cannot pass by accident:
  * big-endian reading of every header slot (records in-range vs out-of-range)
  * HDR3 strides 0x40 / 0x60 / 0x80 (must NOT satisfy the identity)
  * volume-B BPB parsed at 0x78A3D20+512 (must NOT be a valid BPB)
  * loader-region hash at 1-byte-shifted boundaries (must differ)
  * a deliberately impossible volume size (must contradict the BPB)

Exit codes
  0  every core check passed AND every negative control behaved as required
  2  at least one core check failed (the failure is printed with exact bytes)
  1  usage / IO error

Usage
  python3 tests/verify_claims_c1_c5.py [--root .] [--verbose]
"""

from __future__ import annotations

import argparse
import hashlib
import os
import sys

VERSIONS = ["1.01", "1.20", "1.30", "2.00"]

EXPECTED_SHA256 = {
    "1.01": "a0276f25a4542e785a4fd5319b42fe6808b0209e4bdcde5d119f5b90b2e0777d",
    "1.20": "a130ceae2c8cc4f8ac0734ab5761076d45a5aa0bf4be3406ebb49ac3aefaf2c9",
    "1.30": "72d20d9c1c5a2a18d7e5c1ace7916460cebbfe082b4c46551ffd574ec029040b",
    "2.00": "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68",
}
EXPECTED_SIZE = {
    "1.01": 162254474,
    "1.20": 163727242,
    "1.30": 163630698,
    "2.00": 165795434,
}

# ---------------------------------------------------------------- header slots
# Seven u32 slots occupy [0x10, 0x2C). 0x10 is the content-length slot; the other
# six are claimed to be absolute offsets.
CONTENT_LEN_OFF = 0x10
POINTER_SLOTS = [0x14, 0x18, 0x1C, 0x20, 0x24, 0x28]
POINTER_EXPECT_MAGIC = {
    0x14: b"SUNP BURN HDR 1",
    0x18: b"SUNP BURN HDR 2",
    0x1C: b"\xae\x03\x00\xea",     # claimed branch-table target, 1.01 sample
    0x20: b"firstburn",
    0x24: b"SUNP BURN HDR 3",
    0x28: b"DRAMPAR3V",
}

HDR1_OFF = 0xA2C00
HDR1_SIZE_A_FIELD = 0xA2C74
HDR1_SIZE_B_FIELD = 0xA2C78
VOL_A_START = 0xA3D20
VOL_A_LEN = 0x07800000
VOL_B_START = 0x78A3D20
VOL_B_LEN = 0x00A00000
VOL_B_END = VOL_B_START + VOL_B_LEN

LOADER_LO, LOADER_HI = 0x200, 0xA2C00
LOADER_SHA256 = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"

HDR3_STRIDE = 0x70
HDR3_REC_OFF = 0x20
CLAIMED_COUNTS = {"1.01": 19, "1.20": 19, "1.30": 21, "2.00": 21}

C5_ICATCHTEK = b"Supported by iCatchtek, INC"
C5_VARIANT_TABLE = b"V50M\x00V50A\x00V50MS\x00V50AS\x00V38A\x00"
C5_IMX283 = b"IMX283"

CHUNK = 4 << 20

# ------------------------------------------------------------------ reporting
RESULTS = []          # (claim, check_id, ok, message)
CONTROLS = []         # (control_id, ok, message)


def record(claim, cid, ok, msg):
    RESULTS.append((claim, cid, bool(ok), msg))
    print(f"  [{cid}] {'PASS' if ok else 'FAIL'}  {msg}")


def control(cid, ok, msg):
    CONTROLS.append((cid, bool(ok), msg))
    print(f"  <control {cid}> {'OK' if ok else 'BROKEN'}  {msg}")


# --------------------------------------------------------------- byte plumbing
class Src:
    """Read-only, seek-based view of one file. No mmap, no caching of the file."""

    def __init__(self, path):
        self.path = path
        self.size = os.path.getsize(path)
        self.fh = open(path, "rb")

    def close(self):
        self.fh.close()

    def read(self, off, n):
        if off < 0 or n < 0 or off + n > self.size:
            raise ValueError(f"{self.path}: range [0x{off:x},0x{off+n:x}) outside [0,0x{self.size:x})")
        self.fh.seek(off)
        data = self.fh.read(n)
        if len(data) != n:
            raise IOError(f"short read at 0x{off:x}")
        return data

    def u32le(self, off):
        return int.from_bytes(self.read(off, 4), "little")

    def u32be(self, off):
        return int.from_bytes(self.read(off, 4), "big")

    def u16le(self, off):
        return int.from_bytes(self.read(off, 2), "little")

    def find_all(self, needle):
        """All start offsets of `needle`, overlap-aware, streamed."""
        n = len(needle)
        hits = []
        self.fh.seek(0)
        tail = b""
        base = 0
        while True:
            buf = self.fh.read(CHUNK)
            if not buf:
                break
            data = tail + buf
            data_base = base - len(tail)
            i = data.find(needle)
            while i != -1:
                hits.append(data_base + i)
                i = data.find(needle, i + 1)
            tail = data[-(n - 1):] if n > 1 else b""
            base += len(buf)
        # de-duplicate boundary overlaps (a hit may be reported twice)
        out = []
        for h in hits:
            if not out or h != out[-1]:
                out.append(h)
        return out


def sha256_range(src, lo, hi):
    h = hashlib.sha256()
    src.fh.seek(lo)
    remaining = hi - lo
    while remaining:
        buf = src.fh.read(min(CHUNK, remaining))
        if not buf:
            raise IOError("short read during hash")
        h.update(buf)
        remaining -= len(buf)
    return h.hexdigest()


def ff_run_start_before(src, boundary, min_len=1 << 20):
    """Start offset of the maximal run of 0xFF bytes that ends at `boundary`.

    Implemented backwards with bytes.rstrip(b'\\xff') (C speed), i.e. the
    opposite direction from T-001's forward probe.
    """
    pos = boundary
    while pos > 0:
        n = min(CHUNK, pos)
        chunk = src.read(pos - n, n)
        # rstrip() removes the trailing FF run; its length is the offset of the
        # first non-FF byte IN THIS CHUNK (0 == the whole chunk is FF)
        trimmed = len(chunk.rstrip(b"\xff"))
        if trimmed != 0:
            start = pos - n + trimmed
            return start, boundary - start
        pos -= n
    return 0, boundary


def parse_bpb(src, off):
    """Decode a FAT BPB at `off` and judge structural validity.

    Deliberately independent of T-001's decoder: validity requires 8 mutually
    consistent fields, not just the 0x55AA signature.
    """
    bs = src.read(off, 512)
    o = {}
    o["jump"] = bs[0:3].hex()
    o["oem"] = bs[3:11]
    o["bytes_per_sector"] = int.from_bytes(bs[0x0B:0x0D], "little")
    o["sectors_per_cluster"] = bs[0x0D]
    o["reserved_sectors"] = int.from_bytes(bs[0x0E:0x10], "little")
    o["num_fats"] = bs[0x10]
    o["root_entries"] = int.from_bytes(bs[0x11:0x13], "little")
    o["total_sectors_16"] = int.from_bytes(bs[0x13:0x15], "little")
    o["media"] = bs[0x15]
    o["fatsz_16"] = int.from_bytes(bs[0x16:0x18], "little")
    o["total_sectors_32"] = int.from_bytes(bs[0x20:0x24], "little")
    o["fstype"] = bs[0x36:0x3E]
    o["sig_1fe"] = bs[0x1FE:0x200]
    o["total_sectors"] = o["total_sectors_16"] or o["total_sectors_32"]

    reasons = []
    if o["jump"][0:2] not in ("e9", "eb"):
        reasons.append(f"jump={o['jump']}")
    if o["bytes_per_sector"] not in (512, 1024, 2048, 4096):
        reasons.append(f"bytes/sector={o['bytes_per_sector']}")
    spc = o["sectors_per_cluster"]
    if spc == 0 or (spc & (spc - 1)) or spc > 128:
        reasons.append(f"sec/cluster={spc}")
    if o["reserved_sectors"] < 1:
        reasons.append(f"reserved={o['reserved_sectors']}")
    if o["num_fats"] not in (1, 2):
        reasons.append(f"numFAT={o['num_fats']}")
    if o["root_entries"] == 0:
        reasons.append("root_entries=0")
    if o["media"] < 0xF0:
        reasons.append(f"media=0x{o['media']:02x}")
    if o["fatsz_16"] == 0:
        reasons.append("fatsz=0")
    if o["total_sectors"] == 0:
        reasons.append("total_sectors=0")
    if o["sig_1fe"] != b"\x55\xaa":
        reasons.append(f"sig@+0x1FE={o['sig_1fe'].hex()}")
    if not o["fstype"].startswith(b"FAT"):
        reasons.append(f"fstype={o['fstype']!r}")
    o["valid"] = not reasons
    o["invalid_reasons"] = reasons
    o["total_bytes"] = o["total_sectors"] * o["bytes_per_sector"]
    return o


# ---------------------------------------------------------------------- checks
def check_inputs(root):
    print("== input verification (SHA-256 + size) ==")
    paths = {}
    ok_all = True
    for v in VERSIONS:
        p = os.path.join(root, "firmware", "original", v, "FPUPDATE.DAT")
        src = Src(p)
        digest = sha256_range(src, 0, src.size)
        src.close()
        ok = digest == EXPECTED_SHA256[v] and os.path.getsize(p) == EXPECTED_SIZE[v]
        ok_all &= ok
        print(f"  {v}: size={os.path.getsize(p)} sha256={digest} -> {'MATCH' if ok else 'MISMATCH'}")
        paths[v] = p
    if not ok_all:
        print("  ABORT: originals do not match the stated hashes; verdicts would be meaningless.")
        sys.exit(1)
    return paths


def c1(paths):
    print("\n== C1: header magic + u32 slot table ==")
    all_magic = True
    all_targets = True
    be_out_of_range_cases = []
    be_in_range_cases = []

    for v in VERSIONS:
        src = Src(paths[v])
        n = src.size
        magic = src.read(0, 0x10)
        ok_magic = magic == b"SUNP BURN FILE\x00\x00"
        all_magic &= ok_magic
        print(f"  {v}: [0x000,0x010) = {magic!r}")

        # ---- seven slots, both endiannesses
        for slot in [CONTENT_LEN_OFF] + POINTER_SLOTS:
            raw = src.read(slot, 4)
            le = int.from_bytes(raw, "little")
            be = int.from_bytes(raw, "big")
            if slot != CONTENT_LEN_OFF:
                tgt = src.read(le, len(POINTER_EXPECT_MAGIC[slot]))
                ok = tgt.startswith(POINTER_EXPECT_MAGIC[slot])
                all_targets &= ok
                if not ok:
                    print(f"    !! 0x{slot:02X}: LE=0x{le:x} target bytes={tgt!r} "
                          f"(expected prefix {POINTER_EXPECT_MAGIC[slot]!r})")
            if be < n:
                be_in_range_cases.append((v, slot, be))
            else:
                be_out_of_range_cases.append((v, slot, be))

        print(f"    slots: " + " ".join(
            f"0x{s:02X}=0x{src.u32le(s):x}" for s in [CONTENT_LEN_OFF] + POINTER_SLOTS))
        print(f"    BE in-range slots for {v}: "
              f"{[(hex(s), hex(b)) for (vv, s, b) in be_in_range_cases if vv == v] or 'none'}")
        src.close()

    record("C1", "C1.1", all_magic, "all 4 files start with 'SUNP BURN FILE\\0\\0' at [0x000,0x010)")
    record("C1", "C1.2", all_targets,
           "6 pointer slots x 4 files = 24/24 LE targets hold the expected identifier bytes")

    # slot COUNT: the claim says "six u32 fields at 0x10..0x28", but 0x10..0x28
    # inclusive is 7 slots (0x10,14,18,1C,20,24,28). Verify the arithmetic.
    span = 0x2C - 0x10
    record("C1", "C1.3", span // 4 == 7,
           f"[0x10,0x2C) spans 0x{span:x}=28 bytes = {span//4} u32 slots, not 6")

    # 0x10 is a length, not an offset: check it lands on EOF or on the trailer start,
    # i.e. NOT on a named structure.
    len_is_not_offset = True
    for v in VERSIONS:
        src = Src(paths[v])
        val = src.u32le(CONTENT_LEN_OFF)
        if v == "1.01":
            is_len = (val == src.size)
        else:
            is_len = (src.size - val == 0x500)
        # an "offset" interpretation would have to land on something identifiable
        avail = min(16, src.size - val)
        head = src.read(val, avail) if avail > 0 else b""
        len_is_not_offset &= is_len and not head.startswith(b"SUNP BURN") and not head.startswith(b"DRAMPAR3V")
        print(f"  {v}: 0x10=0x{val:x} bytes@target={head!r}" + ("  (target == EOF)" if avail == 0 else ""))
        src.close()
    record("C1", "C1.4", len_is_not_offset,
           "slot 0x10 behaves as a content length (==EOF for 1.01, EOF-0x500 otherwise), not as an offset")

    # negative control: the claim's BE argument
    n_bad = 28 - len(be_in_range_cases)
    print(f"\n  big-endian survey: {len(be_in_range_cases)}/28 slot readings are still < filesize; "
          f"{n_bad}/28 are out of range")
    for (v, s, b) in be_in_range_cases:
        print(f"    BE in range: {v} slot 0x{s:02X} -> 0x{b:x}")
    control("NEG-BE", len(be_in_range_cases) > 0,
            "'BE is always out of file range' is falsified by the in-range cases above "
            "(so the claim's supporting argument is overstated; the LE mapping itself still holds "
            "because BE targets contain no identifier)")


def c2(paths):
    print("\n== C2: two FAT16 volumes, HDR1 sizes, 0xFF fill boundaries ==")
    bpb_ok = True
    size_ok = True
    hdr1_ok = True
    fill_ok = True
    bpb2_ok = True
    shifted_ok = True

    for v in VERSIONS:
        src = Src(paths[v])
        a = parse_bpb(src, VOL_A_START)
        b = parse_bpb(src, VOL_B_START)
        hdr_a = src.u32le(HDR1_SIZE_A_FIELD)
        hdr_b = src.u32le(HDR1_SIZE_B_FIELD)
        hdr1_magic = src.read(HDR1_OFF, 16)
        ra, la = ff_run_start_before(src, VOL_A_START + VOL_A_LEN)
        rb, lb = ff_run_start_before(src, VOL_B_END)
        byte_at_a_end = src.read(VOL_A_START + VOL_A_LEN - 1, 1)
        byte_at_b_end = src.read(VOL_B_END - 1, 1)

        print(f"  -- {v}")
        print(f"     HDR1 magic @{HDR1_OFF:#x}: {hdr1_magic!r}")
        print(f"     BPB A @0x{VOL_A_START:x}: valid={a['valid']} bps={a['bytes_per_sector']} "
              f"spc={a['sectors_per_cluster']} fats={a['num_fats']} fatsz={a['fatsz_16']} "
              f"root={a['root_entries']} tot={a['total_sectors']} -> {a['total_bytes']:#x} "
              f"sig={a['sig_1fe'].hex()} fstype={a['fstype']!r} oem={a['oem']!r}")
        print(f"     BPB B @0x{VOL_B_START:x}: valid={b['valid']} bps={b['bytes_per_sector']} "
              f"spc={b['sectors_per_cluster']} fats={b['num_fats']} fatsz={b['fatsz_16']} "
              f"root={b['root_entries']} tot={b['total_sectors']} -> {b['total_bytes']:#x} "
              f"sig={b['sig_1fe'].hex()} fstype={b['fstype']!r} oem={b['oem']!r}")
        print(f"     HDR1 +0x74={hdr_a:#x} (+0x78={hdr_b:#x}) | "
              f"BPA={a['total_bytes']:#x} BPB={b['total_bytes']:#x}")
        print(f"     FF run ending at 0x{VOL_A_START+VOL_A_LEN:x}: start=0x{ra:x} len=0x{la:x} "
              f"last byte=0x{byte_at_a_end.hex()}")
        print(f"     FF run ending at 0x{VOL_B_END:x}: start=0x{rb:x} len=0x{lb:x} "
              f"last byte=0x{byte_at_b_end.hex()}")

        # shifted control: a BPB 512 bytes later must NOT parse
        sa = parse_bpb(src, VOL_A_START + 512)
        sb = parse_bpb(src, VOL_B_START + 512)
        shifted_ok &= (not sa["valid"]) and (not sb["valid"])

        # maximality: the run must be bounded by a non-FF byte on its left, and
        # the boundary byte itself must not be FF (the fill really stops there).
        for (start, length, bnd) in ((ra, la, VOL_A_START + VOL_A_LEN),
                                     (rb, lb, VOL_B_END)):
            left_ok = (start == 0) or (src.read(start - 1, 1) != b"\xff")
            bnd_ok = (src.read(bnd, 1) != b"\xff") if bnd < src.size else True
            if not (left_ok and bnd_ok):
                print(f"     !! non-maximal/!terminated run at 0x{bnd:x} "
                      f"(start=0x{start:x} left_ok={left_ok} bnd_ok={bnd_ok})")
            fill_ok &= left_ok and bnd_ok

        bpb_ok &= a["valid"]
        bpb2_ok &= b["valid"]
        size_ok &= (hdr_a == VOL_A_LEN == a["total_bytes"]) and (hdr_b == VOL_B_LEN == b["total_bytes"])
        hdr1_ok &= hdr1_magic.startswith(b"SUNP BURN HDR 1")
        fill_ok &= (la >= (1 << 20)) and (lb >= (1 << 20))
        src.close()

    record("C2", "C2.1", hdr1_ok, "HDR1 identifier present at 0xA2C00 in all 4 files")
    record("C2", "C2.2", bpb_ok, "volume-A BPB at 0xA3D20 passes 11 structural fields in all 4 files")
    record("C2", "C2.3", bpb2_ok, "volume-B BPB at 0x78A3D20 passes 11 structural fields in all 4 files")
    record("C2", "C2.4", size_ok,
           "total_sectors*bytes_per_sector == 0x7800000 / 0xA00000 == HDR1 +0x74/+0x78 in all 4 files")
    record("C2", "C2.5", fill_ok,
           ">=1 MiB 0xFF runs terminate immediately before both boundaries in all 4 files")
    control("NEG-BPB-SHIFT", shifted_ok,
            "a BPB parsed 512 bytes after each boundary is rejected (0x55AA/geometry) -> the +0 offset is "
            "not arbitrary")
    # a deliberately impossible size must be rejected by the same arithmetic
    src = Src(paths["1.01"])
    a = parse_bpb(src, VOL_A_START)
    src.close()
    control("NEG-SIZE", a["total_bytes"] != 0x07800000 + 512,
            f"BPB-derived size {a['total_bytes']:#x} != (0x0780000+0x200) -> the equality is not tautological")


def c3(paths):
    print("\n== C3: HDR3 stride identity ==")
    ident_ok = True
    count_ok = True
    records_ok = True
    alt = {0x40: [], 0x60: [], 0x80: []}

    for v in VERSIONS:
        src = Src(paths[v])
        hdr3 = src.u32le(0x24)
        dram = src.u32le(0x28)
        magic = src.read(hdr3, 16)
        count = src.u32le(hdr3 + 0x10)
        pred = hdr3 + HDR3_REC_OFF + count * HDR3_STRIDE
        span = dram - (hdr3 + HDR3_REC_OFF)
        print(f"  {v}: HDR3=0x{hdr3:x} magic={magic!r} count={count} span=0x{span:x} "
              f"pred=0x{pred:x} DRAM=0x{dram:x} -> {'MATCH' if pred == dram else 'MISMATCH'}")
        ident_ok &= (pred == dram) and magic.startswith(b"SUNP BURN HDR 3")
        count_ok &= (count == CLAIMED_COUNTS[v])
        for s in alt:
            alt[s].append(hdr3 + HDR3_REC_OFF + count * s == dram)

        # structural corroboration: every record must begin with a drive path
        bad = []
        for i in range(count):
            rec = src.read(hdr3 + HDR3_REC_OFF + i * HDR3_STRIDE, 16)
            if not (rec.startswith(b"A:\\") or rec.startswith(b"B:\\")):
                bad.append((i, rec))
        records_ok &= not bad
        print(f"      records starting A:\\ or B:\\: {count - len(bad)}/{count}"
              + (f"  BAD={bad}" if bad else ""))
        src.close()

    record("C3", "C3.1", ident_ok, "HDR3 + 0x20 + count*0x70 == DRAMPAR3V offset in 4/4 files")
    record("C3", "C3.2", count_ok, "record counts are 19/19/21/21 as claimed")
    record("C3", "C3.3", records_ok,
           "every one of the 78 records begins with 'A:\\\\' or 'B:\\\\' (an independent check that 0x70 boundaries are right)")
    for s in alt:
        control(f"NEG-STRIDE-{s:#04x}", not any(alt[s]),
                f"stride {s:#x} fails the identity in all 4 files")


def c4(paths):
    print("\n== C4: content length vs filesize; frozen loader region ==")
    len_ok = True
    hash_ok = True
    same = True
    per_file = {}

    for v in VERSIONS:
        src = Src(paths[v])
        val = src.u32le(CONTENT_LEN_OFF)
        diff = src.size - val
        exp = 0 if v == "1.01" else 0x500
        len_ok &= (diff == exp)
        h = sha256_range(src, LOADER_LO, LOADER_HI)
        per_file[v] = h
        hash_ok &= (h == LOADER_SHA256)
        print(f"  {v}: 0x10={val} size={src.size} size-0x10={diff:#x} "
              f"loader_sha256={h}")
        src.close()
    same = len(set(per_file.values())) == 1

    record("C4", "C4.1", len_ok, "0x10 == filesize (1.01) / filesize-0x500 (1.20/1.30/2.00)")
    record("C4", "C4.2", hash_ok and same,
           f"[0x200,0xA2C00) sha256 == {LOADER_SHA256} in all 4 files")

    # negative controls: shift each boundary by one byte; the hash must change
    src = Src(paths["1.01"])
    h_shift_lo = sha256_range(src, LOADER_LO + 1, LOADER_HI)
    h_shift_hi = sha256_range(src, LOADER_LO, LOADER_HI - 1)
    h_shift_both = sha256_range(src, LOADER_LO + 1, LOADER_HI - 1)
    src.close()
    control("NEG-LOADER-SHIFT",
            LOADER_SHA256 not in (h_shift_lo, h_shift_hi, h_shift_both),
            "1-byte-shifted windows hash differently -> the stated hash pins the exact range")


def count_report(src, needle, label):
    hits = src.find_all(needle)
    print(f"     {label}: {len(hits)} occurrence(s) at "
          f"{[hex(h) for h in hits[:8]]}{' ...' if len(hits) > 8 else ''}")
    return hits


def c5_bytes(paths):
    print("\n== C5 (bytes only): iCatchtek / variant table / IMX283 / memory strings ==")
    ict_ok = True
    var_ok = True
    imx_ok = True
    mem_ok = True
    ict_offsets = {}
    var_offsets = {}

    for v in VERSIONS:
        src = Src(paths[v])
        print(f"  -- {v}")
        ict = src.find_all(C5_ICATCHTEK)
        var = src.find_all(C5_VARIANT_TABLE)
        ict_offsets[v] = ict
        var_offsets[v] = var
        # exactly one occurrence in every file
        ict_ok &= (len(ict) == 1)
        var_ok &= (len(var) == 1)
        # the CLAIM names absolute ranges only for 2.00 -> assert them there only
        if v == "2.00":
            ict_ok &= (ict == [0x9AC2011]) and \
                      src.read(0x9AC2011, len(C5_ICATCHTEK)) == C5_ICATCHTEK
            var_ok &= (var == [0x9ABFFE2]) and \
                      src.read(0x9ABFFE2, len(C5_VARIANT_TABLE)) == C5_VARIANT_TABLE
        if ict:
            got = src.read(ict[0], len(C5_ICATCHTEK))
            ict_ok &= got == C5_ICATCHTEK
            print(f"     iCatchtek: 0x{ict[0]:x}..0x{ict[0]+len(C5_ICATCHTEK):x} bytes={got!r}")
        if var:
            print(f"     variant table: 0x{var[0]:x}..0x{var[0]+len(C5_VARIANT_TABLE):x} "
                  f"bytes={src.read(var[0], len(C5_VARIANT_TABLE))!r}")
        # demonstration that naive substring counts differ from token counts
        n_v50a = len(src.find_all(b"V50A"))
        n_v50as = len(src.find_all(b"V50AS"))
        print(f"     'V50A' substring hits={n_v50a} of which inside 'V50AS'={n_v50as} "
              f"-> standalone 'V50A' = {n_v50a - n_v50as}")

        imx = src.find_all(C5_IMX283)
        imx_ok &= (len(imx) == 3)
        print(f"     IMX283: {len(imx)} at {[hex(h) for h in imx]}")

        lp = src.find_all(b"LPDDR3")
        ddr3l = src.find_all(b"DDR3L")
        nanya = src.find_all(b"Nanya")
        mem_ok &= (len(lp) >= 1) and (len(ddr3l) == 0) and (len(nanya) == 0)
        print(f"     LPDDR3={len(lp)} at {[hex(h) for h in lp]}  DDR3L={len(ddr3l)}  Nanya={len(nanya)}")
        src.close()

    record("C5b", "C5.1", ict_ok,
           f"'Supported by iCatchtek, INC' present exactly once per file; 2.00 offset "
           f"{[hex(o) for o in ict_offsets.get('2.00', [])]} == [0x9AC2011] as claimed")
    record("C5b", "C5.2", var_ok,
           f"variant table present exactly once per file; 2.00 offset "
           f"{[hex(o) for o in var_offsets.get('2.00', [])]} == [0x9ABFFE2] as claimed")
    print("     note: the offsets are version-dependent ("
          + ", ".join(f"{v}={[hex(o) for o in ict_offsets[v]]}" for v in VERSIONS) + ")")
    record("C5b", "C5.3", imx_ok, "'IMX283' occurs exactly 3 times in each of the 4 files")
    record("C5b", "C5.4", mem_ok, "LPDDR3 >=1 and DDR3L == 0 and Nanya == 0 in each of the 4 files")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    print(f"python: {sys.version.split()[0]}  platform: {sys.platform}")
    print(f"root  : {args.root}")
    paths = check_inputs(args.root)

    c1(paths)
    c2(paths)
    c3(paths)
    c4(paths)
    c5_bytes(paths)

    print("\n== SUMMARY (core checks) ==")
    claims = {}
    for claim, cid, ok, msg in RESULTS:
        claims.setdefault(claim, []).append(ok)
    for claim in ["C1", "C2", "C3", "C4", "C5b"]:
        oks = claims.get(claim, [])
        verdict = "PASS" if oks and all(oks) else "FAIL"
        print(f"  {claim:4s} {verdict}  ({sum(oks)}/{len(oks)} checks)")

    print("\n== SUMMARY (negative controls) ==")
    for cid, ok, msg in CONTROLS:
        print(f"  {cid:22s} {'OK' if ok else 'BROKEN'}")

    bad_core = [r for r in RESULTS if not r[2]]
    bad_ctrl = [c for c in CONTROLS if not c[1]]
    if bad_core:
        print(f"\nRESULT: FAIL - {len(bad_core)} core check(s) failed")
        for claim, cid, ok, msg in bad_core:
            print(f"  {claim} {cid}: {msg}")
        return 2
    if bad_ctrl:
        print(f"\nRESULT: control anomaly - {len(bad_ctrl)} negative control(s) did not behave as required")
        return 2
    print("\nRESULT: PASS - all core checks and all negative controls behaved as required")
    return 0


if __name__ == "__main__":
    sys.exit(main())
