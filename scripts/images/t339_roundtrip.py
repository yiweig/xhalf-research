#!/usr/bin/env python3
"""T-339 — stock 2.00 FPUPDATE.DAT byte-identical round-trip builder (read-only on firmware).

Question: can the stock 2.00 container be decomposed into parts (every byte accounted
for exactly once) and reassembled byte-for-byte?  This is the pipeline proof AGENTS.md
requires before any modified image may be built.

The script:
  1. verifies the stock size + SHA-256 against `SHA256SUMS` and a pinned constant
     (exit 2 on any drift, before parsing or writing);
  2. parses the container header, HDR1, the XOR-0x7A HDR2 volume records, HDR3, the
     firstburn/zImage/SquashFS geometry, DRAMPAR3V and the 0x500 trailer, each with
     magic/structure cross-checks and pinned boundaries (exit 1 on mismatch);
  3. derives the part list and asserts it tiles [0, file_size) exactly;
  4. verifies the 32-bit additive container sum over [0, u32@0x10) with two
     independent implementations and the `0x1FC` correction-word relation;
  5. reassembles the parts, writes the rebuilt image to the git-ignored build tree,
     and proves SHA-256(rebuilt) == SHA-256(stock) plus a streaming byte compare;
  6. writes the parts-inventory JSON.

No modified image is built.  Nothing under firmware/ is written.  No bytes are
executed.  Outputs: build/images/T-339-stock-roundtrip-rebuild.dat (git-ignored) and
research/images/t339-parts-inventory.json (committed).

Usage:
    python3 scripts/images/t339_roundtrip.py             # full proof
    python3 scripts/images/t339_roundtrip.py --self-test # mutant gates only

Exit codes: 0 = PASS, 1 = a check failed, 2 = STOP on input provenance.
"""

from __future__ import annotations

import array
import hashlib
import json
import os
import struct
import sys
from dataclasses import dataclass

BASE = 0x40000000  # VA convention for UPD sites quoted in the report (PROVISIONAL mapping)

STOCK = "firmware/original/2.00/FPUPDATE.DAT"
SHA256SUMS = "firmware/original/2.00/SHA256SUMS"
OUT_IMAGE = "build/images/T-339-stock-roundtrip-rebuild.dat"
OUT_INVENTORY = "research/images/t339-parts-inventory.json"

SIZE = 165_795_434
SHA256 = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"

# Pinned derived values (all re-derived and cross-checked below; these are the
# independent expectations, not the parser's own output).
EXTENT = 0x09E1D16A
HDR1_OFF = 0x000A2C00
HDR2_OFF = 0x000A3C00
VOLA_OFF = 0x000A3D20
VOLB_OFF = 0x078A3D20
FIRSTBURN_OFF = 0x082A3D20
ZIMG_OFF = 0x082C3D20
ZIMG_END = 0x084C0D90
SQUASH_OFF = 0x086C3D20
SQUASH_END = 0x08FD2820
APP_OFF = 0x08FE3D20
HDR3_OFF = 0x09E1C120
DRAM_OFF = 0x09E1CA70
TRAILER_OFF = EXTENT
STORED_CHECKSUM = 0x03B263C0
FIRSTBURN_TEXT = b"firstburn\n2084976\n9497344\n4194304\n33554432\n"
HDR3_COUNT = 21
HDR2_COUNT = 2
VOLA_SIZE = 0x07800000
VOLB_SIZE = 0x00A00000

UPD_SLICE_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
APP_SLICE_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
UPD_SLICE = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
APP_SLICE = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"


class StopInput(Exception):
    """Input provenance drift: no parsing, no output."""


class CheckFail(Exception):
    """A structural or arithmetic check failed."""


def u16(b: bytes, o: int) -> int:
    return struct.unpack_from("<H", b, o)[0]


def u32(b: bytes, o: int) -> int:
    return struct.unpack_from("<I", b, o)[0]


def u64(b: bytes, o: int) -> int:
    return struct.unpack_from("<Q", b, o)[0]


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


# --------------------------------------------------------------------------- input

def verify_stock(path: str = STOCK, expected_sha: str = SHA256, expected_size: int = SIZE) -> None:
    """Verify size, on-disk SHA256SUMS line and the pinned digest.  Fail before parsing."""
    if not os.path.isfile(path):
        raise StopInput(f"STOP: missing input {path}")
    size = os.path.getsize(path)
    if size != expected_size:
        raise StopInput(f"STOP: size {size} != pinned {expected_size} for {path}")
    if os.path.isfile(SHA256SUMS):
        line = None
        with open(SHA256SUMS, "r", encoding="utf-8") as f:
            for ln in f:
                if ln.strip().endswith("FPUPDATE.DAT"):
                    line = ln.split()[0]
        if line is None:
            raise StopInput(f"STOP: no FPUPDATE.DAT line in {SHA256SUMS}")
        if line != expected_sha:
            raise StopInput(f"STOP: SHA256SUMS says {line}, pinned {expected_sha}")
    actual = sha256_file(path)
    if actual != expected_sha:
        raise StopInput(f"STOP: computed SHA-256 {actual} != pinned {expected_sha}")
    print(f"PASS input provenance: {path} size={size} sha256={actual}")


# ------------------------------------------------------------------------ parsing

@dataclass(frozen=True)
class Part:
    name: str
    start: int
    end: int
    role: str

    @property
    def size(self) -> int:
        return self.end - self.start


def _check(cond: bool, msg: str) -> None:
    if not cond:
        raise CheckFail(msg)


def _decode_hdr2_records(buf: bytes, hdr2: int, count: int) -> list[bytes]:
    start = hdr2 + 0x20
    blob = bytes(b ^ 0x7A for b in buf[start:start + count * 0x80])
    _check(len(blob) == count * 0x80, "HDR2 record block truncated")
    return [blob[i * 0x80:(i + 1) * 0x80] for i in range(count)]


def _bpb_total_bytes(buf: bytes, off: int) -> int:
    bs = buf[off:off + 512]
    _check(bs[0:3] in (b"\xe9\x00\x00", b"\xeb\x00\x00"), f"BPB jump bytes at {off:#x}")
    _check(bs[3:11] == b"ICATCH  ", f"BPB OEM at {off:#x}")
    _check(bs[0x36:0x3E] == b"FAT16   ", f"BPB FS type at {off:#x}")
    _check(bs[510:512] == b"\x55\xaa", f"BPB 55AA at {off:#x}")
    bps = u16(bs, 0x0B)
    total16 = u16(bs, 0x13)
    total32 = u32(bs, 0x20)
    total = total16 or total32
    _check(bps == 512, f"BPB bytes/sector at {off:#x}")
    _check(total * bps > 0, f"BPB total sectors at {off:#x}")
    return total * bps


def derive_parts(data: bytes | bytearray, *, require_pins: bool = True) -> list[Part]:
    """Parse the container and return the part list; raise CheckFail on any mismatch.

    All boundaries are derived from the container bytes and then compared with the
    pinned expectations (require_pins=True).
    """
    _check(len(data) >= 0x200, "file shorter than the container header")
    _check(data[0:16] == b"SUNP BURN FILE\x00\x00", "container magic")
    extent = u32(data, 0x10)
    hdr1 = u32(data, 0x14)
    hdr2 = u32(data, 0x18)
    fw1_off = u32(data, 0x1C)
    firstburn = u32(data, 0x20)
    hdr3 = u32(data, 0x24)
    dram = u32(data, 0x28)
    stored = u32(data, 0x1FC)

    _check(extent + 0x500 == len(data),
           f"layout rule: extent {extent:#x} + 0x500 != size {len(data):#x}")
    if require_pins:
        for got, want, name in (
            (extent, EXTENT, "extent"), (hdr1, HDR1_OFF, "HDR1 offset"),
            (hdr2, HDR2_OFF, "HDR2 offset"), (fw1_off, APP_OFF, "FW1/APP offset"),
            (firstburn, FIRSTBURN_OFF, "firstburn offset"), (hdr3, HDR3_OFF, "HDR3 offset"),
            (dram, DRAM_OFF, "DRAMPAR3V offset"), (stored, STORED_CHECKSUM, "0x1FC"),
        ):
            _check(got == want, f"{name}: derived {got:#x} != pinned {want:#x}")

    # HDR1 — medium geometry + stage-control fields
    _check(data[hdr1:hdr1 + 16] == b"SUNP BURN HDR 1\x00", "HDR1 magic")
    vola_size = u32(data, hdr1 + 0x74)
    volb_size = u32(data, hdr1 + 0x78)
    _check(vola_size == VOLA_SIZE, f"HDR1 volume-A size {vola_size:#x}")
    _check(volb_size == VOLB_SIZE, f"HDR1 volume-B size {volb_size:#x}")

    # HDR2 — two XOR-0x7A volume records {tag, ..., src offset @+0x70, size @+0x74}
    _check(data[hdr2:hdr2 + 16] == b"SUNP BURN HDR 2\x00", "HDR2 magic")
    hdr2_count = u32(data, hdr2 + 0x10)
    _check(hdr2_count == HDR2_COUNT, f"HDR2 record count {hdr2_count}")
    recs = _decode_hdr2_records(data, hdr2, hdr2_count)
    rec0_off, rec0_size = u32(recs[0], 0x70), u32(recs[0], 0x74)
    rec1_off, rec1_size = u32(recs[1], 0x70), u32(recs[1], 0x74)
    _check(rec0_off == VOLA_OFF, f"HDR2 rec0 start {rec0_off:#x} != volume A {VOLA_OFF:#x}")
    _check(rec0_size == vola_size, f"HDR2 rec0 size {rec0_size:#x} != HDR1 volume-A size")
    _check(rec1_off == VOLB_OFF, f"HDR2 rec1 start {rec1_off:#x} != volume B {VOLB_OFF:#x}")
    _check(rec1_size == volb_size, f"HDR2 rec1 size {rec1_size:#x} != HDR1 volume-B size")
    _check(rec1_off == rec0_off + rec0_size, "HDR2 records do not tile the two volumes")

    # BPB cross-check: the volume record sizes must equal the BPB-derived lengths
    _check(_bpb_total_bytes(data, rec0_off) == rec0_size, "volume A BPB length != record size")
    _check(_bpb_total_bytes(data, rec1_off) == rec1_size, "volume B BPB length != record size")

    # firstburn + zImage + SquashFS geometry
    _check(data[firstburn:firstburn + len(FIRSTBURN_TEXT)] == FIRSTBURN_TEXT, "firstburn text")
    vals = data[firstburn:firstburn + len(FIRSTBURN_TEXT)].split(b"\n")
    zimg_len, squash_len, squash_delta = (int(vals[i]) for i in range(1, 4))
    zimg = firstburn + 0x20000
    _check(zimg == ZIMG_OFF, f"zImage offset {zimg:#x}")
    _check(u32(data, zimg + 0x24) == 0x016F2818, "zImage ARM magic")
    _check(u32(data, zimg + 0x2C) == zimg_len, "zImage end-start field")
    _check(zimg + zimg_len == ZIMG_END, f"zImage end {zimg + zimg_len:#x}")
    squash = zimg + squash_delta
    _check(squash == SQUASH_OFF, f"SquashFS offset {squash:#x}")
    _check(data[squash:squash + 4] == b"hsqs", "SquashFS magic")
    _check(u32(data, squash + 28) == 4 and u16(data, squash + 30) == 0, "SquashFS 4.0")
    _check(u64(data, squash + 40) == squash_len, "SquashFS bytes_used == firstburn value 2")
    _check(squash + squash_len == SQUASH_END, f"SquashFS end {squash + squash_len:#x}")

    # HDR3 — 0x20 header + count * 0x70 path records, ending exactly at DRAMPAR3V
    _check(data[hdr3:hdr3 + 16] == b"SUNP BURN HDR 3\x00", "HDR3 magic")
    hdr3_count = u32(data, hdr3 + 0x10)
    _check(hdr3_count == HDR3_COUNT, f"HDR3 record count {hdr3_count}")
    _check(hdr3 + 0x20 + hdr3_count * 0x70 == dram, "HDR3 stride identity")
    paths = []
    for i in range(hdr3_count):
        rec = data[hdr3 + 0x20 + i * 0x70:hdr3 + 0x20 + (i + 1) * 0x70]
        nul = rec.find(b"\x00")
        _check(nul > 0, f"HDR3 record {i} not NUL-terminated")
        p = rec[:nul]
        _check(all(32 <= c < 127 for c in p), f"HDR3 record {i} not printable ASCII")
        paths.append(p.decode("ascii"))
    _check(paths[0].startswith("A:\\RO_RES\\"), "HDR3 record 0 not under A:\\RO_RES")
    _check(paths[-1].startswith("B:\\USER_RES\\"), "HDR3 last record not under B:\\USER_RES")

    # DRAMPAR3V — from header 0x28 to the declared extent
    _check(data[dram:dram + 9] == b"DRAMPAR3V", "DRAMPAR3V magic")
    _check(extent - dram == 0x6FA, f"DRAMPAR3V length {extent - dram:#x}")

    # APP / FW1 region and rawC region per the engine's own length formulas
    _check(hdr3 - fw1_off == 0xE38400, f"FW1 length {hdr3 - fw1_off:#x}")
    _check(fw1_off - firstburn == 0xD40000, f"rawC length {fw1_off - firstburn:#x}")

    _check(os.stat(STOCK).st_size == len(data), "stock size changed during run")

    return [
        Part("P0_container_header", 0, 0x200, "512-byte SUNP BURN FILE header (control block)"),
        Part("P1_updater_code", 0x200, hdr1, "UPD updater code, frozen in all four versions"),
        Part("P2_hdr1", hdr1, hdr2, "HDR1 slot: medium geometry + stage-control fields"),
        Part("P3_hdr2", hdr2, VOLA_OFF, "HDR2 preamble: 2 XOR-0x7A volume records"),
        Part("P4_volume_A", VOLA_OFF, VOLB_OFF, "FAT16 volume A (RO_RES resource volume)"),
        Part("P5_volume_B", VOLB_OFF, firstburn, "FAT16 volume B (USER_RES user volume)"),
        Part("P6_linux_raw_image", firstburn, fw1_off, "firstburn geometry + zImage + SquashFS"),
        Part("P7_app_image", fw1_off, hdr3, "APP image (Firmware1 source)"),
        Part("P8_hdr3", hdr3, dram, "HDR3: 21 resource paths (backup/verify list)"),
        Part("P9_drampar3v", dram, extent, "DRAMPAR3V parameter block"),
        Part("P10_trailer", extent, len(data), "0x500 trailer (outside the checksum domain)"),
    ]


def check_tiling(parts: list[Part], size: int) -> None:
    pos = 0
    for p in parts:
        _check(p.start == pos, f"gap/overlap at {p.name}: start {p.start:#x} != {pos:#x}")
        _check(p.end > p.start, f"empty part {p.name}")
        pos = p.end
    _check(pos == size, f"parts end {pos:#x} != file size {size:#x}")


# ----------------------------------------------------------------------- checksums

def additive_total(buf: bytes, start: int = 0, end: int = EXTENT) -> int:
    """Implementation A: 1 MiB chunked struct.unpack u32 sum, partial tail zero-padded."""
    total = 0
    pos = start
    while pos + (1 << 20) <= end:
        chunk = buf[pos:pos + (1 << 20)]
        total = (total + sum(struct.unpack("<%dI" % (len(chunk) // 4), chunk))) & 0xFFFFFFFF
        pos += 1 << 20
    tail = buf[pos:end]
    n = len(tail) // 4
    if n:
        total = (total + sum(struct.unpack("<%dI" % n, tail[:n * 4]))) & 0xFFFFFFFF
    rem = tail[n * 4:]
    if rem:
        total = (total + int.from_bytes(rem + b"\x00" * (4 - len(rem)), "little")) & 0xFFFFFFFF
    return total


def additive_total_b(buf: bytes, start: int = 0, end: int = EXTENT) -> int:
    """Implementation B: array('I') words on 4 MiB chunks + separate tail handling."""
    total = 0
    pos = start
    while pos + (4 << 20) <= end:
        chunk = buf[pos:pos + (4 << 20)]
        words = array.array("I")
        words.frombytes(chunk)
        if sys.byteorder != "little":
            words.byteswap()
        total = (total + sum(words)) & 0xFFFFFFFF
        pos += 4 << 20
    tail = buf[pos:end]
    n = len(tail) // 4
    if n:
        words = array.array("I")
        words.frombytes(tail[:n * 4])
        if sys.byteorder != "little":
            words.byteswap()
        total = (total + sum(words)) & 0xFFFFFFFF
    rem = tail[n * 4:]
    if rem:
        total = (total + int.from_bytes(rem + b"\x00" * (4 - len(rem)), "little")) & 0xFFFFFFFF
    return total


def checksum_results(buf: bytes) -> dict:
    total_a = additive_total(buf)
    total_b = additive_total_b(buf)
    stored = u32(buf, 0x1FC)
    others = (total_a - stored) & 0xFFFFFFFF
    expected_stored = (-others) & 0xFFFFFFFF
    _check(total_a == 0, f"additive sum over [0,{EXTENT:#x}) = {total_a:#x} != 0")
    _check(total_a == total_b, f"two implementations disagree: {total_a:#x} vs {total_b:#x}")
    _check(stored == expected_stored,
           f"stored 0x1FC {stored:#x} != -(sum others) {expected_stored:#x}")
    return {
        "domain": f"[0x00000000,0x{EXTENT:08x})",
        "total_impl_a_struct": f"0x{total_a:08x}",
        "total_impl_b_array": f"0x{total_b:08x}",
        "stored_0x1fc": f"0x{stored:08x}",
        "stored_relation": f"stored == -(sum of other words) mod 2^32 == 0x{expected_stored:08x}",
        "trailer_outside_domain": f"[0x{EXTENT:x},0x{len(buf):x}) = 0x{len(buf) - EXTENT:x}",
    }


# ----------------------------------------------------------------------- assembly

def reassemble_and_prove(basename: str = STOCK, out_path: str = OUT_IMAGE) -> dict:
    with open(basename, "rb") as f:
        data = f.read()
    parts = derive_parts(data)
    check_tiling(parts, len(data))
    checks = checksum_results(data)

    # Optional cross-checks against the approved extracted slices (checkpoint 3 §6.3).
    slice_notes = {}
    for path, pin, name in ((UPD_SLICE, UPD_SLICE_SHA, "upd"), (APP_SLICE, APP_SLICE_SHA, "app")):
        if os.path.isfile(path):
            got = sha256_file(path)
            _check(got == pin, f"{name} slice hash {got} != pinned {pin}")
            slice_notes[name] = f"present, sha256 {got} == pin"
        else:
            slice_notes[name] = "absent (skipped; not required for the round-trip)"

    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    h_out = hashlib.sha256()
    part_records = []
    with open(out_path, "wb") as out:
        for p in parts:
            blob = data[p.start:p.end]
            _check(len(blob) == p.size, f"{p.name}: read {len(blob)} != {p.size}")
            ps = sha256_bytes(blob)
            out.write(blob)
            h_out.update(blob)
            part_records.append({
                "name": p.name,
                "start": f"0x{p.start:08x}",
                "end": f"0x{p.end:08x}",
                "size": p.size,
                "sha256": ps,
                "role": p.role,
            })
            print(f"  {p.name:<20} [{p.start:#010x},{p.end:#010x}) {p.size:>12,} B  {ps}")

    out_sha = h_out.hexdigest()
    out_size = os.path.getsize(out_path)
    _check(out_size == SIZE, f"rebuilt size {out_size} != stock size {SIZE}")
    _check(out_sha == SHA256, f"rebuilt SHA-256 {out_sha} != stock {SHA256}")
    # Byte-for-byte streaming compare of the written file against the stock file.
    first_diff = None
    with open(out_path, "rb") as a, open(basename, "rb") as b:
        pos = 0
        while True:
            ca = a.read(8 << 20)
            cb = b.read(8 << 20)
            if ca != cb:
                for i, (x, y) in enumerate(zip(ca, cb)):
                    if x != y:
                        first_diff = pos + i
                        break
                break
            pos += len(ca)
            if not ca:
                break
    if first_diff is not None:
        raise CheckFail(f"byte compare differs at {first_diff:#x}")

    inventory = {
        "task": "T-339",
        "script": "scripts/images/t339_roundtrip.py",
        "input": {
            "path": basename,
            "size": SIZE,
            "sha256": SHA256,
            "sha256sums": "firmware/original/2.00/SHA256SUMS (line verified)",
        },
        "layout": {
            "extent": f"0x{EXTENT:08x}",
            "trailer": f"0x{len(data) - EXTENT:x}",
            "rule": "extent + 0x500 == file size",
            "hdr1_fields": {
                "storage_mode_index": u32(data, HDR1_OFF + 0x20),
                "sentinel_0x40": f"0x{u32(data, HDR1_OFF + 0x40):08x}",
                "volume_a_size": f"0x{VOLA_SIZE:08x}",
                "volume_b_size": f"0x{VOLB_SIZE:08x}",
                "span_0x7c": f"0x{u32(data, HDR1_OFF + 0x7C):08x}",
                "readback_flag_0x80": u32(data, HDR1_OFF + 0x80),
                "fw2_flag_0xa0": u32(data, HDR1_OFF + 0xA0),
                "declared_fw1_len_0xa4": u32(data, HDR1_OFF + 0xA4),
                "declared_fw2_len_0xa8": u32(data, HDR1_OFF + 0xA8),
            },
            "hdr2_records": [
                {"index": 0, "src_offset": f"0x{VOLA_OFF:08x}", "size": f"0x{VOLA_SIZE:08x}"},
                {"index": 1, "src_offset": f"0x{VOLB_OFF:08x}", "size": f"0x{VOLB_SIZE:08x}"},
            ],
            "hdr3_count": HDR3_COUNT,
            "drampar3v_len": f"0x{EXTENT - DRAM_OFF:x}",
            "rawc_source_len": f"0x{APP_OFF - FIRSTBURN_OFF:x}",
            "fw1_source_len": f"0x{HDR3_OFF - APP_OFF:x}",
        },
        "parts": part_records,
        "checksums": checks,
        "cross_checks": slice_notes,
        "output": {
            "path": out_path,
            "size": out_size,
            "sha256": out_sha,
            "equals_stock": True,
            "byte_compare_first_diff": None,
        },
        "verdict": "PASS — rebuilt image is byte-identical to the stock 2.00 container",
    }
    os.makedirs(os.path.dirname(OUT_INVENTORY), exist_ok=True)
    with open(OUT_INVENTORY, "w", encoding="utf-8") as f:
        json.dump(inventory, f, indent=2, sort_keys=True)
        f.write("\n")
    print(f"PASS rebuilt image {out_path} sha256={out_sha}")
    print(f"PASS parts inventory written to {OUT_INVENTORY}")
    return inventory


# ---------------------------------------------------------------------- self-test

def self_test() -> int:
    """Mutant gates: prove the derivation and checks fail closed on tampering."""
    with open(STOCK, "rb") as f:
        data = bytearray(f.read())
    failures = []

    def expect_fail(label, fn):
        try:
            fn()
        except (CheckFail, StopInput) as e:
            print(f"PASS mutant gate: {label} -> rejected ({type(e).__name__}: {e})")
            return
        failures.append(label)
        print(f"FAIL mutant gate: {label} -> was NOT rejected")

    # 1. provenance drift (pinned SHA mutated)
    expect_fail("provenance sha drift", lambda: verify_stock(expected_sha="00" * 32))

    # 2. extent drift -> layout rule must fail
    keep = u32(data, 0x10)
    struct.pack_into("<I", data, 0x10, keep + 4)
    expect_fail("extent +4", lambda: derive_parts(data))
    struct.pack_into("<I", data, 0x10, keep)

    # 3. HDR1 magic corruption
    data[HDR1_OFF] ^= 0xFF
    expect_fail("HDR1 magic bit flip", lambda: derive_parts(data))
    data[HDR1_OFF] ^= 0xFF

    # 4. HDR2 record size drift (record 0 size + 0x1000). The record block is
    # XOR-0x7A encoded, so mutate/restore the encoded word.
    rec_size_at = HDR2_OFF + 0x20 + 0x74
    original_encoded = u32(data, rec_size_at)
    _check(original_encoded ^ 0x7A7A7A7A == VOLA_SIZE, "HDR2 record 0 size encoding")
    struct.pack_into("<I", data, rec_size_at, (VOLA_SIZE + 0x1000) ^ 0x7A7A7A7A)
    expect_fail("HDR2 volume-A size +0x1000", lambda: derive_parts(data))
    struct.pack_into("<I", data, rec_size_at, original_encoded)
    _check(u32(data, rec_size_at) == original_encoded, "HDR2 record 0 size restore")

    # 5. one data byte flip -> additive sum must be non-zero with the exact delta
    flip_off = 0x100000
    orig = data[flip_off]
    data[flip_off] = 0xFD if orig == 0x02 else orig ^ 0xFF
    total = additive_total(bytes(data))
    if total == 0x000000FB:
        print(f"PASS mutant gate: data byte at {flip_off:#x} 0x{orig:02x}->0x{data[flip_off]:02x}"
              f" -> sum 0x{total:08x} (exact delta)")
    else:
        failures.append("data byte delta")
        print(f"FAIL mutant gate: data byte delta -> sum 0x{total:08x} != 0x000000fb")
    data[flip_off] = orig

    # 6. stored correction word corruption -> sum must be non-zero
    data[0x1FC] ^= 0x01
    total = additive_total(bytes(data))
    if total == 0x00000001:
        print(f"PASS mutant gate: 0x1FC bit flip -> sum 0x{total:08x} (exact delta)")
    else:
        failures.append("checksum word delta")
        print(f"FAIL mutant gate: 0x1FC bit flip -> sum 0x{total:08x} != 0x1")
    data[0x1FC] ^= 0x01

    # 7. part tiling mutation -> gap detection
    parts = derive_parts(data)
    bad = list(parts)
    bad[4] = Part(bad[4].name, bad[4].start + 4, bad[4].end, bad[4].role)
    expect_fail("part tiling gap", lambda: check_tiling(bad, len(data)))

    if failures:
        print(f"FAIL self-test: {len(failures)} gate(s) did not bite: {failures}")
        return 1
    print("PASS self-test: all mutant gates rejected")
    return 0


def main(argv: list[str]) -> int:
    try:
        if "--self-test" in argv:
            verify_stock()
            return self_test()
        verify_stock()
        reassemble_and_prove()
        return 0
    except StopInput as e:
        print(str(e), file=sys.stderr)
        return 2
    except CheckFail as e:
        print(f"FAIL: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
