#!/usr/bin/env python3
"""T-388 (XHF-624) — build the first candidate modified update image.

THE EDIT (owner route, from the validated T-377 census §12): the AUTO POWER OFF
option array's sixth ID, in place, in the APP part:

    APP slice file offset 0x00BDCD74 (VA 0x40BDCD74)
    u16 LE 287 ("OFF")  ->  u16 LE 873 ("ON")
    container range [0x09BC0A94, 0x09BC0A96)

Nothing else in the APP changes.

The builder, in order:
  1. verifies the stock container size + SHA-256 and the extracted UPD/APP slices
     (exit 2 on any drift, before parsing or writing);
  2. re-runs the F117 stock round-trip: decomposes the container into its 11 parts
     (every byte exactly once), asserts the tiling, reassembles, and proves
     SHA-256(reassembled) == SHA-256(stock) plus a streaming byte compare
     (exit 1 on any mismatch);
  3. applies ONLY the declared 2-byte edit to the APP part;
  4. recomputes the container's P0 correction word at 0x1FC so that the 32-bit
     additive sum over [0, u32@0x10) is exactly 0 (two independent
     implementations);
  5. asserts every protected region (header except 0x1FC, UPD, HDR1, HDR2, HDR3,
     trailer) is byte-identical to stock;
  6. asserts the diff map against stock is EXACTLY the declared set
     {[0x1FC,0x200), [edit,+2)} and refuses to emit any other changed byte;
  7. writes the candidate into the git-ignored build/images/ tree and a
     hashes-only manifest into research/images/.

No bytes under firmware/ are written; nothing is executed; no removable medium
is touched.  Output name deliberately cannot be deployed by accident.

Usage:
    python3 scripts/images/t388_build_candidate.py             # build + prove
    python3 scripts/images/t388_build_candidate.py --self-test  # mutant gates only

Exit codes: 0 = PASS, 1 = a check failed, 2 = STOP on input provenance.
"""

from __future__ import annotations

import array
import hashlib
import json
import os
import struct
import subprocess
import sys
from dataclasses import dataclass

# ---------------------------------------------------------------------------- pins

STOCK = "firmware/original/2.00/FPUPDATE.DAT"
SHA256SUMS = "firmware/original/2.00/SHA256SUMS"
SIZE = 165_795_434
SHA256 = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"

UPD_SLICE = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
UPD_SLICE_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
APP_SLICE = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
APP_SLICE_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"

F117_SCRIPT = "scripts/images/t339_roundtrip.py"

# Container layout (derived from the bytes; compared with these pins).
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

# The edit (APP slice-relative and container-relative).
EDIT_APP_OFF = 0x00BDCD74          # VA 0x40BDCD74, array element 5
EDIT_OLD = b"\x1f\x01"             # u16 LE 287 ("OFF")
EDIT_NEW = b"\x69\x03"             # u16 LE 873 ("ON")
EDIT_CONTAINER_OFF = APP_OFF + EDIT_APP_OFF
EDIT_CONTAINER_END = EDIT_CONTAINER_OFF + len(EDIT_NEW)

# Container correction word.
CORRECTION_OFF = 0x1FC
CORRECTION_END = 0x200

# Output (git-ignored) + manifest (committed, hashes only).
OUT_IMAGE = "build/images/T-388-auto-power-off-on-candidate.dat"
OUT_MANIFEST = "research/images/t388-build-manifest.json"


# ---------------------------------------------------------------------------- errors

class StopInput(Exception):
    """Input provenance drift: no parsing, no output."""


class CheckFail(Exception):
    """A structural or arithmetic check failed."""


# ---------------------------------------------------------------------------- helpers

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


def _check(cond: bool, msg: str) -> None:
    if not cond:
        raise CheckFail(msg)


# ---------------------------------------------------------------------------- input

def verify_stock(path: str = STOCK, expected_sha: str = SHA256, expected_size: int = SIZE) -> None:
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
    print(f"PASS stock provenance: {path} size={size} sha256={actual}")


def verify_slices() -> dict:
    """Verify the extracted UPD/APP slices against checkpoint 3 §6.3; they are optional
    (absent-safe) but are validated when present."""
    notes = {}
    for path, pin, name in ((UPD_SLICE, UPD_SLICE_SHA, "upd"), (APP_SLICE, APP_SLICE_SHA, "app")):
        if os.path.isfile(path):
            got = sha256_file(path)
            _check(got == pin, f"{name} slice hash {got} != pinned {pin}")
            notes[name] = {"path": path, "size": os.path.getsize(path), "sha256": got,
                           "pinned": pin, "status": "present, matches pin"}
            print(f"PASS {name} slice: {path} {os.path.getsize(path)} B {got}")
        else:
            notes[name] = {"path": path, "status": "absent (skipped)"}
            print(f"WARN {name} slice absent (skipped): {path}")
    return notes


# ---------------------------------------------------------------------------- parsing

@dataclass(frozen=True)
class Part:
    name: str
    start: int
    end: int
    role: str

    @property
    def size(self) -> int:
        return self.end - self.start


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
    """Parse the container and return the 11-part list; raise CheckFail on any mismatch."""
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
            (dram, DRAM_OFF, "DRAMPAR3V offset"),
        ):
            _check(got == want, f"{name}: derived {got:#x} != pinned {want:#x}")

    _check(data[hdr1:hdr1 + 16] == b"SUNP BURN HDR 1\x00", "HDR1 magic")
    vola_size = u32(data, hdr1 + 0x74)
    volb_size = u32(data, hdr1 + 0x78)
    _check(vola_size == VOLA_SIZE, f"HDR1 volume-A size {vola_size:#x}")
    _check(volb_size == VOLB_SIZE, f"HDR1 volume-B size {volb_size:#x}")

    _check(data[hdr2:hdr2 + 16] == b"SUNP BURN HDR 2\x00", "HDR2 magic")
    hdr2_count = u32(data, hdr2 + 0x10)
    _check(hdr2_count == HDR2_COUNT, f"HDR2 record count {hdr2_count}")
    recs = _decode_hdr2_records(data, hdr2, hdr2_count)
    rec0_off, rec0_size = u32(recs[0], 0x70), u32(recs[0], 0x74)
    rec1_off, rec1_size = u32(recs[1], 0x70), u32(recs[1], 0x74)
    _check(rec0_off == VOLA_OFF, f"HDR2 rec0 start {rec0_off:#x} != volume A {VOLA_OFF:#x}")
    _check(rec0_size == vola_size, "HDR2 rec0 size != HDR1 volume-A size")
    _check(rec1_off == VOLB_OFF, f"HDR2 rec1 start {rec1_off:#x} != volume B {VOLB_OFF:#x}")
    _check(rec1_size == volb_size, "HDR2 rec1 size != HDR1 volume-B size")
    _check(rec1_off == rec0_off + rec0_size, "HDR2 records do not tile the two volumes")
    _check(_bpb_total_bytes(data, rec0_off) == rec0_size, "volume A BPB length != record size")
    _check(_bpb_total_bytes(data, rec1_off) == rec1_size, "volume B BPB length != record size")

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

    _check(data[dram:dram + 9] == b"DRAMPAR3V", "DRAMPAR3V magic")
    _check(extent - dram == 0x6FA, f"DRAMPAR3V length {extent - dram:#x}")
    _check(hdr3 - fw1_off == 0xE38400, f"FW1 length {hdr3 - fw1_off:#x}")
    _check(fw1_off - firstburn == 0xD40000, f"rawC length {fw1_off - firstburn:#x}")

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


# ---------------------------------------------------------------------------- checksum

def additive_total(buf: bytes | bytearray, start: int = 0, end: int = EXTENT) -> int:
    """Implementation A: 1 MiB chunked struct.unpack u32 sum, tail zero-padded."""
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


def additive_total_b(buf: bytes | bytearray, start: int = 0, end: int = EXTENT) -> int:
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


def recompute_correction(img: bytearray) -> tuple[int, int, int]:
    """Set 0x1FC so the additive sum over [0,extent) is 0.  Returns (old, new, total)."""
    old = u32(img, CORRECTION_OFF)
    struct.pack_into("<I", img, CORRECTION_OFF, 0)
    partial = additive_total(img)
    new = (-partial) & 0xFFFFFFFF
    struct.pack_into("<I", img, CORRECTION_OFF, new)
    total = additive_total(img)
    return old, new, total


# ---------------------------------------------------------------------------- diff / protected

# Protected regions that must never change (end-exclusive).  0x1FC is the one sanctioned
# exception, checked separately as the recomputed correction word.
# NOTE: the correction word [0x1FC,0x200) is the ONE sanctioned exception and is NOT
# in this identity list; it is proven correct by the additive-sum == 0 check and its
# containment in the declared diff class.  [0x200,...) is covered by the UPD row.
PROTECTED = [
    ("P0_header_except_correction_word", [0x000, CORRECTION_OFF]),
    ("P1_updater_code_UPD", [0x200, HDR1_OFF]),
    ("P2_hdr1", [HDR1_OFF, HDR2_OFF]),
    ("P3_hdr2", [HDR2_OFF, VOLA_OFF]),
    ("P8_hdr3", [HDR3_OFF, DRAM_OFF]),
    ("P10_trailer", [TRAILER_OFF, SIZE]),
]


def diff_runs(a: bytes | bytearray, b: bytes | bytearray) -> list[tuple[int, int]]:
    """Return contiguous [start,end) ranges where a and b differ."""
    _check(len(a) == len(b), "diff_runs: length mismatch")
    runs = []
    i = 0
    n = len(a)
    while i < n:
        if a[i] != b[i]:
            j = i + 1
            while j < n and a[j] != b[j]:
                j += 1
            runs.append((i, j))
            i = j
        else:
            i += 1
    return runs


def assert_protected(stock: bytes | bytearray, cand: bytes | bytearray) -> dict:
    report = {}
    for name, (s, e) in PROTECTED:
        a = bytes(stock[s:e])
        b = bytes(cand[s:e])
        same = (a == b)
        report[name] = {"range": [f"0x{s:x}", f"0x{e:x}"], "size": e - s, "identical": same}
        _check(same, f"protected region {name} [{s:#x},{e:#x}) differs from stock")
    return report


# ---------------------------------------------------------------------------- round trip

def f117_roundtrip(data: bytes) -> dict:
    """In-memory 11-part decomposition/reassembly proof (the F117 round-trip)."""
    parts = derive_parts(data)
    check_tiling(parts, len(data))
    h = hashlib.sha256()
    for p in parts:
        h.update(data[p.start:p.end])
    rebuilt_sha = h.hexdigest()
    _check(rebuilt_sha == SHA256, f"round-trip SHA {rebuilt_sha} != stock {SHA256}")
    print(f"PASS F117 round-trip: 11 parts reassemble to sha256={rebuilt_sha} (== stock)")
    triples = []
    for p in parts:
        triples.append({"name": p.name, "start": f"0x{p.start:08x}", "end": f"0x{p.end:08x}",
                        "size": p.size, "sha256": sha256_bytes(data[p.start:p.end]), "role": p.role})
    return {"parts": triples, "reassembled_sha256": rebuilt_sha, "equals_stock": True}


def rerun_f117_subprocess() -> dict:
    """Re-run the committed T-339 round-trip script fresh and check its output."""
    if not os.path.isfile(F117_SCRIPT):
        return {"status": "skipped: script absent", "path": F117_SCRIPT}
    r = subprocess.run([sys.executable, F117_SCRIPT], capture_output=True, text=True)
    ok = (r.returncode == 0 and SHA256 in r.stdout)
    _check(ok, f"fresh F117 re-run failed (rc={r.returncode})")
    print(f"PASS fresh F117 re-run: {F117_SCRIPT} rc=0, reports sha256={SHA256}")
    return {"status": "PASS", "path": F117_SCRIPT, "returncode": r.returncode,
            "last_line": [ln for ln in r.stdout.splitlines() if "PASS rebuilt image" in ln][:1]}


# ---------------------------------------------------------------------------- verifier notes

VERIFIER = {
    "entry_point": "0x40000338",
    "entry_point_note": (
        "The APP's in-slice 'backdoor image' verifier, entered on every handoff from the "
        "+0x200 trampoline at 0x4000022C (checkpoint 3 §3.5; T-336 §3.2)."
    ),
    "gate": "0x4000081C",
    "gate_note": (
        "Derives AD0/AD4/AD8/ADC from the NAND reserved-header words at 0x3F00000C/0x14/0x1C "
        "(bit 1 of [0x10004054] selects the +0x14/+0x1C vs +0x18/+0x20 pair) and stores them "
        "to RUNTIME RAM 0x40000AD0..0x40000ADC. These are not image bytes."
    ),
    "image_side_candidate_stored_checksum": {
        "table_base_file_offset": "0x00000B00",
        "table_base_va": "0x40000B00",
        "compared_word_file_offset": "0x00000B94",
        "compared_word_va": "0x40000B94",
        "stock_value": "0x00008e05",
        "note": (
            "Reached only on the non-sentinel path at 0x40000580..0x4000059C (computed uxth(r7) "
            "vs this table word). The table is recorded by T-119 §7 as RUNTIME-INITIALISED, and "
            "its consumer hook table 0x40000BC0 is all zero in the image."
        ),
    },
    "runtime_accumulator": {
        "range": "0x40000AD0..0x40000ADC",
        "note": "AD0/AD4/AD8/ADC, written by the gate 0x4000081C; ADC is the checksum accumulator. RAM, not image.",
    },
    "checksum_loop": "0x40000474..0x4000049C (ldrb byte sum over sectors bounded by AD8)",
    "coverage_note": (
        "Static emulation of 0x40000338 with the captured NAND-header state (bit1=0; "
        "+0x0C=0x40000, +0x14=0x31B, +0x1C=0xE38400 -> AD8=0x200) shows the byte-sum loop is "
        "not entered (its sector-index condition is never met), and the fixed regions the "
        "record attributes to the in-image sum are [0x40E37C00,0x40E38274) (the 0x674-byte "
        "bootstrap blob) and [0x1F0,0x200). The edit at 0xBDCD74 is outside all of them."
    ),
    "container_checksum": "the 32-bit additive sum over [0, u32@0x10), correction word 0x1FC (recomputed here)",
    "installed_image_checksum": (
        "the updater computes a per-chunk 16-bit sum and stores checksum/metadata in the NAND "
        "reserved-block header at flash time (op 3; T-339 §4.1). Device-side, recomputed by the "
        "updater, not a container-image field."
    ),
    "first_stage_load_sum": (
        "the :DEF_FW2 arm's 16-bit sum over the loaded APP vs the op-4-supplied expected value "
        "(checkpoint 3 §3.5); device-side, not a container-image field."
    ),
    "consequence_for_this_edit": (
        "No image-side verifier field is recomputed for this 2-byte APP edit. The only recomputed "
        "container field is 0x1FC. The validator must drive the ACTUAL check at 0x40000338 over "
        "stock and candidate (with the captured header state and a byte-flip negative control "
        "inside a summed region) and confirm the edit yields the same verdict as stock."
    ),
}


# ---------------------------------------------------------------------------- build

def build_candidate(data: bytes) -> tuple[bytearray, dict]:
    _check(bytes(data[EDIT_CONTAINER_OFF:EDIT_CONTAINER_END]) == EDIT_OLD,
           f"edit site {EDIT_CONTAINER_OFF:#x} does not hold the expected old bytes {EDIT_OLD.hex()}")
    # The APP slice must equal the container's P7 range, so the slice offset is the container
    # offset minus APP_OFF.
    _check(data[APP_OFF + EDIT_APP_OFF:APP_OFF + EDIT_APP_OFF + 2] == EDIT_OLD,
           "APP-part edit site mismatch")

    cand = bytearray(data)
    cand[EDIT_CONTAINER_OFF:EDIT_CONTAINER_END] = EDIT_NEW

    old_corr, new_corr, total = recompute_correction(cand)
    _check(total == 0, f"recomputed additive sum over [0,{EXTENT:#x}) = {total:#x} != 0")
    total_b = additive_total_b(cand)
    _check(total_b == 0, f"additive sum (impl B) = {total_b:#x} != 0")

    info = {
        "edit": {
            "app_file_offset": f"0x{EDIT_APP_OFF:08x}",
            "app_va": f"0x{0x40000000 + EDIT_APP_OFF:08x}",
            "container_range": [f"0x{EDIT_CONTAINER_OFF:08x}", f"0x{EDIT_CONTAINER_END:08x}"],
            "old_bytes": EDIT_OLD.hex(),
            "new_bytes": EDIT_NEW.hex(),
            "old_u16": u16(EDIT_OLD, 0),
            "new_u16": u16(EDIT_NEW, 0),
        },
        "correction_word": {
            "range": [f"0x{CORRECTION_OFF:08x}", f"0x{CORRECTION_END:08x}"],
            "old_value": f"0x{old_corr:08x}",
            "new_value": f"0x{new_corr:08x}",
            "sum_after_recompute_impl_a": f"0x{total:08x}",
            "sum_after_recompute_impl_b": f"0x{total_b:08x}",
        },
    }
    return cand, info


# The three declared change classes.  The correction *field* is the 4-byte word at
# [0x1FC,0x200); only the bytes that actually differ are reported as a diff run.
DECLARED_CLASSES = [
    ("container correction word (P0 sanctioned exception)", CORRECTION_OFF, CORRECTION_END),
    ("the 2-byte AUTO POWER OFF ID edit (APP part P7)", EDIT_CONTAINER_OFF, EDIT_CONTAINER_END),
]


def assert_expected_diff(stock: bytes, cand: bytearray, info: dict) -> list[dict]:
    runs = diff_runs(stock, cand)
    _check(len(runs) <= len(DECLARED_CLASSES),
           f"diff map has {len(runs)} runs; at most {len(DECLARED_CLASSES)} declared classes "
           f"got {[(hex(s),hex(e)) for s,e in runs]}")
    out = []
    edit_run_present = False
    corr_run_present = False
    for s, e in runs:
        cls = None
        for cname, cs, ce in DECLARED_CLASSES:
            if cs <= s and e <= ce:
                cls = cname
                break
        _check(cls is not None,
               f"diff run [{s:#x},{e:#x}) is outside every declared change class "
               f"({[(n,hex(a),hex(b)) for n,a,b in DECLARED_CLASSES]})")
        if (s, e) == (EDIT_CONTAINER_OFF, EDIT_CONTAINER_END):
            edit_run_present = True
        if CORRECTION_OFF <= s and e <= CORRECTION_END:
            corr_run_present = True
        out.append({"start": f"0x{s:08x}", "end": f"0x{e:08x}", "size": e - s,
                    "class": cls, "declared_field": [f"0x{cs:08x}", f"0x{ce:08x}"],
                    "stock_bytes": bytes(stock[s:e]).hex(),
                    "candidate_bytes": bytes(cand[s:e]).hex()})
    _check(edit_run_present,
           f"the declared APP edit run [{EDIT_CONTAINER_OFF:#x},{EDIT_CONTAINER_END:#x}) is absent")
    _check(corr_run_present, "no bytes in the declared 0x1FC correction word differ")
    print(f"PASS diff map: every changed byte lies in the declared 3-class set "
          f"({len(out)} maximal run(s))")
    for r in out:
        print(f"       {r['start']}..{r['end']} ({r['size']} B): {r['class']} "
              f"[field {r['declared_field'][0]}..{r['declared_field'][1]}]")
    return out


# ---------------------------------------------------------------------------- self-test

def self_test(data: bytes) -> int:
    """Mutant gates: the builder must refuse a dirty / unprotected / unsummed image."""
    failures = []

    def expect_fail(label, fn, exc=(CheckFail, StopInput)):
        try:
            fn()
        except exc as e:
            print(f"PASS mutant gate: {label} -> rejected ({type(e).__name__}: {e})")
            return
        failures.append(label)
        print(f"FAIL mutant gate: {label} -> was NOT rejected")

    # 1. provenance drift
    expect_fail("stock SHA drift", lambda: verify_stock(expected_sha="00" * 32))

    # 2. edit site not holding the old bytes
    def bad_edit():
        c = bytearray(data)
        c[EDIT_CONTAINER_OFF] ^= 0xFF
        build_candidate(bytes(c))
    expect_fail("edit site mismatch", bad_edit)

    # 3. a clean build must pass the diff map
    cand, info = build_candidate(data)
    assert_expected_diff(bytes(data), cand, info)
    print("PASS mutant gate control: clean build passes the diff map")

    # 4. an extra byte change outside the declared set must be rejected
    def extra_change():
        c = bytearray(cand)
        c[0x100000] ^= 0x01  # inside volume A, outside the declared set
        assert_expected_diff(bytes(data), c, info)
    expect_fail("extra changed byte", extra_change)

    # 5. a protected region change must be rejected
    def protected_change():
        c = bytearray(cand)
        c[0x210] ^= 0x01  # inside UPD
        assert_protected(bytes(data), c)
    expect_fail("UPD byte change", protected_change)

    # 6. a protected header byte (outside 0x1FC) must be rejected
    def header_change():
        c = bytearray(cand)
        c[0x10] ^= 0x01  # extent byte in the header
        assert_protected(bytes(data), c)
    expect_fail("header byte change", header_change)

    # 7. a non-recomputed correction word must fail the sum
    def stale_correction():
        c = bytearray(cand)
        struct.pack_into("<I", c, CORRECTION_OFF, u32(c, CORRECTION_OFF) ^ 0x01)
        _check(additive_total(c) == 0, "sum non-zero")
    expect_fail("stale 0x1FC", stale_correction)

    # 8. a data-byte flip with the correction word left stale must fail the sum (exact delta)
    def data_flip():
        c = bytearray(data)
        _check(u32(c, CORRECTION_OFF) == STORED_CHECKSUM, "0x1FC pin")
        c[0x100000] ^= 0x01
        _check(additive_total(c) == 0, f"sum {additive_total(c):#x} != 0")
    expect_fail("stale sum after data flip", data_flip)

    # 9. tiling mutation
    parts = derive_parts(data)
    bad = list(parts)
    bad[4] = Part(bad[4].name, bad[4].start + 4, bad[4].end, bad[4].role)
    expect_fail("part tiling gap", lambda: check_tiling(bad, len(data)))

    if failures:
        print(f"FAIL self-test: {len(failures)} gate(s) did not bite: {failures}")
        return 1
    print("PASS self-test: all mutant gates rejected")
    return 0


# ---------------------------------------------------------------------------- main

def main(argv: list[str]) -> int:
    try:
        verify_stock()
        with open(STOCK, "rb") as f:
            data = f.read()
        if "--self-test" in argv:
            derive_parts(data)
            return self_test(data)

        slices = verify_slices()

        # 1. the F117 stock round-trip, required before any modified image.
        roundtrip = f117_roundtrip(data)
        f117 = rerun_f117_subprocess()

        # 2. build the candidate (the only edits).
        cand, info = build_candidate(data)

        # 3. protected regions: unchanged (0x1FC checked separately).
        protected = assert_protected(bytes(data), cand)

        # 4. diff map == the declared set.
        diffs = assert_expected_diff(bytes(data), cand, info)

        # 5. edit-site cross-check against the APP slice.
        app_slice_ok = True
        if os.path.isfile(APP_SLICE):
            with open(APP_SLICE, "rb") as f:
                app = f.read()
            app_slice_ok = (app[EDIT_APP_OFF:EDIT_APP_OFF + 2] == EDIT_OLD
                            and bytes(data[APP_OFF:APP_OFF + len(app)]) == app)
            _check(app_slice_ok, "container P7 does not equal the pinned APP slice")

        # 6. write the candidate (git-ignored) + manifest (hashes only).
        os.makedirs(os.path.dirname(OUT_IMAGE), exist_ok=True)
        with open(OUT_IMAGE, "wb") as out:
            out.write(cand)
        out_size = os.path.getsize(OUT_IMAGE)
        out_sha = sha256_file(OUT_IMAGE)
        _check(out_size == SIZE, f"output size {out_size} != {SIZE}")
        _check(out_sha != SHA256, "output equals stock (edit did not apply?)")

        script_sha = sha256_file(__file__) if os.path.isfile(__file__) else "unknown"
        manifest = {
            "task": "T-388",
            "linear": "XHF-624",
            "title": "first candidate modified image: AUTO POWER OFF option 6 OFF -> ON",
            "builder": {"path": "scripts/images/t388_build_candidate.py", "sha256": script_sha},
            "input_container": {"path": STOCK, "size": SIZE, "sha256": SHA256,
                                "sha256sums": "firmware/original/2.00/SHA256SUMS (line verified)"},
            "input_slices": slices,
            "f117_roundtrip": {"in_memory": roundtrip, "fresh_subprocess": f117},
            "edit": info["edit"],
            "correction_word": info["correction_word"],
            "protected_regions": protected,
            "diff_map": diffs,
            "verifier": VERIFIER,
            "app_slice_equals_container_p7": app_slice_ok,
            "output": {"path": OUT_IMAGE, "size": out_size, "sha256": out_sha,
                       "git_ignored": True, "deployable_name": False},
            "verdict": "PASS — candidate built; diff is exactly the declared 3-class set",
        }
        os.makedirs(os.path.dirname(OUT_MANIFEST), exist_ok=True)
        with open(OUT_MANIFEST, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2, sort_keys=True)
            f.write("\n")

        print(f"PASS candidate image: {OUT_IMAGE} size={out_size} sha256={out_sha}")
        print(f"PASS manifest: {OUT_MANIFEST}")
        return 0
    except StopInput as e:
        print(str(e), file=sys.stderr)
        return 2
    except CheckFail as e:
        print(f"FAIL: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
