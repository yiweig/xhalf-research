#!/usr/bin/env python3
"""T-396 (XHF-632) — build BOTH candidate update images under the owner's version space.

THE OWNER'S VERSION SPACE (2026-12-11): the mod = 2.00.07; the revert (the stock
content) = 2.00.08.  The version is bumped CONSISTENTLY in the container's FFSD_BRN
field (the header word 0x1C -> APP offset +0x984) AND in the APP's hard-coded
CurrVer build constant that SetupMenuVersionUpCheck (0x40485F08) compares against
(T-392/T-393).  Equal/older refuses at the menu install gate, so the mod must be
strictly newer than the running 2.00.06 and the revert strictly newer than the mod.

IMAGE 1 — THE MOD (2.00.07):
  * the T-388 edit: APP offset 0x00BDCD74 (VA 0x40BDCD74), `1f 01` -> `69 03`
    (AUTO POWER OFF option 6: ID 287 OFF -> ID 873 ON);
  * the version bumps to 2.00.07 at the three declared sites below;
  * the recomputed 0x1FC correction word (additive sum over [0, u32@0x10) == 0).

IMAGE 2 — THE REVERT (2.00.08):
  * the STOCK content (NO OFF->ON edit) + the same three version sites bumped to
    2.00.08 + the recomputed 0x1FC correction word.

THE DECLARED VERSION SITES (stock bytes verified before editing; every byte range
is recorded in the manifest):
  V1  container FFSD_BRN version revision digit
      container 0x08FE46C0 (APP file 0x9A0, VA 0x400009A0), ASCII '6' -> '7'/'8'.
      This is the same block the updater parses via header word 0x1C (T-392 §6);
      it is the APP's embedded FFSD_BRN.  It is in APP part P7, not the P0 header.
  V2  APP CurrVer build constant, struct/rev immediate
      container 0x09469DB4 (APP file 0x486094, VA 0x40486094)
      `mov r2,#6` (0xE3A02006) -> `mov r2,#7`/`mov r2,#8`.
  V3  APP CurrVer build constant, compare immediate
      container 0x09469F48 (APP file 0x486228, VA 0x40486228)
      `cmp r3,#6` (0xE3530006) -> `cmp r3,#7`/`cmp r3,#8`.
      This is the immediate the validator's T-393 value mutant names (D-check 2).
  The major (VA 0x40486090, `mov r3,#2`) and minor (VA 0x40486098, `mov r6,#0`)
  immediates are unchanged; so are the ldrb loads and the branch words.

THE PROTECTED-REGION RULE: the P0 header [0x000,0x200) differs ONLY in the 0x1FC
correction word (owner rule 2026-12-07); UPD, HDR1, HDR2, HDR3 and the trailer are
byte-identical to stock.  The version field joins 0x1FC as a declared, sanctioned
difference (owner version-space decision 2026-12-11) at the V1/V2/V3 offsets only.
The first stage (UPD) and the NAND reserved-block header are never touched (the
NAND header is device-side, written by the updater's op 3 at flash time).

The builder, in order:
  1. verifies the stock container size + SHA-256 and the extracted UPD/APP slices
     (exit 2 on any drift, before parsing or writing);
  2. re-runs the F117 stock round-trip: decomposes the container into its 11 parts
     (every byte exactly once), asserts the tiling, reassembles, and proves
     SHA-256(reassembled) == SHA-256(stock) plus a fresh subprocess re-run
     (exit 1 on any mismatch);
  3. builds each image in memory twice (determinism) with ONLY the declared edits;
  4. recomputes the 0x1FC correction word so the 32-bit additive sum over
     [0, u32@0x10) is exactly 0 (two independent implementations);
  5. re-opens each written image and re-parses BOTH version fields: the FFSD_BRN
     nibble parse (the code's own parse points) and the CurrVer instruction
     immediates; asserts 2.00.07 / 2.00.08 and that the built gate's decision
     tree yields OlderVer for its own version and OK for the next one;
  6. asserts every protected region is byte-identical to stock (0x1FC excepted,
     checked separately), and refuses any changed byte outside the declared
     classes; also refuses if any version-bump byte intersects the in-image
     verifier sum regions [0x40E37C00,0x40E38274) or [0x1F0,0x200) (APP file);
  7. writes the two images into the git-ignored build/images/ tree and a
     hashes-only manifest into research/images/.

No bytes under firmware/ are written; nothing is executed; no removable medium
is touched.  Output names deliberately cannot be deployed by accident.

Usage:
    python3 scripts/images/t396_build_both.py             # build + prove both
    python3 scripts/images/t396_build_both.py --self-test # mutant gates only

Exit codes: 0 = PASS, 1 = a check failed, 2 = STOP on input provenance.
"""

from __future__ import annotations

import array
import hashlib
import json
import os
import re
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
APP_SIZE = 0x00E38400
HDR3_OFF = 0x09E1C120
DRAM_OFF = 0x09E1CA70
TRAILER_OFF = EXTENT
STORED_CHECKSUM = 0x03B263C0
FIRSTBURN_TEXT = b"firstburn\n2084976\n9497344\n4194304\n33554432\n"
HDR3_COUNT = 21
HDR2_COUNT = 2
VOLA_SIZE = 0x07800000
VOLB_SIZE = 0x00A00000

# The T-388 edit (APP slice-relative and container-relative).
EDIT_APP_OFF = 0x00BDCD74          # VA 0x40BDCD74, array element 5
EDIT_OLD = b"\x1f\x01"             # u16 LE 287 ("OFF")
EDIT_NEW = b"\x69\x03"             # u16 LE 873 ("ON")
EDIT_CONTAINER_OFF = APP_OFF + EDIT_APP_OFF
EDIT_CONTAINER_END = EDIT_CONTAINER_OFF + len(EDIT_NEW)

# The version sites (stock values pinned; the revision digit/immediate is bumped).
FFSD_BLOCK_CONTAINER = APP_OFF + 0x984      # 0x08FE46A4, block "FFSD_BRN:KC36D10"
FFSD_BLOCK_APP_OFF = 0x984
FFSD_STRING_CONTAINER = FFSD_BLOCK_CONTAINER + 0x11   # 0x08FE46B5, "v2.0x00.0x06"
FFSD_STRING_LEN = 12
FFSD_REV_CONTAINER = FFSD_BLOCK_CONTAINER + 0x1C      # 0x08FE46C0, rev lo digit
FFSD_REV_APP_OFF = 0x9A0
FFSD_REV_VA = 0x400009A0
FFSD_STOCK_CHAR = ord("6")

CURRVER_STRUCT_VA = 0x40486094      # mov r2,#6 (the stored CurrVer.rev + log arg)
CURRVER_STRUCT_APP_OFF = 0x486094
CURRVER_STRUCT_CONTAINER = APP_OFF + CURRVER_STRUCT_APP_OFF   # 0x09469DB4
CURRVER_STRUCT_MASK = 0xE3A02000    # mov r2,#imm
CURRVER_STRUCT_WORD = 0xE3A02006
CURRVER_MAJOR_VA = 0x40486090       # mov r3,#2 (unchanged)
CURRVER_MAJOR_WORD = 0xE3A03002
CURRVER_MINOR_VA = 0x40486098       # mov r6,#0 (unchanged)
CURRVER_MINOR_WORD = 0xE3A06000
CURRVER_CMP_VA = 0x40486228         # cmp r3,#6 (the compared rev datum)
CURRVER_CMP_APP_OFF = 0x486228
CURRVER_CMP_CONTAINER = APP_OFF + CURRVER_CMP_APP_OFF         # 0x09469F48
CURRVER_CMP_MASK = 0xE3530000       # cmp r3,#imm
CURRVER_CMP_WORD = 0xE3530006

# The in-image verifier sum regions per T-336/T-338/T-340/T-388/T-377, in APP
# slice-local (file) offsets = VA - 0x40000000.  Any version-bump byte inside one
# of them is a STOP condition (task brief), so the builder refuses to emit.
APP_VERIFIER_SUMMED = [
    ("bootstrap blob [0x40E37C00,0x40E38274) = APP file [0xE37C00,0xE38274)",
     0x0E37C00, 0x0E38274, "T-336/T-338; T-388 §7; T-340 §5.0"),
    ("bootstrap copy window [0x40E37C00,0x40E38400) = APP file [0xE37C00,0xE38400)",
     0x0E37C00, 0x0E38400, "T-267/T-291; the 0x674-byte copy source"),
    ("entry padding [0x400001F0,0x40000200) = APP file [0x1F0,0x200)",
     0x1F0, 0x200, "T-336 §2; T-340 §5.0"),
]

# Versions per image (the owner's 2026-12-11 space).
VERSIONS = {"mod": 7, "revert": 8}
VERSION_LABEL = {"mod": "2.00.07", "revert": "2.00.08"}
KINDS = ("mod", "revert")

# Outputs (git-ignored) + manifest (committed, hashes/provenance only).
OUT_IMAGES = {
    "mod": "build/images/t396-auto-power-off-on-v207-candidate.dat",
    "revert": "build/images/t396-revert-stock-v208-candidate.dat",
}
OUT_MANIFEST = "research/images/t396-build-manifest.json"

# Container correction word.
CORRECTION_OFF = 0x1FC
CORRECTION_END = 0x200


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


def hexrange(s: int, e: int) -> list[str]:
    return [f"0x{s:08x}", f"0x{e:08x}"]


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
        _check(stored == STORED_CHECKSUM, f"stock 0x1FC {stored:#x} != pinned {STORED_CHECKSUM:#x}")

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
    _check(hdr3 - fw1_off == APP_SIZE, f"FW1 length {hdr3 - fw1_off:#x}")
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

# Protected regions that must never change (end-exclusive).  The 0x1FC correction
# word is the sanctioned P0 difference and is checked separately as the recomputed
# word (containment in the declared class + additive sum == 0).  NOTE: the version
# field is in APP part P7 (not P0); it is a declared, sanctioned difference at the
# three V1/V2/V3 offsets only and is checked by the diff map.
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
        report[name] = {"range": hexrange(s, e), "size": e - s, "identical": same}
        _check(same, f"protected region {name} [{s:#x},{e:#x}) differs from stock")
    return report


def check_sites_outside_summed(sites: list[tuple[int, int, str]],
                               regions: list[tuple[str, int, int, str]] | None = None) -> None:
    """Refuse any APP-file-offset byte range that intersects an in-image verifier sum
    region.  `sites` are (start, end, label) in APP slice-local offsets (end-exclusive)."""
    regions = APP_VERIFIER_SUMMED if regions is None else regions
    for rname, rs, re_, citation in regions:
        for s, e, label in sites:
            if s < re_ and rs < e:
                raise CheckFail(
                    f"STOP: version/edit site '{label}' [{s:#x},{e:#x}) intersects the "
                    f"in-image verifier sum region {rname} [{rs:#x},{re_:#x}) "
                    f"({citation}); refusing to build")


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
            "script_sha256": sha256_file(F117_SCRIPT),
            "last_line": [ln for ln in r.stdout.splitlines() if "PASS rebuilt image" in ln][:1]}


# ---------------------------------------------------------------------------- versions

def parse_ffsd_version(data: bytes | bytearray) -> dict:
    """Parse the container's FFSD_BRN version exactly at the pinned block, using both
    the string form and the code's own nibble indices (T-392 §6 / §3.2)."""
    base = FFSD_BLOCK_CONTAINER
    _check(bytes(data[base:base + 16]) == b"FFSD_BRN:KC36D10",
           f"FFSD_BRN block at {base:#x} mismatch: {bytes(data[base:base + 16])!r}")
    s = bytes(data[base + 0x11:base + 0x11 + FFSD_STRING_LEN])
    m = re.fullmatch(rb"v([0-9A-F])\.0x([0-9A-F])([0-9A-F])\.0x([0-9A-F])([0-9A-F])", s)
    _check(m is not None, f"version string {s!r} does not match v%X.0x%X.0x%X")
    smaj, smin_hi, smin_lo, srev_hi, srev_lo = m.groups()
    sver = (int(smaj, 16), int(smin_hi, 16) * 16 + int(smin_lo, 16),
            int(srev_hi, 16) * 16 + int(srev_lo, 16))

    # The parser's nibble indices (T-392 §3.2): r4 = block + 0x10; major [r4+2],
    # minor hi/lo [r4+6]/[r4+7], rev hi/lo [r4+0xB]/[r4+0xC].
    r4 = base + 0x10

    def hv(o: int) -> int:
        c = chr(data[r4 + o])
        _check(c in "0123456789ABCDEFabcdef", f"non-hex version byte at {r4 + o:#x}")
        return int(c, 16)

    nib = (hv(2), hv(6) * 16 + hv(7), hv(0xB) * 16 + hv(0xC))
    _check(nib == sver, f"nibble parse {nib} != string parse {sver}")
    # The parser scans 0x1EFF bytes from APP_OFF; the pinned block must be the only
    # "FFSD_BRN:" occurrence in that window.
    w0, w1 = APP_OFF, APP_OFF + 0x1EFF
    first = data.find(b"FFSD_BRN:", w0, w1)
    _check(first == base, f"parser-window FFSD_BRN at {first:#x} != pinned {base:#x}")
    _check(data.find(b"FFSD_BRN:", first + 1, w1) == -1,
           "a second FFSD_BRN occurrence exists inside the parser window")
    return {"major": sver[0], "minor": sver[1], "rev": sver[2],
            "version": f"{sver[0]}.{sver[1]:02d}.{sver[2]:02d}",
            "string": s.decode("ascii"),
            "string_container_range": hexrange(base + 0x11, base + 0x11 + FFSD_STRING_LEN),
            "rev_digit_container_offset": f"0x{FFSD_REV_CONTAINER:08x}",
            "rev_digit_va": f"0x{FFSD_REV_VA:08x}",
            "parse_methods": "string regex + code nibble indices (agree)"}


def _imm8(data: bytes | bytearray, va: int, mask: int, what: str) -> int:
    off = APP_OFF + (va - 0x40000000)
    w = u32(data, off)
    _check((w & 0xFFFFFF00) == mask, f"{what}: word {w:#010x} at VA {va:#x} != mask {mask:#010x}")
    return w & 0xFF


def decode_currver(data: bytes | bytearray) -> dict:
    """Decode the APP's hard-coded CurrVer constant from the actual instruction words."""
    major = _imm8(data, CURRVER_MAJOR_VA, 0xE3A03000, "CurrVer major mov")
    minor = _imm8(data, CURRVER_MINOR_VA, 0xE3A06000, "CurrVer minor mov")
    rev_struct = _imm8(data, CURRVER_STRUCT_VA, CURRVER_STRUCT_MASK, "CurrVer rev struct mov")
    rev_cmp = _imm8(data, CURRVER_CMP_VA, CURRVER_CMP_MASK, "CurrVer rev compare")
    _check(major == 2, f"CurrVer major {major} != 2")
    _check(minor == 0, f"CurrVer minor {minor} != 0")
    _check(rev_struct == rev_cmp,
           f"CurrVer rev inconsistent: struct {rev_struct} != compare {rev_cmp}")
    return {"major": major, "minor": minor, "rev": rev_struct,
            "version": f"{major}.{minor:02d}.{rev_struct:02d}",
            "struct_word": f"0x{u32(data, CURRVER_STRUCT_CONTAINER):08x}",
            "struct_word_va": f"0x{CURRVER_STRUCT_VA:08x}",
            "struct_word_container_offset": f"0x{CURRVER_STRUCT_CONTAINER:08x}",
            "compare_word": f"0x{u32(data, CURRVER_CMP_CONTAINER):08x}",
            "compare_word_va": f"0x{CURRVER_CMP_VA:08x}",
            "compare_word_container_offset": f"0x{CURRVER_CMP_CONTAINER:08x}",
            "major_word": f"0x{u32(data, APP_OFF + (CURRVER_MAJOR_VA - 0x40000000)):08x} (unchanged)",
            "minor_word": f"0x{u32(data, APP_OFF + (CURRVER_MINOR_VA - 0x40000000)):08x} (unchanged)"}


def emulate_gate(data: bytes | bytearray, newver: tuple[int, int, int]) -> str:
    """Evaluate SetupMenuVersionUpCheck's decision tree from the built instruction
    words (T-392 §3.3): CurrVer.major==0 -> OK; NewVer.major<=1 -> OlderVer;
    NewVer.major!=2 -> OK; NewVer.minor!=0 -> OK; NewVer.rev<=CurrVer.rev ->
    OlderVer; else OK.  (Only the rev compare immediate changes in these images.)"""
    curr_major = _imm8(data, CURRVER_MAJOR_VA, 0xE3A03000, "CurrVer major mov")
    curr_rev = _imm8(data, CURRVER_CMP_VA, CURRVER_CMP_MASK, "CurrVer rev compare")
    nmaj, nmin, nrev = newver
    if curr_major == 0:
        return "OK"
    if nmaj <= 1:
        return "OlderVer"
    if nmaj != 2:
        return "OK"
    if nmin != 0:
        return "OK"
    if nrev <= curr_rev:
        return "OlderVer"
    return "OK"


def version_matrix(installed: dict[str, bytes], candidates: dict[str, bytes]) -> list[dict]:
    """Every (installed APP gate) x (candidate container version) decision, from bytes."""
    rows = []
    for iname, idata in installed.items():
        for cname, cdata in candidates.items():
            cv = parse_ffsd_version(cdata)
            dec = emulate_gate(idata, (cv["major"], cv["minor"], cv["rev"]))
            rows.append({"installed_app": iname, "candidate_container": cname,
                         "candidate_version": cv["version"], "decision": dec})
    return rows


# ---------------------------------------------------------------------------- build

@dataclass(frozen=True)
class ChangeClass:
    name: str
    start: int
    end: int
    old: bytes
    new: bytes
    required: bool = True


def declared_classes(kind: str, rev: int, corr_old: int, corr_new: int) -> list[ChangeClass]:
    classes = [
        ChangeClass("container correction word (P0 sanctioned exception; 0x1FC field)",
                    CORRECTION_OFF, CORRECTION_END,
                    struct.pack("<I", corr_old), struct.pack("<I", corr_new)),
        ChangeClass("container FFSD_BRN version revision digit (APP part P7; VA 0x400009A0)",
                    FFSD_REV_CONTAINER, FFSD_REV_CONTAINER + 1,
                    bytes([FFSD_STOCK_CHAR]), bytes([ord(str(rev))])),
        ChangeClass("APP CurrVer build constant, struct/rev immediate (VA 0x40486094)",
                    CURRVER_STRUCT_CONTAINER, CURRVER_STRUCT_CONTAINER + 1,
                    b"\x06", bytes([rev])),
        ChangeClass("APP CurrVer build constant, compare immediate (VA 0x40486228)",
                    CURRVER_CMP_CONTAINER, CURRVER_CMP_CONTAINER + 1,
                    b"\x06", bytes([rev])),
    ]
    if kind == "mod":
        classes.append(ChangeClass("the AUTO POWER OFF ID edit (APP part P7)", EDIT_CONTAINER_OFF,
                                   EDIT_CONTAINER_END, EDIT_OLD, EDIT_NEW))
    return classes


def build_image(stock: bytes, kind: str) -> tuple[bytearray, dict]:
    _check(kind in VERSIONS, f"unknown image kind {kind!r}")
    rev = VERSIONS[kind]

    # --- stock site verification (all before any edit).
    _check(bytes(stock[FFSD_STRING_CONTAINER:FFSD_STRING_CONTAINER + FFSD_STRING_LEN])
           == b"v2.0x00.0x06", "stock FFSD version string mismatch")
    _check(stock[FFSD_REV_CONTAINER] == FFSD_STOCK_CHAR,
           f"stock FFSD rev digit {stock[FFSD_REV_CONTAINER]:#x} != '6'")
    _check(u32(stock, CURRVER_STRUCT_CONTAINER) == CURRVER_STRUCT_WORD,
           f"stock CurrVer struct word {u32(stock, CURRVER_STRUCT_CONTAINER):#010x} != {CURRVER_STRUCT_WORD:#010x}")
    _check(u32(stock, CURRVER_CMP_CONTAINER) == CURRVER_CMP_WORD,
           f"stock CurrVer compare word {u32(stock, CURRVER_CMP_CONTAINER):#010x} != {CURRVER_CMP_WORD:#010x}")
    _check(u32(stock, APP_OFF + (CURRVER_MAJOR_VA - 0x40000000)) == CURRVER_MAJOR_WORD,
           "stock CurrVer major word mismatch")
    _check(u32(stock, APP_OFF + (CURRVER_MINOR_VA - 0x40000000)) == CURRVER_MINOR_WORD,
           "stock CurrVer minor word mismatch")
    _check(bytes(stock[EDIT_CONTAINER_OFF:EDIT_CONTAINER_END]) == EDIT_OLD,
           f"edit site {EDIT_CONTAINER_OFF:#x} does not hold the expected old bytes {EDIT_OLD.hex()}")
    _check(len(stock) == SIZE, f"stock length {len(stock)} != {SIZE}")

    # --- the version-gate sites must lie outside the in-image verifier sum regions.
    sites = [
        (FFSD_REV_APP_OFF, FFSD_REV_APP_OFF + 1, "V1 FFSD_BRN revision digit"),
        (CURRVER_STRUCT_APP_OFF, CURRVER_STRUCT_APP_OFF + 1, "V2 CurrVer struct immediate"),
        (CURRVER_CMP_APP_OFF, CURRVER_CMP_APP_OFF + 1, "V3 CurrVer compare immediate"),
    ]
    if kind == "mod":
        sites.append((EDIT_APP_OFF, EDIT_APP_OFF + len(EDIT_NEW), "T-388 OFF->ON edit"))
    check_sites_outside_summed(sites)

    # --- build.
    cand = bytearray(stock)
    # V1: the FFSD_BRN revision digit (the version the menu gate parses).
    cand[FFSD_REV_CONTAINER] = ord(str(rev))
    # V2: CurrVer.rev stored into the running APP's version struct (and log vararg).
    w = u32(cand, CURRVER_STRUCT_CONTAINER)
    struct.pack_into("<I", cand, CURRVER_STRUCT_CONTAINER, (w & 0xFFFFFF00) | rev)
    # V3: the compared rev datum in the decision tree.
    w = u32(cand, CURRVER_CMP_CONTAINER)
    struct.pack_into("<I", cand, CURRVER_CMP_CONTAINER, (w & 0xFFFFFF00) | rev)
    # The T-388 edit (mod only).
    if kind == "mod":
        cand[EDIT_CONTAINER_OFF:EDIT_CONTAINER_END] = EDIT_NEW
    # The recomputed correction word.
    old_corr, new_corr, total = recompute_correction(cand)
    _check(total == 0, f"[{kind}] recomputed additive sum over [0,{EXTENT:#x}) = {total:#x} != 0")
    total_b = additive_total_b(cand)
    _check(total_b == 0, f"[{kind}] additive sum (impl B) = {total_b:#x} != 0")

    info = {
        "kind": kind,
        "label": VERSION_LABEL[kind],
        "target_rev": rev,
        "version_sites": {
            "V1_ffsd_brn_version": {
                "role": "the container's FFSD_BRN revision digit the menu gate parses "
                        "(= the APP's embedded FFSD_BRN; APP part P7, not the P0 header)",
                "container_range": hexrange(FFSD_REV_CONTAINER, FFSD_REV_CONTAINER + 1),
                "app_file_offset": f"0x{FFSD_REV_APP_OFF:08x}",
                "va": f"0x{FFSD_REV_VA:08x}",
                "old_byte": f"0x{FFSD_STOCK_CHAR:02x} ('6')",
                "new_byte": f"0x{ord(str(rev)):02x} ('{rev}')",
                "citation": "T-392 §3.2/§6; T-393 §1",
            },
            "V2_currver_struct_rev": {
                "role": "APP hard-coded CurrVer.rev stored to the version struct / log arg",
                "container_range": hexrange(CURRVER_STRUCT_CONTAINER, CURRVER_STRUCT_CONTAINER + 4),
                "changed_byte": hexrange(CURRVER_STRUCT_CONTAINER, CURRVER_STRUCT_CONTAINER + 1),
                "app_file_offset": f"0x{CURRVER_STRUCT_APP_OFF:08x}",
                "va": f"0x{CURRVER_STRUCT_VA:08x}",
                "old_word": f"0x{CURRVER_STRUCT_WORD:08x} (mov r2,#6)",
                "new_word": f"0x{(CURRVER_STRUCT_WORD & 0xFFFFFF00) | rev:08x} (mov r2,#{rev})",
                "citation": "T-392 §3.1; T-393 §1 (words at 0x40486090/94/98)",
            },
            "V3_currver_compare_rev": {
                "role": "the compared rev datum in SetupMenuVersionUpCheck's branch tree",
                "container_range": hexrange(CURRVER_CMP_CONTAINER, CURRVER_CMP_CONTAINER + 4),
                "changed_byte": hexrange(CURRVER_CMP_CONTAINER, CURRVER_CMP_CONTAINER + 1),
                "app_file_offset": f"0x{CURRVER_CMP_APP_OFF:08x}",
                "va": f"0x{CURRVER_CMP_VA:08x}",
                "old_word": f"0x{CURRVER_CMP_WORD:08x} (cmp r3,#6)",
                "new_word": f"0x{(CURRVER_CMP_WORD & 0xFFFFFF00) | rev:08x} (cmp r3,#{rev})",
                "citation": "T-392 §3.3; T-393 §2 (the value mutant site)",
            },
        },
        "edit": None if kind == "revert" else {
            "app_file_offset": f"0x{EDIT_APP_OFF:08x}",
            "app_va": f"0x{0x40000000 + EDIT_APP_OFF:08x}",
            "container_range": hexrange(EDIT_CONTAINER_OFF, EDIT_CONTAINER_END),
            "old_bytes": EDIT_OLD.hex(),
            "new_bytes": EDIT_NEW.hex(),
            "old_u16": u16(EDIT_OLD, 0),
            "new_u16": u16(EDIT_NEW, 0),
        },
        "correction_word": {
            "range": hexrange(CORRECTION_OFF, CORRECTION_END),
            "old_value": f"0x{old_corr:08x}",
            "new_value": f"0x{new_corr:08x}",
            "sum_after_recompute_impl_a": f"0x{total:08x}",
            "sum_after_recompute_impl_b": f"0x{total_b:08x}",
        },
        "checksum_site_guard": {
            "status": "PASS: every declared site lies outside the in-image verifier sum regions",
            "sites_checked": [{"label": lbl, "app_range": hexrange(s, e)} for s, e, lbl in sites],
            "regions": [{"name": n, "app_range": hexrange(s, e), "citation": c}
                        for n, s, e, c in APP_VERIFIER_SUMMED],
        },
    }
    return cand, info


def assert_expected_diff(stock: bytes, cand: bytearray,
                         classes: list[ChangeClass]) -> list[dict]:
    """Fail closed unless the diff map is EXACTLY the declared classes."""
    runs = diff_runs(stock, cand)
    out = []
    per_class_runs: dict[str, list[tuple[int, int]]] = {c.name: [] for c in classes}
    for s, e in runs:
        owners = [c for c in classes if c.start <= s and e <= c.end]
        _check(len(owners) == 1,
               f"diff run [{s:#x},{e:#x}) lies in {len(owners)} declared classes "
               f"({[c.name for c in owners]})")
        cls = owners[0]
        per_class_runs[cls.name].append((s, e))
        out.append({"start": f"0x{s:08x}", "end": f"0x{e:08x}", "size": e - s,
                    "class": cls.name, "declared_field": hexrange(cls.start, cls.end),
                    "stock_bytes": bytes(stock[s:e]).hex(),
                    "candidate_bytes": bytes(cand[s:e]).hex()})

    expected_changed = 0
    for c in classes:
        _check(bytes(stock[c.start:c.end]) == c.old,
               f"class '{c.name}': stock bytes {bytes(stock[c.start:c.end]).hex()} != pinned old {c.old.hex()}")
        _check(bytes(cand[c.start:c.end]) == c.new,
               f"class '{c.name}': candidate bytes {bytes(cand[c.start:c.end]).hex()} != new {c.new.hex()}")
        want = sum(1 for i in range(len(c.old)) if c.old[i] != c.new[i])
        got = sum(e - s for s, e in per_class_runs[c.name])
        _check(got == want,
               f"class '{c.name}': {got} changed byte(s) in runs, expected {want}")
        if c.required:
            _check(bool(per_class_runs[c.name]), f"required class '{c.name}' has no changed byte")
        expected_changed += want
    total_changed = sum(e - s for s, e in runs)
    _check(total_changed == expected_changed,
           f"total changed bytes {total_changed} != expected {expected_changed}")
    print(f"PASS diff map: every changed byte lies in the declared {len(classes)}-class set "
          f"({len(out)} maximal run(s), {total_changed} byte(s))")
    for r in out:
        print(f"       {r['start']}..{r['end']} ({r['size']} B): {r['class']}")
    return out


# ---------------------------------------------------------------------------- self-test

def self_test(data: bytes) -> int:
    """Mutant gates: the builder must refuse a dirty / unprotected / unsummed /
    mis-versioned image."""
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

    # 2. mod edit site not holding the old bytes
    def bad_edit():
        c = bytearray(data)
        c[EDIT_CONTAINER_OFF] ^= 0xFF
        build_image(bytes(c), "mod")
    expect_fail("mod edit site mismatch", bad_edit)

    # 3. clean builds pass the diff map (control)
    mod, mod_info = build_image(data, "mod")
    rev, rev_info = build_image(data, "revert")
    mod_classes = declared_classes("mod", 7, u32(data, CORRECTION_OFF),
                                   int(mod_info["correction_word"]["new_value"], 16))
    rev_classes = declared_classes("revert", 8, u32(data, CORRECTION_OFF),
                                   int(rev_info["correction_word"]["new_value"], 16))
    assert_expected_diff(data, mod, mod_classes)
    assert_expected_diff(data, rev, rev_classes)
    print("PASS mutant gate control: clean mod and revert builds pass their diff maps")

    # 4. an extra byte change outside the declared set is rejected
    def extra_change():
        c = bytearray(mod)
        c[0x100000] ^= 0x01
        assert_expected_diff(data, c, mod_classes)
    expect_fail("extra changed byte", extra_change)

    # 5. a protected region change is rejected
    def protected_change():
        c = bytearray(mod)
        c[0x210] ^= 0x01  # inside UPD
        assert_protected(data, c)
    expect_fail("UPD byte change", protected_change)

    # 6. a protected header byte (outside 0x1FC) is rejected
    def header_change():
        c = bytearray(mod)
        c[0x10] ^= 0x01
        assert_protected(data, c)
    expect_fail("header byte change", header_change)

    # 7. a non-recomputed correction word fails the sum
    def stale_correction():
        c = bytearray(mod)
        struct.pack_into("<I", c, CORRECTION_OFF, u32(c, CORRECTION_OFF) ^ 0x01)
        _check(additive_total(c) == 0, "sum non-zero")
    expect_fail("stale 0x1FC", stale_correction)

    # 8. a data-byte flip with the correction word left stale fails the sum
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

    # 10. the FFSD rev digit site not holding '6' is rejected
    def bad_ffsd():
        c = bytearray(data)
        c[FFSD_REV_CONTAINER] = ord("5")
        build_image(bytes(c), "revert")
    expect_fail("FFSD version digit mismatch", bad_ffsd)

    # 11. the CurrVer words not holding their pinned stock values are rejected
    def bad_currver():
        c = bytearray(data)
        struct.pack_into("<I", c, CURRVER_CMP_CONTAINER, 0xE3530007)
        build_image(bytes(c), "mod")
    expect_fail("CurrVer compare word mismatch", bad_currver)

    # 12. a wrong target version fails the read-back assertion
    def wrong_version():
        _check(parse_ffsd_version(mod)["rev"] == 8, "read-back version mismatch")
    expect_fail("wrong read-back version", wrong_version)

    # 13. a mod-shaped build WITHOUT the OFF->ON edit is rejected (required class absent).
    #     Keep the mod candidate's correction/version bytes; restore only the edit site.
    def missing_edit():
        c = bytearray(mod)
        c[EDIT_CONTAINER_OFF:EDIT_CONTAINER_END] = EDIT_OLD
        assert_expected_diff(data, c, mod_classes)
    expect_fail("mod missing the edit", missing_edit)

    # 14. a revert-shaped build CARRYING the OFF->ON edit is rejected (undeclared class)
    def extra_edit():
        c = bytearray(data)
        c[FFSD_REV_CONTAINER] = ord("8")
        w = u32(c, CURRVER_STRUCT_CONTAINER)
        struct.pack_into("<I", c, CURRVER_STRUCT_CONTAINER, (w & 0xFFFFFF00) | 8)
        w = u32(c, CURRVER_CMP_CONTAINER)
        struct.pack_into("<I", c, CURRVER_CMP_CONTAINER, (w & 0xFFFFFF00) | 8)
        c[EDIT_CONTAINER_OFF:EDIT_CONTAINER_END] = EDIT_NEW
        recompute_correction(c)
        assert_expected_diff(data, c, rev_classes)
    expect_fail("revert carrying the edit", extra_edit)

    # 15. a version site intersecting an in-image verifier sum region is refused
    def summed_site():
        check_sites_outside_summed([(0x0E37D00, 0x0E37D01, "mutant in the 0x674 blob")])
    expect_fail("version site inside the summed blob", summed_site)

    # 16. a version site inside the [0x1F0,0x200) entry padding is refused
    def padding_site():
        check_sites_outside_summed([(0x1F4, 0x1F5, "mutant in entry padding")])
    expect_fail("version site inside the entry padding", padding_site)

    # 17. determinism: two builds of each image are byte-identical
    def determinism():
        for kind in KINDS:
            a, _ = build_image(data, kind)
            b, _ = build_image(data, kind)
            _check(bytes(a) == bytes(b), f"{kind} build is not deterministic")
    try:
        determinism()
        print("PASS mutant gate: determinism (two in-memory builds byte-identical per image)")
    except CheckFail as e:
        failures.append("determinism")
        print(f"FAIL mutant gate: determinism -> {e}")

    if failures:
        print(f"FAIL self-test: {len(failures)} gate(s) did not bite: {failures}")
        return 1
    print("PASS self-test: all mutant gates rejected")
    return 0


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
    "in_image_sum_regions": [
        "[0x40E37C00,0x40E38274) (the 0x674-byte bootstrap blob; T-336/T-338; T-388 §7)",
        "[0x1F0,0x200) (entry padding; T-336 §2; T-340 §5.0)",
        "the [0x10004054,0x10004056) register (not image bytes)",
    ],
    "coverage_note": (
        "Static emulation of 0x40000338 with the captured NAND-header state (bit1=0; "
        "+0x0C=0x40000, +0x14=0x31B, +0x1C=0xE38400 -> AD8=0x200) shows the byte-sum loop is "
        "not entered; the fixed in-image regions are [0x40E37C00,0x40E38274) and [0x1F0,0x200). "
        "Every changed byte in both images (0x1FC; APP file 0x9A0, 0x486094, 0x486228, and for "
        "the mod 0xBDCD74) lies outside both."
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
    "consequence_for_these_edits": (
        "No image-side verifier field is recomputed for these edits. The only recomputed "
        "container field is 0x1FC. The validator must drive the ACTUAL check at 0x40000338 over "
        "stock and each candidate (with the captured header state and a byte-flip negative "
        "control inside a summed region) and confirm each edit yields the same verdict as stock."
    ),
}


# ---------------------------------------------------------------------------- main

def git_ignored(path: str) -> bool:
    try:
        r = subprocess.run(["git", "check-ignore", "-q", path], capture_output=True)
        return r.returncode == 0
    except OSError:
        return False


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

        # 2. stock version fields (the baseline the bumps start from).
        stock_ffsd = parse_ffsd_version(data)
        stock_currver = decode_currver(data)
        _check(stock_ffsd["version"] == "2.00.06", f"stock FFSD version {stock_ffsd['version']}")
        _check(stock_currver["version"] == "2.00.06", f"stock CurrVer {stock_currver['version']}")

        # 3. build both images in memory (twice: determinism), then verify.
        images = {}
        infos = {}
        checks = {}
        for kind in KINDS:
            cand, info = build_image(data, kind)
            again, _ = build_image(data, kind)
            _check(bytes(cand) == bytes(again), f"{kind}: two builds differ (non-deterministic)")
            rev = VERSIONS[kind]
            classes = declared_classes(kind, rev, u32(data, CORRECTION_OFF),
                                       int(info["correction_word"]["new_value"], 16))
            protected = assert_protected(data, cand)
            diffs = assert_expected_diff(data, cand, classes)

            # Built-image version read-back (the in-memory candidate first).
            ffsd = parse_ffsd_version(cand)
            currver = decode_currver(cand)
            _check(ffsd["rev"] == rev, f"[{kind}] FFSD rev {ffsd['rev']} != {rev}")
            _check(currver["rev"] == rev, f"[{kind}] CurrVer rev {currver['rev']} != {rev}")
            _check(emulate_gate(cand, (2, 0, rev)) == "OlderVer",
                   f"[{kind}] built gate must refuse its own {VERSION_LABEL[kind]}")
            _check(emulate_gate(cand, (2, 0, rev + 1)) == "OK",
                   f"[{kind}] built gate must accept the next version")

            # The APP slice must equal the container's P7 range.
            app_slice_ok = True
            if os.path.isfile(APP_SLICE):
                with open(APP_SLICE, "rb") as f:
                    app = f.read()
                app_slice_ok = (len(app) == APP_SIZE
                                and bytes(data[APP_OFF:APP_OFF + APP_SIZE]) == app)
                _check(app_slice_ok, "container P7 does not equal the pinned APP slice")

            images[kind] = cand
            infos[kind] = info
            checks[kind] = {
                "protected": protected, "diff_map": diffs,
                "ffsd_readback_inmemory": ffsd, "currver_readback_inmemory": currver,
                "app_slice_equals_container_p7": app_slice_ok,
            }

        # 4. the cross-install version matrix (installed APP gate x candidate container).
        installed = {"stock_2.00.06": data, "mod_2.00.07": bytes(images["mod"]),
                     "revert_2.00.08": bytes(images["revert"])}
        candidates = {"stock_2.00.06": data, "mod_2.00.07": bytes(images["mod"]),
                      "revert_2.00.08": bytes(images["revert"])}
        matrix = version_matrix(installed, candidates)
        expect = {
            ("stock_2.00.06", "stock_2.00.06"): "OlderVer",
            ("stock_2.00.06", "mod_2.00.07"): "OK",
            ("stock_2.00.06", "revert_2.00.08"): "OK",
            ("mod_2.00.07", "stock_2.00.06"): "OlderVer",
            ("mod_2.00.07", "mod_2.00.07"): "OlderVer",
            ("mod_2.00.07", "revert_2.00.08"): "OK",
            ("revert_2.00.08", "stock_2.00.06"): "OlderVer",
            ("revert_2.00.08", "mod_2.00.07"): "OlderVer",
            ("revert_2.00.08", "revert_2.00.08"): "OlderVer",
        }
        for row in matrix:
            key = (row["installed_app"], row["candidate_container"])
            _check(row["decision"] == expect[key],
                   f"version matrix {key}: {row['decision']} != {expect[key]}")
        print("PASS version matrix: stock->mod OK, stock->revert OK, mod->revert OK; "
              "equal/older refusals as designed")

        # 5. write the images (git-ignored) and re-read them for the on-disk read-back.
        outputs = {}
        for kind in KINDS:
            out = OUT_IMAGES[kind]
            _check(out.startswith("build/images/"), f"output path outside build/images/: {out}")
            _check(not os.path.basename(out).startswith(("FPUPDATE", "firmware"))
                   and not out.endswith(".brn"), f"deployable-looking output name: {out}")
            _check(git_ignored(out), f"output path is not git-ignored: {out}")
            os.makedirs(os.path.dirname(out), exist_ok=True)
            with open(out, "wb") as f:
                f.write(images[kind])
            out_size = os.path.getsize(out)
            out_sha = sha256_file(out)
            _check(out_size == SIZE, f"{kind}: output size {out_size} != {SIZE}")
            _check(out_sha != SHA256, f"{kind}: output equals stock (edits did not apply?)")
            with open(out, "rb") as f:
                disk = f.read()
            _check(disk == bytes(images[kind]), f"{kind}: on-disk bytes differ from built bytes")
            # On-disk version read-back (the acceptance requirement).
            ffsd_disk = parse_ffsd_version(disk)
            currver_disk = decode_currver(disk)
            _check(ffsd_disk["version"] == VERSION_LABEL[kind],
                   f"{kind}: on-disk FFSD version {ffsd_disk['version']} != {VERSION_LABEL[kind]}")
            _check(currver_disk["version"] == VERSION_LABEL[kind],
                   f"{kind}: on-disk CurrVer {currver_disk['version']} != {VERSION_LABEL[kind]}")
            _check(additive_total(disk) == 0 and additive_total_b(disk) == 0,
                   f"{kind}: on-disk additive sum != 0")
            outputs[kind] = {"path": out, "size": out_size, "sha256": out_sha,
                             "git_ignored": True, "deployable_name": False,
                             "ffsd_readback_ondisk": ffsd_disk,
                             "currver_readback_ondisk": currver_disk,
                             "additive_sum_ondisk": "0x00000000 (impl A and impl B)"}
            print(f"PASS {kind} image: {out} size={out_size} sha256={out_sha} "
                  f"(FFSD {ffsd_disk['version']}, CurrVer {currver_disk['version']})")

        # 6. final provenance re-hash: firmware/original unchanged by the run.
        _check(sha256_file(STOCK) == SHA256, "stock container changed during the run")

        # 7. manifest (hashes/provenance only; no image bytes).
        script_sha = sha256_file(__file__) if os.path.isfile(__file__) else "unknown"
        manifest = {
            "task": "T-396",
            "linear": "XHF-632",
            "date": "2026-12-11",
            "title": "both candidate images under the owner's version space: "
                     "the mod at 2.00.07 and the revert (stock content) at 2.00.08",
            "builder": {"path": "scripts/images/t396_build_both.py", "sha256": script_sha},
            "input_container": {"path": STOCK, "size": SIZE, "sha256": SHA256,
                                "sha256sums": "firmware/original/2.00/SHA256SUMS (line verified)",
                                "rehashed_after_run": True},
            "input_slices": slices,
            "f117_roundtrip": {"in_memory": roundtrip, "fresh_subprocess": f117},
            "stock_version_fields": {"ffsd_brn": stock_ffsd, "currver": stock_currver},
            "version_space": {
                "mod": "2.00.07 (stock content + the T-388 OFF->ON edit + the version bumps)",
                "revert": "2.00.08 (stock content + the version bumps only; NO OFF->ON edit)",
                "gate": "SetupMenuVersionUpCheck (0x40485F08) accepts only NewVer strictly "
                        "greater than the running APP's CurrVer (T-392/T-393)",
                "citations": ["research/disassembly/T-392-version-comparison.md",
                              "research/validation/T-393.md"],
            },
            "images": {},
            "version_matrix": matrix,
            "verifier": VERIFIER,
            "verdict": "PASS — both images built; each diff map is exactly its declared class set",
        }
        for kind in KINDS:
            info = infos[kind]
            entry = checks[kind]
            manifest["images"][kind] = {
                "label": VERSION_LABEL[kind],
                "target_rev": info["target_rev"],
                "version_sites": info["version_sites"],
                "edit": info["edit"],
                "correction_word": info["correction_word"],
                "checksum_site_guard": info["checksum_site_guard"],
                "protected_regions": entry["protected"],
                "diff_map": entry["diff_map"],
                "ffsd_readback_inmemory": entry["ffsd_readback_inmemory"],
                "currver_readback_inmemory": entry["currver_readback_inmemory"],
                "app_slice_equals_container_p7": entry["app_slice_equals_container_p7"],
                "output": outputs[kind],
            }

        os.makedirs(os.path.dirname(OUT_MANIFEST), exist_ok=True)
        with open(OUT_MANIFEST, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2, sort_keys=True)
            f.write("\n")

        print(f"PASS manifest: {OUT_MANIFEST}")
        for kind in KINDS:
            print(f"RETURN {kind}: {outputs[kind]['path']} sha256={outputs[kind]['sha256']}")
        return 0
    except StopInput as e:
        print(str(e), file=sys.stderr)
        return 2
    except CheckFail as e:
        print(f"FAIL: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
