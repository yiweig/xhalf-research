#!/usr/bin/env python3
"""T-114 — read-only DNG/TIFF serializer and metadata probe for the 2.00 APP.

Purpose
-------
Collect the *evidence* behind research/firmware-format/T-114-native-dng-feasibility.md:

* verify the approved APP slice and function-index hashes;
* assert the exact A32 instruction words cited in the report;
* print the EXIF IFD tag allowlists found in APP rodata;
* prove which DNG/TIFF tag *names* are absent from the APP string census;
* list the product-side metadata hooks (model string, OB register reads, raw
  descriptor fields, raw bit-mode writes, EXIF APP1 templates).

It never writes, extracts, executes or opens the slice for writing; ``xhalf``
performs an O_RDONLY, SHA-256-gated load.

Usage
-----
    python3 scripts/firmware-format/t114_dng_metadata_probe.py
    python3 scripts/firmware-format/t114_dng_metadata_probe.py --json

Exit 0 = every assertion held. Exit 1 = hash/assertion failure (loud).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))

import xhalf  # noqa: E402

APP_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
INDEX_SHA256 = "323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5"
INDEX_PATH = os.path.join(REPO, "research", "tooling", "firmware-2.00-app-index.json")

# Exact 32-bit A32 words asserted by this probe. Each entry is
# (VA, expected little-endian word, human label). Every word is read from the
# hash-verified slice at VA - 0x40000000.
WORDS = [
    # EXIF APP1 / TIFF header builder (function 0x401993E8)
    (0x40199400, 0xE3043D4D, "movw r3,#0x4d4d  (TIFF big-endian magic 'MM')"),
    (0x40199408, 0xE3042949, "movw r2,#0x4949  (TIFF little-endian magic 'II')"),
    (0x401994B4, 0xE3A0302A, "mov r3,#0x2a      (TIFF magic number 42)"),
    (0x401994C8, 0xE3043D4D, "movw r3,#0x4d4d  (big-endian branch)"),
    (0x401994D0, 0xE3A03C2A, "mov r3,#0x2a00   (big-endian 42)"),
    # IFD entry stores: tag/type at +0, count at +4, value/offset at +8
    (0x401CA440, 0xE3A03005, "mov r3,#5        (TIFF type RATIONAL)"),
    (0x401CA448, 0xE3A03001, "mov r3,#1        (entry count)"),
    (0x401CA444, 0xE1C430B2, "strh r3,[r4,#2]  (IFD entry type)"),
    (0x401CA44C, 0xE5843004, "str r3,[r4,#4]   (IFD entry count)"),
    (0x401CA454, 0xE5842008, "str r2,[r4,#8]   (IFD entry value/offset)"),
    # Endian-aware value stores: 16-bit and 32-bit
    (0x401CAFA0, 0xE3100001, "tst r0,#1        (16-bit endian store helper)"),
    (0x401CAFB8, 0xE3100003, "tst r0,#3        (32-bit endian store helper)"),
    # ExifIFD initialiser call from ifdValueInit
    (0x401CAC10, 0xEBFFFDAA, "bl 0x401ca2c0    (ifdExifIFDValInit)"),
    # Raw frame descriptor (width/height) and CFA jump table
    (0x4049F128, 0xE5953000, "ldr r3,[r5]      (raw descriptor width)"),
    (0x4049F12C, 0xE5952004, "ldr r2,[r5,#4]   (raw descriptor height)"),
    (0x4049F174, 0x4049F184, "CFA jump-table entry 0 -> GR"),
    (0x4049F178, 0x4049F194, "CFA jump-table entry 1 -> RG"),
    (0x4049F17C, 0x4049F19C, "CFA jump-table entry 2 -> BG"),
    (0x4049F180, 0x4049F1AC, "CFA jump-table entry 3 -> GB"),
    # Raw bit-mode writes (12-bit / 16-bit setters) and 12->16 expansion
    (0x401702F0, 0xE58041F0, "str r4,[r0,#0x1f0] (rawBit store)"),
    (0x4051F510, 0xE1A02202, "lsl r2,r2,#4     (12-bit -> left-aligned 16-bit)"),
    # Auto-OB register reads: sensor registers 0x2a5..0x2a8
    (0x402CDEB8, 0xE30012A5, "movw r1,#0x2a5"),
    (0x402CDEC8, 0xE30012A6, "movw r1,#0x2a6"),
    (0x402CDED8, 0xE30012A7, "movw r1,#0x2a7"),
    (0x402CDEE8, 0xE3A01FAA, "mov r1,#0x2a8"),
    # Still-writer 2 B/px buffer arithmetic (T-103/T-105)
    (0x4016B050, 0xE59460A8, "ldr r6,[r4,#0xa8]  (sensor width)"),
    (0x4016B054, 0xE59490AC, "ldr sb,[r4,#0xac]  (sensor height)"),
    (0x4016B084, 0xE1A02082, "lsl r2,r2,#1       (2 bytes/pixel)"),
    # Raw pool gate (non-zero) and rawBit default
    (0x4012C3CC, 0xE58101E8, "str r0,[r1,#0x1e8] (=1 raw gate)"),
    (0x4012C370, 0xE58121F0, "str r2,[r1,#0x1f0] (=4 rawBit)"),
]

# EXIF IFD tag allowlists (u16 arrays in APP rodata), with the loop bounds
# observed in ifdValueInit 0x401CAB58. Values are exact.
TAG_LISTS = [
    ("IFD0", 0x40D79648, 0x16,
     [0x010E, 0x010F, 0x0110, 0x0112, 0x011A, 0x011B, 0x0128, 0x0132, 0x0213, 0x8769, 0x8825]),
    ("ExifIFD", 0x40D7965E, 0x32,
     [0x829A, 0x829D, 0x8822, 0x8827, 0x9000, 0x9003, 0x9004, 0x9101, 0x9102, 0x9204,
      0x9205, 0x9207, 0x9208, 0x9209, 0x920A, 0x927C, 0x9286, 0xA000, 0xA001, 0xA002,
      0xA003, 0xA004, 0xA005, 0xA300, 0xA301]),
    ("GPS IFD", 0x40D79690, 0x0E,
     [0x0000, 0x0005, 0x000C, 0x000E, 0x0010, 0x0017, 0x0019]),
    ("Thumbnail/first IFD", 0x40D7969E, 0x10,
     [0x0103, 0x0112, 0x011A, 0x011B, 0x0128, 0x0201, 0x0202, 0x0213]),
    ("Interop IFD", 0x40D796AE, 0x04,
     [0x0001, 0x0002]),
]

# DNG/TIFF tokens that would be needed by a native DNG serializer. The APP
# string census (>=4 printable bytes) is required to contain none of the
# DNG-specific names; EXIF/TIFF names are listed separately because the APP
# does use them.
DNG_TOKENS = [
    "DNGVersion", "DNGBackwardVersion", "UniqueCameraModel", "CFARepeatPatternDim",
    "CFAPattern", "CFAPlaneColor", "BlackLevel", "WhiteLevel", "ActiveArea",
    "DefaultCropOrigin", "DefaultCropSize", "ColorMatrix1", "ColorMatrix2",
    "AsShotNeutral", "CalibrationIlluminant", "OpcodeList", "PreviewColorSpace",
]
PRODUCT_TOKENS = [
    "exifAPP1Write", "ifdValueInit", "ifdExifIFDValInit", "ifdFirstIFDValInit",
    "FUJIFILM DIGITAL CAMERA FINEPIX X-HF1", "Get Auto OB", "cap auto ob",
    "pre wb gain set", "wb 12bit remap", "color matrix0", "color matrix1",
    "Color matrix", "Wb Gain", "LSCIQ.BIN", "BOOTLSC.BIN", "bayerCrop0Size",
    "Free space not enough", "RAW_12BIT", "Raw 16 bit mode",
]

# RoData templates: the firmware carries both-endian EXIF APP1 templates.
TEMPLATES = [
    ("MM APP1/EXIF template", 0x40D73CA4, 0x40D73CAE, b"\xff\xe1\x00tExif\x00\x00MM\x00\x2a"),
    ("II APP1/EXIF template", 0x40D73D1A, 0x40D73D24, b"\xff\xe1\x00tExif\x00\x00II\x2a\x00"),
]


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def u32(d: bytes, va: int) -> int:
    return struct.unpack_from("<I", d, va - xhalf.VA_BASE)[0]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--json", action="store_true", help="emit a JSON object")
    args = ap.parse_args()

    failures: list[str] = []
    checks: list[dict] = []

    def check(name: str, ok: bool, detail: str) -> None:
        checks.append({"check": name, "ok": bool(ok), "detail": detail})
        if not ok:
            failures.append(name)

    sl = xhalf.load_slice("app", repo_root=REPO)
    sl.verify()
    d = sl.read(0, sl.size)
    check("APP SHA-256/size", True, f"{sl.sha256} {sl.size} B")

    idx_hash = sha256_file(INDEX_PATH)
    check("index SHA-256", idx_hash == INDEX_SHA256, idx_hash)
    with open(INDEX_PATH, "rb") as fh:
        idx = json.load(fh)
    recs = idx.get("functions", idx if isinstance(idx, list) else [])
    check("index record count", len(recs) == 27683, f"{len(recs)} records")

    for va, want, label in WORDS:
        got = u32(d, va)
        check(f"word {va:#010x}", got == want, f"{got:#010x} expected {want:#010x}  {label}")

    for name, va, nbytes, expected in TAG_LISTS:
        got = list(struct.unpack_from("<%dH" % (nbytes // 2), d, va - xhalf.VA_BASE))
        check(f"tag list {name}", got == expected, f"{va:#x}: " + ", ".join(f"{t:#06x}" for t in got))

    # Loop bounds referenced by ifdValueInit: 0x16, 0x32, 0xe, 0x10, 0x20.
    loop_words = {0x401CABD8: 0x16, 0x401CAC2C: 0x32, 0x401CACA4: 0x0E}
    for va, want in loop_words.items():
        # cmp r5,#imm  (E35500xx)
        got = u32(d, va)
        check(f"ifd loop bound {va:#010x}", got == 0xE3550000 | want,
              f"{got:#010x} (cmp r5,#{want:#x})")

    census = {va: text for va, text in sl.strings(4)}
    census_blob = "\n".join(census.values())

    def find(token: str) -> list[int]:
        return [va for va, text in census.items() if token in text]

    for token in DNG_TOKENS:
        hits = find(token)
        check(f"DNG token absent: {token}", hits == [], f"{len(hits)} hit(s)")

    for token in PRODUCT_TOKENS:
        hits = find(token)
        check(f"product token present: {token}", bool(hits),
              ", ".join(hex(v) for v in hits[:3]))

    # Byte-exact APP1/EXIF templates (both endiannesses).
    for name, start, ifd_start, prefix in TEMPLATES:
        blob = d[start - xhalf.VA_BASE: ifd_start - xhalf.VA_BASE + 20]
        check(f"template {name}", blob.startswith(prefix), blob[:16].hex())

    # Product identity strings.
    model = b"FUJIFILM DIGITAL CAMERA FINEPIX X-HF1\x00"
    model_at = d.find(model)
    check("camera model string", model_at >= 0, hex(xhalf.VA_BASE + model_at) if model_at >= 0 else "absent")
    free = b"Free space not enough %u %u %u"
    free_at = d.find(free)
    check("free-space guard string", free_at >= 0, hex(xhalf.VA_BASE + free_at) if free_at >= 0 else "absent")

    # Raw model: 8/12/16-bit stride strings (the descriptor model T-103/T-105).
    for s in (b"SP5K_CAPTURE_RAW_FMT_8_BIT", b"SP5K_CAPTURE_RAW_FMT_12_BIT", b"SP5K_CAPTURE_RAW_FMT_16_BIT"):
        at = d.find(s)
        check(f"raw format string {s.decode()}", at >= 0,
              hex(xhalf.VA_BASE + at) if at >= 0 else "absent")

    # Compression capability: baseline JPEG + zlib/gzip presence, no 'lossless'.
    for tok, want in ((b"MW_GZip_CompressData2File", True), (b"deflate 1.3.1", True),
                      (b"lossless", False)):
        at = d.find(tok)
        check(f"compression marker {tok.decode()}", (at >= 0) == want,
              hex(xhalf.VA_BASE + at) if at >= 0 else "absent")

    if args.json:
        print(json.dumps({
            "artifact": {"path": xhalf.APP_RELPATH, "sha256": sl.sha256, "size": sl.size},
            "index": {"sha256": idx_hash, "records": len(recs)},
            "checks": checks,
            "failures": failures,
        }, indent=2))
    else:
        for c in checks:
            print(("PASS" if c["ok"] else "FAIL"), c["check"], "—", c["detail"])
        print()
        print("IFD tag allowlists (exact, APP rodata):")
        for name, va, nbytes, expected in TAG_LISTS:
            print(f"  {name:20s} {va:#010x} n={nbytes//2}: " + " ".join(f"{t:04x}" for t in expected))
        print()
        print(f"{len(checks) - len(failures)} passed, {len(failures)} failed")
        if failures:
            print("FAILURES: " + ", ".join(failures))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
