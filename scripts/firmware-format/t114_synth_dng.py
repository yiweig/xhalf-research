#!/usr/bin/env python3
"""T-114 — deterministic synthetic *uncompressed* DNG PoC + self-validator.

What this proves, and what it does not
--------------------------------------
Proves: a DNG 1.4 file with the metadata a camera would have to supply can be
serialized by a small, self-contained writer, and the resulting byte layout is
internally consistent (offsets, counts, strips, IFD chain, required tags).

Does NOT prove: that the X half can produce these values, that the file came
from a camera, or that every editor accepts it. The image data is synthetic
(a deterministic ramp with a CFA-dependent pedestal); every tag is synthetic.
No firmware bytes are read, copied or executed.

The writer intentionally uses **Compression = 1 (uncompressed, 16-bit
samples)**, the baseline recommended by the T-114 report. It also emits an
uncompressed 8-bit RGB thumbnail in IFD1 to exercise the preview/thumbnail
structure without a JPEG encoder.

Usage
-----
    python3 scripts/firmware-format/t114_synth_dng.py
    python3 scripts/firmware-format/t114_synth_dng.py --out /tmp/x.dng
    python3 scripts/firmware-format/t114_synth_dng.py --omit ColorMatrix1  # negative control
    python3 scripts/firmware-format/t114_synth_dng.py --self-test

Exit 0 = generation + independent re-parse passed. Exit 1 = any mismatch.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import struct

W, H = 64, 48                    # synthetic CFA raster (pixels)
TW, TH = 16, 12                  # synthetic RGB thumbnail
PEDESTAL = 512                   # synthetic black level per CFA plane
WHITE = 4095                     # synthetic white level (12-bit source range)

TYPE_SIZE = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8}

# DNG/TIFF tags used by this PoC (subset sufficient for an uncompressed CFA DNG).
TAG_NAMES = {
    254: "NewSubfileType", 256: "ImageWidth", 257: "ImageLength",
    258: "BitsPerSample", 259: "Compression", 262: "PhotometricInterpretation",
    271: "Make", 272: "Model", 273: "StripOffsets", 274: "Orientation",
    277: "SamplesPerPixel", 278: "RowsPerStrip", 279: "StripByteCounts",
    282: "XResolution", 283: "YResolution", 284: "PlanarConfiguration",
    296: "ResolutionUnit", 305: "Software", 306: "DateTime",
    33421: "CFARepeatPatternDim", 33422: "CFAPattern",
    34665: "ExifIFDPointer",
    50706: "DNGVersion", 50707: "DNGBackwardVersion",
    50708: "UniqueCameraModel", 50710: "CFAPlaneColor",
    50713: "BlackLevelRepeatDim", 50714: "BlackLevel", 50717: "WhiteLevel",
    50718: "DefaultScale", 50719: "DefaultCropOrigin", 50720: "DefaultCropSize",
    50721: "ColorMatrix1", 50728: "AsShotNeutral", 50730: "BaselineExposure",
    50735: "CameraSerialNumber", 50778: "CalibrationIlluminant1",
    50829: "ActiveArea", 50970: "PreviewColorSpace",
    # EXIF IFD
    33434: "ExposureTime", 33437: "FNumber", 34855: "ISOSpeedRatings",
    36864: "ExifVersion", 36867: "DateTimeOriginal",
    40962: "PixelXDimension", 40963: "PixelYDimension",
}


def enc_value(typ: int, values) -> bytes:
    """Encode a TIFF value payload in little-endian order."""
    out = bytearray()
    if typ == 2:  # ASCII
        s = values.encode("ascii") if isinstance(values, str) else bytes(values)
        out += s + b"\x00"
    elif typ in (1, 7):  # BYTE / UNDEFINED
        out += bytes(values)
    elif typ == 3:
        for v in values:
            out += struct.pack("<H", v)
    elif typ in (4, 9):
        fmt = "<I" if typ == 4 else "<i"
        for v in values:
            out += struct.pack(fmt, v)
    elif typ in (5, 10):
        fmt = "<II" if typ == 5 else "<ii"
        for n, d in values:
            out += struct.pack(fmt, n, d)
    else:
        raise ValueError(f"unsupported TIFF type {typ}")
    return bytes(out)


def count_of(typ: int, values) -> int:
    if typ == 2:
        return len(values.encode("ascii")) + 1 if isinstance(values, str) else len(values) + 1
    if typ in (1, 7):
        return len(values)
    return len(values)


class Entry:
    __slots__ = ("tag", "typ", "count", "payload")

    def __init__(self, tag: int, typ: int, values):
        self.tag = tag
        self.typ = typ
        self.payload = enc_value(typ, values)
        self.count = count_of(typ, values)

    def inline(self) -> bytes:
        if len(self.payload) <= 4:
            return self.payload + b"\x00" * (4 - len(self.payload))
        raise ValueError("not inline")


def build_dng(omit: set[str] | None = None) -> bytes:
    omit = omit or set()

    def keep(tag: int) -> bool:
        return TAG_NAMES.get(tag, str(tag)) not in omit

    # --- synthetic pixel data -------------------------------------------------
    raw = bytearray()
    for y in range(H):
        for x in range(W):
            phase = (0 if (y % 2 == 0 and x % 2 == 0) else
                     1 if (y % 2 == 0) or (x % 2 == 0) else 2)
            v = PEDESTAL + ((x * 37 + y * 17 + phase * 701) % (WHITE - PEDESTAL - 1))
            raw += struct.pack("<H", v)

    thumb = bytearray()
    for y in range(TH):
        for x in range(TW):
            thumb += bytes(((x * 255) // (TW - 1), (y * 255) // (TH - 1), 128))

    # --- IFD0 (main raw image) ------------------------------------------------
    ifd0_entries = [
        Entry(254, 4, [0]),                       # NewSubfileType = full resolution
        Entry(256, 4, [W]),
        Entry(257, 4, [H]),
        Entry(258, 3, [16]),                      # 16-bit samples
        Entry(259, 3, [1]),                       # uncompressed
        Entry(262, 3, [32803]),                   # CFA / Color Filter Array
        Entry(271, 2, "XHALF-RESEARCH"),
        Entry(272, 2, "X-HF1 (synthetic, not a camera file)"),
        Entry(273, 4, [0]),                       # StripOffsets  (patched later)
        Entry(274, 3, [1]),                       # Orientation
        Entry(277, 3, [1]),                       # SamplesPerPixel
        Entry(278, 4, [H]),                       # RowsPerStrip
        Entry(279, 4, [len(raw)]),                # StripByteCounts
        Entry(282, 5, [(72, 1)]),
        Entry(283, 5, [(72, 1)]),
        Entry(284, 3, [1]),                       # PlanarConfiguration
        Entry(296, 3, [2]),                       # ResolutionUnit = inch
        Entry(305, 2, "T-114 synthetic DNG writer"),
        Entry(306, 2, "2026:11:15 00:00:00"),
        Entry(33421, 3, [2, 2]),
        Entry(33422, 1, [0, 1, 1, 2]),            # RGGB
        Entry(34665, 4, [0]),                     # ExifIFDPointer (patched later)
        Entry(50706, 1, [1, 4, 0, 0]),            # DNGVersion 1.4.0.0
        Entry(50707, 1, [1, 1, 0, 0]),            # DNGBackwardVersion
        Entry(50708, 2, "X-HF1 Synthetic CFA"),
        Entry(50710, 1, [0, 1, 2]),               # CFAPlaneColor R,G,B
        Entry(50713, 3, [2, 2]),
        Entry(50714, 5, [(PEDESTAL, 1)] * 4),     # BlackLevel per CFA plane
        Entry(50717, 4, [WHITE]),
        Entry(50718, 5, [(1, 1), (1, 1)]),
        Entry(50719, 3, [0, 0]),
        Entry(50720, 3, [W, H]),
        Entry(50721, 10, [(6722, 10000), (-635, 10000), (-963, 10000),
                          (-4287, 10000), (12460, 10000), (2028, 10000),
                          (-908, 10000), (2162, 10000), (5668, 10000)]),
        Entry(50728, 5, [(1, 1), (1, 1), (1, 1)]),
        Entry(50730, 10, [(0, 1)]),
        Entry(50735, 2, "SYNTHETIC-0001"),
        Entry(50778, 3, [21]),                    # CalibrationIlluminant1 = D65
        Entry(50829, 3, [0, 0, H, W]),            # ActiveArea top,left,bottom,right
    ]

    # --- EXIF IFD (optional but present in real camera files) ------------------
    exif_entries = [
        Entry(33434, 5, [(1, 125)]),              # ExposureTime
        Entry(33437, 5, [(28, 10)]),              # FNumber
        Entry(34855, 3, [200]),                   # ISOSpeedRatings
        Entry(36864, 7, b"0232"),                 # ExifVersion
        Entry(36867, 2, "2026:11:15 00:00:00"),
        Entry(40962, 4, [W]),
        Entry(40963, 4, [H]),
    ]

    # --- IFD1 (RGB thumbnail) --------------------------------------------------
    ifd1_entries = [
        Entry(254, 4, [1]),                       # reduced-resolution preview
        Entry(256, 4, [TW]),
        Entry(257, 4, [TH]),
        Entry(258, 3, [8, 8, 8]),
        Entry(259, 3, [1]),
        Entry(262, 3, [2]),                       # RGB
        Entry(273, 4, [0]),                       # patched
        Entry(274, 3, [1]),
        Entry(277, 3, [3]),
        Entry(278, 4, [TH]),
        Entry(279, 4, [len(thumb)]),
        Entry(282, 5, [(72, 1)]),
        Entry(283, 5, [(72, 1)]),
        Entry(284, 3, [1]),
        Entry(296, 3, [2]),
        Entry(50970, 4, [2]),                     # PreviewColorSpace = sRGB
    ]

    ifd0_entries = [e for e in ifd0_entries if keep(e.tag)]
    exif_entries = [e for e in exif_entries if keep(e.tag)]
    ifd1_entries = [e for e in ifd1_entries if keep(e.tag)]
    for entries in (ifd0_entries, exif_entries, ifd1_entries):
        entries.sort(key=lambda e: e.tag)

    def ifd_size(entries):
        return 2 + 12 * len(entries) + 4

    off0 = 8
    off_exif = off0 + ifd_size(ifd0_entries)
    off1 = off_exif + ifd_size(exif_entries)
    pool = off1 + ifd_size(ifd1_entries)

    # Allocate out-of-line payloads first (deterministic order: IFD0, EXIF, IFD1,
    # then raw strip, then thumbnail strip).
    pool_off: dict[tuple[int, int], int] = {}
    cursor = pool

    def allocate(entries):
        nonlocal cursor
        for e in entries:
            if len(e.payload) > 4:
                cursor = (cursor + 3) & ~3
                pool_off[(id(e), e.tag)] = cursor
                cursor += len(e.payload)

    for entries in (ifd0_entries, exif_entries, ifd1_entries):
        allocate(entries)
    raw_off = (cursor + 3) & ~3
    thumb_off = raw_off + len(raw)
    if thumb_off % 4:
        thumb_off += 4 - (thumb_off % 4)
    total = thumb_off + len(thumb)

    # Patch offsets that depend on layout.
    by_tag = {e.tag: e for e in ifd0_entries}
    by_tag[273].payload = struct.pack("<I", raw_off)
    by_tag[34665].payload = struct.pack("<I", off_exif)
    {e.tag: e for e in ifd1_entries}[273].payload = struct.pack("<I", thumb_off)

    buf = bytearray(b"\x00" * total)
    buf[0:8] = b"II" + struct.pack("<H", 42) + struct.pack("<I", off0)

    def write_ifd(off: int, entries, next_ifd: int):
        struct.pack_into("<H", buf, off, len(entries))
        p = off + 2
        for e in entries:
            struct.pack_into("<HHI", buf, p, e.tag, e.typ, e.count)
            if len(e.payload) <= 4:
                buf[p + 8:p + 12] = e.inline()
            else:
                struct.pack_into("<I", buf, p + 8, pool_off[(id(e), e.tag)])
            p += 12
        struct.pack_into("<I", buf, p, next_ifd)

    write_ifd(off0, ifd0_entries, off1)
    write_ifd(off_exif, exif_entries, 0)
    write_ifd(off1, ifd1_entries, 0)

    for entries in (ifd0_entries, exif_entries, ifd1_entries):
        for e in entries:
            if len(e.payload) > 4:
                o = pool_off[(id(e), e.tag)]
                buf[o:o + len(e.payload)] = e.payload
    buf[raw_off:raw_off + len(raw)] = raw
    buf[thumb_off:thumb_off + len(thumb)] = thumb
    return bytes(buf)


# ---------------------------------------------------------------------------
# Independent re-parser (does not import the writer's classes)
# ---------------------------------------------------------------------------

def parse_ifd(d: bytes, off: int):
    if off + 2 > len(d):
        raise ValueError(f"IFD offset {off} outside file")
    n = struct.unpack_from("<H", d, off)[0]
    if off + 2 + 12 * n + 4 > len(d):
        raise ValueError("IFD extent outside file")
    entries = []
    for i in range(n):
        p = off + 2 + 12 * i
        tag, typ, count = struct.unpack_from("<HHI", d, p)
        if typ not in TYPE_SIZE:
            raise ValueError(f"unknown type {typ} for tag {tag}")
        size = TYPE_SIZE[typ] * count
        raw = d[p + 8:p + 12]
        if size <= 4:
            payload = raw[:size]
        else:
            voff = struct.unpack_from("<I", d, p + 8)[0]
            if voff + size > len(d):
                raise ValueError(f"tag {tag} value outside file")
            payload = d[voff:voff + size]
        entries.append((tag, typ, count, payload))
    nxt = struct.unpack_from("<I", d, off + 2 + 12 * n)[0]
    return entries, nxt


def decode(typ: int, payload: bytes):
    if typ == 2:
        return payload.rstrip(b"\x00").decode("ascii", "replace")
    if typ in (1, 7):
        return list(payload)
    if typ == 3:
        return list(struct.unpack("<%dH" % (len(payload) // 2), payload))
    if typ in (4, 9):
        return list(struct.unpack("<%d%s" % (len(payload) // 4, "I" if typ == 4 else "i"), payload))
    if typ in (5, 10):
        vals = struct.unpack("<%d%s" % (len(payload) // 4, "I" if typ == 5 else "i"), payload)
        return [(vals[i], vals[i + 1]) for i in range(0, len(vals), 2)]
    raise ValueError(typ)


def validate(d: bytes) -> list[str]:
    errs: list[str] = []
    if d[:2] != b"II" or struct.unpack_from("<H", d, 2)[0] != 42:
        return ["bad TIFF header"]
    off0 = struct.unpack_from("<I", d, 4)[0]
    ifd0, next_ifd = parse_ifd(d, off0)
    tags = {t: (typ, cnt, decode(typ, p)) for t, typ, cnt, p in ifd0}
    req = ["NewSubfileType", "ImageWidth", "ImageLength", "BitsPerSample",
           "Compression", "PhotometricInterpretation", "StripOffsets",
           "Orientation", "SamplesPerPixel", "RowsPerStrip", "StripByteCounts",
           "PlanarConfiguration", "XResolution", "YResolution", "ResolutionUnit",
           "Software", "DateTime", "DNGVersion", "UniqueCameraModel",
           "ColorMatrix1", "CalibrationIlluminant1", "CFARepeatPatternDim",
           "CFAPattern", "CFAPlaneColor", "BlackLevel", "WhiteLevel",
           "ActiveArea", "DefaultCropSize", "AsShotNeutral"]
    present = {TAG_NAMES.get(t, str(t)) for t in tags}
    for name in req:
        if name not in present:
            errs.append(f"missing required tag {name}")

    def val(tag, default=None):
        return tags.get(tag, (None, None, default))[2]

    if [t for t, *_ in ifd0] != sorted(t for t, *_ in ifd0):
        errs.append("IFD0 entries not sorted by tag")
    if val(256) != [W] or val(257) != [H]:
        errs.append("dimensions mismatch")
    if val(258) != [16]:
        errs.append("BitsPerSample must be 16")
    if val(259) != [1]:
        errs.append("Compression must be 1 (uncompressed)")
    if val(262) != [32803]:
        errs.append("PhotometricInterpretation must be 32803 (CFA)")
    if val(277) != [1]:
        errs.append("SamplesPerPixel must be 1")
    if val(33422) != [0, 1, 1, 2]:
        errs.append("CFAPattern must be RGGB [0,1,1,2]")
    if val(33421) != [2, 2]:
        errs.append("CFARepeatPatternDim must be 2,2")
    if val(50706) != [1, 4, 0, 0]:
        errs.append("DNGVersion must be 1.4.0.0")
    if val(50714) != [(PEDESTAL, 1)] * 4:
        errs.append("BlackLevel must be four pedestal rationals")
    if val(50717) != [WHITE]:
        errs.append("WhiteLevel mismatch")
    if val(50829) != [0, 0, H, W]:
        errs.append("ActiveArea mismatch")
    if val(50720) != [W, H]:
        errs.append("DefaultCropSize mismatch")
    if val(50778) != [21]:
        errs.append("CalibrationIlluminant1 must be D65 (21)")
    cm = val(50721)
    if not (isinstance(cm, list) and len(cm) == 9):
        errs.append("ColorMatrix1 must have 9 SRATIONAL values")

    strip_off = val(273)[0]
    strip_len = val(279)[0]
    if strip_off + strip_len != strip_off + W * H * 2:
        errs.append("strip size mismatch")
    if strip_off + strip_len > len(d):
        errs.append("raw strip outside file")
    if val(278) != [H]:
        errs.append("RowsPerStrip mismatch")

    exif_ptr = val(34665)
    if not exif_ptr:
        errs.append("missing ExifIFDPointer")
    else:
        exif, _ = parse_ifd(d, exif_ptr[0])
        et = {t: (typ, cnt, decode(typ, p)) for t, typ, cnt, p in exif}
        for tag, name in ((33434, "ExposureTime"), (33437, "FNumber"),
                          (34855, "ISOSpeedRatings"), (36867, "DateTimeOriginal"),
                          (40962, "PixelXDimension"), (40963, "PixelYDimension")):
            if tag not in et:
                errs.append(f"EXIF IFD missing {name}")

    if not next_ifd:
        errs.append("no IFD1 thumbnail chain")
    else:
        ifd1, nxt1 = parse_ifd(d, next_ifd)
        t1 = {t: (typ, cnt, decode(typ, p)) for t, typ, cnt, p in ifd1}
        if t1.get(256, (None, None, None))[2] != [TW] or t1.get(257, (None, None, None))[2] != [TH]:
            errs.append("thumbnail dimensions mismatch")
        if t1.get(259, (None, None, None))[2] != [1]:
            errs.append("thumbnail must be uncompressed")
        if t1.get(262, (None, None, None))[2] != [2]:
            errs.append("thumbnail must be RGB")
        toff = t1[273][2][0]
        tlen = t1[279][2][0]
        if tlen != TW * TH * 3 or toff + tlen > len(d):
            errs.append("thumbnail strip mismatch")
        if nxt1 != 0:
            errs.append("IFD1 must terminate the chain")
    return errs


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                  "..", "..", "build", "t114", "t114-synthetic.dng"))
    ap.add_argument("--omit", action="append", default=[], metavar="TAG",
                    help="omit a named tag (negative control)")
    ap.add_argument("--self-test", action="store_true", help="generate twice and compare")
    ap.add_argument("--allow-invalid", action="store_true",
                    help="write the file even if the self-parser reports missing tags (negative control)")
    args = ap.parse_args()

    data = build_dng(set(args.omit))
    if args.self_test:
        again = build_dng(set(args.omit))
        if data != again:
            print("FAIL non-deterministic output")
            return 1
        print("PASS deterministic: two builds are byte-identical")

    errs = validate(data)
    if errs:
        for e in errs:
            print("FAIL", e)
        if not args.allow_invalid:
            return 1
        print("NOTE writing invalid file because --allow-invalid was given")
    else:
        print(f"PASS self-parse: {len(data)} bytes, SHA-256 {hashlib.sha256(data).hexdigest()}")

    out = os.path.abspath(args.out)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "wb") as fh:
        fh.write(data)
    off0 = struct.unpack_from("<I", data, 4)[0]
    ifd0, next_ifd = parse_ifd(data, off0)
    tags0 = {t: (typ, cnt, decode(typ, p)) for t, typ, cnt, p in ifd0}
    exif_off = tags0.get(34665, (None, None, [0]))[2][0]
    raw_off = tags0.get(273, (None, None, [0]))[2][0]
    thumb_off = 0
    if next_ifd:
        ifd1, _ = parse_ifd(data, next_ifd)
        thumb_off = {t: (typ, cnt, decode(typ, p)) for t, typ, cnt, p in ifd1}.get(273, (None, None, [0]))[2][0]
    print(f"wrote {out}")
    print(f"  layout: TIFF header 0..8, IFD0 {off0}, EXIF IFD {exif_off}, IFD1 {next_ifd}, "
          f"raw strip {raw_off}+{W*H*2}, thumb strip {thumb_off}+{TW*TH*3}")
    print(f"  dimensions {W}x{H}, CFA RGGB, 16-bit uncompressed, strip {W*H*2} B")
    print(f"  thumbnail {TW}x{TH} RGB8 uncompressed, {TW*TH*3} B")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
