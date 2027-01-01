#!/usr/bin/env python3
"""T-507: Pure-stdlib Fujifilm X half (X-HF1) .RAW <-> 16-bit DNG converter & inspector.

Supports the raw pixel layouts proven in T-504 & T-505 for ViewCB_RawData (0x4049F0C8)
and the built-in .RAW writer (0x4051F210):
  - bitmode == 2 (12-bit LE packed, default): 2 pixels per 3 bytes, LSB-first bitstream
    proven from firmware 2.00 pixel reader 0x405B2F7C (stride = 3 * W // 2, even W).
  - bitmode == 4 (16-bit LE): 2 bytes per pixel (stride = 2 * W).
  - bitmode == 0 (8-bit): 1 byte per pixel (stride = W).

Emits a deterministic, standards-strict uncompressed 16-bit CFA DNG 1.4 file (single
IFD0 by default, optional ExifIFD when --exif-from <paired.JPG> is provided), fixing all
strict TIFF/DNG tag-type warnings flagged in T-115:
  - CFARepeatPatternDim (33421): SHORT (type 3), count 2 -> [2, 2]
  - CFAPattern          (33422): BYTE  (type 1), count 4 -> e.g. [0, 1, 1, 2]
  - CFAPlaneColor       (50710): BYTE  (type 1), count 3 -> [0, 1, 2]
      NOTE vs tests/t115-dng-parser.py line 172: T-115 provisionally noted 50710 as
      SHORT (3) pending a local spec doc (likely confusing it with CFALayout 50711,
      which is SHORT = 1). Per Adobe DNG 1.4/1.6 Spec §4, CFAPlaneColor (50710) is
      strictly BYTE (type 1), and CFALayout (50711) is SHORT (type 3).
  - BlackLevelRepeatDim (50713): SHORT (type 3), count 2 -> [2, 2]
  - BlackLevel          (50714): RATIONAL (type 5), count 4
  - WhiteLevel          (50717): LONG  (type 4), count 1
  - DefaultScale        (50718): RATIONAL (type 5), count 2 -> [(1,1), (1,1)]
  - DefaultCropOrigin   (50719): RATIONAL (type 5), count 2 -> [(0,1), (0,1)] (fixed!)
  - DefaultCropSize     (50720): RATIONAL (type 5), count 2 -> [(cw,1), (ch,1)] (fixed!)
  - ColorMatrix1        (50721): SRATIONAL (type 10), count 9 (provisional sRGB/XYZ D65)
  - AsShotNeutral       (50728): RATIONAL (type 5), count 3
  - ActiveArea          (50829): LONG  (type 4), count 4 -> [top, left, bottom, right] (fixed!)

Pure Python standard library only (zero third-party dependencies).
"""

from __future__ import annotations

import argparse
import array
import hashlib
import math
import os
import random
import struct
import sys
import tempfile
from fractions import Fraction
from pathlib import Path
from typing import Any, Sequence

# ---------------------------------------------------------------------------
# Constants & TIFF/DNG tag metadata
# ---------------------------------------------------------------------------

TYPE_BYTE = 1
TYPE_ASCII = 2
TYPE_SHORT = 3
TYPE_LONG = 4
TYPE_RATIONAL = 5
TYPE_SBYTE = 6
TYPE_UNDEFINED = 7
TYPE_SSHORT = 8
TYPE_SLONG = 9
TYPE_SRATIONAL = 10

TYPE_SIZE: dict[int, int] = {
    1: 1,
    2: 1,
    3: 2,
    4: 4,
    5: 8,
    6: 1,
    7: 1,
    8: 2,
    9: 4,
    10: 8,
}

CFA_PATTERNS: dict[str, tuple[int, int, int, int]] = {
    "RGGB": (0, 1, 1, 2),
    "GRBG": (1, 0, 2, 1),
    "GBRG": (1, 2, 0, 1),
    "BGGR": (2, 1, 1, 0),
}

# PROVISIONAL ColorMatrix1 (XYZ D65 -> Camera/sRGB fallback, IEC 61966-2-1 standard).
# Marked provisional until a real X-HF1 ColorChecker / spectral profile is measured.
PROVISIONAL_SRGB_XYZ_D65_CCM: tuple[float, ...] = (
    3.2404542, -1.5371385, -0.4985314,
    -0.9692660, 1.8760108, 0.0415560,
    0.0556434, -0.2040259, 1.0572252,
)

TAG_NAMES: dict[int, str] = {
    254: "NewSubfileType",
    256: "ImageWidth",
    257: "ImageLength",
    258: "BitsPerSample",
    259: "Compression",
    262: "PhotometricInterpretation",
    271: "Make",
    272: "Model",
    273: "StripOffsets",
    274: "Orientation",
    277: "SamplesPerPixel",
    278: "RowsPerStrip",
    279: "StripByteCounts",
    282: "XResolution",
    283: "YResolution",
    284: "PlanarConfiguration",
    296: "ResolutionUnit",
    305: "Software",
    306: "DateTime",
    33421: "CFARepeatPatternDim",
    33422: "CFAPattern",
    34665: "ExifIFDPointer",
    50706: "DNGVersion",
    50707: "DNGBackwardVersion",
    50708: "UniqueCameraModel",
    50710: "CFAPlaneColor",
    50711: "CFALayout",
    50713: "BlackLevelRepeatDim",
    50714: "BlackLevel",
    50717: "WhiteLevel",
    50718: "DefaultScale",
    50719: "DefaultCropOrigin",
    50720: "DefaultCropSize",
    50721: "ColorMatrix1",
    50728: "AsShotNeutral",
    50730: "BaselineExposure",
    50778: "CalibrationIlluminant1",
    50829: "ActiveArea",
    # Common EXIF sub-IFD tags
    33434: "ExposureTime",
    33437: "FNumber",
    34850: "ExposureProgram",
    34855: "ISOSpeedRatings",
    36864: "ExifVersion",
    36867: "DateTimeOriginal",
    36868: "DateTimeDigitized",
    37377: "ShutterSpeedValue",
    37378: "ApertureValue",
    37379: "BrightnessValue",
    37380: "ExposureBiasValue",
    37383: "MeteringMode",
    37385: "Flash",
    37386: "FocalLength",
    41986: "ExposureMode",
    41987: "WhiteBalance",
    41989: "FocalLengthIn35mmFilm",
}

# Safe scalar/string/rational EXIF sub-IFD tags copied when --exif-from is used.
SAFE_EXIF_SUB_TAGS: frozenset[int] = frozenset({
    33434, 33437, 34850, 34855, 36864, 36867, 36868,
    37377, 37378, 37379, 37380, 37383, 37385, 37386,
    41986, 41987, 41989,
})


# ---------------------------------------------------------------------------
# Bit-packing / unpacking (T-504 & T-505 exact 0x405B2F7C specification)
# ---------------------------------------------------------------------------

def expected_stride(width: int, bits: int) -> int:
    """Return exact row stride in bytes for width and bit depth (8, 12, or 16)."""
    if width <= 0:
        raise ValueError(f"width must be positive, got {width}")
    if bits == 12:
        if width % 2 != 0:
            raise ValueError(f"12-bit packed mode requires even width, got {width}")
        return (3 * width) // 2
    if bits == 16:
        return 2 * width
    if bits == 8:
        return width
    raise ValueError(f"unsupported bit depth {bits} (expected 8, 12, or 16)")


def expected_byte_size(width: int, height: int, bits: int) -> int:
    """Return exact expected raw byte size (stride * height)."""
    if height <= 0:
        raise ValueError(f"height must be positive, got {height}")
    return expected_stride(width, bits) * height


def pack_raw12(pixels: Sequence[int] | array.array, width: int, height: int) -> bytes:
    """Pack 12-bit pixels [0..4095] into X-HF1 LE 12-bit packed layout (2 pixels / 3 bytes).

    Matches firmware 2.00 pixel reader 0x405B2F7C:
      B0 = p0 & 0xFF
      B1 = ((p0 >> 8) & 0x0F) | ((p1 & 0x0F) << 4)
      B2 = (p1 >> 4) & 0xFF
    """
    stride = expected_stride(width, 12)
    if height <= 0:
        raise ValueError(f"height must be positive, got {height}")
    n_pix = width * height
    if len(pixels) != n_pix:
        raise ValueError(f"pixel count mismatch: expected {n_pix}, got {len(pixels)}")
    if n_pix > 0:
        lo = min(pixels)
        hi = max(pixels)
        if lo < 0 or hi > 0xFFF:
            raise ValueError(f"12-bit pixel values must be in [0, 4095], got [{lo}, {hi}]")

    p0 = pixels[0::2]
    p1 = pixels[1::2]
    out = bytearray(stride * height)
    out[0::3] = bytes(a & 0xFF for a in p0)
    out[1::3] = bytes(((a >> 8) & 0x0F) | ((b & 0x0F) << 4) for a, b in zip(p0, p1))
    out[2::3] = bytes((b >> 4) & 0xFF for b in p1)
    return bytes(out)


def unpack_raw12(raw: bytes | bytearray | memoryview, width: int, height: int, *, shift4: bool = False) -> array.array:
    """Unpack X-HF1 LE 12-bit packed raw bytes into an unsigned 16-bit array('H').

    Matches firmware 2.00 pixel reader 0x405B2F7C:
      p0 = B0 | ((B1 & 0x0F) << 8)
      p1 = (B2 << 4) | (B1 >> 4)
    """
    exp_bytes = expected_byte_size(width, height, 12)
    if len(raw) != exp_bytes:
        raise ValueError(f"raw byte size mismatch: expected {exp_bytes} bytes for {width}x{height}@12b, got {len(raw)}")

    # Slice into bytes objects once; CPython iterates 1-byte strided bytes+zip quickly.
    b0 = raw[0::3]
    b1 = raw[1::3]
    b2 = raw[2::3]
    out = array.array("H", [0]) * (width * height)
    if shift4:
        out[0::2] = array.array("H", ((x | ((y & 0x0F) << 8)) << 4 for x, y in zip(b0, b1)))
        out[1::2] = array.array("H", (((z << 4) | (y >> 4)) << 4 for y, z in zip(b1, b2)))
    else:
        out[0::2] = array.array("H", (x | ((y & 0x0F) << 8) for x, y in zip(b0, b1)))
        out[1::2] = array.array("H", ((z << 4) | (y >> 4) for y, z in zip(b1, b2)))
    return out


def unpack_raw16(raw: bytes | bytearray | memoryview, width: int, height: int) -> array.array:
    """Unpack little-endian 16-bit raw bytes into an array('H')."""
    exp_bytes = expected_byte_size(width, height, 16)
    if len(raw) != exp_bytes:
        raise ValueError(f"raw byte size mismatch: expected {exp_bytes} bytes for {width}x{height}@16b, got {len(raw)}")
    out = array.array("H")
    out.frombytes(raw)
    if sys.byteorder != "little":
        out.byteswap()
    return out


def unpack_raw8(raw: bytes | bytearray | memoryview, width: int, height: int) -> array.array:
    """Unpack 8-bit raw bytes into a 16-bit container array('H') with values in [0..255]."""
    exp_bytes = expected_byte_size(width, height, 8)
    if len(raw) != exp_bytes:
        raise ValueError(f"raw byte size mismatch: expected {exp_bytes} bytes for {width}x{height}@8b, got {len(raw)}")
    # Use iter(raw) so Python does not interpret raw's buffer protocol as packed uint16.
    return array.array("H", iter(raw))


def unpack_raw(
    raw: bytes | bytearray | memoryview,
    width: int,
    height: int,
    bits: int,
    *,
    shift4: bool = False,
) -> array.array:
    """Dispatch raw unpacking by bit depth (8, 12, or 16)."""
    if bits != 12 and shift4:
        raise ValueError("--shift4 is only valid with --bits 12")
    if bits == 12:
        return unpack_raw12(raw, width, height, shift4=shift4)
    if bits == 16:
        return unpack_raw16(raw, width, height)
    if bits == 8:
        return unpack_raw8(raw, width, height)
    raise ValueError(f"unsupported bit depth {bits} (expected 8, 12, or 16)")


# ---------------------------------------------------------------------------
# Dimension enumeration & Bayer/OB inspection
# ---------------------------------------------------------------------------

KNOWN_ASPECTS: tuple[tuple[str, int, int], ...] = (
    ("4:3", 4, 3),
    ("3:4", 3, 4),
    ("3:2", 3, 2),
    ("2:3", 2, 3),
    ("1:1", 1, 1),
)


def aspect_tag(width: int, height: int) -> str:
    """Return a concise aspect-ratio label highlighting standard camera ratios."""
    for name, aw, ah in KNOWN_ASPECTS:
        if width * ah == height * aw:
            return f"{name} exact"
    ratio = width / height
    for name, aw, ah in KNOWN_ASPECTS:
        target = aw / ah
        if abs(ratio - target) / target <= 0.02:
            return f"~{name} ({ratio:.3f})"
    return f"{ratio:.3f}"


def enumerate_dimensions(file_size: int, bits: int) -> list[dict[str, Any]]:
    """Enumerate plausible (W, H) factorizations for an exact raw frame size."""
    if file_size <= 0:
        return []
    if bits == 12:
        if (file_size * 2) % 3 != 0:
            return []
        total_pixels = (file_size * 2) // 3
    elif bits == 16:
        if file_size % 2 != 0:
            return []
        total_pixels = file_size // 2
    elif bits == 8:
        total_pixels = file_size
    else:
        raise ValueError(f"unsupported bit depth {bits}")

    candidates: list[dict[str, Any]] = []
    limit = math.isqrt(total_pixels)
    # Collect pairs (a, b) with a * b == total_pixels; both orientations may have
    # aspect ratio in [1.0, 2.0] and even width.
    pairs: list[tuple[int, int]] = []
    for a in range(2, limit + 1):
        if total_pixels % a == 0:
            b = total_pixels // a
            pairs.append((a, b))
            if a != b:
                pairs.append((b, a))

    for w, h in pairs:
        if w % 2 != 0:
            continue
        ar = max(w, h) / min(w, h)
        if ar > 2.0:
            continue
        exact_std = any(w * ah == h * aw for _, aw, ah in KNOWN_ASPECTS)
        near_std = any(abs((w / h) - (aw / ah)) / (aw / ah) <= 0.02 for _, aw, ah in KNOWN_ASPECTS)
        if w % 32 == 0:
            align_rank = 0
        elif w % 16 == 0:
            align_rank = 1
        elif w % 8 == 0:
            align_rank = 2
        else:
            align_rank = 3
        h_even_rank = 0 if (h % 2 == 0) else 1
        std_rank = 0 if exact_std else (1 if near_std else 2)
        min_dim_rank = 0 if min(w, h) >= 64 else 1
        candidates.append({
            "width": w,
            "height": h,
            "stride": expected_stride(w, bits),
            "aspect": aspect_tag(w, h),
            "w_mod32": (w % 32 == 0),
            "w_mod16": (w % 16 == 0),
            "_sort_key": (align_rank, h_even_rank, std_rank, min_dim_rank, abs(ar - 4 / 3), -w),
        })

    candidates.sort(key=lambda c: c["_sort_key"])
    for c in candidates:
        c.pop("_sort_key", None)
    return candidates


def _phase_stats(vals: array.array, sat_level: int) -> dict[str, Any]:
    n = len(vals)
    if n == 0:
        return {"count": 0, "min": 0, "p01": 0, "median": 0, "mean": 0.0, "p99": 0, "max": 0, "sat": 0}
    s = sorted(vals)
    sat = sum(1 for v in s if v >= sat_level)
    return {
        "count": n,
        "min": s[0],
        "p01": s[(n - 1) * 1 // 100],
        "median": s[n // 2] if n % 2 == 1 else (s[n // 2 - 1] + s[n // 2]) / 2.0,
        "mean": sum(s) / n,
        "p99": s[(n - 1) * 99 // 100],
        "max": s[-1],
        "sat": sat,
    }


def analyze_bayer_frame(pixels: array.array, width: int, height: int, bits: int) -> dict[str, Any]:
    """Compute per-2x2 Bayer phase stats, WB ratios, and optical-black border scan."""
    if width < 2 or height < 2 or width % 2 != 0:
        raise ValueError(f"Bayer analysis requires even width >= 2 and height >= 2, got {width}x{height}")
    sat_level = (1 << bits) - 1

    even_cols = pixels[0::2]
    odd_cols = pixels[1::2]
    hw = width // 2

    p00 = array.array("H")
    p01 = array.array("H")
    p10 = array.array("H")
    p11 = array.array("H")
    even_pairs = height - (height % 2)
    for y in range(0, even_pairs, 2):
        row_e = y * hw
        row_o = (y + 1) * hw
        p00.extend(even_cols[row_e:row_e + hw])
        p01.extend(odd_cols[row_e:row_e + hw])
        p10.extend(even_cols[row_o:row_o + hw])
        p11.extend(odd_cols[row_o:row_o + hw])
    if height % 2 == 1:
        last = (height - 1) * hw
        p00.extend(even_cols[last:last + hw])
        p01.extend(odd_cols[last:last + hw])

    phases = {
        "(0,0)": _phase_stats(p00, sat_level),
        "(0,1)": _phase_stats(p01, sat_level),
        "(1,0)": _phase_stats(p10, sat_level),
        "(1,1)": _phase_stats(p11, sat_level),
    }

    m00 = phases["(0,0)"]["mean"]
    m01 = phases["(0,1)"]["mean"]
    m10 = phases["(1,0)"]["mean"]
    m11 = phases["(1,1)"]["mean"]

    def safe_ratio(num: float, den: float) -> float | None:
        return (num / den) if den > 0 else None

    wb_ratios = {
        "(0,0)/(0,1)": safe_ratio(m00, m01),
        "(1,1)/(0,1)": safe_ratio(m11, m01),
        "(0,1)/(1,0)": safe_ratio(m01, m10),
    }

    # Optical-black border scan: up to 32 px top/bottom/left/right vs center 50%.
    strip = min(32, width // 4, height // 4)
    if strip < 1:
        strip = 1
    top_mean = sum(pixels[0:strip * width]) / (strip * width)
    bot_mean = sum(pixels[(height - strip) * width:height * width]) / (strip * width)

    left_sum = 0
    right_sum = 0
    for y in range(height):
        row_off = y * width
        left_sum += sum(pixels[row_off:row_off + strip])
        right_sum += sum(pixels[row_off + width - strip:row_off + width])
    left_mean = left_sum / (strip * height)
    right_mean = right_sum / (strip * height)

    cy0, cy1 = height // 4, (3 * height) // 4
    cx0, cx1 = width // 4, (3 * width) // 4
    if cy1 <= cy0:
        cy0, cy1 = 0, height
    if cx1 <= cx0:
        cx0, cx1 = 0, width
    center_sum = 0
    for y in range(cy0, cy1):
        row_off = y * width
        center_sum += sum(pixels[row_off + cx0:row_off + cx1])
    center_mean = center_sum / ((cy1 - cy0) * (cx1 - cx0))

    ob_threshold = center_mean * 0.5
    ob_borders = {
        "strip_px": strip,
        "center_mean": center_mean,
        "top_mean": top_mean,
        "bottom_mean": bot_mean,
        "left_mean": left_mean,
        "right_mean": right_mean,
        "detected": {
            "top": center_mean > 0 and top_mean < ob_threshold,
            "bottom": center_mean > 0 and bot_mean < ob_threshold,
            "left": center_mean > 0 and left_mean < ob_threshold,
            "right": center_mean > 0 and right_mean < ob_threshold,
        },
    }

    return {
        "width": width,
        "height": height,
        "bits": bits,
        "sat_level": sat_level,
        "phases": phases,
        "wb_ratios": wb_ratios,
        "ob": ob_borders,
    }


# ---------------------------------------------------------------------------
# TIFF / DNG writer & optional JPEG APP1 EXIF extractor (pure stdlib)
# ---------------------------------------------------------------------------

def _enc_value(typ: int, values: Any) -> tuple[int, bytes]:
    if typ == TYPE_ASCII:
        raw = values.encode("ascii") if isinstance(values, str) else bytes(values)
        if not raw.endswith(b"\x00"):
            raw += b"\x00"
        return len(raw), raw
    if typ in (TYPE_BYTE, TYPE_UNDEFINED):
        raw = bytes(values)
        return len(raw), raw
    if typ == TYPE_SBYTE:
        raw = struct.pack(f"<{len(values)}b", *values)
        return len(values), raw
    if typ == TYPE_SHORT:
        raw = struct.pack(f"<{len(values)}H", *values)
        return len(values), raw
    if typ == TYPE_SSHORT:
        raw = struct.pack(f"<{len(values)}h", *values)
        return len(values), raw
    if typ == TYPE_LONG:
        raw = struct.pack(f"<{len(values)}I", *values)
        return len(values), raw
    if typ == TYPE_SLONG:
        raw = struct.pack(f"<{len(values)}i", *values)
        return len(values), raw
    if typ == TYPE_RATIONAL:
        flat: list[int] = []
        for n, d in values:
            flat.extend((int(n), int(d)))
        raw = struct.pack(f"<{len(flat)}I", *flat)
        return len(values), raw
    if typ == TYPE_SRATIONAL:
        flat_s: list[int] = []
        for n, d in values:
            flat_s.extend((int(n), int(d)))
        raw = struct.pack(f"<{len(flat_s)}i", *flat_s)
        return len(values), raw
    raise ValueError(f"unsupported TIFF field type {typ}")


class _IfdEntry:
    __slots__ = ("tag", "typ", "count", "payload")

    def __init__(self, tag: int, typ: int, values: Any) -> None:
        self.tag = tag
        self.typ = typ
        self.count, self.payload = _enc_value(typ, values)

    @classmethod
    def from_raw(cls, tag: int, typ: int, count: int, payload: bytes) -> "_IfdEntry":
        obj = cls.__new__(cls)
        obj.tag = tag
        obj.typ = typ
        obj.count = count
        obj.payload = payload
        return obj


def _float_to_rational(val: float, max_denom: int = 1_000_000) -> tuple[int, int]:
    if not math.isfinite(val) or val <= 0:
        raise ValueError(f"positive finite rational required, got {val}")
    fr = Fraction(val).limit_denominator(max_denom)
    return fr.numerator, fr.denominator


def _float_to_srational(val: float, scale: int = 1_000_000) -> tuple[int, int]:
    if not math.isfinite(val):
        raise ValueError(f"finite srational required, got {val}")
    return int(round(val * scale)), scale


def _extract_jpeg_exif(jpeg_path: Path) -> tuple[str | None, int | None, list[_IfdEntry]]:
    """Read safe EXIF metadata from a paired JPEG's APP1 segment (pure stdlib)."""
    data = jpeg_path.read_bytes()
    if len(data) < 4 or data[:2] != b"\xFF\xD8":
        raise ValueError(f"{jpeg_path} is not a valid JPEG (missing SOI 0xFFD8)")

    pos = 2
    exif_tiff: bytes | None = None
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            break
        while pos < len(data) and data[pos] == 0xFF:
            pos += 1
        if pos >= len(data):
            break
        marker = data[pos]
        pos += 1
        if marker in (0xD8, 0xD9, 0x00) or (0xD0 <= marker <= 0xD7):
            continue
        if marker == 0xDA:  # SOS: image scan data follows
            break
        if pos + 2 > len(data):
            break
        seg_len = struct.unpack_from(">H", data, pos)[0]
        if seg_len < 2 or pos + seg_len > len(data):
            break
        seg_body = data[pos + 2:pos + seg_len]
        if marker == 0xE1 and seg_body.startswith(b"Exif\x00\x00"):
            exif_tiff = seg_body[6:]
            break
        pos += seg_len

    if exif_tiff is None or len(exif_tiff) < 8:
        raise ValueError(f"{jpeg_path} contains no APP1 Exif segment")

    endian_sig = exif_tiff[:2]
    if endian_sig == b"II":
        end = "<"
    elif endian_sig == b"MM":
        end = ">"
    else:
        raise ValueError(f"{jpeg_path} has invalid EXIF TIFF endianness {endian_sig!r}")
    if struct.unpack_from(end + "H", exif_tiff, 2)[0] != 42:
        raise ValueError(f"{jpeg_path} has invalid EXIF TIFF magic")

    def read_ifd(off: int) -> list[tuple[int, int, int, bytes]]:
        if off + 2 > len(exif_tiff):
            return []
        n = struct.unpack_from(end + "H", exif_tiff, off)[0]
        if off + 2 + 12 * n + 4 > len(exif_tiff):
            return []
        out = []
        for i in range(n):
            p = off + 2 + 12 * i
            tag, typ, cnt = struct.unpack_from(end + "HHI", exif_tiff, p)
            if typ not in TYPE_SIZE:
                continue
            sz = TYPE_SIZE[typ] * cnt
            if sz <= 4:
                val_bytes = exif_tiff[p + 8:p + 8 + sz]
            else:
                voff = struct.unpack_from(end + "I", exif_tiff, p + 8)[0]
                if voff + sz > len(exif_tiff):
                    continue
                val_bytes = exif_tiff[voff:voff + sz]
            out.append((tag, typ, cnt, val_bytes))
        return out

    def reencode_le(typ: int, cnt: int, raw: bytes) -> bytes:
        if end == "<" or TYPE_SIZE[typ] == 1:
            return raw
        if typ in (TYPE_SHORT, TYPE_SSHORT):
            fmt = ("h" if typ == TYPE_SSHORT else "H") * cnt
            return struct.pack("<" + fmt, *struct.unpack(end + fmt, raw))
        if typ in (TYPE_LONG, TYPE_SLONG):
            fmt = ("i" if typ == TYPE_SLONG else "I") * cnt
            return struct.pack("<" + fmt, *struct.unpack(end + fmt, raw))
        if typ in (TYPE_RATIONAL, TYPE_SRATIONAL):
            fmt = ("i" if typ == TYPE_SRATIONAL else "I") * (2 * cnt)
            return struct.pack("<" + fmt, *struct.unpack(end + fmt, raw))
        return raw

    ifd0_off = struct.unpack_from(end + "I", exif_tiff, 4)[0]
    ifd0 = read_ifd(ifd0_off)
    dt_str: str | None = None
    orient: int | None = None
    exif_ifd_off: int | None = None

    for tag, typ, cnt, raw in ifd0:
        if tag == 306 and typ == TYPE_ASCII:
            dt_str = raw.rstrip(b"\x00").decode("ascii", errors="replace")
        elif tag == 274 and typ == TYPE_SHORT and cnt == 1:
            orient = struct.unpack(end + "H", raw)[0]
        elif tag == 34665 and typ in (TYPE_LONG, TYPE_SHORT) and cnt == 1:
            exif_ifd_off = struct.unpack(end + ("I" if typ == TYPE_LONG else "H"), raw)[0]

    sub_entries: list[_IfdEntry] = []
    if exif_ifd_off is not None:
        for tag, typ, cnt, raw in read_ifd(exif_ifd_off):
            if tag in SAFE_EXIF_SUB_TAGS:
                sub_entries.append(_IfdEntry.from_raw(tag, typ, cnt, reencode_le(typ, cnt, raw)))

    return dt_str, orient, sub_entries


def build_dng(
    pixels: array.array,
    width: int,
    height: int,
    *,
    cfa: str = "RGGB",
    black: Sequence[float | int] = (0, 0, 0, 0),
    white: int = 4095,
    active_area: tuple[int, int, int, int] | None = None,
    as_shot_neutral: Sequence[float] = (1.0, 1.0, 1.0),
    color_matrix1: Sequence[float] = PROVISIONAL_SRGB_XYZ_D65_CCM,
    orientation: int = 1,
    datetime_str: str = "1970:01:01 00:00:00",
    exif_entries: Sequence[_IfdEntry] = (),
) -> bytes:
    """Serialize a deterministic, standards-strict uncompressed 16-bit CFA DNG 1.4 buffer."""
    if width <= 0 or height <= 0:
        raise ValueError(f"invalid dimensions {width}x{height}")
    if len(pixels) != width * height:
        raise ValueError(f"pixel buffer length {len(pixels)} != {width * height}")
    cfa_upper = cfa.upper()
    if cfa_upper not in CFA_PATTERNS:
        raise ValueError(f"unsupported CFA {cfa!r}; expected one of {sorted(CFA_PATTERNS)}")
    if len(black) != 4:
        raise ValueError(f"BlackLevel requires 4 values, got {len(black)}")
    if white <= 0 or white > 65535:
        raise ValueError(f"WhiteLevel must be in [1, 65535], got {white}")
    if len(as_shot_neutral) != 3:
        raise ValueError(f"AsShotNeutral requires 3 values, got {len(as_shot_neutral)}")
    if len(color_matrix1) != 9:
        raise ValueError(f"ColorMatrix1 requires 9 values, got {len(color_matrix1)}")
    if not (1 <= orientation <= 8):
        raise ValueError(f"Orientation must be in [1, 8], got {orientation}")

    if active_area is None:
        top, left, bottom, right = 0, 0, height, width
    else:
        top, left, bottom, right = active_area
        if not (0 <= top < bottom <= height and 0 <= left < right <= width):
            raise ValueError(
                f"invalid ActiveArea ({top}, {left}, {bottom}, {right}) for {width}x{height}"
            )

    crop_w = right - left
    crop_h = bottom - top

    black_rationals: list[tuple[int, int]] = []
    for bv in black:
        if isinstance(bv, int) or float(bv).is_integer():
            b_int = int(bv)
            if b_int < 0:
                raise ValueError(f"BlackLevel cannot be negative: {bv}")
            black_rationals.append((b_int, 1))
        else:
            if float(bv) < 0:
                raise ValueError(f"BlackLevel cannot be negative: {bv}")
            fr = Fraction(float(bv)).limit_denominator(10_000)
            black_rationals.append((fr.numerator, fr.denominator))

    neutral_rationals = [_float_to_rational(float(v)) for v in as_shot_neutral]
    ccm_srationals = [_float_to_srational(float(v)) for v in color_matrix1]

    if pixels.typecode != "H":
        raise TypeError("pixels must be array('H')")
    if sys.byteorder != "little":
        strip_arr = array.array("H", pixels)
        strip_arr.byteswap()
        strip_bytes = strip_arr.tobytes()
    else:
        strip_bytes = pixels.tobytes()

    ifd0: list[_IfdEntry] = [
        _IfdEntry(254, TYPE_LONG, [0]),
        _IfdEntry(256, TYPE_LONG, [width]),
        _IfdEntry(257, TYPE_LONG, [height]),
        _IfdEntry(258, TYPE_SHORT, [16]),
        _IfdEntry(259, TYPE_SHORT, [1]),
        _IfdEntry(262, TYPE_SHORT, [32803]),
        _IfdEntry(271, TYPE_ASCII, "FUJIFILM"),
        _IfdEntry(272, TYPE_ASCII, "X-HF1"),
        _IfdEntry(273, TYPE_LONG, [0]),  # StripOffsets patched below
        _IfdEntry(274, TYPE_SHORT, [orientation]),
        _IfdEntry(277, TYPE_SHORT, [1]),
        _IfdEntry(278, TYPE_LONG, [height]),
        _IfdEntry(279, TYPE_LONG, [len(strip_bytes)]),
        _IfdEntry(282, TYPE_RATIONAL, [(72, 1)]),
        _IfdEntry(283, TYPE_RATIONAL, [(72, 1)]),
        _IfdEntry(284, TYPE_SHORT, [1]),
        _IfdEntry(296, TYPE_SHORT, [2]),
        _IfdEntry(305, TYPE_ASCII, "raw12_to_dng.py (xhalf-research)"),
        _IfdEntry(306, TYPE_ASCII, datetime_str),
        _IfdEntry(33421, TYPE_SHORT, [2, 2]),
        _IfdEntry(33422, TYPE_BYTE, CFA_PATTERNS[cfa_upper]),
        _IfdEntry(50706, TYPE_BYTE, [1, 4, 0, 0]),
        _IfdEntry(50707, TYPE_BYTE, [1, 1, 0, 0]),
        _IfdEntry(50708, TYPE_ASCII, "FUJIFILM X-HF1"),
        # Per Adobe DNG 1.4/1.6 Spec §4, CFAPlaneColor (50710) is BYTE (type 1);
        # CFALayout (50711) is SHORT (type 3).
        _IfdEntry(50710, TYPE_BYTE, [0, 1, 2]),
        _IfdEntry(50711, TYPE_SHORT, [1]),
        _IfdEntry(50713, TYPE_SHORT, [2, 2]),
        _IfdEntry(50714, TYPE_RATIONAL, black_rationals),
        _IfdEntry(50717, TYPE_LONG, [white]),
        _IfdEntry(50718, TYPE_RATIONAL, [(1, 1), (1, 1)]),
        _IfdEntry(50719, TYPE_RATIONAL, [(0, 1), (0, 1)]),
        _IfdEntry(50720, TYPE_RATIONAL, [(crop_w, 1), (crop_h, 1)]),
        _IfdEntry(50721, TYPE_SRATIONAL, ccm_srationals),
        _IfdEntry(50728, TYPE_RATIONAL, neutral_rationals),
        _IfdEntry(50730, TYPE_SRATIONAL, [(0, 1)]),
        _IfdEntry(50778, TYPE_SHORT, [21]),  # D65
        _IfdEntry(50829, TYPE_LONG, [top, left, bottom, right]),
    ]

    exif_list = sorted(exif_entries, key=lambda e: e.tag)
    if exif_list:
        ifd0.append(_IfdEntry(34665, TYPE_LONG, [0]))

    ifd0.sort(key=lambda e: e.tag)

    def ifd_size(entries: Sequence[_IfdEntry]) -> int:
        return 2 + 12 * len(entries) + 4

    off_ifd0 = 8
    cursor = off_ifd0 + ifd_size(ifd0)
    off_exif = 0
    if exif_list:
        off_exif = cursor
        cursor += ifd_size(exif_list)

    pool_offsets: dict[tuple[int, int], int] = {}
    for entries in (ifd0, exif_list):
        for e in entries:
            if len(e.payload) > 4:
                cursor = (cursor + 3) & ~3
                pool_offsets[(id(e), e.tag)] = cursor
                cursor += len(e.payload)

    raw_off = (cursor + 3) & ~3
    by_tag0 = {e.tag: e for e in ifd0}
    by_tag0[273].payload = struct.pack("<I", raw_off)
    if exif_list:
        by_tag0[34665].payload = struct.pack("<I", off_exif)

    header = bytearray(raw_off)
    header[0:8] = b"II" + struct.pack("<H", 42) + struct.pack("<I", off_ifd0)

    def write_ifd(off: int, entries: Sequence[_IfdEntry]) -> None:
        struct.pack_into("<H", header, off, len(entries))
        p = off + 2
        for e in entries:
            struct.pack_into("<HHI", header, p, e.tag, e.typ, e.count)
            if len(e.payload) <= 4:
                header[p + 8:p + 8 + len(e.payload)] = e.payload
            else:
                struct.pack_into("<I", header, p + 8, pool_offsets[(id(e), e.tag)])
            p += 12
        struct.pack_into("<I", header, p, 0)

    write_ifd(off_ifd0, ifd0)
    if exif_list:
        write_ifd(off_exif, exif_list)

    for entries in (ifd0, exif_list):
        for e in entries:
            if len(e.payload) > 4:
                o = pool_offsets[(id(e), e.tag)]
                header[o:o + len(e.payload)] = e.payload

    return bytes(header) + strip_bytes


# ---------------------------------------------------------------------------
# Self-contained TIFF/DNG parser for selftest & verification
# ---------------------------------------------------------------------------

def parse_dng(dng_bytes: bytes) -> dict[str, Any]:
    """Parse and strictly validate a little-endian uncompressed CFA DNG."""
    if len(dng_bytes) < 8 or dng_bytes[:2] != b"II" or struct.unpack_from("<H", dng_bytes, 2)[0] != 42:
        raise ValueError("invalid TIFF little-endian header")
    off0 = struct.unpack_from("<I", dng_bytes, 4)[0]

    def read_ifd(off: int) -> tuple[list[dict[str, Any]], int, int]:
        if off < 8 or off + 2 > len(dng_bytes):
            raise ValueError(f"IFD offset {off} out of bounds")
        n = struct.unpack_from("<H", dng_bytes, off)[0]
        end = off + 2 + 12 * n + 4
        if end > len(dng_bytes):
            raise ValueError(f"IFD extent {end} exceeds file size {len(dng_bytes)}")
        entries: list[dict[str, Any]] = []
        for i in range(n):
            p = off + 2 + 12 * i
            tag, typ, cnt = struct.unpack_from("<HHI", dng_bytes, p)
            if typ not in TYPE_SIZE:
                raise ValueError(f"unknown TIFF type {typ} on tag {tag}")
            sz = TYPE_SIZE[typ] * cnt
            if sz <= 4:
                raw = dng_bytes[p + 8:p + 8 + sz]
                voff = None
            else:
                voff = struct.unpack_from("<I", dng_bytes, p + 8)[0]
                if voff + sz > len(dng_bytes):
                    raise ValueError(f"tag {tag} value [{voff}, {voff + sz}) out of bounds")
                raw = dng_bytes[voff:voff + sz]
            entries.append({"tag": tag, "type": typ, "count": cnt, "size": sz, "raw": raw, "off": voff})
        nxt = struct.unpack_from("<I", dng_bytes, off + 2 + 12 * n)[0]
        return entries, nxt, end

    def dec_val(typ: int, raw: bytes) -> Any:
        if typ == TYPE_ASCII:
            return raw.rstrip(b"\x00").decode("ascii", errors="strict")
        if typ in (TYPE_BYTE, TYPE_UNDEFINED):
            return list(raw)
        if typ == TYPE_SHORT:
            return list(struct.unpack(f"<{len(raw) // 2}H", raw))
        if typ == TYPE_LONG:
            return list(struct.unpack(f"<{len(raw) // 4}I", raw))
        if typ == TYPE_SLONG:
            return list(struct.unpack(f"<{len(raw) // 4}i", raw))
        if typ in (TYPE_RATIONAL, TYPE_SRATIONAL):
            ch = "I" if typ == TYPE_RATIONAL else "i"
            vals = struct.unpack(f"<{len(raw) // 4}{ch}", raw)
            return [(vals[i], vals[i + 1]) for i in range(0, len(vals), 2)]
        raise ValueError(f"unsupported decode type {typ}")

    ifd0_raw, next_ifd, end0 = read_ifd(off0)
    tags0 = [e["tag"] for e in ifd0_raw]
    if tags0 != sorted(tags0):
        raise ValueError(f"IFD0 tags not strictly sorted ascending: {tags0}")
    if len(set(tags0)) != len(tags0):
        raise ValueError("duplicate tags in IFD0")

    ifd0: dict[int, dict[str, Any]] = {}
    for e in ifd0_raw:
        ifd0[e["tag"]] = {
            "type": e["type"],
            "count": e["count"],
            "value": dec_val(e["type"], e["raw"]),
            "off": e["off"],
        }

    # Strict DNG 1.4/1.6 type checks
    strict_types = {
        254: TYPE_LONG,
        256: TYPE_LONG,
        257: TYPE_LONG,
        258: TYPE_SHORT,
        259: TYPE_SHORT,
        262: TYPE_SHORT,
        273: TYPE_LONG,
        274: TYPE_SHORT,
        277: TYPE_SHORT,
        278: TYPE_LONG,
        279: TYPE_LONG,
        284: TYPE_SHORT,
        33421: TYPE_SHORT,
        33422: TYPE_BYTE,
        50706: TYPE_BYTE,
        50707: TYPE_BYTE,
        50708: TYPE_ASCII,
        50710: TYPE_BYTE,
        50711: TYPE_SHORT,
        50713: TYPE_SHORT,
        50714: TYPE_RATIONAL,
        50717: TYPE_LONG,
        50718: TYPE_RATIONAL,
        50719: TYPE_RATIONAL,
        50720: TYPE_RATIONAL,
        50721: TYPE_SRATIONAL,
        50728: TYPE_RATIONAL,
        50778: TYPE_SHORT,
        50829: TYPE_LONG,
    }
    for tag, want_type in strict_types.items():
        if tag not in ifd0:
            raise ValueError(f"missing required tag {tag} ({TAG_NAMES.get(tag, tag)})")
        if ifd0[tag]["type"] != want_type:
            raise ValueError(
                f"tag {tag} ({TAG_NAMES.get(tag, tag)}) has type {ifd0[tag]['type']}, expected {want_type}"
            )

    w = ifd0[256]["value"][0]
    h = ifd0[257]["value"][0]
    strip_off = ifd0[273]["value"][0]
    strip_len = ifd0[279]["value"][0]
    if strip_len != w * h * 2:
        raise ValueError(f"StripByteCounts {strip_len} != {w}*{h}*2")
    if strip_off + strip_len != len(dng_bytes):
        raise ValueError(f"strip end {strip_off + strip_len} != EOF {len(dng_bytes)}")

    exif: dict[int, dict[str, Any]] = {}
    if 34665 in ifd0:
        exif_off = ifd0[34665]["value"][0]
        exif_raw, exif_nxt, _ = read_ifd(exif_off)
        etags = [e["tag"] for e in exif_raw]
        if etags != sorted(etags):
            raise ValueError("ExifIFD tags not sorted")
        if exif_nxt != 0:
            raise ValueError("ExifIFD next_ifd must be 0")
        for e in exif_raw:
            exif[e["tag"]] = {"type": e["type"], "count": e["count"], "value": dec_val(e["type"], e["raw"])}

    strip_pixels = array.array("H")
    strip_pixels.frombytes(dng_bytes[strip_off:strip_off + strip_len])
    if sys.byteorder != "little":
        strip_pixels.byteswap()

    return {
        "ifd0": ifd0,
        "exif": exif,
        "next_ifd": next_ifd,
        "ifd0_end": end0,
        "strip_off": strip_off,
        "strip_len": strip_len,
        "pixels": strip_pixels,
    }


# ---------------------------------------------------------------------------
# CLI subcommands
# ---------------------------------------------------------------------------

def _parse_num_list(text: str, count: int, cast: Any, name: str) -> list[Any]:
    parts = [p.strip() for p in text.split(",")]
    if len(parts) != count:
        raise ValueError(f"--{name} expects {count} comma-separated values, got {len(parts)}")
    return [cast(p) for p in parts]


def cmd_inspect(args: argparse.Namespace) -> int:
    in_path = Path(args.raw_file)
    if not in_path.is_file():
        print(f"ERROR: input file not found: {in_path}", file=sys.stderr)
        return 1

    raw = in_path.read_bytes()
    fsize = len(raw)
    print(f"File: {in_path}")
    print(f"Size: {fsize} bytes ({fsize:,} B), SHA-256: {hashlib.sha256(raw).hexdigest()}")

    if (args.width is None) != (args.height is None):
        print("ERROR: --width and --height must be specified together", file=sys.stderr)
        return 1

    width = args.width
    height = args.height

    if width is None:
        cands = enumerate_dimensions(fsize, args.bits)
        if not cands:
            print(
                f"No plausible even-width (W, H) factorizations found for {fsize} bytes at --bits {args.bits}.",
                file=sys.stderr,
            )
            return 1
        print(f"Plausible (W, H) candidates for {args.bits}-bit (aspect in [1.0, 2.0], W even):")
        for idx, c in enumerate(cands[:15], 1):
            flags = []
            if c["w_mod32"]:
                flags.append("W%32==0")
            elif c["w_mod16"]:
                flags.append("W%16==0")
            print(
                f"  {idx:2d}. {c['width']}x{c['height']}  stride={c['stride']}  "
                f"aspect={c['aspect']}" + (f"  [{', '.join(flags)}]" if flags else "")
            )
        if len(cands) > 15:
            print(f"  ... ({len(cands) - 15} more candidates omitted)")

        if not args.auto:
            return 0
        width = cands[0]["width"]
        height = cands[0]["height"]
        print(f"--auto selected top candidate: {width}x{height}")

    try:
        pixels = unpack_raw(raw, width, height, args.bits)
        report = analyze_bayer_frame(pixels, width, height, args.bits)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(f"Unpacked {width}x{height} ({width * height:,} px) @ {args.bits}-bit (sat >= {report['sat_level']}):")
    print("  Phase   min    p01    median      mean    p99    max       sat")
    for label in ("(0,0)", "(0,1)", "(1,0)", "(1,1)"):
        st = report["phases"][label]
        print(
            f"  {label}  {st['min']:5d}  {st['p01']:5d}  {st['median']:8.1f}  "
            f"{st['mean']:8.2f}  {st['p99']:5d}  {st['max']:5d}  {st['sat']:8d}"
        )

    wb = report["wb_ratios"]
    r_00_01 = f"{wb['(0,0)/(0,1)']:.4f}" if wb["(0,0)/(0,1)"] is not None else "n/a"
    r_11_01 = f"{wb['(1,1)/(0,1)']:.4f}" if wb["(1,1)/(0,1)"] is not None else "n/a"
    r_01_10 = f"{wb['(0,1)/(1,0)']:.4f}" if wb["(0,1)/(1,0)"] is not None else "n/a"
    print(f"  WB ratios: (0,0)/(0,1)={r_00_01}  (1,1)/(0,1)={r_11_01}  (0,1)/(1,0)={r_01_10}")

    ob = report["ob"]
    det = [k for k, v in ob["detected"].items() if v]
    print(
        f"  OB border scan ({ob['strip_px']} px strips vs center 50% mean={ob['center_mean']:.2f}): "
        f"top={ob['top_mean']:.2f} bottom={ob['bottom_mean']:.2f} "
        f"left={ob['left_mean']:.2f} right={ob['right_mean']:.2f} "
        f"-> {'OB detected on ' + ','.join(det) if det else 'no dark OB border detected'}"
    )
    return 0


def cmd_convert(args: argparse.Namespace) -> int:
    in_path = Path(args.raw_file)
    out_path = Path(args.out)

    if not in_path.is_file():
        print(f"ERROR: input file not found: {in_path}", file=sys.stderr)
        return 1
    if out_path.exists() and not args.force:
        print(f"ERROR: output already exists (pass --force to overwrite): {out_path}", file=sys.stderr)
        return 1

    cfa = args.cfa.upper()
    if cfa not in CFA_PATTERNS:
        print(f"ERROR: unsupported --cfa {args.cfa!r}", file=sys.stderr)
        return 1

    try:
        raw = in_path.read_bytes()
        pixels = unpack_raw(raw, args.width, args.height, args.bits, shift4=args.shift4)

        if args.white is not None:
            white = args.white
        elif args.bits == 12:
            white = (4095 << 4) if args.shift4 else 4095
        elif args.bits == 16:
            white = 65535
        else:
            white = 255

        black = _parse_num_list(args.black, 4, float, "black") if args.black else [0, 0, 0, 0]
        neutral = _parse_num_list(args.neutral, 3, float, "neutral") if args.neutral else [1.0, 1.0, 1.0]
        ccm = _parse_num_list(args.ccm, 9, float, "ccm") if args.ccm else list(PROVISIONAL_SRGB_XYZ_D65_CCM)
        active = tuple(_parse_num_list(args.active, 4, int, "active")) if args.active else None

        dt_str = args.datetime or "1970:01:01 00:00:00"
        orient = args.orientation
        exif_entries: list[_IfdEntry] = []
        if args.exif_from:
            jpg_dt, jpg_orient, exif_entries = _extract_jpeg_exif(Path(args.exif_from))
            if args.datetime is None and jpg_dt:
                dt_str = jpg_dt
            if args.orientation is None and jpg_orient is not None and 1 <= jpg_orient <= 8:
                orient = jpg_orient
        if orient is None:
            orient = 1

        dng_bytes = build_dng(
            pixels,
            args.width,
            args.height,
            cfa=cfa,
            black=black,
            white=white,
            active_area=active,
            as_shot_neutral=neutral,
            color_matrix1=ccm,
            orientation=orient,
            datetime_str=dt_str,
            exif_entries=exif_entries,
        )
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(dng_bytes)
    sha = hashlib.sha256(dng_bytes).hexdigest()
    print(f"Wrote {out_path} ({len(dng_bytes):,} bytes, SHA-256 {sha})")
    print(
        f"  dims={args.width}x{args.height} bits={args.bits} shift4={args.shift4} "
        f"cfa={cfa} white={white} orientation={orient} black={black} neutral={neutral}"
    )
    return 0


def cmd_selftest(_args: argparse.Namespace) -> int:
    rng = random.Random(507)
    w, h = 64, 48
    src_pix = array.array("H", (rng.randrange(0, 4096) for _ in range(w * h)))

    # 1. 12-bit pack -> unpack round-trip
    packed = pack_raw12(src_pix, w, h)
    if len(packed) != (3 * w // 2) * h:
        print("FAIL: packed length mismatch")
        return 1
    unpacked = unpack_raw12(packed, w, h)
    if unpacked != src_pix:
        print("FAIL: 12-bit pack/unpack round-trip mismatch")
        return 1

    # 2. Shift4 check
    unpacked_s4 = unpack_raw12(packed, w, h, shift4=True)
    if any(b != (a << 4) for a, b in zip(src_pix, unpacked_s4)):
        print("FAIL: shift4 mismatch")
        return 1

    # 3. Full DNG write + re-parse inside TemporaryDirectory
    with tempfile.TemporaryDirectory(prefix="t507_selftest_") as td:
        td_path = Path(td)
        raw_path = td_path / "test.RAW"
        dng_path = td_path / "test.dng"
        raw_path.write_bytes(packed)

        ns = argparse.Namespace(
            raw_file=str(raw_path),
            out=str(dng_path),
            width=w,
            height=h,
            bits=12,
            cfa="RGGB",
            black="64,64,64,64",
            white=4095,
            shift4=False,
            active=None,
            neutral="1.8,1.0,1.5",
            ccm=None,
            orientation=6,
            exif_from=None,
            datetime=None,
            force=False,
        )
        rc = cmd_convert(ns)
        if rc != 0:
            print("FAIL: convert returned non-zero in selftest")
            return 1

        parsed = parse_dng(dng_path.read_bytes())
        if parsed["pixels"] != src_pix:
            print("FAIL: DNG strip pixels do not match source")
            return 1
        if parsed["ifd0"][274]["value"] != [6]:
            print("FAIL: Orientation tag mismatch")
            return 1
        if parsed["ifd0"][50710]["type"] != TYPE_BYTE or parsed["ifd0"][50829]["type"] != TYPE_LONG:
            print("FAIL: strict DNG tag type mismatch")
            return 1

    print(f"PASS selftest: 12-bit round-trip + shift4 + DNG write/parse ({w}x{h}={w * h} px)")
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Fujifilm X half (X-HF1) raw (.RAW) inspector and DNG 1.4 converter."
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_ins = sub.add_parser("inspect", help="Inspect raw file dimensions, Bayer phases, WB ratios, and OB borders.")
    p_ins.add_argument("raw_file", help="Path to input .RAW file (read-only)")
    p_ins.add_argument("--bits", type=int, choices=(8, 12, 16), default=12, help="Bit depth (default: 12)")
    p_ins.add_argument("--width", type=int, default=None, help="Image width in pixels")
    p_ins.add_argument("--height", type=int, default=None, help="Image height in pixels")
    p_ins.add_argument(
        "--auto",
        action="store_true",
        help="When --width/--height are omitted, unpack and inspect the top-ranked candidate.",
    )
    p_ins.set_defaults(func=cmd_inspect)

    p_conv = sub.add_parser("convert", help="Convert a .RAW file to an uncompressed 16-bit CFA DNG.")
    p_conv.add_argument("raw_file", help="Path to input .RAW file (read-only)")
    p_conv.add_argument("-o", "--out", required=True, help="Output .dng path")
    p_conv.add_argument("--width", type=int, required=True, help="Image width in pixels")
    p_conv.add_argument("--height", type=int, required=True, help="Image height in pixels")
    p_conv.add_argument("--bits", type=int, choices=(8, 12, 16), default=12, help="Bit depth (default: 12)")
    p_conv.add_argument("--cfa", default="RGGB", help="2x2 CFA pattern: RGGB, GRBG, GBRG, or BGGR (default: RGGB)")
    p_conv.add_argument("--black", default=None, help="4 comma-separated black levels (default: 0,0,0,0)")
    p_conv.add_argument("--white", type=int, default=None, help="WhiteLevel (default: 4095/65520 for 12b, 65535 for 16b, 255 for 8b)")
    p_conv.add_argument("--shift4", action="store_true", help="Shift 12-bit samples left by 4 bits (sets default WhiteLevel=65520)")
    p_conv.add_argument("--active", default=None, help="ActiveArea top,left,bottom,right (default: 0,0,H,W)")
    p_conv.add_argument("--neutral", default=None, help="AsShotNeutral r,g,b (default: 1,1,1)")
    p_conv.add_argument("--ccm", default=None, help="ColorMatrix1 9 comma-separated floats (provisional sRGB/XYZ D65 default)")
    p_conv.add_argument("--orientation", type=int, default=None, help="TIFF Orientation 1..8 (default: 1, or from --exif-from)")
    p_conv.add_argument("--exif-from", default=None, help="Optional paired JPEG to copy safe EXIF metadata from")
    p_conv.add_argument("--datetime", default=None, help="Override DateTime ASCII string (YYYY:MM:DD HH:MM:SS)")
    p_conv.add_argument("--force", action="store_true", help="Allow overwriting an existing output file")
    p_conv.set_defaults(func=cmd_convert)

    p_st = sub.add_parser("selftest", help="Run built-in round-trip and DNG self-parse checks in a temp dir.")
    p_st.set_defaults(func=cmd_selftest)

    return ap


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
