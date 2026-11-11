#!/usr/bin/env python3
"""
Measure dimensions in a PNG using only the Python stdlib.

Motivation: PIL / numpy / poppler are not installed, and package size must be
measured from the picture rather than guessed. This decodes an 8-bit
non-interlaced PNG (what `sips -s format png` emits) and provides:

  grid  <png> <row> [<col>]  detect the cutting-mat grid pitch in px/cm
                             (row = y to scan horizontally,
                              col = x to scan vertically, default mid-image)
  dark  <png> <row>          print dark-pixel runs along scanline y=row
  darkv <png> <col>          print dark-pixel runs along column x=col
  at    <png> <x> <y>        print the RGB value of one pixel

Coordinates are PNG pixel coordinates, origin top-left.
"Dark" means luminance below --thresh (default 60 on 0-255).

Usage examples:
  python3 measure.py grid  research/icatch/pages/p2-p05-f1.png 200
  python3 measure.py dark  research/icatch/pages/p2-p05-f1.png 500
  python3 measure.py box   research/icatch/pages/p2-p05-f1.png 300 420 620 740
"""
import struct
import sys
import zlib


def load_png(path):
    with open(path, "rb") as fh:
        data = fh.read()
    assert data[:8] == b"\x89PNG\r\n\x1a\n", "not a PNG"
    pos = 8
    idat = b""
    w = h = bitdepth = colortype = interlace = None
    while pos < len(data):
        ln = struct.unpack(">I", data[pos:pos + 4])[0]
        typ = data[pos + 4:pos + 8]
        body = data[pos + 8:pos + 8 + ln]
        pos += 12 + ln
        if typ == b"IHDR":
            w, h, bitdepth, colortype, _, _, interlace = struct.unpack(">IIBBBBB", body)
        elif typ == b"IDAT":
            idat += body
        elif typ == b"IEND":
            break
    assert bitdepth == 8, "only 8-bit PNGs supported (got %s)" % bitdepth
    assert interlace == 0, "interlaced PNG not supported"
    nch = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[colortype]
    raw = zlib.decompress(idat)
    stride = w * nch
    out = bytearray(stride * h)
    prev = bytearray(stride)
    p = 0
    for y in range(h):
        ft = raw[p]
        p += 1
        line = bytearray(raw[p:p + stride])
        p += stride
        if ft == 1:      # Sub
            for i in range(nch, stride):
                line[i] = (line[i] + line[i - nch]) & 0xFF
        elif ft == 2:    # Up
            for i in range(stride):
                line[i] = (line[i] + prev[i]) & 0xFF
        elif ft == 3:    # Average
            for i in range(stride):
                a = line[i - nch] if i >= nch else 0
                line[i] = (line[i] + ((a + prev[i]) >> 1)) & 0xFF
        elif ft == 4:    # Paeth
            for i in range(stride):
                a = line[i - nch] if i >= nch else 0
                b = prev[i]
                c = prev[i - nch] if i >= nch else 0
                pa, pb, pc = abs(b - c), abs(a - c), abs(a + b - 2 * c)
                pr = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                line[i] = (line[i] + pr) & 0xFF
        out[y * stride:(y + 1) * stride] = line
        prev = line
    return w, h, nch, out


def lum(px):
    return 0.299 * px[0] + 0.587 * px[1] + 0.114 * px[2]


def get(w, h, nch, buf, x, y):
    i = (y * w + x) * nch
    if nch >= 3:
        return buf[i], buf[i + 1], buf[i + 2]
    return buf[i], buf[i], buf[i]


def runs(vals, pred):
    """Return [(start, end_exclusive)] of contiguous True runs."""
    out, s = [], None
    for i, v in enumerate(vals):
        if pred(v):
            if s is None:
                s = i
        else:
            if s is not None:
                out.append((s, i))
                s = None
    if s is not None:
        out.append((s, len(vals)))
    return out


def cmd_grid(path, row=None, col=None):
    w, h, nch, buf = load_png(path)
    row = int(row) if row is not None else h // 2
    col = int(col) if col is not None else w // 2
    # The mat grid lines are brighter than the mat background.
    vals = [lum(get(w, h, nch, buf, x, row)) for x in range(w)]
    med = sorted(vals)[len(vals) // 2]
    peaks = [i for i in range(1, len(vals) - 1)
             if vals[i] > med + 18 and vals[i] >= vals[i - 1] and vals[i] >= vals[i + 1]]
    print("image %dx%d   scanline row=%d   median luminance %.1f" % (w, h, row, med))
    print("vertical grid-line x candidates: %s" % peaks)
    if len(peaks) > 1:
        d = [peaks[i + 1] - peaks[i] for i in range(len(peaks) - 1)]
        d.sort()
        print("median spacing px: %d   (=> %.3f px per cm if 1 cm squares)"
              % (d[len(d) // 2], float(d[len(d) // 2])))


def cmd_runs(path, idx, axis, thresh=60.0):
    w, h, nch, buf = load_png(path)
    thresh = float(thresh)
    if axis == "row":
        y = int(idx)
        vals = [lum(get(w, h, nch, buf, x, y)) for x in range(w)]
    else:
        x = int(idx)
        vals = [lum(get(w, h, nch, buf, x, y)) for y in range(h)]
    rr = runs(vals, lambda v: v < thresh)
    rr = [r for r in rr if r[1] - r[0] >= 4]
    print("image %dx%d  %s=%s  threshold=%.0f" % (w, h, axis, idx, thresh))
    for a, b in rr:
        print("  dark run [%d, %d)  length %d px" % (a, b, b - a))


def cmd_at(path, x, y):
    w, h, nch, buf = load_png(path)
    print(get(w, h, nch, buf, int(x), int(y)))


def write_png(path, w, h, nch, buf, rects=()):
    """Write an 8-bit RGB PNG (filter 0). Optionally draw 3-px red rectangles."""
    rows = []
    rectset = set()
    for (x0, y0, x1, y1) in rects:
        for x in range(max(0, x0), min(w, x1)):
            for y in (y0, y0 + 1, y0 + 2, y1 - 1, y1 - 2, y1 - 3):
                if 0 <= y < h:
                    rectset.add((x, y))
        for y in range(max(0, y0), min(h, y1)):
            for x in (x0, x0 + 1, x0 + 2, x1 - 1, x1 - 2, x1 - 3):
                if 0 <= x < w:
                    rectset.add((x, y))
    for y in range(h):
        row = bytearray(b"\x00")
        for x in range(w):
            if (x, y) in rectset:
                row += b"\xff\x00\x00"
            else:
                i = (y * w + x) * nch
                if nch >= 3:
                    row += bytes(buf[i:i + 3])
                else:
                    row += bytes([buf[i]] * 3)
        rows.append(bytes(row))
    raw = b"".join(rows)

    def chunk(typ, body):
        return (struct.pack(">I", len(body)) + typ + body
                + struct.pack(">I", zlib.crc32(typ + body) & 0xFFFFFFFF))
    out = b"\x89PNG\r\n\x1a\n"
    out += chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
    out += chunk(b"IDAT", zlib.compress(raw, 6))
    out += chunk(b"IEND", b"")
    with open(path, "wb") as fh:
        fh.write(out)


def cmd_crop(src, out, x0, y0, x1, y1, *numbers):
    w, h, nch, buf = load_png(src)
    x0, y0, x1, y1 = int(x0), int(y0), int(x1), int(y1)
    sub = bytearray()
    for y in range(y0, y1):
        sub += buf[(y * w + x0) * nch:(y * w + x1) * nch]
    nums = [int(v) for v in numbers]
    rr = []
    for i in range(0, len(nums) - 3, 4):
        a, b, c, d = nums[i:i + 4]
        rr.append((a - x0, b - y0, c - x0, d - y0))
    write_png(out, x1 - x0, y1 - y0, nch, sub, rr)
    write_png(out, x1 - x0, y1 - y0, nch, sub, rr)
    print("wrote %s  (%dx%d) from %s [%d,%d)" % (out, x1 - x0, y1 - y0, src, x0, y0))


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "crop":
        cmd_crop(*sys.argv[2:])
    elif cmd == "grid":
        cmd_grid(*sys.argv[2:])
    elif cmd == "dark":
        cmd_runs(sys.argv[2], sys.argv[3], "row", *sys.argv[4:])
    elif cmd == "darkv":
        cmd_runs(sys.argv[2], sys.argv[3], "col", *sys.argv[4:])
    elif cmd == "at":
        cmd_at(*sys.argv[2:5])
    else:
        print(__doc__)
        sys.exit(2)
