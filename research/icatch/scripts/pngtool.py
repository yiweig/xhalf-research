#!/usr/bin/env python3
"""
Pure-stdlib PNG read/write + enhancement, for reading laser markings off
FCC internal-photo crops without PIL/ImageMagick (both absent here).

Supports the subset sips emits: 8-bit, non-interlaced, colour type 0 (gray),
2 (RGB), 6 (RGBA), optional tRNS ignored.

Subcommands:
  crop   in.png out.png x y w h
  level  in.png out.png [black=0] [white=255] [gamma=1.0]   (per-channel autolevel if -1)
  gray   in.png out.png
  scale  in.png out.png factor        (bilinear)
  sharpen in.png out.png amount        (unsharp mask, 3x3)
  info   in.png
"""
import struct
import sys
import zlib

PNG_SIG = b"\x89PNG\r\n\x1a\n"


def read_png(path):
    with open(path, "rb") as fh:
        data = fh.read()
    assert data[:8] == PNG_SIG, "not a PNG"
    i = 8
    idat = b""
    w = h = bitdepth = ctype = None
    while i < len(data):
        ln = struct.unpack(">I", data[i:i + 4])[0]
        typ = data[i + 4:i + 8]
        chunk = data[i + 8:i + 8 + ln]
        if typ == b"IHDR":
            w, h, bitdepth, ctype, comp, filt, inter = struct.unpack(">IIBBBBB", chunk)
            assert bitdepth == 8, "only 8-bit supported"
            assert inter == 0, "interlaced not supported"
        elif typ == b"IDAT":
            idat += chunk
        elif typ == b"IEND":
            break
        i += 12 + ln
    raw = zlib.decompress(idat)
    nch = {0: 1, 2: 3, 4: 2, 6: 4}[ctype]
    stride = w * nch
    out = bytearray(h * stride)
    prev = bytearray(stride)
    pos = 0
    for y in range(h):
        f = raw[pos]
        pos += 1
        line = bytearray(raw[pos:pos + stride])
        pos += stride
        if f == 1:
            for x in range(nch, stride):
                line[x] = (line[x] + line[x - nch]) & 0xFF
        elif f == 2:
            for x in range(stride):
                line[x] = (line[x] + prev[x]) & 0xFF
        elif f == 3:
            for x in range(stride):
                a = line[x - nch] if x >= nch else 0
                line[x] = (line[x] + ((a + prev[x]) >> 1)) & 0xFF
        elif f == 4:
            for x in range(stride):
                a = line[x - nch] if x >= nch else 0
                b = prev[x]
                c = prev[x - nch] if x >= nch else 0
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pr = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                line[x] = (line[x] + pr) & 0xFF
        out[y * stride:(y + 1) * stride] = line
        prev = line
    return w, h, nch, out


def write_png(path, w, h, nch, pixels):
    ctype = {1: 0, 2: 4, 3: 2, 4: 6}[nch]
    stride = w * nch
    raw = bytearray()
    for y in range(h):
        raw.append(0)
        raw.extend(pixels[y * stride:(y + 1) * stride])

    def chunk(typ, payload):
        return (struct.pack(">I", len(payload)) + typ + payload
                + struct.pack(">I", zlib.crc32(typ + payload) & 0xFFFFFFFF))

    with open(path, "wb") as fh:
        fh.write(PNG_SIG)
        fh.write(chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, ctype, 0, 0, 0)))
        fh.write(chunk(b"IDAT", zlib.compress(bytes(raw), 9)))
        fh.write(chunk(b"IEND", b""))


def cmd_info(path):
    w, h, nch, px = read_png(path)
    print("%s: %dx%d nch=%d" % (path, w, h, nch))


def cmd_crop(src, dst, x, y, w, h):
    W, H, nch, px = read_png(src)
    x, y, w, h = int(x), int(y), int(w), int(h)
    w = min(w, W - x)
    h = min(h, H - y)
    out = bytearray(w * h * nch)
    for yy in range(h):
        s = ((y + yy) * W + x) * nch
        out[yy * w * nch:(yy + 1) * w * nch] = px[s:s + w * nch]
    write_png(dst, w, h, nch, out)
    print("crop %dx%d -> %s" % (w, h, dst))


def cmd_gray(src, dst):
    W, H, nch, px = read_png(src)
    out = bytearray(W * H)
    for i in range(W * H):
        if nch >= 3:
            r, g, b = px[i * nch], px[i * nch + 1], px[i * nch + 2]
            out[i] = (r * 299 + g * 587 + b * 114) // 1000
        else:
            out[i] = px[i * nch]
    write_png(dst, W, H, 1, out)
    print("gray -> %s" % dst)


def cmd_level(src, dst, black="0", white="255", gamma="1.0"):
    W, H, nch, px = read_png(src)
    black, white, gamma = float(black), float(white), float(gamma)
    if black < 0:  # autolevel: 0.5th / 99.5th percentile per channel of luma
        vals = sorted(px[i] for i in range(0, len(px), max(1, nch)))
        n = len(vals)
        black = vals[int(n * 0.005)]
        white = vals[min(n - 1, int(n * 0.995))]
        if white <= black:
            black, white = vals[0], vals[-1]
        print("autolevel black=%d white=%d" % (black, white))
    lut = []
    for v in range(256):
        t = (v - black) / max(1e-6, (white - black))
        t = 0.0 if t < 0 else (1.0 if t > 1 else t)
        lut.append(int(round(255 * (t ** (1.0 / gamma)))))
    out = bytearray(len(px))
    for i, v in enumerate(px):
        out[i] = lut[v]
    write_png(dst, W, H, nch, out)
    print("level -> %s" % dst)


def cmd_scale(src, dst, factor):
    W, H, nch, px = read_png(src)
    f = float(factor)
    NW, NH = int(W * f), int(H * f)

    def sample(x, y):
        x = max(0.0, min(W - 1.001, x))
        y = max(0.0, min(H - 1.001, y))
        x0, y0 = int(x), int(y)
        dx, dy = x - x0, y - y0
        x1, y1 = min(W - 1, x0 + 1), min(H - 1, y0 + 1)
        outv = []
        for c in range(nch):
            p00 = px[(y0 * W + x0) * nch + c]
            p10 = px[(y0 * W + x1) * nch + c]
            p01 = px[(y1 * W + x0) * nch + c]
            p11 = px[(y1 * W + x1) * nch + c]
            outv.append(int(round((p00 * (1 - dx) + p10 * dx) * (1 - dy)
                                  + (p01 * (1 - dx) + p11 * dx) * dy)))
        return outv

    out = bytearray(NW * NH * nch)
    for yy in range(NH):
        sy = (yy + 0.5) / f - 0.5
        for xx in range(NW):
            sx = (xx + 0.5) / f - 0.5
            v = sample(sx, sy)
            o = (yy * NW + xx) * nch
            for c in range(nch):
                out[o + c] = v[c]
    write_png(dst, NW, NH, nch, out)
    print("scale %dx -> %dx%d -> %s" % (f, NW, NH, dst))


def cmd_sharpen(src, dst, amount="1.0"):
    W, H, nch, px = read_png(src)
    a = float(amount)
    out = bytearray(px)
    for y in range(1, H - 1):
        for x in range(1, W - 1):
            for c in range(nch):
                i = (y * W + x) * nch + c
                s = (px[((y - 1) * W + x) * nch + c] + px[((y + 1) * W + x) * nch + c]
                     + px[(y * W + x - 1) * nch + c] + px[(y * W + x + 1) * nch + c])
                v = px[i] + a * (px[i] - s / 4.0)
                out[i] = 0 if v < 0 else (255 if v > 255 else int(v))
    write_png(dst, W, H, nch, out)
    print("sharpen -> %s" % dst)


def cmd_rot(src, dst, deg):
    W, H, nch, px = read_png(src)
    d = int(deg) % 360
    if d == 0:
        write_png(dst, W, H, nch, px)
        return
    for c in range(nch):
        pass
    if d == 180:
        out = bytearray(len(px))
        for i in range(W * H):
            j = W * H - 1 - i
            out[i * nch:(i + 1) * nch] = px[j * nch:(j + 1) * nch]
        write_png(dst, W, H, nch, out)
        print("rot180 -> %s" % dst)
        return
    NW, NH = (H, W)
    out = bytearray(len(px))
    for y in range(H):
        for x in range(W):
            if d == 90:      # clockwise: dst(x,y) = src(y, H-1-x)
                dx, dy = H - 1 - y, x
            else:            # 270 clockwise
                dx, dy = y, W - 1 - x
            si = (y * W + x) * nch
            di = (dy * NW + dx) * nch
            out[di:di + nch] = px[si:si + nch]
    write_png(dst, NW, NH, nch, out)
    print("rot%d -> %s (%dx%d)" % (d, dst, NW, NH))


if __name__ == "__main__":
    cmd = sys.argv[1]
    {"info": cmd_info, "crop": cmd_crop, "gray": cmd_gray, "rot": cmd_rot,
     "level": cmd_level, "scale": cmd_scale, "sharpen": cmd_sharpen}[cmd](*sys.argv[2:])
