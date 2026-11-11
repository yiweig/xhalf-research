#!/usr/bin/env python3
"""
Rebuild one photo figure from the strip-tiled FCC internal-photo PDFs, then
rasterise it 1:1 with macOS `sips` (the only PDF rasteriser present).

Why this shape: each FCC page draws its two photographs as stacks of many
small DCTDecode (JPEG) strips. No poppler / PyMuPDF / PIL exists here, so we
write a throwaway PDF whose MediaBox is sized in *pixels* (1 pt == 1 px at the
72 dpi that sips uses), re-place the same JPEG strips at coordinates scaled by
the same factor, and let ImageIO composite them.

Usage:
  python3 mkfig.py <src.pdf> <pageno> <figure_index 0|1> <out.png>

Outputs the PNG plus a sidecar .json with the exact page geometry so every crop
can be mapped back to PDF coordinates.
"""
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, __file__.rsplit("/", 1)[0])
from pdfimg import (load, find_objects, get_obj, page_objects, stream_of,
                    image_info, xobjects_of, page_resources)  # noqa: E402

CM_BLOCK = re.compile(
    rb"q\s+([-\d.]+)\s+([-\d.]+)\s+([-\d.]+)\s+([-\d.]+)\s+([-\d.]+)\s+([-\d.]+)\s+cm\s*/(\w+)\s+Do\s*Q",
    re.S)


def figures_of(data, objs, pnum):
    """Return list of figures; each is a list of dicts (name,objnum,a,d,e,f,pixels)."""
    body = get_obj(data, objs, pnum)
    m = re.search(rb"/Contents\s+(\d+)\s+\d+\s+R", body)
    cbody = get_obj(data, objs, int(m.group(1)))
    cd, craw = stream_of(cbody)
    from pdfimg import decode_stream
    dec, _ = decode_stream(cd, craw)
    res = page_resources(data, objs, body)
    xs = dict(xobjects_of(data, objs, res))

    strips = []
    for bm in CM_BLOCK.finditer(dec):
        a, b, c, d, e, f = [float(bm.group(k)) for k in range(1, 7)]
        name = bm.group(7).decode()
        if name == "Im1":
            continue
        onum = xs.get(name)
        ii = image_info(data, objs, onum) if onum else None
        strips.append(dict(name=name, obj=onum, a=a, d=d, e=e, f=f,
                           w=ii["w"] if ii else None, h=ii["h"] if ii else None))
    # group into figures by vertical gaps
    strips.sort(key=lambda s: -(s["f"]))
    figs, cur = [], []
    prev_bottom = None
    for s in strips:
        top = s["f"] + s["d"]
        if prev_bottom is not None and prev_bottom - top > 30:
            figs.append(cur)
            cur = []
        cur.append(s)
        prev_bottom = s["f"]
    if cur:
        figs.append(cur)
    return figs


def obj_bytes(dict_extra, stream):
    return dict_extra, stream


def build_pdf(out_pdf, fig, scale, crop=None):
    """Emit a single-page PDF with the strips of `fig` placed at native pixels.

    crop = (x, y, w, h) in source page points; the MediaBox becomes that window
    so the render is a cropped sub-image at the same 1 pt == 1 px mapping.
    """
    xs = [s["e"] for s in fig]
    ys = [s["f"] for s in fig]
    x0, y0 = min(xs), min(ys)
    x1 = max(s["e"] + s["a"] for s in fig)
    y1 = max(s["f"] + s["d"] for s in fig)
    if crop:
        cx, cy, cw, ch = crop
        x0, y0, W, H = cx, cy, cw * scale, ch * scale
    else:
        W = (x1 - x0) * scale
        H = (y1 - y0) * scale

    objs = []          # list of bytes bodies (1-based index = position+1)
    # 1 catalog, 2 pages, 3 page, 4 content, then per-strip image object
    objs.append(None)  # placeholder index 0 -> obj 1
    objs.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    objs.append(b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
    page_obj = 3
    content_obj = 4
    first_img = 5
    n = len(fig)
    kids_xobj = b" ".join(b"/Im%d %d 0 R" % (i, first_img + i) for i in range(n))
    objs.append(("PAGE", W, H, content_obj, kids_xobj))
    # content stream: q a 0 0 d e f cm /ImN Do Q  per strip
    ops = []
    for i, s in enumerate(fig):
        a = s["a"] * scale
        d = s["d"] * scale
        e = (s["e"] - x0) * scale
        f = (s["f"] - y0) * scale
        ops.append("q %.4f 0 0 %.4f %.4f %.4f cm /Im%d Do Q" % (a, d, e, f, i))
    content = ("\n".join(ops) + "\n").encode("latin-1")

    # write out
    out = bytearray(b"%PDF-1.4\n")
    offsets = {}

    def add(num, header, stream=None):
        offsets[num] = len(out)
        out.extend(b"%d 0 obj\n" % num)
        out.extend(header)
        if stream is not None:
            out.extend(b"\nstream\n")
            out.extend(stream)
            out.extend(b"\nendstream")
        out.extend(b"\nendobj\n")

    add(1, b"<< /Type /Catalog /Pages 2 0 R >>")
    add(2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
    add(3, b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.3f %.3f] /Resources << /XObject << %s >> >> /Contents 4 0 R >>" % (W, H, kids_xobj))
    add(4, b"<< /Length %d >>" % len(content), content)
    for i, s in enumerate(fig):
        src = re.search(rb"stream\r?\n", b"")
        # pull the raw JPEG payload straight from the original file
        raw = fig[i]["_raw"]
        add(first_img + i,
            b"<< /Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length %d >>"
            % (s["w"], s["h"], len(raw)),
            raw)
    xref_pos = len(out)
    maxnum = 4 + n
    out.extend(b"xref\n0 %d\n" % (maxnum + 1))
    out.extend(b"0000000000 65535 f \n")
    for num in range(1, maxnum + 1):
        out.extend(b"%010d 00000 n \n" % offsets[num])
    out.extend(b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (maxnum + 1, xref_pos))
    with open(out_pdf, "wb") as fh:
        fh.write(out)
    return dict(W=W, H=H, x0=x0, y0=y0, scale=scale, strips=n)


def main(src, pageno, figidx, out_png, *crop_arg):
    data = load(src)
    objs = find_objects(data)
    pages = page_objects(data, objs)
    pnum = pages[int(pageno) - 1]
    figs = figures_of(data, objs, pnum)
    fig = figs[int(figidx)]
    # attach raw jpeg payloads
    for s in fig:
        body = get_obj(data, objs, s["obj"])
        d, raw = stream_of(body)
        s["_raw"] = raw
    scale = fig[0]["w"] / fig[0]["a"]
    crop = None
    if len(crop_arg) == 4:
        crop = tuple(float(v) for v in crop_arg)
    elif len(crop_arg) == 5:
        crop = tuple(float(v) for v in crop_arg[:4])
        scale = scale * float(crop_arg[4])
    tmp_pdf = out_png + ".src.pdf"
    geo = build_pdf(tmp_pdf, fig, scale, crop)
    r = subprocess.run(["sips", "-s", "format", "png", tmp_pdf, "--out", out_png],
                       capture_output=True, text=True)
    print("sips rc=%d" % r.returncode)
    if r.stdout.strip():
        print(r.stdout.strip())
    if r.stderr.strip():
        print("STDERR:", r.stderr.strip())
    # verify size
    rr = subprocess.run(["sips", "-g", "pixelWidth", "-g", "pixelHeight", out_png],
                        capture_output=True, text=True)
    print(rr.stdout.strip())
    geo["src_pdf"] = src
    geo["pdf_page"] = int(pageno)
    geo["figure_index"] = int(figidx)
    geo["out_png"] = out_png
    geo["strip_placements"] = [
        {k: s[k] for k in ("name", "obj", "a", "d", "e", "f", "w", "h")} for s in fig]
    with open(out_png + ".json", "w") as fh:
        json.dump(geo, fh, indent=1)
    print(json.dumps({k: v for k, v in geo.items() if k != "strip_placements"}, indent=1))


if __name__ == "__main__":
    main(*sys.argv[1:])
