#!/usr/bin/env python3
"""Report the placement rectangle of every image XObject on each page.

Parses the content stream for the pattern:
    q  <a> 0 0 <d> <e> <f> cm  /ImNN Do  Q
and prints, per page, the image name, its placement in page points, the pixel
size of the image, and derived effective DPI + the pixel rectangle in the
page's coordinate space.

Usage: python3 pdflayout.py <pdf> [pageno ...]
"""
import re
import sys

sys.path.insert(0, __file__.rsplit("/", 1)[0])
from pdfimg import (load, find_objects, get_obj, page_objects, stream_of,
                    decode_stream, image_info, xobjects_of, page_resources)  # noqa: E402

CM_BLOCK = re.compile(
    rb"q\s+([-\d.]+)\s+([-\d.]+)\s+([-\d.]+)\s+([-\d.]+)\s+([-\d.]+)\s+([-\d.]+)\s+cm\s*/(\w+)\s+Do\s*Q",
    re.S)


def main(path, wanted=None):
    data = load(path)
    objs = find_objects(data)
    pages = page_objects(data, objs)
    for idx, pnum in enumerate(pages, 1):
        if wanted and idx not in wanted:
            continue
        body = get_obj(data, objs, pnum)
        m = re.search(rb"/Contents\s+(\d+)\s+\d+\s+R", body)
        cbody = get_obj(data, objs, int(m.group(1)))
        cd, craw = stream_of(cbody)
        dec, _ = decode_stream(cd, craw)
        res = page_resources(data, objs, body)
        xs = dict(xobjects_of(data, objs, res))
        print("--- PDF page %d (obj %d) ---" % (idx, pnum))
        seen = {}
        for bm in CM_BLOCK.finditer(dec):
            a, b, c, d, e, f = [float(bm.group(k)) for k in range(1, 7)]
            name = bm.group(7).decode()
            onum = xs.get(name)
            ii = image_info(data, objs, onum) if onum else None
            w = ii["w"] if ii else None
            h = ii["h"] if ii else None
            dpi_x = (w / (a / 72.0)) if (w and a) else None
            dpi_y = (h / (d / 72.0)) if (h and d) else None
            if name not in seen:
                seen[name] = 0
            seen[name] += 1
            if w and h and name != "Im1":
                print("  %-7s obj%-5d px %4dx%-4d  place x=%.2f y=%.2f w=%.2f h=%.2f pt  dpi %.0fx%.0f"
                      % (name, onum, w, h, e, f, a, d, dpi_x or 0, dpi_y or 0))
            elif name == "Im1":
                print("  %-7s obj%-5d px %4dx%-4d  place x=%.2f y=%.2f w=%.2f h=%.2f pt   (logo?)"
                      % (name, onum, w or 0, h or 0, e, f, a, d))
        print("  distinct image XObjects on page: %d" % len(seen))
        # group strips by x-column to find the figure areas
        cols = {}
        for bm in CM_BLOCK.finditer(dec):
            a = float(bm.group(1))
            e = float(bm.group(5))
            f = float(bm.group(6))
            d = float(bm.group(4))
            name = bm.group(7).decode()
            if name == "Im1":
                continue
            cols.setdefault(round(e, 1), []).append((f, f + d, a))
        for x, lst in sorted(cols.items()):
            ys = [v for _, v, _ in lst]
            print("  column x=%.1f : %d strips, y from %.1f to %.1f, width %.2f pt"
                  % (x, len(lst), min(ys), max(v + 0 for v, _, _ in [(b, a, c) for a, b, c in lst]),
                     lst[0][2]))


if __name__ == "__main__":
    args = sys.argv[1:]
    pdf = args[0]
    want = set(int(a) for a in args[1:]) if len(args) > 1 else None
    main(pdf, want)
