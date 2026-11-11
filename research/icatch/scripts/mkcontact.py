#!/usr/bin/env python3
"""
Build a contact sheet of all photo figures in one or more FCC internal-photo
PDFs, so one sips render triages all 60 photographs.

Each figure is placed into a grid cell at a reduced scale; the throwaway PDF's
MediaBox is measured in pixels (1 pt == 1 px at sips' 72 dpi).

Usage: python3 mkcontact.py <out.png> <cols> <cell_px> <pdf> [<pdf> ...]
Prints a mapping table: cell index -> (pdf, pdf_page, figure_index, report_photo_numbers)
"""
import re
import struct
import subprocess
import sys
import zlib

sys.path.insert(0, __file__.rsplit("/", 1)[0])
from pdfimg import (load, find_objects, get_obj, page_objects, stream_of,
                    decode_stream, image_info, xobjects_of, page_resources)  # noqa: E402
from mkfig import figures_of  # noqa: E402


def main(out_png, cols, cell_px, *pdfs):
    cols = int(cols)
    cell_px = int(cell_px)
    figs_all = []   # (pdf, pageno, figidx, strips)
    for pdf in pdfs:
        data = load(pdf)
        objs = find_objects(data)
        pages = page_objects(data, objs)
        for idx, pnum in enumerate(pages, 1):
            figs = figures_of(data, objs, pnum)
            for fi, fig in enumerate(figs):
                for s in fig:
                    body = get_obj(data, objs, s["obj"])
                    d, raw = stream_of(body)
                    s["_raw"] = raw
                figs_all.append((pdf, idx, fi, fig))

    n = len(figs_all)
    rows = (n + cols - 1) // cols
    # cell aspect from the first figure
    fig0 = figs_all[0][3]
    w0 = sum(s["a"] for s in fig0[:1]) or 396.67
    h0 = max(s["f"] + s["d"] for s in fig0) - min(s["f"] for s in fig0)
    aspect = h0 / w0
    cell_h = int(cell_px * aspect)

    out = bytearray(b"%PDF-1.4\n")
    offsets = {}
    img_objs = []   # (num, w, h, raw)

    def add(num, header, stream=None):
        offsets[num] = len(out)
        out.extend(b"%d 0 obj\n" % num)
        out.extend(header)
        if stream is not None:
            out.extend(b"\nstream\n")
            out.extend(stream)
            out.extend(b"\nendstream")
        out.extend(b"\nendobj\n")

    number = 5
    ops = []
    for k, (pdf, pageno, fi, fig) in enumerate(figs_all):
        col = k % cols
        row = k // cols
        cx = col * cell_px
        cy = (rows - 1 - row) * cell_h
        s = cell_px / w0 * 0.94
        x_off = cx + (cell_px - w0 * s) / 2.0
        y_off = cy + (cell_h - h0 * s) / 2.0
        fmin = min(t["f"] for t in fig)
        for t in fig:
            a = t["a"] * s
            d = t["d"] * s
            e = x_off + (t["e"] - fig[0]["e"] * 0 + (t["e"] - min(z["e"] for z in fig))) * s
            f = y_off + (t["f"] - fmin) * s
            ops.append("q %.3f 0 0 %.3f %.3f %.3f cm /Im%d Do Q" % (a, d, e, f, number))
            img_objs.append((number, t["w"], t["h"], t["_raw"]))
            number += 1
        # cell index label is not drawn (no font machinery); mapping is printed
    content = ("\n".join(ops) + "\n").encode("latin-1")
    W = cols * cell_px
    H = rows * cell_h
    add(1, b"<< /Type /Catalog /Pages 2 0 R >>")
    add(2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
    xo = b" ".join(b"/Im%d %d 0 R" % (i, i) for i, _, _, _ in img_objs)
    add(3, b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %d %d] /Resources << /XObject << %s >> >> /Contents 4 0 R >>" % (W, H, xo))
    add(4, b"<< /Length %d >>" % len(content), content)
    for num, w, h, raw in img_objs:
        add(num, b"<< /Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length %d >>" % (w, h, len(raw)), raw)
    xref_pos = len(out)
    maxnum = number - 1
    out.extend(b"xref\n0 %d\n" % (maxnum + 1))
    out.extend(b"0000000000 65535 f \n")
    for num in range(1, maxnum + 1):
        out.extend(b"%010d 00000 n \n" % offsets[num])
    out.extend(b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (maxnum + 1, xref_pos))
    tmp = out_png + ".src.pdf"
    with open(tmp, "wb") as fh:
        fh.write(out)
    r = subprocess.run(["sips", "-s", "format", "png", tmp, "--out", out_png],
                       capture_output=True, text=True)
    print("sips rc=%d %s" % (r.returncode, r.stderr.strip()[:200]))
    print("grid %d cols x %d rows, cell %dx%d px, page %dx%d px" % (cols, rows, cell_px, cell_h, W, H))
    print()
    print("cell  row,col  document                          pdf_page  fig  report_photos")
    per_page = {}
    for k, (pdf, pageno, fi, fig) in enumerate(figs_all):
        col = k % cols
        row = k // cols
        per_page.setdefault((pdf, pageno), []).append(fi)
        print("%-5d %d,%-4d %-35s %-9d %-4d %s"
              % (k, row, col, pdf.rsplit("/", 1)[-1], pageno, fi, "(21+2*%d..)" % k))
    return figs_all


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3], *sys.argv[4:])
