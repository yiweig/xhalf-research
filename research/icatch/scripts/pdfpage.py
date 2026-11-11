#!/usr/bin/env python3
"""Dump a page's content stream (decoded) for a given PDF + 1-based page index."""
import re
import sys
import zlib

sys.path.insert(0, __file__.rsplit("/", 1)[0])
from pdfimg import load, find_objects, get_obj, page_objects, page_resources, stream_of, decode_stream  # noqa: E402


def main(path, pageno):
    data = load(path)
    objs = find_objects(data)
    pages = page_objects(data, objs)
    pnum = pages[pageno - 1]
    body = get_obj(data, objs, pnum)
    print("=== page %d (page obj %d) dict ===" % (pageno, pnum))
    d, _ = stream_of(body)
    print(d.decode("latin-1")[:1200])
    m = re.search(rb"/Contents\s+(\d+)\s+\d+\s+R", body)
    if m:
        cobj = int(m.group(1))
        cbody = get_obj(data, objs, cobj)
        cd, craw = stream_of(cbody)
        dec, note = decode_stream(cd, craw)
        print("=== content stream obj %d (%s, %d bytes) ===" % (cobj, note, len(dec or b"")))
        print((dec or b"").decode("latin-1")[:6000])
    else:
        marr = re.search(rb"/Contents\s*\[([^\]]*)\]", body)
        print("CONTENTS ARRAY:", marr.group(1) if marr else "none")

    print("=== resources ===")
    res = page_resources(data, objs, body)
    if res:
        rd, rraw = stream_of(res)
        print(rd.decode("latin-1")[:2000])


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]))
