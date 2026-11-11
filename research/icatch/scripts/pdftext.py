#!/usr/bin/env python3
"""Extract text from PDF page content streams using only stdlib.

Handles Tj / TJ / ' / " with the escape sequences Acrobat emits.
Good enough for FCC report captions and headers (not a general PDF text engine).

Usage: python3 pdftext.py <pdf> [pageno ...]
"""
import re
import sys

sys.path.insert(0, __file__.rsplit("/", 1)[0])
from pdfimg import load, find_objects, get_obj, page_objects, stream_of, decode_stream  # noqa: E402

ESC = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b", b"f": b"\f",
       b"(": b"(", b")": b")", b"\\": b"\\"}


def unescape(s):
    out = bytearray()
    i = 0
    while i < len(s):
        c = s[i:i + 1]
        if c == b"\\" and i + 1 < len(s):
            n = s[i + 1:i + 2]
            if n in ESC:
                out += ESC[n]
                i += 2
                continue
            m = re.match(rb"[0-7]{1,3}", s[i + 1:i + 4])
            if m:
                out.append(int(m.group(0), 8) & 0xFF)
                i += 1 + len(m.group(0))
                continue
            i += 2
            continue
        out += c
        i += 1
    return bytes(out)


def parse_string_literal(buf, i):
    """buf[i] == '(' ; return (bytes, index_after)."""
    depth = 0
    j = i
    while j < len(buf):
        ch = buf[j:j + 1]
        if ch == b"\\":
            j += 2
            continue
        if ch == b"(":
            depth += 1
        elif ch == b")":
            depth -= 1
            if depth == 0:
                return buf[i + 1:j], j + 1
        j += 1
    return buf[i + 1:], len(buf)


def text_of(dec):
    """Walk the content stream, emitting text, inserting newline on text-position jumps."""
    res = []
    i = 0
    n = len(dec)
    while i < n:
        ch = dec[i:i + 1]
        if ch == b"(":
            s, i = parse_string_literal(dec, i)
            res.append(unescape(s).decode("latin-1"))
            continue
        if dec[i:i + 2] == b"Tj" or dec[i:i + 2] == b"TJ":
            i += 2
            continue
        if dec[i:i + 2] in (b"Td", b"TD", b"Tm", b"T*"):
            res.append("\n")
            i += 2
            continue
        i += 1
    txt = "".join(res)
    txt = re.sub(r"\n{2,}", "\n", txt)
    return txt


def main(path, wanted=None):
    data = load(path)
    objs = find_objects(data)
    pages = page_objects(data, objs)
    for idx, pnum in enumerate(pages, 1):
        if wanted and idx not in wanted:
            continue
        body = get_obj(data, objs, pnum)
        m = re.search(rb"/Contents\s+(\d+)\s+\d+\s+R", body)
        contents = []
        if m:
            contents = [int(m.group(1))]
        else:
            m2 = re.search(rb"/Contents\s*\[([^\]]*)\]", body)
            if m2:
                contents = [int(x.group(1)) for x in re.finditer(rb"(\d+)\s+\d+\s+R", m2.group(1))]
        print("========== PDF page %d (page obj %d, contents %s) ==========" % (idx, pnum, contents))
        for c in contents:
            cbody = get_obj(data, objs, c)
            cd, craw = stream_of(cbody)
            dec, note = decode_stream(cd, craw)
            if dec is None:
                print("  [content %d undecodable: %s]" % (c, note))
                continue
            t = text_of(dec)
            t = "\n".join(ln.strip() for ln in t.split("\n") if ln.strip())
            print(t)


if __name__ == "__main__":
    args = sys.argv[1:]
    pdf = args[0]
    want = set(int(a) for a in args[1:]) if len(args) > 1 else None
    main(pdf, want)
