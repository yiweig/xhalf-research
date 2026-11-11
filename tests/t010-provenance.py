#!/usr/bin/env python3
"""T-010 independent provenance probe for the FCC internal-photo PDFs.

Deliberately does NOT reuse research/icatch/scripts/*.  Implements the minimum:
  * object scan + page enumeration (/Type /Page)
  * per-page /Contents stream inflate -> text-showing operator strings
  * per-page /XObject name -> object number map
  * raw DCTDecode stream extraction for named image objects (saved as .jpg)

Usage:
  python3 tests/t010-provenance.py pages  <pdf> [page ...]
  python3 tests/t010-provenance.py dct    <pdf> <objnum> [<objnum> ...] <outdir>
"""
import hashlib
import re
import sys
import zlib

# These Adobe-generated files use bare CR line endings, so ^ (which under
# re.MULTILINE matches only after \n) is not sufficient; anchor on \r too.
OBJ_RE = re.compile(rb"(?:^|[\r\n])(\d+)\s+(\d+)\s+obj\b")


def objects(data: bytes):
    """Yield (objnum, start_of_dict, slice) for each 'N 0 obj' in file order."""
    marks = [(int(m.group(1)), m.end()) for m in OBJ_RE.finditer(data)]
    for i, (num, body_start) in enumerate(marks):
        end = marks[i + 1][1] if i + 1 < len(marks) else len(data)
        yield num, body_start, data[body_start:end]


def stream_bytes(chunk: bytes):
    """Return raw (still-filtered) stream payload of an object chunk."""
    m = re.search(rb"stream\r?\n", chunk)
    if not m:
        return None, chunk
    start = m.end()
    end = chunk.find(b"endstream", start)
    if end < 0:
        return None, chunk
    return chunk[start:end], chunk[: m.start()]


def inflate(payload: bytes):
    try:
        return zlib.decompress(payload)
    except zlib.error:
        try:
            return zlib.decompressobj().decompress(payload)
        except zlib.error:
            return None


def text_strings(content: bytes):
    """Crude but adequate: literal strings used with Tj/TJ, and hex strings."""
    out = []
    for m in re.finditer(rb"\((?:\\.|[^\\()])*\)\s*Tj", content):
        s = m.group(0)[:-2].strip()
        out.append(s[1:-1])
    for m in re.finditer(rb"\[(.*?)\]\s*TJ", content, re.S):
        parts = re.findall(rb"\((?:\\.|[^\\()])*\)", m.group(1))
        if parts:
            out.append(b"".join(p[1:-1] for p in parts))
    return out


def decode(b: bytes) -> str:
    for enc in ("utf-8", "latin-1"):
        try:
            return b.decode(enc)
        except UnicodeDecodeError:
            continue
    return repr(b)


def pages(data: bytes):
    result = []
    for num, _, chunk in objects(data):
        head = chunk.split(b"stream", 1)[0]
        if re.search(rb"/Type\s*/Page\b", head) and not re.search(rb"/Type\s*/Pages\b", head):
            result.append((num, head, chunk))
    return result


def page_contents(chunk: bytes, data: bytes) -> bytes:
    """Concatenate inflated /Contents streams referenced by the page dict."""
    head = chunk.split(b"stream", 1)[0]
    m = re.search(rb"/Contents\s+(\[[^\]]*\]|\d+\s+\d+\s+R)", head)
    if not m:
        return b""
    refs = [int(x) for x in re.findall(rb"(\d+)\s+\d+\s+R", m.group(1))]
    by_num = {n: c for n, _, c in objects(data)}
    out = b""
    for r in refs:
        payload, _ = stream_bytes(by_num.get(r, b""))
        if payload is None:
            continue
        inf = inflate(payload)
        out += (inf if inf is not None else payload)
    return out


def page_xobjects(chunk: bytes) -> dict:
    head = chunk.split(b"stream", 1)[0]
    d = {}
    for m in re.finditer(rb"/(Im\d+)\s+(\d+)\s+\d+\s+R", head):
        d[m.group(1).decode()] = int(m.group(2))
    return d


def cmd_pages(path, wanted):
    data = open(path, "rb").read()
    print(f"file={path}")
    print(f"sha256={hashlib.sha256(data).hexdigest()}")
    print(f"bytes={len(data)}")
    pg = pages(data)
    print(f"pages(/Type /Page)={len(pg)}")
    for idx, (num, head, chunk) in enumerate(pg, 1):
        if wanted and idx not in wanted:
            continue
        content = page_contents(chunk, data)
        strs = [decode(s) for s in text_strings(content)]
        xo = page_xobjects(chunk)
        print(f"  page#{idx} obj={num} contents_bytes={len(content)} xobjects={len(xo)}")
        print(f"    text={strs}")
        if xo:
            items = sorted(xo.items(), key=lambda kv: kv[1])
            print(f"    xobj_objs={[v for _, v in items]}")


def cmd_dct(path, nums, outdir):
    data = open(path, "rb").read()
    by_num = {n: c for n, _, c in objects(data)}
    for n in nums:
        payload, head = stream_bytes(by_num[n])
        if payload is None:
            print(f"obj {n}: NO STREAM")
            continue
        is_jpeg = payload[:2] == b"\xff\xd8"
        w = re.search(rb"/Width\s+(\d+)", head)
        h = re.search(rb"/Height\s+(\d+)", head)
        filt = re.search(rb"/Filter\s*/?(\w+)", head)
        print(
            f"obj {n}: bytes={len(payload)} jpeg_soi={is_jpeg} "
            f"filter={filt.group(1).decode() if filt else None} "
            f"W={w.group(1).decode() if w else '?'} H={h.group(1).decode() if h else '?'} "
            f"sha256={hashlib.sha256(payload).hexdigest()}"
        )
        if is_jpeg:
            p = f"{outdir}/strip-obj{n}.jpg"
            open(p, "wb").write(payload)
            print(f"    wrote {p}")


if __name__ == "__main__":
    mode = sys.argv[1]
    pdf = sys.argv[2]
    if mode == "pages":
        cmd_pages(pdf, {int(a) for a in sys.argv[3:]})
    elif mode == "dct":
        nums = [int(a) for a in sys.argv[3:-1]]
        cmd_dct(pdf, nums, sys.argv[-1])
    else:
        raise SystemExit(__doc__)
