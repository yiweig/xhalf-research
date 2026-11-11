#!/usr/bin/env python3
"""
Minimal pure-stdlib PDF inspector / image extractor for the FCC internal-photo PDFs.
No third-party deps (poppler, PyMuPDF, PIL are all absent on this machine).

Purpose: enumerate pages, find image XObjects in each page's /Resources, and
extract the raw embedded stream (DCTDecode -> .jpg, JPXDecode -> .jp2,
FlateDecode -> raw bytes needing a decoder).

Usage:
  python3 pdfimg.py list   <pdf>                 # page count + per-page image inventory
  python3 pdfimg.py extract <pdf> <outdir> <prefix>
  python3 pdfimg.py meta   <pdf>                 # Info dict / XMP as text
"""

import re
import sys
import os
import zlib

# ---------- low-level object parsing ----------

OBJ_RE = re.compile(rb"(\d+)\s+(\d+)\s+obj\b")


def load(path):
    with open(path, "rb") as fh:
        return fh.read()


def find_objects(data):
    """Return {objnum: (start_of_body, end_of_body)} using 'obj' ... 'endobj'."""
    objs = {}
    for m in OBJ_RE.finditer(data):
        num = int(m.group(1))
        end = data.find(b"endobj", m.end())
        if end == -1:
            end = len(data)
        objs[num] = (m.end(), end)
    return objs


def get_obj(data, objs, num):
    if num not in objs:
        return None
    s, e = objs[num]
    return data[s:e]


STREAM_RE = re.compile(rb"stream\r?\n")


def stream_of(body):
    """Split an object body into (dict_bytes, raw_stream_bytes) or (body, None)."""
    m = STREAM_RE.search(body)
    if not m:
        return body, None
    d = body[: m.start()]
    start = m.end()
    end = body.find(b"endstream", start)
    if end == -1:
        end = len(body)
    raw = body[start:end]
    # strip a single trailing EOL
    if raw.endswith(b"\r\n"):
        raw = raw[:-2]
    elif raw.endswith(b"\n") or raw.endswith(b"\r"):
        raw = raw[:-1]
    return d, raw


def decode_stream(bdict, raw):
    """Return (bytes, note). Handles FlateDecode (incl. PNG predictors left as-is)."""
    if raw is None:
        return None, "no stream"
    if b"/FlateDecode" in bdict:
        try:
            return zlib.decompress(raw), "flate"
        except Exception as exc:  # noqa: BLE001
            return None, "flate-decode-failed:%s" % exc
    return raw, "raw"


def numval(bdict, key):
    m = re.search(key + rb"\s+(\d+)", bdict)
    return int(m.group(1)) if m else None


# ---------- page tree ----------

def page_objects(data, objs):
    """Return list of (pagenum, object_number, body) in page-tree order."""
    # Find /Type /Page objects (not /Pages) and order them via /Kids if possible.
    pages = []
    for num in sorted(objs):
        body = get_obj(data, objs, num)
        if body is None:
            continue
        head = body[:400]
        if re.search(rb"/Type\s*/Page\b", head):
            pages.append(num)

    # Try to order by the /Kids array of the root /Pages node.
    order = []
    for num in sorted(objs):
        body = get_obj(data, objs, num)
        if body is None:
            continue
        if re.search(rb"/Type\s*/Pages\b", body[:400]):
            kids = re.search(rb"/Kids\s*\[([^\]]*)\]", body, re.S)
            if kids:
                for km in re.finditer(rb"(\d+)\s+\d+\s+R", kids.group(1)):
                    order.append(int(km.group(1)))
            if order:
                break
    if order:
        # expand nested Pages nodes one level at a time
        result, seen = [], set()

        def walk(n, depth=0):
            if n in seen or depth > 8:
                return
            seen.add(n)
            body = get_obj(data, objs, n)
            if body is None:
                return
            if re.search(rb"/Type\s*/Pages\b", body[:400]):
                kids = re.search(rb"/Kids\s*\[([^\]]*)\]", body, re.S)
                if kids:
                    for km in re.finditer(rb"(\d+)\s+\d+\s+R", kids.group(1)):
                        walk(int(km.group(1)), depth + 1)
            elif re.search(rb"/Type\s*/Page\b", body[:400]):
                result.append(n)

        for n in order:
            walk(n)
        for p in pages:
            if p not in result:
                result.append(p)
        pages = result
    return pages


def page_resources(data, objs, pagebody, depth=0):
    """Return (xobject_dict_bytes_or_None, mediainfo) merging inherited /Resources."""
    body = pagebody
    m = re.search(rb"/Resources\s+(\d+)\s+\d+\s+R", body)
    res = None
    if m:
        res = get_obj(data, objs, int(m.group(1)))
    else:
        m = re.search(rb"/Resources\s*<<", body)
        if m:
            # naive brace matching for a dictionary
            i = m.end() - 2
            level = 0
            j = i
            while j < len(body):
                if body[j : j + 2] == b"<<":
                    level += 1
                    j += 2
                    continue
                if body[j : j + 2] == b">>":
                    level -= 1
                    j += 2
                    if level == 0:
                        break
                    continue
                j += 1
            res = body[i:j]
    if res is None and depth < 5:
        # inherited from /Parent
        pm = re.search(rb"/Parent\s+(\d+)\s+\d+\s+R", body)
        if pm:
            pb = get_obj(data, objs, int(pm.group(1)))
            if pb:
                return page_resources(data, objs, pb, depth + 1)
    return res


def xobjects_of(data, objs, res):
    """Return list of (name, objnum) from /XObject << ... >>."""
    if res is None:
        return []
    out = []
    m = re.search(rb"/XObject\s*<<(.*?)>>", res, re.S)
    if m:
        for nm in re.finditer(rb"/(\w+)\s+(\d+)\s+\d+\s+R", m.group(1)):
            out.append((nm.group(1).decode("latin-1"), int(nm.group(2))))
    else:
        m = re.search(rb"/XObject\s+(\d+)\s+\d+\s+R", res)
        if m:
            xb = get_obj(data, objs, int(m.group(1)))
            if xb:
                for nm in re.finditer(rb"/(\w+)\s+(\d+)\s+\d+\s+R", xb):
                    out.append((nm.group(1).decode("latin-1"), int(nm.group(2))))
    return out


def image_info(data, objs, num):
    body = get_obj(data, objs, num)
    if body is None:
        return None
    bdict, raw = stream_of(body)
    info = {
        "obj": num,
        "w": numval(bdict, rb"/Width"),
        "h": numval(bdict, rb"/Height"),
        "bpc": numval(bdict, rb"/BitsPerComponent"),
        "cs": None,
        "filter": None,
        "len": numval(bdict, rb"/Length"),
        "rawlen": len(raw) if raw is not None else None,
    }
    cm = re.search(rb"/ColorSpace\s*/(\w+)", bdict)
    if cm:
        info["cs"] = cm.group(1).decode("latin-1")
    else:
        cm = re.search(rb"/ColorSpace\s+(\d+)\s+\d+\s+R", bdict)
        if cm:
            csb = get_obj(data, objs, int(cm.group(1)))
            if csb:
                cm2 = re.search(rb"/(\w+)", csb)
                info["cs"] = "ref:" + (cm2.group(1).decode("latin-1") if cm2 else "?")
    fm = re.findall(rb"/(DCTDecode|JPXDecode|FlateDecode|CCITTFaxDecode|JBIG2Decode|LZWDecode|RunLengthDecode)", bdict)
    if fm:
        info["filter"] = "+".join(f.decode() for f in fm)
    info["_body"] = body
    return info


def cmd_list(path):
    data = load(path)
    objs = find_objects(data)
    pages = page_objects(data, objs)
    print("file: %s" % path)
    print("bytes: %d   indirect objects: %d   pages: %d" % (len(data), len(objs), len(pages)))
    print()
    print("%-6s %-8s %-8s %-10s %-16s %-8s %-8s" % ("page", "obj", "xobj", "filter", "colorspace", "width", "height"))
    total_imgs = 0
    for idx, pnum in enumerate(pages, 1):
        pb = get_obj(data, objs, pnum)
        res = page_resources(data, objs, pb)
        xs = xobjects_of(data, objs, res)
        if not xs:
            print("%-6d %-8d %-8s %-10s %-16s %-8s %-8s" % (idx, pnum, "-", "NO XOBJECT", "-", "-", "-"))
        for name, onum in xs:
            ii = image_info(data, objs, onum)
            if ii is None:
                print("%-6d %-8d %-8s %-10s %-16s" % (idx, pnum, name, "MISSING", "-"))
                continue
            total_imgs += 1
            print("%-6d %-8d %-8s %-10s %-16s %-8s %-8s" % (
                idx, pnum, name, ii["filter"] or "?", ii["cs"] or "?", ii["w"], ii["h"]))
    print()
    print("total image xobjects referenced from pages: %d" % total_imgs)
    # page size
    if pages:
        pb = get_obj(data, objs, pages[0])
        mb = re.search(rb"/MediaBox\s*\[([^\]]*)\]", pb)
        print("page 1 MediaBox: %s" % (mb.group(1).decode("latin-1").strip() if mb else "(not on page obj)"))


def cmd_extract(path, outdir, prefix):
    data = load(path)
    objs = find_objects(data)
    pages = page_objects(data, objs)
    os.makedirs(outdir, exist_ok=True)
    manifest = []
    for idx, pnum in enumerate(pages, 1):
        pb = get_obj(data, objs, pnum)
        res = page_resources(data, objs, pb)
        for name, onum in xobjects_of(data, objs, res):
            ii = image_info(data, objs, onum)
            if ii is None or ii["filter"] is None:
                continue
            bdict, raw = stream_of(ii["_body"])
            if ii["filter"] == "DCTDecode":
                ext, payload = "jpg", raw
            elif ii["filter"] == "JPXDecode":
                ext, payload = "jp2", raw
            elif ii["filter"] == "FlateDecode":
                payload, note = decode_stream(bdict, raw)
                ext = "raw"
            else:
                continue
            if payload is None:
                manifest.append((idx, pnum, name, onum, "FAILED", 0))
                continue
            fn = "%s-p%02d-%s-obj%d.%s" % (prefix, idx, name, onum, ext)
            fp = os.path.join(outdir, fn)
            with open(fp, "wb") as fh:
                fh.write(payload)
            manifest.append((idx, pnum, name, onum, fn, len(payload)))
    print("%-6s %-8s %-8s %-8s %-6s %s" % ("page", "pageobj", "xname", "obj", "bytes", "file"))
    for row in manifest:
        print("%-6s %-8s %-8s %-8s %-6s %s" % row)


def cmd_meta(path):
    data = load(path)
    for m in re.finditer(rb"/(Title|Author|Subject|Creator|Producer|CreationDate|ModDate|Keywords)\s*(\((?:\\.|[^\\)])*\)|<[0-9A-Fa-f\s]*>)", data):
        key = m.group(1).decode()
        val = m.group(2)
        if val.startswith(b"<"):
            hx = re.sub(rb"\s", b"", val[1:-1])
            try:
                b = bytes.fromhex(hx.decode())
            except Exception:  # noqa: BLE001
                b = b""
            # try utf-16be
            try:
                s = b.decode("utf-16-be") if b[:2] == b"\xfe\xff" else b.decode("utf-8", "replace")
            except Exception:  # noqa: BLE001
                s = repr(b)
            print("%-14s (hex) %r" % (key, s))
        else:
            print("%-14s %r" % (key, val[1:-1].decode("latin-1")))
    print()
    print("--- XMP packets (raw, latin-1) ---")
    for m in re.finditer(rb"<x:xmpmeta.*?</x:xmpmeta>", data, re.S):
        txt = m.group(0).decode("latin-1")
        txt = re.sub(r">\s*<", "><", txt)
        print(txt[:3000])
        print("...")


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(2)
    cmd = sys.argv[1]
    if cmd == "list":
        cmd_list(sys.argv[2])
    elif cmd == "extract":
        cmd_extract(sys.argv[2], sys.argv[3], sys.argv[4])
    elif cmd == "meta":
        cmd_meta(sys.argv[2])
    else:
        print(__doc__)
        sys.exit(2)
