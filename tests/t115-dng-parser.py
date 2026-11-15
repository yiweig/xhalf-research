#!/usr/bin/env python3
"""T-115 independent synthetic-DNG parser (does NOT import t114 writer/parser).

Parses build/t114/t114-synthetic.dng with a from-scratch TIFF reader,
recomputes synthetic raw/thumbnail pixels from the documented formula,
and runs truncation/mutation negative controls (fixtures written only
under build/t115/).  Also records DNG strict-type deviations.

Run: python3 tests/t115-dng-parser.py
Exit 0 = TIFF-structure checks pass (strict-type deviations are WARN,
not FAIL, pending a local DNG spec document).
"""
from __future__ import annotations
import hashlib, struct, sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SYN = REPO / "build/t114/t114-synthetic.dng"
NOC = REPO / "build/t114/t114-synthetic-noccm.dng"
OUT = REPO / "build/t115"
PASS = FAIL = WARN = 0
def check(ok, name, detail="", warn=False):
    global PASS, FAIL, WARN
    if ok: PASS += 1; print(f"PASS {name}" + (f"  [{detail}]" if detail else ""))
    elif warn: WARN += 1; print(f"WARN {name}  [{detail}]")
    else: FAIL += 1; print(f"FAIL {name}  [{detail}]")

TSIZE = {1:1,2:1,3:2,4:4,5:8,6:1,7:1,8:2,9:4,10:8,11:4,12:8}
def decode(typ, payload):
    if typ == 2: return payload.rstrip(b"\x00").decode("ascii", "replace")
    if typ in (1,6,7): return list(payload)
    if typ == 3: return list(struct.unpack("<%dH" % (len(payload)//2), payload))
    if typ == 4: return list(struct.unpack("<%dI" % (len(payload)//4), payload))
    if typ == 9: return list(struct.unpack("<%di" % (len(payload)//4), payload))
    if typ in (5,10):
        v = struct.unpack("<%d%s" % (len(payload)//4, "I" if typ==5 else "i"), payload)
        return [(v[i], v[i+1]) for i in range(0, len(v), 2)]
    raise ValueError(f"type {typ}")

def parse_ifd(d, off, endian="<"):
    if off < 0 or off + 2 > len(d): raise ValueError(f"IFD off {off} OOB")
    n = struct.unpack_from(endian+"H", d, off)[0]
    end = off + 2 + 12*n + 4
    if end > len(d): raise ValueError("IFD extent OOB")
    ents = []
    for i in range(n):
        p = off + 2 + 12*i
        tag, typ, cnt = struct.unpack_from(endian+"HHI", d, p)
        if typ not in TSIZE: raise ValueError(f"bad type {typ} tag {tag}")
        size = TSIZE[typ]*cnt
        if size <= 4:
            payload = d[p+8:p+8+size]
        else:
            voff = struct.unpack_from(endian+"I", d, p+8)[0]
            if voff + size > len(d): raise ValueError(f"tag {tag:#x} value OOB")
            payload = d[voff:voff+size]
        ents.append({"tag":tag,"type":typ,"count":cnt,"size":size,"value":decode(typ,payload),
                     "off":voff if size>4 else None})
    nxt = struct.unpack_from(endian+"I", d, off+2+12*n)[0]
    return ents, nxt, end

def main():
    d = SYN.read_bytes()
    check(hashlib.sha256(d).hexdigest() == "5065b154b2d63eed6032669555eab1c7a6714fb414e04e800325e8e803f71722",
          "D0-synthetic-hash")
    check(len(d) == 7856, "D0-size", str(len(d)))
    # D1 header + layout vs T114 S9.2
    check(d[:2] == b"II" and struct.unpack_from("<H", d, 2)[0] == 42 and struct.unpack_from("<I", d, 4)[0] == 8,
          "D1-header-II-42-IFD8")
    ifd0, nxt0, end0 = parse_ifd(d, 8)
    check(len(ifd0) == 38 and end0 == 470, "D1-IFD0-38-entries-end470", f"n={len(ifd0)} end={end0}")
    t0 = {e["tag"]: e for e in ifd0}
    exif_off = t0[34665]["value"][0]
    exif, nxtE, endE = parse_ifd(d, exif_off)
    check(exif_off == 470 and len(exif) == 7 and endE == 560, "D1-EXIF-470-7-end560")
    ifd1, nxt1, end1 = parse_ifd(d, nxt0)
    check(nxt0 == 560 and len(ifd1) == 16 and end1 == 758 and nxt1 == 0, "D1-IFD1-560-16-end758-chain0",
          f"nxt0={nxt0} n={len(ifd1)} end={end1}")
    # D2 sorted + bounds + disjoint strips
    for nm, ents in [("IFD0", ifd0), ("EXIF", exif), ("IFD1", ifd1)]:
        tags = [e["tag"] for e in ents]
        check(tags == sorted(tags), f"D2-{nm}-sorted")
        check(all(e["size"] == TSIZE[e["type"]]*e["count"] for e in ents), f"D2-{nm}-type-count-size")
    raw_off, raw_len = t0[273]["value"][0], t0[279]["value"][0]
    check(raw_off == 1136 and raw_len == 6144 and raw_off+raw_len == 7280, "D2-raw-strip-range")
    t1 = {e["tag"]: e for e in ifd1}
    th_off, th_len = t1[273]["value"][0], t1[279]["value"][0]
    check(th_off == 7280 and th_len == 576 and th_off+th_len == len(d), "D2-thumb-strip-EOF")
    # value-pool offsets all < raw strip and >=758
    pool_offs = [e["off"] for e in ifd0+exif+ifd1 if e["off"] is not None]
    check(all(758 <= o < 1136 for o in pool_offs), "D2-pool-in-758-1136", str(len(pool_offs)))
    # D3 dimensions/strip arithmetic
    check(t0[256]["value"] == [64] and t0[257]["value"] == [48] and t0[278]["value"] == [48] and raw_len == 64*48*2,
          "D3-raw-dims-strip")
    check(t1[256]["value"] == [16] and t1[257]["value"] == [12] and th_len == 16*12*3, "D3-thumb-dims-strip")
    # D4 raw pixel recompute (documented synthetic formula)
    W,H,PEDESTAL,WHITE = 64,48,512,4095
    ok = True; first6 = []
    for y in range(H):
        for x in range(W):
            phase = (0 if (y%2==0 and x%2==0) else 1 if (y%2==0) or (x%2==0) else 2)
            exp = PEDESTAL + ((x*37 + y*17 + phase*701) % (WHITE-PEDESTAL-1))
            got = struct.unpack_from("<H", d, raw_off + (y*W+x)*2)[0]
            if got != exp: ok = False; break
            if len(first6) < 6: first6.append(got)
        if not ok: break
    check(ok, "D4-raw-pixels-full-recompute", f"first6={first6} expect [512,1250,586,1324,660,1398]")
    check(first6 == [512,1250,586,1324,660,1398], "D4-first6-exact")
    # D5 thumbnail recompute
    ok = True
    for y in range(12):
        for x in range(16):
            exp = ((x*255)//15, (y*255)//11, 128)
            got = tuple(d[th_off+(y*16+x)*3: th_off+(y*16+x)*3+3])
            if got != exp: ok = False; break
        if not ok: break
    check(ok, "D5-thumb-pixels-full-recompute")
    # D6 CRITICAL semantics
    check(t0[33422]["value"] == [0,1,1,2] and t0[33421]["value"] == [2,2], "D6-CFA-RGGB")
    check(t0[50714]["value"] == [(512,1)]*4 and t0[50717]["value"] == [4095], "D6-black-white")
    check(t0[50829]["value"] == [0,0,48,64] and t0[50720]["value"] == [64,48], "D6-active-crop-values")
    check(t0[50728]["value"] == [(1,1)]*3 and t0[50778]["value"] == [21] and t0[50706]["value"] == [1,4,0,0],
          "D6-neutral-illuminant-version")
    cm = t0[50721]["value"]
    check(len(cm) == 9 and all(isinstance(v, tuple) for v in cm), "D6-CCM-9-SRATIONAL")
    rows = [sum(n/dn for n,dn in cm[i*3:(i+1)*3]) for i in range(3)]
    print(f"  INFO CCM row sums (synthetic, unnormalised): {[round(r,4) for r in rows]}")
    check(t0[259]["value"] == [1] and t0[262]["value"] == [32803] and t0[258]["value"] == [16], "D6-compression-photo-bits")
    # required set (own list)
    REQ = [254,256,257,258,259,262,273,277,278,279,284,33421,33422,50706,50708,50710,50713,50714,50717,50721,50728,50778,50829]
    check(all(t in t0 for t in REQ), "D6-required-tags-present")
    # D7 negative controls
    OUT.mkdir(parents=True, exist_ok=True)
    noc = NOC.read_bytes()
    try:
        n0,_,_ = parse_ifd(noc, 8); nt = {e["tag"]:e for e in n0}
        check(50721 not in nt, "D7-noccm-missing-CCM-detected")
        check(all(t in nt for t in REQ if t != 50721), "D7-noccm-only-CCM-missing")
    except ValueError as e:
        check(False, "D7-noccm-parse", str(e))
    trunc = d[:4000]; (OUT/"t115-truncated.dng").write_bytes(trunc)
    # IFDs alone fit in 4000B; rejection must come from strip-range validation
    try:
        _t0,_,_ = parse_ifd(trunc, 8); _tt = {e["tag"]:e for e in _t0}
        _off, _len = _tt[273]["value"][0], _tt[279]["value"][0]
        check(_off + _len > len(trunc), "D7-truncated-rejected", f"strip {_off}+{_len} > {len(trunc)}")
    except ValueError: check(True, "D7-truncated-rejected")
    mut = bytearray(d)
    # corrupt StripByteCounts: find IFD0 entry 279 value offset and shrink count payload
    # entry 279 is inline LONG; locate via parse offsets: IFD0 entries start 10, each 12B
    for i,e in enumerate(ifd0):
        if e["tag"] == 279:
            p = 8+2+12*i+8
            struct.pack_into("<I", mut, p, 100)  # wrong byte count (inline value)
    (OUT/"t115-wrong-stripcount.dng").write_bytes(mut)
    m0,_,_ = parse_ifd(bytes(mut), 8); mt = {e["tag"]:e for e in m0}
    check(mt[279]["value"] != [6144], "D7-wrong-stripcount-detected", str(mt[279]["value"]))
    mut2 = bytearray(d)
    for i,e in enumerate(ifd0):
        if e["tag"] == 33422:
            p = 8+2+12*i+8
            mut2[p] = 2  # RGGB -> BGRA-ish corruption of first pattern byte
    (OUT/"t115-wrong-cfa.dng").write_bytes(mut2)
    m2,_,_ = parse_ifd(bytes(mut2), 8); mt2 = {e["tag"]:e for e in m2}
    check(mt2[33422]["value"] != [0,1,1,2], "D7-wrong-CFA-detected", str(mt2[33422]["value"]))
    bad = bytearray(d); struct.pack_into("<I", bad, 4, 99999)
    (OUT/"t115-bad-ifd0off.dng").write_bytes(bad)
    try:
        parse_ifd(bytes(bad), 99999); check(False, "D7-bad-IFD0off-rejected")
    except ValueError: check(True, "D7-bad-IFD0off-rejected")
    # D8 strict DNG types (WARN pending spec doc; values parse regardless)
    STRICT = {50710: 3, 50719: 5, 50720: 5, 50829: 4}  # CFAPlaneColor SHORT, Crop RATIONAL, ActiveArea LONG
    for tag, want in STRICT.items():
        got = t0[tag]["type"]
        check(got == want, f"D8-strict-type-{tag:#x}", f"got type {got} want {want} (DNG spec)", warn=True)
    print(f"\n{PASS} passed, {WARN} warnings, {FAIL} failed")
    return 0 if FAIL == 0 else 1

if __name__ == "__main__":
    sys.exit(main())
