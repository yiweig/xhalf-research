"""T-304: model of the UPD card-ISP acceptance checks (as reconstructed from 0x40016758 header parser and
0x4001831c checksum loop) applied to the four owner containers, plus in-memory mutation controls and
source-range extraction for C5. Read-only: containers opened 'rb', mutations applied to in-memory copies only.
Model (each item tied to UPD addresses, base 0x40000000):
 M1 strcmp(file[0..], "SUNP BURN FILE") or "ICAT BURN FILE"          0x400167c4/0x400167ec (strcmp=0x40088324)
 M2 if hdr[0x14]!=0: strcmp(file[h1:h1+16]+NUL, "SUNP BURN HDR 1")     0x40016810..0x40016840
 M3 if hdr[0x18]!=0: strcmp(16B @h2, "SUNP BURN HDR 2"|"ICAT BURN HDR 2") 0x40016894..0x4001690c
 M4 if hdr[0x24]!=0: strncmp(@h3, "ICAT BURN HDR 3"|"SUNP BURN HDR 3", 15) 0x40016a14..0x40016a58
 M5 sum of LE u32 words over file[0:hdr[0x10]] (tail zero-padded) mod 2^32 == 0; hdr[0x10] <= file size
                                                                      0x400183f8..0x40018404, sum=0x4006b130
 Not modelled (runtime): storage-type match hdr1+0x20 vs detected flash (0x4001848c..0x40018678),
 size-fit driver ops, DRAMPAR3 tag (0x40019c3c), buffer allocation, file I/O success."""
import sys, struct, random
sys.path.insert(0, "/Users/yiweigao/Code/scratch/xhalf-research/research/audits")
from t304_common import *
def cstr_eq(buf, off, lit):           # C strcmp(buf+off, lit) == 0
    e = buf.find(b"\0", off, off + len(lit) + 1)
    return e != -1 and buf[off:e] == lit
def fw_sum_chunk(data, aligned=True):  # literal transcription of 0x4006b130 (both pointer-alignment paths)
    n = len(data); s = 0
    if aligned:
        nw = n >> 2
        for i in range(nw): s += struct.unpack_from("<I", data, 4 * i)[0]
        start = nw * 4
    else:
        start = 0
    for i in range(start, n): s += data[i] << ((i & 3) * 8)
    return s & 0xffffffff
def word_sum(buf, n):                  # fast equivalent: LE u32 sum over buf[0:n], zero-padded
    full = n & ~3
    s = sum(struct.unpack_from("<%dI" % (full // 4), buf, 0)) if full else 0
    s += int.from_bytes(bytes(buf[full:n]) + b"\0" * (4 - (n - full)), "little") if n > full else 0
    return s & 0xffffffff
def check(buf):
    r = {}
    r["M1"] = cstr_eq(buf, 0, b"SUNP BURN FILE") or cstr_eq(buf, 0, b"ICAT BURN FILE")
    h1, h2, h3, tot = w32(buf, 0x14), w32(buf, 0x18), w32(buf, 0x24), w32(buf, 0x10)
    if h1:
        tmp = bytes(buf[h1:h1 + 16]) + b"\0"
        r["M2"] = cstr_eq(tmp, 0, b"SUNP BURN HDR 1")
    else: r["M2"] = "skipped(hdr[0x14]=0)"
    if h2:
        tmp = bytes(buf[h2:h2 + 16]) + b"\0"
        r["M3"] = cstr_eq(tmp, 0, b"SUNP BURN HDR 2") or cstr_eq(tmp, 0, b"ICAT BURN HDR 2")
    else: r["M3"] = "skipped"
    if h3:
        r["M4"] = bytes(buf[h3:h3 + 15]) in (b"ICAT BURN HDR 3", b"SUNP BURN HDR 3")
    else: r["M4"] = "skipped"
    r["M5_len_ok"] = tot <= len(buf)
    r["M5_sum"] = word_sum(buf, min(tot, len(buf)))
    r["M5"] = r["M5_len_ok"] and r["M5_sum"] == 0
    r["ACCEPT"] = all(v is True or (isinstance(v, str)) for k, v in r.items() if k in ("M1", "M2", "M3", "M4", "M5"))
    r["storage_type(hdr1+0x20)"] = w32(buf, h1 + 0x20) if h1 else 0
    r["fw2_flag(hdr1+0xa0)"] = w32(buf, h1 + 0xa0) if h1 else 0
    return r
def next_nonzero(buf, fields):
    for f in fields:
        v = w32(buf, f)
        if v: return v
    return w32(buf, 0x10)
def sources(buf):
    """Container source ranges read by the engine's flash-write paths (reconstructed):
    FW1  [hdr1c, first nonzero of 0x24,0x28,0x2c else 0x10)   0x40017618 / 0x400176cc(fw=0)
    FW2  [hdr2c, hdr10) only if hdr1+0xa0 == 1                   0x40018b38 / 0x40017704
    rawC [hdr20, first nonzero of 0x1c,0x24,0x28,0x2c else 0x10) 0x4001976c..0x400197dc
    DRAM [hdr28, hdr2c or hdr10) (<=0x3e00 used)                0x40019b8c..0x40019c34
    RES  HDR2 entries (XOR 0x7a): [e+0x70, e+0x70+e+0x74)       0x40016914..0x4001696c, 0x40018bb4"""
    out = []
    h = lambda o: w32(buf, o)
    if h(0x1c): out.append(("FW1", h(0x1c), next_nonzero(buf, (0x24, 0x28, 0x2c))))
    h1 = h(0x14)
    if h1 and w32(buf, h1 + 0xa0) == 1:
        out.append(("FW2", h(0x2c), h(0x10)))
    if h(0x20): out.append(("rawC", h(0x20), next_nonzero(buf, (0x1c, 0x24, 0x28, 0x2c))))
    if h(0x28): out.append(("DRAM", h(0x28), h(0x2c) or h(0x10)))
    h2 = h(0x18)
    if h2:
        for i in range(w32(buf, h2 + 0x10)):
            e = bytes(x ^ 0x7a for x in buf[h2 + 0x20 + 128 * i: h2 + 0x20 + 128 * (i + 1)])
            out.append(("RES%d" % i, w32(e, 0x70), w32(e, 0x70) + w32(e, 0x74)))
    return out
FIRST = (0x200, 0xA2C00)
if __name__ == "__main__":
    # control 0: firmware sum transcription == fast word_sum, both alignment paths, random lengths
    rnd = random.Random(304)
    for t in range(300):
        d = bytes(rnd.getrandbits(8) for _ in range(rnd.randrange(0, 67)))
        assert fw_sum_chunk(d, True) == fw_sum_chunk(d, False) == word_sum(d, len(d)), t
    print("control0 checksum transcription: 300 random buffers agree")
    for ver in ("1.01", "1.20", "1.30", "2.00"):
        buf = cont(ver)
        r = check(buf)
        print("==", ver, "size", hex(len(buf)), "hdr[0x10]", hex(w32(buf, 0x10)), {k: (hex(v) if isinstance(v, int) and not isinstance(v, bool) else v) for k, v in r.items()})
        for nm, s, e in sources(buf):
            ov = max(s, FIRST[0]) < min(e, FIRST[1])
            print("   src %-5s [%#010x, %#010x)  overlaps_first_stage=%s" % (nm, s, e, ov))
        if ver == "2.00":
            m = bytearray(buf)
            def mut(desc, f):
                c = bytearray(m); f(c); rr = check(c)
                print("   MUT %-44s ACCEPT=%s  %s" % (desc, rr["ACCEPT"], {k: rr[k] for k in ("M1", "M2", "M3", "M4", "M5")}))
            mut("flip magic byte 0x00", lambda c: c.__setitem__(0, c[0] ^ 1))
            mut("ICAT BURN FILE magic (keep sum: adjust)", lambda c: (c.__setitem__(slice(0, 4), b"ICAT"), struct.pack_into("<I", c, 0x1fc, (w32(c, 0x1fc) - (w32(c, 0) - w32(buf, 0))) & 0xffffffff)))
            mut("flip HDR1 magic byte", lambda c: c.__setitem__(0xa2c00, c[0xa2c00] ^ 1))
            mut("flip HDR2 magic byte", lambda c: c.__setitem__(0xa3c00, c[0xa3c00] ^ 1))
            mut("flip HDR3 magic byte", lambda c: c.__setitem__(w32(buf, 0x24), c[w32(buf, 0x24)] ^ 1))
            mut("flip one payload byte in APP region", lambda c: c.__setitem__(0x9000000, c[0x9000000] ^ 0x10))
            def comp(c):  # change payload word and compensate in the 0x1fc word -> sum stays 0
                old = w32(c, 0x9000000); struct.pack_into("<I", c, 0x9000000, old ^ 0xdeadbeef)
                struct.pack_into("<I", c, 0x1fc, (w32(c, 0x1fc) - ((old ^ 0xdeadbeef) - old)) & 0xffffffff)
            mut("payload word changed + 0x1fc compensated", comp)
            mut("truncate hdr[0x10] past EOF (+4)", lambda c: struct.pack_into("<I", c, 0x10, len(buf) + 4))
            mut("flip byte in first stage [0x200,..) +comp", lambda c: (c.__setitem__(0x1000, c[0x1000] ^ 0x80), struct.pack_into("<I", c, 0x1fc, (w32(c, 0x1fc) - (0x80 << 0 if (buf[0x1000] & 0x80) == 0 else -(0x80))) & 0xffffffff)))
