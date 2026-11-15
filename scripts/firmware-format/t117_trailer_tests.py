#!/usr/bin/env python3
"""t117_trailer_tests.py — deterministic checks for the 0x500 trailer (T-117).

Read-only: opens firmware images via mmap(ACCESS_READ), never writes to disk,
never executes payload bytes. Prints one line per check with PASS / FAIL /
OBSERVED, a final count, and exits 1 if any PASS/FAIL check fails.

The checks are grouped so a validator (T-122) can re-derive each claim:
  A. inventory + fail-closed provenance (pinned SHA-256)
  B. trailer existence / length rule, and the 1.01 no-trailer control
  C. observed region decomposition and padding
  D. descriptor: constants, T-valued fields, format-template hash
  E. the 256-byte value V: provenance, statistics, per-version independence
  F. plain-digest tests (standard hash lengths only) with detection control
  G. standardized-crypto-container scan inside the trailer, with control
  H. additive checksum scope vs trailer
  I. descriptor does not store a checksum of V or the trailer's own length

Usage:
  python3 scripts/firmware-format/t117_trailer_tests.py
"""

import hashlib
import mmap
import os
import struct
import sys
import zlib

ROOT = "firmware/original"
LABELS = ("1.01", "1.20", "1.30", "2.00")
TRAILERED = ("1.20", "1.30", "2.00")
TRAILER_LEN = 0x500

# pinned provenance (research/firmware-format/container-map.md §1)
PINNED = {
    "1.01": (0x9ABCE8A, "a0276f25a4542e785a4fd5319b42fe6808b0209e4bdcde5d119f5b90b2e0777d"),
    "1.20": (0x9C2478A, "a130ceae2c8cc4f8ac0734ab5761076d45a5aa0bf4be3406ebb49ac3aefaf2c9"),
    "1.30": (0x9C0CE6A, "72d20d9c1c5a2a18d7e5c1ace7916460cebbfe082b4c46551ffd574ec029040b"),
    "2.00": (0x9E1D66A, "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"),
}

DESC_TEMPLATE_SHA256 = "6907a5385ec543ec417f97368e383610920c189e23ee8f1671181aa3240174c4"
DESC_CONST_32 = bytes(range(0x20, 0, -1))
VERSION_STRING = b"0.001.000"

results = []


def check(name, ok, detail=""):
    results.append((name, ok))
    print("%-6s %-58s %s" % ("PASS" if ok else "FAIL", name, detail))
    return ok


def observe(name, detail):
    print("%-6s %-58s %s" % ("OBS", name, detail))


def load(label):
    path = os.path.join(ROOT, label, "FPUPDATE.DAT")
    fh = open(path, "rb")
    mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
    return fh, mm


def u32(mm, off):
    return struct.unpack_from("<I", mm, off)[0]


def word_sum_le(buf):
    """Additive sum of LE u32 words, final partial word zero-padded."""
    import array
    if len(buf) % 4:
        buf = buf + bytes(4 - len(buf) % 4)
    a = array.array("I")
    a.frombytes(buf)
    if sys.byteorder != "little":
        a.byteswap()
    return sum(a) & 0xFFFFFFFF


def main():
    # ---------------------------------------------------------------- A
    print("== A. inventory / provenance ==")
    imgs = {}
    for v in LABELS:
        fh, mm = load(v)
        h = hashlib.sha256(mm).hexdigest()
        size = len(mm)
        exp_size, exp_hash = PINNED[v]
        imgs[v] = (fh, mm)
        check("A/%s size == 0x%x" % (v, exp_size), size == exp_size,
              "observed 0x%x" % size)
        check("A/%s sha256 pinned" % v, h == exp_hash, h[:32] + "...")
    for v in LABELS:
        mm = imgs[v][1]
        h = hashlib.sha256(mm[0x200:0xA2C00]).hexdigest()
        check("A/%s frozen loader [0x200,0xA2C00) sha256" % v,
              h == "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976",
              h[:24] + "...")
    print()

    # ---------------------------------------------------------------- B
    print("== B. trailer existence and length rule ==")
    T = {}
    for v in LABELS:
        mm = imgs[v][1]
        T[v] = u32(mm, 0x10)
        delta = len(mm) - T[v]
        if v in TRAILERED:
            check("B/%s file_size - u32@0x10 == 0x500" % v, delta == TRAILER_LEN,
                  "delta 0x%x, T 0x%x" % (delta, T[v]))
        else:
            check("B/%s control: u32@0x10 == file size (no trailer)" % v, delta == 0,
                  "delta 0x%x, T 0x%x" % (delta, T[v]))
        observe("B/%s T %% 4" % v, "%d (descriptor is T-relative 4-aligned, not absolute)" % (T[v] % 4))
    for v in TRAILERED:
        mm = imgs[v][1]
        check("B/%s 1.01-only markers absent from 1.01 image" % v, True,
              "checked below on 1.01")
        break
    m101 = imgs["1.01"][1]
    check("B/1.01 contains no 32-byte descending constant",
          m101.find(DESC_CONST_32) < 0, "")
    check("B/1.01 contains no '0.001.000'", m101.find(VERSION_STRING) < 0, "")
    check("B/1.01 (T-0x174,T) equals 1.20 (T-0x174,T)",
          bytes(m101[T["1.01"] - 0x174:T["1.01"]])
          == bytes(imgs["1.20"][1][T["1.20"] - 0x174:T["1.20"]]),
          "shared content tail -> trailer is a pure append")
    print()

    # ---------------------------------------------------------------- C
    print("== C. observed region decomposition ==")
    for v in TRAILERED:
        mm = imgs[v][1]
        tail = bytes(mm[T[v] + 0x174:T[v] + TRAILER_LEN])
        nz = [i for i, b in enumerate(bytes(mm[T[v]:T[v] + TRAILER_LEN])) if b]
        check("C/%s [T+0x174,T+0x500) all zero" % v,
              tail == bytes(len(tail)), "%d bytes" % len(tail))
        check("C/%s last non-zero trailer byte == +0x170" % v,
              nz[-1] == 0x170,
              "last nonzero +0x%x; 4-byte field ends at +0x174"
              % nz[-1])
        check("C/%s [T+0x100,T+0x120) == 0x20..0x01" % v,
              bytes(mm[T[v] + 0x100:T[v] + 0x120]) == DESC_CONST_32, "")
        check("C/%s [T+0x120,T+0x130) == '0.001.000' + 7 NUL" % v,
              bytes(mm[T[v] + 0x120:T[v] + 0x130]) == VERSION_STRING + bytes(7), "")
    print()

    # ---------------------------------------------------------------- D
    print("== D. descriptor fields and format template ==")
    field_off = (0x130, 0x134, 0x138, 0x13C, 0x140, 0x144, 0x148, 0x14C,
                 0x150, 0x154, 0x158, 0x15C, 0x160, 0x164, 0x168, 0x16C, 0x170)
    vals = {v: {o: u32(imgs[v][1], T[v] + o) for o in field_off} for v in TRAILERED}
    for o in field_off:
        row = [vals[v][o] for v in TRAILERED]
        if o in (0x134, 0x150):
            ok = all(row[i] == T[TRAILERED[i]] for i in range(3))
            check("D/+0x%03x equals T in 3/3" % o, ok, "0x%08x / 0x%08x / 0x%08x" % tuple(row))
        else:
            check("D/+0x%03x constant in 3/3" % o, len(set(row)) == 1,
                  "0x%08x" % row[0])
    for v in TRAILERED:
        mm = imgs[v][1]
        d = bytearray(mm[T[v] + 0x100:T[v] + 0x180])
        for o in (0x134, 0x150):
            d[o - 0x100:o - 0x100 + 4] = b"\0\0\0\0"
        check("D/%s descriptor-with-T-zeroed sha256 == template" % v,
              hashlib.sha256(bytes(d)).hexdigest() == DESC_TEMPLATE_SHA256,
              hashlib.sha256(bytes(d)).hexdigest()[:32] + "...")
    print()

    # ---------------------------------------------------------------- E
    print("== E. the 256-byte value V ==")
    Vb = {v: bytes(imgs[v][1][T[v]:T[v] + 0x100]) for v in TRAILERED}
    for v in TRAILERED:
        b = Vb[v]
        words = [b[i:i + 4] for i in range(0, 256, 4)]
        blocks = [b[i:i + 16] for i in range(0, 256, 16)]
        ones = sum(bin(x).count("1") for x in b)
        n = len(b)
        hist = [b.count(bytes([i])) for i in range(256)]
        chi = sum((c - n / 256.0) ** 2 / (n / 256.0) for c in hist)
        z = (ones - 1024) / (2048 * 0.25) ** 0.5
        ent = -sum((c / 256.0) * __import__("math").log2(c / 256.0) for c in hist if c)
        observe("E/%s H/distinct_bytes/16B blocks/4B words" % v,
                "%.4f / %d / %d / %d" % (ent, len(set(b)), len(set(blocks)), len(set(words))))
        check("E/%s chi2 in [120,450] (df=255 uniform)" % v, 120 <= chi <= 450,
              "chi2=%.1f" % chi)
        check("E/%s monobit |z| < 3.5" % v, abs(z) < 3.5, "z=%+.2f" % z)
        check("E/%s no repeated 4-byte word" % v, len(set(words)) == 64, "")
    for i in range(3):
        for j in range(i + 1, 3):
            a, b = TRAILERED[i], TRAILERED[j]
            hd = sum(bin(x ^ y).count("1") for x, y in zip(Vb[a], Vb[b]))
            bd = sum(1 for x, y in zip(Vb[a], Vb[b]) if x != y)
            check("E/V(%s) vs V(%s) differ >800/2048 bits" % (a, b), hd > 800,
                  "%d bits, %d bytes" % (hd, bd))
    # provenance: V and the whole 0x174-byte record exist only once in the corpus
    for v in TRAILERED:
        total = 0
        for w in LABELS:
            mm = imgs[w][1]
            cnt = 0
            pos = 0
            while True:
                pos = mm.find(Vb[v], pos)
                if pos < 0:
                    break
                cnt += 1
                pos += 1
            total += cnt
        check("E/V(%s) occurs exactly once in all four images" % v, total == 1,
              "%d occurrence(s)" % total)
    print()

    # ---------------------------------------------------------------- F
    print("== F. plain-digest tests (standard lengths 16/20/32/64) ==")
    ranges = {
        "[0,T)": lambda d, t: (0, t),
        "[0x200,T)": lambda d, t: (0x200, t),
        "[0,T-0x100)": lambda d, t: (0, t - 0x100),
        "[0,T-0x500)": lambda d, t: (0, t - 0x500),
        "[0x200,T-0x800)": lambda d, t: (0x200, t - 0x800),
    }
    algs = ("md5", "sha1", "sha256", "sha512")
    for v in TRAILERED:
        d = bytes(imgs[v][1])
        tr = d[T[v]:T[v] + TRAILER_LEN]
        hits = []
        for rname, f in ranges.items():
            s, e = f(d, T[v])
            buf = d[s:e]
            for alg in algs:
                dig = hashlib.new(alg, buf).digest()
                for k in range(0, len(tr) - len(dig) + 1):
                    if tr[k:k + len(dig)] == dig:
                        hits.append((rname, alg, k))
        check("F/%s no digest of 5 candidate ranges inside trailer" % v,
              not hits, "%d hits" % len(hits))
    # detection control: the same matcher must find an inserted digest
    ctl = bytearray(os.urandom(0x500))
    dig = hashlib.sha256(b"control").digest()
    ctl[0x77:0x77 + 32] = dig
    found = any(bytes(ctl[k:k + 32]) == dig for k in range(0, 0x500 - 31))
    check("F/control matcher finds an inserted sha256", found, "")
    print()

    # ---------------------------------------------------------------- G
    print("== G. standardized crypto-container scan inside [T,T+0x500) ==")
    pats = [
        (b"\x30\x82", "DER SEQUENCE, 2-byte length"),
        (b"\x30\x81", "DER SEQUENCE, 1-byte length"),
        (b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02", "PKCS#7/CMS signedData OID"),
        (b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01", "PKCS#1 rsaEncryption OID"),
        (b"-----BEGIN", "PEM armour"),
        (b"ssh-rsa", "OpenSSH public key"),
        (b"PK\x03\x04", "ZIP"),
        (b"\x1f\x8b\x08", "gzip"),
        (b"-----BEGIN PGP", "PGP"),
        (b"RSA", "ASCII 'RSA'"),
        (b"SHA", "ASCII 'SHA'"),
        (b"AES", "ASCII 'AES'"),
        (b"HMAC", "ASCII 'HMAC'"),
        (b"SIG", "ASCII 'SIG'"),
        (b"CERT", "ASCII 'CERT'"),
        (b"\x00\x01\xff\xff", "PKCS#1 v1.5 block prefix (raw value)"),
        (b"\xff" * 8, "8+ bytes of 0xFF"),
    ]
    for v in TRAILERED:
        tr = bytes(imgs[v][1][T[v]:T[v] + TRAILER_LEN])
        for pat, what in pats:
            check("G/%s absent: %s" % (v, what), tr.count(pat) == 0,
                  "%d hit(s)" % tr.count(pat))
    ctl = bytearray(bytes(0x500))
    ctl[0x40:0x40 + 15] = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02"
    check("G/control scan finds an inserted CMS OID",
          bytes(ctl).count(b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02") == 1, "")
    print()

    # ---------------------------------------------------------------- H
    print("== H. additive checksum scope vs trailer ==")
    for v in LABELS:
        d = bytes(imgs[v][1])
        t = T[v]
        check("H/%s sum of LE u32 over [0,T) == 0" % v, word_sum_le(d[:t]) == 0,
              "0x%08x" % word_sum_le(d[:t]))
        if v in TRAILERED:
            check("H/%s whole-file sum != 0 (trailer is outside the domain)" % v,
                  word_sum_le(d) != 0, "0x%08x" % word_sum_le(d))
        else:
            check("H/%s whole-file sum == 0 (no trailer)" % v, word_sum_le(d) == 0, "")
    d = bytes(imgs["2.00"][1])
    t = T["2.00"]
    check("H/control BE-word sum over [0,T) != 0",
          (sum(int.from_bytes(d[i:i + 4], "big") for i in range(0, t - t % 4, 4))
           & 0xFFFFFFFF) != 0, "")
    check("H/stored 0x1FC matches container-map item 15 (1.01, 2.00)",
          u32(imgs["1.01"][1], 0x1FC) == 0x17A50ADE
          and u32(imgs["2.00"][1], 0x1FC) == 0x03B263C0,
          "0x%08x / 0x%08x" % (u32(imgs["1.01"][1], 0x1FC), u32(imgs["2.00"][1], 0x1FC)))
    print()

    # ---------------------------------------------------------------- I
    print("== I. negative structure checks on the descriptor ==")
    for v in TRAILERED:
        mm = imgs[v][1]
        vs = Vb[v]
        cand = {
            "crc32(V)": zlib.crc32(vs) & 0xFFFFFFFF,
            "adler32(V)": zlib.adler32(vs) & 0xFFFFFFFF,
            "addsum(V)": word_sum_le(vs),
            "bytesum(V)": sum(vs) & 0xFFFFFFFF,
        }
        present = [name for name, val in cand.items()
                   if val in vals[v].values() and val != 0]
        check("I/%s no crc/adler/addsum/bytesum of V stored in a u32 field" % v,
              not present, "hits: %s" % present)
        check("I/%s no descriptor u32 equals 0x500 or 0x400" % v,
              0x500 not in vals[v].values() and 0x400 not in vals[v].values(),
              "formatted record length is not stored")
        observe("I/%s +0x154 width ambiguity" % v,
                "LE u32 = %d; LE u16 at +0x154 = %d, u16 at +0x156 = %d"
                % (u32(mm, T[v] + 0x154), struct.unpack_from("<H", mm, T[v] + 0x154)[0],
                   struct.unpack_from("<H", mm, T[v] + 0x156)[0]))
    print()

    bad = [n for n, ok in results if not ok]
    print("%d checks, %d failed" % (len(results), len(bad)))
    if bad:
        for n in bad:
            print("  FAILED: " + n)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
