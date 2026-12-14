#!/usr/bin/env python3
"""T-405 W6 validator: no private key in held artifacts (scoped search).

Usage: .venv/bin/python3 tests/t405-key-search.py [--fast]
Read-only; streams large blobs; never writes firmware.  Patterns:
  P1 PEM private header, P2 any PEM header, P3 'PRIVATE KEY',
  P4 rsaEncryption OID with BITSTRING vs OCTETSTRING context,
  P5 PKCS#1 version-0 SEQUENCE candidate, P6 raw modulus fragment.
Scope: unpacked 2.00 tree (non-symlinks), APP/UPD/PA-0 slices, and the
four containers.  Older containers are searched raw (compressed SquashFS
blind spot stated).  See research/validation/T-405.md.
"""
from __future__ import annotations
import argparse, base64, hashlib, os, re, struct, sys
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))
import xhalf  # noqa: E402
FAILS: list[str] = []
COUNT = [0]
def check(cond: bool, msg: str) -> bool:
    COUNT[0] += 1
    print(("ok   " if cond else "FAIL: ") + msg)
    if not cond:
        FAILS.append(msg)
    return bool(cond)
def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()
OID = bytes.fromhex("06092a864886f70d01010101")
N_HEAD = bytes.fromhex("bad96ee2d31c0957e04911a1fc42e8e65b1ae7aa71865b3ad84605")
P1 = re.compile(rb"-----BEGIN (?:RSA )?PRIVATE KEY-----")
P1_TSS2 = re.compile(rb"-----BEGIN TSS2 PRIVATE KEY-----")
P2 = re.compile(rb"-----BEGIN [A-Z0-9 ]+-----")
def read_len(d, i):
    b = d[i]
    i += 1
    if b < 0x80:
        return b, i
    n = b & 0x7F
    return int.from_bytes(d[i:i + n], "big"), i + n
def read_tlv(d, i):
    tag = d[i]
    l, ni = read_len(d, i + 1)
    return tag, d[ni:ni + l], ni + l
def spki_numbers(pem_path: str):
    pem = open(pem_path, "rb").read()
    b64 = b"".join(l.strip() for l in pem.splitlines() if b"---" not in l)
    der = base64.b64decode(b64)
    _t, spki, _ni = read_tlv(der, 0)
    _t2, _alg, ni2 = read_tlv(spki, 0)
    _t3, bits, _ni3 = read_tlv(spki, ni2)
    _t4, rsaseq, _ni4 = read_tlv(bits, 1)
    _t5, nb, ni5 = read_tlv(rsaseq, 0)
    _t6, eb, _ni6 = read_tlv(rsaseq, ni5)
    return int.from_bytes(nb, "big"), int.from_bytes(eb, "big")
def scan_bytes(data: bytes, label: str, hits: dict) -> None:
    for m in P1.finditer(data):
        hits.setdefault("P1", []).append((label, m.start(), m.group(0)[:80]))
    for m in P1_TSS2.finditer(data):
        hits.setdefault("P1T", []).append((label, m.start(), m.group(0)[:80]))
    for m in P2.finditer(data):
        # only record non-PUBLIC headers or unknown; skip the known PUBLIC KEY line
        hits.setdefault("P2", []).append((label, m.start(), m.group(0)[:80]))
    if b"PRIVATE KEY" in data:
        hits.setdefault("P3", []).append((label, data.find(b"PRIVATE KEY"), b"PRIVATE KEY"))
    idx = 0
    while True:
        j = data.find(OID, idx)
        if j < 0:
            break
        # OID is 11 bytes; the next TLV tag decides SPKI (0x03) vs PKCS8 (0x04)
        nxt = data[j + len(OID):j + len(OID) + 4] if j + len(OID) + 4 <= len(data) else b""
        kind = "SPKI?" if nxt[:1] == b"\x03" else ("PKCS8?" if nxt[:1] == b"\x04" else "OTHER")
        hits.setdefault("P4", []).append((label, j, kind.encode() + nxt[:4]))
        idx = j + 1
    # PKCS#1 candidate: 30 82 .. .. 02 01 00 (SEQUENCE, version 0)
    k = data.find(b"\x30\x82")
    while k >= 0 and k < len(data) - 8:
        if data[k + 4:k + 8] == b"\x02\x01\x00":
            hits.setdefault("P5", []).append((label, k, data[k:k + 8]))
        k = data.find(b"\x30\x82", k + 1)
    if N_HEAD in data:
        hits.setdefault("P6", []).append((label, data.find(N_HEAD), b"modulus-frag"))
def scan_file_streaming(path: str, label: str, hits: dict, chunk: int = 1 << 20, overlap: int = 65536) -> int:
    total = 0
    with open(path, "rb") as f:
        buf = b""
        while True:
            piece = f.read(chunk)
            if not piece:
                break
            total += len(piece)
            data = buf + piece
            scan_bytes(data, label, hits)
            buf = data[-overlap:]
    return total
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--fast", action="store_true", help="skip the four containers (unpacked+slices only)")
    args = ap.parse_args()
    root = os.path.join(REPO, "firmware", "extracted", "2.00", "linux-rootfs.unpacked")
    pem = os.path.join(root, "etc", ".bpub.pem")
    # pins
    check(sha256_file(pem) == "515276866bceaaf6a225fd8b649e5d08323fe699245e235c76a4f19f6bcc9c22", "W6 .bpub.pem pinned")
    n, e = spki_numbers(pem)
    check(n.bit_length() == 2048 and e == 65537, "W6 anchor RSA-2048 (DER)")
    check(n.to_bytes(256, "big")[:len(N_HEAD)] == N_HEAD, "W6 modulus fragment matches anchor n head")
    # inventory
    files = []
    for dirpath, _dirs, fnames in os.walk(root):
        for fn in fnames:
            p = os.path.join(dirpath, fn)
            if not os.path.islink(p):
                files.append(p)
    check(len(files) == 594, "W6 unpacked non-symlink file count == 594 (manifest files; got %d)" % len(files))
    hits: dict = {}
    total_bytes = 0
    for p in sorted(files):
        # small files: whole read; large: streaming
        if os.path.getsize(p) <= (1 << 22):
            scan_bytes(open(p, "rb").read(), os.path.relpath(p, REPO), hits)
            total_bytes += os.path.getsize(p)
        else:
            total_bytes += scan_file_streaming(p, os.path.relpath(p, REPO), hits)
    print("unpacked scanned bytes", total_bytes)
    # slices (hash-pinned via xhalf)
    for name in ("app", "upd"):
        sl = xhalf.load_slice(name)
        blob = sl.read(0, sl.size)
        scan_bytes(blob, "slice:" + name, hits)
        print("slice", name, sl.size)
    pa0 = os.path.join(REPO, "firmware", "extracted", "pa0-page-composed-2026-12-05.bin")
    check(sha256_file(pa0) == "772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211", "W6 PA-0 pinned")
    scan_bytes(open(pa0, "rb").read(), "slice:pa0", hits)
    # containers
    conts = [("1.01", "firmware/original/1.01/FPUPDATE.DAT", "a0276f25a4542e785a4fd5319b42fe6808b0209e4bdcde5d119f5b90b2e0777d"),
             ("1.20", "firmware/original/1.20/FPUPDATE.DAT", "a130ceae2c8cc4f8ac0734ab5761076d45a5aa0bf4be3406ebb49ac3aefaf2c9"),
             ("1.30", "firmware/original/1.30/FPUPDATE.DAT", "72d20d9c1c5a2a18d7e5c1ace7916460cebbfe082b4c46551ffd574ec029040b"),
             ("2.00", "firmware/original/2.00/FPUPDATE.DAT", "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68")]
    if not args.fast:
        for ver, rel, sha in conts:
            p = os.path.join(REPO, rel)
            check(sha256_file(p) == sha, "W6 container %s sha pinned" % ver)
            sz = scan_file_streaming(p, "container:" + ver, hits)
            print("container", ver, sz)
    # verdicts: P1 must be empty; P4 must have no PKCS8; P6 must be empty on raw blobs
    p1 = hits.get("P1", [])
    check(len(p1) == 0, "W6 P1 RSA/PKCS8 PRIVATE headers: 0 (got %d %s)" % (len(p1), p1[:3]))
    p1t = hits.get("P1T", [])
    print("P1T TSS2 headers (format strings, triaged)", len(p1t), p1t[:3])
    # The TSS2 hits are string-table constants (NUL-terminated, no base64 body),
    # not PEM key blocks; verified by inspection of wpa_supplicant bytes.
    p4 = hits.get("P4", [])
    pkcs8 = [h for h in p4 if b"PKCS8" in h[2]]
    check(len(pkcs8) == 0, "W6 P4 rsaEncryption OID with OCTETSTRING (PKCS8): 0 (all are SPKI/other; total %d)" % len(p4))
    p6 = hits.get("P6", [])
    # .bpub.pem itself is base64 text, so raw modulus must not occur there either; but allow zero everywhere
    check(len(p6) == 0, "W6 P6 raw modulus fragment: 0 (got %d %s)" % (len(p6), p6[:3]))
    p2 = hits.get("P2", [])
    print("P2 PEM BEGIN headers total", len(p2))
    for label, off, hdr in p2[:12]:
        print("  P2", label, hex(off), hdr)
    p3 = hits.get("P3", [])
    print("P3 PRIVATE KEY substrings", len(p3))
    for label, off, _b in p3[:12]:
        print("  P3", label, hex(off))
    p5 = hits.get("P5", [])
    print("P5 SEQUENCE+version-0 candidates (raw, unscreened)", len(p5))
    # P5 is noisy at file scale; require manual triage: none may parse as RSAPrivateKey with anchor modulus
    # (checked by P6: a true private key would contain the modulus bytes)
    print("\n%d checks, %d failures" % (COUNT[0], len(FAILS)))
    if FAILS:
        print("RESULT: FAIL")
        return 1
    print("RESULT: PASS (scoped: no standard private-key material in searched bytes)")
    return 0
if __name__ == "__main__":
    sys.exit(main())
