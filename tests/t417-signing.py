#!/usr/bin/env python3
"""T-417 W4 — signing pipeline: own keys, synthetic end-to-end, stock control.

Generates RSA-2048 TEST keypairs (never Fujifilm material), checks the
SPKI 451B/294B gate, executes the offline sign/verify protocol on a
synthetic container, verifies the STOCK container against Fujifilm's
/etc/.bpub.pem per the T-405 method, and proves the 0x1FC-before-sign
ordering. Also demonstrates the design's literal pkeyutl commands fail
(digest-length / verification failure) and the corrected digest-then-sign
protocol succeeds.

Temp files live under build/ (git-ignored) and are always removed.
Nothing here writes firmware, git, or the camera.
Exit 0 iff all checks pass.
"""
import sys, os, hashlib, struct, subprocess, pathlib, shutil

REPO = pathlib.Path(__file__).resolve().parent.parent
TMP = REPO / "build" / "t417sign-tmp"
SSLC = shutil.which("openssl") or "/usr/bin/openssl"

PASS = 0
FAIL = 0
FAILS = []
def check(ok, msg):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"  PASS {msg}")
    else:
        FAIL += 1
        FAILS.append(msg)
        print(f"  FAIL {msg}")

def run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr).strip()

def additive_sum(buf, extent):
    n = extent // 4
    tot = sum(struct.unpack("<%dI" % n, buf[:n * 4])) & 0xFFFFFFFF
    rem = buf[n * 4:extent]
    if rem:
        tot = (tot + int.from_bytes(rem + b"\x00" * (4 - len(rem)), "little")) & 0xFFFFFFFF
    return tot

def main():
    TMP.mkdir(parents=True, exist_ok=True)
    try:
        return _main()
    finally:
        shutil.rmtree(TMP, ignore_errors=True)

def _main():
    # ---- W4a SPKI gate with self-generated keys ----
    print("== W4a SPKI 451B / DER 294B gate (own TEST keys) ==")
    der_prefix = bytes([0x30, 0x82, 0x01, 0x22, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48,
                        0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0F, 0x00])
    ok451 = True
    for i in range(5):
        priv = TMP / f"priv{i}.pem"
        pub = TMP / f"pub{i}.pem"
        der = TMP / f"pub{i}.der"
        rc, out = run([SSLC, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(priv)])
        if rc != 0:
            ok451 = False
            print(f"  keygen {i} failed: {out}")
            continue
        run([SSLC, "rsa", "-in", str(priv), "-pubout", "-out", str(pub)])
        run([SSLC, "pkey", "-pubin", "-in", str(pub), "-outform", "DER", "-out", str(der)])
        pem_b = pub.read_bytes()
        der_b = der.read_bytes()
        if len(pem_b) != 451 or len(der_b) != 294:
            ok451 = False
        if der_b[:24] != der_prefix:
            ok451 = False
            print(f"  key {i} DER prefix mismatch: {der_b[:24].hex()}")
        if b"-----BEGIN PUBLIC KEY-----" not in pem_b:
            ok451 = False
    check(ok451, "W4a 5/5 self-generated RSA-2048 SPKI == 451B PEM / 294B DER + prefix")
    # stock DER prefix matches same pattern
    stock_pem = (REPO / "firmware/extracted/2.00/linux-rootfs.unpacked/etc/.bpub.pem").read_bytes()
    check(len(stock_pem) == 451 and b"BEGIN PUBLIC KEY" in stock_pem, "W4a stock .bpub.pem is 451B SPKI")
    check(stock_pem.startswith(b"-----BEGIN PUBLIC KEY-----"), "W4a stock header is BEGIN PUBLIC KEY (SPKI)")
    # PKCS#1 control (wrong format, wrong lengths)
    priv0 = TMP / "priv0.pem"
    pk1 = TMP / "pkcs1.pem"
    pk1d = TMP / "pkcs1.der"
    run([SSLC, "rsa", "-in", str(priv0), "-RSAPublicKey_out", "-out", str(pk1)])
    run([SSLC, "rsa", "-in", str(priv0), "-RSAPublicKey_out", "-outform", "DER", "-out", str(pk1d)])
    check(pk1.read_bytes().startswith(b"-----BEGIN RSA PUBLIC KEY-----") and len(pk1.read_bytes()) != 451,
          "W4a PKCS#1 PEM is 'RSA PUBLIC KEY', !=451B (format gate bites)")
    check(len(pk1d.read_bytes()) == 270, "W4a PKCS#1 DER == 270B (not 294B gate)")

    # ---- W4b synthetic end-to-end (corrected protocol) ----
    print("== W4b synthetic container sign/verify (corrected protocol) ==")
    T = 4096
    N = T + 0x500
    img = bytearray(b"A" * N)
    struct.pack_into("<I", img, 0x10, T)  # sum domain end == T (mirrors stock u32@0x10==T)
    hdr = T + 0x100
    struct.pack_into("<I", img, hdr + 0x30, 0)
    struct.pack_into("<I", img, hdr + 0x34, T)
    struct.pack_into("<I", img, hdr + 0x50, T)
    struct.pack_into("<I", img, hdr + 0x54, 0x100)
    struct.pack_into("<I", img, hdr + 0x58, 1)
    struct.pack_into("<I", img, hdr + 0x5C, 1)
    # content edit somewhere in [0,T) (beyond 0x1FC/header)
    img[0x1000:0x1004] = b"\x01\x02\x03\x04"
    # fix 0x1FC BEFORE sign (ordering under test)
    struct.pack_into("<I", img, 0x1FC, 0)
    partial = additive_sum(bytes(img), T)
    struct.pack_into("<I", img, 0x1FC, (-partial) & 0xFFFFFFFF)
    check(additive_sum(bytes(img), T) == 0, "W4b synthetic additive sum == 0 after 0x1FC fix")
    signed = bytes(img[0:T]) + bytes(img[T + 0x100:T + 0x500])
    check(len(signed) == T + 0x400, "W4b signed len == T+0x400 (V excluded)")
    # V sentinel: fill V with pattern, signed must not contain it
    sentinel = bytes([0x7F, 0x31, 0xC2, 0x9A]) * 64
    img[T:T + 0x100] = sentinel
    signed2 = bytes(img[0:T]) + bytes(img[T + 0x100:T + 0x500])
    check(sentinel not in signed2 and sentinel in bytes(img[T:T + 0x100]),
          "W4b V sentinel excluded from signed, present at [T,T+0x100)")
    sfile = TMP / "signed.bin"
    sfile.write_bytes(signed2)
    # corrected sign: dgst -sha256 -sign (== pkeyutl on digest)
    Vfile = TMP / "V.bin"
    rc, out = run([SSLC, "dgst", "-sha256", "-sign", str(TMP / "priv0.pem"), "-out", str(Vfile), str(sfile)])
    check(rc == 0 and len(Vfile.read_bytes()) == 256, "W4b corrected sign (dgst) -> 256B V")
    # corrected verify: dgst -verify
    rc, out = run([SSLC, "dgst", "-sha256", "-verify", str(TMP / "pub0.pem"), "-signature", str(Vfile), str(sfile)])
    check(rc == 0 and "Verified OK" in out, "W4b corrected verify (dgst) -> Verified OK")
    # pkeyutl on DIGEST also works (T-405 method)
    dg = hashlib.sha256(signed2).digest()
    dfile = TMP / "digest.bin"
    dfile.write_bytes(dg)
    rc, out = run([SSLC, "pkeyutl", "-verify", "-pubin", "-inkey", str(TMP / "pub0.pem"),
                   "-pkeyopt", "digest:sha256", "-pkeyopt", "rsa_padding_mode:pkcs1",
                   "-in", str(dfile), "-sigfile", str(Vfile)])
    check(rc == 0 and "Verified Successfully" in out, "W4b pkeyutl-on-digest -> Verified Successfully")
    # cross: wrong key fails
    run([SSLC, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(TMP / "privX.pem")])
    run([SSLC, "rsa", "-in", str(TMP / "privX.pem"), "-pubout", "-out", str(TMP / "pubX.pem")])
    rc, out = run([SSLC, "dgst", "-sha256", "-verify", str(TMP / "pubX.pem"), "-signature", str(Vfile), str(sfile)])
    check(rc != 0, "W4b wrong-key verify fails")
    # DESIGN LITERAL commands must fail (documented divergence)
    litsign = TMP / "V-lit.bin"
    rc, out = run([SSLC, "pkeyutl", "-sign", "-inkey", str(TMP / "priv0.pem"),
                   "-pkeyopt", "digest:sha256", "-pkeyopt", "rsa_padding_mode:pkcs1",
                   "-in", str(sfile), "-out", str(litsign)])
    check(rc != 0, "W4b DESIGN literal 'pkeyutl -sign -in signed.bin' FAILS (invalid digest length)")
    rc, out = run([SSLC, "pkeyutl", "-verify", "-pubin", "-inkey", str(TMP / "pub0.pem"),
                   "-pkeyopt", "digest:sha256", "-pkeyopt", "rsa_padding_mode:pkcs1",
                   "-in", str(sfile), "-sigfile", str(Vfile)])
    check(rc != 0, "W4b DESIGN literal 'pkeyutl -verify -in signed.bin' FAILS (verification failure)")

    # ---- W4c 0x1FC-before-sign ordering ----
    print("== W4c 0x1FC ordering ==")
    check(0x1FC < T, "W4c 0x1FC inside [0,T) (signed + summed)")
    # sign-then-fix order breaks signature: fix 0x1FC AFTER signing
    img2 = bytearray(bytes(img))
    # img currently has correct 0x1FC + sentinel V. Corrupt 0x1FC, re-fix, keep old V.
    struct.pack_into("<I", img2, 0x1FC, 0)
    p2 = additive_sum(bytes(img2), T)
    struct.pack_into("<I", img2, 0x1FC, (-p2) & 0xFFFFFFFF)
    # img2 differs from img only... actually img2 same as img (refixed same way). Do real
    # ordering mutant: change a content byte AFTER sign, then refix sum (bytes change -> V stale).
    img3 = bytearray(bytes(img))
    img3[0x800] ^= 0xFF
    struct.pack_into("<I", img3, 0x1FC, 0)
    p3 = additive_sum(bytes(img3), T)
    struct.pack_into("<I", img3, 0x1FC, (-p3) & 0xFFFFFFFF)
    check(additive_sum(bytes(img3), T) == 0, "W4c post-sign content+refx sum == 0 (sum ok, sig stale)")
    s3 = TMP / "signed3.bin"
    s3.write_bytes(bytes(img3[0:T]) + bytes(img3[T + 0x100:T + 0x500]))
    rc, out = run([SSLC, "dgst", "-sha256", "-verify", str(TMP / "pub0.pem"), "-signature", str(Vfile), str(s3)])
    check(rc != 0, "W4c sign-before-content-change -> verify FAILS (ordering load-bearing)")
    # stale 0x1FC (content changed, sum NOT refixed) -> sum fails
    img4 = bytearray(bytes(img))
    img4[0x801] ^= 0xFF
    check(additive_sum(bytes(img4), T) != 0, "W4c stale 0x1FC -> sum != 0")
    # header mutants
    def hdr_ok(buf):
        return (struct.unpack_from("<I", buf, hdr + 0x30)[0] == 0 and
                struct.unpack_from("<I", buf, hdr + 0x34)[0] == T and
                struct.unpack_from("<I", buf, hdr + 0x50)[0] == T and
                struct.unpack_from("<I", buf, hdr + 0x54)[0] == 0x100)
    check(hdr_ok(img), "W4c header self-consistency holds")
    mh = bytearray(img)
    struct.pack_into("<I", mh, hdr + 0x34, T + 1)
    check(not hdr_ok(mh), "W4c mutant data_len T+1 breaks self-consistency")
    ms = bytearray(img)
    struct.pack_into("<I", ms, hdr + 0x54, 0xFF)
    check(not hdr_ok(ms), "W4c mutant sig_len 0xFF breaks self-consistency")

    # ---- W4d STOCK control vs Fujifilm key (T-405 method) ----
    print("== W4d stock verify vs Fujifilm .bpub.pem ==")
    stock_path = REPO / "firmware/original/2.00/FPUPDATE.DAT"
    with open(stock_path, "rb") as f:
        f.seek(0)
        S = os.path.getsize(stock_path)
        Tstk = 0x09E1D16A
        # stream signed hash without materializing 165M file
        h = hashlib.sha256()
        remaining = Tstk
        f.seek(0)
        while remaining:
            chunk = f.read(min(1 << 20, remaining))
            h.update(chunk)
            remaining -= len(chunk)
        f.seek(Tstk + 0x100)
        h.update(f.read(0x400))
        dg_stock = h.digest()
        f.seek(Tstk)
        Vstock = f.read(0x100)
        # sanity: V offset narrative
        check(len(Vstock) == 0x100 and S == Tstk + 0x500, "W4d stock geometry S==T+0x500")
    print(f"    stock SHA256(signed) = {dg_stock.hex()[:16]}...")
    check(dg_stock.hex().startswith("b9ef8b7a"), "W4d stock digest prefix b9ef8b7a (T-405 match)")
    pub_fuji = str(REPO / "firmware/extracted/2.00/linux-rootfs.unpacked/etc/.bpub.pem")
    dfile = TMP / "stock_digest.bin"
    dfile.write_bytes(dg_stock)
    vfile = TMP / "stock_V.bin"
    vfile.write_bytes(Vstock)
    rc, out = run([SSLC, "pkeyutl", "-verify", "-pubin", "-inkey", pub_fuji,
                   "-pkeyopt", "digest:sha256", "-pkeyopt", "rsa_padding_mode:pkcs1",
                   "-in", str(dfile), "-sigfile", str(vfile)])
    check(rc == 0 and "Verified Successfully" in out, "W4d stock verifies vs Fujifilm key (pkeyutl/digest)")
    # dgst form on stock message (needs signed file; stream it)
    sfile = TMP / "stock_signed.bin"
    with open(stock_path, "rb") as f, open(sfile, "wb") as g:
        g.write(f.read(Tstk))
        f.seek(Tstk + 0x100)
        g.write(f.read(0x400))
    rc, out = run([SSLC, "dgst", "-sha256", "-verify", pub_fuji, "-signature", str(vfile), str(sfile)])
    check(rc == 0 and "Verified OK" in out, "W4d stock verifies vs Fujifilm key (dgst/message)")
    rc, out = run([SSLC, "dgst", "-sha256", "-verify", str(TMP / "pub0.pem"), "-signature", str(vfile), str(sfile)])
    check(rc != 0, "W4d stock FAILS vs owner test key (wrong key)")
    # design-literal on stock also fails
    rc, out = run([SSLC, "pkeyutl", "-verify", "-pubin", "-inkey", pub_fuji,
                   "-pkeyopt", "digest:sha256", "-pkeyopt", "rsa_padding_mode:pkcs1",
                   "-in", str(sfile), "-sigfile", str(vfile)])
    check(rc != 0, "W4d design-literal pkeyutl-on-message FAILS on stock too")

    print(f"T417 signing PASS={PASS} FAIL={FAIL}")
    if FAILS:
        for f in FAILS:
            print("  - " + f)
    return 1 if FAIL else 0

if __name__ == "__main__":
    sys.exit(main())
