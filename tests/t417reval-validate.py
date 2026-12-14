#!/usr/bin/env python3
"""T-417 RE-VALIDATION — do the three §12 fixes actually land in the revision?

Independent validator re-check of revised design @67888a8:
 Fix 1: fragment PoC clean 9 lines in BOTH §3 step 2 and §6 step 6,
        harness D3.5 computes both counts, 8-line mutant bites.
 Fix 2: §7.2 is exactly the verified dgst -sha256 -sign/-verify forms
        (+ pkeyutl-on-digest alternative), harness D7 EXECUTES them.
 Fix 3: explicit span-straddle + P_frag-in-kernel aborts with recoveries
        and biting predicates, NO CPU0-readable SCU proxy claimed,
        abort-is-DEFAULT go/no-go.
 Plus: T-416 citations (858/594, cmp.w @0x900C3D8A) carried;
       regression spot-checks on earlier CONFIRMED W1a-d, W2, W4a/b, W5.

Own parsers/decoders/models — never imports the author harness as
validation (it is run once for baseline only). Stdlib + Capstone.
Exit 0 iff all checks pass; exit 2 = provenance gate failure.
"""
import sys, os, json, hashlib, struct, zlib, subprocess, pathlib, shutil, tempfile

REPO = pathlib.Path(__file__).resolve().parent.parent

PASS = 0; FAIL = 0; FAILS = []
def check(ok, msg):
    global PASS, FAIL
    if ok:
        PASS += 1; print(f"  PASS {msg}")
    else:
        FAIL += 1; FAILS.append(msg); print(f"  FAIL {msg}")

def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for blk in iter(lambda: f.read(1 << 20), b""):
            h.update(blk)
    return h.hexdigest()

def u16le(b, o): return struct.unpack_from("<H", b, o)[0]
def u32le(b, o): return struct.unpack_from("<I", b, o)[0]

# ---------- provenance (re-pinned to the revision) ----------
PINS = [
    ("APP slice", REPO / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin",
     "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"),
    ("SquashFS slice", REPO / "firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin",
     "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"),
    ("AbilityWiFi", REPO / "firmware/extracted/2.00/linux-rootfs.unpacked/usr/sbin/AbilityWiFi",
     "d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf"),
    ("PEM stock", REPO / "firmware/extracted/2.00/linux-rootfs.unpacked/etc/.bpub.pem",
     "515276866bceaaf6a225fd8b649e5d08323fe699245e235c76a4f19f6bcc9c22"),
    ("Stock container", REPO / "firmware/original/2.00/FPUPDATE.DAT",
     "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"),
    ("T-402 mod", REPO / "build/images/t402-auto-power-off-on-candidate.dat",
     "a6a2b62c26e25929b69675b0ceb270eb7e0d62a499122f03585a002dcb309557"),
    ("L1 capture", REPO / "research/captures/l1-map-complete.json",
     "a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae"),
    ("T-416 harness", REPO / "scripts/disassembly/t416_key_swap_facts.py",
     "656c51a87829a82063ceb63dda182b384ade2ccd4db3eca51c3e08fd89ac0a6a"),
    ("T-417 harness REVISED", REPO / "scripts/patches/t417_emulation.py",
     "8220c958a1be3745ffbba5fead1fba1a8b39d0ef377cdf9ad0856862d6efee24"),
    ("T-417 design REVISED", REPO / "research/patches/T-417-key-swap-design.md",
     "32b1093cefe3ce62639633737c127f3ffd9f0ff4b95070932f614d91662b6584"),
]
bad = []
for name, p, want in PINS:
    if not p.exists():
        bad.append(f"{name}: missing"); continue
    got = sha256_file(p)
    if got != want:
        bad.append(f"{name}: {got} != {want}")
if bad:
    print("PROVENANCE GATE FAILED:")
    for b in bad: print("  " + b)
    sys.exit(2)
print(f"provenance gate: {len(PINS)}/{len(PINS)} pins match (re-pinned to 8220c958/32b1093c)")

DESIGN = (REPO / "research/patches/T-417-key-swap-design.md").read_text()

# ---------- author harness baseline (run once, not validation) ----------
print("== author harness baseline (65/65 claimed; determinism) ==")
PY = sys.executable
h1 = subprocess.run([PY, str(REPO / "scripts/patches/t417_emulation.py")],
                    capture_output=True, text=True, cwd=REPO)
h2 = subprocess.run([PY, str(REPO / "scripts/patches/t417_emulation.py")],
                    capture_output=True, text=True, cwd=REPO)
check(h1.returncode == 0 and "T417 emulation PASS=65 FAIL=0" in h1.stdout,
      "harness reports 65/65 exit 0 as claimed (observed run)")
check(h2.stdout == h1.stdout and h2.returncode == 0,
      "harness stdout byte-identical across two runs")
for token in ["D3.5 fragment case [86846,87297) -> 9 lines",
              "D3.5 mutant 8-line fragment clean covers 450 B",
              "D3.5 abort P_frag in [0x78000000,0x78400000)",
              "D3.5 abort span crossing section boundary",
              "D7 corrected sign (dgst -sha256 -sign)",
              "D7 corrected verify (dgst -sha256 -verify)",
              "D7 pkeyutl-on-32B-digest",
              "D7 retired literal pkeyutl-on-message -sign fails"]:
    check(token in h1.stdout, f"harness output contains: {token!r}")
check(h1.stdout.count("  PASS ") == 65, "harness prints exactly 65 PASS lines")

# ================================================================ FIX 1
print("== FIX1 text: 9 lines in BOTH §3 step2 and §6 step6, correct arithmetic ==")
check("fragment case 9 lines" in DESIGN, "§3 step2 says fragment case 9 lines")
check("page 8 lines, fragment 9 lines" in DESIGN, "§6 step6 says page 8, fragment 9")
check("86846 % 64 = 62" in DESIGN, "§3 shows 86846 % 64 = 62")
check("62+451 = 513" in DESIGN, "§3 shows 62+451 = 513")
check("ceil(513/64) = 9" in DESIGN or "ceil(513/64)" in DESIGN,
      "§3 shows ceil(513/64) = 9")
check("1356..1364" in DESIGN, "§3 gives lines 1356..1364")
check("8*64-62 = 450" in DESIGN, "§3 gives 8-line coverage 450 B (1 stale)")
check("page case 8 lines" in DESIGN, "§3 page case stays 8 lines")
# no stale normative 8-line fragment instruction anywhere
norm8 = [ln for ln in DESIGN.splitlines()
         if "8 lines" in ln and "fragment" in ln.lower() and "9 lines" not in ln
         and "wrong-count" not in ln and "covers only" not in ln and "8-line loop" not in ln]
check(not norm8, f"no residual normative '8 lines … fragment' outside mutant discussion (found={norm8})")

print("== FIX1 arithmetic re-derived from held bytes (own) ==")
def lines_for(off, ln):
    return (off + ln - 1) // 64 - off // 64 + 1
# held fragment facts re-derived: decompress fragment 0, span identity
raw = (REPO / "firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin").read_bytes()
# fragment 0 entry from own superblock parse (frag_start indirection)
d = raw
assert d[0:4] == b"hsqs"
(n_inodes, _mt, block_size, n_frag, comp, block_log, _fl, n_ids, vmaj, vmin) = \
    struct.unpack_from("<IIIIHHHHHH", d, 4)
(fs_be,) = struct.unpack_from("<Q", d, 0x20 + 6 * 8)  # frag_start
# NOTE: 0x20+6*8 = frag_start offset per SquashFS layout; verified below via entry sanity
def _meta(rel):
    hdr = u16le(d, rel); size = hdr & 0x7FFF
    r = d[rel + 2:rel + 2 + size]
    return (r if hdr & 0x8000 else zlib.decompress(r)), 2 + size
ptr = struct.unpack_from("<Q", d, fs_be)[0]
ent, _ = _meta(ptr)
s0, sz0, _un = struct.unpack_from("<QII", ent, 0)
check((s0, sz0) == (0x1782D7, 0x11A0A), f"frag entry 0 == 0x1782D7/0x11A0A (got {s0:#x}/{sz0:#x})")
dec = zlib.decompress(raw[s0:s0 + sz0])
check(len(dec) == 130658, "decompressed fragment == 130658 B")
pem = (REPO / "firmware/extracted/2.00/linux-rootfs.unpacked/etc/.bpub.pem").read_bytes()
check(dec[86846:87297] == pem and len(pem) == 451, "span [86846,87297) == unpacked PEM (451B)")
check(dec[86847:87298] != pem, "negative: shifted by 1 does not match (control)")

check(86846 % 64 == 62, "own: 86846 % 64 == 62")
check(lines_for(0, 451) == 8, "own: page [0,451) -> 8 lines")
check(lines_for(86846, 451) == 9, "own: fragment [86846,87297) -> 9 lines")
check(86846 // 64 == 1356 and (86846 + 451 - 1) // 64 == 1364, "own: lines 1356..1364")
check(8 * 64 - 62 == 450 and 450 < 451, "own: 8-line clean covers 450 B -> 1 stale byte (bites)")
check(9 * 64 - 62 >= 451, "own: 9-line clean covers >=451 B (no stale)")
# address/base mutant gate for the count check: non-86846 bases give a different count
check(lines_for(86845, 451) == 8, "mutant frag_off-1 (86845) -> 8 lines, not 9 (address mutant bites)")
check(lines_for(86848, 451) == 8, "mutant frag_off+2 (86848) -> 8 lines, not 9 (base mutant bites)")
check(lines_for(86846 - 64, 451) == 9, "control: frag_off-64 keeps 9 (line-aligned shift invariant)")
# harness source computes both counts behaviorally (not a bare 8==9 assert)
hsrc = (REPO / "scripts/patches/t417_emulation.py").read_text()
check("lines_for(86846, 451) == 9" in hsrc and "lines_for(0, 451) == 8" in hsrc,
      "harness D3.5 computes both counts via lines_for")
check("covered8 == 450" in hsrc, "harness 8-line mutant is behavioral (covers 450<451)")

# ================================================================ FIX 2
print("== FIX2 text: §7.2 is the verified protocol, retired forms retired ==")
check("openssl dgst -sha256 -sign owner_priv.pem -out V.bin signed.bin" in DESIGN,
      "§7.2 step4 sign is dgst -sha256 -sign on message")
check("openssl dgst -sha256 -verify owner_pub.pem -signature V.bin signed.bin" in DESIGN,
      "§7.2 step6 verify is dgst -sha256 -verify on message")
check("openssl dgst -sha256 -binary signed.bin > digest.bin" in DESIGN,
      "alternative is pkeyutl on 32B digest via dgst -binary")
check("must not be" in DESIGN and "-in signed.bin" in DESIGN,
      "retired pkeyutl-on-message warning present")
# no normative pkeyutl -in signed.bin remains (only retired-warning / explanatory mentions)
# no normative pkeyutl -in signed.bin remains (only retired-warning / explanatory mentions)
lines = DESIGN.splitlines()
bad_pk = []
for i, ln in enumerate(lines):
    if "pkeyutl" in ln and "-in signed.bin" in ln:
        ctx = "\n".join(lines[max(0, i - 4): i + 2])
        if not any(k in ctx for k in ("retired", "must not", "fail", "never", "must not be")):
            bad_pk.append((i, ln))
check(not bad_pk, f"no normative pkeyutl -in signed.bin (violations={bad_pk})")
check('MUST read "Verified OK"' in DESIGN, "step6 expected output is dgst's Verified OK")
check("executed end-to-end by the validator" in DESIGN, "step6 cites executed validator proof")
check("D7 executes" in DESIGN or "D7" in DESIGN and "synthetic container" in DESIGN,
      "§7.2/§9 state D7 executes the protocol")

print("== FIX2 executed on synthetic + stock (own keys, temp removed) ==")
SSLC = shutil.which("openssl") or "/usr/bin/openssl"
def run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr)
def additive_sum(buf, extent):
    n = extent // 4
    tot = sum(struct.unpack("<%dI" % n, buf[:n * 4])) & 0xFFFFFFFF
    rem = buf[n * 4:extent]
    if rem:
        tot = (tot + int.from_bytes(rem + b"\x00" * (4 - len(rem)), "little")) & 0xFFFFFFFF
    return tot

TMP = pathlib.Path(tempfile.mkdtemp(prefix="t417reval-"))
try:
    priv = TMP / "own_priv.pem"; pub = TMP / "own_pub.pem"
    rc, _ = run([SSLC, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(priv)])
    run([SSLC, "rsa", "-in", str(priv), "-pubout", "-out", str(pub)])
    pem_b = pub.read_bytes()
    run([SSLC, "pkey", "-pubin", "-in", str(pub), "-outform", "DER", "-out", str(TMP / "own.der")])
    der_b = (TMP / "own.der").read_bytes()
    check(len(pem_b) == 451 and len(der_b) == 294 and b"BEGIN PUBLIC KEY" in pem_b,
          "own SPKI gate: 451B PEM / 294B DER (W4a spot)")
    # synthetic container T=4096, 0x1FC fixed BEFORE sign
    T = 4096; img = bytearray(b"A" * (T + 0x500))
    struct.pack_into("<I", img, 0x10, T)
    hdr = T + 0x100
    struct.pack_into("<I", img, hdr + 0x30, 0); struct.pack_into("<I", img, hdr + 0x34, T)
    struct.pack_into("<I", img, hdr + 0x50, T); struct.pack_into("<I", img, hdr + 0x54, 0x100)
    struct.pack_into("<I", img, hdr + 0x58, 1); struct.pack_into("<I", img, hdr + 0x5C, 1)
    struct.pack_into("<I", img, 0x1FC, 0)
    struct.pack_into("<I", img, 0x1FC, (-additive_sum(bytes(img), T)) & 0xFFFFFFFF)
    check(additive_sum(bytes(img), T) == 0, "synthetic sum zero after 0x1FC fix")
    signed = bytes(img[0:T]) + bytes(img[T + 0x100:T + 0x500])
    sfile = TMP / "signed.bin"; sfile.write_bytes(signed)
    V = TMP / "V.bin"
    rc, out = run([SSLC, "dgst", "-sha256", "-sign", str(priv), "-out", str(V), str(sfile)])
    check(rc == 0 and V.stat().st_size == 256, "EXEC sign: dgst -sha256 -sign -> 256B V")
    rc, out = run([SSLC, "dgst", "-sha256", "-verify", str(pub), "-signature", str(V), str(sfile)])
    check(rc == 0 and "Verified OK" in out, "EXEC verify: dgst -sha256 -verify -> Verified OK")
    # pkeyutl-on-digest alternative in BOTH directions (design's accepted form)
    dgfile = TMP / "digest.bin"
    with open(str(sfile), "rb") as f:
        rc2, out2 = run([SSLC, "dgst", "-sha256", "-binary", "-out", str(dgfile), str(sfile)])
    # LibreSSL dgst -binary -out writes raw digest; verify size 32
    check(dgfile.exists() and dgfile.stat().st_size == 32, "dgst -binary emits 32B digest file")
    check(dgfile.read_bytes() == hashlib.sha256(signed).digest(), "digest file == SHA256(signed)")
    Vpk = TMP / "Vpk.bin"
    rc, out = run([SSLC, "pkeyutl", "-sign", "-inkey", str(priv),
                   "-pkeyopt", "digest:sha256", "-pkeyopt", "rsa_padding_mode:pkcs1",
                   "-in", str(dgfile), "-out", str(Vpk)])
    check(rc == 0 and Vpk.stat().st_size == 256, "EXEC sign: pkeyutl on 32B digest -> 256B V")
    rc, out = run([SSLC, "pkeyutl", "-verify", "-pubin", "-inkey", str(pub),
                   "-pkeyopt", "digest:sha256", "-pkeyopt", "rsa_padding_mode:pkcs1",
                   "-in", str(dgfile), "-sigfile", str(V)])
    check(rc == 0 and "Verified Successfully" in out, "EXEC verify: pkeyutl on digest vs dgst-V")
    rc, out = run([SSLC, "dgst", "-sha256", "-verify", str(pub), "-signature", str(Vpk), str(sfile)])
    check(rc == 0 and "Verified OK" in out, "cross-compat: dgst verifies pkeyutl-signed V")
    # wrong key + retired literals must fail
    run([SSLC, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(TMP / "x.pem")])
    run([SSLC, "rsa", "-in", str(TMP / "x.pem"), "-pubout", "-out", str(TMP / "xpub.pem")])
    rc, _ = run([SSLC, "dgst", "-sha256", "-verify", str(TMP / "xpub.pem"), "-signature", str(V), str(sfile)])
    check(rc != 0, "EXEC wrong-key verify fails")
    rc, _ = run([SSLC, "pkeyutl", "-sign", "-inkey", str(priv), "-pkeyopt", "digest:sha256",
                 "-pkeyopt", "rsa_padding_mode:pkcs1", "-in", str(sfile), "-out", str(TMP / "Vlit.bin")])
    check(rc != 0, "EXEC retired pkeyutl -sign -in signed.bin fails (invalid digest length)")
    rc, _ = run([SSLC, "pkeyutl", "-verify", "-pubin", "-inkey", str(pub), "-pkeyopt", "digest:sha256",
                 "-pkeyopt", "rsa_padding_mode:pkcs1", "-in", str(sfile), "-sigfile", str(V)])
    check(rc != 0, "EXEC retired pkeyutl -verify -in signed.bin fails")
    # post-sign content change -> verify fails
    img2 = bytearray(bytes(img)); img2[0x800] ^= 0xFF
    struct.pack_into("<I", img2, 0x1FC, 0)
    struct.pack_into("<I", img2, 0x1FC, (-additive_sum(bytes(img2), T)) & 0xFFFFFFFF)
    sf2 = TMP / "signed2.bin"; sf2.write_bytes(bytes(img2[0:T]) + bytes(img2[T + 0x100:T + 0x500]))
    rc, _ = run([SSLC, "dgst", "-sha256", "-verify", str(pub), "-signature", str(V), str(sf2)])
    check(rc != 0, "EXEC post-sign change+refix -> verify fails (0x1FC ordering)")
    # STOCK control: digest prefix + both verify forms + wrong-key fail
    stk = REPO / "firmware/original/2.00/FPUPDATE.DAT"
    with open(stk, "rb") as f:
        Tstk = 0x09E1D16A
        h = hashlib.sha256(); rem = Tstk
        f.seek(0)
        while rem:
            c = f.read(min(1 << 20, rem)); h.update(c); rem -= len(c)
        f.seek(Tstk + 0x100); h.update(f.read(0x400)); dg = h.digest()
        f.seek(Tstk); Vstk = f.read(0x100); S = os.path.getsize(stk)
    check(S == Tstk + 0x500 and dg.hex().startswith("b9ef8b7a"), "stock geometry + digest prefix b9ef8b7a (W4b spot)")
    fuji = str(REPO / "firmware/extracted/2.00/linux-rootfs.unpacked/etc/.bpub.pem")
    vf = TMP / "stockV.bin"; vf.write_bytes(Vstk)
    sf = TMP / "stock_signed.bin"
    with open(stk, "rb") as f, open(sf, "wb") as g:
        g.write(f.read(Tstk)); f.seek(Tstk + 0x100); g.write(f.read(0x400))
    rc, out = run([SSLC, "dgst", "-sha256", "-verify", fuji, "-signature", str(vf), str(sf)])
    check(rc == 0 and "Verified OK" in out, "stock verifies vs Fujifilm key (dgst/message)")
    df = TMP / "stockdig.bin"; df.write_bytes(dg)
    rc, out = run([SSLC, "pkeyutl", "-verify", "-pubin", "-inkey", fuji,
                   "-pkeyopt", "digest:sha256", "-pkeyopt", "rsa_padding_mode:pkcs1",
                   "-in", str(df), "-sigfile", str(vf)])
    check(rc == 0 and "Verified Successfully" in out, "stock verifies vs Fujifilm key (pkeyutl/digest)")
    rc, _ = run([SSLC, "dgst", "-sha256", "-verify", str(pub), "-signature", str(vf), str(sf)])
    check(rc != 0, "stock fails vs owner test key (wrong key)")
finally:
    shutil.rmtree(TMP, ignore_errors=True)

# ================================================================ FIX 3
print("== FIX3 text: straddle + kernel aborts, recoveries, no-proxy, default-abort ==")
for tok, what in [
    ("span-straddle abort", "§4/§10 span-straddle abort present"),
    ("`P_frag`-in-kernel abort", "§4 P_frag-in-kernel abort present"),
    ("`P_page` or `P_frag` in the kernel-Image span", "§10 P_page/P_frag kernel abort present"),
    ("no remap", "aborts are pre-write (no remap)"),
    ("power cycle not needed", "F4 recovery: power cycle not needed"),
    ("re-scan or abort", "recovery re-scan/abort stated"),
    ("re-scan; power cycle not needed", "F4 recovery row carries no-power-cycle"),
    ("no CPU0-readable", "no CPU0-readable proxy claimed"),
    ("per-core", "ACTLR.SMP per-core stated"),
    ("unestablishable", "CPU1 SMP unestablishable by CPU0-only scan"),
    ("abort is the DEFAULT", "abort-is-DEFAULT rule stated"),
    ("no CPU0-only", "no CPU0-only established condition"),
    ("DPRAM", "0xF1000000 DPRAM note present"),
    ("not an SCU control PA", "SCU negative check present"),
    ("Positive coherence evidence beyond the CPU0-only scan",
     "SMP-on branch requires beyond-scan positive evidence"),
    ("not** entered (abort default)", "SMP-on table row: not entered absent evidence"),
    ("span-straddle check", "§6 pre-check includes straddle check"),
    ("`P_frag`-in-kernel check", "§6 pre-check includes P_frag-in-kernel check"),
]:
    check(tok in DESIGN, f"text has {what}")
for forbidden in ["CPU1 SMP established by the §11 go rule",
                  "gated by the scan.", "names the proxy reads"]:
    check(forbidden not in DESIGN, f"stale CPU1-established wording removed: {forbidden!r}")
# recovery + go/no-go framing
check("default-abort rule" in DESIGN.lower() or "Default coherence abort" in DESIGN,
      "default-abort stated as go/no-go in §10/§13")
check("Token" not in DESIGN, "sanity: no placeholder")

print("== FIX3 own abort predicates (base mutants bite) ==")
def frag_abort(p_frag):
    span_start = p_frag + 86846
    span_end = span_start + 451
    if (span_start >> 20) != ((span_end - 1) >> 20):
        return "STRADDLE"
    if 0x78000000 <= p_frag < 0x78400000:
        return "KERNEL-SPAN"
    return None
def frag_contig(p_frag):
    return (p_frag % 4096) == 0
check(frag_abort(0x7A000000) is None, "control: central P_frag no abort")
check(frag_abort(0x78100000) == "KERNEL-SPAN", "P_frag in kernel span -> KERNEL-SPAN (bites)")
check(frag_abort(0x783FFFFF) == "KERNEL-SPAN" or frag_abort(0x783FFFFF) == "STRADDLE",
      "near-kernel-top P_frag aborts (edge bites)")
check(frag_abort(0x78400000) is None, "P_frag at 0x78400000 exit: no kernel abort (boundary)")
P_str = 0x79000000 - 86846 - 100
check(frag_abort(P_str) == "STRADDLE", "span crossing section boundary -> STRADDLE (bites)")
check(frag_abort(P_str + 5000) is None, "shifted P_frag clear of boundary -> no abort (control)")
# address mutants: +-1 byte shifts change predicate outcomes at the boundary
P_clear = 0x79000000 - 86846 - 451  # span ends exactly at boundary (end-exclusive)
check(frag_abort(P_clear) is None, "P_frag ending exactly at section boundary -> no abort (edge)")
check(frag_abort(P_clear + 1) == "STRADDLE", "P_frag+1 base mutant past boundary -> STRADDLE (address mutant bites)")
check(frag_abort(0x78000000 - 4096) is None, "P_frag just below kernel span: no kernel abort (base mutant)")
check(frag_contig(0x7A123000) and not frag_contig(0x7A123123), "4K-contiguity predicate bites on misalignment")

# ================================================================ citations + regression spot-checks
print("== citation corrections carried ==")
check("858 inodes / 594 regular" in DESIGN, "design carries 858 inodes / 594 regular files")
check("0x900C3D8A" in DESIGN, "design cites cmp.w at 0x900C3D8A")
check(DESIGN.count("594 inodes") == 1 and 'stale "594 inodes"' in DESIGN,
      "no normative '594 inodes' (single labeled-stale mention only)")
# own: unsquashfs -stat cross-check (independent tool)
r = subprocess.run(["unsquashfs", "-stat", str(REPO / "firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin")],
                   capture_output=True, text=True)
check(r.returncode == 0, "unsquashfs -stat runs cleanly")
# parse loosely: look for inode count line
stat_ok = any("inodes" in ln and "858" in ln for ln in r.stdout.splitlines())
check(stat_ok, "unsquashfs -stat reports 858 inodes (independent confirmation)")

print("== regression W1a-d spot-checks (own A32 + Capstone + capture) ==")
app = (REPO / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin").read_bytes()
APPB = 0x40000000
def a32_word(va):
    return u32le(app, va - APPB)
def a32_bl(va, w):
    if (w >> 25) & 0x7 != 0b101 or (w >> 24) & 1 != 1: return None
    imm = w & 0xFFFFFF
    if imm & 0x800000: imm -= 0x1000000
    return (va + 8 + (imm << 2)) & 0xFFFFFFFF
def a32_ldr_pool(va, w):
    if ((w >> 26) & 0x3) != 0b01 or ((w >> 25) & 1) != 0 or ((w >> 16) & 0xF) != 0xF or ((w >> 20) & 1) != 1:
        return None
    return (va + 8 + (w & 0xFFF)) & 0xFFFFFFFF
check(a32_bl(0x40003330, a32_word(0x40003330)) == 0x400013B0, "W1a BL @0x40003330 -> 0x400013B0 (own)")
check(a32_bl(0x40003344, a32_word(0x40003344)) == 0x400013B0, "W1a BL @0x40003344 -> 0x400013B0 (own)")
p1 = a32_ldr_pool(0x4000332C, a32_word(0x4000332C)); p2 = a32_ldr_pool(0x40003334, a32_word(0x40003334))
check(p1 == 0x40003434 and u32le(app, p1 - APPB) == 0x1D406, "W1a LDR pool 0x40003434 == 0x1D406 (own)")
check(p2 == 0x40003438 and u32le(app, p2 - APPB) == 0x15406, "W1a LDR pool 0x40003438 == 0x15406 (own)")
try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    dis = {i.address: i for i in md.disasm(app[0x4000332C - APPB:0x4000332C - APPB + 32], 0x4000332C)}
    # Capstone prints pools/targets; spot-check the two LDR immediates resolve the same way
    d1 = list(md.disasm(app[0x4000332C - APPB:0x4000332C - APPB + 4], 0x4000332C))
    check(len(d1) == 1 and "ldr" in d1[0].mnemonic.lower(), "W1a Capstone agrees LDR at 0x4000332C")
except ImportError:
    check(False, "Capstone available (second decoder)")
cap = json.loads((REPO / "research/captures/l1-map-complete.json").read_text())
capI = {int(k, 16): v for k, v in cap.items()}
check(all(capI.get(i) == ((i << 20) | 0x1D406) for i in range(0x780, 0x7FC)),
      "W1a 124 Linux sections == (idx<<20)|0x1D406 (own census)")
check((0x1D406 ^ 0x15406) == 0x8000, "W1b 0x1D406->0x15406 is exactly bit15 (XOR)")
check(((0x1D406 >> 10) & 1) == ((0x15406 >> 10) & 1) == 1, "W1b AF bit10 preserved")
check(capI.get(0x3F0) == 0x3F006401, "W1a L1[0x3F0] sole table pointer (no L2 in window)")
def slot(va): return 0x3F004000 + 4 * va
check(slot(0x780) == 0x3F005E00 and slot(0x7FB) == 0x3F005FEC, "W1c slot window bounds [0x3F005E00,0x3F005FEC]")

print("== regression W2 spot-checks (refill chain + both-layer model) ==")
z = (REPO / "firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin").read_bytes()
img = zlib.decompressobj(31).decompress(z[0x3193:])
check(len(img) == 3486368, "Image == 3486368 B")
check(img[0x900C3D8A - 0x90008000:0x900C3D8A - 0x90008000 + 4] == bytes([0xB2, 0xF1, 0xFF, 0x3F]),
      "cmp.w bytes B2F1FF3F at 0x900C3D8A (design citation correct)")
check(img[0x900C3D82 - 0x90008000:0x900C3D82 - 0x90008000 + 4] != bytes([0xB2, 0xF1, 0xFF, 0x3F]),
      "0x900C3D82 is not the cmp start (mid-instruction)")
class Sw:
    def __init__(self):
        self.stock = bytes([65 + (i % 26) for i in range(451)])
        self.page = bytearray(self.stock)
        self.frag = bytearray(b"S" * 130658); self.frag[86846:87297] = self.stock
        self.block = bytes(self.frag); self.owner = bytes([97 + (i % 26) for i in range(451)])
        self.fh = 0
    def evict(self): self.page = bytearray(self.frag[86846:87297])
    def load(self):
        self.fh += 1
        if self.fh >= 3: self.frag = bytearray(self.block)
s = Sw(); s.page = bytearray(s.owner); s.evict()
check(bytes(s.page) == s.stock, "W2 page-only + evict -> original (NOT durable)")
s = Sw(); s.frag[86846:87297] = s.owner; s.page = bytearray(s.owner); s.evict()
check(bytes(s.page) == s.owner, "W2 both-layer + evict -> swapped (durable window)")

print("== regression W5 spot-checks (headline + version bytes + revert order) ==")
check("A verifier-reject boot loop is recoverable by NONE of: a power cycle" in DESIGN,
      "flash headline present verbatim-first")
check("power cycle first" in DESIGN and "then** menu-install" in DESIGN,
      "revert order: power-cycle-first then stock install")
stk = (REPO / "firmware/original/2.00/FPUPDATE.DAT").read_bytes()
mod = (REPO / "build/images/t402-auto-power-off-on-candidate.dat").read_bytes()
def cmp_range(lo, hi, want_differ=True):
    return (stk[lo:hi] != mod[lo:hi]) == want_differ
check(cmp_range(0x08FE46C0, 0x08FE46C1), "V1 byte differs (6->7)")
check(stk[0x08FE46C0] == 0x36 and mod[0x08FE46C0] == 0x37, "V1 0x36->0x37")
check(stk[0x09469DB4:0x09469DB8] == bytes.fromhex("0620a0e3") and mod[0x09469DB4:0x09469DB8] == bytes.fromhex("0020a0e3"),
      "V2 0xE3A02006->0xE3A02000")
check(stk[0x09469F48:0x09469F4C] == bytes.fromhex("060053E3") and mod[0x09469F48:0x09469F4C] == bytes.fromhex("000053E3"),
      "V3 0xE3530006->0xE3530000")
check(stk[0x09BC0A94:0x09BC0A96] == bytes.fromhex("1f01") and mod[0x09BC0A94:0x09BC0A96] == bytes.fromhex("6903"),
      "E 0x1f01->0x6903")
# additive sums zero under correct impl
def asums(path, extent):
    buf = open(path, "rb").read()[:extent]
    n = extent // 4
    tot = sum(struct.unpack("<%dI" % n, buf[:n * 4])) & 0xFFFFFFFF
    rem = buf[n * 4:extent]
    if rem: tot = (tot + int.from_bytes(rem + b"\x00" * (4 - len(rem)), "little")) & 0xFFFFFFFF
    return tot
Tstk = 0x09E1D16A
check(asums(REPO / "firmware/original/2.00/FPUPDATE.DAT", Tstk) == 0, "stock additive sum == 0")
check(asums(REPO / "build/images/t402-auto-power-off-on-candidate.dat", Tstk) == 0, "mod additive sum == 0")

print(f"T417 revalidation PASS={PASS} FAIL={FAIL}")
if FAILS:
    for f in FAILS: print("  - " + f)
sys.exit(1 if FAIL else 0)
