#!/usr/bin/env python3
"""T-506 splicer: splice the owner's 256 B signature V into the unsigned
Stage-1 single-shot .RAW+.JPG candidate, after dual verification. Phase 1
ships this with a --self-test proof (temp keypair, temp dir only); Phase 2
runs real mode once the owner supplies build/images/t506-V.bin.

Real mode:
    .venv/bin/python3 -B scripts/images/t506_splice_signed.py \
        --v build/images/t506-V.bin [--force]

  * Pins (fail closed, exit 2, before writing anything): unsigned candidate
    SHA-256, signed-data SHA-256, owner_pub.pem SHA-256 (451 B), its SPKI DER
    SHA-256/length, modulus SHA-256, exponent 65537, OID
    1.2.840.113549.1.1.1, T/size/V-length constants, and refusal to overwrite
    an existing signed output/manifest unless --force is passed explicitly.
  * V must verify over the signed-data blob under owner_pub.pem by TWO
    independent methods: (a) openssl dgst -sha256 -verify; (b) a pure-Python
    PKCS#1 v1.5 verification with a self-contained DER/SPKI parser
    (pow(sig,e,n) byte-exact vs the expected encoded message, sig < n).
  * Negative controls (temp dir only, auto-cleaned, never in build/images/):
    (i) signature by a throwaway RSA-2048 keypair over a copy of the signed
        data must fail both methods and be refused here;
    (ii) a 1-byte-flipped copy of the real V must be refused;
    (iii) the real V over a 1-byte-flipped copy of the signed data must fail.
  * Splice [T,T+0x100) <- V (T = 0x09E1D16A); assert the full-file diff vs
    the unsigned image is non-empty and 100% inside the V slot; write
    build/images/t506-raw-stage1-signed.dat (git-ignored, non-deployable
    name), re-read and hash-verify; run flash_gate.py and the T-469 builder
    verify on the signed image as subprocesses and record both verbatim in
    the hashes-only manifest research/images/t506-signed-manifest.json.

Self-test (Phase 1, proves the logic before the owner's real V exists):
    .venv/bin/python3 -B scripts/images/t506_splice_signed.py --self-test
  Takes the real unsigned image read-only into a TemporaryDirectory, derives
  the signed-data blob there, signs it with a temp keypair, splices into a
  temp signed image, verifies by both methods, runs the negative controls,
  and runs flash_gate.py on the temp signed image. Everything lives inside
  the temp dir and is cleaned up; nothing is written under build/ or git.

Exit codes: 0 PASS, 1 a check failed, 2 pin/provenance STOP (nothing written).
"""
import sys

sys.dont_write_bytecode = True

import argparse
import base64
import hashlib
import json
import os
import shutil
import struct
import subprocess
import tempfile

# ---------------------------------------------------------------------------- pins

SIZE = 165_795_434
T = 0x09E1D16A
V_LEN = 256
SIGNED_DATA_SIZE = T + 0x400  # 165795178 == [0,T) || [T+0x100,T+0x500)

STOCK_PATH = "firmware/original/2.00/FPUPDATE.DAT"
STOCK_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
UNSIGNED_PATH = "build/images/T-469-raw-stage1-t506-candidate.dat"
UNSIGNED_SHA = "2e1827638f3bf89f0c186e0629756bfa842fc6ab9a529be22af8dd916640a1d2"
UNSIGNED_SIZE = SIZE
SIGNED_DATA_PATH = "build/images/t506-raw-stage1-signed-data.bin"
SIGNED_DATA_SHA = "e4277c668d865d93ab97eb3bc0d68406c572ad9d01fc9865eb79f55fdcbb4851"
OWNER_PUB_PATH = "owner_pub.pem"
OWNER_PUB_SHA = "14a06c8310712d48f7fb1d01ec760a0bae1d8d206cba5d59e84cfd568cc4b608"
OWNER_PUB_SIZE = 451
# SPKI DER of owner_pub.pem and its RSA modulus (measured 2026-12-31):
SPKI_DER_LEN = 294
SPKI_DER_SHA = "eff9a166bedb2cccf229fa85c4220d348ef92a858bc5244760ff932baf7635fe"
MODULUS_LEN = 256
MODULUS_SHA = "2b2b5c0d24450ac9f3705c5d2b388a26c9a64bc5d0654aa5ed87c887318ae51e"
RSA_E = 65537
OID_RSA_ENCRYPTION = bytes.fromhex("2a864886f70d010101")  # 1.2.840.113549.1.1.1
DER_PREFIX_SHA256 = bytes.fromhex("3031300d060960864801650304020105000420")

OUT_SIGNED = "build/images/t506-raw-stage1-signed.dat"
OUT_MANIFEST = "research/images/t506-signed-manifest.json"
FLASH_GATE = "scripts/images/flash_gate.py"
T469_BUILDER = "scripts/images/t469_build_6stage.py"


class PinError(Exception):
    """Provenance/pin failure: exit 2, nothing written."""


class CheckFail(Exception):
    """A verification check failed: exit 1."""


# ---------------------------------------------------------------------------- helpers


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def require_pin(label, got, want):
    if got != want:
        raise PinError(f"pin mismatch ({label}): got {got} != pinned {want}")


def check_file_pin(path, want_sha, want_size=None):
    if not os.path.isfile(path):
        raise PinError(f"required file absent: {path}")
    if want_size is not None:
        got_size = os.path.getsize(path)
        if got_size != want_size:
            raise PinError(f"size mismatch ({path}): got {got_size} != pinned {want_size}")
    require_pin(f"sha256 {path}", sha256_file(path), want_sha)


def run_text(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    return r.returncode, r.stdout, r.stderr


def openssl_verify(pub_path, sig_path, data_path):
    rc, out, err = run_text(
        ["openssl", "dgst", "-sha256", "-verify", pub_path,
         "-signature", sig_path, data_path])
    return {
        "command": f"openssl dgst -sha256 -verify {pub_path} -signature {sig_path} {data_path}",
        "returncode": rc,
        "stdout": out,
        "stderr": err,
        "ok": rc == 0 and "Verified OK" in (out + err),
    }


def openssl_sign(priv_path, sig_path, data_path):
    rc, out, err = run_text(
        ["openssl", "dgst", "-sha256", "-sign", priv_path,
         "-out", sig_path, data_path])
    if rc != 0:
        raise CheckFail(f"openssl signing failed rc={rc}: {(out + err)[:300]!r}")
    return {"command": f"openssl dgst -sha256 -sign {priv_path} -out {sig_path} {data_path}",
            "returncode": rc, "stdout": out, "stderr": err}


def gen_temp_keypair(td):
    priv = os.path.join(td, "throwaway_priv.pem")
    pub = os.path.join(td, "throwaway_pub.pem")
    rc, out, err = run_text(
        ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt",
         "rsa_keygen_bits:2048", "-out", priv])
    if rc != 0:
        raise CheckFail(f"throwaway keygen failed rc={rc}: {(out + err)[:300]!r}")
    rc, out, err = run_text(
        ["openssl", "pkey", "-in", priv, "-pubout", "-out", pub])
    if rc != 0:
        raise CheckFail(f"throwaway pubout failed rc={rc}: {(out + err)[:300]!r}")
    return priv, pub


# ---------------------------------------------------------------------------- DER/SPKI parser


def _read_len(der, i):
    if i >= len(der):
        raise CheckFail("DER truncated in length")
    first = der[i]
    i += 1
    if first < 0x80:
        return first, i
    nbytes = first & 0x7F
    if nbytes == 0 or i + nbytes > len(der):
        raise CheckFail("DER bad long-form length")
    return int.from_bytes(der[i:i + nbytes], "big"), i + nbytes


def _read_tlv(der, i):
    if i >= len(der):
        raise CheckFail("DER truncated in tag")
    tag = der[i]
    i += 1
    length, i = _read_len(der, i)
    end = i + length
    if end > len(der):
        raise CheckFail("DER truncated in content")
    return tag, der[i:end], end


def parse_spki_der(der):
    """Self-contained SPKI -> (n_int, e_int, n_bytes). Asserts the rsaEncryption
    OID and the RSAPublicKey structure; raises CheckFail on any deviation."""
    tag, seq, end = _read_tlv(der, 0)
    if tag != 0x30 or end != len(der):
        raise CheckFail("SPKI outer SEQUENCE malformed")
    tag, alg, i = _read_tlv(seq, 0)
    if tag != 0x30:
        raise CheckFail("SPKI AlgorithmIdentifier is not a SEQUENCE")
    tag, oid, j = _read_tlv(alg, 0)
    if tag != 0x06 or oid != OID_RSA_ENCRYPTION:
        raise CheckFail(f"SPKI OID is not rsaEncryption (1.2.840.113549.1.1.1): {oid.hex()}")
    tag, null_content, j = _read_tlv(alg, j)
    if tag != 0x05 or null_content != b"":
        raise CheckFail("SPKI AlgorithmIdentifier NULL parameters malformed")
    tag, bitstring, i = _read_tlv(seq, i)
    if tag != 0x03 or not bitstring or bitstring[0] != 0:
        raise CheckFail("SPKI subjectPublicKey BIT STRING malformed")
    tag, rsa_seq, end = _read_tlv(bitstring, 1)
    if tag != 0x30 or end != len(bitstring):
        raise CheckFail("RSAPublicKey SEQUENCE malformed")
    tag, n_raw, j = _read_tlv(rsa_seq, 0)
    if tag != 0x02 or not n_raw:
        raise CheckFail("RSA modulus INTEGER malformed")
    tag, e_raw, j = _read_tlv(rsa_seq, j)
    if tag != 0x02 or not e_raw:
        raise CheckFail("RSA exponent INTEGER malformed")
    n_bytes = n_raw[1:] if n_raw[:1] == b"\x00" else n_raw
    return int.from_bytes(n_bytes, "big"), int.from_bytes(e_raw, "big"), n_bytes


def load_pubkey(pem_path, *, pinned_owner):
    """Parse a PEM SPKI key with the self-contained parser; cross-check the DER
    against `openssl pkey -pubin -outform DER` output bytes. When pinned_owner,
    also assert the pinned DER length/SHA, modulus length/SHA and exponent."""
    with open(pem_path, "rb") as f:
        pem = f.read()
    b64_lines = [ln.strip() for ln in pem.decode("ascii").splitlines()
                 if ln.strip() and not ln.startswith("-----")]
    der = base64.b64decode("".join(b64_lines), validate=True)
    r = subprocess.run(["openssl", "pkey", "-pubin", "-in", pem_path,
                        "-outform", "DER"], capture_output=True)
    if r.returncode != 0 or r.stdout != der:
        raise CheckFail("openssl DER cross-check disagrees with PEM base64 decode")
    n, e, n_bytes = parse_spki_der(der)
    info = {
        "pem_sha256": sha256_bytes(pem),
        "der_len": len(der),
        "der_sha256": sha256_bytes(der),
        "modulus_len": len(n_bytes),
        "modulus_sha256": sha256_bytes(n_bytes),
        "e": e,
        "oid": "1.2.840.113549.1.1.1",
        "openssl_der_crosscheck": True,
    }
    if pinned_owner:
        require_pin("SPKI DER length", str(len(der)), str(SPKI_DER_LEN))
        require_pin("SPKI DER sha256", info["der_sha256"], SPKI_DER_SHA)
        require_pin("modulus length", str(len(n_bytes)), str(MODULUS_LEN))
        require_pin("modulus sha256", info["modulus_sha256"], MODULUS_SHA)
        require_pin("RSA exponent", str(e), str(RSA_E))
    return n, e, info


# ---------------------------------------------------------------------------- pure-Python verify


def expected_em(digest, k=256):
    """PKCS#1 v1.5 encoded message: 00 01 FF..FF 00 DigestInfo||H (k bytes)."""
    if len(digest) != 32:
        raise CheckFail("digest is not SHA-256 length")
    pad_len = k - 3 - len(DER_PREFIX_SHA256) - 32
    if pad_len < 8:
        raise CheckFail("modulus too small for PKCS#1 v1.5 SHA-256 encoding")
    em = b"\x00\x01" + b"\xff" * pad_len + b"\x00" + DER_PREFIX_SHA256 + digest
    if len(em) != k:
        raise CheckFail("encoded message length mismatch")
    return em


def pure_verify(sig_bytes, digest, n, e):
    """Pure-Python RSA PKCS#1 v1.5 SHA-256 verification. Returns a result dict;
    `ok` is True only on exact byte equality of pow(sig,e,n) with the expected
    encoded message (which also proves the inverse/re-encryption consistency:
    raising the recovered EM integer to e is NOT the signing operation, so the
    check is pow(sig,e,n) == int(expected_em), plus sig < n)."""
    k = (n.bit_length() + 7) // 8
    result = {"k": k, "sig_int_lt_n": False, "em_equals_expected": False, "ok": False}
    if len(sig_bytes) != k:
        result["detail"] = f"signature length {len(sig_bytes)} != modulus length {k}"
        return result
    sig_int = int.from_bytes(sig_bytes, "big")
    result["sig_int_lt_n"] = sig_int < n
    if sig_int >= n:
        result["detail"] = "signature integer >= modulus"
        return result
    em = pow(sig_int, e, n).to_bytes(k, "big")
    want = expected_em(digest, k)
    result["em_equals_expected"] = (em == want)
    # Inverse consistency: the recovered EM re-derived independently must be
    # the same integer, and its DigestInfo digest must equal the data digest.
    result["pow_equals_expected_int"] = (pow(sig_int, e, n) == int.from_bytes(want, "big"))
    result["em_digest_matches"] = em[-(len(DER_PREFIX_SHA256) + 32):] == DER_PREFIX_SHA256 + digest
    result["ok"] = bool(result["em_equals_expected"] and result["pow_equals_expected_int"]
                        and result["em_digest_matches"])
    result["detail"] = "exact PKCS#1 v1.5 EM match" if result["ok"] else "EM mismatch"
    return result


def verify_signature(pub_path, sig_path, data_path, digest, n, e):
    with open(sig_path, "rb") as f:
        sig_bytes = f.read()
    oss = openssl_verify(pub_path, sig_path, data_path)
    pure = pure_verify(sig_bytes, digest, n, e)
    return {
        "signature_len": len(sig_bytes),
        "openssl": {kk: oss[kk] for kk in ("command", "returncode", "stdout", "stderr", "ok")},
        "pure_python": pure,
        "ok": bool(oss["ok"] and pure["ok"]),
    }


def require_signature(pub_path, sig_path, data_path, digest, n, e, label):
    res = verify_signature(pub_path, sig_path, data_path, digest, n, e)
    if not res["ok"]:
        raise CheckFail(
            f"{label}: signature verification FAILED "
            f"(openssl ok={res['openssl']['ok']} rc={res['openssl']['returncode']} "
            f"out={(res['openssl']['stdout'] + res['openssl']['stderr']).strip()!r}; "
            f"pure ok={res['pure_python']['ok']} detail={res['pure_python'].get('detail')!r})")
    return res


# ---------------------------------------------------------------------------- negative controls


def negative_controls(pub_path, n, e, signed_data_path, genuine_sig_bytes, digest):
    """Controls (i)-(iii) inside a TemporaryDirectory only. Returns a
    hashes/observations-only dict (throwaway key material is never recorded)."""
    results = {}
    with tempfile.TemporaryDirectory() as td:
        # (i) wrong-key signature over a copy of the signed data.
        wrong_priv, _wrong_pub = gen_temp_keypair(td)
        sd_copy = os.path.join(td, "signed-data-copy.bin")
        shutil.copyfile(signed_data_path, sd_copy)
        wrong_sig = os.path.join(td, "wrong_V.bin")
        openssl_sign(wrong_priv, wrong_sig, sd_copy)
        wrong_bytes = open(wrong_sig, "rb").read()
        oss_i = openssl_verify(pub_path, wrong_sig, signed_data_path)
        pure_i = pure_verify(wrong_bytes, digest, n, e)
        refused_i = (not oss_i["ok"]) and (not pure_i["ok"])
        results["wrong_key_signature"] = {
            "openssl": {kk: oss_i[kk] for kk in ("returncode", "stdout", "stderr", "ok")},
            "pure_python_ok": pure_i["ok"],
            "pure_python_detail": pure_i.get("detail"),
            "refused_by_both_methods": bool(refused_i),
            "note": "throwaway RSA-2048 keypair generated temp-only; its material is not recorded",
        }
        if not refused_i:
            raise CheckFail("negative control (i) FAILED: wrong-key signature was not refused")
        try:
            require_signature(pub_path, wrong_sig, signed_data_path, digest, n, e,
                              "negative control (i)")
            raise CheckFail("negative control (i) FAILED: splicer accepted wrong-key V")
        except CheckFail as exc:
            if "negative control (i) FAILED: splicer accepted" in str(exc):
                raise
            results["wrong_key_signature"]["splicer_refused"] = True
        print("PASS control (i): throwaway-key signature refused by openssl, pure-Python, and splicer")

        # (ii) 1-byte flip of the genuine V (temp copy).
        torn = bytearray(genuine_sig_bytes)
        torn[10] ^= 0x01
        torn_path = os.path.join(td, "torn_V.bin")
        with open(torn_path, "wb") as f:
            f.write(torn)
        oss_ii = openssl_verify(pub_path, torn_path, signed_data_path)
        pure_ii = pure_verify(bytes(torn), digest, n, e)
        refused_ii = (not oss_ii["ok"]) and (not pure_ii["ok"])
        results["torn_V_one_byte_flip"] = {
            "mutation": "V byte 10 XOR 0x01 (temp copy)",
            "openssl": {kk: oss_ii[kk] for kk in ("returncode", "stdout", "stderr", "ok")},
            "pure_python_ok": pure_ii["ok"],
            "refused_by_both_methods": bool(refused_ii),
        }
        if not refused_ii:
            raise CheckFail("negative control (ii) FAILED: torn V was not refused")
        try:
            require_signature(pub_path, torn_path, signed_data_path, digest, n, e,
                              "negative control (ii)")
            raise CheckFail("negative control (ii) FAILED: splicer accepted torn V")
        except CheckFail as exc:
            if "negative control (ii) FAILED: splicer accepted" in str(exc):
                raise
            results["torn_V_one_byte_flip"]["splicer_refused"] = True
        print("PASS control (ii): 1-byte-flipped V refused by openssl, pure-Python, and splicer")

        # (iii) genuine V over a 1-byte-flipped copy of the signed data.
        genuine_sig = os.path.join(td, "genuine_V.bin")
        with open(genuine_sig, "wb") as f:
            f.write(genuine_sig_bytes)
        flipped = os.path.join(td, "signed-data-flipped.bin")
        shutil.copyfile(signed_data_path, flipped)
        with open(flipped, "r+b") as f:
            f.seek(0x1234)
            orig = f.read(1)
            f.seek(0x1234)
            f.write(bytes([orig[0] ^ 0x01]))
        flipped_digest = bytes.fromhex(sha256_file(flipped))
        oss_iii = openssl_verify(pub_path, genuine_sig, flipped)
        pure_iii = pure_verify(genuine_sig_bytes, flipped_digest, n, e)
        refused_iii = (not oss_iii["ok"]) and (not pure_iii["ok"])
        results["flipped_signed_data_one_byte"] = {
            "mutation": "signed-data byte at offset 0x1234 XOR 0x01 (temp copy)",
            "openssl": {kk: oss_iii[kk] for kk in ("returncode", "stdout", "stderr", "ok")},
            "pure_python_ok": pure_iii["ok"],
            "refused_by_both_methods": bool(refused_iii),
        }
        if not refused_iii:
            raise CheckFail("negative control (iii) FAILED: genuine V over flipped data verified")
        try:
            require_signature(pub_path, genuine_sig, flipped, flipped_digest, n, e,
                              "negative control (iii)")
            raise CheckFail("negative control (iii) FAILED: splicer accepted flipped-data pair")
        except CheckFail as exc:
            if "negative control (iii) FAILED: splicer accepted" in str(exc):
                raise
            results["flipped_signed_data_one_byte"]["splicer_refused"] = True
        print("PASS control (iii): genuine V over 1-byte-flipped signed data refused by both methods and splicer")
    return results


# ---------------------------------------------------------------------------- splice


def diff_positions(a, b, block=4 << 20):
    positions = []
    for base in range(0, len(a), block):
        x, y = a[base:base + block], b[base:base + block]
        if x == y:
            continue
        for i in range(base, base + len(x)):
            if a[i] != b[i]:
                positions.append(i)
    return positions


def splice_bytes(unsigned_bytes, v_bytes):
    if len(unsigned_bytes) != SIZE:
        raise CheckFail(f"unsigned size {len(unsigned_bytes)} != {SIZE}")
    if len(v_bytes) != V_LEN:
        raise CheckFail(f"V length {len(v_bytes)} != {V_LEN}")
    t_field = struct.unpack_from("<I", unsigned_bytes, 0x10)[0]
    if t_field != T:
        raise CheckFail(f"T field {t_field:#x} != pinned {T:#x}")
    out = bytearray(unsigned_bytes)
    out[T:T + 0x100] = v_bytes
    positions = diff_positions(unsigned_bytes, bytes(out))
    if not positions:
        raise CheckFail("splice changed nothing (V equals unsigned V slot)")
    outside = [i for i in positions if not (T <= i < T + 0x100)]
    if outside:
        raise CheckFail("splice diff outside [T,T+0x100): " +
                        ", ".join(f"{i:#x}" for i in outside[:8]))
    if bytes(out[:T]) != bytes(unsigned_bytes[:T]) or bytes(out[T + 0x100:]) != bytes(unsigned_bytes[T + 0x100:]):
        raise CheckFail("splice changed bytes outside the V slot")
    runs = []
    for i in positions:
        if runs and runs[-1][1] == i:
            runs[-1][1] = i + 1
        else:
            runs.append([i, i + 1])
    info = {
        "T": f"0x{T:08x}",
        "v_slot": [f"0x{T:08x}", f"0x{T + 0x100:08x}"],
        "changed_bytes_vs_unsigned": len(positions),
        "diff_runs_vs_unsigned": [
            {"start": f"0x{s:08x}", "end": f"0x{e:08x}", "size": e - s} for s, e in runs],
        "pre_trailer_identical_to_unsigned": True,
        "trailer_header_identical_to_unsigned": True,
        "v_bytes_equal_V": bytes(out[T:T + 0x100]) == v_bytes,
    }
    return out, info


# ---------------------------------------------------------------------------- real mode


def check_not_overwriting(force):
    for path in (OUT_SIGNED, OUT_MANIFEST):
        if os.path.exists(path) and not force:
            raise PinError(
                f"{path} already exists; refusing to overwrite (pass --force explicitly)")


def real_main(v_path, force):
    # ---- pins first, before writing anything (exit 2 on mismatch) ----
    check_not_overwriting(force)
    check_file_pin(STOCK_PATH, STOCK_SHA, SIZE)
    check_file_pin(UNSIGNED_PATH, UNSIGNED_SHA, UNSIGNED_SIZE)
    check_file_pin(SIGNED_DATA_PATH, SIGNED_DATA_SHA, SIGNED_DATA_SIZE)
    check_file_pin(OWNER_PUB_PATH, OWNER_PUB_SHA, OWNER_PUB_SIZE)
    if not os.path.isfile(v_path):
        raise PinError(f"--v file absent: {v_path}")
    if os.path.getsize(v_path) != V_LEN:
        raise PinError(f"--v size {os.path.getsize(v_path)} != {V_LEN}")
    print(f"PASS pins: unsigned {UNSIGNED_SHA[:12]}..., signed-data {SIGNED_DATA_SHA[:12]}..., "
          f"owner_pub {OWNER_PUB_SHA[:12]}... (SPKI DER/modulus pins asserted during parse)")

    n, e, pub_info = load_pubkey(OWNER_PUB_PATH, pinned_owner=True)
    print(f"PASS owner_pub parse: OID 1.2.840.113549.1.1.1, modulus {pub_info['modulus_len']} B "
          f"sha {pub_info['modulus_sha256'][:12]}..., e={e}, DER {pub_info['der_len']} B "
          f"sha {pub_info['der_sha256'][:12]}..., openssl DER cross-check OK")

    digest = bytes.fromhex(sha256_file(SIGNED_DATA_PATH))
    require_pin("signed-data digest", digest.hex(), SIGNED_DATA_SHA)

    # ---- dual verification of the genuine V ----
    ver = require_signature(OWNER_PUB_PATH, v_path, SIGNED_DATA_PATH, digest, n, e,
                            "owner V over signed-data")
    print(f"PASS genuine V: openssl rc={ver['openssl']['returncode']} "
          f"{(ver['openssl']['stdout'] + ver['openssl']['stderr']).strip()!r}; "
          f"pure-Python PKCS#1 v1.5 exact EM match (sig<n={ver['pure_python']['sig_int_lt_n']})")

    with open(v_path, "rb") as f:
        v_bytes = f.read()

    # ---- negative controls (temp only) ----
    controls = negative_controls(OWNER_PUB_PATH, n, e, SIGNED_DATA_PATH, v_bytes, digest)
    print("PASS negative controls (i)-(iii) all refused")

    # ---- signed-data form recomputed from unsigned ----
    with open(UNSIGNED_PATH, "rb") as f:
        unsigned = f.read()
    if len(unsigned) != SIZE:
        raise CheckFail(f"unsigned size {len(unsigned)} != {SIZE}")
    blob = unsigned[:T] + unsigned[T + 0x100:T + 0x500]
    if len(blob) != SIGNED_DATA_SIZE or sha256_bytes(blob) != SIGNED_DATA_SHA:
        raise CheckFail("signed-data file != [0,T)||[T+0x100,T+0x500) of unsigned (hash)")
    print("PASS signed-data blob matches unsigned [0,T)||[T+0x100,T+0x500)")

    # ---- splice in memory, then write ----
    out, splice_info = splice_bytes(unsigned, v_bytes)
    sd_after = bytes(out[:T]) + bytes(out[T + 0x100:T + 0x500])
    if sha256_bytes(sd_after) != SIGNED_DATA_SHA:
        raise CheckFail("signed image signed-data form changed after splice")
    if OUT_SIGNED.startswith(("firmware", "FPUPDATE")) or OUT_SIGNED.endswith(".brn"):
        raise PinError("refusing deployable-looking output name")
    os.makedirs(os.path.dirname(OUT_SIGNED), exist_ok=True)
    mode = "wb" if force else "xb"
    with open(OUT_SIGNED, mode) as f:
        f.write(out)
    signed_size = os.path.getsize(OUT_SIGNED)
    signed_sha = sha256_file(OUT_SIGNED)
    if signed_size != SIZE or signed_sha != sha256_bytes(bytes(out)):
        raise CheckFail("on-disk signed image hash/size mismatch after write")
    print(f"PASS splice written: {OUT_SIGNED} {signed_size} B sha256={signed_sha} "
          f"({splice_info['changed_bytes_vs_unsigned']} changed bytes, all in V slot)")

    # ---- flash_gate + T-469 verify subprocesses on the signed image ----
    gate_cmd = [".venv/bin/python3", "-B", FLASH_GATE, OUT_SIGNED]
    gate_rc, gate_out, gate_err = run_text(gate_cmd)
    print(f"INFO flash_gate on signed: exit {gate_rc}")
    print(gate_out, end="" if gate_out.endswith("\n") else "\n")
    if gate_err:
        print(gate_err, file=sys.stderr, end="")

    t469_cmd = [".venv/bin/python3", "-B", T469_BUILDER, "verify", OUT_SIGNED]
    t_rc, t_out, t_err = run_text(t469_cmd)
    print(f"INFO t469 verify on signed: exit {t_rc} (captured verbatim in manifest)")
    print(t_out, end="" if t_out.endswith("\n") or not t_out else "\n")
    if t_err:
        print(t_err, file=sys.stderr, end="")

    if t_rc == 0:
        t469_classification = ("T-469 verify PASSED the signed image in this run; "
                               "see verbatim stdout. The independent splice diff above "
                               "still proves only [T,T+0x100) differs from unsigned.")
    else:
        t469_classification = (
            "T-469 verify REFUSED (non-zero exit) - expected solely from the sanctioned "
            "V slot: the builder compares the trailer to stock, and the signed trailer "
            "differs from stock only within [T,T+0x100) (proven by the splice diff vs "
            "unsigned plus the unsigned candidate's byte-identical trailer vs stock). "
            "Classify from the verbatim stdout in this manifest; do NOT edit the builder "
            "to force PASS.")

    script_sha = sha256_file(__file__)
    manifest = {
        "task": "T-506",
        "description": "Owner-signature splice for the Stage-1 single-shot .RAW+.JPG "
                       "unsigned candidate: V verified by openssl and pure-Python PKCS#1 v1.5, "
                       "negative controls refused in temp only, [T,T+0x100) <- V, flash_gate "
                       "and T-469 verify recorded verbatim on the signed image.",
        "splicer": {"path": "scripts/images/t506_splice_signed.py", "sha256": script_sha},
        "pins": {
            "stock": {"path": STOCK_PATH, "sha256": STOCK_SHA, "size": SIZE},
            "unsigned": {"path": UNSIGNED_PATH, "sha256": UNSIGNED_SHA, "size": UNSIGNED_SIZE},
            "signed_data": {"path": SIGNED_DATA_PATH, "sha256": SIGNED_DATA_SHA,
                            "size": SIGNED_DATA_SIZE, "T": f"0x{T:08x}",
                            "form": "[0,T) || [T+0x100,T+0x500)"},
            "owner_pub": {"path": OWNER_PUB_PATH, "sha256": OWNER_PUB_SHA,
                          "size": OWNER_PUB_SIZE, "spki_der_len": pub_info["der_len"],
                          "spki_der_sha256": pub_info["der_sha256"],
                          "modulus_len": pub_info["modulus_len"],
                          "modulus_sha256": pub_info["modulus_sha256"],
                          "e": pub_info["e"], "oid": pub_info["oid"]},
        },
        "owner_signature_V": {"path": v_path, "sha256": sha256_bytes(v_bytes), "size": len(v_bytes)},
        "verify_genuine_V": ver,
        "negative_controls_temp_only": controls,
        "splice": splice_info,
        "signed": {"path": OUT_SIGNED, "sha256": signed_sha, "size": signed_size,
                   "git_ignored": True, "deployable_name": False},
        "flash_gate_on_signed": {
            "command": " ".join(gate_cmd),
            "exit_code": gate_rc, "stdout": gate_out, "stderr": gate_err},
        "t469_verify_on_signed": {
            "command": " ".join(t469_cmd),
            "exit_code": t_rc, "stdout": t_out, "stderr": t_err,
            "classification": t469_classification},
        "verdict": ("PASS - V dual-verified, controls refused, splice diff only in V slot, "
                    "signed hash pinned (see flash_gate verdict in flash_gate_on_signed)"
                    if gate_rc == 0 else
                    "FAIL - signed image written but flash_gate did not PASS (see manifest); do not flash"),
    }
    os.makedirs(os.path.dirname(OUT_MANIFEST), exist_ok=True)
    with open(OUT_MANIFEST, "wb" if force else "xb") as f:
        f.write((json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode())
    print(f"PASS manifest: {OUT_MANIFEST} sha256={sha256_file(OUT_MANIFEST)}")
    print(f"RETURN signed candidate: {OUT_SIGNED} sha256={signed_sha}")
    if gate_rc != 0:
        print("FAIL: flash_gate did not PASS on the signed image (see manifest)", file=sys.stderr)
        return 1
    return 0


# ---------------------------------------------------------------------------- self-test


def self_test_main():
    # Pin-check the real inputs read-only (same pins as real mode), then work
    # exclusively with a temp keypair and temp files.
    check_file_pin(STOCK_PATH, STOCK_SHA, SIZE)
    check_file_pin(UNSIGNED_PATH, UNSIGNED_SHA, UNSIGNED_SIZE)
    check_file_pin(SIGNED_DATA_PATH, SIGNED_DATA_SHA, SIGNED_DATA_SIZE)
    check_file_pin(OWNER_PUB_PATH, OWNER_PUB_SHA, OWNER_PUB_SIZE)
    print("PASS self-test input pins (stock/unsigned/signed-data/owner_pub)")

    with open(UNSIGNED_PATH, "rb") as f:
        unsigned = f.read()
    if sha256_bytes(unsigned) != UNSIGNED_SHA:
        raise CheckFail("self-test: unsigned bytes hash mismatch with pin")

    temp_signed_path = None
    with tempfile.TemporaryDirectory() as td:
        # Synthetic temp container: real unsigned bytes brought into temp dir.
        temp_unsigned = os.path.join(td, "temp-unsigned.dat")
        with open(temp_unsigned, "wb") as f:
            f.write(unsigned)
        blob = unsigned[:T] + unsigned[T + 0x100:T + 0x500]
        temp_sd = os.path.join(td, "temp-signed-data.bin")
        with open(temp_sd, "wb") as f:
            f.write(blob)
        digest = bytes.fromhex(sha256_bytes(blob))
        if digest.hex() != SIGNED_DATA_SHA:
            raise CheckFail("self-test: derived signed-data hash != pinned signed-data SHA")

        temp_priv, temp_pub = gen_temp_keypair(td)
        tn, te, tinfo = load_pubkey(temp_pub, pinned_owner=False)
        if tinfo["modulus_len"] != 256 or te != 65537:
            raise CheckFail("self-test: temp key is not RSA-2048/e=65537")
        temp_v = os.path.join(td, "temp-V.bin")
        openssl_sign(temp_priv, temp_v, temp_sd)
        ver = require_signature(temp_pub, temp_v, temp_sd, digest, tn, te,
                                "self-test temp V")
        print(f"PASS self-test genuine temp V: openssl rc={ver['openssl']['returncode']} "
              f"{(ver['openssl']['stdout'] + ver['openssl']['stderr']).strip()!r}; "
              f"pure-Python exact EM match")

        v_bytes = open(temp_v, "rb").read()
        controls = negative_controls(temp_pub, tn, te, temp_sd, v_bytes, digest)
        print("PASS self-test negative controls (i)-(iii) all refused")

        out, info = splice_bytes(unsigned, v_bytes)
        temp_signed_path = os.path.join(td, "temp-signed.dat")
        with open(temp_signed_path, "wb") as f:
            f.write(out)
        disk = open(temp_signed_path, "rb").read()
        if sha256_bytes(disk) != sha256_bytes(bytes(out)) or disk[T:T + 0x100] != v_bytes:
            raise CheckFail("self-test: temp signed re-read mismatch")
        sd_after = disk[:T] + disk[T + 0x100:T + 0x500]
        if sha256_bytes(sd_after) != SIGNED_DATA_SHA:
            raise CheckFail("self-test: signed-data form changed after temp splice")
        print(f"PASS self-test splice: temp signed {len(disk)} B, "
              f"{info['changed_bytes_vs_unsigned']} changed bytes all inside V slot, "
              f"diff runs={info['diff_runs_vs_unsigned']}")

        gate_cmd = [".venv/bin/python3", "-B", FLASH_GATE, temp_signed_path]
        gate_rc, gate_out, gate_err = run_text(gate_cmd)
        print(gate_out, end="" if gate_out.endswith("\n") else "\n")
        if gate_err:
            print(gate_err, file=sys.stderr, end="")
        if gate_rc != 0:
            raise CheckFail(f"self-test: flash_gate on temp signed exit {gate_rc} != 0")
        print("PASS self-test: flash_gate exit 0 (VERDICT: PASS) on temp signed image")
        # Touch nothing outside td: the only writes above are under td.
        if os.path.abspath(temp_signed_path).find(os.path.abspath(td)) != 0:
            raise CheckFail("self-test: temp signed path escaped the temp dir")
    # TemporaryDirectory has cleaned up by here.
    if temp_signed_path is not None and os.path.exists(temp_signed_path):
        raise CheckFail("self-test: temp signed file survived TemporaryDirectory cleanup")
    print("PASS self-test: temp dir cleaned up; zero files left in build/ or git by this run")
    print("VERDICT: PASS self-test - splicer logic proven end-to-end with a temp keypair")
    return 0


# ---------------------------------------------------------------------------- main


def main(argv=None):
    parser = argparse.ArgumentParser(description="T-506 owner-signature splicer (unsigned candidate -> signed).")
    parser.add_argument("--v", dest="v_path", default=None,
                        help="path to the owner's 256 B signature V (real mode)")
    parser.add_argument("--force", action="store_true",
                        help="explicitly allow overwriting existing signed output/manifest")
    parser.add_argument("--self-test", action="store_true",
                        help="temp-keypair proof inside a TemporaryDirectory; writes nothing under build/")
    args = parser.parse_args(argv)
    try:
        if args.self_test:
            if args.v_path is not None:
                print("STOP: --self-test takes no --v", file=sys.stderr)
                return 2
            return self_test_main()
        if not args.v_path:
            print("STOP: real mode requires --v <signature path> (or use --self-test)", file=sys.stderr)
            return 2
        return real_main(args.v_path, args.force)
    except PinError as exc:
        print(f"STOP: {exc}", file=sys.stderr)
        return 2
    except CheckFail as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
