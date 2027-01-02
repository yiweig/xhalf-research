#!/usr/bin/env python3
"""T-509 (XHF-767) — Fresh-code Phase-2 verification of the owner-signed Stage-1 .RAW+.JPG image.

Self-contained read-only verification script (Python stdlib + openssl CLI + flash_gate.py subprocess).
Imports ZERO builder, splicer, or earlier-validator scripts.
Creates temporary files ONLY inside tempfile.TemporaryDirectory() for RSA verification and negative controls.

Usage:
    PYTHONDONTWRITEBYTECODE=1 .venv/bin/python3 -B tests/t509-verify-signed.py
"""

import array
import base64
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHUNK = 1024 * 1024  # 1 MiB streaming buffer

# Exact pinned artifacts (fail-closed verified before any downstream check)
EXPECTED_SIZE = 165_795_434
EXPECTED_T = 0x09E1D16A
V_LEN = 0x100
TRAILER_LEN = 0x500
SIGNED_DATA_SIZE = EXPECTED_SIZE - V_LEN  # 165,795,178
APP_OFFSET = 0x08FE3D20
APP_SIZE = 0x00E38400  # 14,910,464 B -> APP ends at 0x09E1C120

PINS = {
    "signed": (
        ROOT / "build/images/t506-raw-stage1-signed.dat",
        165_795_434,
        "239519dfb2a6de8f0cc963cc79cc880a4911894502edec711810b890748fe3d0",
    ),
    "sig_v": (
        ROOT / "build/images/t506-V.bin",
        256,
        "460b168dfa351ca6665cc1404a6b0172989dfe253dd79bd4531de34080232eb5",
    ),
    "unsigned": (
        ROOT / "build/images/T-469-raw-stage1-t506-candidate.dat",
        165_795_434,
        "2e1827638f3bf89f0c186e0629756bfa842fc6ab9a529be22af8dd916640a1d2",
    ),
    "signed_data": (
        ROOT / "build/images/t506-raw-stage1-signed-data.bin",
        165_795_178,
        "e4277c668d865d93ab97eb3bc0d68406c572ad9d01fc9865eb79f55fdcbb4851",
    ),
    "stock": (
        ROOT / "firmware/original/2.00/FPUPDATE.DAT",
        165_795_434,
        "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68",
    ),
    "owner_pub": (
        ROOT / "owner_pub.pem",
        451,
        "14a06c8310712d48f7fb1d01ec760a0bae1d8d206cba5d59e84cfd568cc4b608",
    ),
    "manifest": (
        ROOT / "research/images/t506-signed-manifest.json",
        7_989,
        "21961e75096f534a8aadfdc67b482dee5f38242c40b3c7aebaa760de2db557a8",
    ),
    "flash_gate": (
        ROOT / "scripts/images/flash_gate.py",
        9_558,
        "57d24270ef35711951d3ec5bade4aed558d7e4c257dc15c7a1297d8c609d53b0",
    ),
}

# Expected 9 Phase-1 runs vs stock (container [start, end), stock_hex, signed_hex)
PHASE1_RUNS = [
    (0x000001FC, 0x00000200, "c063b203", "da6ebafa", "container correction word 0x1FC"),
    (0x08FE46C0, 0x08FE46C1, "36", "37", "V1 FFSD_BRN rev '6'->'7'"),
    (0x08FE48C4, 0x08FE48C6, "7796", "e991", "Stage-29 expected sum 0x40000BA4"),
    (0x09469F48, 0x09469F49, "06", "00", "V3 menu revert gate 0x40486228"),
    (0x09482EF8, 0x09482EFC, "d3e501eb", "010000ea", "RAW-1 0x4049F1D8"),
    (0x09482F08, 0x09482F0A, "5f01", "0800", "RAW-2 0x4049F1E8"),
    (0x09502F74, 0x09502F78, "b437d3e1", "0230a0e3", "RAW-3 0x4051F254"),
    (0x09503170, 0x09503174, "0110a0e3", "070000ea", "RAW-4 0x4051F450"),
    (0x09503324, 0x09503328, "b437d3e1", "0230a0e3", "RAW-5 0x4051F604"),
]

# 7 pre-trailer protected regions + trailer tail
PROTECTED_REGIONS = [
    ("P1_header_pre_sum", 0x00000000, 0x000001FC),
    ("P2_UPD", 0x00000200, 0x000A2C00),
    ("P3_HDR1", 0x000A2C00, 0x000A3C00),
    ("P4_HDR2", 0x000A3C00, 0x000A3D20),
    ("P5_VolA", 0x000A3D20, 0x08FE3D20),
    ("P6_HDR3", 0x09E1C120, 0x09E1CA70),
    ("P7_DRAMPar3v", 0x09E1CA70, 0x09E1D16A),
    ("P8_trailer_tail", 0x09E1D26A, 0x09E1D66A),
]

APP_BOOT_CHECK_REGIONS = [
    ("boot_entry_code", 0x000000, 0x000954),
    ("mboot_table_rows", 0x000B00, 0x000B94),
    ("mboot_table_tail", 0x000BAC, 0x000BC0),
    ("thrMboot_code", 0x00EFE4, 0x00F384),
    ("mboot_support", 0x029314, 0x02A200),
]

APP_STARTUP_OVERWRITTEN = [
    ("bss_in_file", 0xE37C00, 0xE38400),
    ("verifier_scratch", 0x000AD0, 0x000AE0),
    ("boot_hook_table", 0x000BC0, 0x000BD0),
    ("boot_sum_accum", 0x000C00, 0x000C44),
    ("nand_hdr_copy", 0x000C80, 0x000EA4),
]

EXPECTED_STAGE_NUMS = (9, 11, 23, 28, 29, 32)
EXPECTED_STAGE_SUMS = [0x8E05, 0xBDE6, 0xCD8F, 0xD350, 0x91E9, 0xB757]
EXPECTED_CHECKSUM1 = 0x3896
EXPECTED_CHECKSUM2 = 0x3B15
EXPECTED_CORRECTION_WORD = 0xFABA6EDA

EXPECTED_SPKI_DER_LEN = 294
EXPECTED_SPKI_DER_SHA256 = "eff9a166bedb2cccf229fa85c4220d348ef92a858bc5244760ff932baf7635fe"
EXPECTED_MODULUS_SHA256 = "2b2b5c0d24450ac9f3705c5d2b388a26c9a64bc5d0654aa5ed87c887318ae51e"
EXPECTED_RSA_OID = "1.2.840.113549.1.1.1"
EXPECTED_RSA_E = 65537
PKCS1_SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


class Checker:
    def __init__(self) -> None:
        self.passed = 0
        self.failed = 0

    def check(self, cond: bool, label: str, detail: str = "") -> bool:
        if cond:
            self.passed += 1
            print(f"[PASS] {label}" + (f" — {detail}" if detail else ""))
            return True
        self.failed += 1
        print(f"[FAIL] {label}" + (f" — {detail}" if detail else ""))
        return False


def file_size_and_sha256(path: Path) -> tuple[int, str]:
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as f:
        while True:
            buf = f.read(CHUNK)
            if not buf:
                break
            total += len(buf)
            h.update(buf)
    return total, h.hexdigest()


def range_sha256(path: Path, start: int, end: int) -> str:
    h = hashlib.sha256()
    rem = end - start
    with path.open("rb") as f:
        f.seek(start)
        while rem > 0:
            buf = f.read(min(CHUNK, rem))
            if not buf:
                raise EOFError(f"Unexpected EOF reading {path} [{start:#x},{end:#x})")
            h.update(buf)
            rem -= len(buf)
    return h.hexdigest()


def read_slice(path: Path, start: int, end: int) -> bytes:
    with path.open("rb") as f:
        f.seek(start)
        data = f.read(end - start)
    if len(data) != end - start:
        raise EOFError(f"Short read on {path} [{start:#x},{end:#x})")
    return data


def stream_diff_runs(path_a: Path, path_b: Path) -> tuple[list[tuple[int, int]], int]:
    """Stream-compare two equal-sized files and return (maximal [start, end) runs, diff_byte_count)."""
    runs: list[list[int]] = []
    diff_count = 0
    offset = 0
    with path_a.open("rb") as fa, path_b.open("rb") as fb:
        while True:
            ba = fa.read(CHUNK)
            bb = fb.read(CHUNK)
            if len(ba) != len(bb):
                raise ValueError(f"File length mismatch at {offset:#x}: {len(ba)} vs {len(bb)}")
            if not ba:
                break
            if ba != bb:
                # Sub-block scan (4 KiB) to avoid iterating matching regions byte-by-byte
                step = 4096
                for sub in range(0, len(ba), step):
                    sa = ba[sub : sub + step]
                    sb = bb[sub : sub + step]
                    if sa == sb:
                        continue
                    base = offset + sub
                    for i, (x, y) in enumerate(zip(sa, sb), base):
                        if x != y:
                            diff_count += 1
                            if runs and runs[-1][1] == i:
                                runs[-1][1] = i + 1
                            else:
                                runs.append([i, i + 1])
            offset += len(ba)
    return [(s, e) for s, e in runs], diff_count


def container_sum_impl_a(path: Path, end: int) -> int:
    """Implementation A: array('I') over [0, end) with zero-padded tail."""
    data = read_slice(path, 0, end)
    pad = (-end) % 4
    if pad:
        data = data + bytes(pad)
    words = array.array("I")
    words.frombytes(data)
    if sys.byteorder == "big":
        words.byteswap()
    return sum(words) & 0xFFFFFFFF


def container_sum_impl_b(path: Path, end: int) -> int:
    """Implementation B: streaming struct.iter_unpack('<I') + explicit tail padding."""
    total = 0
    full_end = end & ~3
    rem = full_end
    with path.open("rb") as f:
        while rem > 0:
            n = min(CHUNK, rem)  # CHUNK is multiple of 4
            buf = f.read(n)
            if len(buf) != n:
                raise EOFError("Unexpected EOF in container_sum_impl_b")
            for (w,) in struct.iter_unpack("<I", buf):
                total = (total + w) & 0xFFFFFFFF
            rem -= n
        tail_len = end - full_end
        if tail_len:
            tail = f.read(tail_len)
            if len(tail) != tail_len:
                raise EOFError("Unexpected EOF reading tail in container_sum_impl_b")
            (w,) = struct.unpack("<I", tail + bytes(4 - tail_len))
            total = (total + w) & 0xFFFFFFFF
    return total


# ---------------------------------------------------------------------------
# Fresh pure-Python ASN.1 DER SPKI parser + PKCS#1 v1.5 verifier
# ---------------------------------------------------------------------------

def _der_read_tlv(buf: bytes, pos: int) -> tuple[int, bytes, int]:
    if pos >= len(buf):
        raise ValueError("DER truncated at tag")
    tag = buf[pos]
    pos += 1
    if pos >= len(buf):
        raise ValueError("DER truncated at length")
    first = buf[pos]
    pos += 1
    if first < 0x80:
        length = first
    else:
        num_octets = first & 0x7F
        if num_octets == 0 or pos + num_octets > len(buf):
            raise ValueError("Invalid DER length encoding")
        length = int.from_bytes(buf[pos : pos + num_octets], "big")
        pos += num_octets
    if pos + length > len(buf):
        raise ValueError("DER value exceeds buffer")
    val = buf[pos : pos + length]
    return tag, val, pos + length


def _der_decode_oid(val: bytes) -> str:
    if not val:
        raise ValueError("Empty OID")
    first = val[0]
    arcs = [first // 40, first % 40]
    acc = 0
    in_arc = False
    for b in val[1:]:
        in_arc = True
        acc = (acc << 7) | (b & 0x7F)
        if not (b & 0x80):
            arcs.append(acc)
            acc = 0
            in_arc = False
    if in_arc:
        raise ValueError("Truncated base-128 OID arc")
    return ".".join(str(a) for a in arcs)


def _der_decode_pos_int(val: bytes) -> tuple[int, bytes]:
    if not val:
        raise ValueError("Empty INTEGER")
    if val[0] & 0x80:
        raise ValueError("Negative RSA INTEGER")
    # Strip single canonical leading 0x00 sign byte if present
    raw = val[1:] if (len(val) > 1 and val[0] == 0x00) else val
    return int.from_bytes(raw, "big"), raw


def parse_rsa_spki_pem(pem_bytes: bytes) -> dict:
    lines = [ln.strip() for ln in pem_bytes.decode("ascii").splitlines() if ln.strip()]
    if lines[0] != "-----BEGIN PUBLIC KEY-----" or lines[-1] != "-----END PUBLIC KEY-----":
        raise ValueError("Unexpected PEM header/footer")
    spki_der = base64.b64decode("".join(lines[1:-1]), validate=True)

    tag, seq_val, end = _der_read_tlv(spki_der, 0)
    if tag != 0x30 or end != len(spki_der):
        raise ValueError("Outer SPKI is not a single SEQUENCE")

    tag, alg_val, p = _der_read_tlv(seq_val, 0)
    if tag != 0x30:
        raise ValueError("AlgorithmIdentifier is not SEQUENCE")
    tag, oid_val, ap = _der_read_tlv(alg_val, 0)
    if tag != 0x06:
        raise ValueError("AlgorithmIdentifier missing OID")
    oid = _der_decode_oid(oid_val)
    tag, null_val, ap = _der_read_tlv(alg_val, ap)
    if tag != 0x05 or null_val != b"" or ap != len(alg_val):
        raise ValueError("AlgorithmIdentifier params not exact NULL")

    tag, bs_val, p = _der_read_tlv(seq_val, p)
    if tag != 0x03 or p != len(seq_val) or not bs_val or bs_val[0] != 0x00:
        raise ValueError("subjectPublicKey is not 0-unused-bits BIT STRING")
    inner = bs_val[1:]

    tag, rsa_val, end2 = _der_read_tlv(inner, 0)
    if tag != 0x30 or end2 != len(inner):
        raise ValueError("RSAPublicKey is not a single SEQUENCE")
    tag, n_val, rp = _der_read_tlv(rsa_val, 0)
    if tag != 0x02:
        raise ValueError("Modulus is not INTEGER")
    n, n_bytes = _der_decode_pos_int(n_val)

    tag, e_val, rp = _der_read_tlv(rsa_val, rp)
    if tag != 0x02 or rp != len(rsa_val):
        raise ValueError("Exponent is not trailing INTEGER")
    e, _ = _der_decode_pos_int(e_val)

    return {
        "spki_der_len": len(spki_der),
        "spki_der_sha256": hashlib.sha256(spki_der).hexdigest(),
        "oid": oid,
        "n": n,
        "n_bytes": n_bytes,
        "modulus_len": len(n_bytes),
        "modulus_sha256": hashlib.sha256(n_bytes).hexdigest(),
        "e": e,
    }


def pure_python_rsa_pkcs1v15_sha256_verify(
    pub: dict, sig_bytes: bytes, msg_sha256_digest: bytes
) -> tuple[bool, str]:
    k = pub["modulus_len"]
    if len(sig_bytes) != k:
        return False, f"signature length {len(sig_bytes)} != {k}"
    sig_int = int.from_bytes(sig_bytes, "big")
    if sig_int >= pub["n"]:
        return False, "signature integer >= modulus n"
    em_int = pow(sig_int, pub["e"], pub["n"])
    em = em_int.to_bytes(k, "big")

    t_bytes = PKCS1_SHA256_PREFIX + msg_sha256_digest
    ps_len = k - 3 - len(t_bytes)
    if ps_len < 8:
        return False, "PS length < 8"
    expected_em = b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + t_bytes
    if em == expected_em:
        return True, "exact PKCS#1 v1.5 EM match"
    return False, "EM mismatch"


def openssl_verify_sha256(pub_path: Path, sig_path: Path, msg_path: Path) -> tuple[bool, int, str, str]:
    proc = subprocess.run(
        [
            "openssl",
            "dgst",
            "-sha256",
            "-verify",
            str(pub_path),
            "-signature",
            str(sig_path),
            str(msg_path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    ok = (proc.returncode == 0) and (proc.stdout.strip() == "Verified OK") and (proc.stderr == "")
    return ok, proc.returncode, proc.stdout, proc.stderr


def stream_extract_signed_data_and_hash(src_path: Path, dst_path: Path, t_off: int, v_len: int, tail_len: int) -> tuple[int, str, bytes]:
    """Stream src[0:t_off] || src[t_off+v_len : t_off+v_len+tail_len] to dst_path, returning (size, sha256_hex, sha256_digest)."""
    h = hashlib.sha256()
    written = 0
    with src_path.open("rb") as fsrc, dst_path.open("wb") as fdst:
        # Part 1: [0, t_off)
        rem = t_off
        while rem > 0:
            buf = fsrc.read(min(CHUNK, rem))
            if not buf:
                raise EOFError("Unexpected EOF in part 1")
            fdst.write(buf)
            h.update(buf)
            written += len(buf)
            rem -= len(buf)
        # Skip V slot [t_off, t_off + v_len)
        fsrc.seek(t_off + v_len)
        # Part 2: [t_off + v_len, t_off + v_len + tail_len)
        tail = fsrc.read(tail_len)
        if len(tail) != tail_len:
            raise EOFError("Unexpected EOF in trailer tail")
        fdst.write(tail)
        h.update(tail)
        written += len(tail)
    return written, h.hexdigest(), h.digest()


def main() -> int:
    c = Checker()
    print("=== T-509 (XHF-767) Independent Fresh-Code Phase-2 Signed Verification ===\n")

    # ------------------------------------------------------------------
    # 0. Fail-closed provenance verification of all 8 pinned artifacts
    # ------------------------------------------------------------------
    print("--- Section 0: Fail-Closed Pinned Artifact Provenance ---")
    pin_ok = True
    for name, (path, exp_size, exp_sha) in PINS.items():
        if not path.is_file():
            c.check(False, f"pin.{name}.exists", f"missing {path}")
            pin_ok = False
            continue
        sz, sha = file_size_and_sha256(path)
        ok = c.check(
            sz == exp_size and sha == exp_sha,
            f"pin.{name}",
            f"{path.relative_to(ROOT)} ({sz:,} B, sha256={sha})",
        )
        pin_ok = pin_ok and ok
    if not pin_ok:
        print("\nABORT (fail-closed): one or more pinned artifact hashes or sizes failed.")
        return 1

    signed_path = PINS["signed"][0]
    sig_v_path = PINS["sig_v"][0]
    unsigned_path = PINS["unsigned"][0]
    stock_path = PINS["stock"][0]
    pub_path = PINS["owner_pub"][0]
    manifest_path = PINS["manifest"][0]
    flash_gate_path = PINS["flash_gate"][0]

    # Verify container header T offset directly from signed image
    (hdr_t,) = struct.unpack("<I", read_slice(signed_path, 0x10, 0x14))
    c.check(
        hdr_t == EXPECTED_T and (EXPECTED_SIZE - hdr_t) == TRAILER_LEN,
        "header.T_and_trailer_len",
        f"header[0x10..0x14]={hdr_t:#010x}, SIZE-T={EXPECTED_SIZE - hdr_t:#x}",
    )

    # ------------------------------------------------------------------
    # 1. Exact diff vs unsigned candidate (2e182763...)
    # ------------------------------------------------------------------
    print("\n--- Section 1: Exact Diff vs Unsigned Candidate (2e182763...) ---")
    runs_u, diff_u = stream_diff_runs(signed_path, unsigned_path)
    c.check(
        runs_u == [(EXPECTED_T, EXPECTED_T + V_LEN)] and diff_u == V_LEN,
        "diff_vs_unsigned.v_slot_only",
        f"runs={[(hex(s), hex(e)) for s, e in runs_u]}, total_bytes={diff_u}",
    )
    pre_sha_s = range_sha256(signed_path, 0, EXPECTED_T)
    pre_sha_u = range_sha256(unsigned_path, 0, EXPECTED_T)
    c.check(
        pre_sha_s == pre_sha_u,
        "diff_vs_unsigned.pre_trailer_identical",
        f"[0, {EXPECTED_T:#x}) sha256={pre_sha_s}",
    )
    tail_s = read_slice(signed_path, EXPECTED_T + V_LEN, EXPECTED_SIZE)
    tail_u = read_slice(unsigned_path, EXPECTED_T + V_LEN, EXPECTED_SIZE)
    c.check(
        tail_s == tail_u,
        "diff_vs_unsigned.trailer_tail_identical",
        f"[{EXPECTED_T + V_LEN:#x}, {EXPECTED_SIZE:#x}) len={len(tail_s)} B",
    )
    sig_in_dat = read_slice(signed_path, EXPECTED_T, EXPECTED_T + V_LEN)
    sig_v_bytes = sig_v_path.read_bytes()
    c.check(
        sig_in_dat == sig_v_bytes,
        "diff_vs_unsigned.v_slot_equals_t506_V_bin",
        f"sha256={hashlib.sha256(sig_in_dat).hexdigest()}",
    )
    app_sha_s = range_sha256(signed_path, APP_OFFSET, APP_OFFSET + APP_SIZE)
    app_sha_u = range_sha256(unsigned_path, APP_OFFSET, APP_OFFSET + APP_SIZE)
    c.check(
        app_sha_s == app_sha_u,
        "diff_vs_unsigned.app_slice_identical_inherits_t508_emulation",
        f"[{APP_OFFSET:#x}, {APP_OFFSET + APP_SIZE:#x}) sha256={app_sha_s}",
    )

    # ------------------------------------------------------------------
    # 2. Exact diff vs stock (3c1c6629...) & protected regions
    # ------------------------------------------------------------------
    print("\n--- Section 2: Exact Diff vs Stock (3c1c6629...) & Protected Regions ---")
    runs_s, diff_s = stream_diff_runs(signed_path, stock_path)
    expected_stock_runs = [(s, e) for s, e, _, _, _ in PHASE1_RUNS] + [(EXPECTED_T, EXPECTED_T + V_LEN)]
    c.check(
        len(runs_s) == 10 and diff_s == 282 and runs_s == expected_stock_runs,
        "diff_vs_stock.exact_10_runs_282_bytes",
        f"runs={len(runs_s)}, bytes={diff_s}",
    )
    for idx, (s, e, exp_old, exp_new, desc) in enumerate(PHASE1_RUNS, 1):
        got_old = read_slice(stock_path, s, e).hex()
        got_new = read_slice(signed_path, s, e).hex()
        c.check(
            got_old == exp_old and got_new == exp_new,
            f"diff_vs_stock.phase1_run_{idx}",
            f"[{s:#010x},{e:#010x}) {got_old}->{got_new} ({desc})",
        )

    for pname, ps, pe in PROTECTED_REGIONS:
        sha_a = range_sha256(signed_path, ps, pe)
        sha_b = range_sha256(stock_path, ps, pe)
        c.check(
            sha_a == sha_b,
            f"protected.{pname}",
            f"[{ps:#010x},{pe:#010x}) ({pe - ps:,} B) identical to stock",
        )

    # APP-internal checks (boot-check code, startup-overwritten / .bss, blank-space zero-words)
    app_signed = read_slice(signed_path, APP_OFFSET, APP_OFFSET + APP_SIZE)
    app_stock = read_slice(stock_path, APP_OFFSET, APP_OFFSET + APP_SIZE)

    for bname, bs, be in APP_BOOT_CHECK_REGIONS:
        c.check(
            app_signed[bs:be] == app_stock[bs:be],
            f"app_boot_check.{bname}",
            f"APP [{bs:#x},{be:#x}) identical to stock",
        )
    for oname, os_, oe in APP_STARTUP_OVERWRITTEN:
        c.check(
            app_signed[os_:oe] == app_stock[os_:oe],
            f"app_startup_overwritten.{oname}",
            f"APP [{os_:#x},{oe:#x}) identical to stock",
        )

    # Verify zero modified APP bytes lie inside any stock-zero 4-byte aligned word
    app_diff_runs = [
        (s - APP_OFFSET, e - APP_OFFSET)
        for s, e in runs_s
        if s >= APP_OFFSET and e <= APP_OFFSET + APP_SIZE
    ]
    zero_word_hits = sorted(
        {
            i & ~3
            for s, e in app_diff_runs
            for i in range(s, e)
            if app_stock[i & ~3 : (i & ~3) + 4] == b"\x00\x00\x00\x00"
        }
    )
    c.check(
        len(zero_word_hits) == 0,
        "app_blank_space.no_changes_in_stock_zero_words",
        f"zero_word_hits={zero_word_hits}",
    )

    # ------------------------------------------------------------------
    # 3. Fresh integrity checksums directly on the signed .dat + mutants
    # ------------------------------------------------------------------
    print("\n--- Section 3: Fresh Integrity Checksums Directly on Signed .dat ---")
    csum_a = container_sum_impl_a(signed_path, EXPECTED_T)
    csum_b = container_sum_impl_b(signed_path, EXPECTED_T)
    (corr_word,) = struct.unpack("<I", read_slice(signed_path, 0x1FC, 0x200))
    c.check(
        csum_a == 0 and csum_b == 0 and corr_word == EXPECTED_CORRECTION_WORD,
        "checksum.container_sum_dual_impl",
        f"implA={csum_a:#010x}, implB={csum_b:#010x}, 0x1FC={corr_word:#010x}",
    )
    # Container sum mutant (1-byte flip in memory at 0x500000 shifts sum by +1 or -1 != 0)
    mut_byte = read_slice(signed_path, 0x500000, 0x500001)[0]
    delta = (mut_byte ^ 0x01) - mut_byte
    mut_sum_a = (csum_a + delta) & 0xFFFFFFFF
    c.check(
        mut_sum_a != 0,
        "checksum.container_sum_mutant_caught",
        f"1-bit flip at 0x500000 shifts sum to {mut_sum_a:#010x}",
    )

    # Decode Stage-11 hole directly from signed APP's entry verifier instructions & literal pool
    ldr_390, ldr_394 = struct.unpack_from("<2I", app_signed, 0x390)
    # ARM LDR Rd, [PC, #imm12]: bits[27:20]==0x59 (cond=AL, U=1, L=1), Rn==15 (PC)
    is_ldr_390 = ((ldr_390 >> 16) & 0x0FFF) == 0x59F
    is_ldr_394 = ((ldr_394 >> 16) & 0x0FFF) == 0x59F
    pool_va_1 = 0x40000390 + 8 + (ldr_390 & 0xFFF)
    pool_va_2 = 0x40000394 + 8 + (ldr_394 & 0xFFF)
    c.check(
        is_ldr_390 and is_ldr_394 and pool_va_1 == 0x4000079C and pool_va_2 == 0x400007A0,
        "mboot.hole_ldr_literal_pool_decode",
        f"0x40000390->{pool_va_1:#010x}, 0x40000394->{pool_va_2:#010x}",
    )
    lit_79c, lit_7a0 = struct.unpack_from("<2I", app_signed, 0x79C)
    hole_start_sec = lit_79c // 0x200
    hole_end_sec = lit_7a0 // 0x200
    c.check(
        (hole_start_sec, hole_end_sec) == (0x4C59, 0x56D1),
        "mboot.stage11_hole_from_literal_pool",
        f"lit=({lit_79c:#x},{lit_7a0:#x}) -> sectors [{hole_start_sec:#x}, {hole_end_sec:#x})",
    )

    # Decode 32-word multiboot table at APP 0xB00 directly from signed APP
    tbl = struct.unpack_from("<32I", app_signed, 0xB00)
    rows = [tbl[8 + 4 * k : 11 + 4 * k] for k in range(6)]
    ram_sector = 0x100
    stage_ranges: list[list[tuple[int, int]]] = [
        [
            (ram_sector, rows[0][0]),
            (hole_end_sec, rows[0][1]),
            (tbl[5], hole_start_sec),
            (tbl[6], rows[0][2]),
            (tbl[2], tbl[3]),
            (tbl[3], APP_SIZE // 0x200),
        ]
    ]
    for k in range(1, 6):
        r = list(zip(rows[k - 1], rows[k]))
        if k == 1:
            r.append((hole_start_sec, hole_end_sec))
        stage_ranges.append(r)

    # Verify exact tiling of [0x20000, 0xE38400) with zero gaps/overlaps
    all_byte_spans = sorted((s * 0x200, e * 0x200) for st in stage_ranges for s, e in st)
    tiling_ok = len(all_byte_spans) == 22 and all_byte_spans[0][0] == 0x20000 and all_byte_spans[-1][1] == APP_SIZE
    if tiling_ok:
        for (s0, e0), (s1, e1) in zip(all_byte_spans, all_byte_spans[1:]):
            if e0 != s1 or s0 >= e0 or s1 >= e1:
                tiling_ok = False
                break
    c.check(
        tiling_ok,
        "mboot.22_spans_tile_0x20000_to_0xE38400_exactly",
        f"spans={len(all_byte_spans)}, range=[{all_byte_spans[0][0]:#x},{all_byte_spans[-1][1]:#x})",
    )

    # Recompute all 6 stage sums and compare against stored expected words at APP 0xB94
    stored_sums = list(struct.unpack_from("<6I", app_signed, 0xB94))
    recomputed_sums = [
        sum(sum(app_signed[s * 0x200 : e * 0x200]) for s, e in st) & 0xFFFF
        for st in stage_ranges
    ]
    for k, (st_num, got, stored, exp) in enumerate(
        zip(EXPECTED_STAGE_NUMS, recomputed_sums, stored_sums, EXPECTED_STAGE_SUMS)
    ):
        c.check(
            got == stored == exp,
            f"mboot.stage_{st_num}_sum",
            f"recomputed={got:#06x}, stored@{0x40000B94 + 4*k:#x}={stored:#06x}, expected={exp:#06x}",
        )

    # Address/base mutant gate: shift Stage-11 hole start bound 0x4C59 -> 0x4C5A
    mut_s9 = [
        (tbl[5], hole_start_sec + 1) if (s, e) == (tbl[5], hole_start_sec) else (s, e)
        for s, e in stage_ranges[0]
    ]
    mut_s11 = [
        (hole_start_sec + 1, hole_end_sec) if (s, e) == (hole_start_sec, hole_end_sec) else (s, e)
        for s, e in stage_ranges[1]
    ]
    mut_s9_sum = sum(sum(app_signed[s * 0x200 : e * 0x200]) for s, e in mut_s9) & 0xFFFF
    mut_s11_sum = sum(sum(app_signed[s * 0x200 : e * 0x200]) for s, e in mut_s11) & 0xFFFF
    c.check(
        mut_s9_sum != stored_sums[0] and mut_s11_sum != stored_sums[1],
        "mboot.address_base_mutant_hole_shift_caught",
        f"hole_start+1 -> stage9={mut_s9_sum:#06x}!={stored_sums[0]:#06x}, stage11={mut_s11_sum:#06x}!={stored_sums[1]:#06x}",
    )

    # Stage-29 single-byte mutation caught
    mut_s29_sum = (recomputed_sums[4] - app_signed[0x49F1D8] + (app_signed[0x49F1D8] ^ 0x01)) & 0xFFFF
    c.check(
        mut_s29_sum != stored_sums[4],
        "mboot.stage29_byte_mutant_caught",
        f"RAW-1 flip -> stage29={mut_s29_sum:#06x}!={stored_sums[4]:#06x}",
    )

    # NAND header checksums (+0x42 checksum1, +0x44 checksum2)
    checksum1 = sum(app_signed[0:0x40000]) & 0xFFFF
    checksum2 = sum(app_signed[0x40000:APP_SIZE]) & 0xFFFF
    c.check(
        checksum1 == EXPECTED_CHECKSUM1,
        "nand_hdr.checksum1",
        f"APP[0:0x40000]={checksum1:#06x} (expected {EXPECTED_CHECKSUM1:#06x})",
    )
    c.check(
        checksum2 == EXPECTED_CHECKSUM2,
        "nand_hdr.checksum2",
        f"APP[0x40000:0xE38400]={checksum2:#06x} (expected {EXPECTED_CHECKSUM2:#06x})",
    )

    # ------------------------------------------------------------------
    # 4. Dual independent RSA-2048 PKCS#1 v1.5 verification + negative controls
    # ------------------------------------------------------------------
    print("\n--- Section 4: Dual Independent RSA-2048 PKCS#1 v1.5 Verification & Negative Controls ---")
    pub_info = parse_rsa_spki_pem(pub_path.read_bytes())
    c.check(
        pub_info["spki_der_len"] == EXPECTED_SPKI_DER_LEN
        and pub_info["spki_der_sha256"] == EXPECTED_SPKI_DER_SHA256
        and pub_info["oid"] == EXPECTED_RSA_OID
        and pub_info["e"] == EXPECTED_RSA_E
        and pub_info["modulus_len"] == 256
        and pub_info["modulus_sha256"] == EXPECTED_MODULUS_SHA256,
        "rsa.pure_python_spki_der_parse",
        f"oid={pub_info['oid']}, e={pub_info['e']}, n_len={pub_info['modulus_len']}, n_sha256={pub_info['modulus_sha256'][:16]}...",
    )

    with tempfile.TemporaryDirectory(prefix="t509-rsa-") as td:
        tdir = Path(td)
        tmp_msg = tdir / "extracted_msg.bin"
        tmp_sig = tdir / "extracted_sig.bin"

        # Extract msg and sig DIRECTLY from build/images/t506-raw-stage1-signed.dat
        msg_len, msg_sha_hex, msg_sha_dig = stream_extract_signed_data_and_hash(
            signed_path, tmp_msg, EXPECTED_T, V_LEN, TRAILER_LEN - V_LEN
        )
        tmp_sig.write_bytes(sig_in_dat)

        c.check(
            msg_len == SIGNED_DATA_SIZE and msg_sha_hex == PINS["signed_data"][2],
            "rsa.extracted_msg_matches_signed_data_pin",
            f"len={msg_len:,} B, sha256={msg_sha_hex}",
        )
        c.check(
            len(sig_in_dat) == V_LEN and hashlib.sha256(sig_in_dat).hexdigest() == PINS["sig_v"][2],
            "rsa.extracted_sig_matches_t506_V_pin",
            f"len={len(sig_in_dat)} B, sha256={hashlib.sha256(sig_in_dat).hexdigest()}",
        )

        # Method A: openssl dgst -sha256 -verify
        ossl_ok, ossl_rc, ossl_out, ossl_err = openssl_verify_sha256(pub_path, tmp_sig, tmp_msg)
        c.check(
            ossl_ok,
            "rsa.genuine_method_A_openssl",
            f"rc={ossl_rc}, stdout={ossl_out.strip()!r}, stderr={ossl_err!r}",
        )

        # Method B: Pure-Python pow(sig, e, n) vs PKCS#1 v1.5 DigestInfo EM
        py_ok, py_detail = pure_python_rsa_pkcs1v15_sha256_verify(pub_info, sig_in_dat, msg_sha_dig)
        c.check(
            py_ok,
            "rsa.genuine_method_B_pure_python",
            py_detail,
        )

        # Negative Control (i): flip 1 bit in sig -> BOTH methods FAIL
        bad_sig = bytearray(sig_in_dat)
        bad_sig[0] ^= 0x01
        tmp_bad_sig = tdir / "bad_sig_flip1bit.bin"
        tmp_bad_sig.write_bytes(bytes(bad_sig))
        nc1_ossl_ok, nc1_rc, nc1_out, _ = openssl_verify_sha256(pub_path, tmp_bad_sig, tmp_msg)
        nc1_py_ok, nc1_py_det = pure_python_rsa_pkcs1v15_sha256_verify(pub_info, bytes(bad_sig), msg_sha_dig)
        c.check(
            (not nc1_ossl_ok) and (nc1_rc != 0) and (not nc1_py_ok),
            "rsa.neg_ctrl_1_flip_1bit_sig",
            f"openssl_ok={nc1_ossl_ok} (rc={nc1_rc}, {nc1_out.strip()!r}), py_ok={nc1_py_ok} ({nc1_py_det})",
        )

        # Negative Control (ii): flip 1 bit in msg -> BOTH methods FAIL
        tmp_bad_msg = tdir / "bad_msg_flip1bit.bin"
        h_bad = hashlib.sha256()
        with tmp_msg.open("rb") as fin, tmp_bad_msg.open("wb") as fout:
            pos = 0
            while True:
                buf = fin.read(CHUNK)
                if not buf:
                    break
                if pos <= 0x1234 < pos + len(buf):
                    ba = bytearray(buf)
                    ba[0x1234 - pos] ^= 0x01
                    buf = bytes(ba)
                fout.write(buf)
                h_bad.update(buf)
                pos += len(buf)
        nc2_ossl_ok, nc2_rc, nc2_out, _ = openssl_verify_sha256(pub_path, tmp_sig, tmp_bad_msg)
        nc2_py_ok, nc2_py_det = pure_python_rsa_pkcs1v15_sha256_verify(pub_info, sig_in_dat, h_bad.digest())
        c.check(
            (not nc2_ossl_ok) and (nc2_rc != 0) and (not nc2_py_ok),
            "rsa.neg_ctrl_2_flip_1bit_msg",
            f"openssl_ok={nc2_ossl_ok} (rc={nc2_rc}, {nc2_out.strip()!r}), py_ok={nc2_py_ok} ({nc2_py_det})",
        )

        # Negative Control (iii): stock FPUPDATE.DAT signature slot under owner_pub.pem -> BOTH methods FAIL
        stock_sig = read_slice(stock_path, EXPECTED_T, EXPECTED_T + V_LEN)
        tmp_stock_sig = tdir / "stock_sig.bin"
        tmp_stock_sig.write_bytes(stock_sig)
        tmp_stock_msg = tdir / "stock_msg.bin"
        _, _, stock_msg_dig = stream_extract_signed_data_and_hash(
            stock_path, tmp_stock_msg, EXPECTED_T, V_LEN, TRAILER_LEN - V_LEN
        )
        # (iii-a) stock sig against stock msg under owner_pub.pem
        nc3a_ossl_ok, nc3a_rc, nc3a_out, _ = openssl_verify_sha256(pub_path, tmp_stock_sig, tmp_stock_msg)
        nc3a_py_ok, nc3a_py_det = pure_python_rsa_pkcs1v15_sha256_verify(pub_info, stock_sig, stock_msg_dig)
        c.check(
            (not nc3a_ossl_ok) and (nc3a_rc != 0) and (not nc3a_py_ok),
            "rsa.neg_ctrl_3a_stock_sig_on_stock_msg_under_owner_pub",
            f"openssl_ok={nc3a_ossl_ok} (rc={nc3a_rc}, {nc3a_out.strip()!r}), py_ok={nc3a_py_ok} ({nc3a_py_det})",
        )
        # (iii-b) stock sig against candidate msg under owner_pub.pem
        nc3b_ossl_ok, nc3b_rc, nc3b_out, _ = openssl_verify_sha256(pub_path, tmp_stock_sig, tmp_msg)
        nc3b_py_ok, nc3b_py_det = pure_python_rsa_pkcs1v15_sha256_verify(pub_info, stock_sig, msg_sha_dig)
        c.check(
            (not nc3b_ossl_ok) and (nc3b_rc != 0) and (not nc3b_py_ok),
            "rsa.neg_ctrl_3b_stock_sig_on_cand_msg_under_owner_pub",
            f"openssl_ok={nc3b_ossl_ok} (rc={nc3b_rc}, {nc3b_out.strip()!r}), py_ok={nc3b_py_ok} ({nc3b_py_det})",
        )

    # ------------------------------------------------------------------
    # 5. Mandatory flash_gate.py floor on the exact signed image
    # ------------------------------------------------------------------
    print("\n--- Section 5: Mandatory flash_gate.py Floor on Exact Signed Image ---")
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    fg_proc = subprocess.run(
        [sys.executable, "-B", str(flash_gate_path), "build/images/t506-raw-stage1-signed.dat"],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    fg_ok = (
        fg_proc.returncode == 0
        and fg_proc.stderr == ""
        and f"sha256 {PINS['signed'][2]}" in fg_proc.stdout
        and "\nVERDICT: PASS\n" in fg_proc.stdout
    )
    c.check(
        fg_ok,
        "flash_gate.exit_0_and_verdict_pass",
        f"exit_code={fg_proc.returncode}, stderr_len={len(fg_proc.stderr)}",
    )
    print("\n--- BEGIN VERBATIM flash_gate.py STDOUT ---")
    print(fg_proc.stdout, end="")
    print("--- END VERBATIM flash_gate.py STDOUT ---\n")

    # ------------------------------------------------------------------
    # 6. Verify research/images/t506-signed-manifest.json
    # ------------------------------------------------------------------
    print("--- Section 6: Manifest Cross-Verification (t506-signed-manifest.json) ---")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    c.check(
        manifest["signed"]["path"] == "build/images/t506-raw-stage1-signed.dat"
        and manifest["signed"]["size"] == PINS["signed"][1]
        and manifest["signed"]["sha256"] == PINS["signed"][2]
        and manifest["signed"]["deployable_name"] is False
        and manifest["signed"]["git_ignored"] is True,
        "manifest.signed",
        f"sha256={manifest['signed']['sha256']}",
    )
    c.check(
        manifest["owner_signature_V"]["path"] == "build/images/t506-V.bin"
        and manifest["owner_signature_V"]["size"] == PINS["sig_v"][1]
        and manifest["owner_signature_V"]["sha256"] == PINS["sig_v"][2],
        "manifest.owner_signature_V",
        f"sha256={manifest['owner_signature_V']['sha256']}",
    )
    c.check(
        manifest["pins"]["unsigned"]["sha256"] == PINS["unsigned"][2]
        and manifest["pins"]["unsigned"]["size"] == PINS["unsigned"][1]
        and manifest["pins"]["stock"]["sha256"] == PINS["stock"][2]
        and manifest["pins"]["stock"]["size"] == PINS["stock"][1]
        and manifest["pins"]["signed_data"]["sha256"] == PINS["signed_data"][2]
        and manifest["pins"]["signed_data"]["size"] == PINS["signed_data"][1]
        and int(manifest["pins"]["signed_data"]["T"], 16) == EXPECTED_T,
        "manifest.pins_images",
        "unsigned, stock, signed_data, T match exactly",
    )
    mpub = manifest["pins"]["owner_pub"]
    c.check(
        mpub["sha256"] == PINS["owner_pub"][2]
        and mpub["size"] == PINS["owner_pub"][1]
        and mpub["e"] == pub_info["e"]
        and mpub["oid"] == pub_info["oid"]
        and mpub["modulus_len"] == pub_info["modulus_len"]
        and mpub["modulus_sha256"] == pub_info["modulus_sha256"]
        and mpub["spki_der_len"] == pub_info["spki_der_len"]
        and mpub["spki_der_sha256"] == pub_info["spki_der_sha256"],
        "manifest.pins_owner_pub",
        "all 8 owner_pub fields match fresh ASN.1 DER parse",
    )
    mspl = manifest["splice"]
    c.check(
        int(mspl["T"], 16) == EXPECTED_T
        and mspl["changed_bytes_vs_unsigned"] == V_LEN
        and mspl["pre_trailer_identical_to_unsigned"] is True
        and mspl["trailer_header_identical_to_unsigned"] is True
        and mspl["v_bytes_equal_V"] is True
        and [int(x, 16) for x in mspl["v_slot"]] == [EXPECTED_T, EXPECTED_T + V_LEN]
        and len(mspl["diff_runs_vs_unsigned"]) == 1
        and int(mspl["diff_runs_vs_unsigned"][0]["start"], 16) == EXPECTED_T
        and int(mspl["diff_runs_vs_unsigned"][0]["end"], 16) == EXPECTED_T + V_LEN
        and mspl["diff_runs_vs_unsigned"][0]["size"] == V_LEN,
        "manifest.splice",
        "T, V slot, diff run, and byte-identity flags match",
    )
    splicer_path = ROOT / manifest["splicer"]["path"]
    _, splicer_sha = file_size_and_sha256(splicer_path)
    c.check(
        splicer_sha == manifest["splicer"]["sha256"],
        "manifest.splicer_sha256",
        f"{manifest['splicer']['path']} sha256={splicer_sha}",
    )
    mfg = manifest["flash_gate_on_signed"]
    c.check(
        mfg["exit_code"] == 0
        and mfg["stderr"] == ""
        and mfg["stdout"] == fg_proc.stdout,
        "manifest.flash_gate_on_signed_verbatim_match",
        "exit_code=0, stderr='', stdout matches fresh subprocess byte-for-byte",
    )
    mv = manifest["verify_genuine_V"]
    c.check(
        mv["ok"] is True
        and mv["signature_len"] == V_LEN
        and mv["openssl"]["ok"] is True
        and mv["openssl"]["returncode"] == 0
        and mv["pure_python"]["ok"] is True
        and mv["pure_python"]["em_equals_expected"] is True
        and mv["pure_python"]["sig_int_lt_n"] is True,
        "manifest.verify_genuine_V",
        "dual verification flags match",
    )
    mt469 = manifest["t469_verify_on_signed"]
    c.check(
        mt469["exit_code"] == 1
        and "diff vs stock: 10 runs / 282 bytes" in mt469["stdout"]
        and "VIOLATION: {'check': 'protected_region', 'region': 'P10_trailer', 'range': ['0x09e1d16a', '0x09e1d66a']}" in mt469["stdout"]
        and mt469["stdout"].count("VIOLATION:") == 1,
        "manifest.t469_verify_expected_sole_trailer_refusal",
        "exit=1 solely from P10_trailer V-slot difference (10 runs / 282 bytes)",
    )

    print(f"\nSUMMARY: {c.passed} PASS, {c.failed} FAIL")
    return 0 if c.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
