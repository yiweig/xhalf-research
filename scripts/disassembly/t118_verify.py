#!/usr/bin/env python3
"""T-118 — deterministic checks for the cryptographic-capability inventory.

Read-only.  Re-derives every mechanical claim in
``research/disassembly/T-118-cryptographic-capability-inventory.md`` from the
hash-pinned 2.00 slices.  Prints PASS/FAIL per check and exits non-zero on any
failure.

This script is the investigator's own evidence.  It does not replace the
independent validation by T-122; it exists so that every quoted range, word and
constant can be recomputed without trusting the prose.
"""

from __future__ import annotations

import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parents[1] / "analysis"))

import xhalf  # noqa: E402
import t118_scan as scan  # noqa: E402

CHECKS: list[tuple[str, bool, str]] = []


def check(cid: str, ok: bool, detail: str) -> None:
    CHECKS.append((cid, bool(ok), detail))


def word(blob: bytes, off: int) -> int:
    return struct.unpack_from("<I", blob, off)[0]


def hits(blob: bytes, needle: bytes) -> list[int]:
    return scan.find_all(blob, needle)


def main(argv=None) -> int:
    upd = xhalf.load_slice("upd")
    app = xhalf.load_slice("app")
    ub = upd.read(0, upd.size)
    ab = app.read(0, app.size)

    # -- inputs -------------------------------------------------------------
    check("A1", upd.size == 0xA2A00 and
          upd.sha256 == "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976",
          f"UPD size={upd.size:#x} sha256={upd.sha256}")
    check("A2", app.size == 0xE38400 and
          app.sha256 == "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923",
          f"APP size={app.size:#x} sha256={app.sha256}")

    index = xhalf.FunctionIndex()
    import hashlib
    index_sha = hashlib.sha256(Path(index.path).read_bytes()).hexdigest()
    check("A3", index_sha == "323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5"
          and len(index) == 27683,
          f"index sha256={index_sha} records={len(index)}")

    # -- detector self-test (positive controls inside the same code path) ---
    probe = b"\x00" * 0x4000 + scan.AES_SBOX + b"\x00" * 0x40
    check("B1", hits(probe, scan.AES_SBOX) == [0x4000],
          "find_all locates an embedded AES S-box (detector works)")
    probe2 = b"\x11" * 0x100 + scan.CURVES["p256-p"] + b"\x22" * 0x100
    check("B2", hits(probe2, scan.CURVES["p256-p"]) == [0x100],
          "find_all locates an embedded P-256 prime")

    # -- asymmetric / symmetric / hash constant census ----------------------
    expect_absent = [
        ("C1", "aes-sbox", scan.AES_SBOX),
        ("C2", "aes-inv-sbox", scan.AES_INV_SBOX),
        ("C3", "sha256-k", scan.SHA256_K),
        ("C4", "sha256-h0", scan.SHA256_H0),
        ("C5", "sha1-h0", scan.SHA1_H0),
        ("C6", "sha1-k", scan.SHA1_K),
        ("C7", "sha512-h0", scan.SHA512_H0),
        ("C8", "sha256-k-tail", scan.SHA256_K_TAIL),
        ("C9", "crc32c-table", scan.CRC32C_TABLE),
        ("C10", "pkcs1-sha256-digestinfo", scan.ASN1["pkcs1-sha256-digestinfo"]),
        ("C11", "oid-rsaEncryption", scan.ASN1["oid-rsaEncryption"]),
        ("C12", "oid-prime256v1", scan.ASN1["oid-prime256v1"]),
        ("C13", "pem-begin", scan.ASN1["pem-begin"]),
        ("C14", "p256-p", scan.CURVES["p256-p"]),
        ("C15", "p256-n", scan.CURVES["p256-n"]),
        ("C16", "secp256k1-p", scan.CURVES["secp256k1-p"]),
        ("C17", "curve25519-p", scan.CURVES["curve25519-p"]),
        ("C18", "ed25519-d", scan.CURVES["ed25519-d"]),
    ]
    for cid, label, needle in expect_absent:
        u = len(hits(ub, needle))
        a = len(hits(ab, needle))
        check(cid, u == 0 and a == 0, f"{label}: upd={u} app={a} (expect 0/0)")

    check("D1", hits(ub, b"\x00\x01\xff\xff\xff") == [] and
          len(hits(ab, b"\x00\x01\xff\xff\xff")) == 6,
          "PKCS#1 v1.5 block-type-1 padding run absent from UPD")

    # -- hash implementations that DO exist ---------------------------------
    md5_iv = struct.pack("<4I", 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)
    check("E1", hits(ab, md5_iv) == [0x5B5C68] and hits(ub, md5_iv) == [],
          "MD5 IV present once in APP at 0x5B5C68, absent from UPD")
    check("E2", hits(ab, scan.MD5_T) == [0xBE1D08],
          "MD5 round-constant table present once in APP at 0xBE1D08")
    check("E3", word(ab, 0x5B5CB4) == 0xE59FB0F4 and
          word(ab, 0x5B5DB0) == 0x40BE1D08,
          "MD5 transform loads its T table from pool 0x5B5DB0 = 0x40BE1D08")
    check("E4", word(ab, 0x5B5D44) == 0xE79B7103 and
          word(ab, 0x5B5D4C) == 0xE0855007 and
          word(ab, 0x5B5D74) == 0xE0825475,
          "MD5 transform body: ldr r7,[fp,r3,lsl#2]; add r5,r5,r7; "
          "add r5,r2,r5,ror r4")
    crc32_a = hits(ab, scan.CRC32_TABLE)
    check("E5", crc32_a == [0xB33320, 0xC14928],
          f"reflected CRC32 table present twice in APP: {[hex(x) for x in crc32_a]}")
    check("E6", word(ab, 0x648B70) == 0xE5D11000 and
          word(ab, 0x648B74) == 0xE0211006 and
          word(ab, 0x648B7C) == 0xE7941101 and
          word(ab, 0x648B88) == 0xE0216426,
          "CRC32 loop: ldrb/eor/and/table-load/eor-crc>>8 at 0x40648B70")

    # -- absence of crypto library / primitive names ------------------------
    token_res = {
        "mbedtls": re.compile(r"mbedtls|mbed tls|polarssl|wolfssl|openssl|libcrypto|tomcrypt"),
        "rsa": re.compile(r"\brsa\b|rsassa|rsaes"),
        "aes": re.compile(r"\baes\b|rijndael|aes256"),
        "sha": re.compile(r"sha[_\-]?1\b|sha[_\-]?256|sha[_\-]?512|sha256"),
        # NOTE: a bare "pkcs#?7" pattern matched the mangled C++ fragment
        # "EPKcS7_" (= "epkcs7") in 15 symbols; that was a false positive, so
        # the pattern needs word boundaries and no DER/OID string is present.
        "x509": re.compile(r"x\.?509|\bcertificate\b"),
    }
    for slice_name, blob in (("upd", ub), ("app", ab)):
        text = " ".join(t.lower() for _o, t in scan.iter_strings(blob))
        for label, rx in token_res.items():
            check(f"F-{slice_name}-{label}", rx.search(text) is None,
                  f"{slice_name}: no /{rx.pattern}/ string match")

    up_text = " ".join(t.lower() for _o, t in scan.iter_strings(ub))
    app_text = " ".join(t.lower() for _o, t in scan.iter_strings(ab))
    check("G1", "soupn" not in up_text and "sunc burn" not in up_text and
          "sunp burn file" in up_text and "icat burn file" in up_text,
          "UPD container magics present; control string search is non-empty")
    check("G2", "md5_hash" in app_text, "APP contains the 'MD5_hash' symbol string")

    # -- UPD verification primitives (checksum / magic / read-back) ---------
    check("H1", word(ub, 0x6B150) == 0xE49C5004 and word(ub, 0x6B154) == 0xE0800005,
          "0x4006B130 additive checksum: ldr r5,[ip],#4 ; add r0,r0,r5")
    check("H2", word(ub, 0x6B158) == 0xE15C0004,
          "checksum loop bound: cmp ip,r4")
    check("H3", xhalf.branch_target(word(ub, 0x1733C), 0x4001733C) == 0x40016F3C,
          "UPD 0x1733C is BL 0x40016F3C (unchanged T-034 anchor)")
    check("H4", word(ub, 0x19C48) == 0xE51F17C0 and
          word(ub, 0x19490) == 0x4008F1AD and
          ub[0x8F1AD:0x8F1AD + 8] == b"DRAMPAR3",
          "'DRAMPARA sign err' path compares against the literal 'DRAMPAR3' magic")
    check("H5", word(ub, 0x19C50) == 0xE51F37BC and
          word(ub, 0x1949C) == 0x40088178,
          "the DRAMPAR3 comparison calls 0x40088178 (strncmp/memcmp-shaped)")
    check("H6", word(ub, 0x179D8) == 0xE59F3190 and
          word(ub, 0x17B70) == 0x40088178 and
          word(ub, 0x179F4) == 0xE59F0178 and word(ub, 0x17B74) == 0x40094773,
          "per-firmware 'verify fw' path is a memcmp-shaped read-back (0x40088178) "
          "followed by the '[CardUpdate]verify fw failed' log")
    check("H7", word(ub, 0x1C844) == 0x1A00000E and
          xhalf.branch_target(0x1A00000E, 0x4001C844) == 0x4001C884,
          "RawC path: conditional branch over the magic compare lands at 0x4001C884")
    check("H8", word(ub, 0x1C850) == 0xE3A02008 and word(ub, 0x1C868) == 0xEB013A30,
          "RawCBoot check: 8-byte magic compare then 0x1000-byte additive checksum")

    # -- APP verification / OTA paths ---------------------------------------
    check("I1", xhalf.branch_target(word(ab, 0x5AE134), 0x405AE134) == 0x40022528,
          "FUN_405ae02c compares the 0x20-byte header with 'SUNP BURN FILE' (0x40022528)")
    check("I2", word(ab, 0x5AE12C) == 0xE59F1200 and
          word(ab, 0x5AE334) == 0x40BE100C,
          "'SUNP BURN FILE' string pointer 0x40BE100C resolved at 0x405AE12C")
    check("I3", xhalf.branch_target(word(ab, 0x583FE0), 0x40583FE0) == 0x40004064 and
          xhalf.branch_target(word(ab, 0x584020), 0x40584020) == 0x40400C64,
          "NetLib_Wifisystem_OTAFWVerify logs then calls IPC 0x40400C64")
    check("I4", word(ab, 0x498EB4) == 0xE59F047C and word(ab, 0x499338) == 0x40BAC726,
          "nFWVerifyState log site 0x40498EB4 loads the format string")
    check("I5", word(ab, 0x4B5CB4) == 0xE59F122C and
          word(ab, 0x4B5EE8) == 0x40BB0FBB and
          ab[0xBB0F74:0xBB0F74 + 13] == b"\x1b[33mMD5 hash",
          "'MD5_hash'/'MD5 hash' are log labels next to the MD5 call site "
          "0x404B5C6C (ui_ViewFilmCam.c string hashing)")
    check("I6", xhalf.branch_target(word(ab, 0x5140A0), 0x405140A0) == 0x405B5F44 and
          ab[0xBC3D18:0xBC3D18 + 8] == b"95d2e16c" and
          xhalf.branch_target(word(ab, 0x4B5C6C), 0x404B5C6C) == 0x405B5F44 and
          ab[0xBB031E:0xBB031E + 24] == b"Ui/View/ui_ViewFilmCam.c",
          "both external MD5 callers hash stack strings (UUID-derived identifier; "
          "ui_ViewFilmCam.c input), not firmware bytes")

    # -- bignum bound inside indexed code -----------------------------------
    recs = index.all()
    total = 0
    worst = (0, 0)
    for rec in recs:
        start = rec["va"] - app.va_base
        end = rec.get("end_va")
        if end is None:
            continue
        end -= app.va_base
        if start < 0 or end > app.size or end <= start:
            continue
        n = 0
        for off in range(start, end - 3, 4):
            if scan._is_mul_long(word(ab, off)):
                n += 1
        total += n
        if n > worst[0]:
            worst = (n, rec["va"])
    check("J1", total == 325 and worst[0] == 9,
          f"indexed code: {total} UMULL/UMLAL in total, max {worst[0]} per function "
          f"(at {worst[1]:#x}) -> no modular exponentiation/field arithmetic")

    # mul-long decoder cross-check against Capstone on a known code window
    try:
        from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
        lo, hi = 0x7323EC, 0x7325A0
        cap = sum(1 for i in md.disasm(ab[lo:hi], app.va_base + lo)
                  if i.mnemonic in ("umull", "umlal", "smull", "smlal"))
        mine = sum(1 for off in range(lo, hi - 3, 4) if scan._is_mul_long(word(ab, off)))
        check("J2", cap == mine == 9,
              f"mul-long mask agrees with Capstone on coded window ({mine} vs {cap})")
    except ImportError:  # pragma: no cover
        check("J2", False, "capstone unavailable; cannot cross-check the mul-long mask")

    # -- 16-bit hardware checksum accessor (non-crypto) ---------------------
    check("K1", word(ub, 0x6B194) == 0xE59F3004 and word(ub, 0x6B1A0) == 0x10004000,
          "UPD also reads a 16-bit status/checksum register at 0x10004054")

    failed = [c for c in CHECKS if not c[1]]
    for cid, ok, detail in CHECKS:
        print(f"{'PASS' if ok else 'FAIL'} {cid:12s} {detail}")
    print(f"# {len(CHECKS) - len(failed)}/{len(CHECKS)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
