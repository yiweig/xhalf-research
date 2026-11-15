#!/usr/bin/env python3
"""T-118 — bounded cryptographic-capability scans over approved 2.00 slices.

Read-only.  Never writes to firmware or extracts bytes.  Uses the shared
hash-pinned slice loader (``scripts/analysis/xhalf.py``).

Subcommands
-----------
  strings   cryptographic-token census over printable ASCII strings
  consts    exact byte/word signature scan for well-known crypto tables,
            DigestInfo prefixes, ASN.1 OIDs and named-curve constants
  dump      bounded hex/word dump for a slice range (verification aid)

All ranges are slice-local ``[start, end)``, end-exclusive.  VA is the
PROVISIONAL working hypothesis ``0x40000000 + offset`` (APP and UPD).
UPD source-file offset = slice offset + 0x200; APP = + 0x8FE3D20.
"""

from __future__ import annotations

import argparse
import re
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "analysis"))

import xhalf  # noqa: E402

UPD_ORIG_DELTA = 0x200
APP_ORIG_DELTA = 0x8FE3D20

# ---------------------------------------------------------------------------
# Token list.  Each entry: (label, regex over lowercased string).
# Deliberately narrow: generic words ("cert", "auth", "hash") need a
# co-occurring crypto word to be reported, otherwise the census is noise.
# ---------------------------------------------------------------------------
TOKENS: list[tuple[str, str]] = [
    ("rsa", r"\brsa\b|rsa[_\-]|_rsa|rsassa|rsaes|pkcs#?1|pkcs_?1"),
    ("aes", r"\baes\b|aes[_\-]|_aes|aes128|aes192|aes256|rijndael"),
    ("des-3des", r"\bdes\b|\b3des\b|triple[_\- ]?des|des[_\-]?cbc"),
    ("sha1", r"sha[_\-]?1\b|\bsha1\b"),
    ("sha2", r"sha[_\-]?2|sha[_\-]?224|sha[_\-]?256|sha[_\-]?384|sha[_\-]?512|sha256|sha512"),
    ("sha3", r"sha[_\-]?3|keccak"),
    ("md5", r"\bmd5\b|md5[_\-]"),
    ("hmac", r"\bhmac\b|hmac[_\-]"),
    ("aead-modes", r"\bgcm\b|\bccm\b|\bcbc\b|\bctr\b|\becb\b|\bofb\b|\bcfb\b|\bxts\b"),
    ("ecc", r"\becc\b|ecdsa|ecdh|\bec\b[_\-]?(key|point|group)|elliptic|prime256|p-?256|secp|curve25519|ed25519"),
    ("asn1-x509", r"asn\.?1|x\.?509|\bx509\b|\bder\b|\bber\b|pkcs[_\-]?[0-9]+|certificate|\bcert(s)?\b"),
    ("signature", r"signature|\bsigned\b|\bsign\b|verif(y|ication)|authenticat|integrity"),
    ("keys", r"public[_\- ]?key|private[_\- ]?key|\bpubkey\b|\bprivkey\b|keypair|key[_\-]?blob|keystore|\bkey(s)?\b"),
    ("crypto-libs", r"mbedtls|mbed[_\- ]?tls|polarssl|wolfssl|openssl|libcrypto|tomcrypt|tinycrypt|micro[_\-]?ecc|uecc|cryptoauth|atecc|atecc508|atecc608|se050|mocana|cyassl|nettle|bearssl|botan|boringssl"),
    ("secure-boot", r"secure[_\- ]?boot|secureboot|\botp\b|efuse|e[_\-]?fuse|\bhuk\b|\bkdf\b|root[_\- ]?of[_\- ]?trust|\brot\b"),
    ("drbg", r"\brng\b|\bdrbg\b|random[_\- ]?(number|bytes|generator)|\bentropy\b|\btrng\b"),
    ("tls", r"\btls\b|\bssl\b|https"),
    ("cipher", r"cipher|encrypt|decrypt|\bcrypto\b"),
    ("hash", r"\bhash\b|hash[_\-]|_hash|digest|checksum|chksum|\bcrc\b|crc[_\-]?[0-9]"),
    ("fuji-update", r"brn|burn file|sunp|icat|firmware[_\- ]?(update|integrity|verify)"),
]

TOKEN_RES = [(label, re.compile(pattern)) for label, pattern in TOKENS]

ASCII_MIN = 6


def _one_string(blob: bytes, start: int, end: int) -> str:
    chunk = blob[start:end]
    try:
        return chunk.decode("ascii")
    except UnicodeDecodeError:
        return "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)


def iter_strings(blob: bytes, *, minimum: int = ASCII_MIN):
    """Yield (offset, text) for printable-ASCII runs of length >= minimum."""
    n = len(blob)
    i = 0
    while i < n:
        b = blob[i]
        if 32 <= b < 127:
            j = i + 1
            while j < n and 32 <= blob[j] < 127:
                j += 1
            if j - i >= minimum:
                yield i, _one_string(blob, i, j)
            i = j
        else:
            i += 1


def cmd_strings(args) -> int:
    total_hits = 0
    for key in args.slices:
        slice_ = xhalf.load_slice(key)
        blob = slice_.read(0, slice_.size)
        orig_delta = UPD_ORIG_DELTA if key == "upd" else APP_ORIG_DELTA
        rows = []
        for offset, text in iter_strings(blob):
            low = text.lower()
            labels = [label for label, rx in TOKEN_RES if rx.search(low)]
            if not labels:
                continue
            rows.append((offset, labels, text))
        total_hits += len(rows)
        print(f"# slice={key} sha256={slice_.sha256} size={slice_.size}")
        for offset, labels, text in rows:
            va = slice_.va_base + offset
            shown = text if len(text) <= 120 else text[:117] + "..."
            print(
                f"{offset:#08x} va={va:#010x} orig={offset + orig_delta:#09x} "
                f"[{','.join(labels)}] {shown!r}"
            )
        print(f"# {len(rows)} matching strings in {key}")
    print(f"# total matching strings: {total_hits}")
    return 0


# ---------------------------------------------------------------------------
# Exact constant signatures
# ---------------------------------------------------------------------------

AES_SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16"
)
AES_INV_SBOX = bytes.fromhex(
    "52096ad53036a538bf40a39e81f3d7fb7ce339829b2fff87348e4344c4dee9cb"
    "547b9432a6c2233dee4c950b42fac34e082ea16628d924b2765ba2496d8bd125"
    "72f8f66486689816d4a45ccc5d65b6926c704850fdedb9da5e154657a78d9d84"
    "90d8ab008cbcd30af7e45805b8b34506d02c1e8fca3f0f02c1afbd0301138a6b"
    "3a9111414f67dcea97f2cfcef0b4e67396ac7422e7ad3585e2f937e81c75df6e"
    "47f11a711d29c5896fb7620eaa18be1bfc563e4bc6d279209adbc0fe78cd5af4"
    "1fdda8338807c731b11210592780ec5f60517fa919b54a0d2de57a9f93c99cef"
    "a0e03b4dae2af5b0c8ebbb3c83539961172b047eba77d626e169146355210c7d"
)

SHA256_K = struct.pack(
    "<8I", 0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5,
    0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
)
SHA256_H0 = struct.pack("<8I", 0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
                        0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
SHA1_H0 = struct.pack("<5I", 0x67452301, 0xEFCDAB89, 0x98BADCFE,
                      0x10325476, 0xC3D2E1F0)
MD5_H0 = struct.pack("<4I", 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)
SHA512_H0 = struct.pack("<8Q", 0x6A09E667F3BCC908, 0xBB67AE8584CAA73B,
                        0x3C6EF372FE94F82B, 0xA54FF53A5F1D36F1,
                        0x510E527FADE682D1, 0x9B05688C2B3E6C1F,
                        0x1F83D9ABFB41BD6B, 0x5BE0CD19137E2179)
MD5_T = struct.pack(
    "<8I", 0xD76AA478, 0xE8C7B756, 0x242070DB, 0xC1BDCEEE,
    0xF57C0FAF, 0x4787C62A, 0xA8304613, 0xFD469501,
)
SHA1_K = struct.pack("<4I", 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xCA62C1D6)
SHA256_K_TAIL = struct.pack("<4I", 0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7)
SHA256_H0_TAIL = struct.pack("<4I", 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
HMAC_IPAD = struct.pack("<8I", *([0x36363636] * 8))
HMAC_OPAD = struct.pack("<8I", *([0x5C5C5C5C] * 8))
CRC32_TABLE = struct.pack("<8I", 0x00000000, 0x77073096, 0xEE0E612C,
                          0x990951BA, 0x076DC419, 0x706AF48F,
                          0xE963A535, 0x9E6495A3)
CRC32C_TABLE = struct.pack("<8I", 0x00000000, 0xF26B8303, 0xE13B70F7,
                           0x1350F3F4, 0xC24B8B70, 0xC76C51A3,
                           0xD192E819, 0xD6990624)

ASN1 = {
    "pkcs1-sha1-digestinfo": bytes.fromhex("3021300906052b0e03021a05000414"),
    "pkcs1-sha256-digestinfo": bytes.fromhex("3031300d060960864801650304020105000420"),
    "pkcs1-sha384-digestinfo": bytes.fromhex("3041300d060960864801650304020205000430"),
    "pkcs1-sha512-digestinfo": bytes.fromhex("3051300d060960864801650304020305000440"),
    "pkcs1-md5-digestinfo": bytes.fromhex("3020300c06082a864886f70d020505000410"),
    "oid-rsaEncryption": bytes.fromhex("06092a864886f70d010101"),
    "oid-sha256WithRSA": bytes.fromhex("06092a864886f70d01010b"),
    "oid-sha1WithRSA": bytes.fromhex("06092a864886f70d010105"),
    "oid-ecPublicKey": bytes.fromhex("06072a8648ce3d0201"),
    "oid-prime256v1": bytes.fromhex("06082a8648ce3d030107"),
    "pem-begin": b"-----BEGIN",
    "pkcs7-signedData": bytes.fromhex("06092a864886f70d010702"),
}

CURVES = {
    "p256-p": bytes.fromhex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"),
    "p256-n": bytes.fromhex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"),
    "p256-b": bytes.fromhex("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b"),
    "p256-gx": bytes.fromhex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"),
    "secp256k1-p": bytes.fromhex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f"),
    "secp256k1-n": bytes.fromhex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"),
    "curve25519-p": bytes.fromhex("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed"),
    "ed25519-d": bytes.fromhex("52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3"),
}


def find_all(blob: bytes, needle: bytes) -> list[int]:
    hits = []
    start = 0
    while True:
        i = blob.find(needle, start)
        if i < 0:
            return hits
        hits.append(i)
        start = i + 1


def cmd_consts(args) -> int:
    total = 0
    for key in args.slices:
        slice_ = xhalf.load_slice(key)
        blob = slice_.read(0, slice_.size)
        orig_delta = UPD_ORIG_DELTA if key == "upd" else APP_ORIG_DELTA
        print(f"# slice={key} sha256={slice_.sha256} size={slice_.size}")
        targets: list[tuple[str, bytes]] = [
            ("aes-sbox", AES_SBOX),
            ("aes-inv-sbox", AES_INV_SBOX),
            ("sha256-k", SHA256_K),
            ("sha256-h0", SHA256_H0),
            ("sha1-h0", SHA1_H0),
            ("md5-h0", MD5_H0),
            ("sha512-h0", SHA512_H0),
            ("md5-t", MD5_T),
            ("sha1-k", SHA1_K),
            ("sha256-k-tail", SHA256_K_TAIL),
            ("sha256-h0-tail", SHA256_H0_TAIL),
            ("hmac-ipad", HMAC_IPAD),
            ("hmac-opad", HMAC_OPAD),
            ("crc32-table", CRC32_TABLE),
            ("crc32c-table", CRC32C_TABLE),
        ]
        targets += list(ASN1.items())
        targets += list(CURVES.items())
        for label, needle in targets:
            hits = find_all(blob, needle)
            locs = ", ".join(
                f"{off:#x}(va {slice_.va_base + off:#x}, orig {off + orig_delta:#x})"
                for off in hits[:8]
            )
            if len(hits) > 8:
                locs += f", ... {len(hits) - 8} more"
            print(f"{label:28s} len={len(needle):3d} hits={len(hits)}"
                  + (f"  {locs}" if hits else ""))
            total += len(hits)
        # PKCS#1 v1.5 block-type-1 padding runs: 00 01 FF FF FF ...
        pad = b"\x00\x01\xff\xff\xff"
        hits = find_all(blob, pad)
        print(f"{'pkcs1-v15-pad00-01-ff':28s} len=5   hits={len(hits)}"
              + ("  " + ", ".join(f"{o:#x}" for o in hits[:8]) if hits else ""))
        total += len(hits)
        # 0x010001 (e=65537) as a big-endian 3-byte and as aligned BE word
        for label, needle in (("e65537-be3", b"\x01\x00\x01"),
                              ("e65537-le-word", struct.pack("<I", 0x00010001))):
            hits = find_all(blob, needle)
            print(f"{label:28s} len={len(needle):3d} hits={len(hits)}"
                  + ("  " + ", ".join(f"{o:#x}" for o in hits[:6]) if hits else ""))
        print(f"# {key}: {total} exact-constant hits")
    return 0


def cmd_dump(args) -> int:
    slice_ = xhalf.load_slice(args.slice)
    if args.end <= args.start:
        raise SystemExit("end must be greater than start")
    data = slice_.read(args.start, args.end - args.start)
    orig_delta = UPD_ORIG_DELTA if args.slice == "upd" else APP_ORIG_DELTA
    print(f"# slice={args.slice} sha256={slice_.sha256} "
          f"range=[{args.start:#x},{args.end:#x}) orig=[{args.start + orig_delta:#x},"
          f"{args.end + orig_delta:#x})")
    for row in range(0, len(data), 16):
        chunk = data[row:row + 16]
        words = " ".join(f"{struct.unpack_from('<I', chunk, i)[0]:08x}"
                         for i in range(0, len(chunk) - 3, 4))
        hexs = " ".join(f"{b:02x}" for b in chunk)
        print(f"{args.start + row:#08x}  {hexs:<47s}  {words}")
    return 0


def cmd_refs(args) -> int:
    """Direct literal-pool / MOVW+MOVT references to a VA, independent of Ghidra."""
    slice_ = xhalf.load_slice(args.slice)
    blob = slice_.read(0, slice_.size)
    target = args.va
    orig_delta = UPD_ORIG_DELTA if args.slice == "upd" else APP_ORIG_DELTA

    pool_slots = []
    needle = struct.pack("<I", target)
    for off in find_all(blob, needle):
        if off % 4 == 0:
            pool_slots.append(off)
    print(f"# slice={args.slice} target_va={target:#x} literal_words_at="
          + ", ".join(f"{o:#x}" for o in pool_slots) if pool_slots else
          f"# slice={args.slice} target_va={target:#x} literal_words_at=none")

    hits = 0
    for off in range(0, slice_.size - 3, 4):
        word = struct.unpack_from("<I", blob, off)[0]
        va = slice_.va_base + off
        fields = xhalf._ldr_literal_fields(word, va)
        if fields is None:
            continue
        rt, pool_va = fields
        pool_off = pool_va - slice_.va_base
        if pool_off in pool_slots:
            print(f"ldr-literal {off:#08x} va={va:#010x} orig={off + orig_delta:#09x} "
                  f"word={word:#010x} rt=r{rt} -> pool {pool_off:#x} == target")
            hits += 1

    # MOVW/MOVT pairs, tracked per register inside a 16-word window
    pending: dict[int, tuple[int, int]] = {}
    for off in range(0, slice_.size - 3, 4):
        word = struct.unpack_from("<I", blob, off)[0]
        va = slice_.va_base + off
        mov = xhalf._mov16_fields(word)
        if mov is None:
            if off % 64 == 0:
                pending.clear()
            continue
        kind, rd, imm16 = mov
        if kind == "movw":
            pending[rd] = (off, imm16)
        else:
            if rd in pending:
                prev_off, low = pending.pop(rd)
                if ((imm16 << 16) | low) == target:
                    print(f"movw/movt {prev_off:#08x}/{off:#08x} "
                          f"va={slice_.va_base + prev_off:#010x} rd=r{rd} == target")
                    hits += 1
    print(f"# {hits} direct reference site(s) to {target:#x} in {args.slice}")
    return 0


MUL_LONG_MASK = 0x0F800000
MUL_LONG_VALUE = 0x00800000


def _is_mul_long(word: int) -> bool:
    """UMULL/UMLAL/SMULL/SMLAL: cond!=1111, bits27:23=00001, bits7:4=1001."""
    if ((word >> 28) & 0xF) == 0xF:
        return False
    if (word & MUL_LONG_MASK) != MUL_LONG_VALUE:
        return False
    return ((word >> 4) & 0xF) == 0x9


def cmd_mulcensus(args) -> int:
    """Count 64-bit multiply instructions per page; report densest windows."""
    for key in args.slices:
        slice_ = xhalf.load_slice(key)
        blob = slice_.read(0, slice_.size)
        page = args.page
        counts: dict[int, int] = {}
        total = 0
        for off in range(0, slice_.size - 3, 4):
            word = struct.unpack_from("<I", blob, off)[0]
            if _is_mul_long(word):
                counts[off // page] = counts.get(off // page, 0) + 1
                total += 1
        ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
        print(f"# slice={key} page={page:#x} total_mul_long={total}")
        for idx, count in ranked[:args.top]:
            base = idx * page
            print(f"page {base:#08x} va={slice_.va_base + base:#010x} "
                  f"count={count}")
    return 0


def cmd_dis(args) -> int:
    """Linear disassembly with LDR-literal targets resolved (verification aid)."""
    try:
        from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
    except ImportError:  # pragma: no cover
        raise SystemExit("capstone is required for 'dis'")
    slice_ = xhalf.load_slice(args.slice)
    if args.end <= args.start:
        raise SystemExit("end must be greater than start")
    blob = slice_.read(0, slice_.size)
    orig_delta = UPD_ORIG_DELTA if args.slice == "upd" else APP_ORIG_DELTA
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = False
    for insn in md.disasm(blob[args.start:args.end],
                          slice_.va_base + args.start):
        note = ""
        word = struct.unpack_from("<I", blob, insn.address - slice_.va_base)[0]
        fields = xhalf._ldr_literal_fields(word, insn.address)
        if fields is not None:
            _rt, pool_va = fields
            pool_off = pool_va - slice_.va_base
            if 0 <= pool_off <= slice_.size - 4:
                value = struct.unpack_from("<I", blob, pool_off)[0]
                note = f"  ; [{pool_off:#x}] = {value:#010x}"
                if slice_.va_base <= value < slice_.va_base + slice_.size:
                    inner = value - slice_.va_base
                    raw = blob[inner:inner + 64].split(b"\x00")[0]
                    if len(raw) >= 4 and all(32 <= b < 127 for b in raw):
                        note += f' "{raw.decode("ascii")}"'
        print(f"{insn.address:08x} off={insn.address - slice_.va_base:#08x} "
              f"orig={insn.address - slice_.va_base + orig_delta:#09x} "
              f"{insn.bytes.hex():8s} {insn.mnemonic:8s} {insn.op_str}{note}")
    return 0


def cmd_bignum(args) -> int:
    """Sliding-window density of 64-bit multiply instructions.

    A 2048-bit software modexp needs thousands of UMULL/UMLAL inside a few KB;
    this bounds whether any such routine can exist in the slice.
    """
    for key in args.slices:
        slice_ = xhalf.load_slice(key)
        blob = slice_.read(0, slice_.size)
        marks = []
        for off in range(0, slice_.size - 3, 4):
            word = struct.unpack_from("<I", blob, off)[0]
            if _is_mul_long(word):
                marks.append(off)
        window = args.window
        best = []
        left = 0
        for right in range(len(marks)):
            while marks[right] - marks[left] >= window:
                left += 1
            best.append((right - left + 1, marks[left]))
        best.sort(key=lambda t: (-t[0], t[1]))
        print(f"# slice={key} total_mul_long={len(marks)} window={window:#x}")
        for count, start in best[:args.top]:
            print(f"window {start:#08x}..{start + window:#08x} "
                  f"va={slice_.va_base + start:#010x} count={count}")
    return 0


def cmd_codecensus(args) -> int:
    """UMULL/UMLAL/SMULL/SMLAL counts restricted to *indexed* function extents."""
    index = xhalf.FunctionIndex()
    slice_ = xhalf.load_slice(args.slice)
    blob = slice_.read(0, slice_.size)
    records = index.all()
    rows = []
    for rec in records:
        start = rec["va"] - slice_.va_base
        end = rec.get("end_va")
        if end is None:
            continue
        end -= slice_.va_base
        if start < 0 or end > slice_.size or end <= start:
            continue
        count = 0
        for off in range(start, end - 3, 4):
            word = struct.unpack_from("<I", blob, off)[0]
            if _is_mul_long(word):
                count += 1
        if count:
            rows.append((count, rec["va"], end - start, rec.get("name")))
    rows.sort(key=lambda r: (-r[0], r[1]))
    print(f"# slice={args.slice} indexed_functions={len(records)} "
          f"functions_with_mul_long={len(rows)}")
    for count, va, size, name in rows[:args.top]:
        print(f"{va:#010x} size={size:#07x} mul_long={count} ratio="
              f"{count / max(size, 1):.4f} {name}")
    total = sum(r[0] for r in rows)
    print(f"# total mul_long inside indexed extents: {total}")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_strings = sub.add_parser("strings")
    p_strings.add_argument("--slices", nargs="+", default=["upd", "app"])
    p_strings.set_defaults(func=cmd_strings)

    p_consts = sub.add_parser("consts")
    p_consts.add_argument("--slices", nargs="+", default=["upd", "app"])
    p_consts.set_defaults(func=cmd_consts)

    p_dump = sub.add_parser("dump")
    p_dump.add_argument("--slice", default="upd")
    p_dump.add_argument("--start", type=lambda s: int(s, 0), required=True)
    p_dump.add_argument("--end", type=lambda s: int(s, 0), required=True)
    p_dump.set_defaults(func=cmd_dump)

    p_refs = sub.add_parser("refs")
    p_refs.add_argument("--slice", default="upd")
    p_refs.add_argument("--va", type=lambda s: int(s, 0), required=True)
    p_refs.set_defaults(func=cmd_refs)

    p_dis = sub.add_parser("dis")
    p_dis.add_argument("--slice", default="upd")
    p_dis.add_argument("--start", type=lambda s: int(s, 0), required=True)
    p_dis.add_argument("--end", type=lambda s: int(s, 0), required=True)
    p_dis.set_defaults(func=cmd_dis)

    p_mul = sub.add_parser("mulcensus")
    p_mul.add_argument("--slices", nargs="+", default=["upd", "app"])
    p_mul.add_argument("--page", type=lambda s: int(s, 0), default=0x400)
    p_mul.add_argument("--top", type=int, default=12)
    p_mul.set_defaults(func=cmd_mulcensus)

    p_big = sub.add_parser("bignum")
    p_big.add_argument("--slices", nargs="+", default=["upd", "app"])
    p_big.add_argument("--window", type=lambda s: int(s, 0), default=0x1000)
    p_big.add_argument("--top", type=int, default=6)
    p_big.set_defaults(func=cmd_bignum)

    p_code = sub.add_parser("codecensus")
    p_code.add_argument("--slice", default="app")
    p_code.add_argument("--top", type=int, default=10)
    p_code.set_defaults(func=cmd_codecensus)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
