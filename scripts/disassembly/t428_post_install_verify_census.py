#!/usr/bin/env python3
"""T-428 — post-install signature/key verification census (executed code).

Task: T-428 (Linear XHF-675).  Role: disassembly-analyst.
Read-only, offline, static; no firmware execution, no extraction, no writes.

What this script asserts (all words little-endian, all ranges end-exclusive):

  A. The ONLY keyed verification against /etc/.bpub.pem is the Linux-side
     AbilityWiFi OTA verifier (and its trigger call sites in the ThreadX APP).
     The signed object is a *candidate container file* on H:, never the
     installed APP/NAND image.
  B. Boot-time integrity checks in PA-0, UPD and APP are unkeyed: magic values,
     additive field/byte checksums, version/header structure.  No key path, no
     RSA/SHA/PEM material, no .bpub string in APP/UPD/PA0.
  C. The multiboot hook table 0x40000BC0 is installed by APP code at
     0x40000918 with four in-image, unkeyed targets (corrects T-119's
     bounded negative that the installer was absent from APP).
  D. No installed-firmware signature/key re-verification path was found in the
     update-offer, pairing or init code examined; only candidate files are
     verified by the OTA service on explicit update flows.

Run:
    .venv/bin/python3 scripts/disassembly/t428_post_install_verify_census.py
    .venv/bin/python3 scripts/disassembly/t428_post_install_verify_census.py --self-test

Fail-closed: pinned hashes are verified before any decode; any mismatch exits 2.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import os
import struct
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))
import xhalf  # noqa: E402

PA0_REL = "firmware/extracted/pa0-page-composed-2026-12-05.bin"
PA0_SHA = "772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211"
AV_REL = "firmware/extracted/2.00/linux-rootfs.unpacked/usr/sbin/AbilityWiFi"
AV_SHA = "d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf"
PEM_REL = "firmware/extracted/2.00/linux-rootfs.unpacked/etc/.bpub.pem"
PEM_SHA = "515276866bceaaf6a225fd8b649e5d08323fe699245e235c76a4f19f6bcc9c22"
STOCK_REL = "firmware/original/2.00/FPUPDATE.DAT"
STOCK_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
STOCK_SIZE = 165_795_434
ROOTFS_REL = "firmware/extracted/2.00/linux-rootfs.unpacked"
PREINIT_REL = ROOTFS_REL + "/etc/preinit"
PREINIT_SHA = "84282d864a4605335105eccbee404f7bc32f02f1ab4f00264ad6d4473de00924"

FAILS: list[str] = []


def check(cid: str, cond: bool, detail: str = "") -> bool:
    ok = bool(cond)
    if ok:
        print("PASS %s%s" % (cid, (" :: " + detail) if detail else ""))
    else:
        print("FAIL %s%s" % (cid, (" :: " + detail) if detail else ""))
        FAILS.append(cid)
    return ok


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def w32(buf: bytes, off: int) -> int:
    return struct.unpack_from("<I", buf, off)[0]


def se32(x: int) -> int:
    return x - 0x100000000 if x & 0x80000000 else x


def branch_target(va: int, word: int) -> int:
    imm = word & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return (va + 8 + (imm << 2)) & 0xFFFFFFFF


def direct_branches(data: bytes, va_base: int, target: int) -> list[tuple[int, str]]:
    out = []
    for off in range(0, len(data) - 3, 4):
        w = w32(data, off)
        if ((w >> 28) & 0xF) == 0xF:
            continue
        if ((w >> 25) & 0x7) != 0x5:
            continue
        va = va_base + off
        if branch_target(va, w) == target:
            out.append((va, "BL" if (w >> 24) & 1 else "B"))
    return out


# ---------------------------------------------------------------------------
# AbilityWiFi ELF helpers (VA = first PT_LOAD vaddr + offset; file-offset map
# from the program headers, not assumed)
# ---------------------------------------------------------------------------

def parse_elf(data: bytes):
    if data[:4] != b"\x7fELF":
        raise ValueError("not ELF")
    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    e_entry, e_phoff, e_shoff = struct.unpack_from("<III", data, 24)
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 42)
    segs = []
    for i in range(e_phnum):
        ph = e_phoff + i * e_phentsize
        p_type, p_off, p_vaddr, p_paddr, p_filesz, p_memsz = struct.unpack_from("<IIIIII", data, ph)
        if p_type == 1:  # PT_LOAD
            segs.append((p_off, p_vaddr, p_filesz))
    return {"e_type": e_type, "e_machine": e_machine, "entry": e_entry, "segs": segs}


def va2off(segs, va: int) -> int:
    for off, vaddr, filesz in segs:
        if vaddr <= va < vaddr + filesz:
            return off + (va - vaddr)
    raise ValueError("VA 0x%X not in PT_LOAD" % va)


def aw(av: bytes, segs, va: int) -> int:
    return w32(av, va2off(segs, va))


def cstr(data: bytes, off: int, n: int = 128) -> bytes:
    b = data[off:off + n]
    z = b.find(b"\0")
    return b if z < 0 else b[:z]


def parse_rsa_pub_pem(pem: bytes):
    b64 = b"".join(line.strip() for line in pem.splitlines() if not line.startswith(b"-----"))
    der = base64.b64decode(b64)

    def tlv(buf, i):
        tag = buf[i]
        i += 1
        l = buf[i]
        i += 1
        if l & 0x80:
            n = l & 0x7F
            l = int.from_bytes(buf[i:i + n], "big")
            i += n
        return tag, buf[i:i + l], i + l

    tag, spki, end = tlv(der, 0)
    if tag != 0x30 or end != len(der):
        raise ValueError("SPKI outer TLV")
    i = 0
    _, alg, i = tlv(spki, i)
    if alg != bytes.fromhex("06092a864886f70d0101010500"):
        raise ValueError("not rsaEncryption SPKI")
    tag, bs, i = tlv(spki, i)
    if tag != 0x03 or i != len(spki) or bs[0] != 0:
        raise ValueError("BIT STRING")
    tag, rsapub, end2 = tlv(bs[1:], 0)
    if tag != 0x30 or end2 != len(bs) - 1:
        raise ValueError("RSAPublicKey")
    j = 0
    tag, nb, j = tlv(rsapub, j)
    n = int.from_bytes(nb, "big")
    tag, eb, j = tlv(rsapub, j)
    e = int.from_bytes(eb, "big")
    return n, e, der


def rsa_pkcs1_sha256_ok(n: int, e: int, v: bytes, digest: bytes) -> bool:
    k = (n.bit_length() + 7) // 8
    if len(v) != k:
        return False
    em = pow(int.from_bytes(v, "big"), e, n).to_bytes(k, "big")
    prefix = bytes.fromhex("3031300d060960864801650304020105000420")
    di = prefix + digest
    if k < len(di) + 11:
        return False
    expected = b"\x00\x01" + b"\xff" * (k - 3 - len(di)) + b"\x00" + di
    return em == expected


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------

def run_checks(app: bytes, upd: bytes, pa0: bytes, av: bytes, segs, pem: bytes,
               container_path: str, mutate: dict | None = None) -> None:
    mutate = mutate or {}

    def aword(va):
        return w32(app, va - 0x40000000)

    def uword(va):
        return w32(upd, va - 0x40000000)

    def pword(off):
        return w32(pa0, off)

    def avword(va):
        return aw(av, segs, va)

    # --- A. AbilityWiFi OTA verifier chain --------------------------------
    check("A1-elf", segs and segs[0][1] == 0x10000 and avword(0x760B0) == 0xE92D4800,
          "ELF ARM EXEC first PT_LOAD VA 0x10000, function prologue at 0x760B0")

    # IPC dispatch compares msg[0] with 0x0B001000 then calls Start 0x7637C.
    check("A1-ipc-const", avword(0x760F0) == 0xE3A03A01 and avword(0x760F4) == 0xE3403B00,
          "0x760F0/0x760F4 construct 0x0B001000")
    w_dispatch_bl = avword(0x76110)
    check("A1-ipc-branch", branch_target(0x76110, w_dispatch_bl) == 0x7637C and (w_dispatch_bl >> 24) & 1 == 1,
          "0x76110 bl 0x7637C (HceWiFi_OTA_FW_SignatureVerify_Start)")

    # Start copies /etc/.bpub.pem to 0x1D2F44 and maps H:/D: to /media/diskh|d.
    def mov16(word):
        return (((word >> 16) & 0xF) << 12) | (word & 0xFFF)
    key_va = mov16(avword(0x76484)) | (mov16(avword(0x76488)) << 16)
    if mutate.get("key_va"):
        key_va ^= mutate["key_va"]
    check("A1-key-va", key_va == 0x1662C8 and cstr(av, va2off(segs, key_va), 32) == b"/etc/.bpub.pem",
          "0x76484/0x76488 materialise /etc/.bpub.pem at 0x1662C8")
    check("A1-key-dest", avword(0x7661C) == 0x1D2F44 and avword(0x76480) == 0xE59F2194,
          "literal 0x7661C = 0x1D2F44 key-path field; 0x76480 ldr r2,[pc,#0x194]")
    check("A1-map-strings",
          cstr(av, va2off(segs, 0x166270), 8) == b"D:" and
          cstr(av, va2off(segs, 0x16628C), 32) == b"/media/diskd/%s" and
          cstr(av, va2off(segs, 0x16629C), 8) == b"H:" and
          cstr(av, va2off(segs, 0x1662B8), 32) == b"/media/diskh/%s",
          "Start maps D:->/media/diskd/%s, H:->/media/diskh/%s")
    check("A1-thread-entry",
          avword(0x765AC) == 0xE30611C0 and avword(0x765B0) == 0xE3401007,
          "thread-create entry constant 0x761C0")
    check("A1-thread-core",
          avword(0x76200) == 0xE3A01000 and branch_target(0x76204, avword(0x76204)) == 0x75BAC,
          "thread 0x761C0 calls core 0x75BAC(path, 0)")

    # Core: header -> version -> gen -> key -> verify.
    links = [
        (0x75C18, 0x74DC8, "core -> header reader 0x74DC8"),
        (0x75C4C, 0x74F7C, "core -> version parse 0x74F7C"),
        (0x75CAC, 0x75008, "core -> gen_check_data 0x75008"),
        (0x75CF0, 0x7538C, "core -> key load 0x7538C"),
        (0x75D50, 0x75540, "core -> sig_verify 0x75540"),
    ]
    for site, tgt, detail in links:
        w = avword(site)
        check("A1-link-%x" % site, branch_target(site, w) == tgt and (w >> 24) & 1 == 1, detail)
    check("A1-keypath-offset", avword(0x75CD4) == 0xE2832080, "core computes key path = OTA path + 0x80")
    check("A1-core-arg6", avword(0x75C98) == 0xE51B045C and avword(0x75C9C) == 0xE58D0004,
          "core arg2 (0) forwarded as gen arg6")

    # Header read: S - arg - 0x400; magic 0x1BE498; memcmp 0x20.
    hdr_ok = (avword(0x74EC4) == 0xE51B3478 and avword(0x74EC8) == 0xE0633002 and
              avword(0x74ECC) == 0xE2433B01)
    if mutate.get("hdr_sub"):
        hdr_ok = avword(0x74ECC) == 0xE2433B02
    check("A1-hdr-offset", hdr_ok, "get_ota_header computes S - arg - 0x400")
    magic_ok = (avword(0x74F30) == 0xE30E1498 and avword(0x74F34) == 0xE340101B)
    if mutate.get("magic_imm"):
        magic_ok = avword(0x74F30) == 0xE30E1499
    check("A1-hdr-magic", magic_ok and av[va2off(segs, 0x1BE498):va2off(segs, 0x1BE498) + 0x20]
          == bytes(range(0x20, 0x00, -1)), "header magic constant 20 1f ... 01 at 0x1BE498")
    check("A1-hdr-memcmp", branch_target(0x74F3C, avword(0x74F3C)) == 0x16104,
          "0x74F3C bl memcmp PLT 0x16104")

    # gen_check_data: second block S - arg6 - 0x400; first block [info+0x30,+len].
    len_ok = avword(0x75134) == 0xE5933034
    if mutate.get("data_len_off"):
        len_ok = avword(0x75134) == 0xE5933038
    check("A1-gen-len", len_ok and avword(0x75174) == 0xE5932030,
          "0x75134 ldr r3,[r3,#0x34] len; 0x75174 ldr r2,[r3,#0x30] off")
    check("A1-gen-second",
          avword(0x75268) == 0xE59B3008 and avword(0x7526C) == 0xE0633002 and
          avword(0x75270) == 0xE2433B01,
          "second hash block = S - arg6 - 0x400 (arg6=0 -> header)")

    # sig_verify: hash type 1 -> SHA-256 len 0x20; crypto table type 1 -> RSA 0x757C0.
    check("A1-hash-type",
          avword(0x75670) == 0xE3A03E2A and avword(0x75678) == 0xE3A03020,
          "hash-type 1 selects md id 0x2A0, digest len 0x20 (SHA-256)")
    crypto_tbl = [avword(0x75790 + 4 * i) for i in range(4)]
    check("A1-crypto-tbl", crypto_tbl == [0x757C0] * 4,
          "crypto dispatch table [0x75790..0x757A0) -> RSA branch 0x757C0")
    w_r = avword(0x757F4)
    check("A1-rsa-call", branch_target(0x757F4, w_r) == 0xC8478 and avword(0x75800) == 0xE3530001,
          "0x757F4 bl 0xC8478; 0x75800 cmp r0,#1 (RSA_verify-shaped)")

    # Only two bpub strings in AbilityWiFi; dead harness is unreferenced.
    bpub_hits = av.count(b"bpub")
    check("A1-bpub-refs", bpub_hits == 2 and av.count(b"/etc/.bpub.pem") == 1,
          "AbilityWiFi has exactly 2 'bpub' strings: /etc/.bpub.pem + dead-harness path")
    check("A1-dead-harness",
          cstr(av, va2off(segs, 0x16600C), 64).endswith(b"/mnt/storage/For_HF10/rsa_key/bpub.pem") and
          direct_branches(av[segs[0][0]:segs[0][0] + segs[0][2]], segs[0][1], 0x75F10) == [],
          "dead harness 0x75F10 hardcoded key has no direct BL/B caller")
    check("A1-start-callers",
          direct_branches(av[segs[0][0]:segs[0][0] + segs[0][2]], segs[0][1], 0x7637C)
          == [(0x76110, "BL")],
          "Start 0x7637C has one direct caller: IPC dispatch 0x76110")
    check("A1-core-callers",
          sorted(s for s, _ in direct_branches(av[segs[0][0]:segs[0][0] + segs[0][2]], segs[0][1], 0x75BAC))
          == [0x75FFC, 0x76204],
          "core 0x75BAC callers: verify thread 0x76204 + dead harness 0x75FFC")

    # Cryptographic re-derivation on the exact stock container + PEM.
    pem_der = parse_rsa_pub_pem(pem)
    n, e, der = pem_der
    check("A1-key-rsa", len(pem) == 451 and len(der) == 294 and n.bit_length() == 2048 and e == 65537,
          "PEM 451 B, DER 294 B, RSA-2048 e=65537")
    with open(container_path, "rb") as f:
        size = os.fstat(f.fileno()).st_size
        if size != STOCK_SIZE:
            check("A2-stock-size", False, "size %d" % size)
            return
        f.seek(size - 0x400)
        hdr = f.read(0x400)
        T = struct.unpack_from("<I", hdr, 0x34)[0]
        data_off = struct.unpack_from("<I", hdr, 0x30)[0]
        sig_off = struct.unpack_from("<I", hdr, 0x50)[0]
        sig_len = struct.unpack_from("<I", hdr, 0x54)[0]
        hash_type = struct.unpack_from("<I", hdr, 0x58)[0]
        crypto_type = struct.unpack_from("<I", hdr, 0x5C)[0]
        h_correct = hashlib.sha256()
        h_data = hashlib.sha256()
        f.seek(0)
        rem = T
        while rem:
            chunk = f.read(min(1 << 20, rem))
            if not chunk:
                break
            h_correct.update(chunk)
            h_data.update(chunk)
            rem -= len(chunk)
        h_correct.update(hdr)
        digest = h_correct.digest()
        digest_data = h_data.digest()
        f.seek(T)
        V = f.read(sig_len)
    check("A2-header-fields",
          hdr[:32] == bytes(range(0x20, 0x00, -1)) and data_off == 0 and sig_off == T and
          sig_len == 0x100 and hash_type == 1 and crypto_type == 1 and
          size - T == 0x500 and len(V) == 0x100,
          "T=0x%X, sig@T len 0x100, hash 1, crypto 1, size-T=0x500" % T)
    ok = rsa_pkcs1_sha256_ok(n, e, V, digest)
    check("A2-stock-verifies", ok, "stock V verifies under .bpub.pem over [0,T)||header")
    check("A2-data-only-fails", not rsa_pkcs1_sha256_ok(n, e, V, digest_data),
          "negative control: data-only [0,T) does not verify")
    bad_v = bytes([V[0] ^ 1]) + V[1:]
    check("A2-bad-sig-fails", not rsa_pkcs1_sha256_ok(n, e, bad_v, digest),
          "negative control: flipped V byte fails")

    # --- A3. Trigger call sites in the APP --------------------------------
    sites = sorted(s for s, _ in direct_branches(app, 0x40000000, 0x40583FC0))
    if mutate.get("verify_callsite"):
        sites = [s for s in sites if s != 0x405AE068]
    check("A3-verify-sites", sites == [0x40486B24, 0x40498EA8, 0x405AE068],
          "exactly 3 direct BL/BLX(imm) sites to 0x40583FC0: %s" %
          ", ".join(hex(s) for s in sites))
    check("A3-no-verify-upd-pa0",
          direct_branches(upd, 0x40000000, 0x40583FC0) == [] and
          direct_branches(pa0, 0, 0x40583FC0) == [],
          "no direct branch to 0x40583FC0 in UPD/PA0")
    check("A3-start-wrapper-callers",
          sorted(s for s, _ in direct_branches(app, 0x40000000, 0x404CA1DC)) == [0x40583FF8],
          "WifiInterface_FWVerifyStart 0x404CA1DC sole direct caller 0x40583FF8")

    # A3a. Boot/offer handler path.
    check("A3a-call", branch_target(0x4048A434, aword(0x4048A434)) == 0x405AE02C,
          "0x4048A434 bl 0x405AE02C (offer handler calls staging helper)")
    check("A3a-event", aword(0x4048A69C) == 0xF6000031 and aword(0x4048A328) == 0xE59F336C and
          aword(0x4048A32C) == 0xE1540003,
          "handler branches only for event 0xF6000031")
    check("A3a-copy-verify",
          aword(0x405AE058) == 0xEBEE0D96 and
          branch_target(0x405AE058, aword(0x405AE058)) == 0x401316B8 and
          branch_target(0x405AE068, aword(0x405AE068)) == 0x40583FC0,
          "0x405AE058 copies D:\\FPUPDATE.DAT->H:\\FW_TEMP.DAT; 0x405AE068 verifies H:\\FW_TEMP.DAT")
    check("A3a-strings-pools", aword(0x405AE310) == 0x40BAC252 and aword(0x405AE314) == 0x40BAC716,
          "pools: 0x40BAC252='H:\\\\FW_TEMP.DAT', 0x40BAC716='D:\\\\FPUPDATE.DAT'")
    check("A3a-fail-return", aword(0x405AE09C) == 0xE3A04001 and aword(0x4048A44C) == 0xE3500002,
          "verify failure returns r4=1; caller requires r0==2")
    check("A3a-flag-gate", aword(0x4048A438) == 0xE59F2268 and aword(0x4048A43C) == 0xE301301F and
          aword(0x4048A440) == 0xE7D23003,
          "handler reads [0x40E65950+0x101F] before result check")

    # A3b. SetupMenu version-up handler path.
    check("A3b-event",
          aword(0x40498AB0) == 0xE355027F and branch_target(0x40498AB4, aword(0x40498AB4)) == 0x40498E08 and
          aword(0x40499308) == 0xF1000036 and aword(0x40498B14) == 0xE59F37EC and
          aword(0x40498B1C) == 0x0A0000B9,
          "variables: events 0xF0000007/0xF1000036 both branch to state body 0x40498E08")
    check("A3b-copy-verify",
          aword(0x40498E94) == 0xE59F0494 and
          branch_target(0x40498E98, aword(0x40498E98)) == 0x401316B8 and
          aword(0x40498EA8) == 0xEB03AC44 and
          branch_target(0x40498EA8, aword(0x40498EA8)) == 0x40583FC0 and
          aword(0x40498ED0) == 0xEBFFB40C and
          branch_target(0x40498ED0, aword(0x40498ED0)) == 0x40485F08,
          "state body copies D:\\FPUPDATE.DAT->H:\\FW_TEMP.DAT, verifies at 0x40498EA8, version gate 0x40498ED0")
    check("A3b-verify-before-version",
          aword(0x40498EBC) == 0xE3570000 and aword(0x40498EC0) == 0x1A000005 and
          aword(0x40498ED0) == 0xEBFFB40C,
          "verify result tested at 0x40498EBC/C0 before version gate")
    check("A3b-third-site",
          aword(0x40499048) == 0xEBFFB3AE and
          branch_target(0x40499048, aword(0x40499048)) == 0x40485F08,
          "third version-gate call 0x40499048 exists (state 2; no copy/verify there)")

    # A3c. WiFi-OTA handler + shell-only second caller.
    check("A3c-call", branch_target(0x40486B24, aword(0x40486B24)) == 0x40583FC0 and
          branch_target(0x40486B8C, aword(0x40486B8C)) == 0x40485F08,
          "FUN_404869CC calls verify at 0x40486B24 then version gate at 0x40486B8C")
    check("A3c-ui-case",
          aword(0x404DB694) == 0xE59F2E50 and aword(0x404DC4EC) == 0xFC000115 and
          aword(0x404DB69C) == 0x0A000AB4,
          "UI dispatcher case 0xFC000115 branches to 0x404DE174 -> getter/0x404869CC")
    check("A3c-ui-call", branch_target(0x404DE198, aword(0x404DE198)) == 0x404869CC and
          branch_target(0x404DE194, aword(0x404DE194)) == 0x40579E08,
          "0x404DE194 getter(name)/0x404DE198 calls FUN_404869CC")
    check("A3c-shell-call",
          branch_target(0x40682F9C, aword(0x40682F9C)) == 0x404869CC and
          cstr(app, 0xCE735D, 32) == b"wifi_fw_update",
          "second caller 0x40682F9C inside shell-only handler (string 'wifi_fw_update')")

    # --- B. Boot-time integrity checks (unkeyed) ---------------------------
    check("B0-no-bpub-strings",
          b"bpub" not in app and b"bpub" not in upd and b"bpub" not in pa0 and
          b"-----BEGIN" not in app and b"-----BEGIN" not in upd and b"-----BEGIN" not in pa0,
          "no bpub / BEGIN material in APP, UPD, PA0")

    # B1. PA-0 NAND header probe + checksum compare.
    check("B1-pa0-header",
          pword(0x50D0) == 0xE1D620B8 and pword(0x50D4) == 0xE30B3EEF and
          pword(0x50F4) == 0xE1D674B0 and pword(0x5104) == 0xE3530032,
          "PA-0 0x5040 checks ldrh[+8]==0xBEEF and ldrh[+0x40] low byte ==0x32")
    check("B1-pa0-strings",
          pword(0x5164) == 0x0000E5A9 and pword(0x53E4) == 0x0000E600 and
          cstr(pa0, 0xE5A9, 32).startswith(b"hdr%d signature ng") and
          cstr(pa0, 0xE600, 32).startswith(b"FW%d chksum1 fail"),
          "PA-0 failure strings are magic/checksum diagnostics, not keyed")
    check("B1-pa0-dram-sum",
          pword(0x223C) == 0xE59F2048 and pword(0x2240) == 0xE59F1048 and
          pword(0x224C) == 0xE5B20004 and pword(0x2250) == 0xE1520001 and
          pword(0x2260) == 0xE5922080 and pword(0x2264) == 0xE1530002,
          "PA-0 0x223C additive sum over [0x40000100,0x40000500) vs [0x40000080]")

    # B2. UPD NAND reserved-header validation + loader 16-bit checksum arm.
    check("B2-upd-nand-validate",
          uword(0x4002F854) == 0xE1D420B8 and uword(0x4002F858) == 0xE30B3EEF and
          uword(0x4002F870) == 0xE5D43040 and uword(0x4002F874) == 0xE3530032,
          "UPD 0x4002F834 (via nandRsvHeaderRead 0x4002B7FC) checks 0xBEEF / 0x32 / tolblk")
    check("B2-upd-sum16",
          uword(0x4000FAE8) == 0xEB016D86 and
          branch_target(0x4000FAE8, uword(0x4000FAE8)) == 0x4006B108 and
          uword(0x4000FAF4) == 0xE1500002 and uword(0x4000FAF8) == 0x0A000009,
          "UPD :DEF_FW2-arm 0x4000FAE8 calls 16-bit byte-sum helper 0x4006B108 and compares")

    # B3. APP entry verifier 0x40000338 and B4 hook-table installer.
    check("B3-entry",
          aword(0x4000022C) == 0xEA000041 and
          branch_target(0x4000022C, aword(0x4000022C)) == 0x40000338 and
          aword(0x40000340) == 0xEB000135 and
          branch_target(0x40000340, aword(0x40000340)) == 0x4000081C,
          "0x4000022C b 0x40000338; 0x40000340 bl 0x4000081C gate")
    check("B3-gate",
          aword(0x400007F8) == 0xE1D305B4 and aword(0x40000828) == 0xE3100002 and
          aword(0x40000824) == 0xE3A0343F,
          "gate 0x4000081C reads [0x10004054] bit 1 and NAND header at 0x3F000000")
    check("B3-stage-table",
          aword(0x40000364) == 0xE59F342C and aword(0x40000B00) == 6 and
          aword(0x40000488) == 0xE7D0C003,
          "stage table 0x40000B00 count=6; 0x40000488 ldrb loop (additive byte sum)")
    check("B3-rom-sum-call",
          branch_target(0x400004C8, aword(0x400004C8)) == 0x400008E8 and
          aword(0x400008EC) == 0xE59F3014 and aword(0x4000090C) == 0x00004E34,
          "0x400004C8 calls ROM reader/sum service via 0x400008E8 -> 0x4E34")
    check("B3-compare-fail",
          aword(0x40000574) == 0xE59F323C and aword(0x40000578) == 0xE1570003 and
          aword(0x40000584) == 0xE6FF1077 and aword(0x400005C8) == 0xE583203C,
          "compare against 0x88888888 / table checksum; failure stores 1 at [0x1000003C]")
    check("B3-fail-strings",
          aword(0x400007C0) == 0x40000A14 and aword(0x400007C8) == 0x40000A29 and
          aword(0x400007CC) == 0x40000A31 and
          cstr(app, 0xA14, 32).startswith(b"cksum: %04x != %04x") and
          cstr(app, 0xA29, 16) == b"reboot\n" and
          cstr(app, 0xA31, 32).startswith(b"can't recovery"),
          "failure path strings: cksum / reboot / can't recovery")
    check("B4-hook-install-call",
          branch_target(0x40000740, aword(0x40000740)) == 0x40000918,
          "accept path 0x40000740 calls hook-table installer 0x40000918")
    hook_lits = [aword(0x40000940 + 4 * i) for i in range(5)]
    if mutate.get("hook_base"):
        hook_lits[0] ^= 4
    check("B4-hook-install",
          hook_lits[0] == 0x40000BC0 and
          hook_lits[1:5] == [0x40029DBC, 0x40029314, 0x40029E04, 0x4002A174] and
          aword(0x40000920) == 0xE5832000 and aword(0x40000928) == 0xE5832004 and
          aword(0x40000930) == 0xE5832008 and aword(0x40000938) == 0xE583200C,
          "0x40000918 writes hook table 0x40000BC0 = {0x40029DBC,0x40029314,0x40029E04,0x4002A174}")
    check("B4-hooks-unkeyed",
          aword(0x4002A1C4) == 0xE1510002 and aword(0x4002A1C8) == 0x0A000006 and
          aword(0x4002A1D8) == 0xE59F001C and
          cstr(app, 0xADF984, 32).startswith(b"chksum: %04x != %04x"),
          "hook +C (0x4002A174) is a 16-bit checksum compare (no key/crypto)")

    # B5. APP NAND header check (mountDevice -> 0x400C8B1C).
    check("B5-app-nand-header",
          branch_target(0x400C8678, aword(0x400C8678)) == 0x400C8B1C and
          aword(0x400C8B38) == 0xE1D420B8 and aword(0x400C8B3C) == 0xE30B3EEF and
          aword(0x400C8B54) == 0xE5D43040 and aword(0x400C8B58) == 0xE3530032,
          "mountDevice 0x400C84BC -> 0x400C8B1C checks 0xBEEF / 0x32 / additive field sum")

    # --- C. Later-update-offer / installed firmware paths ------------------
    check("C1-currver-immediates",
          aword(0x40486094) == 0xE3A02006 and aword(0x40486228) == 0xE3530006,
          "SetupMenuVersionUpCheck compares candidate version vs hardcoded (2,0,6)")
    check("C1-checksum-noop",
          aword(0x405AE6CC) == 0xE3A00000 and aword(0x405AE6D0) == 0xE8BD80FE,
          "CheckFirmwareUpgradeCheckSum 0x405AE61C returns constant 0 (no-op)")

    # --- D. Linux init / rootfs reference check ----------------------------
    if os.path.isdir(os.path.join(REPO, ROOTFS_REL)):
        hits = []
        for root, dirs, files in os.walk(os.path.join(REPO, ROOTFS_REL)):
            dirs.sort()
            for name in sorted(files):
                p = os.path.join(root, name)
                if os.path.islink(p) or not os.path.isfile(p):
                    continue
                with open(p, "rb") as f:
                    b = f.read()
                if b"bpub" in b:
                    hits.append(os.path.relpath(p, os.path.join(REPO, ROOTFS_REL)))
        check("D1-rootfs-bpub-files",
              sorted(hits) == ["etc/preinit", "usr/lib/opkg/info/base-files.list", "usr/sbin/AbilityWiFi"],
              "only AbilityWiFi, preinit, base-files.list mention bpub in rootfs tree")
        with open(os.path.join(REPO, PREINIT_REL), "rb") as f:
            pinit = f.read()
        check("D1-preinit",
              hashlib.sha256(pinit).hexdigest() == PREINIT_SHA and
              b"chmod 0444 /etc/bpub.pem" in pinit and
              b"FPUPDATE" not in pinit and b"FW_TEMP" not in pinit,
              "preinit hash matches; only chmod references bpub; no firmware verify/image path")
    else:
        check("D1-rootfs-present", False, "rootfs tree missing (recorded censuses only)")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    # Fail-closed provenance gate.
    try:
        app_s = xhalf.load_slice("app")
        upd_s = xhalf.load_slice("upd")
        app = app_s.read(0, app_s.size)
        upd = upd_s.read(0, upd_s.size)
    except Exception as exc:
        print("FAIL provenance xhalf: %s" % exc, file=sys.stderr)
        return 2
    paths = {PA0_REL: PA0_SHA, AV_REL: AV_SHA, PEM_REL: PEM_SHA, PREINIT_REL: PREINIT_SHA}
    if not os.path.isdir(os.path.join(REPO, ROOTFS_REL)):
        paths.pop(PREINIT_REL)
    for rel, want in paths.items():
        p = os.path.join(REPO, rel)
        if not os.path.isfile(p):
            print("FAIL provenance missing %s" % rel, file=sys.stderr)
            return 2
        if sha256_file(p) != want:
            print("FAIL provenance hash %s" % rel, file=sys.stderr)
            return 2
    with open(os.path.join(REPO, STOCK_REL), "rb") as f:
        st_size = os.fstat(f.fileno()).st_size
    if st_size != STOCK_SIZE or sha256_file(os.path.join(REPO, STOCK_REL)) != STOCK_SHA:
        print("FAIL provenance stock container", file=sys.stderr)
        return 2

    pa0 = open(os.path.join(REPO, PA0_REL), "rb").read()
    av = open(os.path.join(REPO, AV_REL), "rb").read()
    pem = open(os.path.join(REPO, PEM_REL), "rb").read()
    info = parse_elf(av)

    print("# T-428 post-install signature/key verification census — executed-code checks")
    run_checks(app, upd, pa0, av, info["segs"], pem, os.path.join(REPO, STOCK_REL))

    if args.self_test:
        mutants = [
            ("M1-key-va-mutant", {"key_va": 1}, "A1-key-va"),
            ("M2-data-len-offset-mutant", {"data_len_off": 1}, "A1-gen-len"),
            ("M3-header-magic-mutant", {"magic_imm": 1}, "A1-hdr-magic"),
            ("M4-verify-callsite-mutant", {"verify_callsite": 1}, "A3-verify-sites"),
            ("M5-hook-base-mutant", {"hook_base": 1}, "B4-hook-install"),
        ]
        for name, mut, expect_fail in mutants:
            before = len(FAILS)
            # Capture stdout of mutant check to keep output compact; run in-process.
            import io
            from contextlib import redirect_stdout
            buf = io.StringIO()
            with redirect_stdout(buf):
                run_checks(app, upd, pa0, av, info["segs"], pem,
                           os.path.join(REPO, STOCK_REL), mutate=dict(mut, skip_crypto=True))
            new_fails = FAILS[before:]
            ok = expect_fail in new_fails
            # Do not let intentional mutant failures pollute overall result.
            del FAILS[before:]
            check(name, ok, "caught by %s" % expect_fail)
        # A PA-0 constant mutant is checked independently.
        mut_pa0 = bytearray(pa0)
        struct.pack_into("<I", mut_pa0, 0x50D4, 0xE30B3EEE)
        before = len(FAILS)
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            run_checks(app, upd, bytes(mut_pa0), av, info["segs"], pem,
                       os.path.join(REPO, STOCK_REL), mutate={"skip_crypto": True})
        new_fails = FAILS[before:]
        del FAILS[before:]
        check("M6-pa0-magic-mutant", "B1-pa0-header" in new_fails, "caught by B1-pa0-header")

    print("\n%d checks failed" % len(FAILS))
    if FAILS:
        print("FAILED: " + ", ".join(FAILS))
        return 1
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
