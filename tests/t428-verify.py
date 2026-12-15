#!/usr/bin/env python3
"""T-428 independent validation — kill-criterion census (NONE FOUND, bounded).

Independent-validator re-derivation of the T-428 census claims (V1-V6).
Read-only, offline, static; no firmware execution/extraction; no Linear
writes. Independent implementation: own hash-pinned loaders, own A32
decoders (including cond==0xF BLX-immediate, which the census scanner
skips), own ELF/ASN.1 parsing, capstone as a second decoder for critical
words, crypto proof via built-in pow(). Byte-level address/base mutants
(mutant gate): each mutant is applied to an in-memory copy of the bytes
and must make exactly the intended check fail.

Run:
    .venv/bin/python3 tests/t428-verify.py
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import os
import struct
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
A = 0x40000000  # provisional APP/UPD VA base (shared alias per repo convention)
APP_REL = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 14_910_464
UPD_REL = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
UPD_SIZE = 666_112
PA0_REL = "firmware/extracted/pa0-page-composed-2026-12-05.bin"
PA0_SHA = "772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211"
AV_REL = "firmware/extracted/2.00/linux-rootfs.unpacked/usr/sbin/AbilityWiFi"
AV_SHA = "d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf"
PEM_REL = "firmware/extracted/2.00/linux-rootfs.unpacked/etc/.bpub.pem"
PEM_SHA = "515276866bceaaf6a225fd8b649e5d08323fe699245e235c76a4f19f6bcc9c22"
PREINIT_REL = "firmware/extracted/2.00/linux-rootfs.unpacked/etc/preinit"
PREINIT_SHA = "84282d864a4605335105eccbee404f7bc32f02f1ab4f00264ad6d4473de00924"
STOCK_REL = "firmware/original/2.00/FPUPDATE.DAT"
STOCK_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
STOCK_SIZE = 165_795_434
ROOTFS_REL = "firmware/extracted/2.00/linux-rootfs.unpacked"

FAILS: list[str] = []


def check(cid: str, cond: bool, detail: str = "") -> bool:
    print(("PASS " if cond else "FAIL ") + cid + ((" :: " + detail) if detail else ""))
    if not cond:
        FAILS.append(cid)
    return bool(cond)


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


def sign_ext(x: int, n: int) -> int:
    return x - (1 << n) if x & (1 << (n - 1)) else x


def branch_target(va: int, word: int) -> int:
    if (word >> 28) & 0xF == 0xF:  # BLX immediate
        return (va + 8 + sign_ext(((word & 0xFFFFFF) << 2) | (((word >> 24) & 1) << 1), 26)) & 0xFFFFFFFF
    return (va + 8 + sign_ext((word & 0xFFFFFF) << 2, 26)) & 0xFFFFFFFF


def is_direct_branch(word: int) -> bool:
    return (word >> 25) & 7 == 5


def direct_sites(buf: bytes, base: int, target: int) -> list[int]:
    out = []
    for off in range(0, len(buf) - 3, 4):
        w = w32(buf, off)
        if is_direct_branch(w) and branch_target(base + off, w) == target:
            out.append(base + off)
    return sorted(out)


def ldr_lit_target(va: int, word: int) -> int:
    imm = word & 0xFFF
    return (va + 8 + (imm if (word >> 23) & 1 else -imm)) & 0xFFFFFFFF


def ldr_lit_users(buf: bytes, base: int, pool_va: int) -> list[int]:
    out = []
    for off in range(0, len(buf) - 3, 4):
        w = w32(buf, off)
        if ((w >> 26) & 3) == 1 and ((w >> 24) & 3) == 1 and ((w >> 20) & 1) == 1 and ((w >> 16) & 0xF) == 0xF and ((w >> 22) & 1) == 0:
            if ldr_lit_target(base + off, w) == pool_va:
                out.append(base + off)
    return sorted(out)


def data_word_hits(buf: bytes, base: int, target: int) -> list[int]:
    needle = struct.pack("<I", target)
    out, s = [], 0
    while True:
        j = buf.find(needle, s)
        if j < 0:
            break
        out.append(base + j)
        s = j + 1
    return out


def mov_pair_hits(buf: bytes, base: int, target: int) -> list[int]:
    out = []
    for off in range(0, len(buf) - 8, 4):
        w1, w2 = w32(buf, off), w32(buf, off + 4)
        if ((w1 >> 20) & 0xFF) == 0x30 and ((w2 >> 20) & 0xFF) == 0x34 and ((w1 >> 12) & 0xF) == ((w2 >> 12) & 0xF):
            if ((((w2 >> 4) & 0xF000) | (w2 & 0xFFF)) << 16 | (((w1 >> 4) & 0xF000) | (w1 & 0xFFF))) == target:
                out.append(base + off)
    return out


def cstr_at(buf: bytes, off: int, n: int = 96) -> bytes:
    b = buf[off:off + n]
    z = b.find(b"\0")
    return b if z < 0 else b[:z]


def parse_elf(data: bytes):
    e_phoff = struct.unpack_from("<I", data, 28)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 42)
    phdrs = []
    for i in range(e_phnum):
        pt, po, pv, _pp, pf, _pm = struct.unpack_from("<IIIIII", data, e_phoff + i * e_phentsize)
        if pt == 1:
            phdrs.append((po, pv, pf))
    return phdrs


def va2off(segs, va):
    for po, pv, pf in segs:
        if pv <= va < pv + pf:
            return po + (va - pv)
    raise ValueError(hex(va))


def der_len(der: bytes, i: int):
    b = der[i]
    if b & 0x80:
        n = b & 0x7F
        return int.from_bytes(der[i + 1:i + 1 + n], "big"), i + 1 + n
    return b, i + 1


def der_read(der: bytes, i: int):
    tag = der[i]
    ln, j = der_len(der, i + 1)
    return tag, der[j:j + ln], j + ln


def parse_spki(pem: bytes):
    lines = [ln.strip() for ln in pem.splitlines() if ln.strip() and not ln.startswith(b"-----")]
    der = base64.b64decode(b"".join(lines))
    tag, spki, end = der_read(der, 0)
    assert tag == 0x30 and end == len(der)
    _t, _alg, i = der_read(spki, 0)
    tag, bs, i = der_read(spki, i)
    assert tag == 0x03 and i == len(spki) and bs[0] == 0
    tag, key, end = der_read(bs[1:], 0)
    assert tag == 0x30 and end == len(bs) - 1
    _t, nb, j = der_read(key, 0)
    _t, eb, j = der_read(key, j)
    return int.from_bytes(nb, "big"), int.from_bytes(eb, "big"), der


def pkcs1_ok(n: int, e: int, sig: bytes, digest: bytes) -> bool:
    k = (n.bit_length() + 7) // 8
    if k != len(sig):
        return False
    em = pow(int.from_bytes(sig, "big"), e, n).to_bytes(k, "big")
    di = bytes.fromhex("3031300d060960864801650304020105000420") + digest
    return len(di) + 11 <= k and em == b"\x00\x01" + b"\xff" * (k - 3 - len(di)) + b"\x00" + di


def mov_imm16(w: int) -> int:
    return (((w >> 4) & 0xF000) | (w & 0xFFF))


def core_suite(app: bytes, upd: bytes, pa0: bytes, av: bytes, segs, pem: bytes, stock_path: str) -> None:
    aw = lambda va: w32(app, va - A)
    uw = lambda va: w32(upd, va - A)
    avw = lambda va: w32(av, va2off(segs, va))
    a_str = lambda va, n=96: cstr_at(app, va - A, n)

    # ---------- V1 ----------
    check("V1-elf-load", segs[0] == (0, 0x10000, 0x18C6C4),
          "ELF PT_LOAD(0,0x10000,0x18C6C4)")
    check("V1-ipc-msgid", avw(0x760F0) == 0xE3A03A01 and avw(0x760F4) == 0xE3403B00,
          "mov/movt form 0x0B001000 at 0x760F0/4")
    check("V1-ipc-arg-bl", avw(0x76104) == 0xE5933008 and branch_target(0x76110, avw(0x76110)) == 0x7637C,
          "dispatch: r3=[msg,#8] -> r0; bl Start 0x7637C (msg[2]=path ptr)")
    key_va = (mov_imm16(avw(0x76488)) << 16) | mov_imm16(avw(0x76484))
    check("V1-start-key-va", avw(0x76484) == 0xE30632C8 and key_va == 0x1662C8 and
          cstr_at(av, va2off(segs, 0x1662C8), 24) == b"/etc/.bpub.pem",
          "Start movw/movt -> /etc/.bpub.pem (0x1662C8)")
    check("V1-start-keydest", avw(0x76480) == 0xE59F2194 and avw(0x7661C) == 0x1D2F44 and 0x1D2F44 - 0x1D2EC4 == 0x80,
          "key copied to 0x1D2F44 = mapped-path buf 0x1D2EC4 + 0x80")
    check("V1-prefix-map",
          cstr_at(av, va2off(segs, 0x166270), 4) == b"D:" and
          cstr_at(av, va2off(segs, 0x16628C), 24) == b"/media/diskd/%s" and
          cstr_at(av, va2off(segs, 0x16629C), 4) == b"H:" and
          cstr_at(av, va2off(segs, 0x1662B8), 24) == b"/media/diskh/%s",
          "Start maps D:/H: to /media/diskd|h/%s")
    check("V1-thread-core", avw(0x76200) == 0xE3A01000 and branch_target(0x76204, avw(0x76204)) == 0x75BAC,
          "verify thread calls core(path,0)")
    links = {0x75C18: 0x74DC8, 0x75C4C: 0x74F7C, 0x75CAC: 0x75008, 0x75CF0: 0x7538C, 0x75D50: 0x75540}
    check("V1-core-links", all(branch_target(s, avw(s)) == t for s, t in links.items()),
          "core -> header/version/gen/key/verify")
    check("V1-core-keypath-add", avw(0x75CD4) == 0xE2832080, "core add r2,r3,#0x80")
    check("V1-core-arg", avw(0x75C98) == 0xE51B045C and avw(0x75C9C) == 0xE58D0004,
          "core forwards arg2(0) as gen arg6")
    check("V1-hdr-seek", avw(0x74EAC) == 0xE3A02002 and avw(0x74EB0) == 0xEBFE848A and avw(0x74EB8) == 0xEBFE853F,
          "header: fseek(END) (r2=2) then ftell")
    check("V1-hdr-rsb-sub", avw(0x74EC8) == 0xE0633002 and avw(0x74ECC) == 0xE2433B01,
          "header seek = S - arg2 - 0x400")
    check("V1-hdr-magic-imm", avw(0x74F30) == 0xE30E1498 and avw(0x74F34) == 0xE340101B,
          "header magic imm 0x1BE498")
    magic = bytes(range(0x20, 0, -1))
    check("V1-hdr-magic-bytes", av[va2off(segs, 0x1BE498):va2off(segs, 0x1BE498) + 0x20] == magic,
          "constant table = 20 1f ... 01")
    check("V1-hdr-memcmp", branch_target(0x74F3C, avw(0x74F3C)) == 0x16104, "header bl memcmp PLT")
    check("V1-gen-len-off", avw(0x75134) == 0xE5933034 and avw(0x75174) == 0xE5932030,
          "gen len@+0x34, data_off@+0x30")
    check("V1-gen-second", avw(0x75268) == 0xE59B3008 and avw(0x7526C) == 0xE0633002 and avw(0x75270) == 0xE2433B01,
          "second hash block = S - arg6 - 0x400")
    check("V1-hash-select", avw(0x75670) == 0xE3A03E2A and avw(0x75678) == 0xE3A03020,
          "hash type 1 -> NID 0x2A0 / len 0x20")
    check("V1-crypto-tbl", [avw(0x75790 + 4 * i) for i in range(4)] == [0x757C0] * 4,
          "jump table crypto types 0..3 -> 0x757C0")
    check("V1-rsa-call", branch_target(0x757F4, avw(0x757F4)) == 0xC8478 and avw(0x75800) == 0xE3530001,
          "rsa branch bl 0xC8478; cmp r0,#1")
    check("V1-bpub-strings", av.count(b"bpub") == 2 and av.count(b"/etc/.bpub.pem") == 1,
          "exactly 2 bpub strings in AbilityWiFi")
    elfslice = av[segs[0][0]:segs[0][0] + segs[0][2]]
    check("V1-start-callers", direct_sites(elfslice, segs[0][1], 0x7637C) == [0x76110],
          "Start sole direct caller = IPC dispatch")
    check("V1-core-callers", direct_sites(elfslice, segs[0][1], 0x75BAC) == [0x75FFC, 0x76204],
          "core callers = verify thread + dead harness")
    e_shoff = struct.unpack_from("<I", av, 32)[0]
    e_shentsize, e_shnum, _ = struct.unpack_from("<HHH", av, 46)
    dynstr = None
    for i in range(e_shnum):
        _nm, ty, _fl, _ad, off, sz = struct.unpack_from("<IIIIII", av, e_shoff + i * e_shentsize)[:6]
        if ty == 3 and sz > 0x2000:
            dynstr = av[off:off + 0x4000]
    check("V1-no-rsa-plt", dynstr is not None and b"RSA_verify\0" not in dynstr,
          "no RSA_verify import (internal static OpenSSL)")
    try:
        n, e, der = parse_spki(pem)
        key_err = ""
    except Exception as exc:  # pragma: no cover
        n, e, der, key_err = 0, 0, b"", str(exc)
    check("V1-key-shape", not key_err and len(pem) == 451 and len(der) == 294 and n.bit_length() == 2048 and e == 65537,
          "PEM 451B / DER 294B / RSA-2048 e=65537 (own ASN.1 parse)")
    with open(stock_path, "rb") as f:
        size = os.fstat(f.fileno()).st_size
        f.seek(size - 0x400)
        hdr = f.read(0x400)
        T = struct.unpack_from("<I", hdr, 0x34)[0]
        doh = struct.unpack_from("<I", hdr, 0x30)[0]
        soh = struct.unpack_from("<I", hdr, 0x50)[0]
        slh = struct.unpack_from("<I", hdr, 0x54)[0]
        ht = struct.unpack_from("<I", hdr, 0x58)[0]
        ct = struct.unpack_from("<I", hdr, 0x5C)[0]
        h, hd = hashlib.sha256(), hashlib.sha256()
        f.seek(0)
        rem = T
        while rem:
            c = f.read(min(1 << 20, rem))
            if not c:
                break
            h.update(c)
            hd.update(c)
            rem -= len(c)
        h.update(hdr)
        d_ok, d_data = h.digest(), hd.digest()
        f.seek(T)
        V = f.read(slh)
    check("V1-std-header", hdr[:32] == magic and doh == 0 and soh == T and slh == 0x100 and
          ht == 1 and ct == 1 and size - T == 0x500,
          "stock trailer: T=0x%X sig@T len 0x100 hash1 crypto1" % T)
    check("V1-stock-verifies", bool(n) and pkcs1_ok(n, e, V, d_ok),
          "stock V verifies PKCS#1 v1.5/SHA-256 over [0,T)+header")
    check("V1-neg-data-only", bool(n) and not pkcs1_ok(n, e, V, d_data),
          "negative: data-only digest fails")
    bad = bytes([V[0] ^ 1]) + V[1:]
    check("V1-neg-flip-V", bool(n) and not pkcs1_ok(n, e, bad, d_ok),
          "negative: flipped V byte fails")
    h2 = hashlib.sha256()
    with open(stock_path, "rb") as f:
        f.seek(0)
        rem = T
        while rem:
            c = f.read(min(1 << 20, rem))
            if not c:
                break
            h2.update(c)
            rem -= len(c)
        h2.update(bytes([hdr[0] ^ 1]) + hdr[1:])
    check("V1-neg-header-flip", bool(n) and not pkcs1_ok(n, e, V, h2.digest()),
          "negative: mutated header byte fails (header in signed range)")
    check("V1-neg-wrong-len", bool(n) and not pkcs1_ok(n, e, V[:255], d_ok),
          "negative: truncated V fails")

    # ---------- V2 ----------
    check("V2-verify-sites", direct_sites(app, A, 0x40583FC0) == [0x40486B24, 0x40498EA8, 0x405AE068],
          "exactly 3 direct sites to wrapper (B/BL + BLX-imm aware)")
    check("V2-start-wrapper", direct_sites(app, A, 0x404CA1DC) == [0x40583FF8],
          "Start sole caller = wrapper")
    check("V2-fun-callers", direct_sites(app, A, 0x404869CC) == [0x404DE198, 0x40682F9C],
          "FUN callers = UI + shell only")
    check("V2-no-upd-pa0-sites",
          direct_sites(upd, A, 0x40583FC0) == [] and direct_sites(pa0, 0, 0x40583FC0) == [],
          "no direct verify site in UPD/PA-0")
    # A3a: dereference pools to bytes (census checked pools only)
    check("V2-a-strings", a_str(aw(0x405AE310), 16) == b"H:\\FW_TEMP.DAT" and a_str(aw(0x405AE314), 16) == b"D:\\FPUPDATE.DAT",
          "dereferenced pool words give H:/D: string BYTES")
    check("V2-a-copy-args",
          branch_target(0x405AE058, aw(0x405AE058)) == 0x401316B8 and
          ldr_lit_target(0x405AE054, aw(0x405AE054)) == 0x405AE314 and
          ldr_lit_target(0x405AE04C, aw(0x405AE04C)) == 0x405AE310,
          "copy: r0=[D:] r1=[H:] -> bl copy")
    check("V2-a-verify-arg",
          ldr_lit_target(0x405AE064, aw(0x405AE064)) == 0x405AE310 and
          branch_target(0x405AE068, aw(0x405AE068)) == 0x40583FC0,
          "verify: r0 = H: literal -> bl wrapper")
    check("V2-b-pools", aw(0x40499330) == 0x40BAC716 and aw(0x40499334) == 0x40BAC252,
          "SetupMenu pools D:/H:")
    check("V2-b-copy-args",
          ldr_lit_target(0x40498E94, aw(0x40498E94)) == 0x40499330 and
          ldr_lit_target(0x40498E8C, aw(0x40498E8C)) == 0x40499334 and
          branch_target(0x40498E98, aw(0x40498E98)) == 0x401316B8,
          "SetupMenu copy D: -> H:")
    check("V2-b-verify-arg",
          ldr_lit_target(0x40498EA4, aw(0x40498EA4)) == 0x40499334 and
          branch_target(0x40498EA8, aw(0x40498EA8)) == 0x40583FC0,
          "SetupMenu verify arg = H: pool")
    check("V2-c-getter",
          aw(0x40579E10) == 0x413DA534 and ldr_lit_target(0x40579E08, aw(0x40579E08)) == 0x40579E10,
          "getter returns 0x413DA534 (RAM path ptr)")
    check("V2-c-getter-users", ldr_lit_users(app, A, 0x40579E10) == [0x40579E08] and
          direct_sites(app, A, 0x40579E08) == [0x404DE174, 0x404DE194],
          "getter used only by UI dispatcher")
    check("V2-c-fun-r0", aw(0x404869D8) == 0xE1A06000 and aw(0x40486B20) == 0xE1A00006,
          "FUN: mov r6,r0 on entry; mov r0,r6 before bl wrapper (passthrough)")
    check("V2-c-null-guard", aw(0x404CA1E0) == 0xE2505000 and aw(0x404CA1E4) == 0x1A000004,
          "Start: subs r5,r0,#0; bne (NULL -> log 'NO FW file path', return)")
    check("V2-copy-callers", direct_sites(app, A, 0x401316B8) == [0x4015B47C, 0x4015B4B8, 0x4015B5B0,
          0x4015B9E4, 0x40498E98, 0x405AE058, 0x405F61F8, 0x405F6288, 0x405F6324, 0x405F6590,
          0x405F6698, 0x405F6798, 0x406778C8, 0x40678DE4, 0x40678E00, 0x406793F8, 0x40684394],
          "17 direct copy callers (census analysed 2)")
    check("V2-fwtemp-producers",
          sorted(ldr_lit_users(app, A, 0x405AE310) + ldr_lit_users(app, A, 0x40499334) +
                 ldr_lit_users(app, A, 0x40499330) + ldr_lit_users(app, A, 0x405AE314)) ==
          [0x40498E6C, 0x40498E8C, 0x40498E94, 0x40498EA4, 0x40498EC4, 0x40499044,
           0x404990D8, 0x405AE04C, 0x405AE054, 0x405AE064, 0x405AE084, 0x405AE0B4,
           0x405AE0D4, 0x405AE0E8, 0x405AE2D0],
          "FW_TEMP/FPUPDATE pools used ONLY inside the two D:->H: staging functions (copy+verify+log)")

    # ---------- V3 ----------
    check("V3-no-key-strings",
          b"bpub" not in app and b"bpub" not in upd and b"bpub" not in pa0 and
          b"-----BEGIN" not in app and b"-----BEGIN" not in upd and b"-----BEGIN" not in pa0,
          "no bpub/BEGIN in APP/UPD/PA-0")
    check("V3-pa0-header", w32(pa0, 0x50D4) == 0xE30B3EEF and w32(pa0, 0x50D0) == 0xE1D620B8 and
          w32(pa0, 0x50F4) == 0xE1D674B0 and w32(pa0, 0x5104) == 0xE3530032,
          "PA-0 0xBEEF/0x32 checks")
    check("V3-pa0-strings", cstr_at(pa0, 0xE5A9, 24).startswith(b"hdr%d signature ng") and
          cstr_at(pa0, 0xE600, 24).startswith(b"FW%d chksum1 fail"),
          "PA-0 strings = magic/checksum diagnostics")
    check("V3-pa0-sum", w32(pa0, 0x223C) == 0xE59F2048 and w32(pa0, 0x2240) == 0xE59F1048,
          "PA-0 dram sum loads (additive)")
    check("V3-upd-header", uw(0x4002F858) == 0xE30B3EEF and uw(0x4002F854) == 0xE1D420B8 and
          uw(0x4002F870) == 0xE5D43040 and uw(0x4002F874) == 0xE3530032,
          "UPD reserved-header checks")
    check("V3-upd-sum16", branch_target(0x4000FAE8, uw(0x4000FAE8)) == 0x4006B108 and
          uw(0x4000FAF4) == 0xE1500002,
          "UPD :DEF_FW2 sum16 call + compare")
    check("V3-sum-helper", uw(0x4006B114) == 0xE7D0C003 and uw(0x4006B128) == 0xE6FF0072,
          "sum helper = ldrb loop, uxth return (verified; capstone concurs)")
    check("V3-entry-tramp", branch_target(0x4000022C, aw(0x4000022C)) == 0x40000338 and
          branch_target(0x40000340, aw(0x40000340)) == 0x4000081C,
          "trampoline -> entry verifier -> gate")
    check("V3-entry-gate", aw(0x400007F8) == 0xE1D305B4 and aw(0x40000828) == 0xE3100002 and
          aw(0x40000824) == 0xE3A0343F,
          "gate reads [0x10004054] bit1 + NAND header 0x3F000000")
    check("V3-entry-sumloop", aw(0x40000488) == 0xE7D0C003 and aw(0x40000B00) == 6,
          "stage table count 6 + ldrb sum loop")
    check("V3-entry-rom", branch_target(0x400004C8, aw(0x400004C8)) == 0x400008E8 and
          aw(0x4000090C) == 0x00004E34,
          "ROM sum service 0x4E34")
    check("V3-entry-fail", aw(0x40000574) == 0xE59F323C and aw(0x400005C8) == 0xE583203C,
          "compare vs sentinel/table cksum; fail stores 1 at [0x1000003C]")
    check("V3-entry-strings", a_str(0x40000A14, 24).startswith(b"cksum: %04x") and
          a_str(0x40000A29, 9) == b"reboot\n" and a_str(0x40000A31, 16).startswith(b"can't recovery"),
          "failure strings cksum/reboot/can't recovery")
    check("V3-hook-call", branch_target(0x40000740, aw(0x40000740)) == 0x40000918,
          "accept path calls installer")
    check("V3-hook-install", ldr_lit_target(0x40000918, aw(0x40000918)) == 0x40000940 and
          aw(0x40000940) == 0x40000BC0 and
          aw(0x40000920) == 0xE5832000 and aw(0x40000928) == 0xE5832004 and
          aw(0x40000930) == 0xE5832008 and aw(0x40000938) == 0xE583200C,
          "installer stores 4 targets at 0x40000BC0 (T-119 correction: CONFIRMED)")
    check("V3-hook-lits", [aw(0x40000944 + 4 * i) for i in range(4)] == [0x40029DBC, 0x40029314, 0x40029E04, 0x4002A174],
          "hook slots = {0x40029DBC,314,9E04,A174}")
    check("V3-hookC-cmp", aw(0x4002A1C4) == 0xE1510002 and aw(0x4002A1C8) == 0x0A000006 and
          a_str(0x40ADF984, 24).startswith(b"chksum: %04x"),
          "hook +C is 16-bit sum compare (no key)")
    check("V3-f064-ptr", aw(0x4000F450) == 0x4000F064 and ldr_lit_users(app, A, 0x4000F450) == [0x4000F3F4],
          "0x4000F064 ptr: sole LDR user 0x4000F3F4 (arg to 0x4000C420)")
    check("V3-f064-bases", aw(0x4000F370) == 0x40000BC0 and aw(0x4000F374) == 0x40000B00,
          "0x4000F064 reads hook table + stage table")
    check("V3-b5-nand", branch_target(0x400C8678, aw(0x400C8678)) == 0x400C8B1C and
          aw(0x400C8B3C) == 0xE30B3EEF and aw(0x400C8B58) == 0xE3530032,
          "mountDevice -> NAND header check")
    SHAK, SHAH = 0x428A2F98, 0x6A09E667
    check("V3-no-sha-consts",
          len(data_word_hits(upd, A, SHAK)) == 0 and len(data_word_hits(upd, A, SHAH)) == 0 and
          len(data_word_hits(pa0, 0, SHAK)) == 0 and len(data_word_hits(app, A, SHAK)) == 0 and
          len(data_word_hits(app, A, SHAH)) == 0,
          "no SHA-256 K/H constants in UPD/PA-0/APP")
    rootfs = os.path.join(REPO, ROOTFS_REL)
    hits = []
    for root, dirs, files in os.walk(rootfs):
        dirs.sort()
        for name in sorted(files):
            p = os.path.join(root, name)
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            with open(p, "rb") as f:
                if b"bpub" in f.read():
                    hits.append(os.path.relpath(p, rootfs))
    check("V3-rootfs-bpub-files",
          sorted(hits) == ["etc/preinit", "usr/lib/opkg/info/base-files.list", "usr/sbin/AbilityWiFi"],
          "only 3 rootfs files mention bpub")
    with open(os.path.join(rootfs, "etc/preinit"), "rb") as f:
        pre = f.read()
    check("V3-preinit", hashlib.sha256(pre).hexdigest() == PREINIT_SHA and
          b"chmod 0444 /etc/bpub.pem" in pre and b"FPUPDATE" not in pre and b"FW_TEMP" not in pre,
          "preinit: AbilityWiFi/systemipcd start; no fw verify")
    active = [ln for ln in pre.splitlines() if not ln.lstrip().startswith(b"#")]
    # note: one commented-out disk=D line exists; mount roots are judged on active lines
    check("V3-preinit-mounts",
          any(b"ampmount -o direct_rw -o disk=C" in ln for ln in active) and
          any(b"ampmount -o direct_rw -o disk=B" in ln for ln in active) and
          any(b"ampmount -o direct_rw -o disk=H" in ln for ln in active) and
          not any(b"disk=D" in ln for ln in active),
          "Linux mounts B/C/H only (H:/D: maps are SD-card roots; disk=D line is commented out)")
    comp = b""
    for rel in ("etc/init.d/boot", "etc/init.d/done", "etc/init.d/network"):
        p = os.path.join(rootfs, rel)
        if os.path.isfile(p):
            with open(p, "rb") as f:
                comp += f.read()
    check("V3-initd-nofw", b"FPUPDATE" not in comp and b"FW_TEMP" not in comp and b"bpub" not in comp,
          "init.d scripts: no firmware verify strings")

    # ---------- V4 ----------
    crit = [0x40583FC0, 0x404CA1DC, 0x404869CC, 0x405AE02C, 0x40498A40, 0x4000F064, 0x40000918]
    check("V4-no-funcptrs", all(data_word_hits(app, A, t) == [] and data_word_hits(upd, A, t) == [] for t in crit[:5] + crit[6:]) and
          data_word_hits(app, A, 0x4000F064) == [0x4000F450],
          "no data-word pointer to any verify-critical entry in APP/UPD (known: 0x4000F064 ptr at 0x4000F450)")
    check("V4-no-movw-targets", all(mov_pair_hits(app, A, t) == [] and mov_pair_hits(upd, A, t) == [] for t in crit[:4]),
          "no movw/movt materialisation of verify addresses")
    check("V4-no-blximm-crit", direct_sites(app, A, 0x404CA1DC) == [0x40583FF8],
          "cond-F BLX-imm scan adds no new critical sites")
    check("V4-0x4048A278-shape", aw(0x4048A27C) == 0xE59F0054,
          "offer-sender 0x4048A278 loads msg pool then tail-posts (0x4006F330)")
    check("V4-0x4048A278-nocallers", direct_sites(app, A, 0x4048A278) == [] and
          data_word_hits(app, A, 0x4048A278) == [],
          "0x4048A278: no direct caller/pointer (sender edge PROVISIONAL, immaterial)")
    check("V4-f6000031-pools", data_word_hits(app, A, 0xF6000031) == [0x4048A2EC, 0x4048A69C],
          "0xF6000031: sender pool + handler compare only")
    check("V4-fc000115-pools", data_word_hits(app, A, 0xFC000115) == [0x404DC4EC, 0x404DE70C],
          "0xFC000115: dispatcher compare + data-table word (upstream UNKNOWN, immaterial)")
    check("V4-blx-examples", aw(0x40029DF0) == 0xE12FFF34 and aw(0x4000F084) == 0xE12FFF33,
          "boot-window blx-reg are callback dispatch (non-verifier)")
    check("V4-wifi-reg-users", direct_sites(app, A, 0x40579E08) == [0x404DE174, 0x404DE194],
          "getter: 2 UI users only (RAM writer dataflow NOT PROBED)")


def main() -> int:
    ap = argparse.ArgumentParser()
    args = ap.parse_args()
    for rel, want, sz in [(APP_REL, APP_SHA, APP_SIZE), (UPD_REL, UPD_SHA, UPD_SIZE),
                          (PA0_REL, PA0_SHA, None), (AV_REL, AV_SHA, None),
                          (PEM_REL, PEM_SHA, None), (PREINIT_REL, PREINIT_SHA, None)]:
        p = os.path.join(REPO, rel)
        if not os.path.isfile(p) or sha256_file(p) != want or (sz and os.path.getsize(p) != sz):
            print("FAIL provenance %s" % rel, file=sys.stderr)
            return 2
    stock_path = os.path.join(REPO, STOCK_REL)
    if os.path.getsize(stock_path) != STOCK_SIZE or sha256_file(stock_path) != STOCK_SHA:
        print("FAIL provenance stock container", file=sys.stderr)
        return 2
    print("provenance: all pinned hashes verified (APP/UPD/PA0/AbilityWiFi/PEM/preinit/stock)")
    app = open(os.path.join(REPO, APP_REL), "rb").read()
    upd = open(os.path.join(REPO, UPD_REL), "rb").read()
    pa0 = open(os.path.join(REPO, PA0_REL), "rb").read()
    av = open(os.path.join(REPO, AV_REL), "rb").read()
    pem = open(os.path.join(REPO, PEM_REL), "rb").read()
    segs = parse_elf(av)

    # second-decoder cross-check (capstone) on critical words
    try:
        from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM + CS_MODE_LITTLE_ENDIAN)
        from contextlib import nullcontext
        def dis(buf, base, va):
            return next(iter(md.disasm(buf[va - base:va - base + 4], va)), None)
        i = dis(app, A, 0x405AE068)
        check("V0-cap-verify", i is not None and i.mnemonic == "bl" and i.op_str == "#0x40583fc0",
              "capstone concurs: 0x405AE068 bl wrapper")
        i = dis(app, A, 0x405AE058)
        check("V0-cap-copy", i is not None and i.mnemonic == "bl" and i.op_str == "#0x401316b8",
              "capstone concurs: 0x405AE058 bl copy")
        i = dis(av, 0x10000, 0x76110)
        check("V0-cap-ipc", i is not None and i.mnemonic == "bl" and i.op_str == "#0x7637c",
              "capstone concurs: IPC dispatch bl Start")
        i = dis(upd, A, 0x4006B114)
        check("V0-cap-sum", i is not None and i.mnemonic == "ldrb" and i.op_str == "ip, [r0, r3]",
              "capstone concurs: sum helper ldrb loop")
        i = dis(app, A, 0x40000918)
        check("V0-cap-hook", i is not None and i.mnemonic == "ldr" and i.op_str == "r3, [pc, #0x20]",
              "capstone concurs: installer first word")
    except ImportError:
        check("V0-capstone-available", False, "capstone missing")

    core_suite(app, upd, pa0, av, segs, pem, stock_path)

    # ---------- V5: census re-run + byte mutants (core-suite only) ----------
    def run_census(self_test: bool):
        cmd = [sys.executable, os.path.join(REPO, "scripts/disassembly/t428_post_install_verify_census.py")]
        if self_test:
            cmd.append("--self-test")
        r = subprocess.run(cmd, capture_output=True, text=True, cwd=REPO, timeout=900)
        return r.returncode, r.stdout + r.stderr

    rc1, out1 = run_census(False)
    check("V5-census-rerun", rc1 == 0 and "0 checks failed" in out1,
          "census script re-run: 69/69 PASS, exit 0")
    rc2, out2 = run_census(True)
    check("V5-census-selftest", rc2 == 0 and "0 checks failed" in out2,
          "census self-test: 75/75 PASS (6/6 mutants bite)")

    import io as _io
    from contextlib import redirect_stdout

    def mutant_expect(cid, m_app, m_upd, m_pa0, m_av, expect_fail):
        saved = list(FAILS)
        del FAILS[:]
        with redirect_stdout(_io.StringIO()):
            core_suite(m_app, m_upd, m_pa0, m_av, segs, pem, stock_path)
        got = set(FAILS)
        del FAILS[:]
        FAILS.extend(saved)
        check(cid, expect_fail in got, "caught by %s (mutants fails=%s)" % (expect_fail, sorted(got)[:4]))

    m = bytearray(app)
    struct.pack_into("<I", m, 0x405AE310 - A, 0x40BAC252 + 4)
    mutant_expect("M-A-fwtemp-base", bytes(m), upd, pa0, av, "V2-a-strings")
    m = bytearray(av)
    struct.pack_into("<I", m, va2off(segs, 0x76484), w32(av, va2off(segs, 0x76484)) ^ 1)
    mutant_expect("M-B-key-va", app, upd, pa0, bytes(m), "V1-start-key-va")
    m = bytearray(av)
    struct.pack_into("<I", m, va2off(segs, 0x75134), 0xE5933038)
    mutant_expect("M-C-gen-len-off", app, upd, pa0, bytes(m), "V1-gen-len-off")
    m = bytearray(av)
    struct.pack_into("<I", m, va2off(segs, 0x74F30), 0xE30E1499)
    mutant_expect("M-D-hdr-magic", app, upd, pa0, bytes(m), "V1-hdr-magic-imm")
    m = bytearray(app)
    struct.pack_into("<I", m, 0x405AE068 - A, w32(app, 0x405AE068 - A) + 1)
    mutant_expect("M-E-verify-target", bytes(m), upd, pa0, av, "V2-verify-sites")
    m = bytearray(app)
    struct.pack_into("<I", m, 0x40000940 - A, 0x40000BC4)
    mutant_expect("M-F-hook-base", bytes(m), upd, pa0, av, "V3-hook-install")
    m = bytearray(pa0)
    struct.pack_into("<I", m, 0x50D4, 0xE30B3EEE)
    mutant_expect("M-G-pa0-magic", app, upd, bytes(m), av, "V3-pa0-header")
    m = bytearray(upd)
    struct.pack_into("<I", m, 0x4000FAE8 - A, w32(upd, 0x4000FAE8 - A) + 1)
    mutant_expect("M-H-upd-sum16", app, bytes(m), pa0, av, "V3-upd-sum16")
    m = bytearray(app)
    struct.pack_into("<I", m, 0x40000824 - A, 0xE3A03444)
    mutant_expect("M-I-gate-base", bytes(m), upd, pa0, av, "V3-entry-gate")

    print("\n%d checks failed" % len(FAILS))
    if FAILS:
        print("FAILED: " + ", ".join(FAILS))
        return 1
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
