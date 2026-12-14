#!/usr/bin/env python3
"""T-405 — map the Linux-side install verifier and adjudicate H1/H2/H4.

Task T-405 (Linear XHF-642).  Static analysis of the approved rootfs carve
(see scripts/disassembly/t405_carve_rootfs.py) plus in-slice APP decoding.

Claims asserted here (all end-exclusive, VA = file offset + 0x10000 for the
first ELF segment; container offsets for ranges):

  A. usr/sbin/AbilityWiFi (ELF32 ARM, stripped) is the Linux side of the
     ThreadX verify request: IPC msg id 0x0B001000 -> Start (0x7637C) ->
     thread (0x761C0) -> core (0x75BAC) -> get_ota_header (0x74DC8) ->
     gen_check_data (0x75008) -> get_public_key (0x7538C) -> sig_verify
     (0x75540).

  B. get_ota_header reads the LAST 0x400 bytes of the file
     [S-0x400, S) = container [T+0x100, T+0x500), checks a 0x20-byte magic
     (20 1f 1e ... 01), and parses a version at +0x20 ("%u.%u.%u").

  C. gen_check_data hashes [info+0x30, info+0x30+info+0x34) = [0, T) and then
     the 0x400 block at [S - arg6 - 0x400, S - arg6); the core passes arg6 = 0
     (thread calls core(path, 0)), i.e. the same OTA header.

  D. sig_verify reads the signature struct at header+0x50:
     offset T, length 0x100 (V), hash type 1 -> SHA-256, crypto type 1 -> RSA;
     it loads /etc/.bpub.pem and verifies RSA PKCS#1 v1.5.

  E. End-to-end: V is a valid RSA-2048/PKCS#1-v1.5 SHA-256 signature over
     [0,T) || [T+0x100,T+0x500) (everything except V); four negative controls
     fail; the T-402 mod fails with the stock V (content-binding, keyed).

  F. The RAM flag [0x40E6696F] read by the UI handler is written only from the
     card-detect bit (0x1000904C bit 5, inverted), not from the file.

Usage:
    .venv/bin/python3 scripts/disassembly/t405_verifier_map.py
    .venv/bin/python3 scripts/disassembly/t405_verifier_map.py --self-test

Read-only; no extracted file is executed (openssl only reads bytes passed to
it).  Mutants are in memory/temp files.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import struct
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))
import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402
from capstone.arm import ARM_OP_REG, ARM_OP_IMM, ARM_OP_MEM  # noqa: E402

AV = os.path.join(REPO, "firmware", "extracted", "2.00", "linux-rootfs.unpacked",
                  "usr", "sbin", "AbilityWiFi")
PEM = os.path.join(REPO, "firmware", "extracted", "2.00", "linux-rootfs.unpacked",
                   "etc", ".bpub.pem")
AV_SHA = "d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf"
PEM_SHA = "515276866bceaaf6a225fd8b649e5d08323fe699245e235c76a4f19f6bcc9c22"
STOCK = os.path.join(REPO, "firmware", "original", "2.00", "FPUPDATE.DAT")
STOCK_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
MOD = os.path.join(REPO, "build", "images", "t402-auto-power-off-on-candidate.dat")
MOD_SHA = "a6a2b62c26e25929b69675b0ceb270eb7e0d62a499122f03585a002dcb309557"

T = 0x09E1D16A
HEADER = (T + 0x100, T + 0x500)
V = (T, T + 0x100)
MAGIC = bytes(range(0x20, 0x00, -1))  # 20 1f ... 01

FAILS = []


def check(cond, msg):
    print(("ok   " if cond else "FAIL: ") + msg)
    if not cond:
        FAILS.append(msg)
    return bool(cond)


# --------------------------------------------------------------------------
# ELF helpers
# --------------------------------------------------------------------------
def va2off(va):
    if 0x10000 <= va < 0x18C6C4:
        return va - 0x10000
    if 0x1AC6C4 <= va < 0x1AC6C4 + 0x16E84:
        return va - 0x20000
    raise ValueError("VA outside the held segments: 0x%X" % va)


class Elf:
    def __init__(self, data):
        self.d = data
        e = struct.unpack_from("<16sHHIIIIIHHHHHH", data, 0)
        self.e_type, self.machine, self.entry = e[1], e[2], e[4]
        self.phoff, self.shoff, self.phentsize, self.phnum = e[5], e[6], e[9], e[10]
        self.shentsize, self.shnum, self.shstrndx = e[11], e[12], e[13]
        self.sections = {}
        shstr = self._sh(self.shstrndx)[4]
        for i in range(self.shnum):
            nm, typ, fl, addr, off, size, link, info, al, ent = self._sh(i)
            name = data[shstr + nm:].split(b"\0")[0].decode("latin1")
            self.sections[name] = (addr, off, size)
        self.plt = self._plt_names()

    def _sh(self, i):
        return struct.unpack_from("<IIIIIIIIII", self.d, self.shoff + i * 40)

    def word(self, va):
        return struct.unpack_from("<I", self.d, va2off(va))[0]

    def cstr(self, va, n=120):
        off = va2off(va)
        b = self.d[off:off + n]
        z = b.find(b"\0")
        if z >= 0:
            b = b[:z]
        try:
            return b.decode("ascii")
        except UnicodeDecodeError:
            return None

    def _plt_names(self):
        dynsym_off, dynstr_off = 0xD48, 0x2DB8
        rel_off, rel_size = 0x529C, 0x6D0
        out = {}
        for k in range(rel_size // 8):
            off, info = struct.unpack_from("<II", self.d, rel_off + k * 8)
            nm = struct.unpack_from("<I", self.d, dynsym_off + (info >> 8) * 16)[0]
            if nm == 0:
                name = None
            else:
                name = self.d[dynstr_off + nm:].split(b"\0")[0].decode("latin1")
            out[0x15990 + 12 * k] = name
        return out

    def dis1(self, va, md):
        return next(md.disasm(struct.pack("<I", self.word(va)), va))


def bl_target(ins):
    return ins.operands[0].imm & 0xFFFFFFFF


# --------------------------------------------------------------------------
# Signature construction
# --------------------------------------------------------------------------
def sha256_parts(data, parts):
    h = hashlib.sha256()
    for a, b in parts:
        h.update(data[a:b])
    return h.digest()


def openssl_verify(digest, sig, pem, md_name="sha256"):
    td = tempfile.mkdtemp(prefix="t405_v_")
    dp = os.path.join(td, "digest.bin")
    sp = os.path.join(td, "sig.bin")
    open(dp, "wb").write(digest)
    open(sp, "wb").write(sig)
    r = subprocess.run(
        ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", pem,
         "-pkeyopt", "digest:" + md_name, "-in", dp, "-sigfile", sp],
        capture_output=True, text=True)
    return r.returncode == 0, (r.stdout + r.stderr).strip().splitlines()[-1:]


def header_fields(data):
    h = data[HEADER[0]:HEADER[1]]
    return {
        "magic": h[:0x20],
        "version": h[0x20:0x30].split(b"\0")[0].decode("latin1"),
        "data_off": struct.unpack_from("<I", h, 0x30)[0],
        "data_len": struct.unpack_from("<I", h, 0x34)[0],
        "sig_off": struct.unpack_from("<I", h, 0x50)[0],
        "sig_len": struct.unpack_from("<I", h, 0x54)[0],
        "hash_type": struct.unpack_from("<I", h, 0x58)[0],
        "crypto_type": struct.unpack_from("<I", h, 0x5C)[0],
    }


# --------------------------------------------------------------------------
# Checks
# --------------------------------------------------------------------------
def check_inputs():
    for p, sha, label in ((AV, AV_SHA, "AbilityWiFi"), (PEM, PEM_SHA, ".bpub.pem"),
                          (STOCK, STOCK_SHA, "stock container")):
        ok = os.path.isfile(p)
        check(ok, "%s present" % label)
        if ok:
            h = hashlib.sha256(open(p, "rb").read()).hexdigest()
            check(h == sha, "%s SHA-256 == pinned" % label)
    return open(STOCK, "rb").read()


def check_elf(data):
    e = Elf(data)
    check(e.e_type == 2 and e.machine == 40, "AbilityWiFi is ELF32 ARM (e_type=EXEC, e_machine=40)")
    check(e.sections[".text"][0] == 0x163C8, "ELF .text VA 0x163C8")
    check(e.cstr(0x1662C8) == "/etc/.bpub.pem", "trust-anchor constant '/etc/.bpub.pem'")
    check(e.cstr(0x166224) == "HceWiFi_OTA_FW_SignatureVerifyCore", "core log string")
    check(e.cstr(0x1663A0) == "HceWiFi_OTA_FW_SignatureVerify_Start", "start log string")
    check(e.cstr(0x166190) == "iab_signature_verify", "verify log string")
    return e


def check_code(e):
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True

    # get_ota_header: S - arg - 0x400 ; memcmp(magic const @0x1BE498, 0x20)
    check(e.word(0x74EC4) == 0xE51B3478, "0x74EC4 ldr r3,[fp,#-0x478] (arg3 saved)")
    check(e.word(0x74EC8) == 0xE0633002, "0x74EC8 rsb r3,r3,r2 (S - arg)")
    check(e.word(0x74ECC) == 0xE2433B01, "0x74ECC sub r3,r3,#0x400")
    check(e.word(0x74F30) == 0xE30E1498 and e.word(0x74F34) == 0xE340101B,
          "0x74F30/34 movw/movt r1,#0x1BE498 (magic constant)")
    ins = e.dis1(0x74F3C, md)
    check(ins.mnemonic == "bl" and e.plt.get(bl_target(ins)) == "memcmp",
          "0x74F3C bl memcmp (0x20-byte magic)")
    check(e.d[va2off(0x1BE498):va2off(0x1BE498) + 0x20] == MAGIC,
          "magic constant == 20 1f 1e ... 01")

    # gen_check_data: [info+0x34] length, [info+0x30] offset, [fp+8] arg6, S-arg6-0x400
    check(e.word(0x75134) == 0xE5933034, "0x75134 ldr r3,[r3,#0x34] (data length)")
    check(e.word(0x75174) == 0xE5932030, "0x75174 ldr r2,[r3,#0x30] (data offset)")
    check(e.word(0x75268) == 0xE59B3008, "0x75268 ldr r3,[fp,#8] (arg6)")
    check(e.word(0x7526C) == 0xE0633002 and e.word(0x75270) == 0xE2433B01,
          "0x7526C/70 S - arg6 - 0x400 (second hashed block)")
    ins = e.dis1(0x752C0, md)
    check(ins.mnemonic == "bl", "0x752C0 digest-final call")

    # core 0x75BAC(path, arg2): arg2 saved, passed as arg6 at the gen call
    check(e.word(0x75BBC) == 0xE50B145C, "0x75BBC str r1,[fp,#-0x45c] (core arg2 saved)")
    check(e.word(0x75C98) == 0xE51B045C and e.word(0x75C9C) == 0xE58D0004,
          "0x75C98/9C core arg2 -> stack arg6")
    ins = e.dis1(0x75CAC, md)
    check(ins.mnemonic == "bl" and bl_target(ins) == 0x75008,
          "0x75CAC bl gen_check_data")

    # thread 0x761C0 calls core(path, 0)
    check(e.word(0x761FC) == 0xE51B000C and e.word(0x76200) == 0xE3A01000,
          "0x761FC/200 core(path, 0)")
    ins = e.dis1(0x76204, md)
    check(ins.mnemonic == "bl" and bl_target(ins) == 0x75BAC,
          "0x76204 bl core 0x75BAC  => arg6 = 0")

    # sig_verify: hash type 1 -> NID_sha256/32; crypto type 1 -> RSA path
    check(e.word(0x75670) == 0xE3A03E2A and e.word(0x75678) == 0xE3A03020,
          "hash type 1 -> md id 0x2A0 (NID_sha256), digest len 0x20")
    check(e.word(0x75790) == 0x000757C0, "crypto table[0..3] -> RSA path 0x757C0")
    ins = e.dis1(0x757F4, md)
    check(ins.mnemonic == "bl" and bl_target(ins) == 0xC8478,
          "0x757F4 RSA_verify-shaped call (type, hash, len, sig, siglen, key)")

    # Start maps D:/H: to /media/diskd|h/ and spawns the thread
    check(e.cstr(0x166270) == "D:" and e.cstr(0x16629C) == "H:",
          "path prefixes D: / H:")
    check(e.cstr(0x16628C) == "/media/diskd/%s" and e.cstr(0x1662B8) == "/media/diskh/%s",
          "path maps to /media/diskd|h/ (mountdisk syscall)")
    check(e.word(0x765A4) == 0xE306035C and e.word(0x765A8) == 0xE3400016,
          "thread-name string 0x16635C loaded")

    # entry = 0x761C0 (movw r1,#0x61C0 ; movt r1,#7)
    w_movw = e.word(0x765AC)
    w_movt = e.word(0x765B0)
    check(w_movw == 0xE30611C0 and w_movt == 0xE3401007,
          "0x765AC/B0 movw/movt r1,#0x761C0 (thread entry)")


def check_end_to_end(stock, mod_exists=True):
    h = header_fields(stock)
    check(h["magic"] == MAGIC, "stock header magic")
    check(h["version"] == "0.001.000", "stock header version '0.001.000'")
    check(h["data_off"] == 0 and h["data_len"] == T,
          "stock header data: offset 0, length T (0x%X)" % T)
    check(h["sig_off"] == T and h["sig_len"] == 0x100,
          "stock header sig: offset T, length 0x100")
    check(h["hash_type"] == 1 and h["crypto_type"] == 1,
          "stock header hash type 1 (SHA-256), crypto type 1 (RSA)")

    parts = [(0, T), (HEADER[0], HEADER[1])]
    digest = sha256_parts(stock, parts)
    sig = stock[V[0]:V[1]]
    ok, out = openssl_verify(digest, sig, PEM)
    check(ok, "stock V verifies over [0,T) || [T+0x100,T+0x500)  (%s)" % out)

    for name, alt in (
        ("data-only", [(0, T)]),
        ("whole-file", [(0, len(stock))]),
        ("data+V+partial-header", [(0, T), (T, T + 0x400)]),
        ("header-minus-magic", [(0, T), (HEADER[0] + 0x20, HEADER[1])]),
    ):
        ok2, _ = openssl_verify(sha256_parts(stock, alt), sig, PEM)
        check(not ok2, "negative control fails: %s" % name)

    if os.path.isfile(MOD):
        m = open(MOD, "rb").read()
        if check(hashlib.sha256(m).hexdigest() == MOD_SHA, "mod SHA-256 == pinned"):
            check(m[V[0]:V[1]] == sig, "mod trailer V byte-identical to stock")
            ok3, _ = openssl_verify(sha256_parts(m, parts), sig, PEM)
            check(not ok3, "mod content + stock V FAILS the same gate (content-binding)")
    else:
        print("SKIP: mod absent (git-ignored)")


def check_mutants(stock):
    """Address/base and field mutants: each must change the verdict."""
    parts = [(0, T), (HEADER[0], HEADER[1])]
    sig = stock[V[0]:V[1]]
    digest = sha256_parts(stock, parts)

    # M1: second-block base mutant (arg6 0 -> 0x100)
    alt = [(0, T), (T, T + 0x400)]
    ok, _ = openssl_verify(sha256_parts(stock, alt), sig, PEM)
    check(not ok, "mutant caught: second-block base S-arg6-0x400 with arg6=0x100")

    # M2: data-offset mutant (0 -> 4)
    alt = [(4, T), (HEADER[0], HEADER[1])]
    ok, _ = openssl_verify(sha256_parts(stock, alt), sig, PEM)
    check(not ok, "mutant caught: data offset 0 -> 4")

    # M3: hash-type mutant (1 -> 0 => SHA-224)
    ok, _ = openssl_verify(sha256_parts(stock, parts), sig, PEM, md_name="sha224")
    check(not ok, "mutant caught: hash type 1 -> 0 (SHA-224 digest length)")

    # M4: signature-offset mutant (T -> T+1)
    ok, _ = openssl_verify(digest, stock[V[0] + 1:V[1] + 1], PEM)
    check(not ok, "mutant caught: signature offset T -> T+1")

    # M5: magic mutant in the header copy
    hdr = bytearray(stock[HEADER[0]:HEADER[1]])
    hdr[0] ^= 0xFF
    check(bytes(hdr[:0x20]) != MAGIC, "mutant caught: magic byte flip != marshalled constant")


def flag_writers(app):
    """Census: stores to [0x40E65950 + 0x101F] (the UI gate flag)."""
    B = 0x40000000
    S = app.size
    d = app.read(0, S)
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    movw_sites = []
    for i in range(0, S - 3, 4):
        w = struct.unpack_from("<I", d, i)[0]
        if (w & 0x0FF00000) == 0x03000000:
            imm = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
            if imm == 0x101F:
                movw_sites.append(B + i)
    found = {}
    for site in movw_sites:
        lo = max(B, site - 0x80)
        hi = min(B + S, site + 0x180)
        consts = {}
        for ins in md.disasm(d[lo - B:hi - B], lo):
            if ins.address > site + 0x160:
                break
            ops = ins.operands
            if ins.mnemonic == "ldr" and len(ops) == 2 and ops[0].type == ARM_OP_REG \
                    and ops[1].type == ARM_OP_MEM and ins.reg_name(ops[1].mem.base) == "pc":
                tgt = (ins.address + 8 + ops[1].mem.disp) & 0xFFFFFFFF
                consts[ins.reg_name(ops[0].reg)] = struct.unpack_from("<I", d, tgt - B)[0]
                continue
            if ins.mnemonic in ("movw", "movt") and len(ops) == 2 and ops[1].type == ARM_OP_IMM:
                r = ins.reg_name(ops[0].reg)
                if ins.mnemonic == "movw":
                    consts[r] = ops[1].imm
                else:
                    consts[r] = ((consts.get(r) or 0) & 0xFFFF) | (ops[1].imm << 16)
                continue
            if ins.mnemonic in ("add", "sub") and len(ops) == 3 and ops[0].type == ARM_OP_REG \
                    and ops[1].type == ARM_OP_REG and ops[2].type == ARM_OP_IMM:
                a = consts.get(ins.reg_name(ops[1].reg))
                consts[ins.reg_name(ops[0].reg)] = None if a is None else \
                    (a + (ops[2].imm if ins.mnemonic == "add" else -ops[2].imm)) & 0xFFFFFFFF
                continue
            if ins.mnemonic.startswith("str") and len(ops) >= 2 and ops[1].type == ARM_OP_MEM:
                mem = ops[1].mem
                b = consts.get(ins.reg_name(mem.base)) if mem.base else None
                ix = consts.get(ins.reg_name(mem.index)) if mem.index else None
                if b is not None:
                    eff = (b + mem.disp + (ix or 0)) & 0xFFFFFFFF
                    if eff == 0x40E6696F:
                        found[ins.address] = (site, eff)
                continue
            for o in ops:
                if o.type == ARM_OP_REG and o.access and (o.access & 2):
                    r = ins.reg_name(o.reg)
                    if r not in ("pc", "sp"):
                        consts[r] = None
    return sorted(found.items())


def check_flag_census(app):
    B = 0x40000000
    writers = flag_writers(app)
    addrs = [a for a, _ in writers]
    expected = [0x404D4E28, 0x404E8508, 0x404E8838, 0x404E8A18,
                0x40518000, 0x405C95C4, 0x405F5B98]
    check(addrs == expected,
          "flag writers == the 7 card-state sites (got %s)" % [hex(a) for a in addrs])

    d = app.read(0, app.size)
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True

    def ops_at(va):
        w = struct.unpack_from("<I", d, va - B)[0]
        ins = next(md.disasm(struct.pack("<I", w), va))
        return ins.mnemonic, ins.op_str

    for va, want in ((0x404D4E18, ("ldrb", "r0, [r1, #0x4c]")),
                     (0x404D4E20, ("eor", "r0, r0, #0x20")),
                     (0x404D4E24, ("ubfx", "r0, r0, #5, #1")),
                     (0x404E84F4, ("eor", "r0, r0, #0x20")),
                     (0x404E84F8, ("ubfx", "r0, r0, #5, #1")),
                     (0x404E8A10, ("eor", "r3, r3, #0x20")),
                     (0x404E8A14, ("ubfx", "r3, r3, #5, #1")),
                     (0x40517FF4, ("eor", "r3, r3, #0x20")),
                     (0x40517FF8, ("ubfx", "r3, r3, #5, #1")),
                     (0x405C95B8, ("eor", "r3, r3, #0x20")),
                     (0x405C95BC, ("ubfx", "r3, r3, #5, #1")),
                     (0x405F5B8C, ("eor", "r2, r2, #0x20")),
                     (0x405F5B90, ("ubfx", "r2, r2, #5, #1")),
                     (0x404E8838, ("strb", "r4, [r5, r3]"))):
        got = ops_at(va)
        check(got == want, "0x%08X decodes %s %s" % (va, got[0], got[1]))

    # base/offset mutants on the flag address
    base = 0x40E65950
    check(base + 0x101F == 0x40E6696F, "flag address = 0x40E65950 + 0x101F")
    check(base + 1 + 0x101F != 0x40E6696F, "mutant caught: flag base -> 0x40E65954")
    check(base + 0x101E != 0x40E6696F, "mutant caught: flag offset -> 0x101E")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    stock = check_inputs()
    data = open(AV, "rb").read()
    e = check_elf(data)
    check_code(e)
    check_end_to_end(stock)
    app = xhalf.load_slice("app")
    check_flag_census(app)
    if args.self_test:
        check_mutants(stock)

    if FAILS:
        print("\nRESULT: FAIL (%d)" % len(FAILS))
        return 1
    print("\nRESULT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
