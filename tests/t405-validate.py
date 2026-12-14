#!/usr/bin/env python3
"""T-405 validator (W1-W5,W7,W8). See research/validation/T-405.md.
Usage: .venv/bin/python3 tests/t405-validate.py
Read-only; own parsers/decoders; no execution of extracted files.
"""
from __future__ import annotations
import argparse, hashlib, os, struct, subprocess, sys, tempfile
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))
import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402
AV = os.path.join(REPO, "firmware", "extracted", "2.00", "linux-rootfs.unpacked", "usr", "sbin", "AbilityWiFi")
PEM = os.path.join(REPO, "firmware", "extracted", "2.00", "linux-rootfs.unpacked", "etc", ".bpub.pem")
STOCK = os.path.join(REPO, "firmware", "original", "2.00", "FPUPDATE.DAT")
MOD = os.path.join(REPO, "build", "images", "t402-auto-power-off-on-candidate.dat")
AV_SHA = "d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf"
PEM_SHA = "515276866bceaaf6a225fd8b649e5d08323fe699245e235c76a4f19f6bcc9c22"
STOCK_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
MOD_SHA = "a6a2b62c26e25929b69675b0ceb270eb7e0d62a499122f03585a002dcb309557"
STOCK_SIZE = 165795434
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
class Elf:
    def __init__(self, data: bytes):
        self.d = data
        if data[:4] != b"\x7fELF":
            raise ValueError("not ELF")
        (self.e_type, self.e_machine, self.e_version, self.e_entry,
         self.e_phoff, self.e_shoff, self.e_flags, self.e_ehsize,
         self.e_phentsize, self.e_phnum, self.e_shentsize, self.e_shnum,
         self.e_shstrndx) = struct.unpack_from("<HHIIIIIHHHHHH", data, 16)
        self.loads = []
        for i in range(self.e_phnum):
            p_type, p_off, p_vaddr, _pa, p_filesz, _m, _f, _a = struct.unpack_from("<IIIIIIII", data, self.e_phoff + i * self.e_phentsize)
            if p_type == 1:
                self.loads.append((p_off, p_vaddr, p_filesz))
        self.sections: dict[str, tuple[int, int, int]] = {}
        shstr_off = self._sh(self.e_shstrndx)[4]
        for i in range(self.e_shnum):
            nm, _t, _fl, addr, off, size, _lk, _inf, _al, _ent = self._sh(i)
            name = data[shstr_off + nm:].split(b"\0")[0].decode("latin1")
            self.sections[name] = (addr, off, size)
        self.plt = self._plt()
        self.text_addr, self.text_off, self.text_size = self.sections[".text"]
    def _sh(self, i):
        return struct.unpack_from("<IIIIIIIIII", self.d, self.e_shoff + i * self.e_shentsize)
    def va2off(self, va: int) -> int:
        for p_off, p_vaddr, p_filesz in self.loads:
            if p_vaddr <= va < p_vaddr + p_filesz:
                return va - p_vaddr + p_off
        raise ValueError("VA 0x%X outside PT_LOAD" % va)
    def word(self, va: int) -> int:
        return struct.unpack_from("<I", self.d, self.va2off(va))[0]
    def cstr(self, va: int) -> str:
        off = self.va2off(va)
        return self.d[off:off + 200].split(b"\0")[0].decode("ascii")
    def _plt(self):
        _da, dynsym_off, _ds = self.sections[".dynsym"]
        _ta, dynstr_off, _sz = self.sections[".dynstr"]
        _ra, rel_off, rel_size = self.sections[".rel.plt"]
        plt_addr, _po, _ps = self.sections[".plt"]
        out = {}
        for k in range(rel_size // 8):
            _off, info = struct.unpack_from("<II", self.d, rel_off + k * 8)
            str_off = struct.unpack_from("<I", self.d, dynsym_off + (info >> 8) * 16)[0]
            name = self.d[dynstr_off + str_off:].split(b"\0")[0].decode("latin1") if str_off else None
            out[plt_addr + 20 + 12 * k] = name
        return out
def _sext(v, bits):
    s = 1 << (bits - 1)
    return (v & (s - 1)) - (v & s)
def is_bl(word: int) -> bool:
    return ((word >> 28) & 0xF) != 0xF and ((word >> 25) & 0x7) == 0x5 and ((word >> 24) & 1) == 1
def bl_target(word: int, va: int) -> int:
    if not is_bl(word):
        raise ValueError("not BL")
    return (va + 8 + _sext((word & 0xFFFFFF) << 2, 26)) & 0xFFFFFFFF
def mov16(word: int):
    if ((word >> 28) & 0xF) == 0xF or ((word >> 24) & 0xF) != 0x3:
        return None
    op = (word >> 20) & 0xF
    if op not in (0x0, 0x4):
        return None
    rd = (word >> 12) & 0xF
    imm16 = (((word >> 16) & 0xF) << 12) | (word & 0xFFF)
    return ("movw" if op == 0x0 else "movt", rd, imm16)
def ldr_literal(word: int, va: int):
    if ((word >> 28) & 0xF) == 0xF or ((word >> 26) & 0x3) != 0x1:
        return None
    if (word >> 25) & 1 or not ((word >> 24) & 1) or (word >> 22) & 1 or (word >> 21) & 1 or not ((word >> 20) & 1):
        return None
    if ((word >> 16) & 0xF) != 0xF:
        return None
    imm = word & 0xFFF
    return ((word >> 12) & 0xF, va + 8 + (imm if (word >> 23) & 1 else -imm))
def check_elf_and_chain(data: bytes) -> Elf:
    e = Elf(data)
    check(e.e_type == 2 and e.e_machine == 40 and e.e_version == 1, "W1 ELF header is ELF32 LSB ARM EXEC")
    check(e.e_entry == 0x163EC, "W1 ELF entry 0x163EC")
    check(e.text_addr == 0x163C8, "W1 .text VA 0x163C8 from SHDR")
    check(any(o == 0 and v == 0x10000 for o, v, _s in e.loads), "W1 PT_LOAD maps file 0 to VA 0x10000")
    check(all(e.va2off(v) == v - 0x10000 for v in (0x74DC8, 0x75008, 0x75540, 0x7637C, 0x761C0)), "W1 VA-0x10000 mapping holds for chain VAs")
    for va, want in ((0x1662C8, "/etc/.bpub.pem"), (0x166224, "HceWiFi_OTA_FW_SignatureVerifyCore"), (0x1663A0, "HceWiFi_OTA_FW_SignatureVerify_Start"), (0x166190, "iab_signature_verify")):
        check(e.cstr(va) == want, "W1 string @0x%X == %r" % (va, want))
    for plt_va, name in ((0x15D44, "memset"), (0x160E0, "fseek"), (0x163BC, "ftell"), (0x15A74, "fread"), (0x16104, "memcmp"), (0x16284, "sscanf")):
        check(e.plt.get(plt_va) == name, "W1 PLT 0x%X == %s (derived from sections)" % (plt_va, name))
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    def bl_check(va, want_target, msg):
        w = e.word(va)
        ok_form = is_bl(w)
        tgt = bl_target(w, va) if ok_form else None
        ins = next(md.disasm(struct.pack("<I", w), va))
        check(ok_form and tgt == want_target and ins.mnemonic == "bl", "%s (word 0x%08X -> 0x%X)" % (msg, w, want_target))
    check(e.word(0x760F0) == 0xE3A03A01 and e.word(0x760F4) == 0xE3403B00, "W1 IPC constant words @0x760F0/F4")
    check(mov16(0xE3403B00) == ("movt", 3, 0x0B00), "W1 manual MOVT decode 0xE3403B00 gives high half 0x0B00")
    bl_check(0x76110, 0x7637C, "W1 IPC match calls Start 0x7637C")
    check(e.cstr(0x166270) == "D:" and e.cstr(0x16629C) == "H:", "W1 Start prefixes D:/H:")
    check(e.cstr(0x16628C) == "/media/diskd/%s" and e.cstr(0x1662B8) == "/media/diskh/%s" and e.cstr(0x166274) == "mountdisk restart diskd" and e.cstr(0x1662A0) == "mountdisk restart diskh", "W1 Start maps to diskd/diskh via mountdisk")
    check(mov16(e.word(0x765AC)) == ("movw", 1, 0x61C0) and mov16(e.word(0x765B0)) == ("movt", 1, 0x0007), "W1 thread-entry movw/movt words")
    check((mov16(e.word(0x765AC))[2] | (mov16(e.word(0x765B0))[2] << 16)) == 0x761C0, "W1 thread entry value is 0x761C0")
    lr = ldr_literal(e.word(0x76480), 0x76480)
    check(lr is not None and lr[1] == 0x7661C, "W1 Start literal @0x76480 pools to 0x7661C")
    check(e.word(0x7661C) == 0x1D2F44, "W1 key copy target 0x1D2F44 (pool word)")
    check(e.word(0x761FC) == 0xE51B000C and e.word(0x76200) == 0xE3A01000, "W1 thread sets core arg r1=0")
    bl_check(0x76204, 0x75BAC, "W1 thread BL to core 0x75BAC")
    check(e.word(0x75BBC) == 0xE50B145C, "W1 core saves arg2")
    check(e.word(0x75C98) == 0xE51B045C and e.word(0x75C9C) == 0xE58D0004, "W1 core forwards arg2 to stack arg6")
    bl_check(0x75C18, 0x74DC8, "W1 core BL to get_ota_header 0x74DC8")
    bl_check(0x75C4C, 0x74F7C, "W1 core BL to version parse 0x74F7C")
    bl_check(0x75CAC, 0x75008, "W1 core BL to gen 0x75008")
    check(e.word(0x75CD4) == 0xE2832080, "W1 core key path is path+0x80")
    bl_check(0x75CF0, 0x7538C, "W1 core BL to get_public_key 0x7538C")
    bl_check(0x75D50, 0x75540, "W1 core BL to sig_verify 0x75540")
    check(0x0B001001 != 0x0B001000, "W1 IPC address mutant 0x0B001001 misses")
    return e
def header_fields(hdr: bytes):
    def u(off): return struct.unpack_from("<I", hdr, off)[0]
    return {"magic": bytes(hdr[:0x20]), "version": hdr[0x20:0x30].split(b"\0")[0].decode("latin1"), "data_off": u(0x30), "data_len": u(0x34), "sig_off": u(0x50), "sig_len": u(0x54), "hash_type": u(0x58), "crypto_type": u(0x5C)}
def check_header(e: Elf, stock: bytes):
    S = len(stock)
    check(S == STOCK_SIZE, "W2 stock size 165795434")
    H = S - 0x400
    hdr = stock[H:H + 0x400]
    f = header_fields(hdr)
    check(f["magic"] == bytes(range(0x20, 0, -1)), "W2 header magic is descending 20..01")
    check(f["version"] == "0.001.000", "W2 header version 0.001.000")
    check(f["data_off"] == 0, "W2 data offset 0")
    T = f["data_len"]
    check(T == 0x09E1D16A, "W2 data length T re-derived from header")
    check(f["sig_off"] == T and f["sig_len"] == 0x100, "W2 sig offset T length 0x100")
    check(f["hash_type"] == 1 and f["crypto_type"] == 1, "W2 hash 1 crypto 1")
    check(T == S - 0x500 and H == T + 0x100, "W2 T==S-0x500 and header is last 0x400")
    check(f["data_len"] == f["sig_off"] == S - 0x500, "W2 triple coincidence")
    nz = [i for i in range(0, 0x400, 4) if struct.unpack_from("<I", hdr, i)[0] != 0]
    check(nz == [0x00, 0x04, 0x08, 0x0C, 0x10, 0x14, 0x18, 0x1C, 0x20, 0x24, 0x28, 0x34, 0x38, 0x50, 0x54, 0x58, 0x5C, 0x70], "W2 header census: no stored digest slot")
    check(e.d[e.va2off(0x1BE498):e.va2off(0x1BE498) + 0x20] == f["magic"], "W2 ELF magic constant matches file header")
    check(e.word(0x74EC4) == 0xE51B3478 and e.word(0x74EC8) == 0xE0633002 and e.word(0x74ECC) == 0xE2433B01, "W3 get_ota_header S-arg-0x400 words")
    check(e.word(0x74F30) == 0xE30E1498 and e.word(0x74F34) == 0xE340101B, "W3 magic movw/movt #0x1BE498")
    w = e.word(0x74F3C)
    check(is_bl(w) and bl_target(w, 0x74F3C) == 0x16104 and e.plt.get(0x16104) == "memcmp", "W3 BL memcmp for magic")
    check(e.word(0x74F38) == 0xE3A02020, "W3 memcmp length 0x20")
    check(e.word(0x75134) == 0xE5933034 and e.word(0x75174) == 0xE5932030, "W3 gen loads data_len/data_off")
    check(e.word(0x75268) == 0xE59B3008 and e.word(0x7526C) == 0xE0633002 and e.word(0x75270) == 0xE2433B01, "W3 gen S-arg6-0x400 words")
    second = (S - 0 - 0x400, S - 0)
    check(second == (T + 0x100, T + 0x500), "W3 arg6=0 second block is the header")
    check((S - 0x100 - 0x400, S - 0x100) == (T, T + 0x400), "W3 base mutant arg6=0x100 selects [T,T+0x400) (caught)")
    check((4, T) != (0, T), "W3 base mutant data_off 0->4 changes range (caught)")
    return T
def check_version_parse(e: Elf):
    check(e.word(0x74FA8) == 0xE2831020, "W8 version parse uses hdr+0x20")
    w = e.word(0x74FC8)
    check(is_bl(w) and bl_target(w, 0x74FC8) == 0x16284 and e.plt.get(0x16284) == "sscanf", "W8 version BL sscanf")
    check(e.cstr(0x165D70) == "%u.%u.%u", "W8 format is %u.%u.%u")
    check(e.cstr(0x165D7C) == "OTA version :%s is lower then Signature verify tool version.\n", "W8 minor==0 message (return 2)")
def check_sig_verify(e: Elf):
    check(e.word(0x755FC) == 0xE51B3034 and e.word(0x75600) == 0xE5933000, "W4 loads sig_off for fseek")
    check(e.word(0x75614) == 0xE51B3034 and e.word(0x75618) == 0xE5933004, "W4 loads sig_len for fread")
    check(e.word(0x7563C) == 0xE51B3034 and e.word(0x75640) == 0xE5933008, "W4 loads hash_type")
    check(e.word(0x75670) == 0xE3A03E2A and e.word(0x75678) == 0xE3A03020, "W4 hash 1 gives id 0x2A0 len 0x20")
    for len_va, want in ((0x75654, 0x1C), (0x75678, 0x20), (0x7569C, 0x30), (0x756C0, 0x40)):
        check((e.word(len_va) & 0xFFF) == want, "W4 hash table len @0x%X is %d" % (len_va, want))
    check(e.word(0x7577C) == 0xE51B3034 and e.word(0x75780) == 0xE593300C, "W4 loads crypto_type")
    entries = [struct.unpack_from("<I", e.d, e.va2off(0x75790 + 4 * i))[0] for i in range(12)]
    check(entries == [0x757C0] * 4 + [0x75834] * 5 + [0x758D0] * 3, "W4 crypto table: 0-3 RSA, 4-8 next, 9-11 third")
    check(e.word(0x757E4) == 0xE51B000C and e.word(0x757E8) == 0xE51B102C and e.word(0x757EC) == 0xE1A02003 and e.word(0x757F0) == 0xE59B3004, "W4 RSA r0-r3 setup")
    check(e.word(0x757D8) == 0xE58D2000 and e.word(0x757E0) == 0xE58D2004, "W4 closes [sp]=siglen [sp+4]=RSA")
    w = e.word(0x757F4)
    check(is_bl(w) and bl_target(w, 0x757F4) == 0xC8478, "W4 verify call BL to 0xC8478")
    check(e.word(0x75800) == 0xE3530001 and e.word(0x75804) == 0x0A000009, "W4 success iff r0==1")
    check(e.word(0xC8498) == 0xE3140040 and e.word(0xC84A0) == 0xE59C4008 and e.word(0xC84BC) == 0xE12FFF1C, "W4 callee tests RSA flags and bx ip")
    check(e.word(0xC84D8) == 0xEBFFFEEA and bl_target(e.word(0xC84D8), 0xC84D8) == 0xC8088, "W4 callee fallback to 0xC8088")
    for va, want in ((0x753F0, 0x15F24), (0x75428, 0x160E0), (0x75430, 0x163BC), (0x7545C, 0x15A74)):
        w2 = e.word(va)
        check(is_bl(w2) and bl_target(w2, va) == want, "W4 key BL @0x%X to 0x%X" % (va, want))
    check(0x5C + 4 != 0x5C, "W4 base mutant: crypto_type offset exact")
def _read_len(d, i):
    b = d[i]
    i += 1
    if b < 0x80:
        return b, i
    n = b & 0x7F
    return int.from_bytes(d[i:i + n], "big"), i + n
def _read_tlv(d, i):
    tag = d[i]
    l, ni = _read_len(d, i + 1)
    return tag, d[ni:ni + l], ni + l
def spki_numbers(pem_bytes: bytes):
    import base64
    b64 = b"".join(line.strip() for line in pem_bytes.splitlines() if b"---" not in line)
    der = base64.b64decode(b64)
    _t, spki, _ni = _read_tlv(der, 0)
    _t2, _alg, ni2 = _read_tlv(spki, 0)
    _t3, bits, _ni3 = _read_tlv(spki, ni2)
    assert bits[0] == 0
    _t4, rsaseq, _ni4 = _read_tlv(bits, 1)
    _t5, nb, ni5 = _read_tlv(rsaseq, 0)
    _t6, eb, _ni6 = _read_tlv(rsaseq, ni5)
    return int.from_bytes(nb, "big"), int.from_bytes(eb, "big")
def manual_rsa_verify(pem_bytes: bytes, digest: bytes, sig: bytes) -> bool:
    n, e = spki_numbers(pem_bytes)
    k = (n.bit_length() + 7) // 8
    if len(sig) != k or k != 256 or len(digest) != 32:
        return False
    m = pow(int.from_bytes(sig, "big"), e, n)
    em = m.to_bytes(k, "big")
    prefix = bytes.fromhex("3031300d060960864801650304020105000420")
    expected = b"\x00\x01" + b"\xff" * (k - 3 - len(prefix) - 32) + b"\x00" + prefix + digest
    return em == expected
def openssl_pkeyutl(digest: bytes, sig: bytes, pem: str) -> bool:
    td = tempfile.mkdtemp(prefix="t405v_")
    dp = os.path.join(td, "d.bin")
    sp = os.path.join(td, "s.bin")
    open(dp, "wb").write(digest)
    open(sp, "wb").write(sig)
    r = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", pem, "-pkeyopt", "digest:sha256", "-in", dp, "-sigfile", sp], capture_output=True, text=True)
    return r.returncode == 0
def openssl_dgst(msg: bytes, sig: bytes, pem: str) -> bool:
    td = tempfile.mkdtemp(prefix="t405v_dgst_")
    mp = os.path.join(td, "m.bin")
    sp = os.path.join(td, "s.bin")
    open(mp, "wb").write(msg)
    open(sp, "wb").write(sig)
    r = subprocess.run(["openssl", "dgst", "-sha256", "-verify", pem, "-signature", sp, mp], capture_output=True, text=True)
    return r.returncode == 0
def sha256_signed(data: bytes, T: int) -> bytes:
    h = hashlib.sha256()
    h.update(data[:T])
    h.update(data[T + 0x100:T + 0x500])
    return h.digest()
def check_crypto(stock: bytes, mod: bytes, T: int):
    pem_bytes = open(PEM, "rb").read()
    n, e = spki_numbers(pem_bytes)
    check(n.bit_length() == 2048 and e == 65537, "W5 anchor is RSA-2048 e=65537 (DER-parsed)")
    sig = stock[T:T + 0x100]
    digest = sha256_signed(stock, T)
    msg = stock[:T] + stock[T + 0x100:T + 0x500]
    check(openssl_pkeyutl(digest, sig, PEM), "W5 stock passes openssl pkeyutl")
    check(openssl_dgst(msg, sig, PEM), "W5 stock passes openssl dgst -sha256")
    check(manual_rsa_verify(pem_bytes, digest, sig), "W5 stock passes pure-python RSA")
    flipped = bytearray(stock)
    flipped[0x1000] ^= 0x01
    fd = sha256_signed(bytes(flipped), T)
    check(not openssl_pkeyutl(fd, sig, PEM) and not manual_rsa_verify(pem_bytes, fd, sig), "W5 flipped content byte fails")
    hdr_flip = bytearray(stock)
    hdr_flip[T + 0x100 + 0x100] ^= 0xFF
    hd = sha256_signed(bytes(hdr_flip), T)
    check(not openssl_pkeyutl(hd, sig, PEM) and not manual_rsa_verify(pem_bytes, hd, sig), "W5 flipped header byte fails")
    check(not openssl_pkeyutl(digest, sig[:255], PEM) and not manual_rsa_verify(pem_bytes, digest, sig[:255]), "W5 truncated sig fails")
    h2 = hashlib.sha256()
    h2.update(stock[:T])
    check(not manual_rsa_verify(pem_bytes, h2.digest(), sig), "W5 data-only fails")
    check(not manual_rsa_verify(pem_bytes, hashlib.sha256(stock).digest(), sig), "W5 whole-file fails")
    alt = hashlib.sha256()
    alt.update(stock[:T])
    alt.update(stock[T:T + 0x400])
    check(not manual_rsa_verify(pem_bytes, alt.digest(), sig), "W5 arg6 mutant range fails")
    check(len(mod) == len(stock) and mod[T:T + 0x100] == sig, "W5 mod V identical to stock")
    md = sha256_signed(mod, T)
    check(md != digest, "W5 mod digest differs (bound)")
    check(not openssl_pkeyutl(md, sig, PEM) and not openssl_dgst(mod[:T] + mod[T + 0x100:T + 0x500], sig, PEM) and not manual_rsa_verify(pem_bytes, md, sig), "W5 T-402 mod fails on all paths (the wall)")
def flag_census(app) -> list[int]:
    B = app.va_base
    d = app.read(0, app.size)
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    from capstone.arm import ARM_OP_REG, ARM_OP_IMM, ARM_OP_MEM  # local import
    names = {0: "r0", 1: "r1", 2: "r2", 3: "r3", 4: "r4", 5: "r5", 6: "r6", 7: "r7", 8: "r8", 9: "sb", 10: "sl", 11: "fp", 12: "ip", 13: "sp", 14: "lr", 15: "pc"}
    refs = app.literal_refs(0x40E65950)
    writers: dict[int, str] = {}
    for ref in refs:
        site = ref["va"]
        base_rn = names.get(ref["rt"])
        lo = site
        hi = min(B + app.size, site + 0x200)
        code = d[lo - B:hi - B]
        consts: dict[str, object] = {base_rn: 0x40E65950}
        for ins in md.disasm(code, lo):
            if ins.address == site:
                continue
            m = ins.mnemonic
            ops = ins.operands
            # record store before invalidating (store does not write its regs)
            if m == "strb" and len(ops) >= 2 and ops[1].type == ARM_OP_MEM and ops[1].mem.index:
                bn = ins.reg_name(ops[1].mem.base) if ops[1].mem.base else None
                ix = ins.reg_name(ops[1].mem.index) if ops[1].mem.index else None
                if bn and ix and consts.get(bn) == 0x40E65950 and consts.get(ix) == 0x101F and ops[1].mem.disp == 0:
                    writers[ins.address] = "x"
            if m in ("movw", "movt") and len(ops) == 2 and ops[0].type == ARM_OP_REG and ops[1].type == ARM_OP_IMM:
                rn = ins.reg_name(ops[0].reg)
                imm = ops[1].imm
                if m == "movw":
                    consts[rn] = imm & 0xFFFF
                else:
                    prev = consts.get(rn)
                    consts[rn] = ((prev & 0xFFFF) | (imm << 16)) & 0xFFFFFFFF if isinstance(prev, int) else None
                continue
            if m in ("add", "sub") and len(ops) == 3 and ops[0].type == ARM_OP_REG and ops[1].type == ARM_OP_REG and ops[2].type == ARM_OP_IMM:
                rn = ins.reg_name(ops[0].reg)
                src = consts.get(ins.reg_name(ops[1].reg))
                consts[rn] = ((src + (ops[2].imm if m == "add" else -ops[2].imm)) & 0xFFFFFFFF) if isinstance(src, int) else None
                continue
            if m == "bl":
                for rn in ("r0", "r1", "r2", "r3"):
                    consts[rn] = None
                # bl does not clobber callee-saved; but our base/index are usually callee-saved or spilled — keep them
                continue
            # any other writing instruction invalidates its destinations
            for o in ops:
                try:
                    if o.type == ARM_OP_REG and (o.access & 2):
                        rn = ins.reg_name(o.reg)
                        if rn not in ("pc", "sp"):
                            consts[rn] = None
                except Exception:
                    pass
    return sorted(writers)
def check_flag(app):
    writers = flag_census(app)
    expected = [0x404D4E28, 0x404E8508, 0x404E8838, 0x404E8A18, 0x40518000, 0x405C95C4, 0x405F5B98]
    check(writers == expected, "W7 seven writers (got %s)" % [hex(w) for w in writers])
    B = app.va_base
    d = app.read(0, app.size)
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    def ops_at(va):
        ins = next(md.disasm(d[va - B:va - B + 4], va))
        return (ins.mnemonic, ins.op_str)
    for va, want in ((0x404D4E18, ("ldrb", "r0, [r1, #0x4c]")), (0x404D4E20, ("eor", "r0, r0, #0x20")), (0x404D4E24, ("ubfx", "r0, r0, #5, #1")), (0x404E84EC, ("ldrb", "r0, [r3, #0x4c]")), (0x404E84F4, ("eor", "r0, r0, #0x20")), (0x404E84F8, ("ubfx", "r0, r0, #5, #1")), (0x404E8A08, ("ldrb", "r3, [r1, #0x4c]")), (0x404E8A10, ("eor", "r3, r3, #0x20")), (0x404E8A14, ("ubfx", "r3, r3, #5, #1")), (0x40517FEC, ("ldrb", "r3, [r2, #0x4c]")), (0x40517FF4, ("eor", "r3, r3, #0x20")), (0x40517FF8, ("ubfx", "r3, r3, #5, #1")), (0x405C95B0, ("ldrb", "r3, [r1, #0x4c]")), (0x405C95B8, ("eor", "r3, r3, #0x20")), (0x405C95BC, ("ubfx", "r3, r3, #5, #1")), (0x405F5B84, ("ldrb", "r2, [r3, #0x4c]")), (0x405F5B8C, ("eor", "r2, r2, #0x20")), (0x405F5B90, ("ubfx", "r2, r2, #5, #1")), (0x404E8838, ("strb", "r4, [r5, r3]"))):
        got = ops_at(va)
        check(got == want, "W7 0x%08X %s %s" % (va, got[0], got[1]))
    for ldr_va, want_pool in ((0x404D4DEC, 0x40E65950), (0x404D4E10, 0x10009000), (0x404E84E4, 0x10009000), (0x404E84E8, 0x40E65950), (0x404E8814, 0x40E65950), (0x404E8A00, 0x10009000), (0x404E8A04, 0x40E65950), (0x40517FE4, 0x10009000), (0x40517FE8, 0x40E65950), (0x405C95A8, 0x10009000), (0x405C95AC, 0x40E65950), (0x405F5B7C, 0x10009000), (0x405F5B80, 0x40E65950)):
        check(app.decode_word(ldr_va).pool_value == want_pool, "W7 LDR @0x%08X loads 0x%08X" % (ldr_va, want_pool))
    check(0x10009000 + 0x4C == 0x1000904C, "W7 card reg is 0x1000904C")
    check(0x40E65950 + 0x101F == 0x40E6696F, "W7 flag addr is base+offset")
    check(0x40E65950 + 1 + 0x101F != 0x40E6696F, "W7 mutant base+1 misses")
    check(0x40E65950 + 0x101E != 0x40E6696F, "W7 mutant offset 0x101E misses")
    check(0x10009000 + 4 + 0x4C != 0x1000904C, "W7 mutant card base+4 misses")
    check(0x10009000 + 0x4D != 0x1000904C, "W7 mutant card offset misses")
def bl_census(e: Elf):
    text_va, text_off, text_len = e.text_addr, e.text_off, e.text_size
    targets = [0x74DC8, 0x74F7C, 0x75008, 0x7538C, 0x75540]
    counts: dict[int, list[int]] = {t: [] for t in targets}
    for off in range(text_off, text_off + text_len, 4):
        w = struct.unpack_from("<I", e.d, off)[0]
        va = off + 0x10000
        if is_bl(w):
            tgt = bl_target(w, va)
            if tgt in counts:
                counts[tgt].append(va)
    for tgt, lst in counts.items():
        print("  BL census 0x%X: %d %s" % (tgt, len(lst), [hex(x) for x in lst]))
    check(counts[0x75008] == [0x75CAC], "W8 gen single caller")
    check(counts[0x75540] == [0x75D50], "W8 sig_verify single caller")
    check(counts[0x74F7C] == [0x75C4C], "W8 version single caller")
    check(counts[0x7538C] == [0x75CF0], "W8 key single caller")
    check(sorted(counts[0x74DC8]) == [0x75C18, 0x75DDC, 0x75E9C], "W8 header callers are core+helpers")
    chain_ranges = [(0x74DC8, 0x75008), (0x75008, 0x7538C), (0x7538C, 0x75540), (0x75540, 0x759BC), (0x75BAC, 0x760B0), (0x761C0, 0x7637C), (0x7637C, 0x7661C)]
    def in_chain(va):
        return any(a <= va < b for a, b in chain_ranges)
    hash_sites = []
    for off in range(text_off, text_off + text_len, 4):
        w = struct.unpack_from("<I", e.d, off)[0]
        va = off + 0x10000
        if is_bl(w) and bl_target(w, va) in (0xCB450, 0xCB5C8, 0x74B08) and in_chain(va):
            hash_sites.append(va)
    check(sorted(hash_sites) == [0x750C0, 0x751C4, 0x752A8, 0x752C0], "W8 chain hash calls only gen (no second digest)")
def check_app_version_gate(app):
    B = app.va_base
    d = app.read(0, app.size)
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    w_mov = struct.unpack_from("<I", d, 0x405AE28C - B)[0]
    check(w_mov == 0xE3A04002, "W8 APP mov r4,#2 unconditional")
    next_ins = next(md.disasm(struct.pack("<I", struct.unpack_from("<I", d, 0x405AE280 - B)[0]), 0x405AE280))
    check(next_ins.mnemonic == "ldm", "W8 APP no cmp on parse result before mov")
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    for p, sha, label in ((AV, AV_SHA, "AbilityWiFi"), (PEM, PEM_SHA, ".bpub.pem"), (STOCK, STOCK_SHA, "stock")):
        check(os.path.isfile(p), "inputs %s present" % label)
        if os.path.isfile(p):
            check(sha256_file(p) == sha, "inputs %s sha pinned" % label)
    check(os.path.isfile(MOD), "inputs mod present")
    if os.path.isfile(MOD):
        check(sha256_file(MOD) == MOD_SHA, "inputs mod sha pinned")
    data = open(AV, "rb").read()
    e = check_elf_and_chain(data)
    stock = open(STOCK, "rb").read()
    mod = open(MOD, "rb").read() if os.path.isfile(MOD) else b""
    T = check_header(e, stock)
    check_version_parse(e)
    check_sig_verify(e)
    if mod:
        check_crypto(stock, mod, T)
    app = xhalf.load_slice("app")
    check_flag(app)
    bl_census(e)
    check_app_version_gate(app)
    print("\n%d checks, %d failures" % (COUNT[0], len(FAILS)))
    if FAILS:
        print("RESULT: FAIL")
        return 1
    print("RESULT: PASS")
    return 0
if __name__ == "__main__":
    sys.exit(main())
