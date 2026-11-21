#!/usr/bin/env python3
"""T-137 shared helpers — independent second derivation for the T-136 audit.

Fail-closed on the SquashFS slice SHA-256 and on the extracted AbilityWiFi /
libwlssut.so SHA-256s. Addresses are image-local VAs (AbilityWiFi first
PT_LOAD: file offset = VA - 0x10000, verified below). All instruction
decoding is by independent raw little-endian A32 word masks; Capstone is used
only as a second-opinion agreement check on selected sites (see
t137-negatives.py for the controls that prove the masks decode what they
claim and that a shifted/wrong base fails).

Run from the repository root:
    python3 tests/t137-checks.py     # claim assertions
    python3 tests/t137-negatives.py  # controls proving the test itself
"""
import hashlib
import os
import struct
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SLICE_PATH = os.path.join(REPO, "firmware", "extracted", "2.00",
                          "squashfs_0x86C3D20-0x8FD2820.bin")
ROOTFS = os.environ.get(
    "T137_ROOTFS",
    "/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/opencode/"
    "abilitywifi-t137/rootfs")
BINARY_PATH = os.path.join(ROOTFS, "usr/sbin/AbilityWiFi")
LIB_PATH = os.path.join(ROOTFS, "usr/lib/libwlssut.so")
CONFIG_PATH = os.path.join(ROOTFS, "etc/config/ampmount")
PREINIT_PATH = os.path.join(ROOTFS, "etc/preinit")

EXPECTED_SLICE_SHA = "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"
EXPECTED_BIN_SHA = "d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf"
EXPECTED_BIN_SIZE = 1718936
EXPECTED_LIB_SHA = "e5c5015c06da046864073faf50f6247a423d0e06636a08de88ec2a0c3a3f676d"
EXPECTED_LIB_SIZE = 27660

BASE = 0x10000  # AbilityWiFi PT_LOAD[0]: fileoff = VA - BASE (checked)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def require(cond, msg):
    if not cond:
        raise SystemExit("FAIL-CLOSED: " + msg)


class Image:
    def __init__(self, path=BINARY_PATH):
        require(os.path.isfile(path),
                "AbilityWiFi missing at %s; unpack the slice first:\n"
                "  unsquashfs -f -d %s %s" % (path, ROOTFS, SLICE_PATH))
        self.path = path
        self.data = open(path, "rb").read()
        require(len(self.data) == EXPECTED_BIN_SIZE,
                "AbilityWiFi size %d != %d" % (len(self.data), EXPECTED_BIN_SIZE))
        require(sha256_file(path) == EXPECTED_BIN_SHA,
                "AbilityWiFi SHA-256 mismatch (refusing to validate)")
        require(self.data[:4] == b"\x7fELF", "AbilityWiFi is not ELF")
        require(struct.unpack_from("<H", self.data, 18)[0] == 40,
                "e_machine != EM_ARM")
        # PT_LOAD[0] geometry: first PT_LOAD has p_offset 0, p_vaddr 0x10000
        phoff = struct.unpack_from("<I", self.data, 28)[0]
        phentsize = struct.unpack_from("<H", self.data, 42)[0]
        phnum = struct.unpack_from("<H", self.data, 44)[0]
        loads = []
        for i in range(phnum):
            p_type, p_off, p_vaddr = struct.unpack_from("<III", self.data, phoff + i * phentsize)
            if p_type == 1:
                loads.append((p_off, p_vaddr))
        require(loads and loads[0] == (0, BASE),
                "first PT_LOAD geometry unexpected: %s" % (loads[:1],))
        # .text section (S11) ranges, end-exclusive
        self.text_lo, self.text_hi = 0x163C8, 0x14B344
        # byte at a VA -> file offset
        self.f = self.data

    # ---- raw word helpers ----
    def foff(self, va):
        return va - BASE

    def word(self, va):
        return struct.unpack_from("<I", self.f, self.foff(va))[0]

    def words(self, lo, hi):
        require(hi - lo >= 4 and (hi - lo) % 4 == 0, "bad range")
        return [struct.unpack_from("<I", self.f, self.foff(va))[0]
                for va in range(lo, hi, 4)]

    def cstr(self, va, maxlen=120):
        o = self.foff(va)
        e = self.f.find(b"\0", o, o + maxlen)
        return self.f[o:e]

    # ---- A32 decoders (masks, code-checked in t137-negatives.py) ----
    @staticmethod
    def is_movw(w):
        return (w >> 28) == 0xE and ((w >> 20) & 0xFF) == 0x30

    @staticmethod
    def is_movt(w):
        return (w >> 28) == 0xE and ((w >> 20) & 0xFF) == 0x34

    @staticmethod
    def movwide(w):
        return (((w >> 16) & 0xF) << 12) | (w & 0xFFF), (w >> 12) & 0xF

    @staticmethod
    def is_bl(w):
        return (w >> 24) == 0xEB

    @staticmethod
    def bl_target(va, w):
        off = w & 0xFFFFFF
        if off & 0x800000:
            off -= 0x1000000
        return (va + 8 + (off << 2)) & 0xFFFFFFFF

    @staticmethod
    def is_ldrb(w):
        return (w >> 28) == 0xE and ((w >> 20) & 0xFF) in (0x5D, 0x5F)

    @staticmethod
    def ldr_literal_pool(va, w):
        # LDR (immediate) to Rn=15 (pc): cond 01U0 0101 1111 imm12 where
        # (w>>20)&0xFF == 0x59 (U=1) or 0x51 (U=0)
        require(((w >> 20) & 0xFF) in (0x51, 0x59) and ((w >> 16) & 0xF) == 0xF,
                "not a pc-relative LDR")
        imm = w & 0xFFF
        return (va + 8) + imm if ((w >> 20) & 0xFF) == 0x59 else (va + 8) - imm

    # ---- PLT (independently rebuilt: 20-byte PLT0 (0x1597C) + 12-byte
    # entries from 0x15990; GOT slots from .rel.plt) ----
    def plt_map(self):
        # sections parsed from the ELF header directly (no external parser)
        def sh(name):
            shoff = struct.unpack_from("<I", self.f, 32)[0]
            shentsize = struct.unpack_from("<H", self.f, 46)[0]
            shnum = struct.unpack_from("<H", self.f, 48)[0]
            shstrndx = struct.unpack_from("<H", self.f, 50)[0]
            secs = []
            for i in range(shnum):
                o = shoff + i * shentsize
                nm, typ, flags, addr, off, size = struct.unpack_from("<IIIIII", self.f, o)
                secs.append((nm, typ, flags, addr, off, size))
            noff = secs[shstrndx][4]
            for nm, typ, flags, addr, off, size in secs:
                s = self.f[noff + nm:noff + nm + 32].split(b"\0")[0]
                if s == name:
                    return addr, off, size
            raise KeyError(name)
        dynsym_addr, dynsym_off, dynsym_sz = sh(b".dynsym")
        dynstr_addr, dynstr_off, dynstr_sz = sh(b".dynstr")
        relplt_addr, relplt_off, relplt_sz = sh(b".rel.plt")
        plt_addr, plt_off, plt_sz = sh(b".plt")
        n_sym = dynsym_sz // 16
        names = {}
        for i in range(n_sym):
            o = dynsym_off + i * 16
            st_name = struct.unpack_from("<I", self.f, o)[0]
            nm = self.f[dynstr_off + st_name:dynstr_off + st_name + 80].split(b"\0")[0].decode()
            if nm:
                names[i] = nm
        got2name = {}
        for i in range(relplt_sz // 8):
            o = relplt_off + i * 8
            r_off, r_info = struct.unpack_from("<II", self.f, o)
            got2name[r_off] = names.get(r_info >> 8, "?")
        plt_base = plt_addr + 20  # PLT0 = 4 insns = 16 B + filler? verified by stubs
        # VERIFY PLT0 width empirically: stub 0 is `add ip,pc,#0x100000`-family at
        # plt_addr+20, whose GOT reference lands on got2name keys in order.
        # We expose both raw layout and the resolved name for a target stub.
        return plt_base, got2name, plt_addr, plt_sz

    def plt_name_for_stub(self, stub):
        plt_base, got2name, plt_addr, plt_sz = self._plt_cache
        k = (stub - plt_base) // 12
        require((stub - plt_base) % 12 == 0, "stub %s not on 12B grid" % hex(stub))
        got0 = min(got2name)
        return got2name.get(got0 + 4 * k)


# module-level cache
def get_image():
    im = Image()
    im._plt_cache = im.plt_map()
    return im
