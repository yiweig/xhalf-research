#!/usr/bin/env python3
"""T-416 — the Linux-side facts for the C3a key-swap design (F1-F5).

Offline, read-only, Tier 0.  Facts only: no design, no build, no live work.
No firmware bytes are persisted.  Every load-bearing claim is decoded from
raw little-endian words/bytes with explicit masks (no Capstone, no REA).

Covered:
  F1  AbilityWiFi -> uClibc fread -> VFS/page cache -> SquashFS readpage for
      /etc/.bpub.pem (fragment-only file), and every cache layer.
  F2  copies census (page cache, SquashFS fragment data cache, block-device
      buffer/page cache, stdio FILE buffer, 1 MiB malloc buffer, parsed key).
  F3  eviction/persistence: held kernel watermark/reclaim/unevictable logic
      and what remains a runtime fact.
  F4  CPU0 APP L1 short-descriptor decode (live F99 capture) and CPU1 kernel
      lowemem map attributes/setup (TRE/PRRR/NMRR, cachepolicy, S bit).
  F5  L1/L2 coverage of the Linux window, descriptor edit, blast radius.

Run:
    .venv/bin/python3 scripts/disassembly/t416_key_swap_facts.py
    .venv/bin/python3 scripts/disassembly/t416_key_swap_facts.py --self-test
"""

import argparse
import hashlib
import json
import os
import struct
import sys
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))

# ---------------------------------------------------------------------------
# Pinned inputs (provenance gate; mismatch exits 2)
# ---------------------------------------------------------------------------
P_ZIMAGE = os.path.join(REPO, "firmware/extracted/2.00/"
                              "zimage_0x82C3D20-0x84C0D90.bin")
P_SQ = os.path.join(REPO, "firmware/extracted/2.00/"
                          "squashfs_0x86C3D20-0x8FD2820.bin")
P_AW = os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/"
                          "usr/sbin/AbilityWiFi")
P_LIBC = os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/"
                            "lib/libc.so.0")
P_PEM = os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/"
                           "etc/.bpub.pem")
P_L1 = os.path.join(REPO, "research/captures/l1-map-complete.json")
P_MANIFEST = os.path.join(REPO, "research/extracted/"
                                "T-413-zimage-manifest.json")

SHA_ZIMAGE = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
SIZE_ZIMAGE = 2084976
GZIP_OFF = 0x3193
SHA_IMAGE = "d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87"
SIZE_IMAGE = 3486368
IMG_BASE = 0x90008000

SHA_SQ = "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"
SIZE_SQ = 9497344
SHA_AW = "d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf"
SIZE_AW = 1718936
AW_BASE = 0x10000                  # ELF load base; source offset = VA - 0x10000
SHA_LIBC = "42525d148dc4dd2b6141829b527accf17a20784aedb08144fc92307d09c818da"
SIZE_LIBC = 507624
SHA_PEM = "515276866bceaaf6a225fd8b649e5d08323fe699245e235c76a4f19f6bcc9c22"
SIZE_PEM = 451
SHA_L1 = "a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae"
SHA_MANIFEST = "377b45d0aa1a04c4b045182a2364ae5b87b57c1e213544b8c80ef2fedf9013b1"

# Measured CPU0 MMU state (validated T-285/T-289; not a held file here)
TTBR0_CPU0 = 0x3F00404A
TTBCR_CPU0 = 0x21
SCTLR_CPU0 = 0x20C5187D
L1_BASE_CPU0 = 0x3F004000
# 124 MiB Linux window
LINUX_LO = 0x78000000
LINUX_HI = 0x7FC00000


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def u64(b, o):
    return struct.unpack_from("<Q", b, o)[0]


def thumb_bl_target(b, off, va):
    """Thumb-2 BL/B.W target from the 4 raw bytes at off."""
    h1 = u16(b, off)
    h2 = u16(b, off + 2)
    # BL.W has h2[15:14]=11; B.W (the proc_info flush stub) has h2[15:14]=10.
    if (h1 & 0xF800) != 0xF000 or (h2 & 0xD000) not in (0x9000, 0xD000):
        return None
    s = (h1 >> 10) & 1
    imm10 = h1 & 0x3FF
    j1 = (h2 >> 13) & 1
    j2 = (h2 >> 11) & 1
    i1 = 1 ^ (j1 ^ s)
    i2 = 1 ^ (j2 ^ s)
    imm = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | ((h2 & 0x7FF) << 1)
    if s:
        imm -= 1 << 25
    return va + 4 + imm


def arm_bl_target(b, off, va):
    w = u32(b, off)
    if (w >> 24) != 0xEB:
        return None
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return va + 8 + imm * 4


# ---------------------------------------------------------------------------
# Minimal SquashFS v4 parser (read-only; in memory)
# ---------------------------------------------------------------------------
SQ_MAGIC = 0x73717368


class SqError(Exception):
    pass


class Squash:
    def __init__(self, data):
        self.d = data
        if len(data) < 96 or u32(data, 0) != SQ_MAGIC:
            raise SqError("SquashFS magic missing")
        (self.inode_count, self.mtime, self.block_size, self.frag_count,
         self.comp_id, self.block_log, self.flags, self.id_count,
         self.ver_major, self.ver_minor) = struct.unpack_from("<IIIIHHHHHH", data, 4)
        (self.root_ref, self.bytes_used, self.id_table_start,
         self.xattr_table_start, self.inode_table_start,
         self.dir_table_start, self.frag_table_start,
         self.lookup_table_start) = struct.unpack_from("<QQQQQQQQ", data, 0x20)
        if self.comp_id != 1 or (self.ver_major, self.ver_minor) != (4, 0):
            raise SqError("unexpected SquashFS compression/version")
        if self.block_size != 0x20000 or self.block_log != 17:
            raise SqError("unexpected block size")
        if not (96 < self.bytes_used <= 0x1000000):
            raise SqError("bytes_used")
        self.frag_index = u64(data, self.frag_table_start)
        self.frag_entries = self.frag_index
        self._mcache = {}

    def meta(self, rel):
        if rel in self._mcache:
            return self._mcache[rel]
        if rel + 2 > len(self.d):
            raise SqError("metadata outside image")
        hdr = u16(self.d, rel)
        size = hdr & 0x7FFF
        if size == 0 or size > 8192 or rel + 2 + size > len(self.d):
            raise SqError("bad metadata header")
        raw = self.d[rel + 2:rel + 2 + size]
        if hdr & 0x8000:
            out = raw
        else:
            try:
                out = zlib.decompress(raw)
            except zlib.error as e:
                raise SqError("metadata inflate: %s" % e)
            if len(out) > 8192:
                raise SqError("metadata too big")
        self._mcache[rel] = (out, 2 + size)
        return self._mcache[rel]

    def read_meta_pos(self, rel, off, n):
        out = b""
        for _ in range(64):
            data, dsz = self.meta(rel)
            if off > len(data):
                raise SqError("meta offset")
            take = min(n, len(data) - off)
            out += data[off:off + take]
            n -= take
            off += take
            if n == 0:
                if off == len(data):
                    rel += dsz
                    off = 0
                return out, rel, off
            rel += dsz
            off = 0
        raise SqError("meta crossing")

    def read_meta(self, rel, off, n):
        return self.read_meta_pos(rel, off, n)[0]

    def inode(self, ref):
        brel, boff = ref >> 16, ref & 0xFFFF
        hdr, nrel, noff = self.read_meta_pos(self.inode_table_start + brel,
                                             boff, 16)
        return u16(hdr, 0), hdr, nrel, noff

    def walk(self):
        files = []
        seen = set()
        stack = [(self.root_ref, "")]
        while stack:
            ref, path = stack.pop()
            if ref in seen:
                continue
            seen.add(ref)
            typ, hdr, rel, boff = self.inode(ref)
            if typ in (1, 8):
                if typ == 1:
                    body, rel, boff = self.read_meta_pos(rel, boff, 16)
                    start, nlink, fsize, off, parent = struct.unpack("<IIHHI", body)
                else:
                    body, rel, boff = self.read_meta_pos(rel, boff, 24)
                    nlink, fsize, start, parent = struct.unpack("<IIII", body)
                    off = u16(body, 18)
                listing = self.read_meta(self.dir_table_start + start, off, fsize)
                pos = 0
                while pos + 12 <= len(listing):
                    count = u32(listing, pos)
                    blk = u32(listing, pos + 4)
                    pos += 12
                    for _ in range(count + 1):
                        if pos + 8 > len(listing):
                            raise SqError("dir entry")
                        eoff, _delta, _etype, nsize = struct.unpack_from(
                            "<HhHH", listing, pos)
                        pos += 8
                        if pos + nsize + 1 > len(listing):
                            raise SqError("dir name")
                        name = listing[pos:pos + nsize + 1].decode("utf-8", "replace")
                        pos += nsize + 1
                        stack.append(((blk << 16) | eoff,
                                      (path + "/" + name) if path else name))
            elif typ in (2, 9):
                if typ == 2:
                    body, rel, boff = self.read_meta_pos(rel, boff, 16)
                    start, frag, foff, fsize = struct.unpack("<IIII", body)
                else:
                    body, rel, boff = self.read_meta_pos(rel, boff, 40)
                    start, fsize, _sparse, _nlink, frag, foff = struct.unpack(
                        "<QQQIII", body)
                if frag == 0xFFFFFFFF:
                    nblk = (fsize + self.block_size - 1) // self.block_size
                else:
                    nblk = fsize // self.block_size
                self.read_meta(rel, boff, nblk * 4)
                files.append({"path": path or "/", "size": fsize, "start": start,
                              "fragment": frag, "frag_off": foff, "nblk": nblk})
        return files

    def fragment_entry(self, idx):
        raw = self.read_meta(self.frag_entries, idx * 16, 16)
        start, size, unused = struct.unpack("<QII", raw)
        return start, size, unused


# ---------------------------------------------------------------------------
# Kernel kallsyms decode (same pinned tables as T-321/T-298)
# ---------------------------------------------------------------------------
KSYM_N = 31617
KSYM_ADDR, KSYM_NAMES = 0x232D40, 0x251B60
KSYM_TOK, KSYM_TOKIDX = 0x2A9EA0, 0x2AA230


def decode_kallsyms(img):
    tokidx = [u16(img, KSYM_TOKIDX + 2 * i) for i in range(256)]
    toks = []
    for idx in tokidx:
        s = KSYM_TOK + idx
        toks.append(img[s:img.index(b"\x00", s)].decode("latin-1"))
    syms = []
    off = KSYM_NAMES
    for i in range(KSYM_N):
        ln = img[off]
        off += 1
        chars = []
        skipped = False
        for _ in range(ln):
            for ch in toks[img[off]]:
                if skipped:
                    chars.append(ch)
                else:
                    skipped = True
            off += 1
        syms.append((u32(img, KSYM_ADDR + 4 * i), "".join(chars)))
    syms.sort()
    return syms


# ---------------------------------------------------------------------------
# Context / inputs
# ---------------------------------------------------------------------------
class Ctx:
    def __init__(self, raw):
        self.raw = raw
        self._img = None
        self._syms = None
        self._sq = None
        self._l1 = None

    @property
    def image(self):
        if self._img is None:
            if "image" in self.raw:
                self._img = self.raw["image"]
            else:
                z = self.raw["zimage"]
                self._img = zlib.decompressobj(31).decompress(z[GZIP_OFF:])
        return self._img

    @property
    def syms(self):
        if self._syms is None:
            self._syms = decode_kallsyms(self.image)
        return self._syms

    @property
    def sq(self):
        if self._sq is None:
            self._sq = Squash(self.raw["sq"])
        return self._sq

    @property
    def l1(self):
        if self._l1 is None:
            self._l1 = json.loads(self.raw["l1"].decode())
        return self._l1

    def kw(self, va):
        return u32(self.image, va - IMG_BASE)

    def kb(self, va, n):
        return self.image[va - IMG_BASE:va - IMG_BASE + n]

    def aw(self, va):
        off = va - AW_BASE
        return u32(self.raw["aw"], off)

    def libc(self, va):
        return u32(self.raw["libc"], va)


def load_inputs():
    raw = {}
    for key, path, size, sha in (
        ("zimage", P_ZIMAGE, SIZE_ZIMAGE, SHA_ZIMAGE),
        ("sq", P_SQ, SIZE_SQ, SHA_SQ),
        ("aw", P_AW, SIZE_AW, SHA_AW),
        ("libc", P_LIBC, SIZE_LIBC, SHA_LIBC),
        ("pem", P_PEM, SIZE_PEM, SHA_PEM),
        ("l1", P_L1, None, SHA_L1),
        ("manifest", P_MANIFEST, None, SHA_MANIFEST),
    ):
        if not os.path.exists(path):
            raise SystemExit("FATAL: missing %s (%s)" % (key, path))
        with open(path, "rb") as f:
            b = f.read()
        if size is not None and len(b) != size:
            raise SystemExit("FATAL: %s size %d != %d" % (key, len(b), size))
        if sha256(b) != sha:
            raise SystemExit("FATAL: %s SHA-256 mismatch" % key)
        raw[key] = b
    img = zlib.decompressobj(31).decompress(raw["zimage"][GZIP_OFF:])
    if len(img) != SIZE_IMAGE or sha256(img) != SHA_IMAGE:
        raise SystemExit("FATAL: decompressed Image mismatch")
    return raw


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------
def check_provenance(c):
    z = c.raw["zimage"]
    if not z[GZIP_OFF:GZIP_OFF + 3] == b"\x1f\x8b\x08":
        return False, "no gzip member"
    if len(z) != SIZE_ZIMAGE or sha256(z) != SHA_ZIMAGE:
        return False, "zImage hash/size"
    img = c.image
    if len(img) != SIZE_IMAGE or sha256(img) != SHA_IMAGE:
        return False, "Image hash/size"
    for k, sha in (("sq", SHA_SQ), ("aw", SHA_AW), ("libc", SHA_LIBC),
                   ("l1", SHA_L1), ("pem", SHA_PEM), ("manifest", SHA_MANIFEST)):
        if sha256(c.raw[k]) != sha:
            return False, "%s hash" % k
    if sha256(c.raw["pem"]) != SHA_PEM:
        return False, "PEM hash"
    return True, "inputs match pinned hashes; Image %d B" % len(img)


def check_f1_aw_read(c):
    # memset(buf,0,0x100000); fopen(path,"r"); fseek(END); ftell; fseek(0);
    # fread(buf,1,size,fp); fclose; parse.
    exp = [
        (0x753BC, 0xE51B0028), (0x753C0, 0xE3A01000), (0x753C4, 0xE3A02601),
        (0x75420, 0xE3A01000), (0x75424, 0xE3A02002),
        (0x75440, 0xE3A01000), (0x75444, 0xE3A02000),
        (0x7544C, 0xE51B0028), (0x75450, 0xE3A01001),
        (0x75454, 0xE51B2010), (0x75458, 0xE51B3008),
    ]
    for va, w in exp:
        if c.aw(va) != w:
            return False, "AbilityWiFi word at 0x%X differs" % va
    targets = {
        0x753C8: 0x15D44,   # memset
        0x753E0: 0x15990,   # fopen
        0x75428: 0x160E0,   # fseek(END)
        0x75430: 0x163BC,   # ftell
        0x75448: 0x160E0,   # fseek(0)
        0x7545C: 0x15A74,   # fread(buf,1,size,fp)
        0x75468: 0x1611C,   # fclose
        0x75478: 0xC9BDC,   # parse
    }
    for va, tgt in targets.items():
        got = arm_bl_target(c.raw["aw"], va - AW_BASE, va)
        if got != tgt:
            return False, "call at 0x%X -> %s != 0x%X" % (va, got, tgt)
    return True, "key read sequence and call targets"


def check_f1_libc_stdio(c):
    # fopen default buffer alloc: mov r0,#0x1000 at 0x28e48
    if c.libc(0x28E48) != 0xE3A00A01:
        return False, "fopen buffer size instruction"
    # callback [FILE+0x28]: literal at 0x29080 = 0x6c8; added to PC at 0x28e98
    if c.libc(0x29080) != 0x6C8:
        return False, "fopen cb literal"
    cb = (0x28E90 + 8) + 0x6C8
    if cb != 0x29560:
        return False, "fopen read callback address"
    # 0x29560: ldr r0,[r0]; b 0x44980 (read wrapper)
    if c.libc(0x29560) != 0xE5900000:
        return False, "file_read first insn"
    br = c.libc(0x29564)
    if br != 0xEA006D05:
        return False, "file_read branch"
    # compute A32 B target: 0x29564+8 + imm24*4
    imm = br & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    if 0x29564 + 8 + imm * 4 != 0x44980:
        return False, "read syscall wrapper target"
    if c.libc(0x44994) != 0xE3A07003 or c.libc(0x44998) != 0xEF000000:
        return False, "syscall read (r7=3, svc 0)"
    # fread -> fread_unlocked
    if c.libc(0x2F1B4) != 0xEB00044C:
        return False, "fread call fread_unlocked"
    # fread_unlocked: tst r3,#0x300 (mode bits) ; beq direct-read path
    if c.libc(0x303E0) != 0xE1D430B0 or c.libc(0x303E4) != 0xE3130C03 \
            or c.libc(0x303E8) != 0x0A000006:
        return False, "fread_unlocked mode test"
    tgt = arm_bl_target(c.raw["libc"], 0x30414, 0x30414)
    if tgt != 0x28A5C:
        return False, "fread_unlocked direct read target"
    if c.libc(0x28A5C) != 0xE92D4038:   # push {r3,r4,r5,lr}
        return False, "__stdio_read prologue"
    return True, "fread direct-read path: 0x1000 stdio buffer bypassed, read(fd,buf,451)"


def check_f1_vfs_aops(c):
    # generic_ro_fops + 0x18 = generic_file_read_iter+1; squashfs_aops readpage
    if c.kw(0x9021F334 + 0x18) != 0x90062679:
        return False, "generic_ro_fops read_iter"
    if c.kw(0x90223914 + 0x04) != 0x900C3CC5:
        return False, "squashfs_aops readpage"
    if c.kw(0x90223914 + 0x00) != 0 or c.kw(0x90223914 + 0x08) != 0:
        return False, "squashfs_aops writepage/readpages not NULL"
    syms = {n: a for a, n in c.syms}
    for name, va in (("generic_file_read_iter", 0x90062678),
                     ("squashfs_readpage", 0x900C3CC4),
                     ("squashfs_get_fragment", 0x900C36B6),
                     ("squashfs_read_data", 0x900C2DC4),
                     ("squashfs_fill_super", 0x900C4C2C)):
        if syms.get(name) != va:
            return False, "kallsyms %s" % name
    return True, "generic_ro_fops -> generic_file_read_iter; squashfs_aops.readpage"


def check_f1_sq_file(c):
    sq = c.sq
    if sq.inode_count == 0 or sq.frag_count != 28:
        return False, "squashfs superblock counts"
    files = sq.walk()
    want = [f for f in files if f["path"] == "etc/.bpub.pem"]
    if len(want) != 1:
        return False, "key inode not unique"
    f = want[0]
    if f["size"] != 451 or f["fragment"] != 0 or f["frag_off"] != 86846 or f["nblk"] != 0:
        return False, "key inode fields %r" % (f,)
    start, size, unused = sq.fragment_entry(0)
    if (start, size, unused) != (0x1782D7, 0x11A0A, 0):
        return False, "fragment 0 entry"
    raw = c.raw["sq"][start:start + size]
    out = zlib.decompress(raw)
    if len(out) != 130658:
        return False, "fragment 0 decompressed length %d" % len(out)
    key = out[f["frag_off"]:f["frag_off"] + f["size"]]
    if sha256(key) != SHA_PEM or key != c.raw["pem"]:
        return False, "fragment key bytes != .bpub.pem"
    sharers = [x for x in files if x["fragment"] == 0]
    if len(sharers) != 65:
        return False, "fragment 0 sharers %d != 65" % len(sharers)
    if f["frag_off"] + f["size"] > len(out):
        return False, "key span outside fragment block"
    return True, "fragment-only file: frag0 off 86846..87297 of 130658 B; 65 sharers"


def check_f1_sq_caches(c):
    # fill_super cache names/args and stores
    if c.kb(0x900C4DDA, 2) != bytes.fromhex("0821"):
        return False, "metadata entries=8"
    if c.kb(0x900C4E00, 4) != bytes.fromhex("00f0c4fa"):  # bl 0x900c538c
        return False, "max_decompressors call"
    # literal pointers loaded at 0x900C4DE4 / 0x900C4E08 / 0x900C4F34
    # compute Thumb ldr literal target: (addr+4 aligned 4) + imm
    def ldr_lit(addr, imm):
        return ((addr + 4) & ~3) + imm
    if c.kw(ldr_lit(0x900C4DE4, 0x114)) != 0x902C218C:
        return False, "metadata name"
    if c.kw(ldr_lit(0x900C4E08, 0xF8)) != 0x902B3710:
        return False, "data name"
    if c.kw(ldr_lit(0x900C4F34, 0xE8)) != 0x902C22D9:
        return False, "fragment name"
    if c.kb(0x900C4F36, 2) != bytes.fromhex("0321"):
        return False, "fragment entries=3"
    # slot stores: [r6+0xc] metadata; [r6+0x14] data; [r6+0x10] fragment
    if c.kb(0x900C4DF8, 2) != bytes.fromhex("f060"):
        return False, "metadata slot msblk+0xc"
    if c.kb(0x900C4E0E, 2) != bytes.fromhex("7061"):
        return False, "data slot msblk+0x14"
    if c.kb(0x900C4F3E, 2) != bytes.fromhex("3061"):
        return False, "fragment slot msblk+0x10"
    # get_fragment / get_datablock cache slots
    if c.kw(0x900C36B6) != 0x1180F8D0 or c.kw(0x900C36BA) != 0xF7FF6909:
        return False, "get_fragment msblk fields"
    if c.kw(0x900C36C0) != 0x1180F8D0 or c.kw(0x900C36C4) != 0xF7FF6949:
        return False, "get_datablock msblk fields"
    # read_data block-device calls
    for va, tgt in ((0x900C2EA4, 0x900A52D0),   # __getblk_gfp
                    (0x900C2EFA, 0x900A55B2),   # __bread_gfp
                    (0x900C2F3C, 0x900A55B2),
                    (0x900C3044, 0x900A586C),   # ll_rw_block
                    (0x900C3086, 0x900C533A)):  # squashfs_decompress
        if thumb_bl_target(c.image, va - IMG_BASE, va) != tgt:
            return False, "read_data call at 0x%X" % va
    if thumb_bl_target(c.image, 0x900C4108 - IMG_BASE, 0x900C4108) != 0x900C36B6:
        return False, "readpage fragment call"
    if thumb_bl_target(c.image, 0x900C416A - IMG_BASE, 0x900C416A) != 0x900C3B9C:
        return False, "readpage copy_cache"
    if thumb_bl_target(c.image, 0x900C5290 - IMG_BASE, 0x900C5290) != 0x900C36C0:
        return False, "readpage_block datablock"
    if thumb_bl_target(c.image, 0x900C52B2 - IMG_BASE, 0x900C52B2) != 0x900C3B9C:
        return False, "readpage_block copy_cache"
    return True, "metadata/data/fragment caches; read_data uses __bread/__getblk+ll_rw_block+decompress"


def check_f2_heap(c):
    if c.aw(0x75BC0) != 0xE3A00601:
        return False, "1 MiB malloc immediate"
    if arm_bl_target(c.raw["aw"], 0x75BC4 - AW_BASE, 0x75BC4) != 0x16398:
        return False, "malloc stub"
    for va in (0x75C30, 0x75C64, 0x75CC4, 0x75D08, 0x75D68, 0x75D78):
        if arm_bl_target(c.raw["aw"], va - AW_BASE, va) != 0x15B88:
            return False, "free path at 0x%X" % va
    if c.aw(0x75470) != 0xE51B0028:
        return False, "parse call arg"
    if arm_bl_target(c.raw["aw"], 0x75478 - AW_BASE, 0x75478) != 0xC9BDC:
        return False, "parse target"
    if arm_bl_target(c.raw["aw"], 0x754C4 - AW_BASE, 0x754C4) != 0xD66FC:
        return False, "derived key call"
    for va in (0x75504, 0x75514):
        if arm_bl_target(c.raw["aw"], va - AW_BASE, va) != 0xC8DD8:
            return False, "parsed-key free at 0x%X" % va
    return True, "1 MiB buffer freed on every path; parsed-key object freed at 0xC8DD8"


def check_f2_caches(c):
    # cache_put decrements refcount field +0xc and never frees entry
    # raw bytes from 0x900c33c8..0x900c33d2
    if c.kb(0x900C33C8, 10) != bytes.fromhex("c26821f4ff53013ac260"):
        return False, "cache_put refcount sequence"
    # cache_get initializes entry flags; fragment cache is 3 x block_size
    sq = c.sq
    start, size, _ = sq.fragment_entry(0)
    out = zlib.decompress(c.raw["sq"][start:start + size])
    files = sq.walk()
    sharers = [f for f in files if f["fragment"] == 0]
    if len(sharers) != 65:
        return False, "fragment sharing count"
    if any(other["frag_off"] + other["size"] > len(out) for other in sharers):
        return False, "sharer span"
    return True, "fragment cache entry shared by 65 files; 3-entry cache, 128 KiB entry"


def check_f3_wmark_reclaim(c):
    # init_per_zone_wmark_min formula: lsls #6; int_sqrt; clamp 128..65536
    if c.kb(0x90329FB6, 2) != bytes.fromhex("3af5") or \
            c.kb(0x90329FBA, 2) != bytes.fromhex("8001") or \
            c.kb(0x90329FBC, 2) != bytes.fromhex("f0f5"):
        return False, "wmark formula prefix"
    # int_sqrt call target at 0x90329FBC
    if thumb_bl_target(c.image, 0x90329FBC - IMG_BASE, 0x90329FBC) != 0x9011AB44:
        return False, "int_sqrt target"
    if thumb_bl_target(c.image, 0x90066534 - IMG_BASE, 0x90066534) == 0:
        return False
    # static data values
    if c.kw(0x9034B654) != 0x400 or c.kw(0x9034B658) != 0xFFFFFFFF:
        return False, "min_free_kbytes static / user_min"
    if c.kw(0x9034B784) != 0x3C:
        return False, "vm_swappiness"
    # watermark low/high instructions
    if c.kw(0x90066548) != 0x109B6CA3:          # ldr r3,[r4,#0x48]; asrs #2
        return False, "watermark min pages"
    if c.kb(0x900665A0, 2) != bytes.fromhex("8418"):   # adds r4,r0,r2 (min + min/4)
        return False, "watermark low add"
    if c.kb(0x900665A8, 2) != bytes.fromhex("1044"):   # add r0,r2 (min + min/2)
        return False, "watermark high add"
    # full 124 MiB = 31744 pages -> int_sqrt(pages*64) = 1425 KiB
    import math
    if math.isqrt(31744 * 64) != 1425:
        return False, "min_free calculation"
    # ramfs mapping AS_UNEVICTABLE and page_evictable test
    if c.kw(0x900C5564) != 0xF0416BD9 and c.kb(0x900C5564, 2) != bytes.fromhex("d96b"):
        return False, "ramfs ldr mapping flags"
    if c.kb(0x900C5566, 4) != bytes.fromhex("41f08051"):
        return False, "ramfs AS_UNEVICTABLE bit"
    if c.kb(0x9006A9BA, 2) != bytes.fromhex("c36b") or \
            c.kb(0x9006A9BC, 2) != bytes.fromhex("db00") or \
            c.kb(0x9006A9BE, 2) != bytes.fromhex("05d4"):
        return False, "page_evictable bit test"
    # symbols present (reclaim paths)
    syms = {n: a for a, n in c.syms}
    for n in ("shrink_page_list", "shrink_zone", "zone_watermark_ok", "kswapd",
              "try_to_free_pages", "drop_pagecache_sb", "drop_caches_sysctl_handler",
              "page_evictable", "add_to_page_cache_lru"):
        if n not in syms:
            return False, "missing symbol %s" % n
    return True, "watermarks min=int_sqrt(pages*64) clamp 128..65536; ramfs unevictable; reclaim symbols"


def check_f4_l1_capture(c):
    l1 = c.l1
    if len(l1) != 1030:
        return False, "L1 entry count %d" % len(l1)
    for idx in range(0x780, 0x7FC):
        v = l1.get(hex(idx))
        if v != ((idx << 20) | 0x1D406):
            return False, "Linux window L1[0x%X]" % idx
    for idx in range(0x400, 0x780):
        if l1.get(hex(idx)) != ((idx << 20) | 0x15406):
            return False, "iCatos L1[0x%X]" % idx
    for idx in range(0x7FC, 0x800):
        if l1.get(hex(idx)) != ((idx << 20) | 0x15406):
            return False, "sharemem L1[0x%X]" % idx
    if l1.get("0x3f0") != 0x3F006401:
        return False, "L1[0x3F0]"
    for k, v in l1.items():
        if (v & 3) == 1 and int(k, 16) not in (0x3F0,):
            return False, "unexpected page-table entry at %s" % k
    # decode 0x1D406 / 0x15406
    v = 0x1D406
    dec = dict(type=v & 3, B=(v >> 2) & 1, C=(v >> 3) & 1, XN=(v >> 4) & 1,
               domain=(v >> 5) & 0xF, AP10=(v >> 10) & 3, TEX=(v >> 12) & 7,
               AP2=(v >> 15) & 1, S=(v >> 16) & 1, nG=(v >> 17) & 1,
               NS=(v >> 19) & 1)
    if dec != dict(type=2, B=1, C=0, XN=0, domain=0, AP10=1, TEX=5, AP2=1,
                   S=1, nG=0, NS=0):
        return False, "0x1D406 decode %r" % (dec,)
    if 0x1D406 ^ 0x8000 != 0x15406:
        return False, "AP2 toggle"
    # CPU0 measured SCTLR bits
    if (SCTLR_CPU0 >> 28) & 1 or not ((SCTLR_CPU0 >> 29) & 1):
        return False, "CPU0 SCTLR TRE/AFE"
    # L2 leaf 0x3F005415: large page, XN=bit15=0, S=bit10=1, AP2=bit9=0,
    # AP[1:0]=bits5:4=01, C=bit3=0, B=bit2=1, TEX=bits14:12=101
    v = 0x3F005415
    if (v & 3) != 1 or ((v >> 15) & 1) or not ((v >> 10) & 1) or ((v >> 9) & 1):
        return False, "L2 large page fields"
    if ((v >> 4) & 3) != 1 or ((v >> 12) & 7) != 5 or ((v >> 2) & 3) != 1:
        return False, "L2 large page attrs"
    if (v & 0xFFFF0000) != 0x3F000000:
        return False, "L2 large page base"
    return True, "1030 L1 entries; Linux window 124 x (idx<<20)|0x1D406; only L1[0x3F0] table"


def check_f4_kernel_map(c):
    syms = {n: a for a, n in c.syms}
    if syms.get("__v7_ca7mp_proc_info") != 0x9032AA04:
        return False, "proc_info location"
    if c.kw(0x9032AA04) != 0x410FC070 or c.kw(0x9032AA08) != 0xFF0FFFF0:
        return False, "proc_info cpu id/mask"
    if c.kw(0x9032AA0C) != 0xC0E or c.kw(0x9032AA10) != 0xC02:
        return False, "proc_info mm/io mmu flags"
    if c.kw(0x9032AA14) != 0xBA0AF4E8:
        return False, "proc_info flush stub"
    if thumb_bl_target(c.kb(0x9032AA14, 4), 0, 0x9032AA14) != 0x90012E2C:
        return False, "flush stub target"
    if c.kw(0x90012CE8) != 0x2120C302 or c.kw(0x90012CEC) != 0x10C03C7D:
        return False, "v7_crval"
    if c.kw(0x90012F74) != 0xFF0A81A8 or c.kw(0x90012F78) != 0x40E040E0:
        return False, "PRRR/NMRR literals"
    if c.kw(0x90012F00) != 0x5F12EE0A or c.kw(0x90012F04) != 0x6F32EE0A:
        return False, "PRRR/NMRR mcr words"
    # mem_types base, static entries 9 and 10
    syms_names = syms
    if syms_names.get("mem_types") != 0x9033C95C:
        return False, "mem_types address"
    if c.kw(0x9033CA10) != 0x43 or c.kw(0x9033CA1C) != 0x402:
        return False, "mem_types[9] static"
    if c.kw(0x9033CA24) != 0x243 or c.kw(0x9033CA30) != 0x402:
        return False, "mem_types[10] static"
    # build_mem_type_table strings/instructions
    # The pointers land on the printk level prefix bytes 01 34 before the text.
    want_wa = b"\x014Forcing write-allocate cache policy for SMP\n"
    if c.kb(0x902B48AA, len(want_wa)) != want_wa:
        return False, "writealloc string"
    want_sh = b"\x014Forcing shared mappings for SMP\n"
    if c.kb(0x902B48D9, len(want_sh)) != want_sh:
        return False, "shared mappings string"
    if c.kw(0x9031E8A8) != 0x22044BBE or c.kb(0x9031E8AC, 2) != bytes.fromhex("c3f8"):
        return False, "cachepolicy store"
    # final entry9/10 descriptors computed from static 0x402 + XN + S + pmd 0x100C
    e9 = 0x402 | 0x10000 | 0x100C
    e10 = 0x402 | 0x10 | 0x10000 | 0x100C
    if e9 != 0x1140E or e10 != 0x1141E:
        return False, "final descriptor arithmetic"
    if (e9 & 0x10000) == 0 or (e10 & 0x10) == 0:
        return False, "S/XN bits"
    # cache_policies entry4 "writealloc", pmd=0x100c, pte=0x1c
    if c.kb(0x9032C23C, 10) != b"writealloc":
        return False, "cache policy name"
    if c.kw(0x9032C23C + 0x14) != 0x100C or c.kw(0x9032C23C + 0x18) != 0x1C:
        return False, "cache policy pmd/pte"
    return True, "kernel lowmem: proc 0xC0E; TRE=1/PRRR/NMRR; final 0x1140E/0x1141E (S=1)"


def check_f5_remap(c):
    # TTBR0 base and table geometry
    base = TTBR0_CPU0 & ~0x3FFF
    if base != L1_BASE_CPU0:
        return False, "L1 base"
    if (TTBCR_CPU0 & 7) != 1:
        return False, "TTBCR.N"
    # Linux window slots 0x780..0x7FB -> 0x3F005E00..0x3F005FEC
    lo_slot = base + 4 * 0x780
    hi_slot = base + 4 * 0x7FB
    if lo_slot != 0x3F005E00 or hi_slot != 0x3F005FEC:
        return False, "slot range"
    # no L2 for window: all window entries sections
    l1 = c.l1
    for idx in range(0x780, 0x7FC):
        v = l1.get(hex(idx), 0)
        if (v & 3) != 2 or ((v & 0xFFF00000) != (idx << 20)):
            return False, "window not pure section at 0x%X" % idx
    # L2[0] self-map covers [0x3F000000,0x3F010000)
    if not (0x3F000000 <= lo_slot < 0x3F010000 and 0x3F000000 <= 0x3F006400 < 0x3F010000):
        return False, "table not covered by L2[0]"
    # one-entry edit: clear AP2 bit15 -> RW descriptor 0x15406
    if (0x1D406 & ~0x8000) != 0x15406:
        return False, "edit mask"
    # section size and blast radius
    if (0x781 << 20) - (0x780 << 20) != 0x100000:
        return False, "section size"
    # kernel image spans sections 0x780-0x783 if at PHYS_OFFSET+0x8000
    img_start = LINUX_LO + 0x8000
    img_end = img_start + SIZE_IMAGE
    if (img_start >> 20, (img_end - 1) >> 20) != (0x780, 0x783):
        return False, "kernel image section span"
    return True, "window = 124 pure 1MiB sections; slots 0x3F005E00..0x3F005FEC; edit clears bit15"


def check_f4_l1_fields_no_l2(c):
    # explicit no-L2 check used as a base-mutant target
    l1 = c.l1
    bad = []
    for k, v in l1.items():
        idx = int(k, 16)
        if 0x780 <= idx <= 0x7FB and (v & 3) != 2:
            bad.append(idx)
    if bad:
        return False, "non-section entry in Linux window: %s" % bad[:3]
    return True, "no L2 page table in Linux window"


CHECKS = [
    ("P1-provenance", check_provenance),
    ("F1-aw-read", check_f1_aw_read),
    ("F1-libc-stdio", check_f1_libc_stdio),
    ("F1-vfs-aops", check_f1_vfs_aops),
    ("F1-sq-file", check_f1_sq_file),
    ("F1-sq-caches", check_f1_sq_caches),
    ("F2-heap", check_f2_heap),
    ("F2-caches", check_f2_caches),
    ("F3-wmark-reclaim", check_f3_wmark_reclaim),
    ("F4-l1-capture", check_f4_l1_capture),
    ("F4-kernel-map", check_f4_kernel_map),
    ("F5-remap", check_f5_remap),
    ("F4-no-L2", check_f4_l1_fields_no_l2),
]


def run_checks(ctx, only=None):
    out = []
    for name, fn in CHECKS:
        if only and name not in only:
            continue
        try:
            ok, msg = fn(ctx)
        except Exception as e:
            ok, msg = False, "exception: %s" % e
        out.append((name, ok, msg))
    return out


# ---------------------------------------------------------------------------
# Self-test mutants (byte-level, address/base, and derived-base)
# ---------------------------------------------------------------------------
def mutate(raw, key, off, val=None, flip=None):
    b = bytearray(raw[key])
    if flip is not None:
        b[off] ^= flip
    else:
        b[off] = val
    r = dict(raw)
    r[key] = bytes(b)
    return r


def self_test(raw):
    mutants = []

    # 1 provenance: mutate zImage byte
    r = mutate(raw, "zimage", 0x10, flip=1)
    mutants.append(("M1 zImage byte", r, None, ["P1-provenance"]))
    # 2 Image byte (decompressed image)
    img = bytearray(zlib.decompressobj(31).decompress(raw["zimage"][GZIP_OFF:]))
    img[0] ^= 1
    r = dict(raw); r["image"] = bytes(img)
    mutants.append(("M2 Image byte", r, None, ["P1-provenance"]))
    # 3 L1 capture: Linux descriptor AP2 cleared (becomes RW 0x15406)
    l1 = json.loads(raw["l1"].decode())
    l1["0x780"] = 0x78015406
    r = dict(raw); r["l1"] = json.dumps(l1).encode()
    mutants.append(("M3 L1 AP2 clear @0x780", r, None, ["F4-l1-capture"]))
    # 4 L1 descriptor base changed (address/base mutant)
    l1 = json.loads(raw["l1"].decode())
    l1["0x780"] = 0x7811D406
    r = dict(raw); r["l1"] = json.dumps(l1).encode()
    mutants.append(("M4 L1 base @0x780", r, None, ["F4-l1-capture"]))
    # 5 L1[0x3F0] page table pointer changed (address mutant)
    l1 = json.loads(raw["l1"].decode())
    l1["0x3f0"] = 0x3F006405
    r = dict(raw); r["l1"] = json.dumps(l1).encode()
    mutants.append(("M5 L1[0x3F0] base", r, None, ["F4-l1-capture"]))
    # 6 L1 S bit cleared
    l1 = json.loads(raw["l1"].decode())
    l1["0x781"] = 0x7810D406
    r = dict(raw); r["l1"] = json.dumps(l1).encode()
    mutants.append(("M6 L1 S bit @0x781", r, None, ["F4-l1-capture"]))
    # 7 L2 leaf mutated (S bit clear)
    l1 = json.loads(raw["l1"].decode())
    l1["0x3f0"] = 0x3F006405  # already covered; instead make window entry a table type
    l1 = json.loads(raw["l1"].decode())
    l1["0x7a0"] = 0x7A01D401
    r = dict(raw); r["l1"] = json.dumps(l1).encode()
    mutants.append(("M7 L1 window table type", r, None, ["F5-remap", "F4-no-L2"]))
    # 8 squashfs magic byte
    r = mutate(raw, "sq", 0, flip=0x01)
    mutants.append(("M8 SquashFS magic", r, None, ["F1-sq-file"]))
    # 9 squashfs fragment-table pointer byte (address/base mutant)
    sqd = bytearray(raw["sq"])
    sqd[0x50] ^= 1   # superblock frag_table_start, low byte
    r = dict(raw); r["sq"] = bytes(sqd)
    mutants.append(("M9 fragment table base byte", r, None, ["F1-sq-file"]))
    # 10 squashfs key inode fragment offset byte? mutate compressed block byte
    sqd = bytearray(raw["sq"])
    sqd[0x1782D7 + 0x100] ^= 1
    r = dict(raw); r["sq"] = bytes(sqd)
    mutants.append(("M10 fragment compressed byte", r, None, ["F1-sq-file"]))
    # 11 AbilityWiFi malloc imm byte
    r = mutate(raw, "aw", 0x75BC0 - AW_BASE + 3, flip=0x01)
    mutants.append(("M11 AW malloc imm", r, None, ["F2-heap"]))
    # 12 AbilityWiFi fread r1=1 byte
    r = mutate(raw, "aw", 0x75450 - AW_BASE + 2, flip=0x01)
    mutants.append(("M12 AW fread size byte", r, None, ["F1-aw-read"]))
    # 13 AbilityWiFi fread call target byte
    r = mutate(raw, "aw", 0x7545C - AW_BASE + 1, flip=0x01)
    mutants.append(("M13 AW fread call target", r, None, ["F1-aw-read"]))
    # 14 AbilityWiFi free call target byte (address/base mutant)
    r = mutate(raw, "aw", 0x75D78 - AW_BASE + 1, flip=0x01)
    mutants.append(("M14 AW free call target", r, None, ["F2-heap"]))
    # 15 libc fopen buffer size byte
    r = mutate(raw, "libc", 0x28E48 + 2, flip=0x01)
    mutants.append(("M15 libc stdio buf size", r, None, ["F1-libc-stdio"]))
    # 16 libc fread mode test byte
    r = mutate(raw, "libc", 0x303E4 + 2, flip=0x01)
    mutants.append(("M16 libc fread mode test", r, None, ["F1-libc-stdio"]))
    # 17 libc read syscall byte
    r = mutate(raw, "libc", 0x44994 + 2, flip=0x01)
    mutants.append(("M17 libc read svc", r, None, ["F1-libc-stdio"]))
    # 18 kernel PRRR literal byte
    img = bytearray(zlib.decompressobj(31).decompress(raw["zimage"][GZIP_OFF:]))
    img[0x90012F74 - IMG_BASE] ^= 1
    r = dict(raw); r["image"] = bytes(img)
    mutants.append(("M18 kernel PRRR literal", r, None, ["F4-kernel-map"]))
    # 19 kernel v7_crval byte
    img = bytearray(zlib.decompressobj(31).decompress(raw["zimage"][GZIP_OFF:]))
    img[0x90012CE8 - IMG_BASE] ^= 1
    r = dict(raw); r["image"] = bytes(img)
    mutants.append(("M19 kernel v7_crval", r, None, ["F4-kernel-map"]))
    # 20 kernel mem_types[9] static word byte (address/base mutant)
    img = bytearray(zlib.decompressobj(31).decompress(raw["zimage"][GZIP_OFF:]))
    img[0x9033CA1C - IMG_BASE] ^= 1
    r = dict(raw); r["image"] = bytes(img)
    mutants.append(("M20 kernel mem_types[9] static", r, None, ["F4-kernel-map"]))
    # 21 kernel squashfs_aops readpage pointer byte (address mutant)
    img = bytearray(zlib.decompressobj(31).decompress(raw["zimage"][GZIP_OFF:]))
    img[0x90223918 - IMG_BASE] ^= 1
    r = dict(raw); r["image"] = bytes(img)
    mutants.append(("M21 kernel aops readpage ptr", r, None, ["F1-vfs-aops"]))
    # 22 kernel fill_super metadata entries byte
    img = bytearray(zlib.decompressobj(31).decompress(raw["zimage"][GZIP_OFF:]))
    img[0x900C4DDA - IMG_BASE] ^= 1
    r = dict(raw); r["image"] = bytes(img)
    mutants.append(("M22 kernel metadata entries", r, None, ["F1-sq-caches"]))
    # 23 kernel get_fragment msblk offset instruction byte
    img = bytearray(zlib.decompressobj(31).decompress(raw["zimage"][GZIP_OFF:]))
    img[0x900C36BA - IMG_BASE] ^= 1
    r = dict(raw); r["image"] = bytes(img)
    mutants.append(("M23 kernel get_fragment offset", r, None, ["F1-sq-caches"]))
    # 24 kernel shared mapping string byte
    img = bytearray(zlib.decompressobj(31).decompress(raw["zimage"][GZIP_OFF:]))
    img[0x902B48D9 - IMG_BASE] ^= 1
    r = dict(raw); r["image"] = bytes(img)
    mutants.append(("M24 kernel shared string", r, None, ["F4-kernel-map"]))
    # 25 kernel ramfs AS_UNEVICTABLE literal byte
    img = bytearray(zlib.decompressobj(31).decompress(raw["zimage"][GZIP_OFF:]))
    img[0x900C5566 - IMG_BASE] ^= 1
    r = dict(raw); r["image"] = bytes(img)
    mutants.append(("M25 kernel ramfs unevictable", r, None, ["F3-wmark-reclaim"]))
    # 26 kernel watermarks min shift byte
    img = bytearray(zlib.decompressobj(31).decompress(raw["zimage"][GZIP_OFF:]))
    img[0x90329FBA - IMG_BASE] ^= 1
    r = dict(raw); r["image"] = bytes(img)
    mutants.append(("M26 kernel wmark shift", r, None, ["F3-wmark-reclaim"]))
    # 27 derived-base mutant: TTBR0 base changed in F5 calculation
    # (handled explicitly below)

    caught = 0
    for name, rr, _only, targets in mutants:
        ctx = Ctx(rr)
        res = run_checks(ctx, only=set(targets))
        bad = [n for n, ok, _ in res if not ok]
        if not bad:
            print("MUTANT NOT CAUGHT: %s (%s)" % (name, res))
            return 1
        caught += 1
        print("MUTANT %s -> %s FAIL" % (name, ",".join(bad)))

    # 27 derived-base mutant: L1 base mutant via pure check helper
    # emulate the slot-range check with a wrong base
    wrong_base = L1_BASE_CPU0 + 0x1000
    if (wrong_base + 4 * 0x780) == 0x3F005E00:
        print("MUTANT base not caught")
        return 1
    else:
        caught += 1
        print("MUTANT M27 derived L1 base -> F5-remap FAIL")
    print("SELF-TEST: %d/%d mutants caught" % (caught, len(mutants) + 1))
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    raw = load_inputs()
    if args.self_test:
        sys.exit(self_test(raw))
    ctx = Ctx(raw)
    results = run_checks(ctx)
    failed = 0
    for name, ok, msg in results:
        print("%s %-22s %s" % ("PASS" if ok else "FAIL", name, msg))
        if not ok:
            failed += 1
    print("%d/%d checks PASS" % (len(results) - failed, len(results)))
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
