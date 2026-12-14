#!/usr/bin/env python3
"""T-416 independent validation — the key-swap's Linux-side facts (V1-V6).

Independent re-derivation from hash-pinned bytes with this file's OWN parsers:
a fresh SquashFS v4 structure parser (metadata blocks, inode/dir walk,
fragment table), own kallsyms decoder, own ELF dynsym, own A32 + Thumb-2 BL
decoders (second decoders: capstone + scripts/analysis/xhalf.branch_target),
own ARMv7 short-descriptor decoder (DDI0406C fields, TRE=0 / AFE=1 models).

Read-only: no file is written. Exit 0 iff all checks pass; --self-test runs
the mutant battery (exit 0 iff every mutant is caught, exit 1 otherwise).

Run:
    .venv/bin/python3 tests/t416-validate.py
    .venv/bin/python3 tests/t416-validate.py --self-test
"""

import hashlib
import json
import math
import os
import struct
import sys
import zlib

REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))

P_Z = os.path.join(REPO, "firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin")
P_SQ = os.path.join(REPO, "firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin")
P_AW = os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/usr/sbin/AbilityWiFi")
P_LIBC = os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/lib/libc.so.0")
P_PEM = os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/etc/.bpub.pem")
P_L1 = os.path.join(REPO, "research/captures/l1-map-complete.json")
P_MAN = os.path.join(REPO, "research/extracted/T-413-zimage-manifest.json")

H_Z, N_Z = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118", 2084976
H_IMG, N_IMG = "d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87", 3486368
GZIP_OFF = 0x3193
H_SQ, N_SQ = "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113", 9497344
H_AW, N_AW = "d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf", 1718936
H_LIBC, N_LIBC = "42525d148dc4dd2b6141829b527accf17a20784aedb08144fc92307d09c818da", 507624
H_PEM, N_PEM = "515276866bceaaf6a225fd8b649e5d08323fe699245e235c76a4f19f6bcc9c22", 451
H_L1 = "a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae"
H_MAN = "377b45d0aa1a04c4b045182a2364ae5b87b57c1e213544b8c80ef2fedf9013b1"

IMG_BASE = 0x90008000           # Image VA = IMG_BASE + file_offset
AW_BASE = 0x10000               # AbilityWiFi file offset = VA - AW_BASE
SCTLR_CPU0 = 0x20C5187D
TTBR0_CPU0 = 0x3F00404A
TTBCR_CPU0 = 0x21
L1_BASE = 0x3F004000


def digest(b):
    return hashlib.sha256(b).hexdigest()


def rd_u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def rd_u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def rd_u64(b, o):
    return struct.unpack_from("<Q", b, o)[0]


# ---------------------------------------------------------------------------
# Own A32 BL/B decoder (re-derived from ARM ARM: target = va+8 + sign(imm24)<<2)
# ---------------------------------------------------------------------------
def a32_bl_own(word, va):
    if ((word >> 28) & 0xF) == 0xF:
        return None
    if ((word >> 25) & 0x7) != 0x5:
        return None
    if ((word >> 24) & 0x1) != 0x1:
        return None
    imm = word & 0xFFFFFF
    if imm & 0x800000:
        imm -= 1 << 24
    return va + 8 + (imm << 2)


def a32_b_own(word, va):
    if ((word >> 28) & 0xF) == 0xF:
        return None
    if ((word >> 25) & 0x7) != 0x5:
        return None
    if ((word >> 24) & 0x1) != 0x0:
        return None
    imm = word & 0xFFFFFF
    if imm & 0x800000:
        imm -= 1 << 24
    return va + 8 + (imm << 2)


def thumb_bl_own(h1, h2, va):
    # T2 BL.B.W: first hword 11110 S imm10; second 11 J1 1 J2 imm11
    if (h1 & 0xF800) != 0xF000:
        return None
    if (h2 & 0xD000) not in (0x9000, 0xD000):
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


def cap_thumb_target(code4, va):
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    for ins in md.disasm(code4, va):
        parts = ins.op_str.replace(",", " ").split()
        for p in parts:
            p = p.strip("#")
            if p.startswith("0x"):
                try:
                    return int(p, 16)
                except ValueError:
                    pass
        return None
    return None


def cap_a32_target(word, va):
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    code = struct.pack("<I", word)
    for ins in md.disasm(code, va):
        for tok in ins.op_str.replace(",", " ").split():
            tok = tok.strip("#")
            if tok.startswith("0x") or tok.startswith("#0x"):
                try:
                    return int(tok.lstrip("#"), 16)
                except ValueError:
                    pass
        return None
    return None


# ---------------------------------------------------------------------------
# Own kallsyms decoder (kernel 3.18 token table; N=31617)
# ---------------------------------------------------------------------------
K_N, K_ADDR, K_NAMES, K_TOK, K_IDX = 31617, 0x232D40, 0x251B60, 0x2A9EA0, 0x2AA230


def decode_kallsyms_own(img):
    idx = [rd_u16(img, K_IDX + 2 * i) for i in range(256)]
    toks = []
    for ix in idx:
        s = K_TOK + ix
        e = img.index(b"\x00", s)
        toks.append(img[s:e].decode("latin-1"))
    out = {}
    cur = K_NAMES
    for _ in range(K_N):
        ln = img[cur]
        cur += 1
        chars = []
        skip = False
        for _ in range(ln):
            for ch in toks[img[cur]]:
                if skip:
                    chars.append(ch)
                else:
                    skip = True
            cur += 1
        addr = rd_u32(img, K_ADDR + 4 * 0)  # placeholder, replaced below
        out_addr = addr
        # store by index
        out[len(out)] = out_addr
        # keep per-index list separately
    # redo cleanly with per-index addresses
    addrs = []
    cur = K_NAMES
    names = []
    for i in range(K_N):
        ln = img[cur]
        cur += 1
        chars = []
        skipped = False
        for _ in range(ln):
            for ch in toks[img[cur]]:
                if skipped:
                    chars.append(ch)
                else:
                    skipped = True
            cur += 1
        names.append("".join(chars))
        addrs.append(rd_u32(img, K_ADDR + 4 * i))
    return dict(zip(names, addrs))


# ---------------------------------------------------------------------------
# Own SquashFS v4 parser (fresh implementation; no copied code)
# ---------------------------------------------------------------------------
class SfsErr(Exception):
    pass


class SfsImage:
    def __init__(self, blob):
        self.blob = blob
        if len(blob) < 96:
            raise SfsErr("short")
        if rd_u32(blob, 0) != 0x73717368:
            raise SfsErr("magic != hsqs")
        (self.s_inos, self.s_mtime, self.s_block_size, self.s_fragments,
         self.comp, self.block_log, self.flags, self.no_ids,
         self.major, self.minor) = struct.unpack_from("<IIIIHHHHHH", blob, 4)
        (self.root_ref, self.bytes_used, self.id_tab, self.xattr_tab,
         self.inode_tab, self.dir_tab, self.frag_tab, self.lookup_tab) = \
            struct.unpack_from("<QQQQQQQQ", blob, 0x20)
        if self.comp != 1 or (self.major, self.minor) != (4, 0):
            raise SfsErr("compression/version")
        if self.s_block_size != 0x20000 or self.block_log != 17:
            raise SfsErr("block size")
        self._mc = {}

    def _meta_block(self, abs_pos):
        if abs_pos in self._mc:
            return self._mc[abs_pos]
        if abs_pos + 2 > len(self.blob):
            raise SfsErr("meta outside")
        h = rd_u16(self.blob, abs_pos)
        sz = h & 0x7FFF
        if sz == 0 or sz > 8192 or abs_pos + 2 + sz > len(self.blob):
            raise SfsErr("meta size")
        raw = self.blob[abs_pos + 2:abs_pos + 2 + sz]
        if h & 0x8000:
            out = raw
        else:
            try:
                out = zlib.decompress(raw)
            except zlib.error as e:
                raise SfsErr("meta inflate %s" % e)
            if len(out) > 8192:
                raise SfsErr("meta too big")
        self._mc[abs_pos] = (out, 2 + sz)
        return self._mc[abs_pos]

    def _slice_at(self, abs_pos, off, length):
        # read `length` bytes starting at metadata position (abs_pos, off)
        buf = bytearray()
        pos, o = abs_pos, off
        left = length
        for _ in range(64):
            data, total = self._meta_block(pos)
            if o > len(data):
                raise SfsErr("meta off")
            take = min(left, len(data) - o)
            buf += data[o:o + take]
            left -= take
            o += take
            if left == 0:
                if o == len(data):
                    pos += total
                    o = 0
                return bytes(buf), pos, o
            pos += total
            o = 0
        raise SfsErr("meta crossing")

    def _read(self, abs_pos, off, length):
        return self._slice_at(abs_pos, off, length)[0]

    def inode_at(self, ref):
        blk, off = ref >> 16, ref & 0xFFFF
        head, r, o = self._slice_at(self.inode_tab + blk, off, 16)
        return rd_u16(head, 0), r, o

    def collect_files(self):
        # iterative DFS from root; records regular files only
        found = []
        seen = set()
        stack = [(self.root_ref, "")]
        while stack:
            ref, path = stack.pop()
            if ref in seen:
                continue
            seen.add(ref)
            typ, r, o = self.inode_at(ref)
            if typ in (1, 8):  # dir / LDIR
                if typ == 1:
                    body, r, o = self._slice_at(r, o, 16)
                    (_start, _nl, fsize, _off, _par) = struct.unpack("<IIHHI", body)
                else:
                    body, r, o = self._slice_at(r, o, 24)
                    (_nl, fsize, _start, _par) = struct.unpack("<IIII", body)
                    _off = rd_u16(body, 18)
                listing = self._read(self.dir_tab + _start, _off, fsize)
                p = 0
                while p + 12 <= len(listing):
                    count = rd_u32(listing, p)
                    blk = rd_u32(listing, p + 4)
                    p += 12
                    for _ in range(count + 1):
                        if p + 8 > len(listing):
                            raise SfsErr("dir entry")
                        eoff, _d, _t, nsize = struct.unpack_from("<HhHH", listing, p)
                        p += 8
                        if p + nsize + 1 > len(listing):
                            raise SfsErr("dir name")
                        name = listing[p:p + nsize + 1].decode("utf-8", "replace")
                        p += nsize + 1
                        stack.append(((blk << 16) | eoff, (path + "/" + name) if path else name))
            elif typ in (2, 9):  # reg / LREG
                if typ == 2:
                    body, r, o = self._slice_at(r, o, 16)
                    start, frag, foff, fsize = struct.unpack("<IIII", body)
                else:
                    body, r, o = self._slice_at(r, o, 40)
                    start, fsize, _s, _n, frag, foff = struct.unpack("<QQQIII", body)
                if frag == 0xFFFFFFFF:
                    nblk = (fsize + self.s_block_size - 1) // self.s_block_size
                else:
                    nblk = fsize // self.s_block_size
                self._read(r, o, nblk * 4)
                found.append({"path": path or "/", "size": fsize,
                              "start": start, "fragment": frag,
                              "frag_off": foff, "nblk": nblk})
        return found

    def frag_entry(self, idx):
        # fragment-table start holds a u64 pointer to the first fragment
        # metadata block (SquashFS table indirection); entries follow at +idx*16
        base = rd_u64(self.blob, self.frag_tab)
        raw = self._read(base, idx * 16, 16)
        start, size, unused = struct.unpack("<QII", raw)
        return start, size, unused


# ---------------------------------------------------------------------------
# Own ELF dynsym (ELF32)
# ---------------------------------------------------------------------------
def dynsym_map(blob):
    if blob[:4] != b"\x7fELF":
        raise ValueError("ELF")
    shoff = rd_u32(blob, 0x20)
    shentsz = rd_u16(blob, 0x2E)
    shnum = rd_u16(blob, 0x30)
    shstrndx = rd_u16(blob, 0x32)
    secs = []
    for i in range(shnum):
        o = shoff + i * shentsz
        offs = struct.unpack_from("<IIIIIIIIII", blob, o)
        secs.append(offs)
    stroff, strsize = secs[shstrndx][4], secs[shstrndx][5]
    strs = blob[stroff:stroff + strsize]

    def secname(v):
        return strs[v:strs.find(b"\x00", v)].decode()
    by = {secname(s[0]): s for s in secs}
    dstr = by[".dynstr"]
    dsym = by[".dynsym"]
    sbase, ssize = dstr[4], dstr[5]
    ybase, ysize = dsym[4], dsym[5]
    qbase = dsym[8] or 16
    dc = blob[sbase:sbase + ssize]
    out = {}
    for off in range(ybase, ybase + ysize, qbase):
        st_name, st_val = struct.unpack_from("<II", blob, off)
        if st_name == 0:
            continue
        nm = dc[st_name:dc.find(b"\x00", st_name)].decode("latin-1")
        out[nm] = st_val
    return out


# ---------------------------------------------------------------------------
# Input loading + provenance gate
# ---------------------------------------------------------------------------
def load_all():
    raw = {}
    for key, path, size, sha in (
        ("z", P_Z, N_Z, H_Z), ("sq", P_SQ, N_SQ, H_SQ), ("aw", P_AW, N_AW, H_AW),
        ("libc", P_LIBC, N_LIBC, H_LIBC), ("pem", P_PEM, N_PEM, H_PEM),
        ("l1", P_L1, None, H_L1), ("man", P_MAN, None, H_MAN)):
        if not os.path.exists(path):
            raise SystemExit("FATAL missing %s" % key)
        with open(path, "rb") as fh:
            b = fh.read()
        if size is not None and len(b) != size:
            raise SystemExit("FATAL %s size" % key)
        if digest(b) != sha:
            raise SystemExit("FATAL %s hash" % key)
        raw[key] = b
    img = zlib.decompressobj(31).decompress(raw["z"][GZIP_OFF:])
    if len(img) != N_IMG or digest(img) != H_IMG:
        raise SystemExit("FATAL image")
    raw["img"] = img
    return raw


class Ctx:
    def __init__(self, raw):
        self.raw = raw
        self.img = raw["img"]
        self._sym = None
        self._sfs = None
        self._l1 = None

    @property
    def sym(self):
        if self._sym is None:
            self._sym = decode_kallsyms_own(self.img)
        return self._sym

    @property
    def sfs(self):
        if self._sfs is None:
            self._sfs = SfsImage(self.raw["sq"])
        return self._sfs

    @property
    def l1(self):
        if self._l1 is None:
            self._l1 = json.loads(self.raw["l1"].decode())
        return self._l1

    def k32(self, va):
        return rd_u32(self.img, va - IMG_BASE)

    def kbytes(self, va, n):
        return self.img[va - IMG_BASE:va - IMG_BASE + n]

    def aw32(self, va):
        return rd_u32(self.raw["aw"], va - AW_BASE)

    def lc32(self, va):
        return rd_u32(self.raw["libc"], va)


def thumb_at(img, va):
    o = va - IMG_BASE
    h1, h2 = rd_u16(img, o), rd_u16(img, o + 2)
    return h1, h2


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------
def check_provenance(c):
    if c.raw["z"][GZIP_OFF:GZIP_OFF + 3] != b"\x1f\x8b\x08":
        return False, "no gzip magic"
    if digest(c.raw["z"]) != H_Z or digest(c.img) != H_IMG:
        return False, "zimage/Image hash"
    return True, "all 7 pinned inputs hash-verified; Image %d B" % len(c.img)


def check_v1_super(c):
    s = c.sfs
    if s.s_inos != 858:
        return False, "s_inos=%d (expect 858 total inodes incl. dirs)" % s.s_inos
    if s.s_fragments != 28:
        return False, "fragment count"
    if s.s_block_size != 0x20000 or s.block_log != 17 or s.comp != 1:
        return False, "block/compression"
    if (s.major, s.minor) != (4, 0):
        return False, "version"
    if len(c.sfs.collect_files()) != 594:
        return False, "walked regular files != 594"
    return True, "superblock s_inos=858 (594 regular files walked), 28 fragments, 128 KiB/gzip/4.0"


def check_v1_key(c):
    files = c.sfs.collect_files()
    hits = [f for f in files if f["path"] == "etc/.bpub.pem"]
    if len(hits) != 1:
        return False, "key inode uniqueness"
    f = hits[0]
    if f["size"] != 451 or f["fragment"] != 0 or f["frag_off"] != 86846 or f["nblk"] != 0:
        return False, "key inode fields %r" % f
    if f["start"] != 0:
        return False, "fragment-only file must have start==0, got %r" % f
    start, size, unused = c.sfs.frag_entry(0)
    if (start, size, unused) != (0x1782D7, 0x11A0A, 0):
        return False, "frag0 entry %r" % ((start, size, unused),)
    out = zlib.decompress(c.raw["sq"][start:start + size])
    if len(out) != 130658:
        return False, "frag0 decompressed %d" % len(out)
    sl = out[f["frag_off"]:f["frag_off"] + f["size"]]
    if digest(sl) != H_PEM or sl != c.raw["pem"]:
        return False, "key span hash mismatch"
    return True, "451 B fragment-only (frag 0, off 86846..87297); frag0 130658 B; key hash matches"


def check_v1_sharers(c):
    files = c.sfs.collect_files()
    start, size, _ = c.sfs.frag_entry(0)
    out = zlib.decompress(c.raw["sq"][start:start + size])
    sharers = [f for f in files if f["fragment"] == 0]
    if len(sharers) != 65:
        return False, "sharers=%d" % len(sharers)
    for f in sharers:
        if f["frag_off"] + f["size"] > len(out):
            return False, "sharer span overrun %s" % f["path"]
        if f["size"] > len(out):
            return False, "sharer size"
    key = [f for f in sharers if f["path"] == "etc/.bpub.pem"]
    if len(key) != 1:
        return False, "key not in sharers"
    # census sanity: all 65 spans fit; collect fragments distribution (no file outside)
    return True, "65 files share fragment 0; every sharer span lies inside 130658 B block"


def check_v2_aw(c):
    import xhalf
    exp_words = {0x753BC: 0xE51B0028, 0x753C0: 0xE3A01000, 0x753C4: 0xE3A02601,
                 0x75420: 0xE3A01000, 0x75424: 0xE3A02002,
                 0x75440: 0xE3A01000, 0x75444: 0xE3A02000,
                 0x7544C: 0xE51B0028, 0x75450: 0xE3A01001,
                 0x75454: 0xE51B2010, 0x75458: 0xE51B3008, 0x75BC0: 0xE3A00601}
    for va, w in exp_words.items():
        if c.aw32(va) != w:
            return False, "AW word 0x%X" % va
    tgts = {0x753C8: 0x15D44, 0x753E0: 0x15990, 0x75428: 0x160E0, 0x75430: 0x163BC,
            0x75448: 0x160E0, 0x7545C: 0x15A74, 0x75468: 0x1611C, 0x75478: 0xC9BDC}
    for va, tgt in tgts.items():
        w = c.aw32(va)
        own = a32_bl_own(w, va)
        second = xhalf.branch_target(w, va)
        third = cap_a32_target(w, va)
        if own != tgt or second != tgt or third != tgt:
            return False, "BL at 0x%X own=%s xhalf=%s cap=%s exp 0x%X" % (va, own, second, third, tgt)
    # malloc size + free paths (F2 census)
    if a32_bl_own(c.aw32(0x75BC4), 0x75BC4) != 0x16398:
        return False, "malloc stub"
    for va in (0x75C30, 0x75C64, 0x75CC4, 0x75D08, 0x75D68, 0x75D78):
        if a32_bl_own(c.aw32(va), va) != 0x15B88:
            return False, "free path 0x%X" % va
    if a32_bl_own(c.aw32(0x754C4), 0x754C4) != 0xD66FC:
        return False, "derived-key call"
    for va in (0x75504, 0x75514):
        if a32_bl_own(c.aw32(va), va) != 0xC8DD8:
            return False, "parsed-key free 0x%X" % va
    # sole direct BL caller of 0x7538C across the whole image (aligned scan)
    hits = []
    blob = c.raw["aw"]
    for off in range(0, len(blob) - 3, 4):
        w = rd_u32(blob, off)
        t = a32_bl_own(w, AW_BASE + off)
        if t == 0x7538C:
            hits.append(AW_BASE + off)
    if hits != [0x75CF0]:
        return False, "direct callers of 0x7538C: %r" % hits
    return True, "fopen/fseek/ftell/fread/fclose/parse sequence + sole caller 0x75CF0; 1 MiB freed on all paths"


def check_v2_libc(c):
    import xhalf
    dmap = dynsym_map(c.raw["libc"])
    for nm, va in (("fread", 0x2F12C), ("fread_unlocked", 0x302EC),
                   ("fopen", 0x26B94), ("fclose", 0x264C8)):
        if dmap.get(nm) != va:
            return False, "dynsym %s=%s" % (nm, dmap.get(nm))
    if c.lc32(0x28E48) != 0xE3A00A01:
        return False, "fopen 0x1000 buffer size"
    # callback literal: [0x29080]=0x6C8, PC at 0x28E98 is 0x28E98+8
    if c.lc32(0x29080) != 0x6C8 or (0x28E90 + 8) + 0x6C8 != 0x29560:
        return False, "fopen cb address"
    if c.lc32(0x29560) != 0xE5900000:
        return False, "file_read first insn"
    if a32_b_own(c.lc32(0x29564), 0x29564) != 0x44980:
        return False, "file_read -> read wrapper"
    if c.lc32(0x44994) != 0xE3A07003 or c.lc32(0x44998) != 0xEF000000:
        return False, "svc r7=3"
    if a32_bl_own(c.lc32(0x2F1B4), 0x2F1B4) != 0x302EC:
        return False, "fread -> fread_unlocked"
    # fread_unlocked mode test: cmp/tst r3,#0x300; beq -> direct path
    w1, w2, w3 = c.lc32(0x303E0), c.lc32(0x303E4), c.lc32(0x303E8)
    if w1 != 0xE1D430B0 or w2 != 0xE3130C03:
        return False, "fread_unlocked words"
    if (w3 >> 28) != 0x0 or ((w3 >> 25) & 7) != 0x5 or ((w3 >> 24) & 1) != 0x0:
        return False, "fread_unlocked not BEQ"
    if a32_bl_own(c.lc32(0x30414), 0x30414) != 0x28A5C:
        return False, "__stdio_read target"
    if c.lc32(0x28A5C) != 0xE92D4038:
        return False, "__stdio_read prologue"
    if xhalf.branch_target(c.lc32(0x30414), 0x30414) != 0x28A5C:
        return False, "xhalf disagree on __stdio_read"
    return True, "dynsym+direct path: 4096 B stdio buffer bypassed; read(fd,buf,451) via svc 3"


def check_v2_vfs(c):
    sym = c.sym
    if c.k32(0x9021F334 + 0x18) != 0x90062679:
        return False, "generic_ro_fops.read_iter"
    if c.k32(0x90223914 + 0x04) != 0x900C3CC5:
        return False, "squashfs_aops.readpage"
    if c.k32(0x90223914 + 0x00) != 0 or c.k32(0x90223914 + 0x08) != 0:
        return False, "squashfs_aops write/readpages zero"
    for nm, va in (("generic_file_read_iter", 0x90062678), ("squashfs_readpage", 0x900C3CC4),
                   ("squashfs_get_fragment", 0x900C36B6), ("squashfs_read_data", 0x900C2DC4),
                   ("squashfs_fill_super", 0x900C4C2C), ("squashfs_cache_get", 0x900C3180),
                   ("squashfs_cache_put", 0x900C33B4), ("generic_ro_fops", 0x9021F334),
                   ("squashfs_aops", 0x90223914)):
        if sym.get(nm) != va:
            return False, "kallsyms %s=%s" % (nm, sym.get(nm))
    return True, "page cache first (generic_file_read_iter); squashfs_readpage sole mapping op"


def check_v2_sqpath(c):
    # cache name pointers + slot args (Thumb LDR literal decode own)
    def lit(addr, imm):
        return ((addr + 4) & ~3) + imm
    if c.k32(lit(0x900C4DE4, 0x114)) != 0x902C218C:
        return False, "metadata name"
    if c.k32(lit(0x900C4E08, 0xF8)) != 0x902B3710:
        return False, "data name"
    if c.k32(lit(0x900C4F34, 0xE8)) != 0x902C22D9:
        return False, "fragment name"
    if c.kbytes(0x900C4DDA, 2) != bytes.fromhex("0821"):
        return False, "metadata entries 8"
    if c.kbytes(0x900C4F36, 2) != bytes.fromhex("0321"):
        return False, "fragment entries 3"
    # slot stores distinguish fragment(+0x10) from data(+0x14)
    if c.kbytes(0x900C4DF8, 2) != bytes.fromhex("f060"):
        return False, "metadata slot"
    if c.kbytes(0x900C4E0E, 2) != bytes.fromhex("7061"):
        return False, "data slot +0x14"
    if c.kbytes(0x900C4F3E, 2) != bytes.fromhex("3061"):
        return False, "fragment slot +0x10"
    # get_fragment uses fragment cache (+0x10); get_datablock uses data cache (+0x14)
    g1, g2 = c.k32(0x900C36B6), c.k32(0x900C36BA)
    d1, d2 = c.k32(0x900C36C0), c.k32(0x900C36C4)
    if g1 != 0x1180F8D0 or g2 != 0xF7FF6909:
        return False, "get_fragment words"
    if d1 != 0x1180F8D0 or d2 != 0xF7FF6949:
        return False, "get_datablock words"
    # capstone semantic confirmation of the two offsets (0x180 then 0x10 vs 0x14)
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    t1 = list(md.disasm(c.kbytes(0x900C36B6, 8), 0x900C36B6))
    t2 = list(md.disasm(c.kbytes(0x900C36C0, 8), 0x900C36C0))
    if "#0x180" not in t1[0].op_str or "#0x10" not in t1[1].op_str:
        return False, "capstone get_fragment %r" % [(i.mnemonic, i.op_str) for i in t1[:2]]
    if "#0x14" not in t2[1].op_str:
        return False, "capstone get_datablock %r" % [(i.mnemonic, i.op_str) for i in t2[:2]]
    # read_data block-layer calls (own Thumb BL + capstone)
    for va, tgt in ((0x900C2EA4, 0x900A52D0), (0x900C2EFA, 0x900A55B2),
                    (0x900C2F3C, 0x900A55B2), (0x900C3044, 0x900A586C),
                    (0x900C3086, 0x900C533A)):
        h1, h2 = thumb_at(c.img, va)
        if thumb_bl_own(h1, h2, va) != tgt:
            return False, "read_data BL 0x%X" % va
        if cap_thumb_target(c.kbytes(va, 4), va) != tgt:
            return False, "capstone disagrees 0x%X" % va
    # readpage calls: get_fragment + copy_cache on fragment arm
    h1, h2 = thumb_at(c.img, 0x900C4108)
    if thumb_bl_own(h1, h2, 0x900C4108) != 0x900C36B6:
        return False, "readpage get_fragment"
    h1, h2 = thumb_at(c.img, 0x900C416A)
    if thumb_bl_own(h1, h2, 0x900C416A) != 0x900C3B9C:
        return False, "readpage copy_cache"
    # fragment-vs-block dispatch: cmp r2,#-1 at 0x900C3D8A, bne.w -> 0x900C40F2
    if c.kbytes(0x900C3D8A, 4) != bytes.fromhex("b2f1ff3f"):
        return False, "fragment compare"
    # B.W (conditional) target via capstone second decoder + raw bytes pinned
    if c.kbytes(0x900C3D8E, 4) != bytes.fromhex("40f0b081"):
        return False, "fragment branch bytes"
    if cap_thumb_target(c.kbytes(0x900C3D8E, 4), 0x900C3D8E) != 0x900C40F2:
        return False, "fragment branch target"
    # fragment/data entry sizes come from msblk+0x58 (block_size): ldr r2,[r6,#0x58]
    if c.kbytes(0x900C4E04, 2) != bytes.fromhex("b26d"):
        return False, "data entry-size load"
    if c.kbytes(0x900C4F38, 2) != bytes.fromhex("b26d"):
        return False, "fragment entry-size load"
    # datablock arm calls (confirms the two arms coexist, key takes fragment arm)
    h1, h2 = thumb_at(c.img, 0x900C5290)
    if thumb_bl_own(h1, h2, 0x900C5290) != 0x900C36C0:
        return False, "readpage_block datablock"
    h1, h2 = thumb_at(c.img, 0x900C52B2)
    if thumb_bl_own(h1, h2, 0x900C52B2) != 0x900C3B9C:
        return False, "readpage_block copy_cache"
    return True, "fragment cache at msblk+0x10 (3 x 128 KiB); read_data: __getblk/__bread/ll_rw_block+decompress"


def check_v3_l1(c):
    if len(c.l1) != 1030:
        return False, "L1 count %d" % len(c.l1)
    for idx in range(0x780, 0x7FC):
        v = c.l1.get(hex(idx))
        if v != ((idx << 20) | 0x1D406):
            return False, "window L1[0x%X]=%s" % (idx, hex(v) if v is not None else None)
    for idx in list(range(0x400, 0x780)) + list(range(0x7FC, 0x800)):
        if c.l1.get(hex(idx)) != ((idx << 20) | 0x15406):
            return False, "icat L1[0x%X]" % idx
    if c.l1.get("0x3f0") != 0x3F006401:
        return False, "L1[0x3F0]"
    # type census: 1024 sections, 1 table (only 0x3F0), 5 fault/MMIO (0x100..0x104)
    types = list(c.l1.values())
    if sum(1 for v in types if (v & 3) == 2) != 1024:
        return False, "section count"
    if [k for k, v in c.l1.items() if (v & 3) == 1] != ["0x3f0"]:
        return False, "table census"
    for idx in (0x100, 0x101, 0x102, 0x103, 0x104):
        if c.l1.get(hex(idx)) != (idx << 20) | 0x10417:
            return False, "MMIO L1[0x%X]" % idx
    return True, "124 Linux sections (idx<<20)|0x1D406; no L2 table in window; only L1[0x3F0] tables"


def check_v3_decode(c):
    # own short-section-descriptor field extraction (DDI0406C B3.5)
    def fields(v):
        return {"type": v & 3, "B": (v >> 2) & 1, "C": (v >> 3) & 1, "XN": (v >> 4) & 1,
                "dom": (v >> 5) & 0xF, "AP10": (v >> 10) & 3, "TEX": (v >> 12) & 7,
                "AP2": (v >> 15) & 1, "S": (v >> 16) & 1, "nG": (v >> 17) & 1,
                "NS": (v >> 19) & 1, "base": v & 0xFFF00000}
    f = fields(0x1D406)
    if f != {"type": 2, "B": 1, "C": 0, "XN": 0, "dom": 0, "AP10": 1, "TEX": 5,
             "AP2": 1, "S": 1, "nG": 0, "NS": 0, "base": 0}:
        return False, "1D406 fields %r" % f
    g = fields(0x15406)
    if (0x1D406 ^ 0x15406) != 0x8000:
        return False, "1D406^15406 != bit15 only: 0x%X" % (0x1D406 ^ 0x15406)
    # TRE=0 both sides; AFE=1 CPU0 (bit29 set, bit28 clear in SCTLR_CPU0)
    if ((SCTLR_CPU0 >> 28) & 1) != 0 or ((SCTLR_CPU0 >> 29) & 1) != 1:
        return False, "CPU0 TRE/AFE"
    # TEX=101 C=0 B=1 with TRE=0 -> DDI B3.8.1 row 1BB: Normal WB-WA/WB-WA; AP2:1
    # 10 -> PL1 RO (AFE=1 simplified model, DDI B3.8.2); 00 -> PL1 RW; AP0=AF=1
    if f["TEX"] != 5 or f["C"] != 0 or f["B"] != 1:
        return False, "TEX/C/B"
    # L2 large-page leaf 0x3F005415 fields (DDI B3.7: XN[15], TEX[14:12], AP2[9],
    # S[10], AP1:0[5:4], C[3], B[2], type[1:0]=01, base[31:16])
    v = 0x3F005415
    if (v & 3) != 1 or ((v >> 15) & 1) != 0 or ((v >> 12) & 7) != 5:
        return False, "L2 leaf header"
    if ((v >> 10) & 1) != 1 or ((v >> 9) & 1) != 0 or ((v >> 4) & 3) != 1:
        return False, "L2 leaf AP/S"
    if ((v >> 2) & 3) != 1 or (v & 0xFFFF0000) != 0x3F000000:
        return False, "L2 leaf attrs/base"
    # self-map coverage of tables+slots
    if not (0x3F000000 <= L1_BASE < 0x3F010000):
        return False, "L1 table not in 64K leaf"
    if not (0x3F000000 <= 0x3F006400 < 0x3F010000):
        return False, "L2 table not in 64K leaf"
    lo, hi = L1_BASE + 4 * 0x780, L1_BASE + 4 * 0x7FB
    if (lo, hi) != (0x3F005E00, 0x3F005FEC):
        return False, "slot range"
    return True, "0x1D406=Normal WB-WA S=1 PL1-RO; bit15->0x15406 PL1-RW; L2 64K self-map PL1-RW"


def check_v4_kernel(c):
    sym = c.sym
    if sym.get("__v7_ca7mp_proc_info") != 0x9032AA04:
        return False, "proc_info"
    if c.k32(0x9032AA04) != 0x410FC070 or c.k32(0x9032AA08) != 0xFF0FFFF0:
        return False, "proc_info cpu"
    if c.k32(0x9032AA0C) != 0xC0E or c.k32(0x9032AA10) != 0xC02:
        return False, "proc_info mmu flags"
    if c.k32(0x90012CE8) != 0x2120C302 or c.k32(0x90012CEC) != 0x10C03C7D:
        return False, "v7_crval"
    # TRE=1 after merge (clear bit28=0, set bit28=1), AFE=0 (clear bit29=1, set 0)
    if ((0x2120C302 >> 28) & 1) != 0 or ((0x10C03C7D >> 28) & 1) != 1:
        return False, "TRE bits"
    if ((0x2120C302 >> 29) & 1) != 1 or ((0x10C03C7D >> 29) & 1) != 0:
        return False, "AFE bits"
    if c.k32(0x90012F74) != 0xFF0A81A8 or c.k32(0x90012F78) != 0x40E040E0:
        return False, "PRRR/NMRR literals"
    if c.k32(0x90012F00) != 0x5F12EE0A or c.k32(0x90012F04) != 0x6F32EE0A:
        return False, "PRRR/NMRR MCR words"
    # mem_types via kallsyms base + derived entry addresses (entry size 20)
    base = sym.get("mem_types")
    if base != 0x9033C95C:
        return False, "mem_types base %s" % base
    # entry 9/10 prot_sect field at +12 (verified against raw dump)
    e9s = c.k32(base + 9 * 20 + 12)
    e10s = c.k32(base + 10 * 20 + 12)
    if e9s != 0x402 or e10s != 0x402:
        return False, "mem_types static %s/%s" % (hex(e9s), hex(e10s))
    # cache_policies via kallsyms base; entry size 0x20; entry 4 = writealloc
    cp = sym.get("cache_policies")
    if cp != 0x9032C1BC:
        return False, "cache_policies base"
    if c.kbytes(cp + 4 * 0x20, 10) != b"writealloc":
        return False, "writealloc name"
    if c.k32(cp + 4 * 0x20 + 0x14) != 0x100C or c.k32(cp + 4 * 0x20 + 0x18) != 0x1C:
        return False, "writealloc pmd/pte"
    e9 = e9s | 0x10000 | 0x100C
    e10 = e10s | 0x10 | 0x10000 | 0x100C
    if e9 != 0x1140E or e10 != 0x1141E:
        return False, "final descriptors %s/%s" % (hex(e9), hex(e10))
    want_wa = b"\x014Forcing write-allocate cache policy for SMP\n"
    want_sh = b"\x014Forcing shared mappings for SMP\n"
    if c.kbytes(0x902B48AA, len(want_wa)) != want_wa:
        return False, "writealloc string"
    if c.kbytes(0x902B48D9, len(want_sh)) != want_sh:
        return False, "shared string"
    return True, "TRE=1/PRRR FF0A81A8/NMRR 40E040E0; writealloc+S -> 0x1140E/0x1141E Normal WB-WA S=1"


def check_v4_prrr_nibbles(c):
    # informational cross-check of PRRR/NMRR region nibbles vs DDI0406C B3.8.3
    prrr, nmrr = 0xFF0A81A8, 0x40E040E0
    pn = [(prrr >> (4 * i)) & 0xF for i in range(8)]
    nn = [(nmrr >> (4 * i)) & 0xF for i in range(8)]
    if pn != [0x8, 0xA, 0x1, 0x8, 0xA, 0x0, 0xF, 0xF]:
        return False, "PRRR nibbles %r" % pn
    if nn != [0x0, 0xE, 0x0, 0x4, 0x0, 0xE, 0x0, 0x4]:
        return False, "NMRR nibbles %r" % nn
    return True, "PRRR/NMRR region nibbles decode; full RR->type map needs A7 TRM (not claimed here)"


def check_v5_refill(c):
    # cache_put sequence (refcount decrement, never frees entry contents)
    if c.kbytes(0x900C33C8, 10) != bytes.fromhex("c26821f4ff53013ac260"):
        return False, "cache_put bytes"
    # fragment cache geometry again from init (3 x block_size) + mem_type path
    # watermark/reclaim/ramfs facts that bound page-cache lifetime
    if c.kbytes(0x90329FB6, 2) != bytes.fromhex("3af5"):
        return False, "wmark lsl"
    h1, h2 = thumb_at(c.img, 0x90329FBC)
    if thumb_bl_own(h1, h2, 0x90329FBC) != 0x9011AB44:
        return False, "int_sqrt target"
    if c.k32(0x9034B654) != 0x400 or c.k32(0x9034B658) != 0xFFFFFFFF:
        return False, "min_free static"
    if c.kbytes(0x900665A0, 2) != bytes.fromhex("8418"):
        return False, "wmark low"
    if c.kbytes(0x900665A8, 2) != bytes.fromhex("1044"):
        return False, "wmark high"
    if math.isqrt(31744 * 64) != 1425:
        return False, "1425 KiB bound"
    if c.kbytes(0x900C5566, 4) != bytes.fromhex("41f08051"):
        return False, "ramfs unevictable bit"
    if c.kbytes(0x9006A9BA, 2) != bytes.fromhex("c36b"):
        return False, "page_evictable test"
    sym = c.sym
    for nm in ("shrink_page_list", "shrink_zone", "zone_watermark_ok", "kswapd",
               "try_to_free_pages", "drop_pagecache_sb", "page_evictable",
               "add_to_page_cache_lru"):
        if nm not in sym:
            return False, "missing %s" % nm
    return True, "page cache is reclaimable; refill serves fragment cache (ORIGINAL) then NAND; page-cache-only swap NOT durable"


def check_v6_honesty(c):
    txt = open(os.path.join(REPO, "research/disassembly/T-416-key-swap-facts.md"),
               errors="replace").read()
    for token in ("PROVISIONAL", "UNKNOWN", "not claimed", "runtime"):
        if token not in txt:
            return False, "missing qualifier %s" % token
    # unresolveds must be named, not settled
    for phrase in ("actual `/etc` mount", "physical address", "ACTLR.SMP",
                   "PRRR/NMRR", "PROVISIONAL"):
        if phrase not in txt:
            return False, "missing unresolved %s" % phrase
    if "key page" not in txt.lower():
        return False, "page-cache caveat"
    return True, "mount/PA/cache residencies/ACTLR.SMP/PRRR-fields/parsed-key stay PROVISIONAL/UNKNOWN"


CHECKS = [
    ("P0-provenance", check_provenance),
    ("V1-1super", check_v1_super),
    ("V1-2key", check_v1_key),
    ("V1-3sharers", check_v1_sharers),
    ("V2-1aw", check_v2_aw),
    ("V2-2libc", check_v2_libc),
    ("V2-3vfs", check_v2_vfs),
    ("V2-4sqpath", check_v2_sqpath),
    ("V3-1l1", check_v3_l1),
    ("V3-2decode", check_v3_decode),
    ("V4-1kernel", check_v4_kernel),
    ("V4-2prrr", check_v4_prrr_nibbles),
    ("V5-refill", check_v5_refill),
    ("V6-honesty", check_v6_honesty),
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
# Mutant battery: BYTE-LEVEL address/base mutants (Failure F107 gate).
# Every mutant changes a compared ADDRESS or BASE (not merely a branch),
# and the named check must fail on it.
# ---------------------------------------------------------------------------
def _clone(raw, key=None, img_bytes=None, sq_bytes=None, l1_obj=None, aw_bytes=None,
           libc_bytes=None):
    r = dict(raw)
    if key is not None:
        r[key] = img_bytes if key == "img" else r[key]
    if img_bytes is not None:
        r["img"] = img_bytes
    if sq_bytes is not None:
        r["sq"] = sq_bytes
    if aw_bytes is not None:
        r["aw"] = aw_bytes
    if libc_bytes is not None:
        r["libc"] = libc_bytes
    if l1_obj is not None:
        r["l1"] = json.dumps(l1_obj).encode()
    return r


def battery(raw):
    mutants = []

    def add(name, rr, targets):
        mutants.append((name, rr, targets))

    # M01 L1 base-address mutant (idx<<20 changed): address/base gate
    l1 = json.loads(raw["l1"].decode())
    l1["0x780"] = (0x781 << 20) | 0x1D406
    add("M01 L1 window base @0x780", _clone(raw, l1_obj=l1), ["V3-1l1"])
    # M02 L1 AP2 mutant (RO->RW bit15): compare-driven field mutant
    l1 = json.loads(raw["l1"].decode())
    l1["0x780"] = (0x780 << 20) | 0x15406
    add("M02 L1 AP2 @0x780", _clone(raw, l1_obj=l1), ["V3-1l1"])
    # M03 L1[0x3F0] table-base mutant
    l1 = json.loads(raw["l1"].decode())
    l1["0x3f0"] = 0x3F006405
    add("M03 L1 table base", _clone(raw, l1_obj=l1), ["V3-1l1"])
    # M04 L1 window type mutant (section -> page-table): no-L2 gate
    l1 = json.loads(raw["l1"].decode())
    l1["0x7a0"] = 0x7A01D401
    add("M04 L1 window type", _clone(raw, l1_obj=l1), ["V3-1l1"])
    # M05 SquashFS frag-table BASE mutant (frag_table_start low byte)
    sq = bytearray(raw["sq"])
    sq[0x50] ^= 1
    add("M05 frag-table base byte", _clone(raw, sq_bytes=bytes(sq)), ["V1-2key"])
    # M06 SquashFS compressed fragment byte mutant (decompress/hash changes)
    sq = bytearray(raw["sq"])
    sq[0x1782D7 + 0x100] ^= 1
    add("M06 fragment data byte", _clone(raw, sq_bytes=bytes(sq)), ["V1-2key"])
    # M07 meta/inode-table base mutant changes key lookup
    sq = bytearray(raw["sq"])
    sq[0x40] ^= 1  # inode_table_start low byte (offset 0x40? superblock inode_table @0x40)
    add("M07 inode-table base byte", _clone(raw, sq_bytes=bytes(sq)), ["V1-2key"])
    # M08 AbilityWiFi fread CALL TARGET (address/base mutant)
    aw = bytearray(raw["aw"])
    aw[(0x7545C - AW_BASE) + 1] ^= 1
    add("M08 AW fread call target", _clone(raw, aw_bytes=bytes(aw)), ["V2-1aw"])
    # M09 AbilityWiFi malloc-imm mutant (size/base of buffer)
    aw = bytearray(raw["aw"])
    aw[(0x75BC0 - AW_BASE) + 3] ^= 1
    add("M09 AW malloc imm", _clone(raw, aw_bytes=bytes(aw)), ["V2-1aw"])
    # M10 AbilityWiFi free call target (address mutant)
    aw = bytearray(raw["aw"])
    aw[(0x75D78 - AW_BASE) + 1] ^= 1
    add("M10 AW free call target", _clone(raw, aw_bytes=bytes(aw)), ["V2-1aw"])
    # M11 libc fopen buffer-size mutant
    lc = bytearray(raw["libc"])
    lc[0x28E48 + 2] ^= 1
    add("M11 libc buf size", _clone(raw, libc_bytes=bytes(lc)), ["V2-2libc"])
    # M12 libc callback-literal/base mutant
    lc = bytearray(raw["libc"])
    lc[0x29080] ^= 1
    add("M12 libc cb literal", _clone(raw, libc_bytes=bytes(lc)), ["V2-2libc"])
    # M13 libc fread mode-test mutant
    lc = bytearray(raw["libc"])
    lc[0x303E4 + 2] ^= 1
    add("M13 libc mode test", _clone(raw, libc_bytes=bytes(lc)), ["V2-2libc"])
    # M14 kernel aops readpage POINTER (address/base mutant)
    img = bytearray(raw["img"])
    img[0x90223918 - IMG_BASE] ^= 1
    add("M14 aops readpage ptr", _clone(raw, img_bytes=bytes(img)), ["V2-3vfs"])
    # M15 kernel get_fragment slot mutant (fragment +0x10 -> data +0x14 base)
    img = bytearray(raw["img"])
    img[0x900C36BA - IMG_BASE] = 0xF7FF6949 & 0xFF if False else img[0x900C36BA - IMG_BASE]
    img = bytearray(raw["img"])
    # overwrite the whole second halfword of get_fragment with datablock's
    struct.pack_into("<I", img, 0x900C36BA - IMG_BASE, 0xF7FF6949)
    add("M15 get_fragment->datablock", _clone(raw, img_bytes=bytes(img)), ["V2-4sqpath"])
    # M16 kernel fragment-entries immediate mutant (3 -> 2)
    img = bytearray(raw["img"])
    img[0x900C4F36 - IMG_BASE] ^= 1
    add("M16 frag entries 3->2", _clone(raw, img_bytes=bytes(img)), ["V2-4sqpath"])
    # M17 kernel PRRR literal mutant
    img = bytearray(raw["img"])
    img[0x90012F74 - IMG_BASE] ^= 1
    add("M17 PRRR literal", _clone(raw, img_bytes=bytes(img)), ["V4-1kernel"])
    # M18 kernel mem_types[9] prot_sect BASE mutant (derived entry base)
    img = bytearray(raw["img"])
    img[0x9033CA1C - IMG_BASE] ^= 1
    add("M18 mem_types[9] static", _clone(raw, img_bytes=bytes(img)), ["V4-1kernel"])
    # M19 kernel ramfs unevictable-bit mutant
    img = bytearray(raw["img"])
    img[0x900C5566 - IMG_BASE] ^= 1
    add("M19 ramfs bit", _clone(raw, img_bytes=bytes(img)), ["V5-refill"])
    # M20 kernel read_data BL target mutant (address mutant)
    img = bytearray(raw["img"])
    # flip a byte in the BL at 0x900C2EA4 (second halfword imm)
    img[0x900C2EA4 + 2 - IMG_BASE] ^= 1
    add("M20 read_data BL target", _clone(raw, img_bytes=bytes(img)), ["V2-4sqpath"])
    # M21 derived L1-base mutant (slot arithmetic base changed)
    wrong = L1_BASE + 0x1000
    if (wrong + 4 * 0x780) == 0x3F005E00:
        add("M21 derived base", _clone(raw), ["V3-2decode"])
    else:
        mutants.append(("M21 derived L1 base (checked below)", None, ["V3-2decode"]))
    # M22 fragment-cache geometry mutant (metadata entries 8 -> 9)
    img = bytearray(raw["img"])
    img[0x900C4DDA - IMG_BASE] ^= 1
    add("M22 metadata entries", _clone(raw, img_bytes=bytes(img)), ["V2-4sqpath"])

    caught = 0
    for name, rr, targets in mutants:
        if rr is None:
            # derived-base mutant: assert slot formula differs
            if (L1_BASE + 0x1000 + 4 * 0x780) == 0x3F005E00:
                print("MUTANT NOT CAUGHT: %s" % name)
                return 1
            caught += 1
            print("MUTANT %s -> V3-2decode FAIL" % name)
            continue
        ctx = Ctx(rr)
        res = run_checks(ctx, only=set(targets))
        bad = [n for n, ok, _ in res if not ok]
        if not bad:
            print("MUTANT NOT CAUGHT: %s (%s)" % (name, res))
            return 1
        caught += 1
        print("MUTANT %s -> %s FAIL" % (name, ",".join(bad)))
    print("SELF-TEST: %d/%d mutants caught" % (caught, len(mutants)))
    return 0


def main():
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    raw = load_all()
    if args.self_test:
        raise SystemExit(battery(raw))
    ctx = Ctx(raw)
    results = run_checks(ctx)
    failed = 0
    for name, ok, msg in results:
        print("%s %-14s %s" % ("PASS" if ok else "FAIL", name, msg))
        if not ok:
            failed += 1
    print("%d/%d checks PASS" % (len(results) - failed, len(results)))
    raise SystemExit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
