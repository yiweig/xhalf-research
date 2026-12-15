#!/usr/bin/env python3
"""T-429 — the two-chunk structure, read path, eviction, swap targets, failure tail.

Offline, read-only, Tier 0.  Re-derives (does not trust T-413/T-416 prose):
  S1  /etc/.bpub.pem is a 451-byte fragment-only SquashFS file
      (fragment=0, frag_off=86846=0x1533E, nblk=0), byte-identical to
      fragment-0[86846:87297] in a 130,658-byte decompressed block shared by
      65 files; its first 27 bytes are the 26-byte PEM header + newline and
      the base64 body begins at offset 27 (0x1B).  The DER (294 B) is NOT in
      the PEM text.
  S2  The live sweep log (t427, committed) has exactly 62 rounds, count==0 on
      60, count==2 with sentinel "001b" at R40 (0x7CE00000) and "3e59" at R60
      (0x7F600000).  The driver's "sentinel" is the low byte of each hit PA
      (hits stored as u32 PAs; driver truncates to h & 0xFF).  The low-byte
      arithmetic identifies R40 = the page-cache page (file offset 0) and
      R60 = fragment-0 offset 0x1533E (page 21, 0x33E).
  S3  AbilityWiFi key load: 0x7538C opens /etc/.bpub.pem "r" (fopen is the
      PLT entry 0x15F24; 0x15990 is printf — T-416 mislabel corrected), freads
      the file into the 1 MiB buffer, calls BIO_new_mem_buf (0xC9BDC, dynsym
      export) then 0xD66FC (PEM_read_bio_PUBKEY shape: label "PUBLIC KEY",
      d2i callback, decoded buffer freed by 0xDC1AC at 0xD68C0).
  S4  Kernel: generic_ro_fops.read_iter = generic_file_read_iter; page cache
      first (pagecache_get_page/page_cache_sync_readahead/copy_page_to_iter),
      squashfs_aops.readpage = squashfs_readpage; fragment branch (cmp r2,#-1;
      bne.w 0x900C40F2) -> squashfs_get_fragment (msblk+0x10) ->
      squashfs_copy_cache.  squashfs_fill_super creates the fragment cache
      with 3 entries x block_size 0x20000 stored at msblk+0x10.  The cache
      stores each 128 KiB block as 32 separate 4 KiB page buffers (entry+0x30
      pointer array; entry+0x08 length; copy helper uses page index>>12 and
      offset&0xFFF), NOT one contiguous 128 KiB buffer.  The key span
      (86846..87297) lies inside page 21 at 0x33E..0x501 of one 4 KiB buffer.
  S5  APP failure tail: verify wrapper returns 0 only when the 0xFC000200
      payload arg1 == 0; on nonzero it returns 1; FUN_405AE02C returns 1 (not
      2) on verify failure; the UI handler 0x4048A2F0 requires result==2 and
      branches to the fail branch 0x4048A538, which formats "Check FW file
      FAILED" / "Please turn OFF camera" and returns without calling the
      post-confirm flash entry 0x405AEDAC (only called in the 0xF000000F
      branch at 0x4048A64C).

Run:
    .venv/bin/python3 scripts/disassembly/t429_two_chunk_structure.py
    .venv/bin/python3 scripts/disassembly/t429_two_chunk_structure.py --self-test
"""
import argparse
import base64
import hashlib
import json
import os
import re
import struct
import sys
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))
import xhalf  # noqa: E402

# ---------------------------------------------------------------------------
# Pinned inputs
# ---------------------------------------------------------------------------
P_ZIMAGE = os.path.join(REPO, "firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin")
P_SQ = os.path.join(REPO, "firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin")
P_AW = os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/usr/sbin/AbilityWiFi")
P_LIBC = os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/lib/libc.so.0")
P_PEM = os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/etc/.bpub.pem")
P_LOG = os.path.join(REPO, "research/sessions/logs/t427-sweep-2026-12-15.log")
P_SWEEP_S = os.path.join(REPO, "scripts/patches/t424_sweep.s")
P_BUILD = os.path.join(REPO, "scripts/patches/t424_build.py")
P_DRIVER = os.path.join(REPO, "scripts/patches/t424_session_driver.py")

SHA_ZIMAGE = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
SIZE_ZIMAGE = 2084976
GZIP_OFF = 0x3193
SHA_IMAGE = "d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87"
SIZE_IMAGE = 3486368
IMG_BASE = 0x90008000
AW_BASE = 0x10000
SHA_SQ = "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"
SIZE_SQ = 9497344
SHA_AW = "d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf"
SIZE_AW = 1718936
SHA_LIBC = "42525d148dc4dd2b6141829b527accf17a20784aedb08144fc92307d09c818da"
SIZE_LIBC = 507624
SHA_PEM = "515276866bceaaf6a225fd8b649e5d08323fe699245e235c76a4f19f6bcc9c22"
SIZE_PEM = 451
SHA_LOG = "98af6e5a8aa1e346deb865db9c1eb2e8daa67e55a2c029b28102b14e4beb8f97"

PEM_HDR = b"-----BEGIN PUBLIC KEY-----"
B64_PREFIX = b"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"
DER_PREFIX = bytes([0x30, 0x82, 0x01, 0x22, 0x30, 0x0D, 0x06, 0x09,
                    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01,
                    0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0F, 0x00])


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def u16(b, off):
    return struct.unpack_from("<H", b, off)[0]


def u32(b, off):
    return struct.unpack_from("<I", b, off)[0]


def u64(b, off):
    return struct.unpack_from("<Q", b, off)[0]


# ---------------------------------------------------------------------------
# Branch decoders (own; cross-checked against xhalf.branch_target for A32)
# ---------------------------------------------------------------------------
def a32_bl_target(buf, off_word, va_word):
    w = u32(buf, off_word)
    if (w >> 24) != 0xEB:
        return None
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return (va_word + 8 + imm * 4) & 0xFFFFFFFF


def a32_bcond_target(buf, off_word, va_word):
    w = u32(buf, off_word)
    if (w >> 28) == 0xF or (w >> 28) == 0xE:
        return None
    if ((w >> 25) & 0x7) != 0x5:
        return None
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return (va_word + 8 + imm * 4) & 0xFFFFFFFF


def thumb_bl_target(buf, off, va):
    """Target of a Thumb-2 BL (h2[15:14]=11) or B.W (h2[15:14]=10) at va."""
    h1 = u16(buf, off)
    h2 = u16(buf, off + 2)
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
    return (va + 4 + imm) & 0xFFFFFFFF


# ---------------------------------------------------------------------------
# ELF32 dynamic symbol / PLT resolver for AbilityWiFi
# ---------------------------------------------------------------------------
def elf_plt_map(b):
    """Return (dynsym {name: value}, plt {plt_va: symbol})."""
    e_shoff = u32(b, 0x20)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", b, 0x2E)
    secs = [struct.unpack_from("<10I", b, e_shoff + i * e_shentsize)
            for i in range(e_shnum)]
    shstr = secs[e_shstrndx]

    def sname(n):
        return b[shstr[4] + n:].split(b"\0")[0].decode()

    byname = {sname(s[0]): s for s in secs}
    dynsym = byname[".dynsym"]
    dynstr = byname[".dynstr"]
    strtab = b[dynstr[4]:dynstr[4] + dynstr[5]]

    def dstr(o):
        return strtab[o:].split(b"\0")[0].decode()

    syms = []
    for i in range(dynsym[5] // dynsym[9]):
        off = dynsym[4] + i * dynsym[9]
        name, value, size, info, other, shndx = struct.unpack_from("<IIIBBH", b, off)
        syms.append((dstr(name) if name else "", value, size, shndx))
    symdict = {n: v for n, v, _s, _h in syms if n}
    rel = byname.get(".rel.plt")
    got2name = {}
    if rel:
        for i in range(rel[5] // rel[9]):
            r_off, r_info = struct.unpack_from("<II", b, rel[4] + i * 8)
            got2name[r_off] = syms[r_info >> 8][0]

    # PLT entries are 12-byte stubs: add ip,pc,#imm ; add ip,ip,#imm ;
    # ldr pc,[ip,#imm]!.  Decode the immediate forms from raw words.
    def rot_imm(w):
        imm = w & 0xFF
        rot = ((w >> 8) & 0xF) * 2
        return ((imm >> rot) | (imm << (32 - rot))) & 0xFFFFFFFF if rot else imm

    def resolve_plt_entry(a):
        o = a - AW_BASE
        w1, w2, w3 = u32(b, o), u32(b, o + 4), u32(b, o + 8)
        if (w1 & 0xFFFFF000) != 0xE28FC000:      # add ip, pc, #imm
            return None
        if (w2 & 0xFFFFF000) != 0xE28CC000:      # add ip, ip, #imm
            return None
        if (w3 & 0xFFFFF000) != 0xE5BCF000:      # ldr pc, [ip, #imm]!
            return None
        ip = (a + 8 + rot_imm(w1)) & 0xFFFFFFFF
        ip = (ip + rot_imm(w2)) & 0xFFFFFFFF
        got = (ip + (w3 & 0xFFF)) & 0xFFFFFFFF
        return got2name.get(got)

    plt = byname[".plt"]
    pltmap = {}
    start, size = plt[3], plt[5]
    # ARM PLT: 20-byte PLT0 header, then 12-byte stubs (add/add/ldr pc)
    for a in range(start + 0x14, start + size, 12):
        nm = resolve_plt_entry(a)
        if nm is not None:
            pltmap[a] = nm
    return symdict, pltmap


# ---------------------------------------------------------------------------
# Minimal SquashFS 4.0 reader (own implementation, read-only, in memory)
# ---------------------------------------------------------------------------
class SqError(Exception):
    pass


class Squash:
    def __init__(self, data):
        self.d = data
        if len(data) < 96 or u32(data, 0) != 0x73717368:
            raise SqError("SquashFS magic missing")
        (self.inode_count, self.mtime, self.block_size, self.frag_count,
         self.comp_id, self.block_log, self.flags, self.id_count,
         self.ver_major, self.ver_minor) = struct.unpack_from("<IIIIHHHHHH", data, 4)
        (self.root_ref, self.bytes_used, self.id_table_start,
         self.xattr_table_start, self.inode_table_start,
         self.dir_table_start, self.frag_table_start,
         self.lookup_table_start) = struct.unpack_from("<QQQQQQQQ", data, 0x20)
        if self.comp_id != 1 or (self.ver_major, self.ver_minor) != (4, 0):
            raise SqError("unexpected comp/version")
        if self.block_size != 0x20000 or self.block_log != 17:
            raise SqError("unexpected block size")
        self.frag_index = u64(data, self.frag_table_start)
        self._mc = {}

    def meta(self, rel):
        if rel in self._mc:
            return self._mc[rel]
        hdr = u16(self.d, rel)
        size = hdr & 0x7FFF
        if size == 0 or size > 8192 or rel + 2 + size > len(self.d):
            raise SqError("bad metadata header")
        raw = self.d[rel + 2:rel + 2 + size]
        out = raw if (hdr & 0x8000) else zlib.decompress(raw)
        if len(out) > 8192:
            raise SqError("metadata too big")
        self._mc[rel] = (out, 2 + size)
        return self._mc[rel]

    def read_meta_pos(self, rel, off, n):
        out = b""
        for _ in range(128):
            data, dsz = self.meta(rel)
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
        raise SqError("metadata crossing too long")

    def read_meta(self, rel, off, n):
        return self.read_meta_pos(rel, off, n)[0]

    def walk(self):
        files = []
        seen = set()
        stack = [(self.root_ref, "")]
        while stack:
            ref, path = stack.pop()
            if ref in seen:
                continue
            seen.add(ref)
            brel, boff = ref >> 16, ref & 0xFFFF
            hdr, rel, off = self.read_meta_pos(self.inode_table_start + brel, boff, 16)
            typ = u16(hdr, 0)
            if typ in (1, 8):
                if typ == 1:
                    body, rel, off = self.read_meta_pos(rel, off, 16)
                    start, nlink, fsize, doff, parent = struct.unpack("<IIHHI", body)
                else:
                    body, rel, off = self.read_meta_pos(rel, off, 24)
                    nlink, fsize, start, parent = struct.unpack("<IIII", body)
                    doff = u16(body, 18)
                listing = self.read_meta(self.dir_table_start + start, doff, fsize)
                pos = 0
                while pos + 12 <= len(listing):
                    count = u32(listing, pos)
                    blk = u32(listing, pos + 4)
                    pos += 12
                    for _ in range(count + 1):
                        eoff, _delta, _etype, nsize = struct.unpack_from(
                            "<HhHH", listing, pos)
                        pos += 8
                        name = listing[pos:pos + nsize + 1].decode("utf-8", "replace")
                        pos += nsize + 1
                        stack.append(((blk << 16) | eoff,
                                      (path + "/" + name) if path else name))
            elif typ in (2, 9):
                if typ == 2:
                    body, rel, off = self.read_meta_pos(rel, off, 16)
                    start, frag, foff, fsize = struct.unpack("<IIII", body)
                else:
                    body, rel, off = self.read_meta_pos(rel, off, 40)
                    start, fsize, _sparse, _nlink, frag, foff = struct.unpack(
                        "<QQQIII", body)
                nblk = ((fsize + self.block_size - 1) // self.block_size
                        if frag == 0xFFFFFFFF else fsize // self.block_size)
                self.read_meta(rel, off, nblk * 4)
                files.append({"path": path or "/", "size": fsize, "start": start,
                              "fragment": frag, "frag_off": foff, "nblk": nblk})
        return files

    def fragment_entry(self, idx):
        raw = self.read_meta(self.frag_index, idx * 16, 16)
        return struct.unpack("<QII", raw)


# ---------------------------------------------------------------------------
# kallsyms decoder (own; same pinned table shape as the held kernel)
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
# Context + checks
# ---------------------------------------------------------------------------
class Ctx:
    def __init__(self, raw):
        self.raw = raw
        self._img = None
        self._syms = None
        self._app = None
        self._sq = None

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
    def symdict(self):
        return {n: a for a, n in self.syms}

    def kw(self, va):
        return u32(self.image, va - IMG_BASE)

    def kb(self, va, n):
        return self.image[va - IMG_BASE:va - IMG_BASE + n]

    @property
    def sq(self):
        if self._sq is None:
            self._sq = Squash(self.raw["sq"])
        return self._sq

    def aw(self, va):
        return u32(self.raw["aw"], va - AW_BASE)

    @property
    def app(self):
        if self._app is None:
            if "app" in self.raw:
                self._app = self.raw["app"]
            else:
                sl = xhalf.load_slice("app", repo_root=REPO)
                self._app = sl.read(0, sl.size)
        return self._app

    def appw(self, va):
        return u32(self.app, va - 0x40000000)


def load_inputs():
    raw = {}
    for key, path, size, sha in (
        ("zimage", P_ZIMAGE, SIZE_ZIMAGE, SHA_ZIMAGE),
        ("sq", P_SQ, SIZE_SQ, SHA_SQ),
        ("aw", P_AW, SIZE_AW, SHA_AW),
        ("libc", P_LIBC, SIZE_LIBC, SHA_LIBC),
        ("pem", P_PEM, SIZE_PEM, SHA_PEM),
        ("log", P_LOG, None, SHA_LOG),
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
    # APP slice is hash-verified by xhalf.load_slice at load time (in Ctx.app).
    for p in (P_SWEEP_S, P_BUILD, P_DRIVER):
        if not os.path.exists(p):
            raise SystemExit("FATAL: missing source %s" % p)
        raw[os.path.basename(p)] = open(p, "rb").read()
    img = zlib.decompressobj(31).decompress(raw["zimage"][GZIP_OFF:])
    if len(img) != SIZE_IMAGE or sha256(img) != SHA_IMAGE:
        raise SystemExit("FATAL: decompressed Image mismatch")
    return raw


def check_all(c, mut=None):
    """Run all checks; return list of (id, ok, detail)."""
    res = []

    def chk(cid, ok, detail=""):
        res.append((cid, bool(ok), detail))

    # ---------------- S1: SquashFS / PEM facts ----------------
    try:
        sq = c.sq
        files = sq.walk()
        key = [f for f in files if f["path"].lstrip("/") == "etc/.bpub.pem"]
        chk("S1-1", len(key) == 1 and key[0]["size"] == 451 and
            key[0]["fragment"] == 0 and key[0]["frag_off"] == 86846 and
            key[0]["nblk"] == 0,
            "bpub inode %r" % (key[0] if key else None))

        sharers = [f for f in files if f["fragment"] == 0]
        chk("S1-2", len(sharers) == 65, "65 sharers: %d" % len(sharers))
        start, csize, _unused = sq.fragment_entry(0)
        raw = zlib.decompress(sq.d[start:start + csize])
        chk("S1-3", len(raw) == 130658 and start == 0x1782D7 and csize == 0x11A0A,
            "frag0 %d B start %#x comp %#x" % (len(raw), start, csize))
        span = raw[86846:87297]
        chk("S1-4", len(span) == 451 and sha256(span) == SHA_PEM,
            "span hash %s" % sha256(span)[:16])
        chk("S1-5", span == c.raw["pem"], "span == unpacked pem")
        chk("S1-6", all(f["frag_off"] + f["size"] <= len(raw) for f in sharers),
            "all 65 sharer spans inside block")
        pem = c.raw["pem"]
        chk("S1-7", pem[:26] == PEM_HDR and pem[26] == 0x0A and
            pem[27:59] == B64_PREFIX,
            "header/newline/b64 at 0/26/27")
        lines = pem.split(b"\n")
        der = base64.b64decode(b"".join(lines[1:-2]))
        chk("S1-8", len(der) == 294 and der[:24] == DER_PREFIX,
            "DER len %d prefix %s" % (len(der), der[:24].hex()))
        chk("S1-9", DER_PREFIX not in pem, "raw DER prefix absent from PEM text")
        chk("S1-10", (86846 & 0xFF) == 0x3E and ((86846 + 27) & 0xFF) == 0x59 and
            (86846 == 0x1533E) and (86846 >> 12) == 21 and (86846 & 0xFFF) == 0x33E,
            "offset low bytes 0x3E/0x59; page 21 off 0x33E")
        off = 86846 & 0xFFF
        chk("S1-11", off + 451 <= 4096 and (off + 451 - 1) // 64 - off // 64 + 1 == 9,
            "intra-page span end 0x%x, 9 lines" % (off + 451))
    except Exception as e:
        chk("S1-1", False, "S1 error: %r" % (e,))

    # ---------------- S2: live sweep log + sentinel semantics ----------------
    recs = []
    for line in c.raw["log"].decode().splitlines():
        m = re.search(r"SWEEP RECORD offset (0x[0-9a-f]+) (\{.*\})", line)
        if m:
            recs.append((int(m.group(1), 16), json.loads(m.group(2))))
    chk("S2-1", len(recs) == 62 and
        all(recs[i][0] == 0x78000000 + i * 0x200000 for i in range(62)),
        "62 records at 2 MiB stride")
    hits = [(off, r["count"], r["sentinel"]) for off, r in recs
            if r["count"] != 0 or r["sentinel"] is not None]
    chk("S2-2", hits == [(0x7CE00000, 2, "001b"), (0x7F600000, 2, "3e59")],
        "hits %r" % (hits,))
    chk("S2-3", all(r["status"] == 1 and r["hook_restore"] == "PASS"
                    for _, r in recs), "all status 1 / restore PASS")
    sent = {off: bytes.fromhex(s) for off, _ct, s in hits}
    chk("S2-4", set(sent) == {0x7CE00000, 0x7F600000} and
        sent[0x7CE00000][1] == (sent[0x7CE00000][0] + 0x1B) & 0xFF and
        sent[0x7F600000][1] == (sent[0x7F600000][0] + 0x1B) & 0xFF,
        "sentinel pairs differ by 0x1b mod 256")
    drv = c.raw["t424_session_driver.py"].decode()
    swp = c.raw["t424_sweep.s"].decode()
    bld = c.raw["t424_build.py"].decode()
    chk("S2-5", "data = bytes([h & 0xFF for h in hits])" in drv and
        "hw = rd(link, BUF_OFF + 0x40 + 4*i)" in drv,
        "driver sentinel = low byte of hit PA words")
    chk("S2-6", "str r1, [r3]" in swp and "emit_hit" in swp and
        "add r3, r3, #0x40" in swp,
        "payload stores hit PA (r1) at OUT+0x40+4*i")
    chk("S2-7", 'PEM = b"-----BEGIN PUBLIC KEY-----"' in bld and
        'B64 = b"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"' in bld and
        'mov r3, #26' in swp and 'mov r3, #32' in swp,
        "pattern lengths 26/24/32; PEM/B64 offsets 0/27")
    chk("S2-8", sent[0x7CE00000] == bytes([0x00, 0x1B]) and
        sent[0x7F600000] == bytes([0x3E, 0x59]),
        "R40 001b (page offset 0) / R60 3e59 (fragment 0x33E)")

    # ---------------- S3: AbilityWiFi key loader ----------------
    aw = c.raw["aw"]
    symdict, pltmap = elf_plt_map(aw)
    chk("S3-1", symdict.get("BIO_new_mem_buf") == 0xC9BDC and
        symdict.get("d2i_PUBKEY") == 0xFF234 and
        symdict.get("BIO_new") == 0xC8D6C,
        "dynsym: BIO_new_mem_buf=0xC9BDC, d2i_PUBKEY=0xFF234")
    expect = {0x753C8: "memset", 0x753E0: "printf", 0x753F0: "fopen",
              0x75428: "fseek", 0x75430: "ftell", 0x75448: "fseek",
              0x7545C: "fread", 0x75468: "fclose"}
    ok = True
    seen = {}
    for va, nm in expect.items():
        t = a32_bl_target(aw, va - AW_BASE, va)
        seen[va] = t
        xh = None
        try:
            xh = xhalf.branch_target(c.aw(va), va)
        except Exception:
            pass
        if t != xh or pltmap.get(t) != nm:
            ok = False
    chk("S3-2", ok, "call targets %r ; PLT names %r" %
        ({hex(k): (hex(v) if v is not None else None) for k, v in seen.items()},
         {(hex(v) if v is not None else None): pltmap.get(v) for v in seen.values()}))
    chk("S3-3", pltmap.get(0x15F24) == "fopen" and
        pltmap.get(0x15990) == "printf" and
        pltmap.get(0x15A74) == "fread" and
        pltmap.get(0x1611C) == "fclose" and
        pltmap.get(0x15B88) == "free" and
        pltmap.get(0x16398) == "malloc",
        "PLT: fopen=0x15F24 (not 0x15990=printf)")
    chk("S3-4", a32_bl_target(aw, 0x75478 - AW_BASE, 0x75478) == 0xC9BDC and
        a32_bl_target(aw, 0x754C4 - AW_BASE, 0x754C4) == 0xD66FC and
        a32_bl_target(aw, 0x754A8 - AW_BASE, 0x754A8) == 0xC8DD8 and
        a32_bl_target(aw, 0x75504 - AW_BASE, 0x75504) == 0xC8DD8 and
        a32_bl_target(aw, 0x75514 - AW_BASE, 0x75514) == 0xC8DD8,
        "BIO_new_mem_buf -> PEM wrapper -> BIO_free")
    chk("S3-5", aw[0x165D18 - AW_BASE:0x165D18 - AW_BASE + 2] == b"r\x00" and
        aw[0x1662C8 - AW_BASE:0x1662C8 - AW_BASE + 15] == b"/etc/.bpub.pem\x00",
        "mode 'r', path '/etc/.bpub.pem'")
    # sole direct BL caller of 0x7538C over aligned A32 words
    callers = []
    for off in range(0, len(aw) - 4, 4):
        w = u32(aw, off)
        if (w >> 24) == 0xEB:
            imm = w & 0xFFFFFF
            if imm & 0x800000:
                imm -= 0x1000000
            tgt = (0x10000 + off + 8 + imm * 4) & 0xFFFFFFFF
            if tgt == 0x7538C:
                callers.append(0x10000 + off)
    chk("S3-6", callers == [0x75CF0], "sole BL caller %r" % ([hex(x) for x in callers],))
    chk("S3-7", c.aw(0x75BC0) == 0xE3A00601 and
        a32_bl_target(aw, 0x75BC4 - AW_BASE, 0x75BC4) == 0x16398 and
        c.aw(0x75CD4) == 0xE2832080,
        "malloc(0x100000), key path = path+0x80")
    # PEM wrapper internals: label PUBLIC KEY at computed literal, decode call,
    # callback blx r5, decoded-buffer free 0xDC1AC
    label_va = (0xD6728 + c.aw(0xD6740)) & 0xFFFFFFFF
    chk("S3-8", label_va == 0x189DA1 and
        aw[0x189DA1 - AW_BASE:0x189DA1 - AW_BASE + 11] == b"PUBLIC KEY\x00",
        "wrapper label 'PUBLIC KEY' at %#x" % label_va)
    chk("S3-9", a32_bl_target(aw, 0xD6878 - AW_BASE, 0xD6878) == 0x106460 and
        c.aw(0xD6898) == 0xE12FFF35 and
        a32_bl_target(aw, 0xD68C0 - AW_BASE, 0xD68C0) == 0xDC1AC,
        "PEM decode 0x106460, callback blx r5, decoded-buffer free 0xDC1AC")
    chk("S3-10", c.aw(0x754AC) == 0xE3A03005 and
        c.aw(0x75530) == 0xE3A03000,
        "key parse fail returns 5; success returns 0")

    # ---------------- S3b: libc direct read path ----------------
    libc = c.raw["libc"]
    chk("S3-11", u32(libc, 0x28E48) == 0xE3A00A01 and
        u32(libc, 0x303E4) == 0xE3130C03 and
        u32(libc, 0x303E8) == 0x0A000006,
        "fopen alloc 0x1000; fread_unlocked tst #0x300 -> direct read")
    chk("S3-12", a32_bl_target(libc, 0x30414, 0x30414) == 0x28A5C and
        u32(libc, 0x29560) == 0xE5900000 and
        u32(libc, 0x29564) == 0xEA000000 | (((0x44980 - (0x29564 + 8)) >> 2) & 0xFFFFFF) and
        u32(libc, 0x44994) == 0xE3A07003 and u32(libc, 0x44998) == 0xEF000000,
        "__stdio_read path, callback 0x29560 -> 0x44980, read(r7=3) svc")

    # ---------------- S4: kernel read path / cache layout ----------------
    sd = c.symdict
    need = {"generic_ro_fops": 0x9021F334, "squashfs_aops": 0x90223914,
            "generic_file_read_iter": 0x90062678,
            "squashfs_readpage": 0x900C3CC4,
            "squashfs_get_fragment": 0x900C36B6,
            "squashfs_get_datablock": 0x900C36C0,
            "squashfs_copy_cache": 0x900C3B9C,
            "squashfs_cache_init": 0x900C3484,
            "squashfs_cache_get": 0x900C3180,
            "squashfs_read_data": 0x900C2DC4,
            "squashfs_fill_super": 0x900C4C2C,
            "squashfs_decompress": 0x900C533A,
            "__kmalloc": 0x900863E4,
            "kmem_cache_alloc": 0x90086496,
            "kmalloc_caches": 0x90381220}
    chk("S4-1", all(sd.get(k) == v for k, v in need.items()),
        "kallsyms symbols match")
    chk("S4-2", c.kw(sd["generic_ro_fops"] + 0x18) == (sd["generic_file_read_iter"] | 1) and
        c.kw(sd["squashfs_aops"] + 0x04) == (sd["squashfs_readpage"] | 1) and
        c.kw(sd["squashfs_aops"] + 0x00) == 0 and
        c.kw(sd["squashfs_aops"] + 0x08) == 0,
        "ro_fops read_iter / squashfs_aops readpage only")
    # generic_file_read_iter page-cache calls
    g = sd["generic_file_read_iter"]
    chk("S4-3", thumb_bl_target(c.image, 0x900627D6 - IMG_BASE, 0x900627D6) == 0x90061DE6 and
        thumb_bl_target(c.image, 0x900627EA - IMG_BASE, 0x900627EA) == 0x90068490 and
        thumb_bl_target(c.image, 0x900628F4 - IMG_BASE, 0x900628F4) == 0x9007429A,
        "generic_file_read_iter: pagecache_get_page / readahead / copy_page_to_iter")
    chk("S4-4", c.kb(0x900C3D82, 18).hex() ==
        "55e90623013308bfb2f1ff3f40f0b081eb69",
        "squashfs_readpage fragment test bytes (ldrd/itt/cmpeq=-1/bne.w)")
    chk("S4-5", c.kb(0x900C36B6, 16).hex() ==
        "d0f880110969fff760bdd0f880114969",
        "get_fragment uses msblk+0x10; get_datablock +0x14")
    chk("S4-6", thumb_bl_target(c.image, 0x900C4108 - IMG_BASE, 0x900C4108) ==
        sd["squashfs_get_fragment"] and
        thumb_bl_target(c.image, 0x900C416A - IMG_BASE, 0x900C416A) ==
        sd["squashfs_copy_cache"],
        "fragment path calls get_fragment and copy_cache")
    # fill_super: metadata 8 x 0x2000; data max_decompressors x block_size;
    # fragment 3 x block_size; stores msblk+0xc/+0x14/+0x10
    chk("S4-7", c.kb(0x900C4DDA, 2) == b"\x08\x21" and
        c.kb(0x900C4DE0, 4) == bytes.fromhex("4ff40052") and
        thumb_bl_target(c.image, 0x900C4DF4 - IMG_BASE, 0x900C4DF4) ==
        sd["squashfs_cache_init"] and
        c.kb(0x900C4DF8, 2) == b"\xf0\x60",
        "metadata cache 8 x 0x2000 -> msblk+0xc")
    chk("S4-8", thumb_bl_target(c.image, 0x900C4E0A - IMG_BASE, 0x900C4E0A) ==
        sd["squashfs_cache_init"] and c.kb(0x900C4E0E, 2) == b"\x70\x61" and
        c.kb(0x900C4F36, 2) == b"\x03\x21" and
        c.kb(0x900C4F38, 2) == b"\xb2\x6d" and
        thumb_bl_target(c.image, 0x900C4F3A - IMG_BASE, 0x900C4F3A) ==
        sd["squashfs_cache_init"] and c.kb(0x900C4F3E, 2) == b"\x30\x61",
        "data/fragment caches; fragment 3 x block_size -> msblk+0x10")
    # cache_init page-array layout
    chk("S4-9", c.kw(0x900C35A4) == sd["kmalloc_caches"] and
        thumb_bl_target(c.image, 0x900C3534 - IMG_BASE, 0x900C3534) == sd["__kmalloc"] and
        thumb_bl_target(c.image, 0x900C3580 - IMG_BASE, 0x900C3580) == sd["kmem_cache_alloc"],
        "cache_init: entry page array __kmalloc; per-page kmem_cache_alloc(kmalloc_caches[12])")
    chk("S4-10", c.kb(0x900C35F2, 0x2C).hex() ==
        "d9f808309c4214dad9f83020210bc4f30b051b1b384652f821102944c5f5"
        "80559d42a8bf1d46b542e4db3246",
        "copy helper: page index >>12, offset &0xFFF over entry+0x30 array")
    chk("S4-11", c.kb(0x900C32DA, 2) == bytes.fromhex("b060") and
        c.kb(0x900C33C8, 8) == bytes.fromhex("c26821f4ff53013a"),
        "entry+8 length store; cache_put refcount decrement (not free)")
    chk("S4-12", c.kb(0x900863E4, 4) == bytes.fromhex("b0f5005f") and
        c.kb(0x900863E4 + 10, 2) == bytes.fromhex("09d9"),
        "__kmalloc: size > 0x2000 takes the large allocation path")

    # ---------------- S5: failure tail (APP) ----------------
    app = c.app
    chk("S5-1", a32_bl_target(app, 0x4048A434 - 0x40000000, 0x4048A434) == 0x405AE02C and
        c.appw(0x4048A44C) == 0xE3500002 and
        a32_bcond_target(app, 0x4048A450 - 0x40000000, 0x4048A450) == 0x4048A538,
        "UI handler calls gate; result != 2 -> fail branch")
    chk("S5-2", a32_bl_target(app, 0x405AE068 - 0x40000000, 0x405AE068) == 0x40583FC0 and
        a32_bcond_target(app, 0x405AE070 - 0x40000000, 0x405AE070) == 0x405AE0D4 and
        c.appw(0x405AE09C) == 0xE3A04001,
        "FUN_405AE02C: verify != 0 -> r4=1")
    chk("S5-3", a32_bl_target(app, 0x40583FF8 - 0x40000000, 0x40583FF8) == 0x404CA1DC and
        c.appw(0x4058401C) == 0xE3072530 and
        a32_bl_target(app, 0x40584020 - 0x40000000, 0x40584020) == 0x40400C64 and
        c.appw(0x40584030) == 0xE3520000 and
        c.appw(0x40584034) == 0x01A04002,
        "verify wrapper: queue wait 30000ms; arg1==0 only -> verified")
    chk("S5-4", c.appw(0x404CA330) == 0xE5D01080 and
        c.appw(0x404CA338) == 0xE2911000 and
        c.appw(0x404CA340) == 0x13A01001 and
        u32(app, (0x404CA34C + 8 + 0x20) - 0x40000000) == 0xFC000200,
        "notify: Result byte normalized nonzero->1 -> 0xFC000200")
    fail_literals = {
        0x4048A538: 0x40BAC1D1,  # colored log
        0x4048A550: 0x40BAC1F7,  # "Check FW file FAILED"
        0x4048A55C: 0x40BAC20C,  # "Please turn OFF camera"
    }
    ok = True
    for insn, want in fail_literals.items():
        w = c.appw(insn)
        imm = w & 0xFFF
        pool = insn + 8 + imm
        got = c.appw(pool)
        if got != want:
            ok = False
    chk("S5-5", ok, "fail-branch string literals")
    chk("S5-6", app[0x40BAC1F7 - 0x40000000:0x40BAC1F7 - 0x40000000 + 21] ==
        b"Check FW file FAILED\x00" and
        app[0x40BAC20C - 0x40000000:0x40BAC20C - 0x40000000 + 23] ==
        b"Please turn OFF camera\x00", "UI strings exact")
    # fail branch call set contains no flash/post-confirm entries
    fail_calls = []
    for lo, hi in ((0x4048A538, 0x4048A5AC), (0x4048A670, 0x4048A688)):
        for off in range(lo - 0x40000000, hi - 0x40000000, 4):
            t = a32_bl_target(app, off, 0x40000000 + off)
            if t is not None:
                fail_calls.append(t)
    forbidden = {0x405AEDAC, 0x405ADE18, 0x405F9B04, 0x405EFDDC, 0x401316B8}
    chk("S5-7", not (set(fail_calls) & forbidden),
        "fail branch calls %r" % [hex(x) for x in sorted(set(fail_calls))])
    chk("S5-8", a32_bl_target(app, 0x4048A64C - 0x40000000, 0x4048A64C) == 0x405AEDAC and
        a32_bcond_target(app, 0x4048A324 - 0x40000000, 0x4048A324) == 0x4048A5AC and
        c.appw(0x4048A320) == 0xE35402FF,
        "post-confirm 0xF000000F branch only -> 0x405AEDAC")
    # staging copy is a card-file copy, not flash: H:\FW_TEMP.DAT string exists
    chk("S5-9", app[0x40BAC252 - 0x40000000:0x40BAC252 - 0x40000000 + 15] ==
        b"H:\\FW_TEMP.DAT\x00" and
        a32_bl_target(app, 0x405AE058 - 0x40000000, 0x405AE058) == 0x401316B8,
        "only pre-verify write is vfsFileCopy to H:\\FW_TEMP.DAT")
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    raw = load_inputs()
    c = Ctx(raw)
    res = check_all(c, None)
    npass = sum(1 for _, ok, _ in res if ok)
    for cid, ok, detail in res:
        if not ok:
            print("FAIL %s %s" % (cid, detail))
    print("T429 checks: %d/%d PASS" % (npass, len(res)))
    if args.self_test:
        img0 = c.image
        app0 = c.app
        base_raw = dict(raw)
        muts = []

        def add_bytes(name, key, blob, off, repl, expect):
            b = bytearray(blob)
            b[off:off + len(repl)] = repl
            raw2 = dict(base_raw)
            raw2[key] = bytes(b)
            muts.append((name, raw2, expect))

        def add_img(name, off, repl, expect):
            b = bytearray(img0)
            b[off:off + len(repl)] = repl
            raw2 = dict(base_raw)
            raw2["image"] = bytes(b)
            muts.append((name, raw2, expect))

        def add_app(name, off, repl, expect):
            b = bytearray(app0)
            b[off:off + len(repl)] = repl
            raw2 = dict(base_raw)
            raw2["app"] = bytes(b)
            muts.append((name, raw2, expect))

        add_bytes("S1-fragtable", "sq", raw["sq"], 0x50, b"\x01",
                  ["S1-1", "S1-3", "S1-4"])
        add_bytes("S1-pem", "pem", raw["pem"], 0, b"~", ["S1-5", "S1-7"])
        log2 = bytearray(raw["log"])
        i = log2.find(b'"sentinel": "001b"')
        if i >= 0:
            log2[i + 13:i + 17] = b"001c"
        raw2 = dict(base_raw)
        raw2["log"] = bytes(log2)
        muts.append(("S2-sentinel", raw2, ["S2-2", "S2-4", "S2-8"]))
        add_bytes("S3-fread", "aw", raw["aw"], 0x7545C - AW_BASE,
                  b"\x00\x00\x00\x00", ["S3-2"])
        add_bytes("S3-caller", "aw", raw["aw"], 0x75CF0 - AW_BASE,
                  b"\x00\x00\x00\x00", ["S3-6"])
        add_img("S4-compare", 0x900C3D8E - IMG_BASE, b"\x41", ["S4-4"])
        add_img("S4-slot", 0x900C36BA - IMG_BASE, b"\x49", ["S4-5"])
        add_img("S4-fragentries", 0x900C4F36 - IMG_BASE, b"\x08", ["S4-8"])
        add_img("S4-kmalloccaches", 0x900C35A4 - IMG_BASE, b"\x24", ["S4-9"])
        add_img("S4-copyhelper", 0x900C35FE - IMG_BASE, b"\x0a", ["S4-10"])
        add_app("S5-branch", 0x405AE070 - 0x40000000 + 3, b"\x18", ["S5-2"])
        add_app("S5-string", 0x40BAC1F7 - 0x40000000, b"X", ["S5-6"])
        va = 0x4048A5A0
        imm = (0x405AEDAC - (va + 8)) & 0x3FFFFFF
        blw = 0xEB000000 | ((imm >> 2) & 0xFFFFFF)
        add_app("S5-forbidden", va - 0x40000000, struct.pack("<I", blw), ["S5-7"])
        caught = 0
        for name, raw2, expect in muts:
            r = check_all(Ctx(raw2), None)
            bad = {cid for cid, ok, _ in r if not ok}
            if bad & set(expect):
                caught += 1
            else:
                print("MUTANT NOT CAUGHT: %s (expected %r; failed %r)" %
                      (name, expect, sorted(bad)))
        print("T429 mutants: %d/%d caught" % (caught, len(muts)))
        return 0 if (npass == len(res) and caught == len(muts)) else 1
    return 0 if npass == len(res) else 1


if __name__ == "__main__":
    sys.exit(main())
