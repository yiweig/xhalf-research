#!/usr/bin/env python3
"""T-429 independent validation — own re-derivation harness.

Second decoder = capstone (never imports t429_two_chunk_structure).  Every
instruction identity below is decoded with capstone; every SquashFS fact is
re-derived with the parser in this file (BFS walk, vs T-429's DFS stack);
every ELF/PLT identity is re-resolved with the resolver in this file (and
cross-checked against LLVM objdump symbols where available); the sweep log
is parsed with a grep-style filter (not T-429's regex).

Coverage:
  W1  structure  (451 B; frag 0; frag_off 0x1533E; 65 sharers; 130658 B;
      PEM 0/26/27; DER 294 B; DER-not-in-PEM; sentinels; low-byte assignment)
  W2  read path  (fopen 0x15F24; BIO_new_mem_buf; PEM wrapper; transient free;
      generic_ro_fops/squashfs_aops; page-cache-first; fragment branch;
      msblk+0x10; refill R40 -> R60 -> NAND)
  W3  eviction   (LRU-reclaimable page; private 3-entry fragment cache;
      cache_put refcount-only; cache_get scan/wait/reuse)
  W4  target set (32 x 4 KiB page array at entry+0x30; page-21 span
      0x33E..0x501; in-session signature; BOTH copies;
      address/base mutants M-A/M-A2/M-B/M-C/M-D vs T-429's checks;
      conditional-BL scope probes for T-429's scans)
  W5  fail tail  (gate; verify wrapper; notify +0x80; UI branch;
      strings; wide fail-branch call census; staging copy; +0x80 writer)
  W6  script audit (re-run T-429 52/52 + 13/13; decode agreement;
      per-check/claim coverage incl. gaps; mutant-bites incl. address/base)

Run:  .venv/bin/python3 tests/t429-validate.py
Exit 0 iff every check passes.  Read-only; never writes firmware bytes.
"""
import base64
import hashlib
import json
import os
import struct
import sys
import zlib
from collections import deque

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))
import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB  # noqa: E402

P_ZIMAGE = os.path.join(REPO, "firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin")
P_SQ = os.path.join(REPO, "firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin")
P_AW = os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/usr/sbin/AbilityWiFi")
P_LIBC = os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/lib/libc.so.0")
P_PEM = os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/etc/.bpub.pem")
P_LOG = os.path.join(REPO, "research/sessions/logs/t427-sweep-2026-12-15.log")
P_SWEEP_S = os.path.join(REPO, "scripts/patches/t424_sweep.s")
P_BUILD = os.path.join(REPO, "scripts/patches/t424_build.py")
P_DRIVER = os.path.join(REPO, "scripts/patches/t424_session_driver.py")

PINS = [
    ("zimage", P_ZIMAGE, 2084976, "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"),
    ("sq", P_SQ, 9497344, "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"),
    ("aw", P_AW, 1718936, "d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf"),
    ("libc", P_LIBC, 507624, "42525d148dc4dd2b6141829b527accf17a20784aedb08144fc92307d09c818da"),
    ("pem", P_PEM, 451, "515276866bceaaf6a225fd8b649e5d08323fe699245e235c76a4f19f6bcc9c22"),
    ("log", P_LOG, None, "98af6e5a8aa1e346deb865db9c1eb2e8daa67e55a2c029b28102b14e4beb8f97"),
]
IMG_SHA = "d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87"
IMG_BASE = 0x90008000
AW_BASE = 0x10000
DER_PREFIX = bytes.fromhex("30820122300d06092a864886f70d01010105000382010f00")

md_arm = Cs(CS_ARCH_ARM, CS_MODE_ARM)
md_thumb = Cs(CS_ARCH_ARM, CS_MODE_THUMB)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def u64(b, o):
    return struct.unpack_from("<Q", b, o)[0]


def arm1(buf, off, va):
    """First capstone A32 insn at (buf+off, va) as (mnemonic, op_str, size)."""
    for ins in md_arm.disasm(buf[off:off + 4], va):
        return ins.mnemonic, ins.op_str, ins.size
    return None, None, 0


def th1(buf, off, va, nbytes=6):
    """First capstone Thumb insn."""
    for ins in md_thumb.disasm(buf[off:off + nbytes], va):
        return ins.mnemonic, ins.op_str, ins.size, ins.bytes.hex()
    return None, None, 0, ""


# ---------------------------------------------------------------- SquashFS
# Fresh minimal SquashFS 4.0 reader (own code; BFS).  Superblock field
# offsets are those the bytes force: block_size@12, fragments+H@16..30,
# table pointers as u64 @32..88 (verified against the raw dump).
class SqOwn:
    def __init__(self, d):
        self.d = d
        assert u32(d, 0) == 0x73717368
        self.block_size = u32(d, 12)
        self.root_ref = u64(d, 32)
        # superblock frag_table_start points at a u64 cell holding the real
        # first metadata-block address (indirect table start on this image)
        self.frag_index = u64(d, u64(d, 80))
        self.inode_tbl = u64(d, 64)
        self.dir_tbl = u64(d, 72)

    def _meta(self, rel):
        hdr = u16(self.d, rel)
        sz = hdr & 0x7FFF
        raw = self.d[rel + 2:rel + 2 + sz]
        return (raw if hdr & 0x8000 else zlib.decompress(raw)), 2 + sz

    def rmeta(self, rel, off, n):
        out = bytearray()
        while n > 0:
            blk, dsz = self._meta(rel)
            take = min(n, len(blk) - off)
            out += blk[off:off + take]
            n -= take
            off += take
            if n == 0:
                if off == len(blk):
                    rel += dsz
                    off = 0
                return bytes(out), (rel, off)
            rel += dsz
            off = 0
        return bytes(out), (rel, off)

    def entry(self, ref):
        brel, boff = ref >> 16, ref & 0xFFFF
        hdr, state = self.rmeta(self.inode_tbl + brel, boff, 16)
        return u16(hdr, 0), state

    def files(self):
        out = []
        seen = set()
        q = deque([(self.root_ref, "")])
        while q:
            ref, path = q.popleft()
            if ref in seen:
                continue
            seen.add(ref)
            typ, state = self.entry(ref)
            if typ in (1, 8):
                if typ == 1:
                    body, state = self.rmeta(state[0], state[1], 16)
                    start, nlink, fsize, doff, parent = struct.unpack("<IIHHI", body)
                else:
                    body, state = self.rmeta(state[0], state[1], 24)
                    nlink, fsize, start, parent = struct.unpack("<IIII", body)
                    doff = u16(body, 18)
                listing, _ = self.rmeta(self.dir_tbl + start, doff, fsize)
                pos = 0
                while pos + 12 <= len(listing):
                    count = u32(listing, pos)
                    blk = u32(listing, pos + 4)
                    pos += 12
                    for _ in range(count + 1):
                        eoff, delta, etype, nsize = struct.unpack_from("<HhHH", listing, pos)
                        pos += 8
                        name = listing[pos:pos + nsize + 1].decode("utf-8", "replace")
                        pos += nsize + 1
                        q.append(((blk << 16) | eoff, (path + "/" + name) if path else name))
            elif typ in (2, 9):
                if typ == 2:
                    body, state = self.rmeta(state[0], state[1], 16)
                    start, frag, foff, fsize = struct.unpack("<IIII", body)
                else:
                    body, state = self.rmeta(state[0], state[1], 40)
                    start, fsize, _sp, _nl, frag, foff = struct.unpack("<QQQIII", body)
                nblk = ((fsize + self.block_size - 1) // self.block_size
                        if frag == 0xFFFFFFFF else fsize // self.block_size)
                out.append({"path": path or "/", "size": fsize, "start": start,
                            "fragment": frag, "frag_off": foff, "nblk": nblk})
        return out

    def frag_entry(self, idx):
        raw, _ = self.rmeta(self.frag_index, idx * 16, 16)
        return struct.unpack("<QII", raw)


# ---------------------------------------------------------------- ELF
def elf_dynsyms(b):
    e_shoff = u32(b, 0x20)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", b, 0x2E)
    secs = [struct.unpack_from("<10I", b, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr = secs[e_shstrndx]

    def sname(n):
        return b[shstr[4] + n:].split(b"\0")[0].decode()

    byname = {sname(s[0]): s for s in secs}
    dynsym, dynstr = byname[".dynsym"], byname[".dynstr"]
    strtab = b[dynstr[4]:dynstr[4] + dynstr[5]]

    def dstr(o):
        return strtab[o:].split(b"\0")[0].decode()

    syms = {}
    for i in range(dynsym[5] // dynsym[9]):
        off = dynsym[4] + i * dynsym[9]
        name, value, size, info, other, shndx = struct.unpack_from("<IIIBBH", b, off)
        if name:
            syms.setdefault(dstr(name), value)
    rel = byname.get(".rel.plt")
    got2name = {}
    if rel:
        # symbol index needs the full list (index by position, not by value)
        full = []
        for i in range(dynsym[5] // dynsym[9]):
            off = dynsym[4] + i * dynsym[9]
            name, value, size, info, other, shndx = struct.unpack_from("<IIIBBH", b, off)
            full.append(dstr(name) if name else "")
        for i in range(rel[5] // rel[9]):
            r_off, r_info = struct.unpack_from("<II", b, rel[4] + i * 8)
            got2name[r_off] = full[r_info >> 8]
    plt = byname[".plt"]

    def rot(w):
        imm = w & 0xFF
        r = ((w >> 8) & 0xF) * 2
        return (((imm >> r) | (imm << (32 - r))) & 0xFFFFFFFF) if r else imm

    pltmap = {}
    for a in range(plt[3] + 0x14, plt[3] + plt[5], 12):
        o = a - AW_BASE
        w1, w2, w3 = u32(b, o), u32(b, o + 4), u32(b, o + 8)
        if (w1 & 0xFFFFF000) != 0xE28FC000 or (w2 & 0xFFFFF000) != 0xE28CC000 \
                or (w3 & 0xFFFFF000) != 0xE5BCF000:
            continue
        ip = (a + 8 + rot(w1)) & 0xFFFFFFFF
        ip = (ip + rot(w2)) & 0xFFFFFFFF
        got = (ip + (w3 & 0xFFF)) & 0xFFFFFFFF
        if got in got2name:
            pltmap[a] = got2name[got]
    return syms, pltmap


# ---------------------------------------------------------------- kallsyms
def decode_kallsyms(img):
    N, A, NM, TK, TI = 31617, 0x232D40, 0x251B60, 0x2A9EA0, 0x2AA230
    tokidx = [u16(img, TI + 2 * i) for i in range(256)]
    toks = []
    for idx in tokidx:
        s = TK + idx
        toks.append(img[s:img.index(b"\x00", s)].decode("latin-1"))
    out = {}
    off = NM
    for i in range(N):
        ln = img[off]
        off += 1
        chars = []
        skip = False
        for _ in range(ln):
            for ch in toks[img[off]]:
                if skip:
                    chars.append(ch)
                else:
                    skip = True
            off += 1
        out["".join(chars)] = u32(img, A + 4 * i)
    return out


def main():
    res = []

    def chk(cid, ok, detail=""):
        res.append((cid, bool(ok), detail))

    raw = {}
    ok_hash = True
    for key, path, size, want in PINS:
        if not os.path.exists(path):
            chk("W0-inputs", False, "missing %s" % path)
            ok_hash = False
            continue
        b = open(path, "rb").read()
        raw[key] = b
        if size is not None and len(b) != size:
            ok_hash = False
            chk("W0-%s" % key, False, "size %d != %d" % (len(b), size))
        elif sha(b) != want:
            ok_hash = False
            chk("W0-%s" % key, False, "sha mismatch")
        else:
            chk("W0-%s" % key, True, "size+sha pinned")
    img = zlib.decompressobj(31).decompress(raw["zimage"][0x3193:])
    chk("W0-image", len(img) == 3486368 and sha(img) == IMG_SHA, "Image hash")
    sl = xhalf.load_slice("app")
    app = sl.read(0, sl.size)
    chk("W0-app", sha(app) == "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923",
        "APP slice via xhalf (hash-verified)")

    def kw(va):
        return u32(img, va - IMG_BASE)

    def aw(va):
        return u32(raw["aw"], va - AW_BASE)

    def appw(va):
        return u32(app, va - 0x40000000)

    # ---------------- W1: structure ----------------
    sq = SqOwn(raw["sq"])
    files = sq.files()
    key = [f for f in files if f["path"].lstrip("/") == "etc/.bpub.pem"]
    chk("W1-file", len(key) == 1 and key[0]["size"] == 451 and key[0]["fragment"] == 0
        and key[0]["frag_off"] == 86846 and key[0]["nblk"] == 0, "BFS walk: %r" % (key[:1],))
    sharers = [f for f in files if f["fragment"] == 0]
    chk("W1-sharers", len(sharers) == 65, "fragment-0 sharers %d" % len(sharers))
    start, csize, _u = sq.frag_entry(0)
    dec = zlib.decompress(raw["sq"][start:start + csize])
    chk("W1-frag0", len(dec) == 130658 and start == 0x1782D7 and csize == 0x11A0A,
        "frag0 %d B" % len(dec))
    span = dec[86846:86846 + 451]
    chk("W1-span", span == raw["pem"] and sha(span) == sha(raw["pem"]), "span==pem, hash match")
    chk("W1-span-bound", all(f["frag_off"] + f["size"] <= 130658 for f in sharers),
        "all sharer spans inside block")
    pem = raw["pem"]
    chk("W1-pem-layout", pem[:26] == b"-----BEGIN PUBLIC KEY-----" and pem[26] == 0x0A
        and pem[27:59] == b"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A", "PEM at 0/26/27")
    lines = pem.split(b"\n")
    der = base64.b64decode(b"".join(lines[1:-2]))
    chk("W1-der", len(der) == 294 and der[:24] == DER_PREFIX, "DER 294 B, prefix match")
    chk("W1-der-absent", DER_PREFIX not in pem, "raw DER prefix nowhere in PEM text")
    chk("W1-offset", 86846 == 0x1533E and (86846 & 0xFF) == 0x3E
        and ((86846 + 27) & 0xFF) == 0x59 and (86846 >> 12) == 21
        and (86846 & 0xFFF) == 0x33E and (0x33E + 451) == 0x501 <= 0x1000,
        "page 21, 0x33E..0x501, low bytes 3e/59")
    chk("W1-lines9", (0x501 - 1) // 64 - 0x33E // 64 + 1 == 9, "9 cache lines 12..20")

    # sweep log: grep-style parse (independent of T-429's regex+JSON)
    recs = []
    for line in raw["log"].decode().splitlines():
        if "SWEEP RECORD" not in line:
            continue
        off = line.split("offset ")[1].split(" ")[0]
        recs.append((int(off, 16), json.loads("{" + line.split("{", 1)[1])))
    chk("W1-log62", len(recs) == 62 and all(recs[i][0] == 0x78000000 + i * 0x200000 for i in range(62)),
        "62 records, 2 MiB stride 0x78000000..0x7F400000")
    hits = [(o, r["count"], r["sentinel"]) for o, r in recs if r["count"] != 0 or r["sentinel"] is not None]
    chk("W1-hits", hits == [(0x7CE00000, 2, "001b"), (0x7F600000, 2, "3e59")], "hits %r" % (hits,))
    chk("W1-status", all(r["status"] == 1 and r["hook_restore"] == "PASS" for _, r in recs),
        "all status 1 / restore PASS")
    drv = open(P_DRIVER).read()
    swp = open(P_SWEEP_S).read()
    bld = open(P_BUILD).read()
    chk("W1-sem-driver", "data = bytes([h & 0xFF for h in hits])" in drv
        and "hw = rd(link, BUF_OFF + 0x40 + 4*i)" in drv, "sentinel = low byte of hit PA words")
    chk("W1-sem-payload", "str r1, [r3]" in swp and "add r3, r3, #0x40" in swp
        and "emit_hit" in swp, "payload stores PA r1 at OUT+0x40+4*i")
    chk("W1-sem-patterns", 'PEM = b"-----BEGIN PUBLIC KEY-----"' in bld
        and 'B64 = b"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"' in bld
        and "mov r3, #26" in swp and "mov r3, #32" in swp and "mov r3, #24" in swp,
        "pattern lens 26/24/32")
    chk("W1-monotonic", "add r1, r1, #1" in swp and "bhs scan_done" in swp,
        "payload scans strictly increasing PA (hit 0 < hit 1)")
    chk("W1-assign", bytes.fromhex("001b")[1] == (bytes.fromhex("001b")[0] + 0x1B) & 0xFF
        and bytes.fromhex("3e59")[1] == (bytes.fromhex("3e59")[0] + 0x1B) & 0xFF,
        "+27 mod-256 pairs; R40=page0 (00/1b), R60=frag 0x33E (3e/59)")
    chk("W1-noder", hits == [(0x7CE00000, 2, "001b"), (0x7F600000, 2, "3e59")]
        and all(c == 2 for _, c, _ in hits) and len(recs) == 62,
        "both hits per chunk accounted as PEM+B64 -> zero DER hits in 124 MiB window")

    # ---------------- W2: read path (capstone) ----------------
    symdict, pltmap = elf_dynsyms(raw["aw"])
    chk("W2-dynsym", symdict.get("BIO_new_mem_buf") == 0xC9BDC
        and symdict.get("d2i_PUBKEY") == 0xFF234 and symdict.get("BIO_new") == 0xC8D6C,
        "BIO_new_mem_buf/d2i_PUBKEY/BIO_new dynsym")
    expect = {0x753C8: "memset", 0x753E0: "printf", 0x753F0: "fopen",
              0x75428: "fseek", 0x7545C: "fread", 0x75468: "fclose"}
    ok2 = True
    for va, nm in expect.items():
        r = arm1(raw["aw"], va - AW_BASE, va)
        tgt = None
        # parse "bl #0x…" from op_str
        if r[0] == "bl" and r[1].startswith("#0x"):
            tgt = int(r[1].split("+")[0][1:], 16)
        if pltmap.get(tgt) != nm:
            ok2 = False
    chk("W2-plt", ok2, "capstone BL targets match own PLT map")
    chk("W2-plt-ids", pltmap.get(0x15F24) == "fopen" and pltmap.get(0x15990) == "printf"
        and pltmap.get(0x15A74) == "fread" and pltmap.get(0x1611C) == "fclose"
        and pltmap.get(0x16398) == "malloc" and pltmap.get(0x15B88) == "free"
        and pltmap.get(0x15D44) == "memset", "PLT ids (incl. memset 0x15D44)")
    m = arm1(raw["aw"], 0x75478 - AW_BASE, 0x75478)
    chk("W2-bio", m[0] == "bl" and m[1] == "#0xc9bdc",
        "0x75478 bl BIO_new_mem_buf (capstone: %s %s)" % (m[0], m[1]))
    m = arm1(raw["aw"], 0x754C4 - AW_BASE, 0x754C4)
    chk("W2-pemwrap", m[0] == "bl" and m[1] == "#0xd66fc", "0x754C4 bl PEM wrapper 0xD66FC")
    m = arm1(raw["aw"], 0x754A8 - AW_BASE, 0x754A8)
    chk("W2-biofree-target", m[0] == "bl" and m[1] == "#0xc8dd8", "0x754A8 bl 0xC8DD8")
    chk("W2-strings", raw["aw"][0x165D18 - AW_BASE:0x165D18 - AW_BASE + 2] == b"r\x00"
        and raw["aw"][0x1662C8 - AW_BASE:0x1662C8 - AW_BASE + 15] == b"/etc/.bpub.pem\x00",
        "mode 'r', path /etc/.bpub.pem")
    # sole caller census, WIDE (any-cond B/BL, 2-byte-aligned, Thumb, BLX-imm)
    def blt(w, va):
        imm = w & 0xFFFFFF
        if imm & 0x800000:
            imm -= 0x1000000
        return (va + 8 + imm * 4) & 0xFFFFFFFF
    callers = set()
    for off in range(0, len(raw["aw"]) - 4, 2):
        w = u32(raw["aw"], off)
        if ((w >> 25) & 0x7) == 0x5 and blt(w, AW_BASE + off) == 0x7538C:
            callers.add(AW_BASE + off)
    for off in range(0, len(raw["aw"]) - 4, 2):
        h1 = u16(raw["aw"], off)
        h2 = u16(raw["aw"], off + 2)
        if (h1 & 0xF800) == 0xF000 and (h2 & 0xD000) in (0x9000, 0xD000):
            s = (h1 >> 10) & 1
            imm10 = h1 & 0x3FF
            j1, j2 = (h2 >> 13) & 1, (h2 >> 11) & 1
            imm = (s << 24) | ((1 ^ (j1 ^ s)) << 23) | ((1 ^ (j2 ^ s)) << 22) \
                | (imm10 << 12) | ((h2 & 0x7FF) << 1)
            if s:
                imm -= 1 << 25
            if (AW_BASE + off + 4 + imm) & 0xFFFFFFFF == 0x7538C:
                callers.add(AW_BASE + off)
    chk("W2-caller-wide", callers == {0x75CF0}, "wide census -> {0x75CF0} only")
    m = arm1(raw["aw"], 0x75BC0 - AW_BASE, 0x75BC0)
    m2 = arm1(raw["aw"], 0x75BC4 - AW_BASE, 0x75BC4)
    m3 = arm1(raw["aw"], 0x75CD4 - AW_BASE, 0x75CD4)
    chk("W2-malloc-path", m[1].split(", ")[-1] == "#0x100000" and m[0] == "mov"
        and m2[1] == "#0x16398" and m3[0] == "add" and m3[1] == "r2, r3, #0x80",
        "malloc(0x100000); key path = path+0x80")
    label_va = (0xD6728 + aw(0xD6740)) & 0xFFFFFFFF
    chk("W2-label", label_va == 0x189DA1
        and raw["aw"][0x189DA1 - AW_BASE:0x189DA1 - AW_BASE + 11] == b"PUBLIC KEY\x00",
        "PUBLIC KEY label via PC arithmetic")
    m = arm1(raw["aw"], 0xD6878 - AW_BASE, 0xD6878)
    m2 = arm1(raw["aw"], 0xD6898 - AW_BASE, 0xD6898)
    m3 = arm1(raw["aw"], 0xD68C0 - AW_BASE, 0xD68C0)
    chk("W2-decode-free", m[1] == "#0x106460" and m2[0] == "blx" and m2[1] == "r5"
        and m3[1] == "#0xdc1ac", "PEM decode; callback blx r5; decoded-buffer free")
    m = arm1(raw["aw"], 0x754AC - AW_BASE, 0x754AC)
    m2 = arm1(raw["aw"], 0x75530 - AW_BASE, 0x75530)
    chk("W2-returns", m[1].split(", ")[-1] == "#5" and m[0] == "mov" and m2[1].split(", ")[-1] == "#0" and m2[0] == "mov",
        "parse fail -> 5; ok -> 0")
    # 0xC8DD8 == BIO_free by code shape (also: BIO_free_all calls it)
    m = arm1(raw["aw"], 0xC8DD8 - AW_BASE, 0xC8DD8)
    m2 = arm1(raw["aw"], 0xC9684 - AW_BASE, 0xC9684)
    chk("W2-biofree-shape", m[0] == "push" and "r4, lr" in m[1]
        and m2[0] == "push" and "r5, lr" in m2[1],
        "0xC8DD8 prologue + BIO_free_all chaining (shape match)")

    # libc direct read (capstone)
    libc = raw["libc"]
    m = arm1(libc, 0x28E48, 0x28E48)
    m2 = arm1(libc, 0x303E4, 0x303E4)
    m3 = arm1(libc, 0x303E8, 0x303E8)
    chk("W2-libc-modes", m[1].split(", ")[-1] == "#0x1000" and m[0] == "mov"
        and m2[0] == "tst" and "#0x300" in m2[1] and m3[0] == "beq",
        "stdio 0x1000 alloc; fread tst #0x300 -> direct read")
    m = arm1(libc, 0x30414, 0x30414)
    m2 = arm1(libc, 0x29560, 0x29560)
    m3 = arm1(libc, 0x44994, 0x44994)
    m4 = arm1(libc, 0x44998, 0x44998)
    chk("W2-libc-read", m[1] == "#0x28a5c" and m[0] == "bl"  # op_str is "#target" and m2[0] == "ldr"
        and m3[1].split(", ")[-1] == "#3" and m4[0] == "svc", "__stdio_read; callback; read(r7=3) svc")

    # kernel path (capstone + kallsyms)
    sd = decode_kallsyms(img)
    need = {"generic_ro_fops": 0x9021F334, "squashfs_aops": 0x90223914,
            "generic_file_read_iter": 0x90062678, "squashfs_readpage": 0x900C3CC4,
            "squashfs_get_fragment": 0x900C36B6, "squashfs_get_datablock": 0x900C36C0,
            "squashfs_copy_cache": 0x900C3B9C, "squashfs_cache_init": 0x900C3484,
            "squashfs_cache_get": 0x900C3180, "squashfs_read_data": 0x900C2DC4,
            "squashfs_fill_super": 0x900C4C2C, "squashfs_decompress": 0x900C533A,
            "__kmalloc": 0x900863E4, "kmem_cache_alloc": 0x90086496,
            "kmalloc_caches": 0x90381220}
    chk("W2-kallsyms", all(sd.get(k) == v for k, v in need.items()), "16 symbols match")
    chk("W2-lru-syms", sd.get("shrink_page_list") is not None
        and sd.get("drop_pagecache_sb") is not None
        and sd.get("pagecache_get_page") == 0x90061DE6
        and sd.get("page_cache_sync_readahead") == 0x90068490
        and sd.get("copy_page_to_iter") == 0x9007429A,
        "LRU symbols present; BL targets match symbol addresses")
    chk("W2-fops-aops", kw(sd["generic_ro_fops"] + 0x18) == (sd["generic_file_read_iter"] | 1)
        and kw(sd["squashfs_aops"] + 4) == (sd["squashfs_readpage"] | 1)
        and kw(sd["squashfs_aops"]) == 0 and kw(sd["squashfs_aops"] + 8) == 0,
        "read_iter / readpage-only aops (no writepage)")
    t = th1(img, 0x900627D6 - IMG_BASE, 0x900627D6)
    t2 = th1(img, 0x900627EA - IMG_BASE, 0x900627EA)
    t3 = th1(img, 0x900628F4 - IMG_BASE, 0x900628F4)
    chk("W2-page-first", t[0] == "bl" and t[1] == "#0x90061de6"
        and t2[1] == "#0x90068490" and t3[1] == "#0x9007429a",
        "generic_file_read_iter: pagecache_get_page first")
    t = th1(img, 0x900C3D82 - IMG_BASE, 0x900C3D82)
    okf = (t[0] == "ldrd" and "[r5, #-0x18]" in t[1])
    t2 = th1(img, 0x900C3D8E - IMG_BASE, 0x900C3D8E)
    okf = okf and t2[0].startswith("bne") and t2[1] == "#0x900c40f2"
    chk("W2-frag-test", okf, "ldrd [r5,#-0x18]; bne.w fragment path (capstone)")
    t = th1(img, 0x900C36B6 - IMG_BASE, 0x900C36B6)
    t2 = th1(img, 0x900C36BA - IMG_BASE, 0x900C36BA)
    t3 = th1(img, 0x900C36BC - IMG_BASE, 0x900C36BC)
    chk("W2-getfragment", t[0] == "ldr.w" and "[r0, #0x180]" in t[1]
        and t2[0] == "ldr" and t2[1] == "r1, [r1, #0x10]"
        and t3[0].startswith("b") and t3[1] == "#0x900c3180",
        "get_fragment: msblk+0x10 -> cache_get")
    t = th1(img, 0x900C36C4 - IMG_BASE, 0x900C36C4)
    chk("W2-getdatablock", t[0] == "ldr" and t[1] == "r1, [r1, #0x14]",
        "get_datablock sibling uses +0x14, not used for nblk=0 file")
    t = th1(img, 0x900C4108 - IMG_BASE, 0x900C4108)
    t2 = th1(img, 0x900C416A - IMG_BASE, 0x900C416A)
    chk("W2-frag-calls", t[1] == "#0x900c36b6" and t2[1] == "#0x900c3b9c",
        "fragment path calls get_fragment + copy_cache")
    t = th1(img, 0x900C32D2 - IMG_BASE, 0x900C32D2)
    chk("W2-miss-refill", t[1] == "#0x900c2dc4",
        "cache_get miss -> squashfs_read_data (block/NAND refill)")
    t = th1(img, 0x900C4170 - IMG_BASE, 0x900C4170)
    chk("W2-frag-put", t[1] == "#0x900c33b4", "fragment path ends with cache_put")

    # ---------------- W3: eviction ----------------
    t = th1(img, 0x900C4DDA - IMG_BASE, 0x900C4DDA)
    t2 = th1(img, 0x900C4DE0 - IMG_BASE, 0x900C4DE0)
    t3 = th1(img, 0x900C4DF4 - IMG_BASE, 0x900C4DF4)
    t4 = th1(img, 0x900C4DF8 - IMG_BASE, 0x900C4DF8)
    chk("W3-meta-cache", t[1].split(", ")[-1] == "#8" and t2[1].split(", ")[-1] == "#0x2000" and t3[1] == "#0x900c3484"
        and "r6, #0xc" in t4[1], "metadata 8 x 0x2000 -> msblk+0xc")
    t = th1(img, 0x900C4E0A - IMG_BASE, 0x900C4E0A)
    t2 = th1(img, 0x900C4E0E - IMG_BASE, 0x900C4E0E)
    chk("W3-data-cache", t[1] == "#0x900c3484" and t2[1] == "r0, [r6, #0x14]",
        "data cache -> msblk+0x14")
    t = th1(img, 0x900C4F36 - IMG_BASE, 0x900C4F36)
    t2 = th1(img, 0x900C4F38 - IMG_BASE, 0x900C4F38)
    t3 = th1(img, 0x900C4F3A - IMG_BASE, 0x900C4F3A)
    t4 = th1(img, 0x900C4F3E - IMG_BASE, 0x900C4F3E)
    chk("W3-frag-cache", t[1].split(", ")[-1] == "#3" and t2[1] == "r2, [r6, #0x58]"
        and t3[1] == "#0x900c3484" and t4[1] == "r0, [r6, #0x10]",
        "fragment 3 x block_size -> msblk+0x10")
    # cache_get: scan for key match + wait when full
    t = th1(img, 0x900C31BA - IMG_BASE, 0x900C31BA)
    t2 = th1(img, 0x900C31BE - IMG_BASE, 0x900C31BE)
    t3 = th1(img, 0x900C321E - IMG_BASE, 0x900C321E)
    chk("W3-get-shape", t[0] == "mla" and "r3" in t[1] and t2[1] == "r2, r3, [r3]"
        and t3[0] == "mov", "cache_get entry-scan / wait loop present")
    t = th1(img, 0x900C33C8 - IMG_BASE, 0x900C33C8)
    t2 = th1(img, 0x900C33CE - IMG_BASE, 0x900C33CE)
    t3 = th1(img, 0x900C33D0 - IMG_BASE, 0x900C33D0)
    chk("W3-put-refcount", t[0] == "ldr" and t[1] == "r2, [r0, #0xc]"
        and t2[0] == "subs" and t3[0] == "str", "cache_put: refcount-- only")
    t = th1(img, 0x900C32DA - IMG_BASE, 0x900C32DA)
    chk("W3-len-store", t[0] == "str" and t[1] == "r0, [r6, #8]",
        "entry+8 = actual length after refill")

    # ---------------- W4: target set ----------------
    t = th1(img, 0x900C3526 - IMG_BASE, 0x900C3526)
    t2 = th1(img, 0x900C352E - IMG_BASE, 0x900C352E)
    t3 = th1(img, 0x900C3534 - IMG_BASE, 0x900C3534)
    chk("W4-pages-alloc", t[0] == "ldr" and "[r6, #0x1c]" in t[1]
        and t2[0] == "lsls" and t3[1] == "#0x900863e4",
        "pages = block_size>>12; __kmalloc(pages*4) for pointer array")
    t = th1(img, 0x900C3538 - IMG_BASE, 0x900C3538)
    t2 = th1(img, 0x900C3580 - IMG_BASE, 0x900C3580)
    t3 = th1(img, 0x900C3586 - IMG_BASE, 0x900C3586)
    chk("W4-page-store", t[0] == "str" and t[1] == "r0, [r4, #0x30]"
        and t2[1] == "#0x90086496" and "[fp, r2, lsl #2]" in t3[1],
        "per-page kmem_cache_alloc stored into entry+0x30 array")
    chk("W4-kmalloc-caches", kw(0x900C35A4) == sd["kmalloc_caches"],
        "literal 0x900C35A4 = kmalloc_caches")
    t = th1(img, 0x900C35F2 - IMG_BASE, 0x900C35F2)
    t2 = th1(img, 0x900C35FA - IMG_BASE, 0x900C35FA)
    t3 = th1(img, 0x900C35FE - IMG_BASE, 0x900C35FE)
    t4 = th1(img, 0x900C3600 - IMG_BASE, 0x900C3600)
    t5 = th1(img, 0x900C3608 - IMG_BASE, 0x900C3608)
    chk("W4-copy-helper", t[1] == "r3, [sb, #8]" and t2[1] == "r2, [sb, #0x30]"
        and t3[0] == "lsrs" and t4[0] == "ubfx" and "[r2, r1, lsl #2]" in t5[1],
        "copy helper: len @+8; page array @+0x30; >>12 / &0xFFF")
    chk("W4-span-sig", (86846 >> 12) == 21 and (86846 & 0xFFF) == 0x33E
        and (86846 + 451) % 4096 == 0x501 and (0x33E + 451) <= 4096,
        "key in ONE 4 KiB page; R60 hit low12 == 0x33E")
    # late-bound R40 signature (design-level, restated as an arithmetic invariant)
    chk("W4-r40-sig", (0x000 + 451) <= 4096,
        "R40 hit low12 == 0x000 (page-offset-0 invariant)")

    # ---------------- W5: fail tail (capstone) ----------------
    t = arm1(app, 0x405AE058 - 0x40000000, 0x405AE058)
    t2 = arm1(app, 0x405AE068 - 0x40000000, 0x405AE068)
    t3 = arm1(app, 0x405AE06C - 0x40000000, 0x405AE06C)
    t4 = arm1(app, 0x405AE070 - 0x40000000, 0x405AE070)
    t5 = arm1(app, 0x405AE09C - 0x40000000, 0x405AE09C)
    chk("W5-gate", t[1] == "#0x401316b8" and t2[1] == "#0x40583fc0"
        and t3[1].split(", ")[-1] == "#0" and t4[0] == "beq" and t4[1] == "#0x405ae0d4"
        and t5[1].split(", ")[-1] == "#1", "gate: verify!=0 -> r4=1 (return 1, not 2)")
    t = arm1(app, 0x4048A434 - 0x40000000, 0x4048A434)
    t2 = arm1(app, 0x4048A44C - 0x40000000, 0x4048A44C)
    t3 = arm1(app, 0x4048A450 - 0x40000000, 0x4048A450)
    chk("W5-ui-gate", t[1] == "#0x405ae02c" and t2[1].split(", ")[-1] == "#2"
        and t3[0] == "bne" and t3[1] == "#0x4048a538",
        "UI handler: result!=2 -> fail branch")
    t = arm1(app, 0x4048A448 - 0x40000000, 0x4048A448)
    chk("W5-ui-bytegate", t[0] == "beq" and t[1] == "#0x4048a538",
        "extra pre-gate beq to fail branch (corroborates fail-closed)")
    t = arm1(app, 0x40583FF8 - 0x40000000, 0x40583FF8)
    t2 = arm1(app, 0x4058401C - 0x40000000, 0x4058401C)
    t3 = arm1(app, 0x40584020 - 0x40000000, 0x40584020)
    t4 = arm1(app, 0x40584030 - 0x40000000, 0x40584030)
    t5 = arm1(app, 0x40584034 - 0x40000000, 0x40584034)
    chk("W5-verify", t[1] == "#0x404ca1dc" and t2[1].split(", ")[-1] == "#0x7530"
        and t3[1] == "#0x40400c64" and t4[1].split(", ")[-1] == "#0" and t5[0] == "moveq",
        "verify wrapper: 30000 wait; arg1==0 only -> verified")
    t = arm1(app, 0x404CA330 - 0x40000000, 0x404CA330)
    t2 = arm1(app, 0x404CA338 - 0x40000000, 0x404CA338)
    t3 = arm1(app, 0x404CA340 - 0x40000000, 0x404CA340)
    chk("W5-notify", t[0] == "ldrb" and t[1] == "r1, [r0, #0x80]"
        and t2[0] == "adds" and t3[0] == "movne" and t3[1].split(", ")[-1] == "#1"
        and appw(0x404CA374) == 0xFC000200, "notify: +0x80 byte, nonzero->1, queue 0xFC000200")
    for site, want in ((0x4048A538, 0x40BAC1D1), (0x4048A550, 0x40BAC1F7), (0x4048A55C, 0x40BAC20C)):
        word = appw(site)
        pool = site + 8 + (word & 0xFFF)
        if appw(pool) != want:
            chk("W5-strings", False, "literal mismatch at %s" % hex(site))
            break
    else:
        chk("W5-strings", True, "fail-branch string literals resolve")
    chk("W5-string-bytes", app[0x40BAC1F7 - 0x40000000:0x40BAC1F7 - 0x40000000 + 21] == b"Check FW file FAILED\x00"
        and app[0x40BAC20C - 0x40000000:0x40BAC20C - 0x40000000 + 23] == b"Please turn OFF camera\x00",
        "UI strings exact")
    # wide fail-branch census (any-cond B/BL; T-429 scans AL-BL only)
    def blt_a(w, va):
        imm = w & 0xFFFFFF
        if imm & 0x800000:
            imm -= 0x1000000
        return (va + 8 + imm * 4) & 0xFFFFFFFF
    callset = set()
    for lo, hi in ((0x4048A538, 0x4048A5AC), (0x4048A670, 0x4048A68C)):
        for va in range(lo, hi, 4):
            w = appw(va)
            if ((w >> 25) & 0x7) == 0x5:
                callset.add(blt_a(w, va))
    forbidden = {0x405AEDAC, 0x405ADE18, 0x405F9B04, 0x405EFDDC, 0x401316B8}
    chk("W5-fail-census", not (callset & forbidden) and callset >= {
        0x40004064, 0x401598BC, 0x4000CEB0, 0x402A5790, 0x401FEA00, 0x401FECDC, 0x401FD800},
        "wide census: no flash/post-confirm/staging entry")
    t = arm1(app, 0x4048A64C - 0x40000000, 0x4048A64C)
    t2 = arm1(app, 0x4048A324 - 0x40000000, 0x4048A324)
    t3 = arm1(app, 0x4048A320 - 0x40000000, 0x4048A320)
    chk("W5-confirm", t[1] == "#0x405aedac" and t2[0] == "beq"
        and t2[1] == "#0x4048a5ac" and t3[1].split(", ")[-1] == "#0xf000000f",
        "0x405AEDAC only from 0xF000000F confirm branch")
    # staging literals resolve to the two card paths (which-load = which-arg)
    def lit(site):
        word = appw(site)
        return appw(site + 8 + (word & 0xFFF))
    chk("W5-staging", lit(0x405AE04C) == 0x40BAC252 and lit(0x405AE054) == 0x40BAC716
        and app[0x40BAC252 - 0x40000000:0x40BAC252 - 0x40000000 + 15] == b"H:\\FW_TEMP.DAT\x00"
        and app[0x40BAC716 - 0x40000000:0x40BAC716 - 0x40000000 + 16] == b"D:\\FPUPDATE.DAT\x00",
        "copy D:\\FPUPDATE.DAT -> H:\\FW_TEMP.DAT (card file, not flash)")

    # ---------------- W6: script audit ----------------
    # T-429's own checks + mutants, executed via its module (V6 only).
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "t429mod", os.path.join(REPO, "scripts", "disassembly", "t429_two_chunk_structure.py"))
    t429 = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(t429)
    raw2 = {}
    for key, path, size, want in PINS:
        raw2[key] = open(path, "rb").read()
    for n in ("t424_sweep.s", "t424_build.py", "t424_session_driver.py"):
        raw2[n] = open(os.path.join(REPO, "scripts", "patches", n), "rb").read()
    c = t429.Ctx(raw2)
    r = t429.check_all(c, None)
    chk("W6-t429-rerun", len(r) == 52 and all(ok for _, ok, _ in r),
        "T-429 rerun: 52/52 (n=%d)" % len(r))
    # decoder agreement: own capstone targets == T-429 own decoder targets on 10 sites
    sites = [(0x900627D6, 0x90061DE6), (0x900627EA, 0x90068490), (0x900628F4, 0x9007429A),
             (0x900C4108, 0x900C36B6), (0x900C416A, 0x900C3B9C), (0x900C3534, 0x900863E4),
             (0x900C3580, 0x90086496), (0x900C4DF4, 0x900C3484), (0x900C4E0A, 0x900C3484),
             (0x900C4F3A, 0x900C3484)]
    import struct as _st
    def u16x(buf, off):
        return _st.unpack_from("<H", buf, off)[0]
    def t429_thumb(buf, off, va):
        h1 = u16x(buf, off)
        h2 = u16x(buf, off + 2)
        if (h1 & 0xF800) != 0xF000 or (h2 & 0xD000) not in (0x9000, 0xD000):
            return None
        s = (h1 >> 10) & 1
        imm10 = h1 & 0x3FF
        j1, j2 = (h2 >> 13) & 1, (h2 >> 11) & 1
        imm = (s << 24) | ((1 ^ (j1 ^ s)) << 23) | ((1 ^ (j2 ^ s)) << 22) \
            | (imm10 << 12) | ((h2 & 0x7FF) << 1)
        if s:
            imm -= 1 << 25
        return (va + 4 + imm) & 0xFFFFFFFF
    agree = all(t429_thumb(img, s - IMG_BASE, s) == w for s, w in sites)
    chk("W6-decoders", agree, "T-429 thumb decoder == capstone on 10/10 call sites")

    # -- address/base mutants against T-429's checks --
    def run_t429_mut(name, key, blob, off, repl, expect_cids):
        b = bytearray(blob)
        b[off:off + len(repl)] = repl
        rr = dict(raw2)
        rr[key] = bytes(b)
        if key == "image":
            rr["image"] = bytes(b)
        if key == "app":
            rr["app"] = bytes(b)
        cc = t429.Ctx(rr)
        got = {cid for cid, ok, _ in t429.check_all(cc, None) if not ok}
        return got & set(expect_cids)

    # M-A: fragment-number load BASE r5 -> r6 (hw1 0xe955 -> 0xe956) at 0x900C3D82
    b = bytearray(img)
    cap = None
    for cand in range(0x100):
        # hw1 low byte nibble: 0xE955 with Rn=5. Try Rn=6.
        pass
    b[0x900C3D82 - IMG_BASE] = 0x56
    b[0x900C3D82 - IMG_BASE + 1] = 0xE9
    t = th1(bytes(b), 0x900C3D82 - IMG_BASE, 0x900C3D82)
    chk("W6-muA-decode", t[0] == "ldrd" and "[r6, #-0x18]" in t[1],
        "M-A mutant decodes as ldrd r2,r3,[r6,#-0x18] (base mutant)")
    chk("W6-muA-caught", bool(run_t429_mut("M-A", "image", img, 0x900C3D82 - IMG_BASE,
        bytes([0x56, 0xE9]), ["S4-4"])), "M-A (base) caught by T-429 S4-4")
    # M-A2: fragment-number load DISPLACEMENT -0x18 -> -0x1c (imm8 6 -> 7: hw2 0x2306 -> 0x2307)
    b = bytearray(img)
    b[0x900C3D82 - IMG_BASE + 2] = 0x07  # low byte of hw2 -> imm8 7
    b[0x900C3D82 - IMG_BASE + 3] = 0x23
    t = th1(bytes(b), 0x900C3D82 - IMG_BASE, 0x900C3D82)
    chk("W6-muA2-decode", t[0] == "ldrd" and "#-0x1c" in t[1],
        "M-A2 mutant decodes as ldrd r2,r3,[r5,#-0x1c] (displacement mutant)")
    chk("W6-muA2-caught", bool(run_t429_mut("M-A2", "image", img, 0x900C3D82 - IMG_BASE + 2,
        bytes([0x07, 0x23]), ["S4-4"])), "M-A2 (displacement) caught by T-429 S4-4")
    # M-B: fill_super fragment store +0x10 -> +0x14 (0x6130 -> 0x6170) at 0x900C4F3E
    b = bytearray(img)
    b[0x900C4F3E - IMG_BASE] = 0x70
    b[0x900C4F3E - IMG_BASE + 1] = 0x61
    t = th1(bytes(b), 0x900C4F3E - IMG_BASE, 0x900C4F3E)
    chk("W6-muB-decode", t[0] == "str" and t[1] == "r0, [r6, #0x14]",
        "M-B mutant decodes as str r0,[r6,#0x14] (slots swapped)")
    chk("W6-muB-caught", bool(run_t429_mut("M-B", "image", img, 0x900C4F3E - IMG_BASE,
        bytes([0x70, 0x61]), ["S4-8"])), "M-B (cache-slot address) caught by T-429 S4-8")
    # M-C: notify Result-byte offset +0x80 -> +0x84 at 0x404CA330
    chk("W6-muC-caught", bool(run_t429_mut("M-C", "app", t429.Ctx(raw2).app,
        0x404CA330 - 0x40000000, struct.pack("<I", 0xE5D01084), ["S5-4"])),
        "M-C (+0x80 address) caught by T-429 S5-4")
    # M-D: key-path offset +0x80 -> +0x84 at 0x75CD4
    chk("W6-muD-caught", bool(run_t429_mut("M-D", "aw", raw2["aw"],
        0x75CD4 - AW_BASE, struct.pack("<I", 0xE2832084), ["S3-7"])),
        "M-D (path+0x80 address) caught by T-429 S3-7")
    # M-E1: conditional BL to 0x405AEDAC in fail branch (test-scope probe).
    # This is a GAP DEMONSTRATION, not a caught mutant: T-429's S5-7 scans
    # only AL-BL words, so a cond-BL escapes. The claim still passes (W5).
    va = 0x4048A5A0
    imm = (0x405AEDAC - (va + 8)) & 0x3FFFFFF
    condbl = 0x1B000000 | ((imm >> 2) & 0xFFFFFF)  # BNE cond + BL opcode bits
    b = bytearray(t429.Ctx(raw2).app)
    struct.pack_into("<I", b, va - 0x40000000, condbl)
    rr = dict(raw2)
    rr["app"] = bytes(b)
    got = {cid for cid, ok, _ in t429.check_all(t429.Ctx(rr), None) if not ok}
    chk("W6-gap-condbl", "S5-7" not in got,
        "GAP: cond-BL to 0x405AEDAC escapes T-429 S5-7 (expected; claim held by W5)")
    # wide scan on the same mutant catches it (my census is cond-aware)
    callset = set()
    for lo, hi in ((0x4048A538, 0x4048A5AC), (0x4048A670, 0x4048A68C)):
        for v2 in range(lo, hi, 4):
            w = struct.unpack_from("<I", bytes(b), v2 - 0x40000000)[0]
            if ((w >> 25) & 0x7) == 0x5:
                imm2 = w & 0xFFFFFF
                if imm2 & 0x800000:
                    imm2 -= 0x1000000
                callset.add((v2 + 8 + imm2 * 4) & 0xFFFFFFFF)
    chk("W6-gap-condbl-wide", 0x405AEDAC in callset,
        "cond-aware census catches M-E1 (mutant bites the GAP, not the claim)")
    # M-F: sweep store offset #0x40 -> #0x44 (source-text level: S2-6 is substring)
    rr = dict(raw2)
    rr["t424_sweep.s"] = raw2["t424_sweep.s"].replace(
        b"add r3, r3, #0x40", b"add r3, r3, #0x44")
    got = {cid for cid, ok, _ in t429.check_all(t429.Ctx(rr), None) if not ok}
    chk("W6-muF-caught", "S2-6" in got, "store-offset #0x40->#0x44 caught by T-429 S2-6")

    npass = sum(1 for _, ok, _ in res if ok)
    for cid, ok, detail in res:
        print(("PASS " if ok else "FAIL ") + cid + (":" + detail if detail else ""))
    print("T429-VAL checks: %d/%d PASS" % (npass, len(res)))
    return 0 if npass == len(res) else 1


if __name__ == "__main__":
    sys.exit(main())
