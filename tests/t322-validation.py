#!/usr/bin/env python3
"""T-322 (validation of T-321, Linear XHF-546) — independent re-derivation.

Static, offline, read-only, bounded. The zImage is decompressed IN MEMORY ONLY
(nothing is written under firmware/); the SquashFS plaintext slice is scanned,
never decompressed. Every input is size+SHA-256 pinned and a mismatch exits 2
before any content check. Exit 0 = all checks passed, 1 = a check failed.

This script is written independently of the analyst's t321 script: it uses its
own byte scanner, its own minimal FDT parser, its own kallsyms decoder, its own
Thumb branch/literal decoders and its own expand-immediate routine. The
analyst's numbers below are treated as the CLAIM LIST only; each check
re-derives the value from the raw bytes and compares.

Deterministic: two consecutive runs are byte-identical (no timestamps, no
absolute paths in the output, no set-iteration order).
"""
import hashlib
import struct
import sys
import zlib
from pathlib import Path

sys.dont_write_bytecode = True
REPO = Path(__file__).resolve().parents[1]

# Pinned inputs (claim list; recomputed below, fail-closed).
Z_REL = "firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin"
Z_SIZE = 2084976
Z_SHA = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
SQ_REL = "firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin"
SQ_SIZE = 9497344
SQ_SHA = "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"
APP_REL = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
APP_SIZE = 14910464
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
UPD_REL = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
UPD_SIZE = 666112
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
CT_REL = "firmware/original/2.00/FPUPDATE.DAT"
CT_SIZE = 165795434
CT_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
IMG_SIZE = 3486368
IMG_SHA = "d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87"
IMG_BASE = 0x90008000  # file offset 0 -> this VA (T-130/T-298 premise, re-checked via symbols)
GZ_OFF = 0x3193
GZ_END = 0x1FD037
Z_IN_CT = 0x82C3D20
SQ_IN_CT = 0x86C3D20
APP_IN_CT = 0x8FE3D20

TAG_CORE = 0x54410001
TAG_MEM = 0x54410002
TAG_CMD = 0x54410009
FDT_LE = bytes([0xD0, 0x0D, 0xFE, 0xED])
FDT_BE = bytes([0xED, 0xFE, 0x0D, 0xD0])

CHECKS = []


def ck(cid, cond, detail=""):
    CHECKS.append(bool(cond))
    print(("PASS " if cond else "FAIL ") + cid + ("  " + detail if detail else ""))
    return bool(cond)


class Gate(RuntimeError):
    pass


def load_pinned(rel, size, sha):
    p = REPO / rel
    if not p.is_file():
        raise Gate("missing input " + Path(rel).name)
    data = p.read_bytes()
    if len(data) != size:
        raise Gate("size mismatch " + Path(rel).name)
    got = hashlib.sha256(data).hexdigest()
    if got != sha:
        raise Gate("sha mismatch " + Path(rel).name + ": " + got)
    ck("G1 size " + Path(rel).name, True, str(size))
    ck("G2 sha " + Path(rel).name, True, got[:16])
    return data


def inflate_at(z, off):
    if z[off:off + 3] != bytes([0x1F, 0x8B, 0x08]):
        raise Gate("no gzip magic at 0x%x" % off)
    d = zlib.decompressobj(31)
    try:
        img = d.decompress(z[off:]) + d.flush()
    except zlib.error as e:
        raise Gate("gzip inflate failed: %s" % e) from e
    if not d.eof:
        raise Gate("gzip did not reach EOF")
    return img, len(d.unused_data), len(z) - len(d.unused_data), hashlib.sha256(img).hexdigest()


def positions(buf, pat, cap=256):
    out = []
    i = buf.find(pat)
    while i >= 0 and len(out) < cap:
        out.append(i)
        i = buf.find(pat, i + 1)
    return out


def word_le(buf, fileoff):
    return struct.unpack_from("<I", buf, fileoff)[0]


def half(img, va):
    return struct.unpack_from("<H", img, va - IMG_BASE)[0]


def word(img, va):
    return struct.unpack_from("<I", img, va - IMG_BASE)[0]


def cstr(img, va, n=96):
    o = va - IMG_BASE
    return img[o:o + n].split(b"\x00")[0].decode("latin-1")


# --- independent minimal FDT parser (own implementation) ---
class BadFdt(ValueError):
    pass


def parse_fdt(blob, base=0):
    if base + 40 > len(blob):
        raise BadFdt("short")
    (magic, total, o_strut, o_str, o_rsv, ver, lcv, _cpu, s_str, s_strut) = struct.unpack_from(
        ">10I", blob, base)
    if magic != 0xD00DFEED:
        raise BadFdt("magic")
    if total < 40 or base + total > len(blob):
        raise BadFdt("total")
    if ver < 16 or lcv > ver:
        raise BadFdt("version")
    for o, s in ((o_strut, s_strut), (o_str, s_str), (o_rsv, 16)):
        if o < 40 or o + s > total:
            raise BadFdt("block")
    table = blob[base + o_str: base + o_str + s_str]
    cur = base + o_strut
    stop = base + o_strut + s_strut
    stack = []
    regs = []
    done = False
    while cur + 4 <= stop:
        (tok,) = struct.unpack_from(">I", blob, cur)
        cur += 4
        if tok == 1:
            z = blob.index(b"\x00", cur, stop)
            stack.append(blob[cur:z].decode("latin-1") or "/")
            cur = (z + 4) & ~3
        elif tok == 2:
            if not stack:
                raise BadFdt("unbalanced")
            stack.pop()
        elif tok == 3:
            nbytes, noff = struct.unpack_from(">II", blob, cur)
            cur += 8
            if noff >= len(table):
                raise BadFdt("nameoff")
            z = table.index(b"\x00", noff)
            pname = table[noff:z].decode("latin-1")
            if cur + nbytes > stop:
                raise BadFdt("value")
            val = blob[cur:cur + nbytes]
            if pname == "reg":
                if nbytes % 4:
                    raise BadFdt("reg")
                regs.append(list(struct.unpack(">%dI" % (nbytes // 4), val)))
            cur = (cur + nbytes + 3) & ~3
        elif tok == 4:
            continue
        elif tok == 9:
            done = True
            break
        else:
            raise BadFdt("token")
    if not done or stack:
        raise BadFdt("no end / unbalanced")
    return regs


def make_fdt():
    tab = b"#address-cells\x00#size-cells\x00reg\x00"
    def off(s):
        return tab.index(s.encode() + b"\x00")
    def begin(n):
        b = n.encode() + b"\x00"
        return struct.pack(">I", 1) + b + b"\x00" * ((4 - len(b) % 4) % 4)
    def prop(n, v):
        return struct.pack(">III", 3, len(v), off(n)) + v + b"\x00" * ((4 - len(v) % 4) % 4)
    body = b""
    body += begin("")
    body += prop("#address-cells", struct.pack(">I", 1))
    body += prop("#size-cells", struct.pack(">I", 1))
    body += begin("memory@0") + prop("reg", struct.pack(">II", 0, 0x10000))
    body += struct.pack(">I", 2)
    body += begin("sram@3f000000") + prop("reg", struct.pack(">II", 0x3F000000, 0x10000))
    body += struct.pack(">I", 2) + struct.pack(">I", 2) + struct.pack(">I", 9)
    rsv = b"\x00" * 16
    o_r = 40
    o_s = o_r + len(rsv)
    o_t = o_s + len(body)
    hdr = struct.pack(">10I", 0xD00DFEED, o_t + len(tab), o_s, o_t, o_r, 17, 16, 0, len(tab), len(body))
    return hdr + rsv + body + tab


def expand12(c):
    # ARMv7 ThumbExpandImm, written from the architecture reference.
    if (c >> 10) == 0:  # patterns 00XY (top two bits of imm12 clear)
        k = (c >> 8) & 3
        b = c & 0xFF
        if k == 0:
            return b
        if k == 1:
            return (b << 24) | (b << 16)
        if k == 2:
            return (b << 24) | (b << 8)
        return (b << 24) | (b << 16) | (b << 8) | b
    r = (c >> 7) & 0x1F
    v = 0x80 | (c & 0x7F)
    return v if r == 0 else ((v >> r) | (v << (32 - r))) & 0xFFFFFFFF


def dump_pairs(img, start, stop):
    out = []
    pend = None
    va = start
    while va < stop:
        h = half(img, va)
        # LDR r0,[PC,#imm8*4] (T1): 01001 Rt(3) imm8
        if (h & 0xF800) == 0x4800 and ((h >> 8) & 7) == 0:
            pend = word(img, ((va + 4) & ~3) + (h & 0xFF) * 4)
            va += 2
        # MOVW T3: F24x Fxxx
        elif (h & 0xFBF0) == 0xF240:
            h2 = half(img, va + 2)
            imm = (((h >> 10) & 0xF) << 12) | (((h2 >> 12) & 7) << 8) | (h2 & 0xFF)
            rd = (h2 >> 8) & 0xF
            if rd == 0:
                pend = imm
            elif rd == 1 and pend is not None:
                out.append((pend, imm))
                pend = None
            va += 4
        # MOV.W (modified immediate) T2: F04F/F44F
        elif (h & 0xFBEF) == 0xF04F:
            h2 = half(img, va + 2)
            cc = (((h >> 10) & 1) << 11) | (((h2 >> 12) & 7) << 8) | (h2 & 0xFF)
            imm = expand12(cc)
            rd = (h2 >> 8) & 0xF
            if rd == 0:
                pend = imm
            elif rd == 1 and pend is not None:
                out.append((pend, imm))
                pend = None
            va += 4
        # MOVS imm8 (16-bit): 00100 Rd imm8
        elif (h & 0xF800) == 0x2000:
            rd = (h >> 8) & 7
            if rd == 0:
                pend = h & 0xFF
            elif rd == 1 and pend is not None:
                out.append((pend, h & 0xFF))
                pend = None
            va += 2
        elif (h & 0xF800) == 0xF000:  # BL / BLX is 4 bytes
            va += 4
        else:
            va += 2
    return out


def kallsyms(img):
    n, a_tab, n_tab, t_tab, i_tab = 31617, 0x232D40, 0x251B60, 0x2A9EA0, 0x2AA230
    idx = [struct.unpack_from("<H", img, i_tab + 2 * i)[0] for i in range(256)]
    pool = []
    for ix in idx:
        e = img.index(b"\x00", t_tab + ix)
        pool.append(img[t_tab + ix:e].decode("latin-1"))
    rows = []
    o = n_tab
    for i in range(n):
        ln = img[o]
        o += 1
        chars = []
        first = True
        for _ in range(ln):
            for ch in pool[img[o]]:
                if first:
                    first = False
                else:
                    chars.append(ch)
            o += 1
        rows.append((struct.unpack_from("<I", img, a_tab + 4 * i)[0], "".join(chars)))
    rows.sort()
    return rows


def bcond_tgt(va):
    imm = half(img, va) & 0xFF
    if imm >= 128:
        imm -= 256
    return va + 4 + imm * 2


def buncond_tgt(va):
    imm = half(img, va) & 0x7FF
    if imm >= 1024:
        imm -= 2048
    return va + 4 + imm * 2


def cbz_tgt(va):
    h = half(img, va)
    imm = (((h >> 10) & 1) << 6) | (((h >> 3) & 0x1F) << 1)
    return va + 4 + imm


def lit_tgt(va):
    return ((va + 4) & ~3) + (half(img, va) & 0xFF) * 4


def main():
    global img
    z = load_pinned(Z_REL, Z_SIZE, Z_SHA)
    sq = load_pinned(SQ_REL, SQ_SIZE, SQ_SHA)
    app = load_pinned(APP_REL, APP_SIZE, APP_SHA)
    upd = load_pinned(UPD_REL, UPD_SIZE, UPD_SHA)
    ct = load_pinned(CT_REL, CT_SIZE, CT_SHA)
    img, unused, member_end, img_sha = inflate_at(z, GZ_OFF)
    ck("G3 Image size", len(img) == IMG_SIZE, str(len(img)))
    ck("G4 Image sha", img_sha == IMG_SHA, img_sha[:16])
    ck("G5 gzip unused 57", unused == 57, str(unused))
    ck("G6 gzip member end", member_end == GZ_END, hex(member_end))
    # zImage header: magic at +0x24, the size word at +0x2C (correction necessity).
    hw_magic = word_le(z, 0x24)
    hw_size = word_le(z, 0x2C)
    ck("G7 zImage magic at +0x24", hw_magic == 0x016F2818, hex(hw_magic))
    ck("G8 zImage size at +0x2C equals slice length", hw_size == Z_SIZE, hex(hw_size))

    # ---- scoped FDT absence over six images (every byte offset) ----
    six = [("Image", img), ("zImage", z), ("SquashFSplain", sq), ("APP", app),
           ("UPD", upd), ("container", ct)]
    for name, buf in six:
        le = positions(buf, FDT_LE)
        be = positions(buf, FDT_BE)
        ck("S1 FDT absent in " + name, len(le) == 0 and len(be) == 0,
           "le=%d be=%d" % (len(le), len(be)))
    gap_lo = Z_IN_CT + Z_SIZE
    gap_hi = SQ_IN_CT
    ck("S2 gap length", gap_hi - gap_lo == 2109328, str(gap_hi - gap_lo))
    ck("S3 gap all zero", not any(ct[gap_lo:gap_hi]), "[0x%x,0x%x)" % (gap_lo, gap_hi))
    ck("S4 zImage maps into container", ct[Z_IN_CT:Z_IN_CT + 8] == z[0:8])

    # ---- parser control (own parser, own synthetic blob) ----
    blob = make_fdt()
    held = b"\x00" * 0x100 + blob
    ck("S5 control magic found at 0x100", positions(held, FDT_LE) == [0x100])
    regs = parse_fdt(held, 0x100)
    ck("S6 control regs decoded", regs == [[0, 0x10000], [0x3F000000, 0x10000]], str(regs))
    # magic at odd offset and at the very end must be found (every-offset + boundary).
    odd = b"\x00" * 0x101 + blob
    ck("S7 control odd-offset found", positions(odd, FDT_LE) == [0x101])
    tail = b"\x00" * 64 + FDT_LE
    ck("S8 control end-aligned found", positions(tail, FDT_LE) == [64])
    def rejects(b):
        try:
            parse_fdt(b, 0)
        except BadFdt:
            return True
        return False
    bm = bytearray(blob)
    bm[0:4] = bytes([0xD0, 0x0D, 0xFE, 0xEE])
    bt = bytearray(blob)
    struct.pack_into(">I", bt, 4, 0x100000)
    # FDT END mutant: replace the last struct-block word (the END token) with NOP.
    o_s = struct.unpack_from(">I", blob, 8)[0]
    s_s = struct.unpack_from(">I", blob, 36)[0]
    be4 = bytearray(blob)
    struct.pack_into(">I", be4, o_s + s_s - 4, 4)
    bs = bytearray(blob)
    struct.pack_into(">I", bs, o_s + 12, 0xFFFF)
    ck("S9 parser rejects magic mutant", rejects(bytes(bm)))
    ck("S10 parser rejects totalsize mutant", rejects(bytes(bt)))
    ck("S11 parser rejects truncated", rejects(blob[:-8]))
    ck("S12 parser rejects missing-END mutant", rejects(bytes(be4)))
    ck("S13 parser rejects name-offset mutant", rejects(bytes(bs)))

    # ---- ATAGS reads (LE and BE, all three tags, all images) ----
    # LE+BE absent in the three images that must carry no static list.
    for name, buf in (("zImage", z), ("SquashFSplain", sq), ("UPD", upd)):
        for tag in (TAG_CORE, TAG_MEM, TAG_CMD):
            ck("A1 ATAG %08x absent in %s" % (tag, name),
               len(positions(buf, tag.to_bytes(4, "little"))) == 0 and
               len(positions(buf, tag.to_bytes(4, "big"))) == 0)
    # APP/container BE forms absent (their LE words are checked exactly below).
    for name, buf in (("APP", app), ("container", ct)):
        for tag in (TAG_CORE, TAG_MEM, TAG_CMD):
            ck("A1 ATAG %08x BE-absent in %s" % (tag, name),
               len(positions(buf, tag.to_bytes(4, "big"))) == 0)
    ck("A2 APP core at 0x1798", positions(app, TAG_CORE.to_bytes(4, "little")) == [0x1798])
    ck("A3 APP cmdline at 0x179C", positions(app, TAG_CMD.to_bytes(4, "little")) == [0x179C])
    ck("A4 APP has no ATAG MEM", positions(app, TAG_MEM.to_bytes(4, "little")) == [])
    ck("A5 container words are APP words",
       positions(ct, TAG_CORE.to_bytes(4, "little")) == [APP_IN_CT + 0x1798] and
       positions(ct, TAG_CMD.to_bytes(4, "little")) == [APP_IN_CT + 0x179C])
    core_addrs = [IMG_BASE + o for o in positions(img, TAG_CORE.to_bytes(4, "little"))]
    mem_addrs = [IMG_BASE + o for o in positions(img, TAG_MEM.to_bytes(4, "little"))]
    cmd_addrs = [IMG_BASE + o for o in positions(img, TAG_CMD.to_bytes(4, "little"))]
    ck("A6 Image ATAG CORE set", core_addrs == [0x900081A8, 0x9031DB18, 0x9032ABF8, 0x9032C188],
       ",".join(hex(x) for x in core_addrs))
    ck("A7 Image ATAG MEM set", mem_addrs == [0x9031DB24, 0x9032ABF0, 0x9032C19C],
       ",".join(hex(x) for x in mem_addrs))
    ck("A8 Image ATAG CMDLINE set", cmd_addrs == [0x9032ABD8], ",".join(hex(x) for x in cmd_addrs))
    ck("A9 Image BE tags absent", all(len(positions(img, t.to_bytes(4, "big"))) == 0
       for t in (TAG_CORE, TAG_MEM, TAG_CMD)))
    plant = b"\xde\xad" + TAG_MEM.to_bytes(4, "little") + b"\xef\xbe"
    ck("A10 control planted MEM found", positions(plant, TAG_MEM.to_bytes(4, "little")) == [2])

    # ---- default_tags bytes (fallback list) ----
    dt = [word(img, 0x9032C184 + 4 * i) for i in range(9)]
    ck("B1 default_tags CORE words", dt[0:5] == [5, TAG_CORE, 1, 0x1000, 0xFF],
       ",".join(hex(x) for x in dt[0:5]))
    ck("B2 default_tags MEM words", dt[5:9] == [4, TAG_MEM, 0x01000000, 0],
       ",".join(hex(x) for x in dt[5:9]))
    ck("B3 default_tags NONE", word(img, 0x9032C1A8) == 0 and word(img, 0x9032C1AC) == 0)

    # ---- setup_machine_tags branch: own halfword decodes of the selects ----
    # raw encodings at the claimed sites.
    ck("B4 CBZ r4 encoding at 0x9031DA64", half(img, 0x9031DA64) == 0xB114)
    ck("B5 CBZ r4 target", cbz_tgt(0x9031DA64) == 0x9031DA6C, hex(cbz_tgt(0x9031DA64)))
    ck("B6 B-uncond at 0x9031DA6A targets 0x9031DA78", buncond_tgt(0x9031DA6A) == 0x9031DA78)
    ck("B7 LDR r4,[r5,#8] encoding at 0x9031DA6C", half(img, 0x9031DA6C) == 0x68AC)
    ck("B8 CBZ target at 0x9031DA6E", cbz_tgt(0x9031DA6E) == 0x9031DA76)
    ck("B9 B-uncond at 0x9031DA74 targets 0x9031DA78", buncond_tgt(0x9031DA74) == 0x9031DA78)
    ck("B10 LDR pool at 0x9031DA76", lit_tgt(0x9031DA76) == 0x9031DB14, hex(lit_tgt(0x9031DA76)))
    ck("B11 pool holds default_tags", word(img, 0x9031DB14) == 0x9032C184,
       hex(word(img, 0x9031DB14)))
    ck("B12 LDR pool at 0x9031DA78", lit_tgt(0x9031DA78) == 0x9031DB18)
    ck("B13 pool holds ATAG CORE", word(img, 0x9031DB18) == TAG_CORE)
    h = half(img, 0x9031DA7A)
    ck("B14 LDR r2,[r4,#4] encoding", h == 0x6862, hex(h))
    ck("B15 LDR fields Rn=4 Rt=2 off=4", ((h >> 3) & 7) == 4 and (h & 7) == 2 and (((h >> 6) & 31) * 4) == 4)
    h2 = half(img, 0x9031DA7C)
    ck("B16 CMP r2,r3 encoding", h2 == 0x429A and ((h2 >> 3) & 7) == 3 and (h2 & 7) == 2, hex(h2))
    ck("B17 BEQ at 0x9031DA80 targets 0x9031DA8A", bcond_tgt(0x9031DA80) == 0x9031DA8A)
    ck("B18 warning pool at 0x9031DA82", lit_tgt(0x9031DA82) == 0x9031DB1C)
    ck("B19 warning string", cstr(img, word(img, 0x9031DB1C)) == "Warning: Neither atags nor dtb found\n")
    ck("B20 fallback reload pool at 0x9031DA88", lit_tgt(0x9031DA88) == 0x9031DB14)
    ck("B21 atags pointer zero at link", word(img, 0x9032B980) == 0)

    # ---- __vet_atags: own decodes ----
    ck("C1 vet BNE targets 0x900081A2", bcond_tgt(0x9000818C) == 0x900081A2)
    ck("C2 vet second BNE targets 0x900081A2", bcond_tgt(0x9000819E) == 0x900081A2)
    ck("C3 vet zeroing MOV.W r2,#0", half(img, 0x900081A2) == 0xF04F and half(img, 0x900081A4) == 0x0200)
    ck("C4 vet BX LR", half(img, 0x900081A0) == 0x4770)
    ck("C5 vet TAG pool", lit_tgt(0x9000819A) == 0x900081A8 and word(img, 0x900081A8) == TAG_CORE)
    ck("C6 vet size-5 check", half(img, 0x90008190) == 0x2D05)
    ck("C7 vet size-2 check", half(img, 0x90008194) == 0x2D02)
    ck("C8 vet CMP r5,r6", half(img, 0x9000819C) == 0x42B5)

    # ---- kallsyms-derived structure (ATAGS-only build, machine_desc, tail) ----
    rows = kallsyms(img)
    ck("D1 kallsyms count", len(rows) == 31617, str(len(rows)))
    addr_of = {n: a for a, n in rows}
    ck("D2 machine_desc span", addr_of.get("__arch_info_begin") == 0x9032AB70 and
       addr_of.get("__arch_info_end") == 0x9032ABD8)
    nr = word(img, 0x9032AB70)
    name_p = word(img, 0x9032AB74)
    atag_off = word(img, 0x9032AB78)
    compat_p = word(img, 0x9032AB7C)
    ck("D3 machine_desc nr", nr == 0xD0B, hex(nr))
    ck("D4 machine_desc name", cstr(img, name_p) == "SPCA6500", cstr(img, name_p))
    ck("D5 atag_offset zero", atag_off == 0)
    ck("D6 dt_compat string", compat_p == 0x9021C5B0 and
       cstr(img, word(img, compat_p)) == "icatchtek,spca6500" and word(img, compat_p + 4) == 0)
    ck("D7 default cmdline", cstr(img, 0x9032BD84) == "rdinit=/etc/preinit")
    ck("D8 cmdline addr symbol", addr_of.get("default_command_line") == 0x9032BD84)
    ck("D9 dtb region empty", addr_of.get("__dtb_start") == 0x9032EDE0 and
       addr_of.get("__dtb_end") == 0x9032EDE0)
    ck("D10 edata equals file end", addr_of.get("_edata") == IMG_BASE + len(img) and
       addr_of.get("__bss_start") == IMG_BASE + len(img) and IMG_BASE + len(img) == 0x9035B2A0)
    ck("D11 default_tags symbol", addr_of.get("default_tags") == 0x9032C184)
    for s in ("__vet_atags", "setup_machine_tags", "parse_tag_mem32", "spca6500_internal_map",
              "spca6500_amp_map", "cmdMemRegDump", "linux_memsize_setup", "icatos_memsize_setup",
              "share_memsize_setup", "fastboot_memory_base_setup"):
        ck("D12 symbol " + s, s in addr_of)
    off_syms = [n for _, n in rows if n.startswith("of_") or n.startswith("early_init_dt")
                or n.startswith("irq_of") or "unflatten" in n]
    ck("D13 OF symbols only of_css", off_syms == ["of_css"], str(off_syms))
    for prop in ("#address-cells", "#size-cells", "linux,phandle", "device_type",
                 "interrupt-parent", "linux,bootargs"):
        ck("D14 no DT string " + prop, len(positions(img, prop.encode())) == 0)
    for p in (b"fastbootmem=", b"sharemem=", b"icatmem=", b"mem="):
        ck("D15 param string " + p.decode(), len(positions(img, p)) > 0)

    # ---- map_desc arrays (own field decode) ----
    def desc(base, i):
        v, p, ln, t = (word(img, base + 16 * i + 4 * j) for j in range(4))
        return v, p, p << 12, ln, t
    e0 = desc(0x9032C304, 0)
    e1 = desc(0x9032C304, 1)
    ck("E1 internal_map[0]", e0 == (0xF0000000, 0x10000, 0x10000000, 0x1000000, 0))
    ck("E2 internal_map[1]", e1 == (0xF1000000, 0x3F000, 0x3F000000, 0x10000, 0x0A))
    a0 = desc(0x9033CD6C, 0)
    a1 = desc(0x9033CD6C, 1)
    a2 = desc(0x9033CD6C, 2)
    ck("E3 amp_map[0]", a0 == (0xA0000000, 0x40000, 0x40000000, 0, 0x0B))
    ck("E4 amp_map[1]", a1 == (0xF1100000, 0, 0, 0, 0x0A))
    ck("E5 amp_map[2]", a2 == (0xF1500000, 0, 0, 0x1000000, 0x0A))
    statics = [e for e in (e0, e1, a0, a1, a2) if e[1]]
    ck("E6 min static PA", min(e[2] for e in statics) == 0x10000000)
    ck("E7 no static window reaches 0x80000000", max(e[2] + e[3] for e in statics) < 0x80000000,
       hex(max(e[2] + e[3] for e in statics)))

    # ---- cmdMemRegDump table (own decoder) ----
    pairs = dump_pairs(img, 0x9001C034, 0x9001C106)
    ck("F1 dump count 21", len(pairs) == 21, str(len(pairs)))
    ck("F2 first pair", pairs[0] == (0xB0000000, 0x160))
    ck("F3 pair 3 is 0xB0002000", pairs[3] == (0xB0002000, 0x700))
    ck("F4 last pair", pairs[20] == (0xB000BC00, 0x100))
    ck("F5 span", pairs[0][0] == 0xB0000000 and pairs[20][0] + pairs[20][1] == 0xB000BD00)
    ck("F6 ascending", all(pairs[i][0] < pairs[i + 1][0] for i in range(20)))
    ck("F7 all inside range", all(0xB0000000 <= a < 0xB000C000 for a, _ in pairs))
    # full-table cross-check against the analyst's published table.
    want = [(0xB0000000, 0x160), (0xB0001000, 0x310), (0xB0001FF0, 0x10), (0xB0002000, 0x700),
            (0xB0003000, 0x100), (0xB0004000, 0x25C), (0xB0004FF0, 0x10), (0xB0005000, 0x200),
            (0xB0005300, 0x1A0), (0xB0006000, 0x260), (0xB0006400, 0x100), (0xB0006600, 0x70),
            (0xB0007000, 0x390), (0xB0008000, 0x300), (0xB0009000, 0x260), (0xB0009300, 0x100),
            (0xB000A000, 0x700), (0xB000AC00, 0x10), (0xB000AFF0, 0x10), (0xB000B000, 0x200),
            (0xB000BC00, 0x100)]
    ck("F8 full table matches", pairs == want)
    # decode-end robustness: extending to the next symbol must not change the table.
    pairs_x = dump_pairs(img, 0x9001C034, 0x9001C154)
    ck("F9 decode to next symbol stable", pairs_x == pairs and len(pairs_x) == 21,
       str(len(pairs_x)))
    # decoder necessity: the pairs are carried by MOV.W (modified immediate) and
    # LDR-literal forms; the MOVW (T3) mask matches zero first-halfwords here, so
    # the MOVW branch is dead for this function but harmless (see report defect).
    movwi = [va for va in range(0x9001C034, 0x9001C106, 2) if (half(img, va) & 0xFBEF) == 0xF04F]
    movw = [va for va in range(0x9001C034, 0x9001C106, 2) if (half(img, va) & 0xFBF0) == 0xF240]
    ldr = [va for va in range(0x9001C034, 0x9001C106, 2)
           if (half(img, va) & 0xF800) == 0x4800 and ((half(img, va) >> 8) & 7) == 0]
    ck("F10 MOV.W sites present", len(movwi) == 18, str(len(movwi)))
    ck("F11 MOVW sites absent here", len(movw) == 0, str(len(movw)))
    ck("F12 LDR-literal sites present", len(ldr) == 19, str(len(ldr)))

    # ---- three answers (recomputed) ----
    ck("H1 default_tags bank", dt[8] == 0 and dt[7] == 0x01000000 and dt[8] + dt[7] == 0x01000000)
    ck("H2 no static map under 0x10000", all(e[2] >= 0x10000 for e in statics))
    cov = [e for e in (e0, e1, a0, a1, a2) if e[2] <= 0x3F000000 < e[2] + e[3]]
    ck("H3 0x3F000000 covered once", len(cov) == 1 and cov[0][3] == 0x10000)
    ck("H4 nothing at/above 0x80000000", all(e[2] < 0x80000000 for e in statics))
    ck("H5 sharemem end arithmetic", 0x40000000 + 0x38000000 + 0x07C00000 + 0x400000 == 0x80000000)
    ck("H6 dump table not a map", all(not (0xB0000000 <= e[2] < 0xB000C000) for e in statics))
    ck("H7 PAGE_OFFSET premise consistent", IMG_BASE - 0x90000000 == 0x8000,
       "premise only: file 0 is 0x8000 past the claimed PAGE_OFFSET")
    ck("H8 mem window arithmetic", 0x78000000 + 0x07C00000 == 0x7FC00000 and
       0x40000000 + 0x38000000 == 0x78000000)

    # ---- Failure F107 read-mutants: each changes WHAT IS READ and must break its check ----
    def bites(name, holds):
        ck("R-" + name, holds() is False)
    def m_gzip_off():
        try:
            inflate_at(z, GZ_OFF - 3)
            return True
        except Gate:
            return False
    bites("gzip offset 0x3193 to 0x3190", m_gzip_off)
    bites("Image sha pin first nibble", lambda: hashlib.sha256(img).hexdigest() == "0" + IMG_SHA[1:])
    bites("DTB magic byte", lambda: positions(held, bytes([0xD0, 0x0D, 0xFE, 0xEE])) == [0x100])
    def m_parser_magic():
        try:
            parse_fdt(bytes(bm), 0)
            return True
        except BadFdt:
            return False
    bites("parser magic mutant", m_parser_magic)
    bites("machine_desc base plus 4", lambda: word(img, 0x9032AB70) == 0xD0B and word(img, 0x9032AB74) == 0xD0B)
    bites("dt_compat pointer plus 4", lambda: cstr(img, word(img, compat_p)) == "icatchtek,spca6500" and
           cstr(img, word(img, compat_p + 4)) == "icatchtek,spca6500")
    bites("internal_map base plus 0x10", lambda: desc(0x9032C314, 1) == e1)
    bites("map_desc pfn field plus 8", lambda: ((word(img, 0x9032C304 + 16 + 4) << 12) == 0x3F000000) and
           ((word(img, 0x9032C304 + 16 + 8) << 12) == 0x3F000000))
    bites("dump start plus 0x14", lambda: bool(dump_pairs(img, 0x9001C048, 0x9001C106)) and
           dump_pairs(img, 0x9001C048, 0x9001C106)[0] == (0xB0000000, 0x160))
    bites("gap end plus 0x100", lambda: not any(ct[gap_lo:gap_hi + 0x100]))
    bites("ATAG MEM tag plus 1", lambda: positions(plant, (TAG_MEM + 1).to_bytes(4, "little")) == [2])
    bites("cmdline base plus 4", lambda: cstr(img, 0x9032BD84) == "rdinit=/etc/preinit" and
           cstr(img, 0x9032BD84 + 4) == "rdinit=/etc/preinit")
    bites("Image end minus 1", lambda: hashlib.sha256(img[:-1]).hexdigest() == IMG_SHA)
    # added read-mutants for the load-bearing selects:
    bites("magic scan end minus 1", lambda: positions(tail[:-1], FDT_LE) == [64])
    bites("default_tags base plus 4", lambda: dt[0:5] == [5, TAG_CORE, 1, 0x1000, 0xFF] and
           [word(img, 0x9032C188 + 4 * i) for i in range(5)] == [5, TAG_CORE, 1, 0x1000, 0xFF])
    bites("fallback pool word plus 4", lambda: word(img, 0x9031DB14) == 0x9032C184 and
           word(img, 0x9031DB18) == 0x9032C184)
    bites("ATAG CORE compare pool plus 4", lambda: word(img, 0x9031DB18) == TAG_CORE and
           word(img, 0x9031DB1C) == TAG_CORE)
    bites("vet tag pool plus 4", lambda: word(img, 0x900081A8) == TAG_CORE and
           word(img, 0x900081AC) == TAG_CORE)
    bites("machine_desc atag_offset field plus 4", lambda: word(img, 0x9032AB78) == 0 and
           word(img, 0x9032AB7C) == 0)
    bites("amp_map base plus 0x10", lambda: desc(0x9033CD7C, 0) == a0)
    bites("map count 3 overrun", lambda: (desc(0x9032C304, 2)[0] == 0xF1000000))
    bites("gap start minus 0x100", lambda: not any(ct[gap_lo - 0x100:gap_hi]))
    bites("zImage size field at plus 0x24", lambda: word_le(z, 0x24) == Z_SIZE)

    total = len(CHECKS)
    fails = sum(1 for c in CHECKS if not c)
    print("SUMMARY checks=%d failed=%d" % (total, fails))
    if fails:
        print("RESULT: FAIL")
        return 1
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Gate as e:
        print("GATE: %s" % e)
        sys.exit(2)
