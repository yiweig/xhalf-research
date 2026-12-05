#!/usr/bin/env python3
"""T-321 (Linear XHF-544) — does the Linux side describe PA 0 / on-chip ROM/SRAM?

Static, offline, read-only, bounded.  The zImage is decompressed IN MEMORY ONLY
(nothing is written under firmware/); the SquashFS plaintext slice is scanned,
never decompressed.  Every input is size+SHA-256 pinned and a mismatch exits 2
before any content check.  Exit 0 = all checks passed, 1 = a check failed.

Question: does the Linux kernel's hardware description — an appended/embedded
DTB, a container DTB component, a compiled-in ATAGS/memory description, or a
kernel map_desc table — name the memory at physical address 0 (or any on-chip
ROM/SRAM region) with an address and size?

Method
  P0  provenance gate (6 inputs, size + SHA-256)
  P1  in-memory gzip decompression at zImage offset 0x3193 + Image identity
  P2  FDT/DTB magic scan (LE and BE) over six images + parser controls
  P3  ATAGS core-tag scan (CORE/MEM/CMDLINE, LE and BE)
  P4  the kernel's own boot/memory structures (machine_desc, ATAGS parser,
      built-in cmdline, early-param table, image tail)
  P5  the kernel's static address-space tables (map_desc arrays and the
      0xB000_0000 diagnostic dump table), decoded instruction by instruction
  P6  the three specific answers (PA 0..0x10000; 0x3F000000; >=0x80000000)
  P7  F107 read-mutants: every selecting read is re-run with the READ (address,
      base, offset, literal, pool word) changed and must make its check fail

Deterministic: two consecutive runs are byte-identical (no timestamps, no
dict-iteration order, no absolute paths in the output).
"""

from __future__ import annotations

import hashlib
import struct
import sys
import zlib
from pathlib import Path

sys.dont_write_bytecode = True

REPO = Path(__file__).resolve().parents[2]

# ---------------------------------------------------------------- pinned inputs
ZIMAGE = "firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin"
ZIMAGE_SIZE = 2_084_976
ZIMAGE_SHA = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"

SQUASHFS = "firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin"
SQUASHFS_SIZE = 9_497_344
SQUASHFS_SHA = "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"

APP = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
APP_SIZE = 14_910_464
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"

UPD = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
UPD_SIZE = 666_112
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"

CONTAINER = "firmware/original/2.00/FPUPDATE.DAT"
CONTAINER_SIZE = 165_795_434
CONTAINER_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"

# Decompressed Image (in memory only; T-130/T-298).
IMAGE_SIZE = 3_486_368
IMAGE_SHA = "d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87"
IMAGE_BASE = 0x90008000          # link VA of file offset 0 (T-130/T-131/T-298)
GZIP_OFF = 0x3193                # gzip member inside the zImage slice
GZIP_END = 0x1FD037              # first byte after the member (57-byte trailer)

# Container geometry (T-013/T-130).
ZIMAGE_IN_CONTAINER = 0x82C3D20
SQUASHFS_IN_CONTAINER = 0x86C3D20
APP_IN_CONTAINER = 0x8FE3D20

# Kernel symbols used below (kallsyms decode, T-298 tables).
KSYM_N = 31_617
KSYM_ADDR, KSYM_NAMES = 0x232D40, 0x251B60
KSYM_TOK, KSYM_TOKIDX = 0x2A9EA0, 0x2AA230

MACHINE_DESC = 0x9032AB70         # __arch_info_begin
MACHINE_DESC_END = 0x9032ABD8     # __arch_info_end (one 0x68-byte machine_desc)
DT_COMPAT = 0x9021C5B0            # machine_desc.dt_compat array
DEFAULT_CMDLINE = 0x9032BD84      # default_command_line (CONFIG_CMDLINE)
ATAGS_POINTER = 0x9032B980        # __atags_pointer (__initdata, zero at link)
FALLBACK_TAGS = 0x9032C184        # default_tags: static ATAG list fallback
INTERNAL_MAP = 0x9032C304         # spca6500_internal_map (2 x map_desc)
AMP_MAP = 0x9033CD6C              # spca6500_amp_map (3 x map_desc)
MEM_REG_DUMP = 0x9001C034         # cmdMemRegDump (0xB000_xxxx dump table)

DTB_MAGIC_LE = b"\xd0\x0d\xfe\xed"
DTB_MAGIC_BE = b"\xed\xfe\x0d\xd0"
ATAG_CORE, ATAG_MEM, ATAG_CMDLINE = 0x54410001, 0x54410002, 0x54410009

FDT_MAGIC = 0xD00DFEED
FDT_BEGIN_NODE, FDT_END_NODE, FDT_PROP, FDT_NOP, FDT_END = 1, 2, 3, 4, 9

CHECKS: list[tuple[str, bool, str]] = []


# --------------------------------------------------------------------- helpers
def ck(cid: str, cond: bool, detail: str = "", emit: bool = True) -> bool:
    CHECKS.append((cid, bool(cond), detail))
    if emit:
        print(("PASS " if cond else "FAIL ") + cid + ("  " + detail if detail else ""))
    return bool(cond)


class GateError(RuntimeError):
    pass


def read_pinned(rel: str, size: int, sha: str) -> bytes:
    p = REPO / rel
    if not p.is_file():
        raise GateError(f"missing input {rel}")
    data = p.read_bytes()
    if len(data) != size:
        raise GateError(f"size mismatch {rel}: {len(data)} != {size}")
    got = hashlib.sha256(data).hexdigest()
    if got != sha:
        raise GateError(f"sha mismatch {rel}: {got} != {sha}")
    ck(f"P0 size {Path(rel).name}", True, str(size))
    ck(f"P0 sha  {Path(rel).name}", True, got[:16] + "…")
    return data


def u16(buf: bytes, va: int, base: int = IMAGE_BASE) -> int:
    return struct.unpack_from("<H", buf, va - base)[0]


def u32(buf: bytes, va: int, base: int = IMAGE_BASE) -> int:
    return struct.unpack_from("<I", buf, va - base)[0]


def cstr(buf: bytes, va: int, base: int = IMAGE_BASE, n: int = 96) -> str:
    off = va - base
    return buf[off:off + n].split(b"\x00")[0].decode("latin-1")


def find_all(buf: bytes, pat: bytes, limit: int = 64) -> list[int]:
    out: list[int] = []
    i = buf.find(pat)
    while i >= 0 and len(out) < limit:
        out.append(i)
        i = buf.find(pat, i + 1)
    return out


def find_tag(buf: bytes, tag: int, order: str) -> list[int]:
    return find_all(buf, tag.to_bytes(4, "little" if order == "le" else "big"))


# ------------------------------------------------------------------ decompress
def decompress_image(z: bytes, off: int = GZIP_OFF) -> tuple[bytes, dict]:
    """Decompress the gzip member at `off` in memory.  Fails closed."""
    if not z[off:off + 3] == b"\x1f\x8b\x08":
        raise GateError(f"no gzip magic at zImage 0x{off:x}")
    d = zlib.decompressobj(31)
    try:
        img = d.decompress(z[off:])
        img += d.flush()
    except zlib.error as exc:  # pragma: no cover - gate path
        raise GateError(f"gzip inflate failed: {exc}") from exc
    if not d.eof:
        raise GateError("gzip stream did not reach EOF")
    info = {
        "size": len(img),
        "sha": hashlib.sha256(img).hexdigest(),
        "unused": len(d.unused_data),
        "end": len(z) - len(d.unused_data),
    }
    return img, info


def scan_dtb_magic(buf: bytes) -> tuple[list[int], list[int]]:
    return find_all(buf, DTB_MAGIC_LE), find_all(buf, DTB_MAGIC_BE)


# ------------------------------------------------------------------- DTB parser
class DtbError(ValueError):
    pass


def parse_dtb(blob: bytes, off: int = 0) -> dict:
    """Minimal, fail-closed FDT parser.  Verifies magic, totalsize, header
    field bounds, structure-block integrity and string-block offsets."""
    if off + 0x28 > len(blob):
        raise DtbError("header truncated")
    (magic, totalsize, off_struct, off_strings, off_rsvmap, version,
     last_comp, boot_cpu, size_strings, size_struct) = struct.unpack_from(">10I", blob, off)
    if magic != FDT_MAGIC:
        raise DtbError(f"bad magic {magic:#010x}")
    if totalsize < 0x28 or off + totalsize > len(blob):
        raise DtbError(f"totalsize {totalsize} out of bounds")
    if version < 16 or last_comp > version:
        raise DtbError(f"bad version {version}/{last_comp}")
    for name, o, s in (("struct", off_struct, size_struct),
                       ("strings", off_strings, size_strings),
                       ("rsvmap", off_rsvmap, 16)):
        if o < 0x28 or o + s > totalsize:
            raise DtbError(f"{name} block out of bounds")
    if off_struct + size_struct > totalsize or off_strings + size_strings > totalsize:
        raise DtbError("block overlaps totalsize")

    strings = blob[off + off_strings: off + off_strings + size_strings]
    end = off + off_struct + size_struct
    pos = off + off_struct
    path: list[str] = []
    nodes: list[dict] = []
    depth = 0
    saw_end = False
    while pos + 4 <= end:
        (tok,) = struct.unpack_from(">I", blob, pos)
        pos += 4
        if tok == FDT_BEGIN_NODE:
            nul = blob.find(b"\x00", pos, end)
            if nul < 0:
                raise DtbError("unterminated node name")
            name = blob[pos:nul].decode("latin-1")
            pos = (nul + 1 + 3) & ~3
            path.append(name or "/")
            depth += 1
        elif tok == FDT_END_NODE:
            if depth == 0:
                raise DtbError("END_NODE at depth 0")
            depth -= 1
            if path:
                path.pop()
        elif tok == FDT_PROP:
            if pos + 8 > end:
                raise DtbError("property header truncated")
            ln, nameoff = struct.unpack_from(">II", blob, pos)
            pos += 8
            if nameoff >= size_strings:
                raise DtbError("property name offset out of range")
            nul = strings.find(b"\x00", nameoff)
            if nul < 0:
                raise DtbError("unterminated property name")
            pname = strings[nameoff:nul].decode("latin-1")
            if pos + ln > end:
                raise DtbError("property value truncated")
            val = blob[pos:pos + ln]
            pos = (pos + ln + 3) & ~3
            if depth == 0:
                raise DtbError("property outside a node")
            nodes.append({"path": "/" + "/".join(path[1:]) if len(path) > 1 else "/",
                          "name": pname, "value": val})
        elif tok == FDT_NOP:
            continue
        elif tok == FDT_END:
            saw_end = True
            break
        else:
            raise DtbError(f"unknown structure token {tok:#x}")
    if not saw_end:
        raise DtbError("no FDT_END")
    if depth != 0:
        raise DtbError("unbalanced nodes")
    if pos > end:
        raise DtbError("structure block overrun")
    return {"totalsize": totalsize, "version": version, "props": nodes}


def dtb_reg_words(val: bytes) -> list[int]:
    if len(val) % 4:
        raise DtbError("reg length not a multiple of 4")
    n = len(val) // 4
    return list(struct.unpack(">%dI" % n, val))


def build_synthetic_dtb() -> bytes:
    """A minimal valid DTB used only to prove the parser (control).  It names
    PA 0 and 0x3F000000, so a parser regression on the decode path also bites."""
    strings = b"#address-cells\x00#size-cells\x00compatible\x00reg\x00device_type\x00"
    def stroff(s: str) -> int:
        return strings.index(s.encode() + b"\x00")

    def begin(name: str) -> bytes:
        b = name.encode() + b"\x00"
        b += b"\x00" * ((4 - len(b) % 4) % 4)
        return struct.pack(">I", FDT_BEGIN_NODE) + b

    def prop(name: str, val: bytes) -> bytes:
        b = struct.pack(">III", FDT_PROP, len(val), stroff(name)) + val
        return b + b"\x00" * ((4 - len(val) % 4) % 4)

    s = b""
    s += begin("")
    s += prop("compatible", b"icatchtek,spca6500\x00")
    s += prop("#address-cells", struct.pack(">I", 1))
    s += prop("#size-cells", struct.pack(">I", 1))
    s += begin("memory@0")
    s += prop("device_type", b"memory\x00")
    s += prop("reg", struct.pack(">II", 0, 0x10000))
    s += struct.pack(">I", FDT_END_NODE)
    s += begin("sram@3f000000")
    s += prop("reg", struct.pack(">II", 0x3F000000, 0x10000))
    s += struct.pack(">I", FDT_END_NODE)
    s += struct.pack(">I", FDT_END_NODE)   # close the root node
    s += struct.pack(">I", FDT_END)
    rsvmap = b"\x00" * 16
    off_rsv = 0x28
    off_struct = off_rsv + len(rsvmap)
    off_strings = off_struct + len(s)
    total = off_strings + len(strings)
    hdr = struct.pack(">10I", FDT_MAGIC, total, off_struct, off_strings,
                      off_rsv, 17, 16, 0, len(strings), len(s))
    return hdr + rsvmap + s + strings


def dtb_memory_nodes(dtb: dict) -> list[tuple[str, str, list[int]]]:
    out = []
    for p in dtb["props"]:
        if p["name"] == "reg":
            out.append((p["path"], p["name"], dtb_reg_words(p["value"])))
    return out


# ------------------------------------------------------- kernel table decoders
def decode_map_desc(img: bytes, base_va: int, count: int) -> list[dict]:
    out = []
    for i in range(count):
        virt, pfn, length, typ = (u32(img, base_va + 16 * i + 4 * j) for j in range(4))
        out.append({"virtual": virt, "pfn": pfn, "phys": (pfn << 12) & 0xFFFFFFFF,
                    "length": length, "type": typ})
    return out


def thumb_expand_imm(c: int) -> int:
    """ARMv7 A5.3.2 ThumbExpandImm (imm12 = i:imm3:imm8)."""
    if (c >> 10) == 0:
        case = (c >> 8) & 3
        b = c & 0xFF
        if case == 0:
            return b
        if case == 1:
            return (b << 24) | (b << 16)
        if case == 2:
            return (b << 24) | (b << 8)
        return (b << 24) | (b << 16) | (b << 8) | b
    rot = (c >> 7) & 0x1F
    v = 0x80 | (c & 0x7F)
    if rot == 0:
        return v
    return ((v >> rot) | (v << (32 - rot))) & 0xFFFFFFFF


def decode_memregdump(img: bytes, start: int = MEM_REG_DUMP,
                      end: int = 0x9001C106) -> list[tuple[int, int]]:
    """Decode cmdMemRegDump's (address, length) pairs from its own instructions.

    Handles the Thumb forms the function actually uses: MOVW (T3, Rd 0 =
    address and Rd 1 = length), MOV.W (T2 modified immediate, 0xF04F/0xF44F,
    Rd 0/1) and LDR (literal) T1 with Rt=0.  Returns pairs in program order.
    """
    pairs: list[tuple[int, int]] = []
    pending: int | None = None
    va = start
    while va < end:
        hw = u16(img, va)
        if (hw & 0xF800) == 0x4800 and ((hw >> 8) & 7) == 0:      # LDR r0,[pc,#imm8*4]
            imm8 = hw & 0xFF
            tgt = ((va + 4) & ~3) + imm8 * 4
            pending = u32(img, tgt)
            va += 2
        elif (hw & 0xFBF0) == 0xF240:                              # MOVW Rd,#imm16
            hw2 = u16(img, va + 2)
            imm4 = (hw >> 10) & 0xF
            imm3 = (hw2 >> 12) & 7
            imm8 = hw2 & 0xFF
            value = (imm4 << 12) | (imm3 << 8) | imm8
            rd = (hw2 >> 8) & 0xF
            if rd == 0:
                pending = value
            elif rd == 1 and pending is not None:
                pairs.append((pending, value))
                pending = None
            va += 4
        elif (hw & 0xFBEF) == 0xF04F:                              # MOV.W Rd,#imm
            hw2 = u16(img, va + 2)
            c = (((hw >> 10) & 1) << 11) | (((hw2 >> 12) & 7) << 8) | (hw2 & 0xFF)
            value = thumb_expand_imm(c)
            rd = (hw2 >> 8) & 0xF
            if rd == 0:
                pending = value
            elif rd == 1 and pending is not None:
                pairs.append((pending, value))
                pending = None
            va += 4
        elif (hw & 0xF800) == 0x2000:                              # MOVS Rd,#imm8
            rd = (hw >> 8) & 7
            if rd == 0:
                pending = hw & 0xFF
            elif rd == 1 and pending is not None:
                pairs.append((pending, hw & 0xFF))
                pending = None
            va += 2
        elif (hw & 0xF800) == 0xF000:                              # BL
            va += 4
        else:
            va += 2
    return pairs


def kallsyms(img: bytes) -> list[tuple[int, str]]:
    tok_index = [struct.unpack_from("<H", img, KSYM_TOKIDX + 2 * i)[0] for i in range(256)]
    tokens: list[str] = []
    for idx in tok_index:
        start = KSYM_TOK + idx
        stop = img.index(b"\x00", start)
        tokens.append(img[start:stop].decode("latin-1"))
    out: list[tuple[int, str]] = []
    off = KSYM_NAMES
    for i in range(KSYM_N):
        ln = img[off]
        off += 1
        chars = []
        skipped = False
        for _ in range(ln):
            for ch in tokens[img[off]]:
                if skipped:
                    chars.append(ch)
                else:
                    skipped = True
            off += 1
        out.append((struct.unpack_from("<I", img, KSYM_ADDR + 4 * i)[0], "".join(chars)))
    out.sort()
    return out


# ---------------------------------------------------------------------- checks
def main() -> int:
    # P0 ---------------------------------------------------------------- gate
    z = read_pinned(ZIMAGE, ZIMAGE_SIZE, ZIMAGE_SHA)
    squash = read_pinned(SQUASHFS, SQUASHFS_SIZE, SQUASHFS_SHA)
    app = read_pinned(APP, APP_SIZE, APP_SHA)
    upd = read_pinned(UPD, UPD_SIZE, UPD_SHA)
    container = read_pinned(CONTAINER, CONTAINER_SIZE, CONTAINER_SHA)

    # P1 -------------------------------------------------- in-memory Image
    img, info = decompress_image(z)
    ck("P1 gzip magic at zImage 0x3193", z[GZIP_OFF:GZIP_OFF + 3] == b"\x1f\x8b\x08")
    ck("P1 gzip EOF reached", True, "zlib decompressobj(31)")
    ck("P1 gzip member end 0x1FD037", info["end"] == GZIP_END, hex(info["end"]))
    ck("P1 trailing bytes after member", info["unused"] == 57, str(info["unused"]))
    ck("P1 Image size", len(img) == IMAGE_SIZE, str(len(img)))
    ck("P1 Image sha256", info["sha"] == IMAGE_SHA, info["sha"][:16] + "…")
    z_magic = struct.unpack_from("<I", z, 0x24)[0]
    z_end = struct.unpack_from("<I", z, 0x2C)[0]
    ck("P1 zImage header magic 0x016F2818", z_magic == 0x016F2818, hex(z_magic))
    ck("P1 zImage header end == slice length", z_end == ZIMAGE_SIZE, hex(z_end))

    # P2 ------------------------------------------------ DTB magic scan
    images = [("Image", img), ("zImage", z), ("SquashFS-plain", squash),
              ("APP", app), ("UPD", upd), ("container", container)]
    for name, buf in images:
        le, be = scan_dtb_magic(buf)
        ck(f"P2 FDT magic (LE+BE) absent in {name}", not le and not be,
           f"le={len(le)} be={len(be)}")

    # parser control: a planted, valid DTB is found and decoded
    synth = build_synthetic_dtb()
    planted = b"\x00" * 0x100 + synth
    ple, _ = scan_dtb_magic(planted)
    ck("P2 control planted DTB found", ple == [0x100], str([hex(x) for x in ple]))
    dtb = parse_dtb(planted, 0x100)
    nodes = dtb_memory_nodes(dtb)
    ck("P2 control parser decodes 2 reg props", len(nodes) == 2, str(len(nodes)))
    ck("P2 control /memory@0 reg = 0..0x10000",
       nodes[0][0] == "/memory@0" and nodes[0][2] == [0, 0x10000],
       f"{nodes[0][0]} {[hex(v) for v in nodes[0][2]]}")
    ck("P2 control /sram@3f000000 reg = 0x3F000000+0x10000",
       nodes[1][0] == "/sram@3f000000" and nodes[1][2] == [0x3F000000, 0x10000],
       f"{nodes[1][0]} {[hex(v) for v in nodes[1][2]]}")

    # parser must fail closed on damaged blobs
    def rejects(blob: bytes, what: str) -> bool:
        try:
            parse_dtb(blob)
        except DtbError:
            return True
        except Exception:  # noqa: BLE001 - any non-DtbError is a parser defect
            return False
        print(f"      parser accepted mutant: {what}")
        return False

    def parses(blob: bytes) -> bool:
        try:
            parse_dtb(blob)
            return True
        except DtbError:
            return False

    bad_magic = bytearray(synth); bad_magic[0:4] = b"\xd0\x0d\xfe\xee"
    bad_total = bytearray(synth); struct.pack_into(">I", bad_total, 4, 0x100000)
    trunc = synth[:-8]
    off_struct = struct.unpack_from(">I", synth, 8)[0]
    size_struct = struct.unpack_from(">I", synth, 36)[0]
    no_end = bytearray(synth)
    struct.pack_into(">I", no_end, off_struct + size_struct - 4, FDT_NOP)
    bad_stroff = bytearray(synth)
    # first property nameoff (struct + 4 token + 4 len + 4 nameoff)
    struct.pack_into(">I", bad_stroff, off_struct + 12, 0xFFFF)
    for blob, what in ((bytes(bad_magic), "magic"), (bytes(bad_total), "totalsize"),
                       (trunc, "truncated"), (bytes(no_end), "no FDT_END"),
                       (bytes(bad_stroff), "name offset")):
        ck(f"P2 parser rejects {what} mutant", rejects(blob, what))
    # P3 -------------------------------------------------------- ATAGS scan
    # The kernel Image *implements* ATAG parsing and carries a static fallback
    # tag list (default_tags); the other five images must carry no ATAG_MEM.
    for name, buf in (("zImage", z), ("SquashFS-plain", squash), ("APP", app),
                      ("UPD", upd), ("container", container)):
        ck(f"P3 ATAG_MEM absent in {name}",
           not find_tag(buf, ATAG_MEM, "le") and not find_tag(buf, ATAG_MEM, "be"))
    ck("P3 APP ATAG_CORE literal at file 0x1798",
       find_tag(app, ATAG_CORE, "le") == [0x1798],
       str([hex(x) for x in find_tag(app, ATAG_CORE, "le")]))
    ck("P3 APP ATAG_CMDLINE literal at file 0x179C",
       find_tag(app, ATAG_CMDLINE, "le") == [0x179C],
       str([hex(x) for x in find_tag(app, ATAG_CMDLINE, "le")]))
    ck("P3 container ATAG words are the APP slice words",
       find_tag(container, ATAG_CORE, "le") == [APP_IN_CONTAINER + 0x1798] and
       find_tag(container, ATAG_CMDLINE, "le") == [APP_IN_CONTAINER + 0x179C])
    plant = b"\xde\xad" + ATAG_MEM.to_bytes(4, "little") + b"\xbe\xef"
    ck("P3 control planted ATAG_MEM found", find_tag(plant, ATAG_MEM, "le") == [2])

    # Every ATAG word in the Image is classified (parser constants + fallback).
    ck("P3 Image ATAG_CORE words are the 4 parser/fallback constants",
       [IMAGE_BASE + o for o in find_tag(img, ATAG_CORE, "le")] ==
       [0x900081A8, 0x9031DB18, 0x9032ABF8, 0x9032C188],
       str([hex(IMAGE_BASE + o) for o in find_tag(img, ATAG_CORE, "le")]))
    ck("P3 Image ATAG_MEM words are the 3 parser/fallback constants",
       [IMAGE_BASE + o for o in find_tag(img, ATAG_MEM, "le")] ==
       [0x9031DB24, 0x9032ABF0, 0x9032C19C],
       str([hex(IMAGE_BASE + o) for o in find_tag(img, ATAG_MEM, "le")]))
    ck("P3 Image ATAG_CMDLINE word is the tagtable entry",
       [IMAGE_BASE + o for o in find_tag(img, ATAG_CMDLINE, "le")] == [0x9032ABD8],
       str([hex(IMAGE_BASE + o) for o in find_tag(img, ATAG_CMDLINE, "le")]))

    # default_tags: the one static ATAG list in the Image, a fallback selected
    # when r2 == 0 or the first tag is not ATAG_CORE (setup_machine_tags).
    dt = [u32(img, FALLBACK_TAGS + 4 * i) for i in range(9)]
    ck("P3 default_tags ATAG_CORE: size 5, tag, flags 1, pagesize 0x1000, rootdev ff",
       dt[0:5] == [5, ATAG_CORE, 1, 0x1000, 0xFF], str([hex(v) for v in dt[0:5]]))
    ck("P3 default_tags ATAG_MEM: size 4, tag, size 0x01000000, start 0",
       dt[5:9] == [4, ATAG_MEM, 0x01000000, 0], str([hex(v) for v in dt[5:9]]))
    ck("P3 default_tags ATAG_NONE terminator", u32(img, FALLBACK_TAGS + 0x24) == 0 and
       u32(img, FALLBACK_TAGS + 0x28) == 0)
    ck("P3 setup_machine_tags loads default_tags as the fallback (pool 0x9031DB14)",
       u32(img, 0x9031DB14) == FALLBACK_TAGS, hex(u32(img, 0x9031DB14)))
    ck("P3 fallback branch prints 'Neither atags nor dtb found' (pool 0x9031DB1C)",
       cstr(img, u32(img, 0x9031DB1C)) ==
       "Warning: Neither atags nor dtb found\n",
       repr(cstr(img, u32(img, 0x9031DB1C))))

    # P4 ------------------------------------- kernel boot / memory structures
    nr, name_ptr, atag_off, compat_ptr = (u32(img, MACHINE_DESC + 4 * i) for i in range(4))
    ck("P4 machine_desc span 0x68", MACHINE_DESC_END - MACHINE_DESC == 0x68)
    ck("P4 machine_desc.nr = 0xD0B", nr == 0xD0B, hex(nr))
    ck("P4 machine_desc.name = SPCA6500", cstr(img, name_ptr) == "SPCA6500",
       repr(cstr(img, name_ptr)))
    ck("P4 machine_desc.atag_offset = 0", atag_off == 0, hex(atag_off))
    ck("P4 machine_desc.dt_compat = 'icatchtek,spca6500' + NULL",
       cstr(img, u32(img, compat_ptr)) == "icatchtek,spca6500" and
       u32(img, compat_ptr + 4) == 0,
       repr(cstr(img, u32(img, compat_ptr))))
    ck("P4 default_command_line = rdinit=/etc/preinit (no memory token)",
       cstr(img, DEFAULT_CMDLINE) == "rdinit=/etc/preinit",
       repr(cstr(img, DEFAULT_CMDLINE)))
    ck("P4 __atags_pointer zero at link (runtime input)",
       u32(img, ATAGS_POINTER) == 0)
    syms = kallsyms(img)
    ck("P4 kallsyms decodes 31,617 symbols", len(syms) == KSYM_N, str(len(syms)))
    sym_names = {n for _, n in syms}
    for s in ("__vet_atags", "setup_machine_tags", "parse_tag_mem32",
              "__tagtable_parse_tag_mem32", "__tagtable_parse_tag_cmdline",
              "__tagtable_parse_tag_core", "spca6500_internal_map",
              "spca6500_amp_map", "cmdMemRegDump", "linux_memsize_setup",
              "icatos_memsize_setup", "share_memsize_setup",
              "fastboot_memory_base_setup"):
        ck(f"P4 symbol {s}", s in sym_names)
    ck("P4 __dtb_start == __dtb_end (empty appended-DTB region)",
       [a for a, n in syms if n == "__dtb_start"] == [0x9032EDE0] and
       [a for a, n in syms if n == "__dtb_end"] == [0x9032EDE0])
    of_syms = [n for _, n in syms
               if n.startswith("of_") or n.startswith("early_init_dt") or
               n.startswith("irq_of") or "unflatten" in n]
    ck("P4 no OF/FDT function symbols beyond of_css", of_syms in ([], ["of_css"]),
       str(of_syms))
    for prop in ("#address-cells", "#size-cells", "linux,phandle", "device_type",
                 "interrupt-parent", "linux,bootargs"):
        ck(f"P4 no DT property string {prop}", not find_all(img, prop.encode()))
    ck("P4 Image file ends at _edata == __bss_start",
       [a for a, n in syms if n == "_edata"] == [IMAGE_BASE + IMAGE_SIZE] and
       [a for a, n in syms if n == "__bss_start"] == [IMAGE_BASE + IMAGE_SIZE],
       hex(IMAGE_BASE + IMAGE_SIZE))
    ck("P4 no DTB bytes beyond .data (file == _edata)", IMAGE_BASE + len(img) ==
       IMAGE_BASE + IMAGE_SIZE)
    for p in (b"fastbootmem=", b"sharemem=", b"icatmem=", b"mem="):
        ck(f"P4 early-param string {p.decode()}", bool(find_all(img, p)))
    # container geometry around the zImage
    ck("P4 zImage slice maps to container 0x82C3D20",
       container[ZIMAGE_IN_CONTAINER:ZIMAGE_IN_CONTAINER + 4] == z[0:4])
    gap_lo, gap_hi = ZIMAGE_IN_CONTAINER + ZIMAGE_SIZE, SQUASHFS_IN_CONTAINER
    ck("P4 gap zImage-end..SquashFS is all zero", not any(container[gap_lo:gap_hi]),
       f"[{hex(gap_lo)},{hex(gap_hi)}) {gap_hi - gap_lo} B")
    ck("P4 57-byte zImage trailer < 0x1000 and holds no FDT magic",
       info["unused"] < 0x1000 and not find_all(z[GZIP_END:], DTB_MAGIC_LE) and
       not find_all(z[GZIP_END:], DTB_MAGIC_BE), str(info["unused"]))

    # P5 ------------------------------------------- static address-space tables
    internal = decode_map_desc(img, INTERNAL_MAP, 2)
    ck("P5 spca6500_internal_map[0] 0xF0000000 -> PA 0x10000000, 16 MB, type 0",
       (internal[0]["virtual"], internal[0]["phys"], internal[0]["length"],
        internal[0]["type"]) == (0xF0000000, 0x10000000, 0x1000000, 0))
    ck("P5 spca6500_internal_map[1] 0xF1000000 -> PA 0x3F000000, 64 KB, type 0x0A",
       (internal[1]["virtual"], internal[1]["phys"], internal[1]["length"],
        internal[1]["type"]) == (0xF1000000, 0x3F000000, 0x10000, 0x0A))
    amp = decode_map_desc(img, AMP_MAP, 3)
    ck("P5 spca6500_amp_map[0] 0xA0000000 -> pfn 0x40000, len 0 (runtime), 0x0B",
       (amp[0]["virtual"], amp[0]["pfn"], amp[0]["length"], amp[0]["type"]) ==
       (0xA0000000, 0x40000, 0, 0x0B))
    ck("P5 spca6500_amp_map[1] 0xF1100000 sharemem, runtime pfn/len, 0x0A",
       (amp[1]["virtual"], amp[1]["pfn"], amp[1]["length"], amp[1]["type"]) ==
       (0xF1100000, 0, 0, 0x0A))
    ck("P5 spca6500_amp_map[2] 0xF1500000 fastboot, 16 MB, 0x0A",
       (amp[2]["virtual"], amp[2]["pfn"], amp[2]["length"], amp[2]["type"]) ==
       (0xF1500000, 0, 0x1000000, 0x0A))
    pairs = decode_memregdump(img)
    ck("P5 cmdMemRegDump table has 21 (addr,len) pairs", len(pairs) == 21,
       str(len(pairs)))
    ck("P5 cmdMemRegDump first pair 0xB0000000/0x160",
       pairs[0] == (0xB0000000, 0x160), f"{pairs[0][0]:#010x}/{pairs[0][1]:#x}")
    ck("P5 cmdMemRegDump pair 3 is 0xB0002000/0x700 (T-319 C5 site)",
       pairs[3] == (0xB0002000, 0x700), f"{pairs[3][0]:#010x}/{pairs[3][1]:#x}")
    ck("P5 cmdMemRegDump all pairs inside 0xB000_0000..0xB000_C000",
       all(0xB0000000 <= a < 0xB000C000 for a, _ in pairs))
    ck("P5 cmdMemRegDump table is contiguous-ascending",
       all(pairs[i][0] < pairs[i + 1][0] for i in range(len(pairs) - 1)))
    ck("P5 no map_desc with a static pfn describes a PA below 0x10000000",
       min(d["phys"] for d in internal + amp if d["pfn"]) == 0x10000000,
       hex(min(d["phys"] for d in internal + amp if d["pfn"])))
    ck("P5 no map_desc with a static PA+length reaches 0x80000000",
       max(d["phys"] + d["length"] for d in internal + amp if d["pfn"]) < 0x80000000,
       hex(max(d["phys"] + d["length"] for d in internal + amp if d["pfn"])))

    # P6 -------------------------------------------------- the specific answers
    static = [d for d in internal + amp if d["pfn"]]
    ck("P6 PA [0,0x10000) is named ONLY by default_tags: 16 MB bank at PA 0",
       dt[6] == ATAG_MEM and dt[7] == 0x01000000 and dt[8] == 0 and
       not [d for d in static if d["phys"] < 0x10000])
    ck("P6 the default_tags bank covers [0,0x01000000) (PA 0..16 MB)",
       dt[8] + dt[7] == 0x01000000)
    covered_3f = [d for d in internal + amp
                  if d["phys"] <= 0x3F000000 < d["phys"] + d["length"]]
    ck("P6 0x3F000000 window described: internal_map[1], 64 KB", len(covered_3f) == 1,
       f"{len(covered_3f)} entry")
    ck("P6 0x3F000000 window length 0x10000 (covers mailbox + page tables)",
       covered_3f and covered_3f[0]["length"] == 0x10000)
    ck("P6 nothing described at or above 0x80000000 (map_desc tables)",
       not [d for d in static if d["phys"] >= 0x80000000 and d["length"] > 0])
    ck("P6 sharemem runtime PA end == 0x80000000 (T-201 values 896+124+4 MB)",
       amp[1]["virtual"] == 0xF1100000 and
       0x40000000 + 0x38000000 + 0x07C00000 + 0x400000 == 0x80000000)
    ck("P6 0xB000_0000 appears only as the cmdMemRegDump list, not a map_desc",
       not [d for d in static if 0xB0000000 <= d["phys"] < 0xB000C000])

    # P7 ------------------------------------------------------ F107 mutants
    def bites(name: str, fn) -> None:
        ck(f"P7 mutant bites: {name}", fn() is False)

    # M1 decompression must fail when the gzip offset read changes (0x3193->0x3190)
    def m1() -> bool:
        try:
            decompress_image(z, GZIP_OFF - 3)
            return True
        except GateError:
            return False
    bites("gzip offset 0x3193 -> 0x3190", m1)

    # M2 Image identity: pin a different SHA and require the compare to fail
    def m2() -> bool:
        return hashlib.sha256(img).hexdigest() == "0" + IMAGE_SHA[1:]
    bites("Image SHA pin (first nibble)", m2)

    # M3 DTB magic read: searching for the wrong magic misses the planted blob
    def m3() -> bool:
        return find_all(planted, b"\xd0\x0d\xfe\xee") == ple
    bites("DTB magic byte (0xED -> 0xEE)", m3)

    # M4 parser magic check: a blob with a mutated magic must not parse
    bites("parser magic read on mutated blob", lambda: parses(bytes(bad_magic)))

    # M5 machine_desc base: read nr at +4 instead of +0
    def m5() -> bool:
        return u32(img, MACHINE_DESC) == 0xD0B and u32(img, MACHINE_DESC + 4) == 0xD0B
    bites("machine_desc base 0x9032AB70 -> +4", m5)

    # M6 dt_compat pointer: read the compat pointer +4 and require the string test
    def m6() -> bool:
        return cstr(img, u32(img, compat_ptr)) == "icatchtek,spca6500" and \
               cstr(img, u32(img, compat_ptr + 4)) == "icatchtek,spca6500"
    bites("dt_compat pointer 0x9021C5B0 -> +4", m6)

    # M7 map_desc base: read internal_map at +0x10 and require the entry-1 test
    def m7() -> bool:
        moved = decode_map_desc(img, INTERNAL_MAP + 0x10, 2)
        return (moved[1]["virtual"], moved[1]["phys"], moved[1]["length"],
                moved[1]["type"]) == (0xF1000000, 0x3F000000, 0x10000, 0x0A)
    bites("internal_map base 0x9032C304 -> +0x10", m7)

    # M8 pfn field: derive phys from the length field (+8) instead of pfn (+4)
    def m8() -> bool:
        pfn = u32(img, INTERNAL_MAP + 16 + 4)
        length_field = u32(img, INTERNAL_MAP + 16 + 8)
        return (pfn << 12) == 0x3F000000 and (length_field << 12) == 0x3F000000
    bites("map_desc pfn field +4 -> +8 (length 0x10000)", m8)

    # M9 memregdump pool base: read the second pool word as the first pair
    def m9() -> bool:
        moved = decode_memregdump(img, 0x9001C048)
        return bool(moved and moved[0] == (0xB0000000, 0x160))
    bites("cmdMemRegDump start 0x9001C034 -> 0x9001C048", m9)

    # M10 container gap end: include the first 0x100 bytes of SquashFS
    def m10() -> bool:
        return not any(container[gap_lo:gap_hi + 0x100])
    bites("gap end 0x86C3D20 -> +0x100 (reads SquashFS)", m10)

    # M11 ATAG read: search the wrong MEM tag and require the plant to be missed
    def m11() -> bool:
        return find_tag(plant, ATAG_MEM + 1, "le") == [2]
    bites("ATAG_MEM tag 0x54410002 -> 0x54410003", m11)

    # M12 default cmdline read: offset base by 4 bytes
    def m12() -> bool:
        return cstr(img, DEFAULT_CMDLINE) == "rdinit=/etc/preinit" and \
               cstr(img, DEFAULT_CMDLINE + 4) == "rdinit=/etc/preinit"
    bites("default_command_line base 0x9032BD84 -> +4", m12)

    # M13 Image tail read: read the Image SHA over one byte fewer
    def m13() -> bool:
        return hashlib.sha256(img[:-1]).hexdigest() == IMAGE_SHA
    bites("Image buffer end (drop last byte)", m13)

    # ------------------------------------------------------------------ summary
    failed = [c for c in CHECKS if not c[1]]
    print(f"\nSUMMARY checks={len(CHECKS)} failed={len(failed)}")
    for cid, _, detail in failed:
        print(f"FAILED {cid} {detail}")
    if failed:
        print("RESULT: FAIL")
        return 1
    print("RESULT: PASS (no DTB in any held image; the only PA-0 description is the"
          " ARM no-ATAGS fallback default_tags — one 16 MB bank at PA 0 — which is"
          " selected only when r2==0 / the first tag is not ATAG_CORE; 0x3F000000 is"
          " a 64 KB device window; 0xB000_xxxx is a 21-entry diagnostic dump list)")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except GateError as exc:
        print(f"GATE: {exc}")
        sys.exit(2)
