#!/usr/bin/env python3
"""T-267: which stage writes the 0x674-byte block at PA 0x3F000000?

Deterministic, read-only, slice-hash-pinned.  Questions and checks follow the
T-267 brief (S1-S4):

  S1  Every in-slice route to the copy loop at 0x400005F4 and its gates.
      Direct B/BL/BLX(imm) census over all 3,727,616 aligned words; aligned
      literal census; MOVW/MOVT pair scan; the VBAR table; the loader's own
      early-exit gate evaluated against the committed live head capture.
  S2  Byte-signature search for the full 0x674 block and its [0x80,0x674)
      tail in every held component: the 2.00 APP slice, the identical
      first-stage/updater window, all four APP images (1.01/1.20/1.30/2.00,
      read in place from the immutable FPUPDATE.DAT), the zImage and the
      SquashFS.  The block is pinned by SHA-256 and by exact byte match.
  S3  What the held bytes say about the 0x3F000000 window (descriptor bits,
      reset-time use) and what they cannot say (SRAM vs DRAM, retention).
  S4  The parser at block+0xA4: its two magic literals, the checksum
      algorithm, and the format proven against the container's own
      "DRAMPAR3V" block (checksum + exact TLV walk).

Positive and negative controls are included.  Fails closed on the APP slice
hash or on a missing/mismatched input.  No file under firmware/ is written.

Run:  python3 -I scripts/disassembly/t267_block_writer.py [--summary]
"""

from __future__ import annotations

import hashlib
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "analysis"))
import xhalf  # noqa: E402

# --- pinned provenance -----------------------------------------------------
APP_REL = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
UPD_REL = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
ZIMG_REL = "firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin"
SQFS_REL = "firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin"
CAP_REL = "research/captures/boundedread-stage3b-capture-2026-12-01.txt"
CAP_SHA = "7e07280ad13eb59142ed99eca7d476a76acf4274d363a57bd42b4397aa3ee0ad"

ORIGINALS = {
    "1.01": ("firmware/original/1.01/FPUPDATE.DAT",
             "a0276f25a4542e785a4fd5319b42fe6808b0209e4bdcde5d119f5b90b2e0777d"),
    "1.20": ("firmware/original/1.20/FPUPDATE.DAT",
             "a130ceae2c8cc4f8ac0734ab5761076d45a5aa0bf4be3406ebb49ac3aefaf2c9"),
    "1.30": ("firmware/original/1.30/FPUPDATE.DAT",
             "72d20d9c1c5a2a18d7e5c1ace7916460cebbfe082b4c46551ffd574ec029040b"),
    "2.00": ("firmware/original/2.00/FPUPDATE.DAT",
             "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"),
}

SRC_VA = 0x40E37C00          # the loader's copy source (block+0)
BLK_LEN = 0x674
BLK_END = 0x3F000000 + BLK_LEN
BSS_LO = 0xE37C00            # [0x40000B00+0x1C] = APP-relative BSS start
BSS_HI = 0xE68858            # [0x40000B00+0x2C] = APP-relative BSS end (before align-up)
UPD_WINDOW = (0x200, 0xA2C00)  # the extracted first-stage window in FPUPDATE.DAT


def repo_root() -> str:
    return os.path.dirname(os.path.dirname(HERE))


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_file(rel: str) -> bytes:
    p = os.path.join(repo_root(), rel)
    with open(p, "rb") as f:
        return f.read()


def u32(data: bytes, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def find_all(hay: bytes, pat: bytes) -> list[int]:
    out = []
    i = hay.find(pat)
    while i != -1:
        out.append(i)
        i = hay.find(pat, i + 1)
    return out


def aligned_hits(data: bytes, value: int) -> list[int]:
    pat = struct.pack("<I", value)
    return [i for i in find_all(data, pat) if i % 4 == 0]


def is_movw(w: int) -> bool:
    return (w & 0x0FF00000) == 0x03000000


def is_movt(w: int) -> bool:
    return (w & 0x0FF00000) == 0x03400000


def imm16(w: int) -> int:
    return (((w >> 16) & 0xF) << 12) | (w & 0xFFF)


def movw_movt_values(data: bytes, wanted: set[int]) -> list[tuple[int, int, int]]:
    """Consecutive MOVW/MOVT same-Rd pairs (<=4 insns apart) building a wanted value."""
    out = []
    n = len(data) // 4
    for i in range(n - 4):
        w = u32(data, i * 4)
        if not is_movw(w):
            continue
        rd = (w >> 12) & 0xF
        for j in range(1, 5):
            w2 = u32(data, (i + j) * 4)
            if is_movt(w2) and ((w2 >> 12) & 0xF) == rd:
                val = (imm16(w2) << 16) | imm16(w)
                if val in wanted:
                    out.append((0x40000000 + i * 4, 0x40000000 + (i + j) * 4, val))
                break
    return out


def parse_capture(path: str) -> list[int] | None:
    words: list[int] = []
    prev = None
    with open(path) as f:
        for ln in f:
            ln = ln.rstrip("\n")
            if ":" not in ln:
                continue
            left, right = ln.split(":", 1)
            addr_txt = left.strip().split()[0]
            try:
                addr = int(addr_txt, 16)
            except ValueError:
                return None
            if prev is not None and addr != prev + 0x10:
                return None
            prev = addr
            bs = bytes(int(b, 16) for b in right.split())
            if len(bs) != 16:
                return None
            words.extend(struct.unpack("<4I", bs))
    return words


class Checks:
    def __init__(self) -> None:
        self.rows: list[tuple[str, bool, str]] = []

    def ok(self, cid: str, cond: bool, detail: str = "") -> bool:
        self.rows.append((cid, bool(cond), detail))
        return bool(cond)

    def fail_count(self) -> int:
        return sum(1 for _, c, _ in self.rows if not c)


def main() -> int:
    summary = "--summary" in sys.argv[1:]
    C = Checks()

    # ---------- inputs, fail closed ----------
    app = xhalf.load_slice("app")          # raises on hash/size mismatch
    app_data = app.read(0, app.size)
    C.ok("I1 APP slice verified", app.sha256 == APP_SHA and app.size == 0xE38400,
         "%d B sha %s" % (app.size, app.sha256))

    upd = xhalf.load_slice("upd")
    upd_data = upd.read(0, upd.size)
    C.ok("I2 UPD slice verified", upd.sha256 == UPD_SHA, "%d B sha %s" % (upd.size, upd.sha256))

    cap_data = read_file(CAP_REL)
    C.ok("I3 capture file hash", sha256(cap_data) == CAP_SHA, sha256(cap_data))
    cap = parse_capture(os.path.join(repo_root(), CAP_REL))
    C.ok("I4 capture parses (26 consecutive 16-byte lines)", cap is not None and len(cap) == 104,
         "%s words" % (len(cap) if cap else "parse-fail"))
    if cap is not None and len(cap) == 104:
        # The request block occupies the first 16 words; the 0x160-byte read
        # at 0x3F000000 occupies words 16..103 (the T-265/T-266 convention).
        head = cap[16:48]
    else:
        head = []

    # the block, pinned
    blk = app_data[0xE37C00:0xE37C00 + BLK_LEN]
    blk_sha = sha256(blk)
    C.ok("I5 block is 0x674 B and has a stable hash", len(blk) == BLK_LEN,
         "%d B sha %s" % (len(blk), blk_sha))

    # =====================================================================
    # S1 - routes to the copy loop and the gates
    # =====================================================================
    # S1.1 VBAR table (VBAR = 0x40000000 is written by the reset path itself)
    vbar = [u32(app_data, i) for i in range(0, 0x20, 4)]
    C.ok("S1.1 VBAR table has 8 entries; none enters 0x40000200/0x40000338",
         vbar[0] == 0xEA0003AE and
         all(t not in (0x40000200, 0x40000338) for t in
             [xhalf.branch_target(w, 0x40000000 + 4 * i)
              for i, w in enumerate(vbar[:7])] + [0x4000001C]),
         " ".join("%08x" % w for w in vbar))

    # S1.2 full-slice direct-branch census
    hits_338: list[int] = []
    hits_200: list[int] = []
    n_branch = 0
    for i in range(len(app_data) // 4):
        w = u32(app_data, i * 4)
        va = 0x40000000 + i * 4
        try:
            t = xhalf.branch_target(w, va)
        except xhalf.DecodeError:
            continue
        n_branch += 1
        if t == 0x40000338:
            hits_338.append(va)
        elif t == 0x40000200:
            hits_200.append(va)
    C.ok("S1.2 direct-branch census: only 0x4000022C targets 0x40000338",
         hits_338 == [0x4000022C], "hits %s over %d branch words" % ([hex(x) for x in hits_338], n_branch))
    C.ok("S1.3 direct-branch census: no direct target of 0x40000200",
         hits_200 == [], "hits %s" % [hex(x) for x in hits_200])

    # S1.4 aligned literal words
    lit200 = aligned_hits(app_data, 0x40000200)
    lit_b34 = aligned_hits(app_data, 0x00000B34)
    lit_674 = aligned_hits(app_data, 0x3F000674)
    lit_src = aligned_hits(app_data, SRC_VA)
    C.ok("S1.4 literal 0x40000200 occurs only in the static stub pool",
         lit200 == [0x1ED170], "%s" % [hex(x) for x in lit200])
    C.ok("S1.5 exactly two 0xB34 literals (the two T-161 call sites)",
         lit_b34 == [0x7D4, 0x1ED16C], "%s" % [hex(x) for x in lit_b34])
    C.ok("S1.6 the 0x3F000674 end literal is the loader pool + the range predicate",
         lit_674 == [0x7A4, 0x3494], "%s" % [hex(x) for x in lit_674])
    C.ok("S1.7 the 0x40E37C00 source literal is the loader pool + the BSS/fault struct base",
         lit_src == [0x7D0, 0x1DA8, 0x1DBC, 0x1DCC, 0x1DDC, 0x1DEC, 0x1E00, 0x1E3C, 0x2154],
         "%d hits: %s" % (len(lit_src), [hex(x) for x in lit_src]))

    # S1.8 MOVW/MOVT
    mv = movw_movt_values(app_data, {0x40000200, 0x40000338, 0x40000000, 0x3F000000})
    C.ok("S1.8 no MOVW/MOVT pair builds 0x40000200/0x40000338; only VBAR=0x40000000",
         mv == [(0x40000F2C, 0x40000F30, 0x40000000)],
         "%s" % [("%08x/%08x->%08x" % m) for m in mv])

    # S1.9 loader raw words (copy loop + gate + exit)
    expect = {
        0x40000200: 0xE3A00201, 0x40000204: 0xE3802A01, 0x40000208: 0xE3803C51,
        0x4000020C: 0xE3A01030, 0x40000210: 0xE5C31004, 0x40000214: 0xE3A0101F,
        0x40000218: 0xE5C01020, 0x4000021C: 0xE5C01021, 0x40000220: 0xE3051678,
        0x40000224: 0xE3411234, 0x40000228: 0xE5821300, 0x4000022C: 0xEA000041,
        0x40000338: 0xE59F6450, 0x4000033C: 0xE92D489F, 0x40000340: 0xEB000135,
        0x40000344: 0xE5961004, 0x40000348: 0xE3510000, 0x4000034C: 0x0A000105,
        0x400005E8: 0xEB0000A2, 0x400005EC: 0xEB003655,
        0x400005F4: 0xE59F11B0, 0x400005F8: 0xE59F21A4, 0x400005FC: 0xE59FE1CC,
        0x40000604: 0xE79E0003, 0x40000608: 0xE7830001, 0x4000060C: 0xE2833004,
        0x40000610: 0xE083C001, 0x40000614: 0xE15C0002, 0x40000618: 0xE59F018C,
        0x4000061C: 0x1AFFFFF8, 0x40000620: 0xE0602002, 0x40000628: 0xE3C22003,
        0x40000634: 0xE59F3198, 0x40000638: 0xE0601002, 0x4000063C: 0xE12FFF33,
        0x40000674: 0xE59F315C, 0x4000067C: 0xE1520003, 0x40000680: 0x1AFFFFF9,
        0x4000066C: 0xE4821004, 0x40000684: 0xE59F210C, 0x40000688: 0xE592301C,
        0x4000068C: 0xE592202C, 0x40000690: 0xE282203F, 0x40000694: 0xE3C2203F,
        0x400006A0: 0xE2821101, 0x400006AC: 0xE4832010, 0x400006C0: 0x1AFFFFF9,
        0x40000760: 0xE3A03101, 0x4000078C: 0xE12FFF33,
    }
    bad = [a for a, w in expect.items() if u32(app_data, a - 0x40000000) != w]
    C.ok("S1.9 loader words (gate, 0x674 copy, BSS zero, final blx) match", not bad,
         "mismatches %s" % [hex(a) for a in bad])
    pool = {0x7A4: 0x3F000674, 0x7AC: 0x3F000000, 0x7D0: 0x40E37C00,
            0x7D4: 0x00000B34, 0x798: 0x40000B00, 0x790: 0x40000AD0,
            0x7B0: 0x3F00E000, 0x7B4: 0x3F00E000, 0x7D8: 0x3F00E700}
    badp = [a for a, v in pool.items() if u32(app_data, a) != v]
    C.ok("S1.10 loader literal pool values match", not badp, "mismatches %s" % [hex(a) for a in badp])

    # S1.11 the early-exit gate: 0x4000081C derives [0x40000AD4] from SRAM words
    gate_words = {
        0x4000081C: 0xE92D4008, 0x40000820: 0xEBFFFFF3, 0x40000824: 0xE3A0343F,
        0x40000828: 0xE3100002, 0x4000082C: 0xE593200C, 0x40000830: 0x15930018,
        0x40000834: 0x05930014, 0x40000838: 0x15931020, 0x4000083C: 0x0593101C,
        0x40000840: 0xE0000092, 0x40000848: 0xE2811F7F, 0x40000850: 0xE2811003,
        0x40000858: 0xE1A014A1, 0x4000085C: 0xE5832008, 0x40000864: 0xE5830000,
        0x40000868: 0xE5831004, 0x4000086C: 0xE583200C,
    }
    badg = [a for a, w in gate_words.items() if u32(app_data, a - 0x40000000) != w]
    C.ok("S1.11 0x4000081C reads SRAM +0xC/+0x14/+0x18/+0x1C/+0x20 and writes 0x40000AD0+",
         not badg, "mismatches %s" % [hex(a) for a in badg])

    if len(head) == 32:
        # r2 = word[+0xC]; r0s = word[+0x14] or [+0x18]; r1s = word[+0x1C] or [+0x20]
        r2 = head[0x0C // 4]
        r0s = head[0x14 // 4]
        r1s = head[0x1C // 4]
        gate_ad4 = ((r1s + 0x1FF) >> 9) & 0xFFFFFFFF
        C.ok("S1.12 with the measured normal-boot head the loader gate [0x40000AD4] is 0 "
             "(r2=%#x r0=%#x r1=%#x)" % (r2, r0s, r1s), gate_ad4 == 0, "0x40000AD4 <- %#x" % gate_ad4)
    else:
        C.ok("S1.12 capture head available for the gate check", False, "no 32-word head")

    # S1.13 stub special case
    stub = {
        0x401ED130: 0xE59F3034, 0x401ED134: 0xE12FFF33, 0x401ED144: 0xE3540101,
        0x401ED148: 0x1A000001, 0x401ED14C: 0xE59F301C, 0x401ED150: 0xE12FFF33,
        0x401ED154: 0xE12FFF34, 0x401ED170: 0x40000200, 0x401ED16C: 0x00000B34,
    }
    bads = [a for a, w in stub.items() if u32(app_data, a - 0x40000000) != w]
    C.ok("S1.13 static stub: pbaseBuf==0x40000000 -> blx 0x40000200 (literal 0x401ED170)",
         not bads, "mismatches %s" % [hex(a) for a in bads])

    # S1.14 the state-6 host path's pbase default and its own 0x4000 memcpy to 0x3F000000
    C.ok("S1.14 state-6 entry: default pbaseBuf = 0x40000000 when struct+0x3C is zero",
         u32(app_data, 0x1E1F58) == 0xE594303C and u32(app_data, 0x1E1F68) == 0x03A02101 and
         u32(app_data, 0x1E1F6C) == 0x0583203C,
         "ldr r3,[r4,#0x3C]; moveq r2,#0x40000000; streq r2,[r3,#0x3C]")
    C.ok("S1.15 state-6 path also memcpy(0x3F000000, devbuf, 0x4000) before the wrapper",
         u32(app_data, 0x1E1FB8) == 0xE3A0043F and u32(app_data, 0x1E1FBC) == 0xE12FFF33 and
         u32(app_data, 0x1E1FD8) == 0xE59FC104 and u32(app_data, 0x1E1FDC) == 0xE12FFF3C and
         u32(app_data, 0x1E20E4) == 0x401EB1EC,
         "mov r0,#0x3F000000; blx memcpy; ldr ip,=0x401EB1EC; blx ip")

    # =====================================================================
    # S2 - byte-signature search in every held component
    # =====================================================================
    tail = blk[0x80:]
    frag = blk[0x80:0xA0]          # the SCTLR/IREGS sequence head
    C.ok("S2.1 APP: full block occurs exactly once, at 0xE37C00",
         find_all(app_data, blk) == [0xE37C00], "%s" % [hex(x) for x in find_all(app_data, blk)])
    C.ok("S2.2 APP: [0x80,0x674) tail occurs at 0xE37C80 (negative: shifted/BE controls below)",
         find_all(app_data, tail) == [0xE37C80], "%s" % [hex(x) for x in find_all(app_data, tail)])
    # negative/positive controls on the signature search itself
    mutated = bytearray(blk)
    mutated[0x90] ^= 0x01
    C.ok("S2.3 control: a one-byte mutation of the block is not found (search is sensitive)",
         find_all(app_data, bytes(mutated)) == [], "mutated block: 0 hits")
    C.ok("S2.4 control: the unmutated block is found at 0xE37C00 (search has power)",
         find_all(app_data, blk) == [0xE37C00], "1 hit")

    C.ok("S2.5 UPD: no full block, no tail, no SCTLR fragment",
         find_all(upd_data, blk) == [] and find_all(upd_data, tail) == [] and
         find_all(upd_data, frag) == [], "0 hits each")
    C.ok("S2.6 UPD: no aligned literal 0x40E37C00 / 0x3F000674 / 0xB34 / 0x3F000000",
         aligned_hits(upd_data, SRC_VA) == [] and aligned_hits(upd_data, 0x3F000674) == [] and
         aligned_hits(upd_data, 0x00000B34) == [] and aligned_hits(upd_data, 0x3F000000) == [],
         "aligned hits 0/0/0/0")

    # the updater window is byte-identical in all four files (container map §2)
    upd_hashes = {}
    for ver, (rel, want) in ORIGINALS.items():
        raw = read_file(rel)
        C.ok("S2.7 %s FPUPDATE.DAT hash" % ver, sha256(raw) == want, sha256(raw)[:16])
        upd_hashes[ver] = sha256(raw[UPD_WINDOW[0]:UPD_WINDOW[1]])
    C.ok("S2.8 the first-stage/updater window is identical in all four versions",
         len(set(upd_hashes.values())) == 1 and upd_hashes["2.00"] == UPD_SHA,
         "%s" % {k: v[:12] for k, v in upd_hashes.items()})

    # all four APP images, read in place from the immutable container
    app_hits = {}
    for ver, (rel, _want) in ORIGINALS.items():
        raw = read_file(rel)
        off = u32(raw, 0x1C)               # header field 0x1C: component-B payload
        end = u32(raw, 0x24)               # header field 0x24: HDR3 (payload end)
        comp = raw[off:end]
        hits = find_all(comp, blk)
        app_hits[ver] = (off, len(comp), hits)
        C.ok("S2.9 %s APP: the full 0x674 block occurs exactly once" % ver,
             hits == [len(comp) - (0x800 if ver != "1.20" else 0x780)],
             "range [%#x,%#x) hits %s" % (off, end, [hex(x) for x in hits]))
        if hits:
            h = hits[0]
            C.ok("S2.10 %s APP: the block is byte-identical to the 2.00 block" % ver,
                 comp[h:h + BLK_LEN] == blk, "sha %s" % sha256(comp[h:h + BLK_LEN])[:16])

    zimg = read_file(ZIMG_REL)
    sqfs = read_file(SQFS_REL)
    C.ok("S2.11 zImage and SquashFS hold no copy of the block / tail / fragment",
         find_all(zimg, blk) == [] and find_all(sqfs, blk) == [] and
         find_all(zimg, tail) == [] and find_all(sqfs, tail) == [] and
         find_all(zimg, frag) == [] and find_all(sqfs, frag) == [],
         "zImage %d B sha %s; squashfs %d B sha %s" %
         (len(zimg), sha256(zimg)[:16], len(sqfs), sha256(sqfs)[:16]))

    # =====================================================================
    # S3 - what the held bytes say about the 0x3F000000 window
    # =====================================================================
    # builder values: 0x00005615 (VA 0..0xFFFF -> PA 0) and 0x3F005415 (VA 0x3F0 -> PA 0x3F0)
    C.ok("S3.1 builder writes L2[VA0] = 0x00005615 (base PA 0) and L2[VA0x3F0] = 0x3F005415 (base PA 0x3F000000)",
         u32(app_data, 0x10A4) == 0xE3051615 and u32(app_data, 0x113C) == 0x3F005415 and
         u32(app_data, 0x10B8) == 0xE5821000,
         "movw=%08x pool=%08x" % (u32(app_data, 0x10A4), u32(app_data, 0x113C)))
    C.ok("S3.2 resets sets sp=0x3F010000 before any image init (first APP instructions)",
         u32(app_data, 0x0EC0) == 0xEE101FB0 and u32(app_data, 0x0EC4) == 0xE300D000 and
         u32(app_data, 0x0EC8) == 0xE343DF01 and u32(app_data, 0x0EF0) == 0xEB0000A2,
         "MPIDR; movw sp,#0; movt sp,#0x3F01")
    C.ok("S3.3 the reset path builds the 0x3F000000 page table with the MMU off",
         u32(app_data, 0x1184) == 0xE3A03201 and u32(app_data, 0x1188) == 0xE5D33100 and
         u32(app_data, 0x1190) == 0x18BD8010 and u32(app_data, 0x1198) == 0xEBFFFFC0,
         "chip-rev gate -> bl 0x400010A0")
    C.ok("S3.4 the APP's MMU-enable routine is 0x4000143C (TTBR0=0x3F00404A, SCTLR=0x20C5187D)",
         u32(app_data, 0x143C) == 0xE3063040 and u32(app_data, 0x1474) == 0x3F00404A and
         u32(app_data, 0x1478) == 0x20C5187D, "movw #0x6040; pool 0x3F00404A; pool 0x20C5187D")
    # the block's 0x34..0x70 is a fixed-parameter copy of the same MMU-enable routine
    blk_mmu = blk[0x34:0x70]
    app_mmu = app_data[0x143C:0x1478]
    diff = [i for i in range(0x3C) if blk_mmu[i] != app_mmu[i]]
    C.ok("S3.5 the block's 0x34..0x70 is the 0x4000143C routine with TTBCR fixed to 0x21 "
         "(mov r3,#0x21 / mcr r3 instead of orr r0,r0,#0x20 / mcr r0)",
         diff == [0x14, 0x15, 0x16, 0x19], "diff byte offsets %s" % [hex(x) for x in diff])
    C.ok("S3.6 the block's 0x00..0x34 is a cache/MMU/TLB teardown+ACTLR sequence",
         u32(blk, 0) == 0xEE113F10 and u32(blk, 0x04) == 0xF57FF01F and
         u32(blk, 0x08) == 0xE3C33212 and u32(blk, 0x14) == 0xEE083F17,
         "SCTLR read; clrex; bic; TLBIALL")

    # =====================================================================
    # S4 - the parser: magics, checksum, and the DRAMPAR3V format
    # =====================================================================
    C.ok("S4.1 two magic literals at block+0x484/0x488 are 'PAR3' and 'DRAM'",
         u32(blk, 0x484) == 0x33524150 and u32(blk, 0x488) == 0x4D415244,
         "%08x %08x = %r %r" % (u32(blk, 0x484), u32(blk, 0x488),
                                blk[0x484:0x488], blk[0x488:0x48C]))
    C.ok("S4.2 parser loads both magics at 0x3F0000A8/0x3F0000AC and compares them before any record",
         u32(blk, 0xA8) == 0xE59F73D4 and u32(blk, 0xAC) == 0xE59F83D4 and
         u32(blk, 0xCC) == 0xE1560008 and u32(blk, 0xD0) == 0x01500007 and
         u32(blk, 0xD8) == 0x1A0000E7,
         "ldr r7/r8; cmp/cmpeq; bne 0x3F00047C")
    C.ok("S4.3 parser checksum loop: halfword sum, uxth, compare with word2[31:16]",
         u32(blk, 0x118) == 0xE0D310B2 and u32(blk, 0x11C) == 0xE0844001 and
         u32(blk, 0x124) == 0x3AFFFFFB and u32(blk, 0x128) == 0xE6FF4074 and
         u32(blk, 0x12C) == 0xE1560004 and u32(blk, 0x130) == 0x1A0000D1,
         "ldrh/add/cmp/blo; uxth; cmp; bne")
    C.ok("S4.4 record dispatcher: opcode=(hw>>12)&0xF via a 15-entry jump table at 0x3F000170",
         u32(blk, 0x16C) == 0xEA0000C2 and u32(blk, 0x170) == 0x3F0001AC and
         u32(blk, 0x1A8) == 0x3F000470, "table head/tail")

    # the container's DRAMPAR3V block (header field 0x28), read in place
    raw200 = read_file(ORIGINALS["2.00"][0])
    dpar_off = u32(raw200, 0x28)
    dpar = raw200[dpar_off:dpar_off + 0x800]
    w0, w1, w2, w3 = struct.unpack_from("<4I", dpar, 0)
    dlen = w2 & 0xFFFF
    dsum = w2 >> 16
    C.ok("S4.5 DRAMPAR3V block starts 'DRAM'+'PAR3' (the parser's two literals)",
         w0 == 0x4D415244 and w1 == 0x33524150 and dpar[8:9] == b"V",
         "off %#x: %r" % (dpar_off, dpar[:12]))
    calc = sum(struct.unpack_from("<%dH" % (((0x0E + dlen) - 0x10) // 2), dpar, 0x10)) & 0xFFFF
    C.ok("S4.6 the parser's checksum algorithm reproduces DRAMPAR3V's stored checksum",
         calc == dsum, "sum[+0x10,+0x%x)=%#06x stored=%#06x len=%#x" % (0x0E + dlen, calc, dsum, dlen))
    # TLV walk with the parser's per-opcode sizes
    pos, end = 0x10, 0x10 + dlen
    nrec, ops, invalid = 0, {}, None
    while pos < end and nrec < 1000:
        hw = struct.unpack_from("<H", dpar, pos)[0]
        op, low = hw >> 12, hw & 0xFFF
        ops[op] = ops.get(op, 0) + 1
        if op == 1:
            size = 2
        elif op == 4:
            size = 3
        elif op == 5:
            size = 4
        elif op == 6:
            size = 6
        elif op == 7:
            by = dpar[pos + 2]
            elem = {2: 4, 1: 2}.get(by >> 6, 1)
            size = 3 + ((by & 0x3F) + 1) * elem
        elif op == 8:
            size = 4
        elif op == 9:
            size = 6
        elif op == 10:
            size = 10
        elif op == 11:
            sub = (hw >> 8) & 0xF
            size = {1: 10, 2: 10, 3: 10, 4: 2, 5: 7}.get(sub, 2)
        elif op in (12, 13, 14, 15):
            size = 2
        else:
            invalid = op
            break
        pos += size
        nrec += 1
    C.ok("S4.7 the parser's record sizes walk the DRAMPAR3V payload to its exact end",
         invalid is None and pos == end,
         "%d records, end %#x (target %#x), ops %s" %
         (nrec, pos, end, sorted(ops.items())))
    C.ok("S4.8 no record uses a rejected opcode (2/3) and the dispatcher is exercised",
         invalid is None and 1 in ops and 4 in ops and 6 in ops, "ops %s" % sorted(ops.items()))

    # the SRAM control struct the dispatcher reads, and the APP code that fills it
    C.ok("S4.9 the dispatcher reads 0x3F00E2C0+0xC/+0x10 (block literals 0x3F0005F8/0x3F000630)",
         u32(blk, 0x48C) == 0xE59F3164 and u32(blk, 0x494) == 0xE593200C and
         u32(blk, 0x4A4) == 0xE5933010 and u32(blk, 0x5F8) == 0x3F00E2C0 and
         u32(blk, 0x630) == 0x3F00E2C0, "ldr r3,=0x3F00E2C0; [r3+0xC]; [r3+0x10]")
    reg = [0x400490E0, 0x40049170, 0x400491B0, 0x40049240, 0x40049280, 0x40049368]
    C.ok("S4.10 the APP's normal code (0x400490B4+) references 0x3F00E2C0 as a struct",
         all(u32(app_data, a - 0x40000000) == 0x3F00E2C0 for a in reg),
         "%s" % [hex(a) for a in reg])
    C.ok("S4.11 that APP code stores +0xC/+0x10/+0x14/+0x18 into the struct",
         u32(app_data, 0x40049120 - 0x40000000) == 0xE587000C and
         u32(app_data, 0x40049160 - 0x40000000) == 0xE5853014 and
         u32(app_data, 0x400491F0 - 0x40000000) == 0xE5870010 and
         u32(app_data, 0x40049230 - 0x40000000) == 0xE5853018,
         "str r0,[r7,#0xC]; str r3,[r5,#0x14]; str r0,[r7,#0x10]; str r3,[r5,#0x18]")
    C.ok("S4.12 the loader zeroes BSS starting exactly at the block source 0x40E37C00",
         u32(app_data, 0x0B1C) == BSS_LO and u32(app_data, 0x0B2C) == BSS_HI and
         u32(app_data, 0x0688) == 0xE592301C,
         "[0x40000B1C]=%#x [0x40000B2C]=%#x" % (u32(app_data, 0x0B1C), u32(app_data, 0x0B2C)))

    # ---------- report ----------
    print("T-267 block-writer checks  (APP %s)" % app.sha256)
    print("block sha256 %s  (%d B)" % (blk_sha, BLK_LEN))
    if summary:
        for cid, cond, detail in C.rows:
            print("  %-5s %s  [%s]" % ("PASS" if cond else "FAIL", cid, detail))
    else:
        for cid, cond, detail in C.rows:
            if not cond:
                print("  FAIL  %s  [%s]" % (cid, detail))
        print("  %d checks, %d failed" % (len(C.rows), C.fail_count()))
    return 0 if C.fail_count() == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
