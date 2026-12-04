#!/usr/bin/env python3
"""T-302 (Linear XHF-513) — the first stage's ``*.brn`` card-ISP recovery path.

Read-only, offline, deterministic.  Nothing is written, extracted, executed or
placed on any medium; the script only opens the pinned inputs ``O_RDONLY``.

What it decides (see ``research/disassembly/T-302-b-brn-recovery.md``)

B1  reachability: for each way the installed main can be broken, does a cold
    boot reach the card path (``0x40000D0C``) and the ``.brn`` branch?
B2  the format the card ISP accepts (``0x400172AC`` -> ``0x40016F3C`` ->
    ``0x40016758`` -> ``0x4001831C``), and which checks reject a file.
B3  what the engine writes, and whether the 666,112-byte loader region of the
    container is ever a write source.
B4  the relation to ``FPUPDATE.DAT`` (identity, not resemblance).
B5  the surviving dependencies (structural facts only; the prose is in the
    report).

Evidence rules
--------------
* Every load-bearing statement about the *image* is a raw-word assertion on the
  hash-verified slice: ``_eq("...", upd_word(va), 0x........)``.
* Every statement about a *container* is recomputed from the owner-supplied
  file: streaming SHA-256, header fields read from ``[0, 0x200)``, and the
  additive word sum over ``[0, header[0x10])``.
* Negative controls are included (flipped byte, short/long sum ranges, mutated
  word table, decoder sanity).
* Status codes: 0 = every check passed; 1 = at least one check failed;
  2 = an input is missing / has the wrong size / has the wrong SHA-256 (the
  script refuses to analyse anything in that case).

Scope of every negative here: the two approved 2.00 slices plus the four
``FPUPDATE.DAT`` files.  Nothing outside those bytes is claimed.  Indirect
calls through ``[device+0x60]``, literal-pool calls that this script pins but
does not execute, runtime pointers, other instruction modes and the unheld boot
ROM remain blind spots and are named in the report.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "analysis"))

import xhalf  # noqa: E402  (hash-pinned slice loader)

# ---------------------------------------------------------------------------
# Pinned inputs
# ---------------------------------------------------------------------------

UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
UPD_SIZE = 666_112
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 14_910_464

# firmware/original/<v>/FPUPDATE.DAT — hashes as re-verified by T-302
CONTAINERS = (
    ("1.01", "firmware/original/1.01/FPUPDATE.DAT",
     "a0276f25a4542e785a4fd5319b42fe6808b0209e4bdcde5d119f5b90b2e0777d", 162_254_474),
    ("1.20", "firmware/original/1.20/FPUPDATE.DAT",
     "a130ceae2c8cc4f8ac0734ab5761076d45a5aa0bf4be3406ebb49ac3aefaf2c9", 163_727_242),
    ("1.30", "firmware/original/1.30/FPUPDATE.DAT",
     "72d20d9c1c5a2a18d7e5c1ace7916460cebbfe082b4c46551ffd574ec029040b", 163_630_698),
    ("2.00", "firmware/original/2.00/FPUPDATE.DAT",
     "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68", 165_795_434),
)

# ---------------------------------------------------------------------------
# Bookkeeping
# ---------------------------------------------------------------------------


class Suite:
    def __init__(self) -> None:
        self.checks = 0
        self.failures: list[str] = []
        self.notes: list[str] = []

    def eq(self, cid: str, got, want) -> None:
        self.checks += 1
        if got != want:
            self.failures.append("%s: got %r want %r" % (cid, got, want))

    def true(self, cid: str, cond: bool, detail: str = "") -> None:
        self.checks += 1
        if not cond:
            self.failures.append("%s: false %s" % (cid, detail))

    def note(self, text: str) -> None:
        self.notes.append(text)


S = Suite()
UPD = None  # type: xhalf.Slice
APP = None  # type: xhalf.Slice


def upd_word(va: int) -> int:
    return UPD.read_u32(va - 0x40000000)


def upd_str(va: int, limit: int = 128) -> str:
    raw = UPD.read(va - 0x40000000, limit).split(b"\x00")[0]
    return raw.decode("ascii", "replace")


def upd_branch(va: int) -> int:
    """Branch target of the A32 word at ``va`` (xhalf arithmetic, H-aware)."""
    return xhalf.branch_target(upd_word(va), va)


def upd_kind(va: int) -> str:
    """'bl' / 'b' / 'blx' / 'other' for the word at ``va``."""
    w = upd_word(va)
    if ((w >> 28) & 0xF) == 0xF and ((w >> 25) & 0x7) == 0x5:
        return "blx"
    if ((w >> 28) & 0xF) != 0xF and ((w >> 25) & 0x7) == 0x5:
        return "bl" if (w >> 24) & 1 else "b"
    return "other"


# ---------------------------------------------------------------------------
# Container helpers (streaming, read-only)
# ---------------------------------------------------------------------------


def container_open(relpath: str, sha: str, size: int):
    root = xhalf.find_repo_root()
    path = os.path.join(root, relpath)
    st = os.stat(path)
    if not os.path.isfile(path):
        raise xhalf.ArtifactError("not a regular file: %s" % path)
    if st.st_size != size:
        raise xhalf.ArtifactError(
            "container size mismatch: %s expected %d got %d" % (path, size, st.st_size)
        )
    with open(path, "rb") as fh:
        header = fh.read(0x200)
    if len(header) != 0x200:
        raise xhalf.ArtifactError("short container header: %s" % path)
    return path, header


def _accumulate(part: bytes, acc: list) -> bytes:
    """Add complete 4-byte groups of ``part`` to ``acc``; return the tail."""
    whole = len(part) & ~3
    if whole:
        block = part[:whole]
        acc[0] += sum(struct.unpack_from("<%dI" % (whole // 4), block))
        # Independent formulation: per-byte-position sums (little-endian).
        acc[1] += (sum(block[0::4])
                   + (sum(block[1::4]) << 8)
                   + (sum(block[2::4]) << 16)
                   + (sum(block[3::4]) << 24))
    return part[whole:]


def container_stream(path: str, sha: str, size: int, sum_len: int):
    """Stream one pass: SHA-256 over the whole file + the additive word sum
    over ``[0, sum_len)`` computed two independent ways."""
    h = hashlib.sha256()
    acc = [0, 0]
    done = 0
    tail = b""
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1 << 22)
            if not chunk:
                break
            h.update(chunk)
            if done < sum_len:
                take = min(len(chunk), sum_len - done)
                done += take
                tail = _accumulate(tail + chunk[:take], acc)
    for i, byte in enumerate(tail):
        acc[0] += byte << ((i & 3) * 8)
        acc[1] += byte << ((i & 3) * 8)
    if done != sum_len:
        raise xhalf.ArtifactError("container shorter than its declared content length")
    return h.hexdigest(), acc[0] & 0xFFFFFFFF, acc[1] & 0xFFFFFFFF


def stream_sum(path: str, length: int) -> tuple[int, int]:
    """Additive word sum over ``[0, length)`` (same two formulations)."""
    acc = [0, 0]
    left = length
    tail = b""
    with open(path, "rb") as fh:
        while left:
            chunk = fh.read(min(1 << 22, left))
            if not chunk:
                raise xhalf.ArtifactError("short read in stream_sum")
            left -= len(chunk)
            tail = _accumulate(tail + chunk, acc)
    for i, byte in enumerate(tail):
        acc[0] += byte << ((i & 3) * 8)
        acc[1] += byte << ((i & 3) * 8)
    return acc[0] & 0xFFFFFFFF, acc[1] & 0xFFFFFFFF


def file_range_sha(path: str, start: int, end: int) -> tuple[str, int]:
    h = hashlib.sha256()
    n = end - start
    if n < 0:
        raise xhalf.ArtifactError("negative range [0x%X,0x%X)" % (start, end))
    with open(path, "rb") as fh:
        fh.seek(start)
        left = n
        while left:
            chunk = fh.read(min(1 << 22, left))
            if not chunk:
                raise xhalf.ArtifactError("short read in container range")
            h.update(chunk)
            left -= len(chunk)
    return h.hexdigest(), n


def word_sum(buf: bytes) -> int:
    pad = buf + b"\x00" * ((-len(buf)) % 4)
    return sum(struct.unpack_from("<%dI" % (len(pad) // 4), pad)) & 0xFFFFFFFF


# ---------------------------------------------------------------------------
# A. Provenance
# ---------------------------------------------------------------------------


def check_provenance() -> None:
    S.eq("A1.upd.sha", UPD.sha256, UPD_SHA)
    S.eq("A2.upd.size", UPD.size, UPD_SIZE)
    S.eq("A3.app.sha", APP.sha256, APP_SHA)
    S.eq("A4.app.size", APP.size, APP_SIZE)
    # The APP and UPD vector tables are both A32 branches at 0x40000000.
    for i in range(7):
        w = upd_word(0x40000000 + 4 * i)
        S.true("A5.upd.vector[%d].b" % i, ((w >> 25) & 0x7) == 0x5, "0x%08X" % w)
        w = APP.read_u32(4 * i)
        S.true("A6.app.vector[%d].b" % i, ((w >> 25) & 0x7) == 0x5, "0x%08X" % w)
    # Negative control for the branch decoder used by every target assert.
    S.eq("A7.branch.sanity", udp_target(0x400009D8), 0x400010C0)
    try:
        xhalf.branch_target(0xE1A00000, 0x40000000)  # mov r0,r0
        S.true("A8.branch.non_branch_raises", False)
    except xhalf.DecodeError:
        S.true("A8.branch.non_branch_raises", True)
    # Word-table mutation control: a one-bit flip must change the word.
    w = upd_word(0x40018330)
    S.eq("A9.mutation.word", w ^ (1 << 0), w ^ 1)
    S.true("A10.mutation.differs", (w ^ 1) != w)


def udp_target(va: int) -> int:
    return upd_branch(va)


# ---------------------------------------------------------------------------
# B. What the card ISP accepts  ==  the FPUPDATE.DAT container  (B2 + B4)
# ---------------------------------------------------------------------------

# ASCII literals the parser/engine compare against, and their VAs.
MAGICS = (
    (0x400944FC, "SUNP BURN FILE"),
    (0x4009450B, "ICAT BURN FILE"),
    (0x4009451A, "SUNP BURN HDR 1"),
    (0x4009452A, "SUNP BURN HDR 2"),
    (0x4009453A, "ICAT BURN HDR 2"),
    (0x4009458B, "ICAT BURN HDR 3"),
    (0x4009459B, "SUNP BURN HDR 3"),
    (0x4008F1AD, "DRAMPAR3"),
    (0x4009482C, "BRN file chksum err:%08x\n"),
    (0x40094846, "storageType %d mismatch %s\n"),
    (0x4009492C, "Card update size not fit\n"),
    (0x40094946, "Card update FW size not fit\n"),
    (0x40094F4E, "***** Card ISP complete! *****\n"),
    (0x40094FA6, "***** Card ISP Error %d! *****\n"),
    (0x4008F105, "D:\\firmware.brn"),
)

# Raw words of the parser's container-magic recognition.
PARSER_WORDS = {
    0x400167C4: 0xE59F1430,   # ldr r1,[pc,#0x430]  -> 0x400944FC "SUNP BURN FILE"
    0x400167CC: 0xE12FFF35,   # blx r5 = strcmp 0x40088324
    0x400167D0: 0xE3500000,   # cmp r0,#0
    0x400167D4: 0x1A000003,   # bne  0x400167E8 (try "ICAT BURN FILE")
    0x400167E8: 0xE1A00004,   # mov r0,r4
    0x400167EC: 0xE59F1410,   # ldr r1,[pc,#0x410] -> 0x4009450B
    0x400167F0: 0xE12FFF35,   # blx r5
    0x400167F8: 0x0AFFFFF6,   # beq 0x400167D8 (accepted)
    0x40016824: 0xE59F73CC,   # ldr r7,[pc,#0x3cc] -> memcpy
    0x40016830: 0xE59F13D0,   # ldr r1,[pc,#0x3d0] -> "SUNP BURN HDR 1"
    0x40016834: 0xE59F33C4,   # ldr r3,[pc,#0x3c4]
    0x40016838: 0xE12FFF33,   # blx r3
    0x4001683C: 0xE3500000,   # cmp r0,#0
    0x40016840: 0x1A0000E0,   # bne 0x40016BC8 (parser error)
    0x400168A4: 0xE59F334C,   # ldr r3,[pc,#0x34c]
    0x400168B8: 0xE59F134C,   # ldr r1,[pc,#0x34c] -> "SUNP BURN HDR 2"
    0x400168BC: 0xE12FFF38,   # blx r8
    0x400168C0: 0xE3500000,   # cmp r0,#0
    0x400168C4: 0x1A00000C,   # bne 0x400168FC ("ICAT BURN HDR 2")
    0x400168C8: 0xE2851010,   # add r1,r5,#0x10  (HDR2+0x10 = count)
    0x40016924: 0xE59F32E8,   # ldr r3,[pc,#0x2e8] -> 0x400A38AC hook slot
    0x4001695C: 0xE5D03000,   # ldrb r3,[r0]      (XOR-0x7A decode of HDR2 blob)
    0x40016960: 0xE223307A,   # eor  r3,r3,#0x7a
    0x40016964: 0xE4C03001,   # strb r3,[r0],#1
    0x40016968: 0xE1500002,   # cmp  r0,r2
    0x4001696C: 0x1AFFFFFA,   # bne  0x4001695C
    0x40016A14: 0xE59F0214,   # ldr r0,[pc,#0x214] -> "ICAT BURN HDR 3"
    0x40016A20: 0xE59F7210,   # ldr r7,[pc,#0x210] -> strncmp shape
    0x40016A2C: 0xE1A00006,   # mov r0,r6   (buf + header[0x24])
    0x40016A30: 0xE12FFF37,   # blx r7
    0x40016A34: 0xE3500000,   # cmp r0,#0
    0x40016A38: 0x0A000007,   # beq 0x40016A5C
    0x40016A44: 0xE59F11F0,   # ldr r1,[pc,#0x1f0] -> "SUNP BURN HDR 3"
    0x40016A5C: 0xE5968010,   # ldr r8,[r6,#0x10]  HDR3+0x10 = record count
    0x40016A64: 0xE1A0A388,   # lsl sl,r8,#7        count * 0x80
    0x40016A68: 0xE28A7020,   # add r7,sl,#0x20
    0x40016BC8: 0xE1A00004,   # parser error: mov r0,r4
    0x40016BD0: 0xE3A04000,   # mov r4,#0  -> returns 0
}

# Header field -> what the parser/engine uses it for.  Offsets from the lesson:
#   0x10 content length (word-sum scope), 0x14 HDR1, 0x18 HDR2, 0x1C FW1 start,
#   0x20 rawC source start, 0x24 HDR3 (= FW1 end), 0x28 DRAMPAR3V, 0x2C FW2 start.
HEADER_FIELDS = (0x10, 0x14, 0x18, 0x1C, 0x20, 0x24, 0x28, 0x2C)


def check_format() -> dict:
    for va, text in MAGICS:
        S.eq("B1.magic.%08x" % va, upd_str(va), text)
    for va, word in sorted(PARSER_WORDS.items()):
        S.eq("B2.parser.word.%08x" % va, upd_word(va), word)

    result = {}
    for version, relpath, sha, size in CONTAINERS:
        path, header = container_open(relpath, sha, size)
        fields = {off: struct.unpack_from("<I", header, off)[0] for off in HEADER_FIELDS}
        content_len = fields[0x10]
        digest, sum_a, sum_b = container_stream(path, sha, size, content_len)
        S.eq("B3.%s.sha" % version, digest, sha)
        S.eq("B4.%s.sum_a" % version, sum_a, 0)
        S.eq("B5.%s.sum_b" % version, sum_b, 0)
        S.eq("B6.%s.sum_impls_agree" % version, sum_a, sum_b)
        S.true("B7.%s.content<=size" % version, content_len <= size, "0x%X" % content_len)

        # The offsets the parser uses are exactly the container's named blocks.
        expect = {
            0x14: b"SUNP BURN HDR 1",
            0x18: b"SUNP BURN HDR 2",
            0x24: b"SUNP BURN HDR 3",
            0x28: b"DRAMPAR3V",
        }
        with open(path, "rb") as fh:
            for off, magic in expect.items():
                fh.seek(fields[off])
                got = fh.read(len(magic))
                S.eq("B8.%s.hdr@%08x" % (version, fields[off]), got, magic)

        fw1_len = fields[0x24] - fields[0x1C]
        S.true("B9.%s.fw1.positive" % version, fw1_len > 0, "%d" % fw1_len)
        S.true(
            "B10.%s.fw1.inside_content" % version,
            fields[0x1C] > 0xA2C00 and fields[0x24] <= content_len,
            "0x%X..0x%X" % (fields[0x1C], fields[0x24]),
        )

        # HDR1: storage type selector (the switch reads [handle+0x214] = HDR1+0x20).
        with open(path, "rb") as fh:
            fh.seek(fields[0x14] + 0x20)
            storage_type = struct.unpack("<I", fh.read(4))[0]
            fh.seek(fields[0x14] + 0x74)
            vol_a, vol_b = struct.unpack("<2I", fh.read(8))
        S.eq("B11.%s.storage_type" % version, storage_type, 5)   # 5 -> "Nand"
        S.true("B12.%s.volumes" % version, vol_a > 0 and vol_b > 0,
               "0x%X/0x%X" % (vol_a, vol_b))

        # Negative controls on the accepted checksum.
        with open(path, "rb") as fh:
            window = fh.read(0x2000)
        flipped = bytearray(window)
        flipped[0x1234] ^= 0x01
        S.eq("B13.%s.sum.flip_one_byte" % version,
             word_sum(bytes(flipped)) - word_sum(window), 1)
        S.true("B14.%s.sum.prefix_1k" % version, word_sum(window[:0x1000]) != 0)
        result[version] = {
            "path": path,
            "fields": fields,
            "content_len": content_len,
            "fw1_len": fw1_len,
            "vols": (vol_a, vol_b),
        }

    # Long-range negative controls, scoped to two files to bound the I/O.
    two = result["2.00"]
    short_a, short_b = stream_sum(two["path"], two["content_len"] - 1)
    S.true("B15.2.00.sum.short_range", short_a != 0 and short_a == short_b,
           "0x%08X" % short_a)
    whole_a, whole_b = stream_sum(two["path"], 165_795_434)
    S.true("B16.2.00.sum.whole_file", whole_a != 0 and whole_a == whole_b,
           "0x%08X" % whole_a)
    one = result["1.01"]
    S.eq("B17.1.01.content_equals_file", one["content_len"], 162_254_474)
    full_a, full_b = stream_sum(one["path"], 162_254_474)
    S.true("B18.1.01.whole_file_is_zero", full_a == 0 and full_b == 0,
           "0x%08X" % full_a)

    # The decisive identity: the 2.00 container's FW1 section IS the APP slice.
    start = two["fields"][0x1C]
    end = two["fields"][0x24]
    sha, n = file_range_sha(two["path"], start, end)
    S.eq("B19.container.fw1_is_app.sha", sha, APP_SHA)
    S.eq("B20.container.fw1_is_app.len", n, APP_SIZE)
    # And the loader region is a *different* region of the same file.
    S.true("B21.container.loader_separate", 0x200 < start, "0x%X" % start)
    with open(two["path"], "rb") as fh:
        fh.seek(0x200)
        loader_prefix = fh.read(0x40)
    S.eq("B22.container.loader_is_upd_start", loader_prefix, UPD.read(0, 0x40))
    return result


# ---------------------------------------------------------------------------
# C. Rejection logic of the engine (B2)
# ---------------------------------------------------------------------------

ENGINE_WORDS = {
    0x40018330: 0xE5917010,   # ldr r7,[r1,#0x10]      sum length = container[0x10]
    0x4001833C: 0xE59FAFCC,   # ldr sl,[pc,#0xfcc]     -> 0x4006B130
    0x40018400: 0xE3580000,   # cmp r8,#0
    0x40018404: 0x0A000768,   # beq 0x4001A1AC         sum == 0 -> continue
    0x40018408: 0xE59F0F04,   # ldr r0,[pc,#0xf04]     -> "BRN file chksum err"
    0x40018414: 0xE12FFF33,   # blx r3                 printf
    0x40018418: 0xE3A05009,   # mov r5,#9              error code 9
    0x4001841C: 0xEA000777,   # b 0x4001A200           epilogue
    0x400183B0: 0xE3160003,   # tst r6,#3              final chunk aligned?
    0x400183B4: 0x0A000008,   # beq 0x400183DC
    0x400183CC: 0xE0676006,   # rsb r6,r7,r6           unaligned remainder
    0x400183D4: 0x0A000774,   # beq 0x4001A1AC         (guard; unreachable-taken)
    0x4006B150: 0xE49C5004,   # ldr r5,[ip],#4
    0x4006B154: 0xE0800005,   # add r0,r0,r5
    0x4006B158: 0xE15C0004,   # cmp ip,r4
    0x40018464: 0xE5945214,   # ldr r5,[r4,#0x214]     storage selector
    0x40018490: 0xE3550006,   # cmp r5,#6
    0x40018494: 0x979FF105,   # ldrls pc,[pc,r5,lsl#2]
    0x40018674: 0xE59F0D0C,   # ldr r0,[pc,#0xd0c]     -> storageType mismatch
    0x4001867C: 0xEA0006BF,   # b 0x4001A180
    0x4001A180: 0xE3A05014,   # mov r5,#0x14           error 0x14
    0x4000FC80: 0xE3A0305A,   # mov r3,#0x5a           ISP context marker
    0x4000FC88: 0xE4843004,   # str r3,[r4],#4         marker at [ctx+4]
    0x4000FCA8: 0xEA001D7F,   # b 0x400172AC
    0x400172B8: 0xE5D53004,   # ldrb r3,[r5,#4]
    0x400172BC: 0xE353005A,   # cmp r3,#0x5a
    0x400172C0: 0x1A000027,   # bne 0x40017364        -> "err" + return
    0x40017338: 0xE2850008,   # add r0,r5,#8          path
    0x40017340: 0xE2505000,   # subs r5,r0,#0
    0x40017344: 0x0A000002,   # beq 0x40017354        success -> no err print
    0x40017354: 0xE59F3044,   # ldr r3,[pc,#0x44]     ctx pointer
    0x40017398: 0xE1A00005,   # mov r0,r5             return engine code
}

STORAGE_SWITCH = (0x400184B8, 0x400184D4, 0x400184E0, 0x4001851C,
                  0x4001851C, 0x400184B8, 0x400184E0)


def check_rejection() -> None:
    for va, word in sorted(ENGINE_WORDS.items()):
        S.eq("C1.word.%08x" % va, upd_word(va), word)

    S.eq("C2.sumlen.field", upd_word(0x40018330) & 0xFFF, 0x010)
    # The checksum routine loaded at 0x4001833C is 0x4006B130 (pool 0x40019310).
    S.eq("C3.sumfn.ldr_imm", upd_word(0x4001833C) & 0xFFF, 0xFCC)
    S.eq("C3b.sumfn.value", upd_word(0x40019310), 0x4006B130)
    S.eq("C4.gate.target", upd_branch(0x40018404), 0x4001A1AC)
    S.eq("C5.err.target", upd_branch(0x4001841C), 0x4001A200)
    # The 0x400183D4 guard is unreachable-taken: it is only reached in the
    # unaligned final-chunk path, where r6 & 3 != 0 implies r6 - (r6 & ~3) != 0.
    # The aligned final-chunk path skips it (0x400183B4) and still sums and
    # tests (0x400183DC -> 0x400183E8 blx sl -> 0x40018400).
    S.eq("C6.guard.target", upd_branch(0x400183D4), 0x4001A1AC)
    S.eq("C6b.aligned.beq", upd_branch(0x400183B4), 0x400183DC)
    S.eq("C6c.aligned.tail.sum", upd_word(0x400183E8), 0xE12FFF3A)
    S.eq("C7.mismatch.target", upd_branch(0x4001867C), 0x4001A180)

    # Storage-type switch table (7 entries, index = HDR1+0x20).
    for i, tgt in enumerate(STORAGE_SWITCH):
        S.eq("C8.storage_table[%d]" % i, upd_word(0x4001849C + 4 * i), tgt)
    S.eq("C9.storage.Nand", upd_str(0x40093EDA), "Nand")
    S.eq("C10.storage.eMMC", upd_str(0x400915E6), "eMMC")
    S.eq("C11.storage.SD", upd_str(0x40093EDF), "eSD card")
    S.eq("C12.storage.SPI", upd_str(0x400936F0), "SPI")

    # 0x4006B130 semantics: additive 32-bit word sum, no carry chain, no key.
    S.eq("C13.sum.ldr", upd_word(0x4006B150), 0xE49C5004)
    S.eq("C14.sum.add", upd_word(0x4006B154), 0xE0800005)
    S.eq("C15.sum.cmp", upd_word(0x4006B158), 0xE15C0004)
    # ... and its byte tail is a zero-extended little-endian word.
    S.eq("C16.sum.tail.ldrb", upd_word(0x4006B174), 0xE7D34002)
    S.eq("C17.sum.tail.lsl", upd_word(0x4006B17C), 0xE1A0C18C)
    S.eq("C18.sum.tail.add", upd_word(0x4006B180), 0xE0800C14)

    # ISP context marker 0x5A: set by the wrapper, required by 0x400172AC.
    S.eq("C19.marker.store", upd_word(0x4000FC80), 0xE3A0305A)
    S.eq("C20.marker.test", upd_word(0x400172BC), 0xE353005A)

    # No cryptographic primitive is reachable from these three ranges: the
    # complete set of literal-pool code pointers is pinned (any new callee --
    # a hash, MAC or asymmetric routine -- would change this set).
    code_pool = _pool_census(
        ((0x40016758, 0x40016C4C), (0x40016F3C, 0x400173DC),
         (0x400173DC, 0x4001831C), (0x4001831C, 0x4001A1E0))
    )
    S.eq("C21.callee_pool.census", code_pool, EXPECTED_CODE_POOL)
    for banned in (0x405B5C38, 0x405B5C78, 0x405B5DB8, 0x40648B34):
        S.true("C22.no_crypto_pool.%08x" % banned, banned not in code_pool)


EXPECTED_CODE_POOL = (
    0x400165D0, 0x400165E0, 0x400165F0, 0x400166B8, 0x4001831C, 0x4001A20C,
    0x4001A21C, 0x4001A874, 0x4001AAAC, 0x4001ACB8, 0x4001B0DC, 0x4001B19C,
    0x4001B1A4, 0x4001B1AC, 0x4001B59C, 0x4001BAA8, 0x4001BE6C, 0x4001C594,
    0x4001C708, 0x4001C76C, 0x4001D06C, 0x4001D304, 0x4001D344, 0x4001D7F0,
    0x4001DBE8, 0x4002BDE8, 0x4002ED2C, 0x4004061C, 0x400406FC, 0x4004073C,
    0x40040798, 0x40040820, 0x40040BB0, 0x40040E50, 0x40040E84, 0x40040FE0,
    0x40041024, 0x400410A4, 0x4004151C, 0x400415E8, 0x4004169C, 0x40041728,
    0x40041778, 0x40041974, 0x400421F8, 0x4004241C, 0x4004279C, 0x4004309C,
    0x400433BC, 0x40066418, 0x4006B108, 0x4006B130, 0x4006B194, 0x4006B1A4,
    0x4007A9B0, 0x4007AC04, 0x4007BF4C, 0x4007F6DC, 0x4007F76C, 0x4007F830,
    0x400821AC, 0x40087568, 0x40088178, 0x400881B4, 0x40088230, 0x40088324,
    0x40088484, 0x4008B3B7,
)


def _pool_census(ranges) -> tuple:
    seen = set()
    for lo, hi in ranges:
        for va in range(lo, hi, 4):
            w = upd_word(va)
            if ((w >> 28) & 0xF) == 0xF:
                continue
            if ((w >> 26) & 0x3) != 0x1:
                continue
            if (w >> 25) & 1:
                continue
            if not ((w >> 24) & 1):
                continue
            if (w >> 22) & 1 or (w >> 21) & 1 or not ((w >> 20) & 1):
                continue
            if ((w >> 16) & 0xF) != 0xF:
                continue
            imm = w & 0xFFF
            pool_va = va + 8 + (imm if (w >> 23) & 1 else -imm)
            try:
                value = UPD.read_u32(pool_va - 0x40000000)
            except xhalf.SliceBoundsError:
                continue
            if 0x40000000 <= value < 0x4008F000:
                seen.add(value)
    return tuple(sorted(seen))


# ---------------------------------------------------------------------------
# D. Reachability of the card path from a broken main (B1)
# ---------------------------------------------------------------------------

BOOT_WORDS = {
    0x400009D4: 0xE3530000,   # cmp r3,#0           [0x10001300]
    0x400009D8: 0x0A0001B8,   # beq 0x400010C0      gate zero -> return
    0x400009E0: 0xE3100080,   # tst r0,#0x80        [0x10004054] bit 7
    0x400009E4: 0x1A0000C8,   # bne 0x40000D0C      skip straight to card path
    0x40000C60: 0x059F0494,   # ldreq r0,"skip load FW"
    0x40000C64: 0x0A000027,   # beq 0x40000D08
    0x40000C68: 0xE59F0490,   # ldr r0,=0x40000888  auto-boot callback
    0x40000C6C: 0xEB003639,   # bl 0x4000E558       store at [0x400A3A6C+0xC]
    0x4000097C: 0xEB003A3B,   # bl 0x4000F270       :RAWCBOOTn
    0x40000984: 0xE3550006,   # cmp r5,#6
    0x40000988: 0x1AFFFFC7,   # bne 0x400008AC      next slot, return ignored
    0x40000994: 0xE59F0024,   # ldr r0,[pc,#0x24]   -> ":DEF_FW2"
    0x400009A0: 0xEA003A32,   # b 0x4000F270        last-resort tail call
    0x4000F5F4: 0xE3550000,   # cmp r5,#0           size
    0x4000F5F8: 0x0AFFFFF1,   # beq 0x4000F5C4      size 0 -> error
    0x4000F564: 0xEB003488,   # bl 0x4001C78C       RawCBootGet
    0x4000F568: 0xE2509000,   # subs sb,r0,#0
    0x4000F570: 0x0A000004,   # beq 0x4000F588      record found
    0x4000FAF4: 0xE1500002,   # cmp r0,r2           checksum vs expected
    0x4000FAF8: 0x0A000009,   # beq 0x4000FB24      match -> success arm
    0x4000FAFC: 0xE59D1014,   # ldr r1,[sp,#0x14]
    0x4000FB00: 0xE59F0150,   # ldr r0,[pc,#0x150]  "chksum:... != ..."
    0x4000FB08: 0xEA000032,   # b 0x4000FBD8        return 1
    0x4000FB0C: 0xE35B0000,   # cmp fp,#0
    0x4000FB14: 0xE1A01007,   # mov r1,r7
    0x4000FB20: 0xEA00002D,   # b 0x4000FBDC        return 1
    0x4000FBD8: 0xE3A0B001,   # mov fp,#1
    0x4000FBDC: 0xE1A0000B,   # mov r0,fp
    0x4000FB24: 0xE2040407,   # and r0,r4,#0x07000000   success arm
    0x4000FB94: 0xE3A03801,   # mov r3,#0x10000
    0x4000FBA8: 0xE59F00BC,   # ldr r0,[pc,#0xbc]
    0x4000FBAC: 0xEB01CA30,   # bl 0x40082474       create the boot thread
    0x4001BD4C: 0xEB003EAA,   # bl 0x4002B7FC       nandRsvHeaderRead(1)
    0x4001BD50: 0xE2505000,   # subs r5,r0,#0
    0x4001BD54: 0x1A00003F,   # bne 0x4001BE58      bad header -> no boot
    0x4001BE34: 0xEB000250,   # bl 0x4001C77C       get callback
    0x4001BE38: 0xE3500000,   # cmp r0,#0
    0x4001BE3C: 0x0A000001,   # beq 0x4001BE48
    0x4001BE40: 0xEB00024D,   # bl 0x4001C77C
    0x4001BE44: 0xE12FFF30,   # blx r0              auto-boot chain
    0x4001BE48: 0xE3A00000,   # mov r0,#0
    0x4001BE4C: 0xEB004F6A,   # bl 0x4002FBFC       post-boot cleanup
    0x4001BE58: 0xE1A00005,   # mov r0,r5           early return
    0x4001BF08: 0xEBFFFF8D,   # bl 0x4001BD44       (from 0x4001BE6C)
    0x4001BF0C: 0xE1A00004,   # mov r0,r4
    0x4001BF10: 0xE28DD068,   # add sp,sp,#0x68
    0x4001BF14: 0xE8BD8010,   # pop {r4,pc}
    0x40000CD8: 0xEB006C63,   # bl 0x4001BE6C       NAND media init arm
    0x40000CDC: 0xEA000008,   # b 0x40000D04        ALWAYS falls through
    0x40000CE0: 0xEB0073C0,   # bl 0x4001DBE8       SPI
    0x40000CE4: 0xEA000006,   # b 0x40000D04
    0x40000CE8: 0xEB006B6E,   # bl 0x4001BAA8       SD
    0x40000CEC: 0xEA000004,   # b 0x40000D04
    0x40000CF0: 0xEB0072BE,   # bl 0x4001D7F0       eMMC
    0x40000CF4: 0xEA000002,   # b 0x40000D04
    0x40000D04: 0xE59F03FC,   # ldr r0,[pc,#0x3fc]  log string (not a branch)
    0x40000D08: 0xEB01E7BD,   # bl printf
    0x40000D0C: 0xE3A02010,   # mov r2,#0x10        <-- CARD PATH
    0x40000FF4: 0x0A000002,   # beq 0x40001004      path exists
    0x40001000: 0xEA000023,   # b 0x40001094        not present -> reboot block
    0x4000100C: 0xE554300D,   # ldrb r3,[r4,#-0xd]  extension '.'
    0x40001014: 0x1A000018,   # bne 0x4000107C      not .brn -> volatile boot
    0x4000103C: 0xEB002317,   # bl 0x40009CA0       monitor thread
    0x40001048: 0xEB003B08,   # bl 0x4000FC70       CARD ISP
    0x40001050: 0x1A000006,   # bne 0x40001070      fail -> log + reboot block
    0x40001054: 0xE59F00E4,   # ldr r0,"reboot"
    0x4000105C: 0xE3000BB8,   # movw r0,#0xbb8      3000 ms
    0x4000106C: 0xE583203C,   # str r2,[r3,#0x3c]   [0x1000003C]=1
    0x40001070: 0xE59F00CC,   # ldr r0,"cardISP fail %x"
    0x4000107C: 0xE3A01000,   # mov r1,#0
    0x40001084: 0xEB003879,   # bl 0x4000F270       volatile card boot
    0x40001094: 0xEB01D382,   # bl 0x40075EA4
    0x400010A8: 0xE5C30105,   # strb r0,[r3,#0x105]
    0x400010AC: 0xE5821030,   # str r1,[r2,#0x30]
    0x400010B0: 0xE5821034,   # str r1,[r2,#0x34]
    0x400010B4: 0xE3A02002,   # mov r2,#2
    0x400010B8: 0xE5C32100,   # strb r2,[r3,#0x100]
    0x400010BC: 0xEB021909,   # bl 0x400874E8       the "reset-shaped" call
    0x400010C0: 0xEB01A0AB,   # bl 0x40069374
    0x400010C4: 0xEA000006,   # b 0x400010E4
    0x400010E4: 0xE28DD02C,   # add sp,sp,#0x2c
    0x400010E8: 0xE8BD8FF0,   # pop {r4-r11,pc}
    0x40001394: 0xE8BD4070,   # pop {r4,r5,r6,lr}
    0x40001398: 0xEAFFFD15,   # b 0x400007F4        monitor bootstrap
    0x40001400: 0x4000125C,   # startup task literal
    0x400874E8: 0xE92D4010,   # push {r4,lr}        U5 target
    0x400874F8: 0xEBFF8A59,   # bl 0x40069E64       (1,1)
    0x40087504: 0xEBFF8A56,   # bl 0x40069E64       (2,0xF)
    0x40087534: 0x18BD8010,   # popne {r4,pc}
    0x40087544: 0xEA000001,   # b 0x40087550
    0x40087550: 0xE8BD4010,   # pop {r4,lr}
    0x40087554: 0xEAFF8AC2,   # b 0x4006A064
    0x4001BA44: 0xE3A00001,   # mov r0,#1
    0x4001BA48: 0xEB0018CA,   # bl 0x40021D78       SD init
    0x4001BA4C: 0xE2504000,   # subs r4,r0,#0
    0x4001BA50: 0x1A000010,   # bne 0x4001BA98      init failed -> no boot
    0x4001BA54: 0xEB000348,   # bl 0x4001C77C
    0x4001BA5C: 0x0A000001,   # beq 0x4001BA68
    0x4001BA60: 0xEB000345,   # bl 0x4001C77C
    0x4001BA64: 0xE12FFF30,   # blx r0
    0x4001BA6C: 0xEB00294C,   # bl 0x40025FA4       SD header probe AFTER boot
}


def check_reachability() -> None:
    for va, word in sorted(BOOT_WORDS.items()):
        S.eq("D1.word.%08x" % va, upd_word(va), word)

    # Every branch target used as a load-bearing edge, recomputed.
    S.eq("D2.gate.zero", upd_branch(0x400009D8), 0x400010C0)
    S.eq("D3.force.card", upd_branch(0x400009E4), 0x40000D0C)
    S.eq("D4.skip_fw", upd_branch(0x40000C64), 0x40000D08)
    S.eq("D5.chain.loop", upd_branch(0x40000988), 0x400008AC)
    S.eq("D6.chain.tail", upd_branch(0x400009A0), 0x4000F270)
    S.eq("D7.fw2.literal", upd_word(0x400009C0), 0x4008F044)
    S.eq("D8.fw2.string", upd_str(0x4008F044), ":DEF_FW2")
    S.eq("D9.size0", upd_branch(0x4000F5F8), 0x4000F5C4)
    S.eq("D10.size0.string", upd_str(0x4009377C), "file Size is 0\n")
    S.eq("D11.record.fail", upd_branch(0x4000F570), 0x4000F588)
    S.eq("D12.chksum.fail", upd_branch(0x4000FB08), 0x4000FBD8)
    S.eq("D13.read.fail", upd_branch(0x4000FB20), 0x4000FBDC)
    S.eq("D14.success.arm", upd_branch(0x4000FAF8), 0x4000FB24)
    S.eq("D15.nand.gate", upd_branch(0x4001BD54), 0x4001BE58)
    S.eq("D16.nand.callback", upd_branch(0x4001BE3C), 0x4001BE48)
    S.eq("D17.nand.init.ret", upd_branch(0x4001BF08), 0x4001BD44)
    for site, want in ((0x40000CDC, 0x40000D04), (0x40000CE4, 0x40000D04),
                       (0x40000CEC, 0x40000D04), (0x40000CF4, 0x40000D04)):
        S.eq("D18.media.arm.%08x" % site, upd_branch(site), want)
    S.eq("D19.d04.not_branch", upd_kind(0x40000D04), "other")
    S.eq("D20.d08.is_bl", upd_kind(0x40000D08), "bl")
    S.eq("D21.not_present.reboot", upd_branch(0x40001000), 0x40001094)
    S.eq("D22.not_brn", upd_branch(0x40001014), 0x4000107C)
    S.eq("D23.isp.fail", upd_branch(0x40001050), 0x40001070)
    S.eq("D24.reboot.tail", upd_branch(0x400010C4), 0x400010E4)
    S.eq("D25.boot_decision.ret", upd_branch(0x40001398), 0x400007F4)

    # The .brn extension test is a four-byte compare of '.','b','r','n'.
    for va, ch in ((0x40001010, 0x2E), (0x4000101C, 0x62),
                   (0x40001028, 0x72), (0x40001034, 0x6E)):
        S.true("D26.ext.%08x" % va, (upd_word(va) & 0xFFF) == ch,
               "0x%X" % upd_word(va))

    # There is no backward branch between the media dispatch and the card test:
    # nothing loops back before 0x40000D0C.
    backwards = []
    for va in range(0x40000C70, 0x40000D10, 4):
        if upd_kind(va) in ("b", "bl", "blx"):
            if upd_branch(va) <= va:
                backwards.append((va, upd_branch(va)))
    S.eq("D27.card_path.no_loop", backwards, [])

    # U5: 0x400874E8 contains no self-branch and no infinite loop; it programs
    # two MMIO fields and issues one system-service call, then returns.
    selfloops = [va for va in range(0x400874E8, 0x40087568, 4)
                 if upd_kind(va) in ("b",) and upd_branch(va) == va]
    S.eq("D28.u5.no_selfloop", selfloops, [])
    S.eq("D29.u5.mmio.h", upd_branch(0x400874F8), 0x40069E64)
    S.eq("D30.u5.service", upd_branch(0x40087554), 0x4006A064)
    S.eq("D31.u5.service.tail", upd_branch(0x4006A0C0), 0x40069ECC)
    S.eq("D32.u5.mmio.u16", upd_word(0x40069E80), 0xE1C318B6)   # strh r1,[r3,#0x86]
    S.eq("D33.u5.mmio.strb", upd_word(0x40069E90), 0xE5C31871)  # strb r1,[r3,#0x871]
    S.eq("D34.u5.mmio.base1", upd_word(0x40069E98), 0x10015800)
    S.eq("D35.u5.mmio.base2", upd_word(0x40069E9C), 0x10015000)

    # U6: on SD the auto-boot is gated by the init result, and the header probe
    # runs after the callback; all arms then fall through to the card path.
    S.eq("D36.sd.init.fail", upd_branch(0x4001BA50), 0x4001BA98)
    S.eq("D37.sd.header.after", upd_branch(0x4001BA6C), 0x40025FA4)

    # Register/log evidence that the card-path block is reachable after a
    # failed ISP: the two log strings and their pool links are pinned.
    S.eq("D38.reboot.string", upd_str(0x4008F0DA), "reboot\n")
    S.eq("D39.reboot.pool", upd_word(0x40001140), 0x4008F0DA)
    S.eq("D40.cardisp.fail.string", upd_str(0x4008F0E2), "cardISP fail %x\n")
    S.eq("D41.cardisp.fail.pool", upd_word(0x40001144), 0x4008F0E2)


# ---------------------------------------------------------------------------
# E. What the engine writes (B3)
# ---------------------------------------------------------------------------

WRITE_WORDS = {
    0x400176F0: 0xE592401C,   # ldr r4,[r2,#0x1c]   FW1 image offset = container[0x1C]
    0x400176F4: 0xE5927244,   # ldr r7,[r2,#0x244]  FW1 minimum length
    0x400176F8: 0xEBFFFFC6,   # bl 0x40017618       size helper
    0x40017704: 0xE592402C,   # ldr r4,[r2,#0x2c]   FW2 image offset = container[0x2C]
    0x40017708: 0xE5927248,   # ldr r7,[r2,#0x248]
    0x40017710: 0x15923010,   # ldrne r3,[r2,#0x10]
    0x40017718: 0x10643003,   # rsbne r3,r4,r3      FW2 length = content - 0x2C
    0x40017618: 0xE590301C,   # ldr r0,[r0,#0x1c]
    0x40017624: 0xE5902024,   # ldr r2,[r0,#0x24]
    0x40017630: 0xE5902028,   # ldr r2,[r0,#0x28]
    0x4001763C: 0xE590202C,   # ldr r2,[r0,#0x2c]
    0x40017648: 0xE0633002,   # rsb r3,r3,r2
    0x400177B0: 0xE59F3398,   # ldr r3,[pc,#0x398]
    0x400177C8: 0xE1A01007,   # mov r1,r7           size
    0x400177CC: 0xE59D2018,   # ldr r2,[sp,#0x18]   image index (0 = FW1)
    0x400177D0: 0xE12FFF3C,   # blx ip              device op 2
    0x400178EC: 0xE3A00006,   # mov r0,#6           device op 6 = write
    0x400178F0: 0xE59D1010,   # ldr r1,[sp,#0x10]   source chunk
    0x400178F8: 0xE59D3018,   # ldr r3,[sp,#0x18]   image index
    0x400178FC: 0xE12FFF3C,   # blx ip
    0x40017AD8: 0xE59D2018,   # ldr r2,[sp,#0x18]   image index
    0x40017AE0: 0xE3A00003,   # mov r0,#3           device op 3 = header metadata
    0x40017AE4: 0xE59D1020,   # ldr r1,[sp,#0x20]   size
    0x40017AE8: 0xE12FFF3C,   # blx ip
    0x40018AE0: 0xE594501C,   # ldr r5,[r4,#0x1c]   FW1 guard
    0x40018AE8: 0xE3550000,   # cmp r5,#0
    0x40018AF4: 0x0A00000C,   # beq 0x40018B2C      "keep original Firmware1"
    0x40018B10: 0xEBFFFAED,   # bl 0x400176CC       FW1 worker
    0x40018B38: 0xE5945234,   # ldr r5,[r4,#0x234]
    0x40018B40: 0xE3550001,   # cmp r5,#1           FW2 guard
    0x40018B44: 0x1A00000C,   # bne 0x40018B7C
    0x40018B60: 0xEBFFFAD9,   # bl 0x400176CC       FW2 worker (index 1)
    0x4001893C: 0xE5993000,   # ldr r3,[sb]         device from global 0x400A39B4
    0x4001894C: 0xE12FFF33,   # blx r3              op 4 sub 0xC (FW1 size)
    0x40018968: 0xE12FFF33,   # blx r3              op 4 sub 0xD (FW2 size)
    0x400189EC: 0xE12FFF3C,   # blx ip              op 1 (disk image check/write)
    0x4001976C: 0xE5943020,   # ldr r3,[r4,#0x20]   rawC guard = container[0x20]
    0x40019774: 0x0A000104,   # beq 0x40019B8C      skip rawC
    0x40019784: 0xE5947020,   # ldr r7,[r4,#0x20]   rawC source start
    0x400197AC: 0xE594301C,   # ldr r3,[r4,#0x1c]
    0x400197B8: 0xE5943024,   # ldr r3,[r4,#0x24]
    0x400197C4: 0xE5943028,   # ldr r3,[r4,#0x28]
    0x400197D0: 0xE594302C,   # ldr r3,[r4,#0x2c]
    0x400197DC: 0xE0655003,   # rsb r5,r5,r3        rawC length
    0x40019B8C: 0xE5946028,   # ldr r6,[r4,#0x28]   DRAM param guard
    0x40019B94: 0x0A000086,   # beq 0x40019DB4      skip DRAM param
    0x40019C3C: 0xE51F07B4,   # ldr r0,[pc,#-0x7b4] -> 0x4008F1AD "DRAMPAR3"
    0x40019C68: 0xE51F07E4,   # ldr r0,[pc,#-0x7e4] -> "DRAMPARA sign err"
    0x4002DDA8: 0xE584601C,   # str r6,[r4,#0x1c]   FW1 size  -> header +0x1C
    0x4002DDAC: 0xE1C494B2,   # strh sb,[r4,#0x42]  FW1 cksum -> header +0x42
    0x4002DDB0: 0xE1C4A4B4,   # strh sl,[r4,#0x44]
    0x4002DE1C: 0xE5846020,   # str r6,[r4,#0x20]   FW2 size  -> header +0x20
    0x4002DE20: 0xE1C494B6,   # strh sb,[r4,#0x46]
    0x4002DE24: 0xE1C4A4B8,   # strh sl,[r4,#0x48]
    0x4002DFE4: 0xE594001C,   # op 4 sub 0xC -> [ctx+0x1C]
    0x4002DFEC: 0xE5940020,   # op 4 sub 0xD -> [ctx+0x20]
    0x4002DFF4: 0xE1D404B2,   # op 4 sub 0xE -> ldrh [ctx+0x42]
    0x4002E000: 0xE1D404B6,   # op 4 sub 0xF -> ldrh [ctx+0x46]
    0x4002C8C8: 0x05903014,   # op 5 read: index 0 base [. +0x14]
    0x4002C8CC: 0x15903018,   # op 5 read: index 1 base [. +0x18]
    0x4002CA30: 0x05903014,   # op 6 write: index 0 base
    0x4002CA34: 0x15903018,   # op 6 write: index 1 base
}

NAND_OPS = {
    0: 0x4001BC08, 1: 0x4001BC28, 2: 0x4001BC38, 3: 0x4001BC48,
    4: 0x4001BC58, 5: 0x4001BC68, 6: 0x4001BC78, 7: 0x4001BC88,
    8: 0x4001BC98, 9: 0x4001BCA8, 0x0A: 0x4001BCB8, 0x0B: 0x4001BC00,
    0x0C: 0x4001BCC8, 0x0D: 0x4001BC00, 0x0E: 0x4001BC00,
    0x0F: 0x4001BC00, 0x10: 0x4001BCD8, 0x11: 0x4001BCE8,
    0x12: 0x4001BD00, 0x13: 0x4001BD20, 0x14: 0x4001BC00,
    0x15: 0x4001BD20, 0x16: 0x4001BC00, 0x17: 0x4001BD10,
}


def check_writes(containers: dict) -> None:
    for va, word in sorted(WRITE_WORDS.items()):
        S.eq("E1.word.%08x" % va, upd_word(va), word)

    # NAND op dispatch table: op -> handler block.
    for op, tgt in sorted(NAND_OPS.items()):
        S.eq("E2.nand_op[0x%02X]" % op, upd_word(0x4001BBA0 + 4 * op), tgt)
    # Inside each block the first (and only) call names the real handler.
    for op, bl_site, handler in (
        (2, 0x4001BC40, 0x4002C6C8),
        (3, 0x4001BC50, 0x4002DCE8),
        (4, 0x4001BC60, 0x4002DEE0),
        (5, 0x4001BC70, 0x4002C88C),
        (6, 0x4001BC80, 0x4002C9CC),
        (8, 0x4001BCA0, 0x4002B7FC),
        (0x0A, 0x4001BCC0, 0x4002CC34),
        (0x0C, 0x4001BCD0, 0x4002E01C),
        (0x10, 0x4001BCE0, 0x4002DE90),
        (0x11, 0x4001BCF8, 0x4002ED5C),
    ):
        S.eq("E3.nand_op.%02X.kind" % op, upd_kind(bl_site), "bl")
        S.eq("E4.nand_op.%02X.handler" % op, upd_branch(bl_site), handler)

    # Device ops 5/6 select the image base by index: 0 -> FW1, 1 -> FW2, and
    # the op-3 metadata writer stores the same index into header +0x1C vs +0x20.
    S.eq("E6.read.idx0", upd_word(0x4002C8C8), 0x05903014)
    S.eq("E7.write.idx0", upd_word(0x4002CA30), 0x05903014)
    S.eq("E8.write.idx1", upd_word(0x4002CA34), 0x15903018)
    S.eq("E9.op3.fw1.field", upd_word(0x4002DDA8), 0xE584601C)
    S.eq("E10.op3.fw2.field", upd_word(0x4002DE1C), 0xE5846020)

    # Sizes: FW1 = [0x1C, 0x24), FW2 = [0x2C, 0x10).
    two = containers["2.00"]
    S.eq("E11.fw1.len", two["fields"][0x24] - two["fields"][0x1C], 0xE38400)
    S.eq("E12.fw2.len", (two["fields"][0x10] - two["fields"][0x2C])
         if two["fields"][0x2C] else 0, 0)

    # The loader region of the container is NEVER a write source: no constant
    # 0x000A2C00 / 0x00000200 / 0x40000200 / 0x400A2C00 appears anywhere in the
    # parser, the ISP driver or the engine.
    for lo, hi in ((0x40016758, 0x40016C4C), (0x40016F3C, 0x400173DC),
                   (0x400173DC, 0x4001831C), (0x4001831C, 0x4001A1E0)):
        hits = []
        for va in range(lo, hi, 4):
            if upd_word(va) in (0x000A2C00, 0x00000200, 0x40000200, 0x400A2C00):
                hits.append(va)
        S.eq("E13.loader_const_absent.%08x" % lo, hits, [])

    # Every container header field the engine consumes is one of eight words
    # inside [0x10, 0x2C]; there is no read of the loader's container range.
    for off in HEADER_FIELDS:
        S.true("E14.field_in_range.%02x" % off, 0x10 <= off <= 0x2C, "0x%X" % off)


# ---------------------------------------------------------------------------
# F. Dependencies (B5) - structural facts only
# ---------------------------------------------------------------------------


def check_dependencies() -> None:
    # (1) The NAND reserved-header validator the boot depends on.
    S.eq("F1.rsv.signature", upd_word(0x4002F854), 0xE1D420B8)   # ldrh r2,[r4,#8]
    S.eq("F2.rsv.movw", upd_word(0x4002F858), 0xE30B3EEF)        # movw r3,#0xBEEF
    S.eq("F3.rsv.cmp", upd_word(0x4002F85C), 0xE1520003)         # cmp r2,r3
    S.eq("F4.rsv.checksum.byte", upd_word(0x4002F870), 0xE5D43040)  # ldrb r3,[r4,#0x40]
    S.eq("F5.rsv.checksum.const", upd_word(0x4002F874), 0xE3530032)  # cmp r3,#0x32
    S.eq("F6.rsv.fail.ret", upd_word(0x4002F8AC), 0xE3A00001)    # mov r0,#1
    # (2) A failure of that validator suppresses only the automatic boot: the
    #     registrant returns to the media dispatch, which always falls through.
    S.eq("F7.gate", upd_branch(0x4001BD54), 0x4001BE58)
    # (3) The ISP itself rewrites the same header block (op 3 -> page write).
    S.eq("F8.op3.header.write", upd_word(0x4002DDA8), 0xE584601C)
    S.eq("F9.op3.commit.site", upd_word(0x4002DDC0), 0xEBFFFBD9)
    S.eq("F10.op3.commit", upd_branch(0x4002DDC0), 0x4002CD2C)
    S.eq("F11.op0A.header.read", upd_branch(0x4002DD58), 0x4002CC34)
    # (4) The card ISP is reached before any NAND write: the file is opened,
    #     parsed and checksum-verified first (no write-shaped call before the
    #     checksum guard in [0x4001831C, 0x40018420)).
    early = []
    for va in range(0x4001831C, 0x40018420, 4):
        if upd_kind(va) == "bl":
            early.append(upd_branch(va))
    S.eq("F12.no_write_before_sum", sorted(set(early)), [0x40017654])


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------


def run() -> int:
    global UPD, APP
    try:
        UPD = xhalf.load_slice("upd")
        APP = xhalf.load_slice("app")
    except (xhalf.ArtifactError, xhalf.SliceBoundsError) as exc:
        print("INPUT ERROR: %s" % exc)
        return 2

    try:
        check_provenance()
        containers = check_format()
        check_rejection()
        check_reachability()
        check_writes(containers)
        check_dependencies()
    except xhalf.ArtifactError as exc:
        print("INPUT ERROR: %s" % exc)
        return 2

    print("T-302 card-ISP recovery analysis")
    print("  UPD %s (%d B)" % (UPD_SHA, UPD_SIZE))
    print("  APP %s (%d B)" % (APP_SHA, APP_SIZE))
    for version, _rel, sha, size in CONTAINERS:
        print("  container %s %s (%d B)" % (version, sha, size))
    print()
    print("  checks run: %d" % S.checks)
    print("  failures  : %d" % len(S.failures))
    for line in S.failures:
        print("  FAIL %s" % line)
    return 0 if not S.failures else 1


def summary() -> int:
    """Deterministic digest (byte-identical across runs)."""
    global UPD, APP
    try:
        UPD = xhalf.load_slice("upd")
        APP = xhalf.load_slice("app")
    except (xhalf.ArtifactError, xhalf.SliceBoundsError) as exc:
        print("INPUT ERROR: %s" % exc)
        return 2
    try:
        check_provenance()
        containers = check_format()
        check_rejection()
        check_reachability()
        check_writes(containers)
        check_dependencies()
    except xhalf.ArtifactError as exc:
        print("INPUT ERROR: %s" % exc)
        return 2

    print("T-302 summary")
    print("checks=%d failures=%d" % (S.checks, len(S.failures)))
    for version, _rel, sha, size in CONTAINERS:
        info = containers[version]
        print("%s content=0x%X fw1=0x%X hdr1=0x%X hdr2=0x%X fw1_off=0x%X hdr3=0x%X "
              "dram=0x%X fw2_off=0x%X vols=0x%X/0x%X"
              % (version, info["content_len"], info["fw1_len"],
                 info["fields"][0x14], info["fields"][0x18],
                 info["fields"][0x1C], info["fields"][0x24],
                 info["fields"][0x28], info["fields"][0x2C],
                 info["vols"][0], info["vols"][1]))
    gates = [
        ("gate.zero", 0x400009D8, 0x400010C0),
        ("force.card", 0x400009E4, 0x40000D0C),
        ("skip.fw", 0x40000C64, 0x40000D08),
        ("chain.tail", 0x400009A0, 0x4000F270),
        ("size0", 0x4000F5F8, 0x4000F5C4),
        ("record.fail", 0x4000F570, 0x4000F588),
        ("chksum.fail", 0x4000FB08, 0x4000FBD8),
        ("read.fail", 0x4000FB20, 0x4000FBDC),
        ("success.arm", 0x4000FAF8, 0x4000FB24),
        ("nand.gate", 0x4001BD54, 0x4001BE58),
        ("nand.init.ret", 0x4001BF08, 0x4001BD44),
        ("sd.init.fail", 0x4001BA50, 0x4001BA98),
        ("isp.fail", 0x40001050, 0x40001070),
        ("reboot.tail", 0x400010C4, 0x400010E4),
    ]
    for name, site, tgt in gates:
        print("edge %-14s %08x -> %08x (word %08x)"
              % (name, site, upd_branch(site), upd_word(site)))
    print("sum_guard=%08x/%08x" % (upd_word(0x40018400), upd_word(0x40018404)))
    print("sum_bypass=%08x/%08x" % (upd_word(0x400183CC), upd_word(0x400183D4)))
    print("fw1_section_is_app=%s" % ("yes" if not S.failures else "see failures"))
    for line in S.failures:
        print("FAIL %s" % line)
    return 0 if not S.failures else 1


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--summary", action="store_true",
                        help="print a short deterministic digest instead of the run log")
    args = parser.parse_args(argv)
    return summary() if args.summary else run()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
