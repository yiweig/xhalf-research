#!/usr/bin/env python3
"""T-156 — the UPD VFS drive-letter -> device-id binding and mount backend.

Read-only, deterministic assertion suite over the hash-pinned 2.00 UPD slice
(and, for cross-checking only, the hash-pinned 2.00 APP slice).  Fails closed
(exit 2) on a slice hash/size mismatch and exits 1 on any FAIL.

Question
--------
In the updater image, what does the boot-file command's VFS resolve for the
card letters: (a) the `vfsDevIdGetByName` letter->device-id table, (b) the
mount configuration at the updater's boot, (c) the boot-file command's open
path, and (d) does `A:` bind to the same numeric device/volume as the APP's
`id 0` (the single libnand instance(1) per T-154)?

Address convention
------------------
VA = 0x40000000 + slice_file_offset for BOTH slices (the two images share the
PROVISIONAL link base; see T-072 section 0.1 and T-041).  Physical load address
remains UNKNOWN.  Slice file offset = VA - 0x40000000; absolute container offset
(UPD) = 0x200 + slice offset, (APP) = 0x8FE3D20 + slice offset.  Every cited
range is end-exclusive [start, end).

What this script proves (and does not)
--------------------------------------
It asserts raw instruction words and recomputes branch targets and PC-relative
literal addresses mechanically; it does not trust Capstone for any assertion.
It proves the code-level letter->id table, the mount-backend selection and the
libnand volume-builder's structural identity with the APP.  It does NOT prove
the runtime value of the external media strap, FAT mount success, or that any
file exists.  `verify` prints the claim/grade summary at the end.

Subcommands
  verify            run all assertions (default)
  verify -v         per-assertion listing
  dis START END     Capstone A32/LE disassembly (exploration only)
  dump START N      word dump (exploration only)

No firmware file is written; both slices are opened O_RDONLY and hashed.
"""

from __future__ import annotations

import hashlib
import os
import struct
import sys

BASE = 0x40000000

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))

UPD_PATH = os.path.join(REPO, "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin")
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
UPD_SIZE = 666_112  # 0x0A2A00

APP_PATH = os.path.join(REPO, "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin")
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 14_910_464  # 0xE38400

VERBOSE = "-v" in sys.argv


# ---------------------------------------------------------------------------
# loaders
# ---------------------------------------------------------------------------
def load(path: str, sha: str, size: int, label: str) -> bytes:
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        print(f"FATAL: cannot read {label} slice {path}: {exc}", file=sys.stderr)
        sys.exit(2)
    got = hashlib.sha256(data).hexdigest()
    if len(data) != size or got != sha:
        print(
            f"FATAL: {label} slice provenance mismatch\n"
            f"  path   {path}\n"
            f"  size   {len(data)} (expected {size})\n"
            f"  sha256 {got}\n"
            f"  expected {sha}",
            file=sys.stderr,
        )
        sys.exit(2)
    return data


class Img:
    """Bounds-checked, read-only view of one linked slice."""

    def __init__(self, data: bytes, label: str) -> None:
        self.d = data
        self.label = label
        self.end = BASE + len(data)

    def in_slice(self, va: int, n: int = 1) -> bool:
        return BASE <= va and va + n <= self.end

    def u8(self, va: int) -> int:
        assert self.in_slice(va, 1), f"{va:#x} out of {self.label} slice"
        return self.d[va - BASE]

    def u16(self, va: int) -> int:
        assert self.in_slice(va, 2), f"{va:#x} out of {self.label} slice"
        return struct.unpack_from("<H", self.d, va - BASE)[0]

    def u32(self, va: int) -> int:
        assert self.in_slice(va, 4), f"{va:#x} out of {self.label} slice"
        return struct.unpack_from("<I", self.d, va - BASE)[0]

    def cstr(self, va: int, limit: int = 64) -> str:
        out = bytearray()
        while len(out) < limit:
            b = self.u8(va + len(out))
            if b == 0:
                break
            out.append(b)
        return out.decode("latin-1")


def branch_target(va: int, w: int) -> int | None:
    """A32 B/BL (cond 1110 or 1011) and BLX-immediate, ARM ARM A5.3/A5.4."""
    if (w >> 28) == 0xE and (w >> 25) & 1 and (w >> 24) & 0xE == 0xA:
        imm = w & 0xFFFFFF
        if imm & 0x800000:
            imm -= 0x1000000
        return va + 8 + imm * 4
    if (w >> 28) == 0xF and (w >> 25) & 1 and (w >> 24) & 0xF == 0xA:
        h = (w >> 24) & 1
        imm = w & 0xFFFFFF
        if imm & 0x800000:
            imm -= 0x1000000
        return va + 8 + ((imm << 2) | (h << 1))
    return None


def is_bl(w: int) -> bool:
    # cond 1110, 1011 (BL) only; B is 1010.
    return (w >> 28) == 0xE and (w >> 24) == 0xEB


def ldr_lit(va: int, w: int) -> int | None:
    """A32 LDR (word) Rt,[pc,#+/-imm12]; pc = va + 8."""
    if (w & 0x0F7F0000) != 0x051F0000:
        return None
    imm = w & 0xFFF
    return va + 8 + imm if (w >> 23) & 1 else va + 8 - imm


# ---------------------------------------------------------------------------
# harness
# ---------------------------------------------------------------------------
class Checker:
    def __init__(self) -> None:
        self.passed = 0
        self.failed: list[str] = []

    def check(self, cond: bool, msg: str) -> bool:
        if cond:
            self.passed += 1
            if VERBOSE:
                print(f"PASS {msg}")
        else:
            self.failed.append(msg)
            print(f"FAIL {msg}")
        return cond

    def eq(self, got, want, msg: str) -> bool:
        return self.check(got == want, f"{msg} (got {got!r}, want {want!r})")


# ---------------------------------------------------------------------------
# verification
# ---------------------------------------------------------------------------
def verify() -> int:
    upd = Img(load(UPD_PATH, UPD_SHA, UPD_SIZE, "UPD"), "UPD")
    app = Img(load(APP_PATH, APP_SHA, APP_SIZE, "APP"), "APP")
    c = Checker()

    # ---- C1: image, link base, A32/LE, table location -------------------
    c.eq(upd.u32(0x40000000), 0xEA0000CE, "T156-C1 UPD word0 is a B (EA0000CE)")
    c.eq(branch_target(0x40000000, upd.u32(0x40000000)), 0x40000340,
         "T156-C1 vector word0 targets 0x40000340 (link base 0x40000000)")
    c.eq(upd.u32(0x40000004), 0xEA00008F, "T156-C1 vector word1 is a B (EA00008F)")
    # A32/LE corroboration (T-072): dmb/dsb/movw/movt-like prologues and
    # printable PC-relative literals resolve.  Assert one concrete example.
    c.eq(upd.u32(0x400415E8), 0xE92D4070, "T156-C1 vfsDevIdGetByName prologue push {r4,r5,r6,lr}")
    c.eq(upd.cstr(0x4008BAC2), "vfsDevIdGetByName", "T156-C1 function-name string at 0x4008bac2")

    # ---- C2: the letter -> device-id table ------------------------------
    table = 0x4009E238
    letters = ["A:", "B:", "C:", "D:", "E:", "F:", "G:", "H:", "I:", "J:", "K:", "L:"]
    ids = [0, 7, 1, 2, 3, 4, 5, 6, 11, 8, 12, 13]
    upd_pairs = []
    for i, (letter, want_id) in enumerate(zip(letters, ids)):
        e = table + 8 * i
        name_ptr = upd.u32(e)
        got_id = upd.u32(e + 4)
        c.eq(upd.cstr(name_ptr, 4), letter, f"T156-C2 UPD table[{i}] name is {letter}")
        c.eq(got_id, want_id, f"T156-C2 UPD table[{i}] {letter} -> id")
        upd_pairs.append((letter, got_id))
    # 12 entries, then the block-ops vector (no M: entry in the UPD table)
    c.eq(upd.u32(0x4009E290), 0x4009E2D9, "T156-C2 L: name pointer is the last (12th) entry")
    c.eq(upd.u32(0x4009E298), 0x40055984,
         "T156-C2 table ends after 12 entries; 0x9e298 is the ops vector (0x40055984)")

    # Cross-check with the APP table (A..L rows only; APP has an M: row too).
    app_table = 0x40D6418C
    for i, (letter, want_id) in enumerate(zip(letters, ids)):
        e = app_table + 8 * i
        c.eq(app.cstr(app.u32(e), 4), letter, f"T156-C2 APP table[{i}] name is {letter}")
        c.eq(app.u32(e + 4), want_id, f"T156-C2 APP table[{i}] {letter} -> id (matches UPD)")
    c.eq(app.cstr(app.u32(app_table + 8 * 12), 4), "M:",
         "T156-C2 APP table has a 13th (M:) entry the UPD build omits")

    # ---- C3: public vfsDevIdGetByName (first-letter compare) -----------
    fn = 0x400415E8
    c.eq(upd.u32(fn), 0xE92D4070, "T156-C3 UPD vfsDevIdGetByName entry 0x400415e8")
    c.eq(upd.u32(0x40041634), 0xE3A0300B, "T156-C3 loop bound mov r3,#0xb (12 entries)")
    c.eq(upd.u32(ldr_lit(0x40041638, upd.u32(0x40041638))), 0x4009E238,
         "T156-C3 0x40041638 loads the table base 0x4009e238")
    c.eq(upd.u32(0x40041690), 0x4009E238, "T156-C3 table-base literal at 0x40041690")
    c.eq(upd.u32(0x40041694), 0x4008BAC2,
         "T156-C3 adjacent literal is the 'vfsDevIdGetByName' name string")
    # core: ldr r0,[r2,r3,lsl#3] / add r1,r2,r3,lsl#3 / ldrb r0,[r0] / cmp r0,r4
    c.eq(upd.u32(0x40041648), 0xE7920183, "T156-C3 ldr r0,[r2,r3,lsl#3]")
    c.eq(upd.u32(0x4004164C), 0xE0821183, "T156-C3 add r1,r2,r3,lsl#3")
    c.eq(upd.u32(0x40041650), 0xE5D00000, "T156-C3 ldrb r0,[r0]")
    c.eq(upd.u32(0x40041654), 0xE1500004, "T156-C3 cmp r0,r4 (first char vs input)")
    c.eq(upd.u32(0x40041680), 0xE5913004, "T156-C3 return path ldr r3,[r1,#4] (id)")
    c.eq(upd.u32(0x40041688), 0xE5863000, "T156-C3 str r3,[r6] (write *out = id)")
    # structural identity with the APP public resolver
    c.eq(app.u32(0x40011478), upd.u32(fn),
         "T156-C3 APP 0x40011478 and UPD 0x400415e8 share the prologue")
    c.eq(app.u32(0x400114C4), 0xE3A0300C, "T156-C3 APP loop bound is 0xc (13 entries)")

    # ---- C4: full-name resolver = ops+0x14 -----------------------------
    resolver = 0x40055908
    c.eq(upd.u32(resolver), 0xE92D45F8, "T156-C4 full-name resolver entry 0x40055908")
    c.eq(upd.u32(0x4005591C), 0xE3A0400B, "T156-C4 resolver loop bound mov r4,#0xb")
    c.eq(upd.u32(0x40055924), 0xE79A1184, "T156-C4 ldr r1,[sl,r4,lsl#3]")
    c.eq(upd.u32(0x40055980), 0x4009E238, "T156-C4 resolver table-base literal 0x4009e238")
    c.eq(branch_target(0x4005592C, upd.u32(0x4005592C)), 0x40088178,
         "T156-C4 resolver calls 0x40088178 (name compare)")
    c.eq(upd.u32(0x40055964), 0xE5150004, "T156-C4 resolver returns [table+(i+1)*8-4] = id")
    # ops vector at 0x9e298, same slot positions as the APP's 0x40d641f4
    ops_expect = [0x40055984, 0x400558E0, 0x400558E8, 0x400559C8,
                  0x400559AC, 0x40055908, 0x400558F8, 0x400558F0]
    for i, want in enumerate(ops_expect):
        c.eq(upd.u32(0x4009E298 + 4 * i), want, f"T156-C4 ops+{4*i:#04x} = {want:#x}")
    c.eq(upd.u32(0x4009E298 + 0x14), resolver,
         "T156-C4 ops+0x14 is the name->id resolver (matches APP ops layout)")
    c.eq(app.u32(0x40D641F4 + 0x14), 0x40031BE0,
         "T156-C4 APP ops+0x14 is its name->id resolver (T-154 layout match)")
    c.eq(app.u32(0x40D641F4 + 0x0C), 0x40031CA0, "T156-C4 APP ops+0x0C is write")
    c.eq(app.u32(0x40D641F4 + 0x10), 0x40031C84, "T156-C4 APP ops+0x10 is read")

    # ---- C5: name -> block-ops table (A:/B:/C:/D:/G:) ------------------
    nameops = 0x4009DF54
    rows = [
        (0x4009DF54, 0x4008F030, "A:"),
        (0x4009DF60, 0x4008F033, "B:"),
        (0x4009DF6C, 0x4008F036, "C:"),
        (0x4009DF78, 0x40090AD7, "D:"),
        (0x4009DF84, 0x4009A2D4, "G:"),
    ]
    for row, name_ptr, letter in rows:
        c.eq(upd.u32(row), name_ptr, f"T156-C5 name->ops row for {letter}")
        c.eq(upd.cstr(upd.u32(row), 4), letter, f"T156-C5 row string is {letter}")
        c.eq(upd.u32(row + 4), 0x4009E298, f"T156-C5 {letter} binds block-ops 0x4009e298")
    c.eq(upd.u32(0x4009DF90), 0x00000000, "T156-C5 name->ops table NULL terminator")
    # APP analogue: A/B/C/D/G -> one ops vector, same 12-byte stride.
    app_nameops = 0x40D64130
    app_ops = 0x40D641F4
    for i, letter in enumerate(["A:", "B:", "C:", "D:", "G:"]):
        e = app_nameops + 12 * i
        c.eq(app.cstr(app.u32(e), 4), letter, f"T156-C5 APP name->ops row {letter}")
        c.eq(app.u32(e + 4), app_ops, f"T156-C5 APP {letter} binds block-ops 0x40d641f4")
    c.eq(app.u32(app_nameops + 12 * 5), 0x00000000,
         "T156-C5 APP name->ops table terminates after A,B,C,D,G")

    # ---- C6: boot-file open path / MtabLookupFromPath ------------------
    c.eq(upd.u32(0x4004061C), 0xE3510010, "T156-C6 UPD vfsOpen entry 0x4004061c")
    mtab = 0x4004DD60
    c.eq(upd.u32(mtab), 0xE3500000, "T156-C6 MtabLookupFromPath entry 0x4004dd60")
    c.eq(upd.u32(mtab + 4), 0x13510000, "T156-C6 cmpne r1,#0")
    c.eq(upd.u32(0x4004DDB8), 0xE5D13001, "T156-C6 ldrb r3,[r1,#1]")
    c.eq(upd.u32(0x4004DDBC), 0xE353003A, "T156-C6 cmp r3,#0x3a (drive-letter colon)")
    c.eq(branch_target(0x4004DE28, upd.u32(0x4004DE28)), 0x4004D6C0,
         "T156-C6 letter branch calls 0x4004d6c0 (letter->hex)")
    c.eq(upd.u32(ldr_lit(0x4004DDFC, upd.u32(0x4004DDFC))), 0x4009A2CC,
         "T156-C6 0x4004ddfc loads the '/hda' template 0x4009a2cc")
    c.eq(upd.cstr(0x4009A2CC), "/hda", "T156-C6 mount-point template is '/hda'")
    # letter -> hex mapper, identical to the APP's 0x4002CCF4
    c.eq(upd.u32(0x4004D6C0), 0xE2403041, "T156-C6 letter mapper sub r3,r0,#0x41")
    c.eq(upd.u32(0x4004D6C4), 0xE3530009, "T156-C6 compare r3,#9")
    c.eq(upd.u32(0x4004D6C8), 0x82800016, "T156-C6 addhi r0,r0,#0x16")
    c.eq(upd.u32(0x4004D6CC), 0x92400011, "T156-C6 subls r0,r0,#0x11")
    c.eq(app.u32(0x4002CCF4), upd.u32(0x4004D6C0),
         "T156-C6 APP mapper 0x4002ccf4 == UPD mapper 0x4004d6c0 (word 0)")
    # map table: A->0x30 ('0'), J->0x39, K->0x61, Z->0x70
    def mapper(ch: str) -> int:
        r0 = ord(ch)
        r3 = r0 - 0x41
        if r3 > 9:
            r0 = (r0 + 0x16) & 0xFF
        else:
            r0 = (r0 - 0x11) & 0xFF
        return r0
    for ch, want in [("A", ord("0")), ("J", ord("9")), ("K", ord("a")), ("Z", ord("p"))]:
        c.eq(mapper(ch), want, f"T156-C6 drive letter {ch} -> '/hda{chr(want)}'")

    # ---- C7: the media-strap mount-backend selection -------------------
    # 0x40000c80 mov r3,#0x10000000 ; ldrh r1,[r3,#0x58] ; and r3,r1,#0xe0
    c.eq(upd.u32(0x40000C80), 0xE3A03201, "T156-C7 mov r3,#0x10000000 (media strap block)")
    c.eq(upd.u32(0x40000C84), 0xE1D315B8, "T156-C7 ldrh r1,[r3,#0x58]")
    c.eq(upd.u32(0x40000C88), 0xE20130E0, "T156-C7 and r3,r1,#0xe0")
    c.eq(upd.u32(0x40000C8C), 0xE3530040, "T156-C7 cmp r3,#0x40")
    # branch table (masked value -> block that calls the backend init)
    strap_blocks = {
        0x00: 0x40000CC8,  # r0=1; bl 0x4002bde8; bl 0x4001be6c (libnand)
        0x20: 0x40000CD8,  # bl 0x4001be6c (libnand)
        0x40: 0x40000CD0,  # r0=2; bl 0x4002bde8; bl 0x4001be6c (libnand)
        0x80: 0x40000CE8,  # bl 0x4001baa8 (eSD)
        0xA0: 0x40000CF0,  # bl 0x4001d7f0 (eMMC)
        0xC0: 0x40000CE0,  # bl 0x4001dbe8 (SPI)
    }
    c.eq(upd.u32(0x40000CC8), 0xE3A00001, "T156-C7 strap 0x00 -> mov r0,#1")
    c.eq(branch_target(0x40000CD4, upd.u32(0x40000CD4)), 0x4002BDE8,
         "T156-C7 strap 0x00/0x40 first call 0x4002bde8 (NAND variant select)")
    c.eq(branch_target(0x40000CD8, upd.u32(0x40000CD8)), 0x4001BE6C,
         "T156-C7 strap 0x00/0x20/0x40 -> libnand init 0x4001be6c")
    c.eq(upd.u32(0x40000CD0), 0xE3A00002, "T156-C7 strap 0x40 -> mov r0,#2")
    c.eq(branch_target(0x40000CE8, upd.u32(0x40000CE8)), 0x4001BAA8,
         "T156-C7 strap 0x80 -> eSD init 0x4001baa8")
    c.eq(branch_target(0x40000CF0, upd.u32(0x40000CF0)), 0x4001D7F0,
         "T156-C7 strap 0xA0 -> eMMC init 0x4001d7f0")
    c.eq(branch_target(0x40000CE0, upd.u32(0x40000CE0)), 0x4001DBE8,
         "T156-C7 strap 0xC0 -> SPI init 0x4001dbe8")
    c.eq(upd.u32(0x40000CF8), 0xE59F0404, "T156-C7 unknown-media path ldr r0,[pc,...]")
    c.check(upd.cstr(0x4008F07A, 32).startswith("IOtrap %x unknown media"),
            "T156-C7 unknown-media error string at 0x4008f07a")

    # ---- C8: libnand volume builder == APP mountVolume ----------------
    mv = 0x4002FBFC
    c.eq(upd.u32(mv), 0xE92D45F7, "T156-C8 libnand mountVolume entry 0x4002fbfc")
    c.eq(app.u32(0x400C8D80), 0xE92D41F0,
         "T156-C8 APP mountVolume entry 0x400c8d80 has the same shape")
    for site in (0x4002FC14, 0x4002FC20, 0x4002FC2C):
        c.eq(branch_target(site, upd.u32(site)), 0x400301D8,
             f"T156-C8 {site:#x} calls instance getter 0x400301d8 (ids -1/1/id)")
    # CFG edges: strap -> libnand init wrapper -> libnand mount init -> builder(id)
    c.eq(upd.u32(0x4001BE6C), 0xE92D4010, "T156-C8 libnand init wrapper 0x4001be6c entry")
    c.eq(branch_target(0x4001BF00, upd.u32(0x4001BF00)), 0x4001ABA0,
         "T156-C8 libnand wrapper detects media (0x4001aba0)")
    c.eq(branch_target(0x4001BF08, upd.u32(0x4001BF08)), 0x4001BD44,
         "T156-C8 libnand wrapper calls mount init 0x4001bd44")
    c.eq(upd.u32(0x4001BD44), 0xE92D4073, "T156-C8 libnand mount init 0x4001bd44 entry")
    c.eq(branch_target(0x4001BD4C, upd.u32(0x4001BD4C)), 0x4002B7FC,
         "T156-C8 mount init brings up device 1 (0x4002b7fc)")
    c.eq(upd.u32(0x4002B7FC), 0xE92D40F0, "T156-C8 device bring-up 0x4002b7fc entry")
    c.eq(branch_target(0x4001BE4C, upd.u32(0x4001BE4C)), 0x4002FBFC,
         "T156-C8 mount init calls builder(0)")
    c.eq(branch_target(0x4001BE54, upd.u32(0x4001BE54)), 0x4002FBFC,
         "T156-C8 mount init calls builder(7)")
    # set-disk-record-extent helper: id 0/7/0x64 -> record slots 0/1/2
    c.eq(upd.u32(0x4001D304), 0xE3500007, "T156-C8 extent helper 0x4001d304 cmp r0,#7")
    c.eq(upd.u32(0x4001D328), 0xE3A00001, "T156-C8 id 7 -> record slot 1")
    c.eq(upd.u32(0x4001D320), 0xE3A00002, "T156-C8 id 0x64 -> record slot 2")
    c.eq(upd.u32(0x4001D334), 0xE5801018, "T156-C8 extent helper stores record+0x18")
    # UPD builder has an extra bit-7 flag guard the APP's 0x400C8D80 lacks
    c.eq(upd.u32(0x4002FC00), 0xE2108080, "T156-C8 UPD builder ands r8,r0,#0x80 (flag guard)")
    c.eq(upd.u32(0x4002FC08), 0x1200507F, "T156-C8 UPD builder bic r5,r0,#0x7f")
    c.eq(app.u32(0x400C8D84), 0xE1A05000, "T156-C8 APP builder has no flag guard (mov r5,r0)")
    c.eq(upd.u32(0x4002FC60), 0xE3530007, "T156-C8 cmp r3,#7 (only ids 0 and 7 are volumes)")
    c.eq(ldr_lit(0x4002FC6C, upd.u32(0x4002FC6C)), 0x4002FEC8,
         "T156-C8 id==0 label literal slot 0x4002fec8")
    c.eq(upd.u32(0x4002FEC8), 0x4009DEAB, "T156-C8 id==0 label = 'FLOOPY-A'")
    c.eq(upd.u32(0x4002FECC), 0x4009DEA2, "T156-C8 id==7 label = 'FLOOPY-B'")
    c.eq(upd.cstr(0x4009DEAB), "FLOOPY-A", "T156-C8 UPD FLOOPY-A string")
    c.eq(upd.cstr(0x4009DEA2), "FLOOPY-B", "T156-C8 UPD FLOOPY-B string")
    # geometry fields read (id 0): +0x28, +0x2c, +0x160; id 7: +0x30, +0x164
    for site, want in [
        (0x4002FC74, 0xE5963028),  # ldr r3,[r6,#0x28]
        (0x4002FC7C, 0xE596302C),  # ldr r3,[r6,#0x2c]
        (0x4002FC84, 0xE5963160),  # ldr r3,[r6,#0x160]
        (0x4002FCA4, 0xE5963030),  # ldr r3,[r6,#0x30]
        (0x4002FCAC, 0xE5963164),  # ldr r3,[r6,#0x164]
    ]:
        c.eq(upd.u32(site), want, f"T156-C8 geometry load at {site:#x}")
    # APP identical fields
    for site, want in [
        (0x400C8DE8, 0xE5963028),
        (0x400C8DF0, 0xE596302C),
        (0x400C8DF8, 0xE5963160),
        (0x400C8E18, 0xE5963030),
        (0x400C8E20, 0xE5963164),
    ]:
        c.eq(app.u32(site), want, f"T156-C8 APP geometry load at {site:#x} matches UPD")

    # ---- C9: alternative backends (why the strap matters) -------------
    # eSD builder: global device descriptor 0x400A3C94, FLOOPY-A/B at slots 0/7
    c.eq(upd.u32(0x40025FA4), 0xE92D4038, "T156-C9 eSD volume builder 0x40025fa4")
    c.eq(upd.u32(0x400260D0), 0x4009DEAB, "T156-C9 eSD id 0 label FLOOPY-A")
    c.eq(upd.u32(0x400260D4), 0x4009DEA2, "T156-C9 eSD id 7 label FLOOPY-B")
    c.eq(branch_target(0x4001BA6C, upd.u32(0x4001BA6C)), 0x40025FA4,
         "T156-C9 eSD init calls builder(0)")
    c.eq(branch_target(0x4001BA84, upd.u32(0x4001BA84)), 0x40025FA4,
         "T156-C9 eSD init calls builder(7)")
    # eMMC builder (0x400339b0) and SPI builder (0x40037de0) likewise use
    # FLOOPY-A/B and ids 0/7 -> they also populate slot 0, i.e. A:.
    c.eq(upd.u32(0x40033AD0), 0x4009DEAB, "T156-C9 eMMC id 0 label FLOOPY-A")
    c.eq(upd.u32(0x4003809C), 0x4009DEAB, "T156-C9 SPI id 0 label FLOOPY-A")
    c.eq(branch_target(0x4001D6D4, upd.u32(0x4001D6D4)), 0x400339B0,
         "T156-C9 eMMC dispatcher cmd9 calls builder 0x400339b0")
    c.eq(branch_target(0x4001DA3C, upd.u32(0x4001DA3C)), 0x40037DE0,
         "T156-C9 SPI dispatcher cmd9 calls builder 0x40037de0")

    # ---- C10: summary ---------------------------------------------------
    print()
    print(f"T-156 assertions: {c.passed} PASS, {len(c.failed)} FAIL")
    print("Claim grades:")
    print("  T156-C1  slice/link-base/A32-LE baseline      DIRECT")
    print("  T156-C2  UPD letter->id table A:->0 ... L:->13 DIRECT (matches APP A..L)")
    print("  T156-C3  public vfsDevIdGetByName 0x400415e8  DIRECT")
    print("  T156-C4  ops+0x14 full-name resolver 0x40055908 DIRECT")
    print("  T156-C5  name->block-ops table 0x9df54       DIRECT")
    print("  T156-C6  vfsOpen->MtabLookupFromPath X:->/hda+hex DIRECT")
    print("  T156-C7  media-strap backend selection      DIRECT (external input)")
    print("  T156-C8  libnand mountVolume==APP mountVolume DATA FLOW/DIRECT")
    print("  T156-C9  eSD/eMMC/SPI also fill slot 0       DIRECT")
    print("  T156-C10 numeric A:->0 identical; physical backend strap-dependent")
    print("           => question (d) INCONCLUSIVE (missing facts: strap value;")
    print("              PASS-same iff strap&0xE0 in {0x00,0x20,0x40} = NAND)")
    if c.failed:
        print("\nFAILED:")
        for m in c.failed:
            print("  -", m)
        return 1
    return 0


# ---------------------------------------------------------------------------
# exploration helpers
# ---------------------------------------------------------------------------
def dis(start: int, end: int) -> int:
    try:
        from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    except ImportError:
        print("capstone not installed", file=sys.stderr)
        return 2
    upd = Img(load(UPD_PATH, UPD_SHA, UPD_SIZE, "UPD"), "UPD")
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    for ins in md.disasm(upd.d[start - BASE:end - BASE], start):
        print(f"{ins.address:#010x} {upd.u32(ins.address):08X} {ins.mnemonic:8s} {ins.op_str}")
    return 0


def dump(start: int, count: int) -> int:
    upd = Img(load(UPD_PATH, UPD_SHA, UPD_SIZE, "UPD"), "UPD")
    for i in range(count):
        va = start + 4 * i
        print(f"{va:#010x}: {upd.u32(va):08X}")
    return 0


def main(argv: list[str]) -> int:
    if len(argv) >= 2 and argv[1] == "dis":
        return dis(int(argv[2], 0), int(argv[3], 0))
    if len(argv) >= 2 and argv[1] == "dump":
        return dump(int(argv[2], 0), int(argv[3], 0))
    return verify()


if __name__ == "__main__":
    sys.exit(main(sys.argv))
