#!/usr/bin/env python3
"""T-296 — deterministic, read-only PA-0 vector-table byte match with controls.

Question (T-296 / XHF-503): who installs the 11-word PA-0 vector table, and is
the exact table present in any held image?  The short answer this script
supports: the exact 44-byte little-endian sequence is absent from every held
component, including the decompressed Linux kernel Image and the whole update
container; the only 7-branch + inline-FIQ *shape* hit is the updater's own
vector table at file 0, with a different handler layout.

Inputs are hash-pinned.  All files are opened read-only; the zImage is
decompressed in memory only (no extraction, nothing written).  Deterministic:
two consecutive runs are byte-identical (no timestamps, no environment data).

Exit codes: 0 all checks pass; 1 a check failed; 2 an input hash/size mismatch
(fail closed, no content is analysed).

Usage:
    python3 -I tests/t296-early-pa0.py            # checks
    python3 -I tests/t296-early-pa0.py --quiet    # summary line only
"""

from __future__ import annotations

import hashlib
import struct
import sys
import zlib

# --- pinned inputs -----------------------------------------------------------
APP = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
APP_SIZE = 14_910_464
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"

UPD = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
UPD_SIZE = 666_112
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"

ZIMAGE = "firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin"
ZIMAGE_SIZE = 2_084_976
ZIMAGE_SHA = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
ZIMAGE_GZIP_OFF = 0x3193
ZIMAGE_IMAGE_SIZE = 3_486_368
ZIMAGE_IMAGE_SHA = "d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87"

SQUASH = "firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin"
SQUASH_SIZE = 9_497_344
SQUASH_SHA = "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"

CONTAINER = "firmware/original/2.00/FPUPDATE.DAT"
CONTAINER_SIZE = 165_795_434
CONTAINER_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"

# The 11 words C' measured at PA [0, 0x2C) (F102, runbook §44).
PA0_WORDS = [
    0xEA00007E, 0xEA0000CD, 0xEA0000D0, 0xEA0000D7, 0xEA0000DA,
    0xEA0000DD, 0xEA0000DD, 0xE24EE004, 0xE88D4009, 0xE3A00007,
    0xEA0000E1,
]
SEQ = b"".join(struct.pack("<I", w) for w in PA0_WORDS)  # 44 bytes, LE
BRANCH_WINDOW = SEQ[:28]  # the seven branch words
PA0_TARGETS = [0x200, 0x340, 0x350, 0x370, 0x380, 0x390, 0x394, 0x3B4]
UPD_TABLE_WORDS = [
    0xEA0000CE, 0xEA00008F, 0xEA000092, 0xEA000099, 0xEA00009C,
    0xEA0000A0, 0xEA0000B9, 0xE24EE004, 0xE88D4009, 0xE3A00007,
    0xEA00009C,
]
UPD_TARGETS = [0x40000340, 0x40000248, 0x40000258, 0x40000278,
               0x40000288, 0x4000029C, 0x40000304, 0x400002A0]

CHECKS: list[tuple[str, bool, str]] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    CHECKS.append((name, bool(cond), detail))


def read_pinned(path: str, size: int, sha: str) -> bytes:
    data = open(path, "rb").read()
    check(f"P0 size {path}", len(data) == size, f"{len(data)}")
    check(f"P0 sha  {path}", hashlib.sha256(data).hexdigest() == sha)
    return data


def find_all(buf: bytes, pat: bytes, aligned: bool = False) -> list[int]:
    out: list[int] = []
    start = 0
    step = 4 if aligned else 1
    while True:
        i = buf.find(pat, start)
        if i < 0:
            return out
        if not aligned or i % 4 == 0:
            out.append(i)
        start = i + step


def shape_hits(buf: bytes) -> list[int]:
    """7 branch words (cond=AL, bits[27:25]=0b101) + the inline FIQ prologue."""
    out: list[int] = []
    for i in range(0, len(buf) - 44 + 1, 4):
        w = struct.unpack_from("<11I", buf, i)
        if (all((x & 0x0E000000) == 0x0A000000 for x in w[:7])
                and w[7] == 0xE24EE004
                and w[8] == 0xE88D4009
                and w[9] == 0xE3A00007):
            out.append(i)
    return out


def b_target(word: int, va: int) -> int:
    """A32 B target: PC+8 plus sign-extended imm24*4."""
    imm = word & 0x00FFFFFF
    if imm & 0x00800000:
        imm -= 0x01000000
    return (va + 8 + imm * 4) & 0xFFFFFFFF


def main() -> int:
    quiet = "--quiet" in sys.argv[1:]

    app = read_pinned(APP, APP_SIZE, APP_SHA)
    upd = read_pinned(UPD, UPD_SIZE, UPD_SHA)
    zimage = read_pinned(ZIMAGE, ZIMAGE_SIZE, ZIMAGE_SHA)
    squash = read_pinned(SQUASH, SQUASH_SIZE, SQUASH_SHA)
    container = read_pinned(CONTAINER, CONTAINER_SIZE, CONTAINER_SHA)

    # --- zImage -> decompressed ARM kernel Image (in memory only) ----------
    gz = zimage[ZIMAGE_GZIP_OFF:]
    check("P1 gzip magic at zImage+0x3193", gz[:4] == b"\x1f\x8b\x08\x00", gz[:4].hex())
    d = zlib.decompressobj(31)
    image = d.decompress(gz)
    check("P1 gzip stream reached EOF", d.eof)
    check("P1 Image size", len(image) == ZIMAGE_IMAGE_SIZE, f"{len(image)}")
    check("P1 Image sha", hashlib.sha256(image).hexdigest() == ZIMAGE_IMAGE_SHA)

    # --- P2: the exact 44-byte table ---------------------------------------
    check("P2 SEQ is 44 bytes", len(SEQ) == 44, SEQ.hex())
    check("P2 captured branch targets", [b_target(w, 4 * k) for k, w in enumerate(PA0_WORDS[:7])] + [
        b_target(PA0_WORDS[10], 0x28)] == PA0_TARGETS)

    images = {
        "app": app,
        "upd": upd,
        "zimage": zimage,
        "decompressed-Image": image,
        "squashfs-raw": squash,
        "container": container,
    }
    for name, buf in images.items():
        hits = find_all(buf, SEQ)
        check(f"P2 exact 44B absent: {name}", not hits, ",".join(hex(h) for h in hits[:4]))

    # controls: a planted sequence is found; a one-byte mutation is not
    planted = b"\x00" * 64 + SEQ + b"\x00" * 64
    check("P2 control planted hit", find_all(planted, SEQ) == [64])
    mutated = bytearray(SEQ)
    mutated[0] ^= 0x01
    check("P2 control mutation miss",
          not find_all(planted[:64] + bytes(mutated) + planted[64 + 44:], SEQ))

    # --- P3: the seven-branch window ---------------------------------------
    for name, buf in images.items():
        hits = find_all(buf, BRANCH_WINDOW)
        check(f"P3 7-branch window absent: {name}", not hits,
              ",".join(hex(h) for h in hits[:4]))

    # --- P4: the 7-branch + inline-FIQ shape -------------------------------
    expected_shape = {"app": [], "upd": [0], "zimage": [],
                      "decompressed-Image": [], "squashfs-raw": [],
                      "container": [0x200]}
    for name, buf in images.items():
        hits = shape_hits(buf)
        check(f"P4 shape: {name}", hits == expected_shape[name],
              ",".join(hex(h) for h in hits[:4]))
    # the container's one hit is the updater's own table at container 0x200
    check("P4 container hit is upd[0:44]",
          shape_hits(container) == [0x200] and container[0x200:0x200 + 44] == upd[:44])
    check("P4 upd table word[0] is B 0x40000340",
          b_target(UPD_TABLE_WORDS[0], 0x40000000) == 0x40000340)
    check("P4 upd table layout", [b_target(w, 0x40000000 + 4 * k)
                                  for k, w in enumerate(UPD_TABLE_WORDS[:7])] + [
        b_target(UPD_TABLE_WORDS[10], 0x40000028)] == UPD_TARGETS)

    # control: break the FIQ prologue word -> the shape disappears
    broken = bytearray(upd)
    struct.pack_into("<I", broken, 0x1C, 0xE24EE005)
    check("P4 control broken prologue", shape_hits(bytes(broken)) == [])

    # --- P5: not a relocated copy of the updater's table -------------------
    relocated = [b_target(w, 4 * k) for k, w in enumerate(UPD_TABLE_WORDS[:7])]
    check("P5 relocated upd words do NOT reproduce the PA-0 targets",
          relocated == [0x340, 0x248, 0x258, 0x278, 0x288, 0x29C, 0x304]
          and relocated != [0x200, 0x340, 0x350, 0x370, 0x380, 0x390, 0x394])

    # --- P7: timeline anchors (the words this report relies on) ------------
    def w32(buf: bytes, off: int) -> int:
        return struct.unpack_from("<I", buf, off)[0]

    # (a) the first stage's own PA-0 map helper and its boot-path caller
    check("P7a upd L1[0] literal = 0x1D406", w32(upd, 0x7EC) == 0x0001D406)
    check("P7a upd TTBR0 literal = 0x3F004000", w32(upd, 0x7F0) == 0x3F004000)
    check("P7a upd 0x4000F778 bl -> 0x400007C0",
          b_target(w32(upd, 0xF778), 0x4000F778) == 0x400007C0)
    # (b) the first-stage stub: movw r3,#0xB34; blx; ldr r3,=0x40000200; blx
    check("P7b upd 0x4001249C = movw r3,#0xB34", w32(upd, 0x1249C) == 0xE3003B34)
    check("P7b upd 0x400124A0 = blx r3", w32(upd, 0x124A0) == 0xE12FFF33)
    check("P7b upd 0x400124D8 = 0x40000200", w32(upd, 0x124D8) == 0x40000200)
    check("P7b upd 0x400124BC = blx r3", w32(upd, 0x124BC) == 0xE12FFF33)
    # (c) the APP reset builder: L2 leaves 0x5615 (PA 0), L1[0] = 0x3F006001
    check("P7c app 0x400010A4 = movw r1,#0x5615", w32(app, 0x10A4) == 0xE3051615)
    check("P7c app L1[0] literal = 0x3F006001", w32(app, 0x1138) == 0x3F006001)
    check("P7c app TTB literal = 0x3F004000", w32(app, 0x1134) == 0x3F004000)
    # (d) the APP board init clears L1[0] via 0x40001840 before the scheduler
    check("P7d app 0x40003B34 bl -> 0x40001840",
          b_target(w32(app, 0x3B34), 0x40003B34) == 0x40001840)
    check("P7d app clear helper stores 0", w32(app, 0x184C) == 0xE5823000
          and w32(app, 0x1848) == 0xE3A03000)
    check("P7d app clear-helper base literal = 0x3F004000", w32(app, 0x1868) == 0x3F004000)
    # (e) the VFS hook slots initialised at APP boot (host cannot set them pre-USB)
    check("P7e app k0 worker slot store", w32(app, 0x5BE48) == 0xE5843890)
    check("P7e app k1 hook slot store", w32(app, 0x5BE84) == 0xE58438AC)
    check("P7e app k1 FreeNode worker store (zero)", w32(app, 0x5BE88) == 0xE58458B0)
    check("P7e app k0 worker = 0x4005B90C", w32(app, 0x5BEC0) == 0x4005B90C)
    check("P7e app k1 hook = 0x4005B8C4", w32(app, 0x5BECC) == 0x4005B8C4)

    # --- P6: the eight absolute targets as a table -------------------------
    target_table = b"".join(struct.pack("<I", t) for t in PA0_TARGETS)
    for name, buf in images.items():
        hits = find_all(buf, target_table)
        check(f"P6 target table absent: {name}", not hits,
              ",".join(hex(h) for h in hits[:4]))
    check("P6 control planted target table",
          find_all(b"\x00" * 16 + target_table, target_table) == [16])

    # --- summary ------------------------------------------------------------
    failed = [c for c in CHECKS if not c[1]]
    if not quiet:
        for name, ok, detail in CHECKS:
            if not ok:
                print(f"FAIL {name} {detail}")
        for name, ok, detail in CHECKS:
            if ok and name.startswith(("P2 exact", "P4 shape", "P5", "P6 target")):
                print(f"PASS {name} {detail}".rstrip())
    print(f"SUMMARY checks={len(CHECKS)} failed={len(failed)}")
    return 0 if not failed else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except FileNotFoundError as exc:
        print(f"FAIL missing input: {exc}")
        sys.exit(2)
