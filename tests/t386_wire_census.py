#!/usr/bin/env python3
"""T-386 Checks 3+4 — wire-form calibration + container-wide census.

  Check 3: service-1 post/receive pass 4 raw words; calibrated on SNAP2
    (post mov #0xF0000001 -> receive cmp vs 0xF0000001) + Silego C4
    (pool post -> pool compare); sub #6 is pool sharing (adjacent 0xF000001B
    arm uses the same pool word; add #5 -> 0xF000001A release); single-branch
    reachability (own whole-slice scan).
  Check 4: whole-container rescan at ALL byte alignments (own bytes.find)
    after hash-verifying the container; per-part counts; P6 range; zImage
    gzip magic +0x3193; SquashFS 'hsqs' + compression id 1. No decompression.

Usage: .venv/bin/python3 tests/t386_wire_census.py
Exit 0 iff all checks pass. Read-only (container hashed, never written).
"""
from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

sys.path.insert(0, "scripts/analysis")
import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402

SLICE_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
CONTAINER_REL = "firmware/original/2.00/FPUPDATE.DAT"
CONTAINER_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
VA = 0x40000000
FAILS: list[str] = []


def chk(name: str, ok: bool, extra: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + (("  " + extra) if extra else ""))
    if not ok:
        FAILS.append(name)


def sign_extend(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def manual_target(word: int, va: int) -> int | None:
    if ((word >> 25) & 0x7) != 0x5:
        return None
    if ((word >> 28) & 0xF) == 0xF:
        return (va + 8 + sign_extend(((word & 0xFFFFFF) << 2) | (((word >> 24) & 1) << 1), 26)) & 0xFFFFFFFF
    return (va + 8 + sign_extend((word & 0xFFFFFF) << 2, 26)) & 0xFFFFFFFF


def main() -> int:
    sl = xhalf.load_slice("app")
    chk("slice sha256", sl.sha256 == SLICE_SHA, sl.sha256)
    data = sl.read(0, sl.size)
    repo = Path(xhalf.find_repo_root())
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True

    def w(va: int) -> int:
        return struct.unpack_from("<I", data, va - VA)[0]

    def ins_at(va: int):
        out = list(md.disasm(data[va - VA:va - VA + 4], va))
        return out[0] if out else None

    def pool_of(va: int) -> tuple[int, int]:
        ww = w(va)
        imm = ww & 0xFFF
        pool = va + 8 + (imm if (ww >> 23) & 1 else -imm)
        return w(pool), pool

    # =====================================================================
    # Check 3: service-1 convention, calibrated on known producers
    # =====================================================================
    print("\n# Check 3 — service-1 raw-word convention")
    chk("post: stm sp,{r0,r1,r2,r3} + mov r1,sp + mov r0,#1 + bl",
        ins_at(0x4006F334).mnemonic == "stm" and ins_at(0x4006F338).op_str.replace(" ", "") == "r1,sp"
        and ins_at(0x4006F33C).op_str.replace(" ", "") == "r0,#1"
        and manual_target(w(0x4006F340), 0x4006F340) == 0x4006993C)
    chk("receive: mov r0,#1 + bl 0x40069A48; receive+compare cmp r6,r7",
        ins_at(0x4006F35C).op_str.replace(" ", "") == "r0,#1"
        and manual_target(w(0x4006F36C), 0x4006F36C) == 0x40069A48
        and ins_at(0x40402684).op_str.replace(" ", "") == "r6,r7")
    # Calibration 1: SNAP2 post (immediate) -> SNAP2 receive cmp (immediate).
    chk("CALIBRATION 1 (SNAP2): post mov r0,#0xF0000001 @0x4040EE74",
        ins_at(0x4040EE74).op_str.replace(" ", "") == "r0,#0xf0000001")
    chk("CALIBRATION 1: receive cmp r0,#0xF0000001 @0x4041F97C (raw, no base)",
        ins_at(0x4041F97C).op_str.replace(" ", "") == "r0,#0xf0000001")
    # Calibration 2: Silego C4 post (pool) -> dispatcher pool compare.
    chk("CALIBRATION 2 (Silego): post ldr r0,=0xF40000C4 @0x401F15D4",
        pool_of(0x401F15D4)[0] == 0xF40000C4)
    chk("CALIBRATION 2: dispatch cmp r0,r3 (pool 0x4041BB58) @0x4041ADBC",
        pool_of(0x4041ADB8)[0] == 0xF40000C4
        and ins_at(0x4041ADBC).op_str.replace(" ", "") == "r0,r3")
    print("  INFO both calibrations: the received first word IS the posted "
          "literal — the queue passes four raw words, no base transform.")
    chk("L2 pool: 0x4041BB28 = 0xF000001B serves BOTH arms (sharing)",
        pool_of(0x4041ABE4) == (0xF000001B, 0x4041BB28))
    chk("adjacent 0xF000001B arm uses the same pool word path",
        ins_at(0x4041ABE8).op_str.replace(" ", "") == "r0,r3"
        and manual_target(w(0x4041ABEC), 0x4041ABEC) == 0x4041D2E8)
    chk("sub/add derive 0xF0000015 / 0xF000001A from the shared 0xF000001B",
        ins_at(0x4041ABF4).op_str.replace(" ", "") == "r3,r3,#6"
        and ins_at(0x4041AC00).op_str.replace(" ", "") == "r3,r3,#5")
    words = struct.unpack("<%dI" % (sl.size // 4), data)
    hits = []
    for k, ww in enumerate(words):
        a = VA + k * 4
        if ((ww >> 25) & 0x7) == 0x5 and manual_target(ww, a) == 0x4041C8CC:
            hits.append(a)
    chk("single-branch reachability: only beq @0x4041ABFC targets L2 arm",
        sorted(hits) == [0x4041ABFC], str([hex(x) for x in hits]))

    # =====================================================================
    # Check 4: container-wide census (own rescan, all alignments)
    # =====================================================================
    print("\n# Check 4 — container rescan (own, hash-verified)")
    cpath = repo / CONTAINER_REL
    h = hashlib.sha256()
    with open(cpath, "rb") as fh:
        while chunk := fh.read(1 << 20):
            h.update(chunk)
    chk("container SHA verified", h.hexdigest() == CONTAINER_SHA, h.hexdigest()[:12])
    blob = cpath.read_bytes()
    chk("container size 165,795,434", len(blob) == 165_795_434)
    pat = struct.pack("<I", 0xF0000015)
    offsets = []
    start = 0
    while True:
        i = blob.find(pat, start)
        if i < 0:
            break
        offsets.append(i)
        start = i + 1
    chk("0xF0000015 occurs EXACTLY ONCE at all byte alignments (own rescan)",
        offsets == [0x095BF8E4], str([hex(x) for x in offsets]))
    # The hit is the APP comparator's pool word.
    app_off = 0x095BF8E4 - 0x08FE3D20
    chk("hit maps into APP part (VA 0x405DBBC4 = pool of ldr @0x405DB698)",
        0 <= app_off < sl.size and VA + app_off == 0x405DBBC4
        and struct.unpack_from("<I", data, app_off)[0] == 0xF0000015)
    # Per-part counts via F117 ranges (from the diff part map, re-read here).
    parts = {"P1 UPD": (0x200, 0xA2C00), "P6 linux": (0x082A3D20, 0x08FE3D20),
             "P7 APP": (0x08FE3D20, 0x09E1C120)}
    for name, (lo, hi) in parts.items():
        seg = blob[lo:hi]
        print(f"  INFO {name} [{lo:#x},{hi:#x}): {seg.count(pat)} occurrence(s)")
    chk("P6 raw contains 0 (expected: compressed)", blob[0x082A3D20:0x08FE3D20].count(pat) == 0)
    chk("P1 UPD contains 0", blob[0x200:0xA2C00].count(pat) == 0)
    # Compression status (no decompression).
    zimage = (repo / "firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin").read_bytes()
    squashfs = (repo / "firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin").read_bytes()
    gz = zimage.find(b"\x1f\x8b\x08")
    chk("zImage gzip magic at +0x3193", gz == 0x3193, hex(gz))
    chk("zImage extracted slice has 0 occurrences (compressed expectations)",
        zimage.count(pat) == 0)
    chk("SquashFS 'hsqs' + compression id 1 (gzip) at +0x14",
        squashfs[:4] == b"hsqs" and struct.unpack_from("<H", squashfs, 0x14)[0] == 1)
    chk("SquashFS extracted slice has 0 occurrences",
        squashfs.count(pat) == 0)
    chk("P6 range contains both compressed images (bounds)",
        0x082A3D20 <= 0x082C3D20 < 0x084C0D90 <= 0x08FE3D20
        and 0x082A3D20 <= 0x086C3D20 < 0x08FD2820 <= 0x08FE3D20)
    print("  INFO decompression scan NOT performed (separate owner-approved task).")

    print(f"\n{len(FAILS)} checks failed")
    for f in FAILS:
        print("  FAIL " + f)
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
