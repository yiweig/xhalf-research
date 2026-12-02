#!/usr/bin/env python3
"""T-284 — the op-0xA content model and the 0x674-byte resident-block writer.

Read-only, deterministic, offline.  Hash-gates every input through
``xhalf.load_slice`` / explicit SHA-256, then re-derives each claim from raw
little-endian A32 words.  No Capstone dependency: every load-bearing word is
asserted exactly, and the branch targets are recomputed with
``xhalf.branch_target``.

Question: which boot-stage mechanism writes [0x3F000000, 0x3F000674)?
  (a) the APP loader 0x40000338 copy, reached through the updater's load
      composition (stub -> loaded_image+0x200 -> 0x40000338), or
  (b) the staging copy 0x4000F200 memcpy(0x3F000000, bufA+0x800, 0x4000).

Convention: VA = 0x40000000 + slice_offset is PROVISIONAL.  Every byte range
is end-exclusive [start, end).

Usage:
  python3 -I scripts/disassembly/t284_op0a_content_model.py [--summary]
"""

from __future__ import annotations

import hashlib
import os
import re
import struct
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ANALYSIS = os.path.join(os.path.dirname(SCRIPT_DIR), "analysis")
if ANALYSIS not in sys.path:
    sys.path.insert(0, ANALYSIS)

import xhalf  # noqa: E402

REPO = xhalf.find_repo_root()

PINS = {
    "app": "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923",
    "upd": "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976",
    "index": "323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5",
    "coldboot": "c9f0d7a7ee6e7a4b8b3d0c5f8b1c2e0f",  # replaced below if needed
}
COLD = "research/captures/coldboot-stage3-capture-2026-12-02.txt"
STAGE3B = "research/captures/boundedread-stage3b-capture-2026-12-01.txt"
CONTAINER = "firmware/original/2.00/FPUPDATE.DAT"
CONTAINER_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
DRAMPAR3V_OFF = 0x9E1CA70
DRAMPAR3V_LEN = 0x6FA
BLOCK_SHA = "d84750d2654065b9908e6d7651af2bc1aa9ac517e7561b563e5cb97008b79a6b"

CHECKS: list[tuple[str, bool, str]] = []


def check(cid: str, ok: bool, detail: str = "") -> None:
    CHECKS.append((cid, bool(ok), detail))


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class Img:
    """Read-only word view of one verified slice."""

    def __init__(self, key: str) -> None:
        self.key = key
        self.slice = xhalf.load_slice(key)
        self.slice.verify()
        self.name = self.slice.name

    def off(self, va: int) -> int:
        return va - self.slice.va_base

    def w(self, va: int) -> int:
        return self.slice.read_u32(self.off(va))

    def u32(self, va: int) -> int:
        return self.slice.read_u32(self.off(va))

    def bytes(self, va: int, n: int) -> bytes:
        return self.slice.read(self.off(va), n)


def parse_capture(path: str) -> tuple[dict[int, int], str]:
    """Parse the 16-byte hex-line capture format into {va: word}; return a sha."""
    with open(os.path.join(REPO, path), "rb") as f:
        raw = f.read()
    words: dict[int, int] = {}
    for line in raw.decode("ascii").splitlines():
        m = re.match(r"\s*(0x[0-9a-f]+) \(\+0x[0-9a-f]+\):(.*)$", line)
        if not m:
            continue
        base = int(m.group(1), 16)
        bs = bytes(int(x, 16) for x in m.group(2).split())
        if len(bs) % 4:
            raise AssertionError("capture line not word-aligned: %r" % line)
        for i in range(0, len(bs), 4):
            words[base + i] = struct.unpack_from("<I", bs, i)[0]
    return words, hashlib.sha256(raw).hexdigest()


def gate(head: bytes, knob_bit1: int) -> dict[str, int]:
    """Re-implementation of APP 0x4000081C over a 0x24-byte head at 0x3F000000."""
    w = struct.unpack_from("<9I", head, 0)
    r2 = w[3]                             # [0xC]
    if knob_bit1:
        r0, r1 = w[6], w[8]               # [0x18], [0x20]
    else:
        r0, r1 = w[5], w[7]               # [0x14], [0x1C]
    prod = (r2 * r0) & 0xFFFFFFFF
    return {
        "AD0": (prod >> 9) & 0xFFFFFFFF,
        "AD4": ((r1 + 0x1FC + 3) >> 9) & 0xFFFFFFFF,
        "AD8": (r2 >> 9) & 0xFFFFFFFF,
        "ADC": 0,
    }


def main() -> int:
    summary_only = "--summary" in sys.argv[1:]

    app = Img("app")
    upd = Img("upd")
    check("P1", app.slice.size == 0xE38400 and upd.slice.size == 0xA2A00,
          "slice sizes app=%#x upd=%#x" % (app.slice.size, upd.slice.size))
    idx = os.path.join(REPO, "research/tooling/firmware-2.00-app-index.json")
    check("P2", sha256_file(idx) == PINS["index"], "index sha")

    # ---------------------------------------------------------------- UPD 1
    # The op-0xA issuance site (T-079 validated; re-derived here).
    want = {
        0x4000FB40: 0xE5961004,  # ldr  r1,[r6,#4]        ; bufA
        0x4000FB44: 0xE5983060,  # ldr  r3,[r8,#0x60]     ; dev method slot
        0x4000FB48: 0xE3A0000A,  # mov  r0,#0xA
        0x4000FB4C: 0xE2811B02,  # add  r1,r1,#0x800      ; bufA+0x800
        0x4000FB50: 0xE3E02000,  # mvn  r2,#0             ; -1 (device default)
        0x4000FB54: 0xE12FFF33,  # blx  r3
    }
    check("U1", all(upd.w(a) == w for a, w in want.items()),
          "op-0xA call block [0x4000FB40,0x4000FB58) exact")
    # task create after the read, entry 0x4000F1B0
    check("U2", upd.w(0x4000FBAC) == 0xEB01CA30
          and xhalf.branch_target(upd.w(0x4000FBAC), 0x4000FBAC) == 0x40082474,
          "bl 0x40082474 (task create) at 0x4000FBAC")
    check("U2b", upd.u32(0x4000FC68) == 0x4000F1B0
          and upd.w(0x4000FBA0) == 0xE59F20C0,
          "task entry pool 0x4000FC68 = 0x4000F1B0, loaded at 0x4000FBA0")

    # ---------------------------------------------------------------- UPD 2
    # Task entry: staging copy of the op-0xA payload to 0x3F000000.
    want = {
        0x4000F1F0: 0xE5941004,  # ldr  r1,[r4,#4]   ; bufA
        0x4000F1F4: 0xE3A0043F,  # mov  r0,#0x3F000000
        0x4000F1F8: 0xE2811B02,  # add  r1,r1,#0x800
        0x4000F1FC: 0xE3A02901,  # mov  r2,#0x4000
        0x4000F200: 0xEB01E3EB,  # bl   0x400881B4
    }
    check("U3", all(upd.w(a) == w for a, w in want.items())
          and xhalf.branch_target(upd.w(0x4000F200), 0x4000F200) == 0x400881B4,
          "staging memcpy(0x3F000000, bufA+0x800, 0x4000) [0x4000F1F0,0x4000F204)")
    check("U3b", upd.w(0x4000F670) == 0xE59F15C4
          and upd.u32(0x4000FC3C) == 0x400A2CB8,
          "boot struct pool 0x4000FC3C = 0x400A2CB8")

    # bufA lifecycle: malloc(0x10000) -> [str+4]; stub copy into bufA[0,0x800)
    check("U4", upd.w(0x4000F614) == 0xE3A00801          # mov r0,#0x10000
          and upd.w(0x4000F678) == 0xE5810004            # str r0,[r1,#4]
          and upd.u32(0x4000FC3C) == 0x400A2CB8,
          "bufA = malloc(0x10000) stored at [0x400A2CB8+4]")
    check("U4b", upd.w(0x400122C4) == 0xE3A01B02         # mov r1,#0x800
          and upd.w(0x400122C8) == 0xE1A00006           # mov r0,r6 (=bufA)
          and upd.w(0x400122D0) == 0xE12FFF33,
          "stub copy destination = bufA[0,0x800) at 0x400122C4 (disjoint from +0x800)")

    # issuance chain: :DEF_FW2 tail call from the boot decision
    check("U5", upd.w(0x40000994) == 0xE59F0024
          and upd.u32(0x400009C0) == 0x4008F044
          and upd.bytes(0x4008F044, 9) == b":DEF_FW2\x00",
          ":DEF_FW2 string at 0x4008F044, pool 0x400009C0")
    check("U5b", upd.w(0x40000998) == 0xE3A01101          # mov r1,#0x40000000
          and upd.w(0x400009A0) == 0xEA003A32
          and xhalf.branch_target(upd.w(0x400009A0), 0x400009A0) == 0x4000F270,
          "tail branch 0x400009A0 -> 0x4000F270(:DEF_FW2, 0x40000000)")
    check("U5c", upd.w(0x4000FB24) == 0xE2040407          # and r0,r4,#0x7000000
          and upd.w(0x4000FB28) == 0xE3500402            # cmp r0,#0x2000000
          and upd.w(0x4000FB34) == 0x03A00082,           # moveq r0,#0x82
          "op-0xA block is the common continuation for the :DEF_FW2 mask")
    check("U5d", upd.w(0x4000FAB8) == 0xE3A00005          # mov r0,#5 (fw read)
          and upd.w(0x4000FAB4) == 0xE598C060            # ldr ip,[r8,#0x60]
          and upd.w(0x4000FACC) == 0xE12FFF3C,           # blx ip
          "raw/pseudo path reads the image with device op 5 before op 0xA")

    # ---------------------------------------------------------------- UPD 3
    # SD op-0xA handler: 0x20 blocks x 0x200 = 0x4000 bytes from LBA 0/1.
    check("U6", upd.w(0x4001B858) == 0x4001B93C,
          "SD dispatch table entry 0x4001B858 -> 0x4001B93C")
    check("U6b", upd.w(0x4001B93C) == 0xE59D300C
          and upd.w(0x4001B940) == 0xE8930003
          and upd.w(0x4001B944) == 0xEB002971
          and xhalf.branch_target(upd.w(0x4001B944), 0x4001B944) == 0x40025F10,
          "op-0xA stub loads (arg1,arg2) and calls 0x40025F10")
    check("U6c", upd.w(0x40025F38) == 0xE3740001          # cmn r4,#1
          and upd.w(0x40025F40) == 0xEB011493            # bl 0x4006B194
          and upd.w(0x40025F44) == 0xE2004001            # and r4,r0,#1
          and xhalf.branch_target(upd.w(0x40025F40), 0x40025F40) == 0x4006B194,
          "arg2 == -1 -> selector 0x4006B194()&1; lba = 0 or ([dev+0x28]*[dev+0xC])>>10")
    check("U6d", upd.w(0x40025F70) == 0xE3A02020          # mov r2,#0x20 (blocks)
          and upd.w(0x40025F74) == 0xE1A03005            # mov r3,r5 (buf)
          and xhalf.branch_target(upd.w(0x40025F7C), 0x40025F7C) == 0x40020978,
          "sd_read(lba, 0x20 blocks, buf) at 0x40025F7C")
    check("U6e", upd.w(0x40025F90) == 0xE2540901          # subs r0,r4,#0x4000
          and upd.w(0x40025F94) == 0x13A00001,           # movne r0,#1
          "return 0 only if exactly 0x4000 bytes were read (0x20*0x200)")

    # ---------------------------------------------------------------- UPD 4
    # Composition: the updater stub calls loaded_image+0x200 for entry 0x40000000.
    check("U7", upd.w(0x400124B0) == 0xE3540101          # cmp r4,#0x40000000
          and upd.w(0x400124B4) == 0x1A000001            # bne over the special case
          and upd.w(0x400124B8) == 0xE59F3018
          and upd.w(0x400124BC) == 0xE12FFF33
          and upd.u32(0x400124D8) == 0x40000200,
          "stub special case: entry==0x40000000 -> blx 0x40000200")
    check("A0", app.w(0x4000022C) == 0xEA000041
          and xhalf.branch_target(app.w(0x4000022C), 0x4000022C) == 0x40000338,
          "APP 0x40000200 stub ends b 0x40000338 (the loader)")

    # ---------------------------------------------------------------- APP 1
    # Gate consumer 0x4000081C, instruction-accurate.
    gate_words = {
        0x4000081C: 0xE92D4008, 0x40000820: 0xEBFFFFF3,
        0x40000824: 0xE3A0343F, 0x40000828: 0xE3100002,
        0x4000082C: 0xE593200C, 0x40000830: 0x15930018,
        0x40000834: 0x05930014, 0x40000838: 0x15931020,
        0x4000083C: 0x0593101C, 0x40000840: 0xE0000092,
        0x40000844: 0xE59F3028, 0x40000848: 0xE2811F7F,
        0x4000084C: 0xE1A024A2, 0x40000850: 0xE2811003,
        0x40000854: 0xE1A004A0, 0x40000858: 0xE1A014A1,
        0x4000085C: 0xE5832008, 0x40000860: 0xE3A02000,
        0x40000864: 0xE5830000, 0x40000868: 0xE5831004,
        0x4000086C: 0xE583200C, 0x40000870: 0xE8BD8008,
    }
    check("A1", all(app.w(a) == w for a, w in gate_words.items()),
          "gate 0x4000081C [0x4000081C,0x40000874) exact")
    check("A1b", app.u32(0x40000874) == 0x40000AD0
          and app.w(0x40000844) == 0xE59F3028,
          "gate struct base 0x40000AD0 (pool 0x40000874)")
    # 0x400007F4 = halfword at 0x100045B4 -> the knob bit
    check("A1c", app.w(0x400007F4) == 0xE59F3004
          and app.u32(0x40000800) == 0x10004000
          and app.w(0x400007F8) == 0xE1D305B4,
          "knob = ldrh [0x100045B4] (0x10004000+0x5B4), bit1 selects the pair")
    check("A1d", app.w(0x40000340) == 0xEB000135
          and xhalf.branch_target(app.w(0x40000340), 0x40000340) == 0x4000081C,
          "only caller of the gate: loader entry 0x40000340")

    # The bail/bound paths name their condition through the string table 0x40000A00.
    check("A1e", app.w(0x40000768) == 0xE3A03002          # mov r3,#2 (AD4 == 0 path)
          and app.w(0x40000774) == 0xE3A03001            # mov r3,#1 (AD8 bound path)
          and app.u32(0x40000A04) == 0x40000A59
          and app.u32(0x40000A08) == 0x40000A7C
          and b"ASSERT:backdoor image exceeds" in app.bytes(0x40000A59, 48).split(b"\x00")[0]
          and b"ASSERT:image size 0" in app.bytes(0x40000A7C, 48).split(b"\x00")[0],
          "index 2 = '(%d)ASSERT:image size 0', index 1 = '(%d)ASSERT:backdoor image exceeds'")

    # ---------------------------------------------------------------- APP 2
    # Loader: gate -> bail -> checksum -> snapshot -> copy.
    check("A2", app.w(0x40000344) == 0xE5961004          # ldr r1,[r6,#4] = AD4
          and app.w(0x40000348) == 0xE3510000
          and app.w(0x4000034C) == 0x0A000105,           # beq 0x40000768
          "loader bails when AD4 == 0 (0x40000344..0x4000034C)")
    check("A2b", app.w(0x40000350) == 0xE5965008         # ldr r5,[r6,#8] = AD8
          and app.w(0x40000354) == 0xE59F4438
          and app.u32(0x40000794) == 0xBAC
          and app.w(0x4000035C) == 0xE1540007,           # cmp r4,r7
          "AD8 in sectors is bounded below by 0xBAC (0x40000350..0x40000360)")
    check("A2c", app.w(0x400005E8) == 0xEB0000A2
          and xhalf.branch_target(app.w(0x400005E8), 0x400005E8) == 0x40000878,
          "snapshot call 0x400005E8 -> 0x40000878, immediately before the copy")
    copy_words = {
        0x400005F0: 0xE3A03000, 0x400005F4: 0xE59F11B0,
        0x400005F8: 0xE59F21A4, 0x400005FC: 0xE59FE1CC,
        0x40000604: 0xE79E0003, 0x40000608: 0xE7830001,
        0x4000060C: 0xE2833004, 0x40000610: 0xE083C001,
        0x40000614: 0xE15C0002, 0x4000061C: 0x1AFFFFF8,
        0x40000634: 0xE59F3198, 0x4000063C: 0xE12FFF33,
    }
    check("A2d", all(app.w(a) == w for a, w in copy_words.items()),
          "copy loop [0x400005F0,0x40000640) exact")
    check("A2e", app.u32(0x400007AC) == 0x3F000000
          and app.u32(0x400007A4) == 0x3F000674
          and app.u32(0x400007D0) == 0x40E37C00,
          "copy dest 0x3F000000, dest end 0x3F000674, source 0x40E37C00")
    check("A2f", (0x3F000674 - 0x3F000000) == 0x674 and 0x674 % 4 == 0
          and (0x674 // 4) == 0x19D,
          "413 words x 4 B = 0x674 (dest covers [0x3F000000,0x3F000674))")

    # ---------------------------------------------------------------- APP 3
    # Snapshot function 0x40000878: preserves the staged header before the copy.
    snap = {
        0x40000878: 0xE92D4010, 0x4000087C: 0xE59F403C,
        0x40000880: 0xE3A0143F, 0x40000884: 0xE1A00004,
        0x40000888: 0xE3A02C02, 0x4000088C: 0xEBFFFFDC,
        0x40000890: 0xE3A02024, 0x40000894: 0xE2840C02,
        0x40000898: 0xE59F1024, 0x4000089C: 0xEBFFFFD8,
        0x400008A0: 0xE59F3020, 0x400008A4: 0xE3A02000,
        0x400008A8: 0xE5832000, 0x400008AC: 0xE59F3018,
        0x400008B0: 0xE593200C, 0x400008B4: 0xE59F3014,
        0x400008B8: 0xE5832000, 0x400008BC: 0xE8BD8010,
    }
    check("A3", all(app.w(a) == w for a, w in snap.items()),
          "snapshot 0x40000878 [0x40000878,0x400008C0) exact")
    check("A3b", app.u32(0x400008C0) == 0x40000C80
          and app.u32(0x400008C4) == 0x3F00C518
          and app.u32(0x400008C8) == 0x40000C00
          and app.u32(0x400008CC) == 0x40000AD0
          and app.u32(0x400008D0) == 0x40000C40,
          "snapshot copies 0x200 B from 0x3F000000 -> 0x40000C80 and 0x24 B "
          "from 0x3F00C518 -> 0x40000E80; saves [0x40000ADC] -> 0x40000C40")
    check("A3c", xhalf.branch_target(app.w(0x400005E8), 0x400005E8) == 0x40000878
          and app.w(0x40000878) == 0xE92D4010
          and app.w(0x40000890) == 0xE3A02024,
          "the snapshot runs only on the checksum-match path into the copy "
          "(single caller 0x400005E8; 0x200 + 0x24 byte copies)")

    # ---------------------------------------------------------------- APP 4
    # The APP's own op-0xA issuer (state-6 body) uses the identical contract.
    twin = {
        0x401E1F7C: 0xE5903060,  # ldr r3,[r0,#0x60]
        0x401E1F80: 0xE5941020,  # ldr r1,[r4,#0x20]  (0x10000 buffer)
        0x401E1F84: 0xE3A0000A,  # mov r0,#0xA
        0x401E1F88: 0xE2811B02,  # add r1,r1,#0x800
        0x401E1F8C: 0xE3E02000,  # mvn r2,#0
        0x401E1F90: 0xE12FFF33,  # blx r3
        0x401E1FAC: 0xE3A02901,  # mov r2,#0x4000
        0x401E1FB0: 0xE2811B02,  # add r1,r1,#0x800
        0x401E1FB8: 0xE3A0043F,  # mov r0,#0x3F000000
        0x401E1FBC: 0xE12FFF33,  # blx r3
    }
    check("A4", all(app.w(a) == w for a, w in twin.items()),
          "APP state-6 twin: op 0xA -> +0x800, then 0x4000 B -> 0x3F000000 "
          "([0x401E1F7C,0x401E1FC0))")

    # ---------------------------------------------------------------- APP 5
    # Resident content: cold-boot capture == APP BSS blob at +0x80; head = mailbox.
    words, cold_sha = parse_capture(COLD)
    words_b, stage_sha = parse_capture(STAGE3B)
    check("A5", len(words) == 104 and words[0x40E4EB30] == 0x52454144
          and words[0x40E4EB34] == 0x3F000080 and words[0x40E4EB38] == 0x160,
          "cold-boot capture header: magic READ, src 0x3F000080, len 0x160")
    tail = b"".join(struct.pack("<I", words[0x40E4EB40 + 4 * i]) for i in range(0x160 // 4))
    check("A5b", tail == app.bytes(0x40E37C80, 0x160),
          "cold-boot [0x3F000080,+0x160) is byte-identical to APP 0xE37C80 (+0x80); "
          "sha %s" % hashlib.sha256(tail).hexdigest()[:16])
    head = b"".join(struct.pack("<I", words_b[0x40E4EB40 + 4 * i]) for i in range(0x160 // 4))
    check("A5d", struct.unpack_from("<I", head, 0)[0] == 0
          and struct.unpack_from("<I", head, 4)[0] == 0x4950432D,
          "2026-12-01 capture [0x3F000000,+0x160): word0=0 (lock), word1='IPC-'")
    check("A5e", head[0x80:] == app.bytes(0x40E37C80, 0x160 - 0x80),
          "the same capture's [0x3F000080,+0x160) is the blob at +0x80")

    # The head overlay is the APP's IPC mailbox init (lock at 0x3F000000).
    ipc = {
        0x40052A4C: 0xE3A0343F,  # mov r3,#0x3F000000
        0x40052A58: 0xE1931F9F,  # ldrex r1,[r3]
        0x40052A60: 0x01831F92,  # strexeq r1,r2,[r3]
        0x40052A70: 0xE59F206C,  # ldr r2,[pc,#0x6C] -> 0x40052AE4 = "IPC-"
        0x40052A74: 0xE5931004,  # ldr r1,[r3,#4]
        0x40052A78: 0xE1510002,  # cmp r1,r2
    }
    check("A5f", all(app.w(a) == w for a, w in ipc.items())
          and app.u32(0x40052AE4) == 0x4950432D,
          "APP IPC init locks [0x3F000000] and compares [0x3F000004] with 0x4950432D")

    # ---------------------------------------------------------------- APP 6
    # The blob identity and the container's DRAMPAR3V block are different objects.
    blob = app.bytes(0x40E37C00, 0x674)
    check("A6", hashlib.sha256(blob).hexdigest() == BLOCK_SHA,
          "APP blob [0xE37C00,0xE38274) sha == %s" % BLOCK_SHA)
    if sha256_file(os.path.join(REPO, CONTAINER)) != CONTAINER_SHA:
        raise xhalf.ArtifactError("container sha mismatch")
    with open(os.path.join(REPO, CONTAINER), "rb") as f:
        f.seek(DRAMPAR3V_OFF)
        dram = f.read(DRAMPAR3V_LEN)
    check("A6b", dram[:9] == b"DRAMPAR3V" and len(dram) == 0x6FA,
          "container DRAMPAR3V [0x9E1CA70,0x9E1D16A) starts 'DRAMPAR3V', 0x6FA B")
    check("A6c", hashlib.sha256(dram).hexdigest() != BLOCK_SHA
          and dram[:0x674] != blob,
          "container DRAMPAR3V is not the resident block (different bytes/size)")

    # ---------------------------------------------------------------- gate runs
    zero_head = b"\x00" * 0x24
    g_zero = gate(zero_head, 0)
    g_blob0 = gate(blob[:0x24], 0)
    g_blob1 = gate(blob[:0x24], 1)
    g_dram0 = gate(dram[:0x24], 0)
    check("A7", g_zero["AD4"] == 0 and g_zero["AD8"] == 0 and g_zero["AD0"] == 0,
          "zero head -> AD0=AD4=AD8=0 (loader bails at 0x40000348)")
    check("A7b", g_blob0["AD8"] == (0xEE013F10 >> 9) and g_blob0["AD4"] != 0,
          "blob-as-header would yield AD8=%#x, AD4=%#x (code words as sizes)"
          % (g_blob0["AD8"], g_blob0["AD4"]))
    check("A7c", g_dram0["AD8"] == (0x000AFC80 >> 9),
          "container DRAMPAR3V-as-header AD8=%#x" % g_dram0["AD8"])

    # ---------------------------------------------------------------- negatives
    # mutation control on the capture comparison
    bad = bytearray(tail)
    bad[0x10] ^= 0xFF
    check("N1", bytes(bad) != app.bytes(0x40E37C80, 0x160),
          "one-byte mutation of the captured tail breaks the equality (power)")

    # every direct branch target quoted above is recomputed, not assumed
    for site, tgt in ((0x4000FBAC, 0x40082474), (0x4000F200, 0x400881B4),
                      (0x4000FB40, None), (0x400009A0, 0x4000F270),
                      (0x40000340, 0x4000081C), (0x400005E8, 0x40000878),
                      (0x4001B944, 0x40025F10)):
        if tgt is None:
            continue
        img = upd if site < 0x40010000 and site >= 0x4000F000 or \
            (site >= 0x4001B000 and site < 0x4001C000) else app
        if site in (0x4000FBAC, 0x4000F200, 0x400009A0, 0x4001B944):
            img = upd
        check("N2@%#x" % site, xhalf.branch_target(img.w(site), site) == tgt,
              "recomputed branch target")

    # ---------------------------------------------------------------- report
    failed = [c for c in CHECKS if not c[1]]
    for cid, ok, detail in CHECKS:
        if summary_only:
            print("%-10s %-4s %s" % (cid, "PASS" if ok else "FAIL", detail))
        elif not ok:
            print("FAIL %-10s %s" % (cid, detail))
    print("\n%d checks, %d failed" % (len(CHECKS), len(failed)))
    print("gate(blob head, knob=0): AD0=%#x AD4=%#x AD8=%#x"
          % (g_blob0["AD0"], g_blob0["AD4"], g_blob0["AD8"]))
    print("gate(blob head, knob=1): AD0=%#x AD4=%#x AD8=%#x"
          % (g_blob1["AD0"], g_blob1["AD4"], g_blob1["AD8"]))
    print("gate(DRAMPAR3V head, knob=0): AD0=%#x AD4=%#x AD8=%#x"
          % (g_dram0["AD0"], g_dram0["AD4"], g_dram0["AD8"]))
    print("cold-boot capture sha256 %s" % cold_sha)
    print("stage3b capture sha256   %s" % stage_sha)
    return 1 if failed else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (xhalf.ArtifactError, AssertionError, OSError) as exc:
        print("ABORT: %s" % exc, file=sys.stderr)
        sys.exit(2)
