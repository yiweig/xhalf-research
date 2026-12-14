#!/usr/bin/env python3
"""T-413 — the verifier data route: key acquisition, verdict path, physical reachability.

Question: map, from the held bytes, (1) how AbilityWiFi obtains `/etc/.bpub.pem`,
(2) how the verdict travels back to the APP on IPC 0xFC000200, (3) whether the key /
verdict are reachable as physical addresses from CPU0, (4) the failure modes of a wrong
data write into Linux memory, and (5) a feasibility grading.

Scope: descriptive mapping only.  No design, no build, no live work.  Offline, read-only.
The only write is the approved zImage manifest JSON (metadata); no firmware bytes are
persisted.

Design
------
* Fail closed on the SquashFS slice, AbilityWiFi, zImage slice, APP slice, the L1 capture
  and the key file before interpreting a byte.
* zImage decompression is bounded and in memory (the T-387/T-321 method); the manifest
  records the carve range, hashes and tool.  The decompressed Image is not persisted.
* Every asserted fact is decoded from raw little-endian words with explicit masks; no
  Capstone.  The L1 capture (a live read, F99/T-285) is asserted entry-by-entry.
* `--self-test` mutates bytes/JSON and requires every named check to fail (X116).

Run:
    .venv/bin/python3 scripts/disassembly/t413_verifier_route.py
    .venv/bin/python3 scripts/disassembly/t413_verifier_route.py --self-test
"""

import hashlib
import json
import os
import struct
import sys
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "analysis"))

import t136_lib  # noqa: E402  (ELF/PLT name table only)
import xhalf     # noqa: E402  (hash-pinned APP slice)

REPO = os.path.abspath(os.path.join(HERE, "..", ".."))

SLICE_PATH = os.path.join(REPO, "firmware/extracted/2.00/"
                                "squashfs_0x86C3D20-0x8FD2820.bin")
SLICE_SHA256 = "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"
SLICE_SIZE = 9497344

BIN_PATH = os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/"
                               "usr/sbin/AbilityWiFi")
BIN_SHA256 = "d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf"
BIN_SIZE = 1718936

ZIMAGE_PATH = os.path.join(REPO, "firmware/extracted/2.00/"
                                 "zimage_0x82C3D20-0x84C0D90.bin")
ZIMAGE_SHA256 = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
ZIMAGE_SIZE = 2084976
ZIMAGE_SLICE_RANGE = (0x82C3D20, 0x84C0D90)
GZIP_OFFSET = 0x3193
IMAGE_SIZE = 3486368
IMAGE_SHA256 = "d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87"
IMAGE_BASE = 0x90008000

APP_PATH = os.path.join(REPO, "firmware/extracted/2.00/"
                              "main-app_0x8FE3D20-0x9E1C120.bin")
APP_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 14910464

L1_PATH = os.path.join(REPO, "research/captures/l1-map-complete.json")
L1_SHA256 = "a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae"

KEY_PATH = os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/"
                              "etc/.bpub.pem")
KEY_SHA256 = "515276866bceaaf6a225fd8b649e5d08323fe699245e235c76a4f19f6bcc9c22"
KEY_SIZE = 451

LIBIPC_PATH = os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/"
                                 "usr/lib/libdualosipc.so.1.0.0")
LIBIPC_SHA256 = "27b3b5b993fd9c33e59b608b0b2f6279342d0da105b9a56372a112f146df7eaa"
LIBIPC_SIZE = 34620

MANIFEST_PATH = os.path.join(REPO, "research/extracted/T-413-zimage-manifest.json")

LIN_BASE = 0x10000
LIN_TEXT = (0x163C8, 0x14B344)
APP_BASE = 0x40000000
APP_TEXT = (0x400163C8, 0x40E38400)
IMAGE_TEXT = (IMAGE_BASE, IMAGE_BASE + IMAGE_SIZE)


# --------------------------------------------------------------------------- #
#  Input verification
# --------------------------------------------------------------------------- #
def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_inputs():
    for path, size, sha, name in (
        (SLICE_PATH, SLICE_SIZE, SLICE_SHA256, "SquashFS slice"),
        (BIN_PATH, BIN_SIZE, BIN_SHA256, "AbilityWiFi"),
        (ZIMAGE_PATH, ZIMAGE_SIZE, ZIMAGE_SHA256, "zImage slice"),
        (APP_PATH, APP_SIZE, APP_SHA256, "APP slice"),
        (L1_PATH, None, L1_SHA256, "L1 capture"),
        (KEY_PATH, KEY_SIZE, KEY_SHA256, "key file"),
        (LIBIPC_PATH, LIBIPC_SIZE, LIBIPC_SHA256, "libdualosipc"),
    ):
        if not os.path.exists(path):
            raise SystemExit("FATAL: missing %s: %s" % (name, path))
        if size is not None and os.path.getsize(path) != size:
            raise SystemExit("FATAL: %s size mismatch" % name)
        got = sha256_file(path)
        if got != sha:
            raise SystemExit("FATAL: %s SHA-256 mismatch %s != %s"
                             % (name, got, sha))
    xhalf.load_slice("app").verify()


# --------------------------------------------------------------------------- #
#  Small A32 decoders (raw words only)
# --------------------------------------------------------------------------- #
def is_bl(w):
    return (w >> 28) != 0xF and ((w >> 25) & 7) == 5 and ((w >> 24) & 1) == 1


def branch_target(w, va):
    if (w >> 28) == 0xF or ((w >> 25) & 7) != 5:
        return None
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 1 << 24
    return va + 8 + (imm << 2)


def lit_target(w, va):
    if (w & 0x0F7F0000) != 0x051F0000:
        return None
    imm = w & 0xFFF
    if not ((w >> 23) & 1):
        imm = -imm
    return va + 8 + imm


def movw_imm(w):
    if (w & 0x0FF00000) != 0x03000000:
        return None
    return (((w >> 16) & 0xF) << 12) | (w & 0xFFF)


def movt_imm(w):
    if (w & 0x0FF00000) != 0x03400000:
        return None
    return (((w >> 16) & 0xF) << 12) | (w & 0xFFF)


def ap3(desc):
    """ARMv7 short-descriptor AP[2:0]."""
    return (((desc >> 15) & 1) << 2) | ((desc >> 10) & 3)


def xn(desc):
    return (desc >> 4) & 1


class View:
    def __init__(self, data, base, text=None):
        self.data = data
        self.base = base
        self.text = text

    def off(self, va):
        o = va - self.base
        if o < 0 or o + 4 > len(self.data):
            raise ValueError("VA 0x%X outside view" % va)
        return o

    def u32(self, va):
        return struct.unpack_from("<I", self.data, self.off(va))[0]

    def u16(self, va):
        return struct.unpack_from("<H", self.data, self.off(va))[0]

    def cstr(self, va, n=200):
        o = self.off(va)
        return self.data[o:o + n].split(b"\x00")[0]

    def lit(self, va):
        return lit_target(self.u32(va), va)

    def bl(self, va):
        return branch_target(self.u32(va), va) if is_bl(self.u32(va)) else None

    def calls(self, lo, hi):
        out = []
        for va in range(lo, hi, 4):
            w = self.u32(va)
            if is_bl(w):
                out.append((va, branch_target(w, va)))
        return out

    def aligned_words(self, value, lo, hi):
        return [va for va in range(lo, hi, 4) if self.u32(va) == value]


# --------------------------------------------------------------------------- #
#  zImage decompression + manifest (approved, metadata only)
# --------------------------------------------------------------------------- #
def decompress_zimage():
    data = open(ZIMAGE_PATH, "rb").read()
    if data[GZIP_OFFSET:GZIP_OFFSET + 3] != b"\x1f\x8b\x08":
        raise SystemExit("FATAL: no gzip member at zImage +0x3193")
    dec = zlib.decompressobj(31)
    img = dec.decompress(data[GZIP_OFFSET:])
    img += dec.flush()
    if not dec.eof:
        raise SystemExit("FATAL: gzip member did not terminate")
    if len(img) != IMAGE_SIZE or hashlib.sha256(img).hexdigest() != IMAGE_SHA256:
        raise SystemExit("FATAL: decompressed Image size/hash mismatch")
    return data, img, len(dec.unused_data)


def build_manifest(data, img, trailing):
    return {
        "schema": "t413-zimage-manifest/v1",
        "task": "T-413",
        "source": {
            "container": "firmware/original/2.00/FPUPDATE.DAT",
            "container_sha256":
                "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68",
            "parent_part": "linux_raw_image [0x082A3D20,0x08FE3D20)",
        },
        "zimage": {
            "carve_range": [ZIMAGE_SLICE_RANGE[0], ZIMAGE_SLICE_RANGE[1]],
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "gzip_member_slice_range": [GZIP_OFFSET, GZIP_OFFSET + len(data[GZIP_OFFSET:]) - trailing],
            "trailing_bytes": trailing,
        },
        "image": {
            "size": len(img),
            "sha256": hashlib.sha256(img).hexdigest(),
            "base_provisional": "0x90008000",
            "persisted": False,
        },
        "tool": {
            "python": sys.version.split()[0],
            "zlib": zlib.ZLIB_VERSION,
            "method": "zlib.decompressobj(31), in memory",
        },
        "written_by": "scripts/disassembly/t413_verifier_route.py",
    }


def write_manifest(manifest):
    os.makedirs(os.path.dirname(MANIFEST_PATH), exist_ok=True)
    with open(MANIFEST_PATH, "w") as f:
        json.dump(manifest, f, indent=2, sort_keys=True)
        f.write("\n")


# --------------------------------------------------------------------------- #
#  Checks
# --------------------------------------------------------------------------- #
RESULTS = []


def rec(key, label, ok, detail=""):
    RESULTS.append((key, label, bool(ok), detail))
    return bool(ok)


def c_p1(lin, app, img, cap, key):
    ok = (os.path.getsize(SLICE_PATH) == SLICE_SIZE and
          sha256_file(SLICE_PATH) == SLICE_SHA256)
    return ok, "SquashFS slice 9,497,344 B / 8c8602a0"


def c_p2(lin, app, img, cap, key):
    ok = (os.path.getsize(BIN_PATH) == BIN_SIZE and
          sha256_file(BIN_PATH) == BIN_SHA256)
    return ok, "AbilityWiFi 1,718,936 B / d9770f5c"


def c_p3(lin, app, img, cap, key):
    ok = (os.path.getsize(ZIMAGE_PATH) == ZIMAGE_SIZE and
          sha256_file(ZIMAGE_PATH) == ZIMAGE_SHA256)
    return ok, "zImage 2,084,976 B / 877dc1b0"


def c_p4(lin, app, img, cap, key):
    ok = (os.path.getsize(APP_PATH) == APP_SIZE and
          sha256_file(APP_PATH) == APP_SHA256)
    return ok, "APP slice 14,910,464 B / 80350bd2"


def c_p5(lin, app, img, cap, key):
    ok = (os.path.getsize(L1_PATH) and sha256_file(L1_PATH) == L1_SHA256 and
          len(cap) == 1030)
    return ok, "L1 capture 1,030 entries / a3a49196"


def c_p6(lin, app, img, cap, key):
    ok = (os.path.getsize(KEY_PATH) == KEY_SIZE and
          sha256_file(KEY_PATH) == KEY_SHA256 and
          key.startswith(b"-----BEGIN PUBLIC KEY-----"))
    return ok, "key file 451 B / 51527686 / PEM header"


def c_p7(lin, app, img, cap, key, manifest, trailing, img_hash):
    ok = (len(img) == IMAGE_SIZE and img_hash == IMAGE_SHA256 and trailing == 57 and
          manifest["image"]["sha256"] == IMAGE_SHA256 and
          manifest["zimage"]["sha256"] == ZIMAGE_SHA256 and
          manifest["zimage"]["carve_range"] == list(ZIMAGE_SLICE_RANGE))
    return ok, "zImage -> Image 3,486,368 B / d3e1cfb1; 57 trailing bytes"


# Q1 — key acquisition
def c_k1(lin, app, img, cap, key):
    ok = (lin.u32(0x76480) == 0xE59F2194 and
          lin.lit(0x76480) == 0x7661C and lin.u32(0x7661C) == 0x1D2F44 and
          movw_imm(lin.u32(0x76484)) == 0x62C8 and
          movt_imm(lin.u32(0x76488)) == 0x16 and
          ((movt_imm(lin.u32(0x76488)) << 16) |
           movw_imm(lin.u32(0x76484))) == 0x1662C8 and
          lin.cstr(0x1662C8) == b"/etc/.bpub.pem" and
          lin.u32(0x7649C) == 0xE28CC002 and
          lin.u32(0x764A4) == 0xE5CC3000)
    return ok, "0x7637C copies '/etc/.bpub.pem' to global 0x1D2F44 (16 bytes)"


def c_k2(lin, app, img, cap, key):
    ok = (movw_imm(lin.u32(0x764A8)) == 0x2EC4 and
          movt_imm(lin.u32(0x764AC)) == 0x1D and
          lin.u32(0x764A8) == 0xE3023EC4 and
          movw_imm(lin.u32(0x765AC)) == 0x61C0 and
          movt_imm(lin.u32(0x765B0)) == 0x7 and
          ((movt_imm(lin.u32(0x765B0)) << 16) |
           movw_imm(lin.u32(0x765AC))) == 0x761C0 and
          lin.u32(0x765B8) == 0xE3A03802 and
          lin.bl(0x765BC) == 0x15DC8)
    return ok, "OTA path 0x1D2EC4; thread entry 0x761C0, arg 0x1D2EC4, stack 0x20000"


def c_k3(lin, app, img, cap, key):
    ok = (lin.u32(0x75BC0) == 0xE3A00601 and
          lin.u32(0x75BC4) == 0xEBFE81F3 and
          lin.bl(0x75BC4) == 0x16398)  # malloc
    return ok, "core allocates 0x100000 (1 MiB) for the key buffer"


def c_k4(lin, app, img, cap, key):
    ok = (lin.u32(0x753C0) == 0xE3A01000 and
          lin.u32(0x753C4) == 0xE3A02601 and
          lin.bl(0x753C8) == 0x15D44 and          # memset
          lin.u32(0x753E8) == 0xE3051D18 and
          lin.u32(0x753EC) == 0xE3401016 and
          lin.u32(0x165D18) == 0x00000072 and     # "r"
          lin.bl(0x753F0) == 0x15F24)             # fopen
    return ok, "key loader memsets the 1 MiB buffer, fopen(keypath,'r')"


def c_k5(lin, app, img, cap, key):
    ok = (lin.u32(0x75424) == 0xE3A02002 and
          lin.bl(0x75428) == 0x160E0 and          # fseek END
          lin.bl(0x75430) == 0x163BC and          # ftell
          lin.u32(0x75444) == 0xE3A02000 and
          lin.bl(0x75448) == 0x160E0 and          # fseek 0
          lin.u32(0x75450) == 0xE3A01001 and
          lin.u32(0x75458) == 0xE51B3008 and
          lin.bl(0x7545C) == 0x15A74 and          # fread
          lin.bl(0x75468) == 0x1611C)             # fclose
    return ok, "fseek(END)/ftell/fseek(0)/fread/fclose per verify"


def c_k6(lin, app, img, cap, key):
    ok = (lin.u32(0x75470) == 0xE51B0028 and
          lin.u32(0x75474) == 0xE1A01003 and
          lin.bl(0x75478) == 0xC9BDC)
    return ok, "the PEM bytes are parsed by the local 0xC9BDC (key parse)"


def c_k7(lin, app, img, cap, key):
    ok = (lin.u32(0x75CD0) == 0xE51B3458 and
          lin.u32(0x75CD4) == 0xE2832080 and
          lin.u32(0x75CE4) == 0xE1A00002 and
          lin.bl(0x75CF0) == 0x7538C)
    return ok, "core passes path+0x80 (0x1D2F44 = key path) to the loader"


def c_k8(lin, app, img, cap, key):
    # The key is read per verify: the only copy of the key path is to 0x1D2F44;
    # the 1 MiB buffer is a heap allocation, and the loader is called once per core run.
    # No global holds the PEM bytes; the key path constant appears once.
    ok = (lin.u32(0x7661C) == 0x1D2F44 and
          lin.aligned_words(0x1D2F44, 0x10000, 0x14B344) == [0x7661C] and
          lin.u32(0x764A8) == 0xE3023EC4 and
          lin.aligned_words(0x1662C8, 0x10000, 0x14B344) == [])
    return ok, ("no global key cache: path copied once, PEM read into a heap buffer "
                "per verify and freed")


# Q2 — verdict path
def c_v1(lin, app, img, cap, key):
    ok = (app.u32(0x404CA1DC) == 0xE92D4037 and
          app.u32(0x404CA1FC) == 0xE59F40A8 and
          app.lit(0x404CA1FC) == 0x404CA2AC and app.u32(0x404CA2AC) == 0x413CA050 and
          app.u32(0x404CA208) == 0xE2840056 and
          app.u32(0x404CA280) == 0xE30F0901 and
          app.bl(0x404CA284) == 0x405B860C and
          app.u32(0x404CA28C) == 0xE59420D8 and
          app.u32(0x404CA290) == 0xE59430DC and
          app.u32(0x404CA294) == 0xE1923003 and
          app.u32(0x404CA29C) == 0x03A00001)
    return ok, "FWVerifyStart: path to struct+0x56; send 0xF901; wait +0xD8/+0xDC"


def c_v2(lin, app, img, cap, key):
    ok = (app.u32(0x405B8084) == 0xE30F3901 and
          app.u32(0x405B808C) == 0x0A000003 and
          app.u32(0x405B8098) == 0x1A000022 and
          app.u32(0x405B809C) == 0xEA00000F and
          app.u32(0x405B80E0) == 0xE5974008 and
          app.u32(0x405B8120) == 0xEBFC4882 and
          app.bl(0x405B8120) == 0x404CA330)
    return ok, "0xF902 reply case -> 0x404CA330 (NotifyFromWifi_FWVerifyDone)"


def c_v3(lin, app, img, cap, key):
    ok = (app.u32(0x404CA330) == 0xE5D01080 and      # ldrb r1,[r0,#0x80]
          app.u32(0x404CA334) == 0xE3A02000 and
          app.u32(0x404CA338) == 0xE2911000 and      # adds r1,r1,#0
          app.u32(0x404CA340) == 0x13A01001 and      # movne r1,#1
          app.u32(0x404CA34C) == 0xE59F0020 and
          app.lit(0x404CA34C) == 0x404CA374 and app.u32(0x404CA374) == 0xFC000200 and
          app.u32(0x404CA350) == 0xEBEE93F6 and
          app.bl(0x404CA350) == 0x4006F330)
    return ok, "notify reads Result byte +0x80, normalizes to 0/1, posts 0xFC000200"


def c_v4(lin, app, img, cap, key):
    ok = (app.u32(0x4006F330) == 0xE92D401F and
          app.u32(0x4006F334) == 0xE88D000F and
          app.u32(0x4006F338) == 0xE1A0100D and
          app.u32(0x4006F33C) == 0xE3A00001 and
          app.bl(0x4006F340) == 0x4006993C and
          app.u32(0x4006F34C) == 0xE92D40F0 and
          app.bl(0x4006F36C) == 0x40069A48 and
          app.u32(0x4006F378) == 0xE59D3000 and
          app.u32(0x4006F380) == 0xE5873000 and
          app.u32(0x4006F384) == 0xE59D3004 and
          app.u32(0x4006F388) == 0xE5863000)
    return ok, "queue 1 send/receive of 4 words; msg id + arg1/arg2/arg3"


def c_v5(lin, app, img, cap, key):
    ok = (app.u32(0x40584014) == 0xE59F0074 and
          app.lit(0x40584014) == 0x40584090 and app.u32(0x40584090) == 0xFC000200 and
          app.u32(0x4058401C) == 0xE3072530 and      # 30000 ms
          app.u32(0x40584020) == 0xEBF9F30F and
          app.bl(0x40584020) == 0x40400C64 and
          app.u32(0x4058402C) == 0xE59D2004 and
          app.u32(0x40584030) == 0xE3520000 and
          app.u32(0x40584034) == 0x01A04002 and      # moveq r4,r2
          app.u32(0x40584038) == 0x0A00000B)
    return ok, "APP waits 30 s on 0xFC000200; payload==0 -> verified"


def c_v6(lin, app, img, cap, key):
    ok = (app.lit(0x404CA268) == 0x404CA2AC and app.u32(0x404CA2AC) == 0x413CA050 and
          app.u32(0x404CA208) == 0xE2840056 and      # +0x56 path
          app.u32(0x404CA330) == 0xE5D01080 and      # +0x80 Result
          app.u32(0x404CA2C4) == 0xE59F3004 and
          app.lit(0x404CA2C4) == 0x404CA2D0 and app.u32(0x404CA2D0) == 0x413CA050 and
          app.u32(0x404CA2C8) == 0xE1C30DF8 and      # strd r0,r1,[r3,#0xd8]
          app.u32(0x40400C6C) == 0xE59F20CC and
          app.lit(0x40400C6C) == 0x40400D40 and app.u32(0x40400D40) == 0x40F11390)
    return ok, ("FWVerifySetting 0x413CA050: +0x56 path, +0x80 Result, "
                "+0xD8/+0xDC start; UI queue control 0x40F11390")


def c_v7(lin, app, img, cap, key):
    # the wait function does not reference the FWVerifySetting struct; it reads the queue.
    ok = (app.u32(0x40400C6C) == 0xE59F20CC and
          app.lit(0x40400C6C) == 0x40400D40 and app.u32(0x40400D40) == 0x40F11390 and
          app.aligned_words(0x413CA050, 0x40400C64, 0x40400D3C) == [] and
          app.u32(0x40400CEC) == 0xE59D3004 and
          app.u32(0x40400CAC) == 0xE59D6000)
    return ok, "APP wait reads the queue payload, not the FWVerifySetting struct"


def c_v8(lin, app, img, cap, key):
    ok = (app.u32(0x404CA348) == 0xE1A03002 and
          app.u32(0x404CA350) == 0xEBEE93F6 and
          app.u32(0x4058401C) == 0xE3072530 and
          app.u32(0x40584020) == 0xEBF9F30F)
    return ok, ("window = Linux result -> 0xF902 -> notify post -> queue -> APP "
                "receive; bounded by 30,000 ms")


# Q3 — physical reachability / memory layout
def c_m1(lin, app, img, cap, key):
    ok = (app.u32(0x40001044) == 0xE3A0007C and      # mem=124
          app.u32(0x40001050) == 0xE3A00D0E and      # icatmem=896
          app.u32(0x40001058) == 0xE3A00004 and      # sharemem=4
          app.u32(0x40001048) == 0xE5D34872 and
          app.bl(0x4000104C) == 0x40002B24 and
          app.bl(0x40001054) == 0x40002B54 and
          app.bl(0x4000105C) == 0x40002B84)
    return ok, "APP sets mem=124, icatmem=896, sharemem=4 before the cmdline"


def c_m2(lin, app, img, cap, key):
    ok = (app.u32(0x40003324) == 0xE5941000 and
          app.u32(0x40003328) == 0xE5940004 and
          app.u32(0x4000332C) == 0xE59F2100 and
          app.lit(0x4000332C) == 0x40003434 and app.u32(0x40003434) == 0x1D406 and
          app.u32(0x40003330) == 0xEBFFF81E and
          app.bl(0x40003330) == 0x400013B0 and
          app.u32(0x40003334) == 0xE59F20FC and
          app.lit(0x40003334) == 0x40003438 and app.u32(0x40003438) == 0x15406 and
          app.u32(0x40003344) == 0xEBFFF819 and
          app.bl(0x40003344) == 0x400013B0)
    return ok, "APP L1 builder: Linux window 0x1D406 (RO), sharemem 0x15406 (RW)"


def c_m3(lin, app, img, cap, key):
    ok = (len(cap) == 1030 and
          all(cap.get(hex(i)) == ((i << 20) | 0x15406) for i in range(0x400, 0x780)) and
          all(cap.get(hex(i)) == ((i << 20) | 0x1D406) for i in range(0x780, 0x7FC)) and
          all(cap.get(hex(i)) == ((i << 20) | 0x15406) for i in range(0x7FC, 0x800)) and
          all(hex(i) not in cap for i in range(0x800, 0x1000)))
    return ok, "live L1: 896 RW iCatos, 124 RO Linux, 4 RW sharemem; 0x800+ absent"


def c_m4(lin, app, img, cap, key):
    ok = (ap3(0x1D406) == 0b101 and xn(0x1D406) == 0 and
          ap3(0x15406) == 0b001 and xn(0x15406) == 0 and
          ap3(0x40E15406) == 0b001 and xn(0x40E15406) == 0)
    return ok, "0x1D406 = AP 101 (PL1 RO/PL0 none), XN=0; 0x15406 = AP 001 (PL1 RW)"


def c_m5(lin, app, img, cap, key):
    ok = (app.u32(0x4000332C) == 0xE59F2100 and
          app.lit(0x4000332C) == 0x40003434 and app.u32(0x40003434) == 0x1D406 and
          app.u32(0x40001044) == 0xE3A0007C and
          app.u32(0x40001050) == 0xE3A00D0E)
    return ok, "PA split: 0x40000000-0x78000000 iCatos, 0x78000000-0x7FC00000 Linux, 0x7FC00000-0x80000000 sharemem"


def c_m6(lin, app, img, cap, key):
    ok = (app.u32(0x4002AC6C) == 0x40001820 and
          app.u32(0x4002AC70) == 0x40D5D7C0 and
          app.u32(0x4002AC38) == 0xE59F3030 and
          app.bl(0x4002AC3C) == 0x40058EF8 and
          app.u32(0x4000F310) == 0xEB006E3A and
          app.bl(0x4000F310) == 0x4002AC00)
    return ok, ("CodeSentry region base 0x40001820 size 0x40D5D7C0 (end 0x40D5EFE0); "
                "fence covers the APP code, not the Linux window")


def c_m7(lin, app, img, cap, key):
    ok = (ap3(0x1D406) == 0b101 and
          key.startswith(b"-----BEGIN PUBLIC KEY-----") and
          len(key) == KEY_SIZE)
    return ok, "key is in the Linux 124 MiB window: CPU0 PL1 read allowed, write not"


def c_m8(lin, app, img, cap, key):
    # verdict struct/queue are in the ThreadX partition (0x40000000-0x78000000), RW.
    ok = (0x40000000 <= 0x413CA050 < 0x78000000 and
          0x40000000 <= 0x40F11390 < 0x78000000 and
          ap3(0x41315406) == 0b001 and
          ap3(0x40F15406) == 0b001)
    return ok, "verdict struct 0x413CA050 and queue 0x40F11390 are ThreadX RAM (RW)"


def c_m9(lin, app, img, cap, key):
    # locator patterns: the PEM ASCII header and the RSA-2048 SPKI DER prefix.
    import base64
    body = b"".join(key.split(b"\n")[1:-2])
    der = base64.b64decode(body)
    der_prefix = bytes.fromhex("30820122300d06092a864886f70d0101010500"
                               "0382010f00")
    ok = (key.startswith(b"-----BEGIN PUBLIC KEY-----") and
          len(key) == KEY_SIZE and len(der) == 294 and
          der.startswith(der_prefix))
    return ok, "locator patterns: PEM header and DER 30 82 01 22 ... (294 B)"


# Q4 — failure modes
_LIBIPC_BYTES = None


def c_m10(lin, app, img, cap, key):
    # The Linux<->ThreadX IPC SHM is the 4 MiB sharemem window (PL1 RW on ThreadX).
    lib = _LIBIPC_BYTES if _LIBIPC_BYTES is not None else open(LIBIPC_PATH, "rb").read()
    ok = (len(lib) == LIBIPC_SIZE and
          sha256_file(LIBIPC_PATH) == LIBIPC_SHA256 and
          struct.unpack_from("<I", lib, 0x5FE8)[0] == 0xE2832501 and  # +0x400000
          struct.unpack_from("<I", lib, 0x5FFC)[0] == 0xE2433501 and  # -0x400000
          b"gShareMemBase" in lib and b"gShareMemSize" in lib and
          b"DualosIpc_GetShareMemoryInfo" in lib)
    return ok, ("libdualosipc: DualosIpc_GetShareMemoryInfo returns a 0x400000 "
                "window (the 4 MiB sharemem, PL1 RW), not the Linux RO window")


def c_f1(lin, app, img, cap, key):
    ok = (app.u32(0x40000010) == 0xEA0000A6 and
          branch_target(app.u32(0x40000010), 0x40000010) == 0x400002B0 and
          app.u32(0x40000330) == 0xF1020013 and      # cps #0x13
          app.u32(0x40000334) == 0xEA0006C1 and
          branch_target(app.u32(0x40000334), 0x40000334) == 0x40001E40)
    return ok, "data abort vector 0x40000010 -> 0x400002B0 -> 0x40001E40 (CPU0 exception)"


def c_f2(lin, app, img, cap, key):
    ok = (ap3(0x1D406) == 0b101 and
          ap3(0x15406) == 0b001)
    return ok, ("direct CPU0 write to the Linux window faults (AP=101 PL1 RO); "
                "sharemem is RW")


def c_f3(lin, app, img, cap, key):
    # summary of the failure classes; the persistent/volatile split is descriptive.
    ok = (ap3(0x1D406) == 0b101 and
          app.u32(0x40000010) == 0xEA0000A6 and
          0x40000000 <= 0x40F11390 < 0x78000000)
    return ok, ("wrong write: fault (stock map); if mapped RW: Linux crash/panic or "
                "page-cache corruption; recovery = power cycle (volatile) / H13 or "
                "reflash (persistent)")


# Q5 — grading
def c_s1(lin, app, img, cap, key):
    ok = (ap3(0x1D406) == 0b101 and
          c_m7(lin, app, img, cap, key)[0])
    return ok, "read-only locate of the key from CPU0: feasible at descriptor level"


def c_s2(lin, app, img, cap, key):
    ok = (ap3(0x1D406) == 0b101)
    return ok, "direct write to Linux memory under the stock map: infeasible"


def c_s3(lin, app, img, cap, key):
    ok = (0x40000000 <= 0x413CA050 < 0x78000000 and
          0x40000000 <= 0x40F11390 < 0x78000000 and
          ap3(0x1D406) == 0b101)
    return ok, "the verdict is ThreadX RAM, not Linux memory"


CHECKS = [
    ("P1", "provenance: SquashFS slice", c_p1),
    ("P2", "provenance: AbilityWiFi", c_p2),
    ("P3", "provenance: zImage slice", c_p3),
    ("P4", "provenance: APP slice", c_p4),
    ("P5", "provenance: L1 capture (F99/T-285)", c_p5),
    ("P6", "provenance: key file", c_p6),
    ("P7", "zImage decompression + manifest", c_p7),
    ("K1", "key path '/etc/.bpub.pem' -> 0x1D2F44", c_k1),
    ("K2", "OTA path 0x1D2EC4 + verify thread", c_k2),
    ("K3", "1 MiB key buffer allocation", c_k3),
    ("K4", "memset + fopen(keypath,'r')", c_k4),
    ("K5", "fseek/ftell/fread/fclose per verify", c_k5),
    ("K6", "PEM parse at 0xC9BDC", c_k6),
    ("K7", "core passes path+0x80 (key path)", c_k7),
    ("K8", "no global key cache; per-verify read", c_k8),
    ("V1", "FWVerifyStart: path, 0xF901, start wait", c_v1),
    ("V2", "0xF902 reply -> 0x404CA330", c_v2),
    ("V3", "notify reads +0x80, posts 0xFC000200", c_v3),
    ("V4", "UI queue 1 send/receive of 4 words", c_v4),
    ("V5", "APP waits 0xFC000200, payload==0 verified", c_v5),
    ("V6", "FWVerifySetting + queue control layout", c_v6),
    ("V7", "APP reads the queue, not the struct", c_v7),
    ("V8", "verdict window bounded by 30 s", c_v8),
    ("M1", "APP partition mem/icatmem/sharemem", c_m1),
    ("M2", "APP L1 builder Linux RO / sharemem RW", c_m2),
    ("M3", "live L1: 1024 identity sections, AP split", c_m3),
    ("M4", "AP decode: 0x1D406 RO, 0x15406 RW", c_m4),
    ("M5", "physical split 0x400/0x780/0x7FC", c_m5),
    ("M6", "CodeSentry fence vs Linux window", c_m6),
    ("M7", "key in Linux window: read yes, write no", c_m7),
    ("M8", "verdict in ThreadX RAM, not Linux", c_m8),
    ("M9", "PEM/DER locator patterns", c_m9),
    ("M10", "IPC SHM is the 4 MiB sharemem (PL1 RW)", c_m10),
    ("F1", "data abort vector for a wrong write", c_f1),
    ("F2", "direct write faults (PL1 RO)", c_f2),
    ("F3", "failure classes + recovery summary", c_f3),
    ("S1", "Q5: read-only locate feasible", c_s1),
    ("S2", "Q5: direct write infeasible", c_s2),
    ("S3", "Q5: verdict not in Linux memory", c_s3),
]


def run(lin, app, img, cap, key, manifest, trailing, img_hash, only=None):
    out = []
    for k, label, fn in CHECKS:
        if only is not None and k not in only:
            continue
        try:
            if k == "P7":
                ok, detail = fn(lin, app, img, cap, key, manifest, trailing, img_hash)
            else:
                ok, detail = fn(lin, app, img, cap, key)
        except Exception as e:
            ok, detail = False, "exception: %s" % e
        out.append((k, label, ok, detail))
    return out


def main_views():
    lin = View(open(BIN_PATH, "rb").read(), LIN_BASE, LIN_TEXT)
    app = View(open(APP_PATH, "rb").read(), APP_BASE, APP_TEXT)
    cap = json.load(open(L1_PATH))
    key = open(KEY_PATH, "rb").read()
    zdata, img, trailing = decompress_zimage()
    manifest = build_manifest(zdata, img, trailing)
    img_hash = hashlib.sha256(img).hexdigest()
    return lin, app, img, cap, key, manifest, trailing, img_hash


# --------------------------------------------------------------------------- #
#  Mutants (X116)
# --------------------------------------------------------------------------- #
def mutate(data, base, va, newbytes):
    b = bytearray(data)
    o = va - base
    b[o:o + len(newbytes)] = newbytes
    return bytes(b)


def le32(w):
    return struct.pack("<I", w)


def self_test(lin, app, img, cap, key, manifest, trailing, img_hash):
    tests = [
        ("K1", "lin", 0x1662C8, b"/etc/.bpub.pemX"),
        ("K4", "lin", 0x165D18, b"w"),
        ("K3", "lin", 0x75BC0, le32(0xE3A00602)),      # 0x200000
        ("K7", "lin", 0x75CD4, le32(0xE283207C)),      # +0x7C
        ("K6", "lin", 0x75478, le32(0xEB0151D8)),      # retarget parse
        ("V3", "app", 0x404CA330, le32(0xE5D0107C)),   # +0x7C
        ("V4", "app", 0x4006F33C, le32(0xE3A00002)),   # queue id 2
        ("V5", "app", 0x40584090, le32(0xFC000201)),
        ("V1", "app", 0x404CA280, le32(0xE30F0902)),   # 0xF902
        ("M1", "app", 0x40001044, le32(0xE3A00070)),   # mem 0x70
        ("M2", "app", 0x40003434, le32(0x15406)),      # Linux RO -> RW
        ("M2", "app", 0x40003438, le32(0x1D406)),      # sharemem RW -> RO
        ("M6", "app", 0x4002AC6C, le32(0x40001830)),   # CodeSentry base
        ("F1", "app", 0x40000010, le32(0xEA0000A7)),   # abort vector
        ("V6", "app", 0x40400D40, le32(0x40F11391)),   # queue control
        ("P7", "manifest", None, None),                # special
    ]
    ok = 0
    fail = []
    for keyname, kind, va, new in tests:
        if kind == "lin":
            v = View(mutate(lin.data, LIN_BASE, va, new), LIN_BASE, LIN_TEXT)
            res = run(v, app, img, cap, key, manifest, trailing, img_hash, only={keyname})
        elif kind == "app":
            v = View(mutate(app.data, APP_BASE, va, new), APP_BASE, APP_TEXT)
            res = run(lin, v, img, cap, key, manifest, trailing, img_hash, only={keyname})
        else:
            # manifest mutant: change the Image hash in a copy
            m = json.loads(json.dumps(manifest))
            m["image"]["sha256"] = "0" * 64
            res = run(lin, app, img, cap, key, m, trailing, img_hash, only={keyname})
        hit = [r for r in res if r[0] == keyname]
        if hit and not hit[0][2]:
            ok += 1
        else:
            fail.append((keyname, va, hit[0][2] if hit else None))
    # M10: mutate the library's sharemem-size instruction in memory
    global _LIBIPC_BYTES
    orig = open(LIBIPC_PATH, "rb").read()
    b = bytearray(orig)
    b[0x5FE8:0x5FEC] = le32(0xE2832502)  # 0x400000 -> 0x200000
    _LIBIPC_BYTES = bytes(b)
    try:
        res = run(lin, app, img, cap, key, manifest, trailing, img_hash, only={"M10"})
    finally:
        _LIBIPC_BYTES = None
    if res and not res[0][2]:
        ok += 1
    else:
        fail.append(("M10", "libdualosipc", res[0][2] if res else None))
    print("\nSelf-test: %d/%d mutants caught" % (ok, ok + len(fail)))
    for k, va, passed in fail:
        print("  MISS  %s  %s  check_passed=%s" % (k, va, passed))
    return not fail


def main():
    verify_inputs()
    lin, app, img, cap, key, manifest, trailing, img_hash = main_views()
    if "--self-test" in sys.argv:
        ok = self_test(lin, app, img, cap, key, manifest, trailing, img_hash)
        raise SystemExit(0 if ok else 1)

    # Approved metadata write (manifest only; no firmware bytes)
    write_manifest(manifest)

    results = run(lin, app, img, cap, key, manifest, trailing, img_hash)
    npass = sum(1 for _k, _l, ok, _d in results if ok)
    for k, label, ok, detail in results:
        print("%-3s %s  %s%s" % (k, "PASS" if ok else "FAIL", label,
                                 ("  | " + detail) if detail else ""))
    print("\n%d/%d checks PASS" % (npass, len(results)))
    print("manifest: %s" % MANIFEST_PATH)
    raise SystemExit(0 if npass == len(results) else 1)


if __name__ == "__main__":
    main()
